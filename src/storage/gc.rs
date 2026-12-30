use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs::File,
    io,
    time::{Duration, SystemTime},
};

use super::{
    advertisement::AdvertisementRemovalContext,
    chunk_store::{ChunkManifestFile, ChunkStore, MarkedChunkSweep},
    collection::{
        CollectionLease, CollectionSnapshot, ONLINE_GC_GRACE, ObjectSelection, ProtectedObject,
    },
    fs::unlink_at,
    inspection::NarinfoName,
    state::PayloadStorage,
};
#[cfg(test)]
use crate::cache::storage::{Directory, SupportedStorageBackend};
use crate::cache::{
    narinfo::{PublishedNarInfoError, TrustedPublicKeys, read_narinfo_file},
    object::{NarHash, NarRepresentation},
    storage::{
        NarFileName, RecoveredStorage, Storage, StorageBackend, StorageError, StoreHash,
        open_regular_at, read_dir_names,
    },
};
#[cfg(test)]
use std::path::Path;

#[path = "gc/roots.rs"]
mod roots;
pub use roots::ProtectedRoots;

#[path = "gc/retention.rs"]
mod retention;
pub(super) use retention::PRESSURE_HINT;
use retention::PhysicalPressure;
pub use retention::{EvictionOrder, FreeSpaceThresholds, PhysicalSpaceReport, RetentionOptions};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum GcMode {
    DryRun,
    Apply,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct GcOptions {
    pub retention: RetentionOptions,
    pub max_bytes: Option<u64>,
    pub target_bytes: Option<u64>,
    pub max_age: Option<Duration>,
    pub min_age: Duration,
    pub protected_roots: ProtectedRoots,
    pub mode: GcMode,
    pub backend: StorageBackend,
}

impl GcOptions {
    /// Validate retention policy before admitting a daemon maintenance request.
    pub fn validate_policy(&self) -> Result<(), StorageError> {
        gc_target_bytes(self).map(drop)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct GcReport {
    pub pending_expired: usize,
    pub limit_reached: bool,
    pub physical_space: PhysicalSpaceReport,
    pub accounting_basis: AccountingBasis,
    pub dry_run: bool,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub target_met: bool,
    pub candidates: usize,
    pub protected: usize,
    pub eligible: usize,
    pub evicted: usize,
    pub shared: usize,
    pub orphaned: usize,
    pub temporary: usize,
    pub malformed: usize,
    pub missing_roots: usize,
    pub missing_references: usize,
    pub protected_bytes: u64,
    pub eligible_bytes: u64,
    pub evicted_bytes: u64,
    pub shared_bytes: u64,
    pub orphaned_bytes: u64,
    pub temporary_bytes: u64,
    pub malformed_bytes: u64,
    pub deleted_narinfos: usize,
    pub deleted_nars: usize,
    pub deleted_orphans: usize,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountingBasis {
    Logical,
}

impl std::fmt::Display for AccountingBasis {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Logical => formatter.write_str("logical"),
        }
    }
}

enum CollectionAccess<'storage> {
    Offline(CollectionSnapshot<'storage>),
    Online(CollectionSnapshot<'storage>),
}

enum CollectionPermit<'storage> {
    Offline { _lease: CollectionLease<'storage> },
    Online { _lease: CollectionLease<'storage> },
}

impl CollectionPermit<'_> {
    fn removal_context(&self) -> AdvertisementRemovalContext<'_> {
        match self {
            Self::Offline { _lease } | Self::Online { _lease } => {
                AdvertisementRemovalContext::Collection(_lease)
            }
        }
    }
}

enum ChunkedCollectionAction<'storage> {
    Inspect,
    Apply(MarkedChunkSweep<'storage>),
}

impl<'storage> CollectionAccess<'storage> {
    fn refresh_read_protection(mut self) -> Result<Self, StorageError> {
        match &mut self {
            Self::Offline(_) => {}
            Self::Online(snapshot) => snapshot.refresh_read_protection()?,
        }
        Ok(self)
    }

    fn protects(&self, object: ProtectedObject) -> bool {
        match self {
            Self::Offline(snapshot) => snapshot.durable.protects(object),
            Self::Online(snapshot) => {
                snapshot.durable.protects(object) || snapshot.protection.contains(object)
            }
        }
    }

    fn protects_nar_name(&self, name: &OsStr) -> bool {
        match self {
            Self::Offline(snapshot) => snapshot.durable.protects_nar_name(name),
            Self::Online(snapshot) => {
                snapshot.durable.protects_nar_name(name)
                    || snapshot.protection.contains_nar_name(name)
            }
        }
    }

    fn with_durable_protection(
        mut self,
        protection: super::advertisement::AdvertisementProtection,
    ) -> Self {
        match &mut self {
            Self::Offline(snapshot) | Self::Online(snapshot) => snapshot.durable = protection,
        }
        self
    }

    fn authorize(
        self,
        mode: GcMode,
        retiring: BTreeSet<ProtectedObject>,
    ) -> Result<CollectionPermit<'storage>, StorageError> {
        let retiring = match mode {
            GcMode::Apply => retiring,
            GcMode::DryRun => BTreeSet::new(),
        };
        match self {
            Self::Offline(snapshot) => Ok(CollectionPermit::Offline {
                _lease: snapshot.authorize_deletion()?,
            }),
            Self::Online(snapshot) => Ok(CollectionPermit::Online {
                _lease: snapshot.authorize_retirement(ObjectSelection::Objects(retiring))?,
            }),
        }
    }
}

struct CollectedPass<'storage> {
    report: GcReport,
    permit: CollectionPermit<'storage>,
}

impl CollectedPass<'_> {
    fn finish(self, storage: &Storage, mode: GcMode) -> Result<GcReport, StorageError> {
        match self.permit {
            CollectionPermit::Offline { _lease } => match mode {
                GcMode::Apply => storage.finish_recovery_under_exclusion()?,
                GcMode::DryRun => {}
            },
            CollectionPermit::Online { _lease } => {}
        }
        Ok(self.report)
    }
}

struct ProtectionReport {
    protected: usize,
    missing_roots: usize,
    missing_references: usize,
}

struct Entry {
    last_use: SystemTime,
    store: StoreHash,
    store_path: String,
    references: Vec<String>,
    narinfo_name: OsString,
    nar_name: OsString,
    narinfo_bytes: u64,
    nar_bytes: u64,
    raw_nar_name: OsString,
    raw_nar_bytes: u64,
    modified: SystemTime,
    protected: bool,
}

struct TrustedGcPublication {
    store: StoreHash,
    store_path: String,
    references: Vec<String>,
    narinfo_name: OsString,
    narinfo_bytes: u64,
    modified: SystemTime,
    representation: NarRepresentation,
}

fn scan_trusted_gc_publications<'a>(
    root: &'a File,
    trusted: &'a TrustedPublicKeys,
    names: Vec<OsString>,
) -> impl Iterator<Item = Result<TrustedGcPublication, StorageError>> + 'a {
    names.into_iter().filter_map(move |name| {
        let store = match NarinfoName::classify(&name)? {
            NarinfoName::Invalid(text) => {
                return Some(Err(invalid(format!("invalid narinfo filename: {text}"))));
            }
            NarinfoName::Candidate(candidate) => *candidate.store(),
        };
        Some(inspect_trusted_gc_publication(root, trusted, store, name))
    })
}

fn inspect_trusted_gc_publication(
    root: &File,
    trusted: &TrustedPublicKeys,
    store: StoreHash,
    name: OsString,
) -> Result<TrustedGcPublication, StorageError> {
    let name_str = name.to_string_lossy();
    use crate::cache::filesystem::EntryOpenFailure;
    let file =
        open_regular_at(root, &name).map_err(|error| match EntryOpenFailure::from(error) {
            EntryOpenFailure::Missing => {
                invalid(format!("narinfo disappeared during scan: {name_str}"))
            }
            EntryOpenFailure::Invalid => {
                invalid(format!("narinfo is not a regular file: {name_str}"))
            }
            EntryOpenFailure::Io(error) => error.into(),
        })?;
    let metadata = file.metadata()?;
    let validated =
        trusted
            .inspect(&store, read_narinfo_file(file)?)
            .map_err(|error| match error {
                PublishedNarInfoError::Malformed => {
                    invalid(format!("malformed narinfo: {name_str}"))
                }
                PublishedNarInfoError::UntrustedSignature => {
                    invalid(format!("untrusted narinfo: {name_str}"))
                }
            })?;
    Ok(TrustedGcPublication {
        store,
        store_path: validated.claims().store_path().to_owned(),
        references: validated
            .claims()
            .reference_paths()
            .map(str::to_owned)
            .collect(),
        narinfo_name: name,
        narinfo_bytes: metadata.len(),
        modified: metadata.modified()?,
        representation: validated.payload(),
    })
}

struct ChunkedEntry {
    last_use: SystemTime,
    store: StoreHash,
    store_path: String,
    references: Vec<String>,
    narinfo_name: OsString,
    output_name: Option<OsString>,
    output_bytes: u64,
    raw_hash: NarHash,
    manifest_bytes: u64,
    narinfo_bytes: u64,
    modified: SystemTime,
    protected: bool,
}

struct ChunkedGcReportInput<'a> {
    pending_expired: usize,
    limit_reached: bool,
    before_entries: &'a [ChunkedEntry],
    before_bytes: u64,
    after_bytes: u64,
    target_bytes: Option<u64>,
    dry_run: bool,
    protection: ProtectionReport,
    protected_bytes: u64,
    eligible: usize,
    eligible_bytes: u64,
    evicted: usize,
    orphaned: usize,
    orphaned_bytes: u64,
    deleted: (usize, usize, usize),
}

#[derive(Default)]
struct ChunkedOrphans {
    manifests: Vec<ChunkManifestFile>,
    outputs: Vec<Orphan>,
    preserved_bytes: u64,
    preserved_chunk_bytes: u64,
}

#[derive(Default)]
struct ChunkedSelection {
    entries: Vec<usize>,
    manifests: Vec<usize>,
    outputs: Vec<usize>,
}

impl ChunkedSelection {
    fn include(&mut self, candidate: ChunkedCandidate) {
        match candidate {
            ChunkedCandidate::Entry(index) => self.entries.push(index),
            ChunkedCandidate::Manifest(index) => self.manifests.push(index),
            ChunkedCandidate::Output(index) => self.outputs.push(index),
        }
    }
}

#[derive(Clone, Copy)]
enum ChunkedCandidate {
    Entry(usize),
    Manifest(usize),
    Output(usize),
}
struct Orphan {
    name: OsString,
    bytes: u64,
    modified: SystemTime,
}

#[derive(Clone, Copy)]
struct RetentionPolicy {
    budget: RetentionOptions,
    pressure_target: Option<u64>,
    max_age: Option<Duration>,
    min_age: Duration,
    now: SystemTime,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CollectionReason {
    MaximumAge,
    SizePressure,
}

impl RetentionPolicy {
    fn eviction_key(
        self,
        modified: SystemTime,
        last_use: impl FnOnce() -> SystemTime,
    ) -> (CollectionReason, SystemTime) {
        match self.reason(modified, false, 0) {
            Some(CollectionReason::MaximumAge) => (CollectionReason::MaximumAge, modified),
            Some(CollectionReason::SizePressure) | None => (
                CollectionReason::SizePressure,
                match self.budget.eviction_order {
                    EvictionOrder::Publication => modified,
                    EvictionOrder::LastUse => last_use(),
                },
            ),
        }
    }

    fn new(
        options: &GcOptions,
        current_bytes: u64,
        target_bytes: Option<u64>,
        now: SystemTime,
    ) -> Self {
        let mut policy = Self::for_limits(
            current_bytes,
            target_bytes,
            options.max_bytes,
            options.max_age,
            options.min_age,
            now,
        );
        policy.budget = options.retention;
        policy
    }

    fn for_limits(
        current_bytes: u64,
        target_bytes: Option<u64>,
        max_bytes: Option<u64>,
        max_age: Option<Duration>,
        min_age: Duration,
        now: SystemTime,
    ) -> Self {
        Self {
            budget: RetentionOptions::default(),
            pressure_target: pressure_target(current_bytes, target_bytes, max_bytes),
            max_age,
            min_age,
            now,
        }
    }

    fn reason(
        self,
        modified: SystemTime,
        protected: bool,
        remaining_bytes: u64,
    ) -> Option<CollectionReason> {
        let age = self.now.duration_since(modified).unwrap_or_default();
        if protected || age < self.min_age {
            return None;
        }
        if self.max_age.is_some_and(|max_age| age >= max_age) {
            return Some(CollectionReason::MaximumAge);
        }
        self.pressure_target
            .is_some_and(|target| remaining_bytes > target)
            .then_some(CollectionReason::SizePressure)
    }
}

#[cfg(test)]
pub fn run(data_dir: &Path, options: GcOptions) -> Result<GcReport, StorageError> {
    let backend = SupportedStorageBackend::try_from(options.backend)
        .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?;
    let root = Directory::open(data_dir)?;
    let storage = Storage::open(&root, backend)?;
    let (_, trusted) = super::CachePolicies::load(&root)?.into_parts();
    match options.mode {
        GcMode::DryRun => run_dry_run(options, &storage, &trusted),
        GcMode::Apply => {
            let recovered = storage.recover_for_mutation(&trusted)?;
            run_apply(options, &recovered, &trusted)
        }
    }
}

/// Inspect GC candidates without recovering or mutating cache state.
pub fn run_dry_run(
    options: GcOptions,
    storage: &Storage,
    trusted: &TrustedPublicKeys,
) -> Result<GcReport, StorageError> {
    run_with_mode(options, storage, trusted, GcMode::DryRun)
}

/// Apply garbage collection only with storage whose recovery has completed.
pub fn run_apply(
    options: GcOptions,
    recovered: &RecoveredStorage<'_>,
    trusted: &TrustedPublicKeys,
) -> Result<GcReport, StorageError> {
    run_with_mode(options, recovered.storage(), trusted, GcMode::Apply)
}

fn run_with_mode(
    mut options: GcOptions,
    storage: &Storage,
    trusted: &TrustedPublicKeys,
    mode: GcMode,
) -> Result<GcReport, StorageError> {
    options.mode = mode;
    let snapshot = storage.collection.snapshot()?;
    run_with_access(
        options,
        storage,
        trusted,
        CollectionAccess::Offline(snapshot),
    )
}

/// Collect within the storage owner without performing offline recovery cleanup.
pub fn run_online(
    mut options: GcOptions,
    storage: &Storage,
    trusted: &TrustedPublicKeys,
) -> Result<GcReport, StorageError> {
    if options.backend != storage.backend() {
        return Err(invalid(
            "online collection backend does not match the running cache",
        ));
    }
    options.min_age = options.min_age.max(ONLINE_GC_GRACE);
    let snapshot = storage.collection.snapshot()?;
    storage.recovery.ensure_no_pending_publications()?;
    run_with_access(
        options,
        storage,
        trusted,
        CollectionAccess::Online(snapshot),
    )
}

fn run_with_access(
    options: GcOptions,
    storage: &Storage,
    trusted: &TrustedPublicKeys,
    access: CollectionAccess<'_>,
) -> Result<GcReport, StorageError> {
    run_with_capacity_measurement(options, storage, trusted, access, |storage| {
        Ok(super::capacity::filesystem_space(&storage.root)?)
    })
}

fn run_with_capacity_measurement(
    mut options: GcOptions,
    storage: &Storage,
    trusted: &TrustedPublicKeys,
    access: CollectionAccess<'_>,
    mut measure: impl FnMut(&Storage) -> Result<super::StorageCapacity, StorageError>,
) -> Result<GcReport, StorageError> {
    let access =
        access.with_durable_protection(storage.advertisement_protection(SystemTime::now())?);
    let target_bytes = gc_target_bytes(&options)?;
    let mode = options.mode;
    let thresholds = options.retention.free_space;
    let physical = match thresholds {
        None => PhysicalPressure::Unconfigured,
        Some(thresholds) => thresholds.measure_cycle(
            measure(storage)?.available_bytes,
            retention::unfinished_pressure_cycle(&storage.root),
        ),
    };
    let triggered = physical.requires_collection();
    if triggered {
        options.max_bytes = Some(0);
        options.target_bytes = Some(0);
    }
    let selection_target = match triggered {
        true => Some(0),
        false => target_bytes,
    };
    let pass = match &storage.payloads {
        PayloadStorage::Chunked(chunk_store) => run_chunked(
            options,
            storage,
            chunk_store,
            trusted,
            selection_target,
            access,
        )?,
        PayloadStorage::Flat => {
            run_flat_gc(options, storage, trusted, selection_target, access, scan)?
        }
    };
    let mut report = pass.finish(storage, mode)?;
    let after = match (&physical, mode) {
        (PhysicalPressure::Collect { .. }, GcMode::Apply) => {
            Some(measure(storage)?.available_bytes)
        }
        (PhysicalPressure::Unconfigured | PhysicalPressure::Idle { .. }, _)
        | (PhysicalPressure::Collect { .. }, GcMode::DryRun) => None,
    };
    report.physical_space = physical.report(after);
    if mode == GcMode::Apply {
        retention::record_pressure_cycle(&storage.root, thresholds, &report.physical_space);
        storage.expire_elapsed_publication_records(SystemTime::now())?;
    }
    report.target_met = target_bytes.is_none_or(|target| report.after_bytes <= target)
        && report.physical_space.target_met()
        && report.pending_expired == 0;
    Ok(report)
}

fn gc_target_bytes(options: &GcOptions) -> Result<Option<u64>, StorageError> {
    options.retention.validate()?;
    if options.max_bytes.is_none()
        && options.target_bytes.is_none()
        && options.max_age.is_none()
        && options.retention.free_space.is_none()
    {
        return Err(invalid("at least one retention policy is required"));
    }
    if options
        .target_bytes
        .zip(options.max_bytes)
        .is_some_and(|(target, maximum)| target > maximum)
    {
        return Err(invalid("--target-bytes cannot exceed --max-bytes"));
    }
    Ok(options.target_bytes.or(options.max_bytes))
}

fn pressure_target(
    current_bytes: u64,
    target_bytes: Option<u64>,
    max_bytes: Option<u64>,
) -> Option<u64> {
    let target = target_bytes?;
    (current_bytes > max_bytes.unwrap_or(target)).then_some(target)
}

fn run_flat_gc<'storage>(
    options: GcOptions,
    storage: &Storage,
    trusted: &TrustedPublicKeys,
    target_bytes: Option<u64>,
    access: CollectionAccess<'storage>,
    mut scan_entries: impl FnMut(&Storage, &TrustedPublicKeys) -> Result<Vec<Entry>, StorageError>,
) -> Result<CollectedPass<'storage>, StorageError> {
    let mut entries = scan_entries(storage, trusted)?;
    let access = access.refresh_read_protection()?;
    if options.retention.eviction_order == EvictionOrder::LastUse {
        update_flat_last_use(storage, &mut entries);
    }
    entries.iter_mut().for_each(|entry| {
        entry.protected |= access.protects(ProtectedObject::Publication(entry.store))
            || access.protects_nar_name(&entry.raw_nar_name);
    });
    let protection = protect(&mut entries, &options.protected_roots, |entry| {
        ProtectionNode {
            store: &entry.store,
            store_path: &entry.store_path,
            references: &entry.references,
            protected: &mut entry.protected,
        }
    });
    let orphans = scan_orphans(storage, &entries)?;
    let protected_bytes = category_bytes(&entries, |entry| entry.protected);

    let before_bytes = total_bytes(&entries) + orphan_bytes(&orphans);
    let now = SystemTime::now();
    let policy = RetentionPolicy::new(&options, before_bytes, target_bytes, now);
    let eligible = eligible_count(&entries, &orphans, now, options.min_age, &access);
    let eligible_bytes_total = eligible_bytes(&entries, &orphans, now, options.min_age, &access);
    let shared = shared_count(&entries);
    let shared_bytes_total = shared_bytes(&entries);
    let (temporary, temporary_bytes) = temporary_inventory(storage)?;
    let FlatSelection {
        publications: selected,
        orphans: selected_orphans,
    } = select_flat_candidates(
        &entries,
        &orphans,
        before_bytes,
        policy,
        |orphan| access.protects_nar_name(&orphan.name),
        |orphan| {
            payload_last_use_or_publication_time(
                &storage.root,
                payload_access_key(&orphan.name),
                orphan.modified,
            )
        },
    );
    let projected_after_bytes =
        logical_after_bytes(&entries, &selected, &orphans, &selected_orphans);
    let limit_reached = options
        .retention
        .max_deletions
        .is_some_and(|limit| selected.len() + selected_orphans.len() >= limit.get())
        && flat_retention_has_remaining_candidates(
            &entries,
            &selected,
            &orphans,
            &selected_orphans,
            projected_after_bytes,
            policy,
            &access,
        );
    let pending_expired = entries
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            !selected.contains(index)
                && policy.reason(entry.modified, entry.protected, 0)
                    == Some(CollectionReason::MaximumAge)
        })
        .count()
        + orphans
            .iter()
            .enumerate()
            .filter(|(index, orphan)| {
                !selected_orphans.contains(index)
                    && policy.reason(orphan.modified, access.protects_nar_name(&orphan.name), 0)
                        == Some(CollectionReason::MaximumAge)
            })
            .count();
    let mut after_bytes = projected_after_bytes;
    let dry_run = options.mode == GcMode::DryRun;
    let retiring = retiring_flat_objects(&entries, &selected, &orphans, &selected_orphans);
    let permit = access.authorize(options.mode, retiring)?;
    let (deleted_narinfos, deleted_nars, deleted_orphans) = if dry_run {
        (0, 0, 0)
    } else {
        let result: Result<(usize, usize, usize), StorageError> = (|| {
            let (deleted_narinfos, deleted_nars) = apply_with_checkpoint(
                storage,
                &entries,
                &selected,
                permit.removal_context(),
                |_| Ok(()),
            )?;
            let deleted_orphans = apply_orphans(storage, &orphans, &selected_orphans)?;
            Ok((deleted_narinfos, deleted_nars, deleted_orphans))
        })();
        let deleted = result?;
        match &permit {
            CollectionPermit::Offline { .. } => {
                let remaining_entries = scan_entries(storage, trusted)?;
                let remaining_orphans = scan_orphans(storage, &remaining_entries)?;
                after_bytes = total_bytes(&remaining_entries) + orphan_bytes(&remaining_orphans);
            }
            CollectionPermit::Online { .. } => {}
        }
        deleted
    };
    let evicted_bytes = before_bytes.saturating_sub(after_bytes);

    Ok(CollectedPass {
        permit,
        report: GcReport {
            pending_expired,
            limit_reached,
            physical_space: PhysicalSpaceReport::default(),
            accounting_basis: AccountingBasis::Logical,
            dry_run,
            before_bytes,
            after_bytes,
            target_met: target_bytes.is_none_or(|target| after_bytes <= target),
            candidates: selected.len() + selected_orphans.len(),
            protected: protection.protected,
            eligible,
            evicted: selected.len() + selected_orphans.len(),
            shared,
            orphaned: orphans.len(),
            temporary,
            malformed: 0,
            missing_roots: protection.missing_roots,
            missing_references: protection.missing_references,
            protected_bytes,
            eligible_bytes: eligible_bytes_total,
            evicted_bytes,
            shared_bytes: shared_bytes_total,
            orphaned_bytes: orphan_bytes(&orphans),
            temporary_bytes,
            malformed_bytes: 0,
            deleted_narinfos,
            deleted_nars,
            deleted_orphans,
        },
    })
}

fn selected_index_mask(length: usize, selected: &[usize]) -> Vec<bool> {
    let mut mask = vec![false; length];
    selected.iter().for_each(|&index| mask[index] = true);
    mask
}

fn retiring_flat_objects(
    entries: &[Entry],
    selected: &[usize],
    orphans: &[Orphan],
    selected_orphans: &[usize],
) -> BTreeSet<ProtectedObject> {
    let mut retiring = retiring_publications(
        entries.iter().map(|entry| {
            (
                &entry.store,
                entry.store_path.as_str(),
                entry.references.as_slice(),
            )
        }),
        selected.iter().map(|&index| entries[index].store),
    );
    let selection = selected_index_mask(entries.len(), selected);
    let retained_payloads = entries
        .iter()
        .enumerate()
        .filter(|(index, _)| !selection[*index])
        .flat_map(|(_, entry)| entry_payload_names(entry))
        .collect::<BTreeSet<_>>();
    entries
        .iter()
        .enumerate()
        .filter(|(index, _)| selection[*index])
        .flat_map(|(_, entry)| entry_payload_names(entry))
        .chain(selected_orphans.iter().map(|&index| &orphans[index].name))
        .filter(|name| !retained_payloads.contains(name))
        .filter_map(|name| {
            name.to_str()
                .and_then(|name| NarFileName::parse(name).ok())
                .and_then(NarFileName::raw_hash)
        })
        .for_each(|hash| {
            retiring.insert(ProtectedObject::CanonicalNar(hash));
        });
    retiring
}

fn scan(storage: &Storage, trusted: &TrustedPublicKeys) -> Result<Vec<Entry>, StorageError> {
    scan_with_directory_names(storage, trusted, read_dir_names)
}

fn scan_with_directory_names(
    storage: &Storage,
    trusted: &TrustedPublicKeys,
    read_names: impl FnOnce(&File) -> io::Result<Vec<OsString>>,
) -> Result<Vec<Entry>, StorageError> {
    let mut entries = Vec::new();
    let root = storage.root_directory()?;
    let nar_directory = storage.nar_directory()?;
    for publication in scan_trusted_gc_publications(&root, trusted, read_names(&root)?) {
        let TrustedGcPublication {
            store,
            store_path,
            references,
            narinfo_name: name,
            narinfo_bytes,
            modified,
            representation,
        } = publication?;
        let name_str = name.to_string_lossy();
        let nar_name = OsString::from(representation.file_name().to_string());
        let nar_metadata = open_regular_at(&nar_directory, &nar_name)
            .and_then(|file| file.metadata())
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => invalid(format!("missing NAR for narinfo: {name_str}")),
                _ => error.into(),
            })?;
        if nar_metadata.len() != representation.encoded_size().get() {
            return Err(invalid(format!(
                "NAR size mismatch for narinfo: {name_str}"
            )));
        }

        let canonical_raw_name =
            OsString::from(super::NarFileName::raw(representation.identity().hash()).to_string());
        let (raw_nar_name, raw_nar_bytes) =
            match open_regular_at(&nar_directory, &canonical_raw_name) {
                Ok(file) => (canonical_raw_name, file.metadata()?.len()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    (nar_name.clone(), nar_metadata.len())
                }
                Err(error) => return Err(error.into()),
            };

        entries.push(Entry {
            last_use: modified,
            store,
            store_path,
            references,
            narinfo_name: name,
            nar_name,
            narinfo_bytes,
            nar_bytes: nar_metadata.len(),
            raw_nar_name,
            raw_nar_bytes,
            modified,
            protected: false,
        });
    }
    Ok(entries)
}

fn run_chunked<'storage>(
    options: GcOptions,
    storage: &Storage,
    chunk_store: &ChunkStore,
    trusted: &TrustedPublicKeys,
    target_bytes: Option<u64>,
    access: CollectionAccess<'storage>,
) -> Result<CollectedPass<'storage>, StorageError> {
    let mut entries = scan_chunked(storage, chunk_store, trusted)?;
    let access = access.refresh_read_protection()?;
    if options.retention.eviction_order == EvictionOrder::LastUse {
        update_chunked_last_use(storage, &mut entries);
    }
    entries.iter_mut().for_each(|entry| {
        entry.protected |= access.protects(ProtectedObject::Publication(entry.store))
            || access.protects(ProtectedObject::CanonicalNar(entry.raw_hash));
    });
    let protection = protect(&mut entries, &options.protected_roots, |entry| {
        ProtectionNode {
            store: &entry.store,
            store_path: &entry.store_path,
            references: &entry.references,
            protected: &mut entry.protected,
        }
    });
    let now = SystemTime::now();
    let orphans = scan_chunked_orphans(storage, chunk_store, &entries)?;
    let before_bytes = chunked_before_bytes(storage, chunk_store, &entries)?;
    let eligible_entries = entries
        .iter()
        .filter(|entry| is_chunked_eligible(entry, now, options.min_age))
        .count();
    let eligible_orphans = orphans
        .manifests
        .iter()
        .filter(|manifest| {
            age_reached(manifest.modified, now, options.min_age)
                && !access.protects(ProtectedObject::CanonicalNar(manifest.hash))
        })
        .count()
        + orphans
            .outputs
            .iter()
            .filter(|orphan| {
                age_reached(orphan.modified, now, options.min_age)
                    && !access.protects_nar_name(&orphan.name)
            })
            .count();
    let eligible = eligible_entries + eligible_orphans;
    let eligible_bytes = chunked_eligible_bytes(
        chunk_store,
        &entries,
        &orphans,
        now,
        options.min_age,
        &access,
    )?;
    let orphaned = orphans.manifests.len() + orphans.outputs.len();
    let orphaned_bytes = chunked_orphan_bytes(chunk_store, &entries, &orphans)?;
    let protected_bytes =
        chunked_bytes_for_entries(chunk_store, entries.iter().filter(|entry| entry.protected))?;
    let policy = RetentionPolicy::new(&options, before_bytes, target_bytes, now);
    let selected = select_chunked(
        &storage.root,
        chunk_store,
        &entries,
        &orphans,
        before_bytes,
        policy,
        &access,
    )?;
    let after_bytes = chunked_projected_bytes(chunk_store, &entries, &orphans, &selected)?;
    let evicted = selected.entries.len() + selected.manifests.len() + selected.outputs.len();
    let limit_reached = options
        .retention
        .max_deletions
        .is_some_and(|limit| evicted >= limit.get())
        && chunked_candidates(&entries, &orphans).any(|candidate| {
            !candidate.selected(&selected)
                && policy
                    .reason(
                        candidate.modified(&entries, &orphans),
                        candidate.protected(&entries, &orphans, &access),
                        after_bytes,
                    )
                    .is_some()
        });
    let pending_expired = chunked_candidates(&entries, &orphans)
        .filter(|candidate| {
            !candidate.selected(&selected)
                && policy.reason(
                    candidate.modified(&entries, &orphans),
                    candidate.protected(&entries, &orphans, &access),
                    0,
                ) == Some(CollectionReason::MaximumAge)
        })
        .count();
    let dry_run = options.mode == GcMode::DryRun;
    let live_manifests =
        retained_chunked_manifests(&entries, &orphans, &selected).collect::<BTreeSet<_>>();
    let action = match options.mode {
        GcMode::Apply => ChunkedCollectionAction::Apply(
            chunk_store
                .mark_retained_manifests(live_manifests.iter().copied())
                .map_err(chunk_store_error)?,
        ),
        GcMode::DryRun => ChunkedCollectionAction::Inspect,
    };
    let retiring = retiring_chunked_objects(&entries, &orphans, &selected, &live_manifests);
    let permit = access.authorize(options.mode, retiring)?;
    let (after_bytes, deleted) = match action {
        ChunkedCollectionAction::Inspect => (after_bytes, (0, 0, 0)),
        ChunkedCollectionAction::Apply(sweep) => {
            let deleted = apply_marked_chunked(
                storage,
                &entries,
                &orphans,
                &selected,
                sweep,
                permit.removal_context(),
            )?;
            let actual_after = match &permit {
                CollectionPermit::Offline { .. } => {
                    let remaining = scan_chunked(storage, chunk_store, trusted)?;
                    chunked_before_bytes(storage, chunk_store, &remaining)?
                }
                CollectionPermit::Online { .. } => after_bytes,
            };
            (actual_after, deleted)
        }
    };

    Ok(CollectedPass {
        permit,
        report: chunked_report(ChunkedGcReportInput {
            pending_expired,
            limit_reached,
            before_entries: &entries,
            before_bytes,
            after_bytes,
            target_bytes,
            dry_run,
            protection,
            protected_bytes,
            eligible,
            eligible_bytes,
            evicted,
            orphaned,
            orphaned_bytes,
            deleted,
        }),
    })
}

fn retiring_chunked_objects(
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
    selected: &ChunkedSelection,
    retained_manifests: &BTreeSet<NarHash>,
) -> BTreeSet<ProtectedObject> {
    let mut retiring = retiring_publications(
        entries.iter().map(|entry| {
            (
                &entry.store,
                entry.store_path.as_str(),
                entry.references.as_slice(),
            )
        }),
        selected.entries.iter().map(|&index| entries[index].store),
    );
    retiring.extend(
        entries
            .iter()
            .map(|entry| entry.raw_hash)
            .chain(orphans.manifests.iter().map(|manifest| manifest.hash))
            .filter(|hash| !retained_manifests.contains(hash))
            .map(ProtectedObject::CanonicalNar),
    );
    retiring
}

fn chunked_orphan_bytes(
    chunk_store: &ChunkStore,
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
) -> Result<u64, StorageError> {
    let retained_chunks = chunk_store
        .reachable_chunk_bytes(entries.iter().map(|entry| entry.raw_hash))
        .map_err(chunk_store_error)?;
    let physical_chunks = chunk_store
        .physical_bytes()
        .map_err(chunk_store_error)?
        .chunks;
    let orphan_files = orphans
        .manifests
        .iter()
        .map(|manifest| manifest.bytes)
        .chain(orphans.outputs.iter().map(|output| output.bytes))
        .try_fold(0_u64, checked_byte_sum("orphan byte count overflow"))?;
    physical_chunks
        .checked_sub(orphans.preserved_chunk_bytes)
        .and_then(|bytes| bytes.checked_sub(retained_chunks))
        .and_then(|bytes| bytes.checked_add(orphan_files))
        .ok_or_else(|| invalid("orphan byte count underflow or overflow"))
}

fn chunked_eligible_bytes(
    chunk_store: &ChunkStore,
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
    now: SystemTime,
    min_age: Duration,
    access: &CollectionAccess<'_>,
) -> Result<u64, StorageError> {
    let eligible_entries = entries
        .iter()
        .filter(|entry| is_chunked_eligible(entry, now, min_age))
        .collect::<Vec<_>>();
    let retained_manifests = entries
        .iter()
        .filter(|entry| !is_chunked_eligible(entry, now, min_age))
        .map(|entry| entry.raw_hash)
        .chain(
            orphans
                .manifests
                .iter()
                .filter(|manifest| {
                    !age_reached(manifest.modified, now, min_age)
                        || access.protects(ProtectedObject::CanonicalNar(manifest.hash))
                })
                .map(|manifest| manifest.hash),
        )
        .collect::<BTreeSet<_>>();
    let retained_chunks = chunk_store
        .reachable_chunk_bytes(retained_manifests.iter().copied())
        .map_err(chunk_store_error)?;
    let physical_chunks = chunk_store
        .physical_bytes()
        .map_err(chunk_store_error)?
        .chunks;
    let manifest_sizes = entries
        .iter()
        .map(|entry| (entry.raw_hash, entry.manifest_bytes))
        .chain(
            orphans
                .manifests
                .iter()
                .map(|manifest| (manifest.hash, manifest.bytes)),
        )
        .collect::<BTreeMap<_, _>>();
    let manifest_bytes = manifest_sizes
        .iter()
        .filter(|(hash, _)| !retained_manifests.contains(hash))
        .map(|(_, bytes)| *bytes)
        .try_fold(
            0_u64,
            checked_byte_sum("eligible manifest byte count overflow"),
        )?;
    let output_sizes = entries
        .iter()
        .filter_map(|entry| {
            entry
                .output_name
                .as_ref()
                .map(|name| (name.clone(), entry.output_bytes))
        })
        .chain(
            orphans
                .outputs
                .iter()
                .map(|output| (output.name.clone(), output.bytes)),
        )
        .collect::<BTreeMap<_, _>>();
    let retained_outputs = entries
        .iter()
        .filter(|entry| !is_chunked_eligible(entry, now, min_age))
        .filter_map(|entry| entry.output_name.clone())
        .chain(
            orphans
                .outputs
                .iter()
                .filter(|output| {
                    !age_reached(output.modified, now, min_age)
                        || access.protects_nar_name(&output.name)
                })
                .map(|output| output.name.clone()),
        )
        .collect::<BTreeSet<_>>();
    let output_bytes = output_sizes
        .iter()
        .filter(|(name, _)| !retained_outputs.contains(*name))
        .map(|(_, bytes)| *bytes)
        .try_fold(
            0_u64,
            checked_byte_sum("eligible output byte count overflow"),
        )?;
    let metadata_bytes = eligible_entries
        .iter()
        .map(|entry| entry.narinfo_bytes)
        .try_fold(
            0_u64,
            checked_byte_sum("eligible narinfo byte count overflow"),
        )?;
    physical_chunks
        .checked_sub(orphans.preserved_chunk_bytes)
        .and_then(|bytes| bytes.checked_sub(retained_chunks))
        .and_then(|bytes| bytes.checked_add(manifest_bytes))
        .and_then(|bytes| bytes.checked_add(output_bytes))
        .and_then(|bytes| bytes.checked_add(metadata_bytes))
        .ok_or_else(|| invalid("eligible byte count underflow or overflow"))
}

fn checked_byte_sum(message: &'static str) -> impl FnMut(u64, u64) -> Result<u64, StorageError> {
    move |total, bytes| total.checked_add(bytes).ok_or_else(|| invalid(message))
}

fn scan_chunked(
    storage: &Storage,
    chunk_store: &ChunkStore,
    trusted: &TrustedPublicKeys,
) -> Result<Vec<ChunkedEntry>, StorageError> {
    let root = storage.root_directory()?;
    let nar_directory = storage.nar_directory()?;
    let mut entries = Vec::new();
    for publication in scan_trusted_gc_publications(&root, trusted, read_dir_names(&root)?) {
        let TrustedGcPublication {
            store,
            store_path,
            references,
            narinfo_name: name,
            narinfo_bytes,
            modified,
            representation,
        } = publication?;
        let name_str = name.to_string_lossy();
        let raw_hash = representation.identity().hash();
        let manifest = chunk_store
            .validate_manifest(raw_hash)
            .map_err(chunk_store_error)?
            .ok_or_else(|| invalid(format!("missing chunk manifest for narinfo: {name_str}")))?;
        if manifest.identity() != representation.identity() {
            return Err(invalid(format!(
                "chunk manifest identity mismatch for narinfo: {name_str}"
            )));
        }
        let manifest_bytes = chunk_store
            .open_manifest(raw_hash)?
            .ok_or_else(|| invalid(format!("chunk manifest disappeared: {name_str}")))?
            .metadata()?
            .len();
        let (output_name, output_bytes) = match representation {
            NarRepresentation::Raw(_) => (None, 0),
            NarRepresentation::Compressed(_) => {
                let output_name = OsString::from(representation.file_name().to_string());
                let output = open_regular_at(&nar_directory, &output_name).map_err(|error| {
                    match error.kind() {
                        io::ErrorKind::NotFound => {
                            invalid(format!("missing compressed output: {name_str}"))
                        }
                        _ => error.into(),
                    }
                })?;
                let output_bytes = output.metadata()?.len();
                if output_bytes != representation.encoded_size().get() {
                    return Err(invalid(format!(
                        "compressed output size mismatch for narinfo: {name_str}"
                    )));
                }
                (Some(output_name), output_bytes)
            }
        };
        entries.push(ChunkedEntry {
            last_use: modified,
            store,
            store_path,
            references,
            narinfo_name: name,
            output_name,
            output_bytes,
            raw_hash,
            manifest_bytes,
            narinfo_bytes,
            modified,
            protected: false,
        });
    }
    Ok(entries)
}

fn scan_chunked_orphans(
    storage: &Storage,
    chunk_store: &ChunkStore,
    entries: &[ChunkedEntry],
) -> Result<ChunkedOrphans, StorageError> {
    let live_manifests = entries
        .iter()
        .map(|entry| entry.raw_hash)
        .collect::<BTreeSet<_>>();
    let manifests = chunk_store
        .manifest_files()?
        .into_iter()
        .filter(|manifest| !live_manifests.contains(&manifest.hash))
        .collect();
    let live_outputs = entries
        .iter()
        .filter_map(|entry| entry.output_name.as_ref())
        .collect::<BTreeSet<_>>();
    let nar_directory = storage.nar_directory()?;
    let output_names = read_dir_names(&nar_directory)?;
    let unknown_output_bytes = output_names
        .iter()
        .filter(|name| {
            !name
                .to_str()
                .is_some_and(|name| NarFileName::parse(name).is_ok())
        })
        .filter_map(
            |name| match super::entry_is_regular_at(&nar_directory, name) {
                Ok(true) => Some(
                    open_regular_at(&nar_directory, name)
                        .and_then(|file| file.metadata())
                        .map(|metadata| metadata.len()),
                ),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            },
        )
        .try_fold(0_u64, |total, bytes| {
            total
                .checked_add(bytes?)
                .ok_or_else(|| io::Error::other("output byte count overflow"))
        })?;
    let preserved = chunk_store.preserved_bytes().map_err(chunk_store_error)?;
    let preserved_bytes = preserved
        .chunks
        .checked_add(preserved.manifests)
        .and_then(|bytes| bytes.checked_add(unknown_output_bytes))
        .ok_or_else(|| invalid("preserved byte count overflow"))?;
    let outputs = output_names
        .into_iter()
        .filter(|name| {
            name.to_str()
                .is_some_and(|name| NarFileName::parse(name).is_ok())
                && !live_outputs.contains(name)
        })
        .map(|name| {
            if !super::entry_is_regular_at(&nar_directory, &name)? {
                return Ok(None);
            }
            let metadata = open_regular_at(&nar_directory, &name)?.metadata()?;
            Ok(Some(Orphan {
                name,
                bytes: metadata.len(),
                modified: metadata.modified()?,
            }))
        })
        .filter_map(Result::transpose)
        .collect::<Result<Vec<_>, io::Error>>()?;
    Ok(ChunkedOrphans {
        manifests,
        outputs,
        preserved_bytes,
        preserved_chunk_bytes: preserved.chunks,
    })
}

fn age_reached(modified: SystemTime, now: SystemTime, age: Duration) -> bool {
    now.duration_since(modified).unwrap_or_default() >= age
}

fn chunk_store_error(error: impl std::error::Error + Send + Sync + 'static) -> StorageError {
    StorageError::Io(io::Error::other(error))
}

fn is_chunked_eligible(entry: &ChunkedEntry, now: SystemTime, min_age: Duration) -> bool {
    !entry.protected && now.duration_since(entry.modified).unwrap_or_default() >= min_age
}

fn chunked_projected_bytes(
    chunk_store: &ChunkStore,
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
    selected: &ChunkedSelection,
) -> Result<u64, StorageError> {
    let mut manifests = BTreeMap::new();
    let mut outputs = BTreeMap::new();
    let narinfo_bytes = entries
        .iter()
        .enumerate()
        .filter(|(index, _)| !selected.entries.contains(index))
        .map(|(_, entry)| entry.narinfo_bytes)
        .try_fold(0_u64, checked_byte_sum("narinfo byte count overflow"))?;
    entries
        .iter()
        .enumerate()
        .filter(|(index, _)| !selected.entries.contains(index))
        .for_each(|(_, entry)| {
            manifests
                .entry(entry.raw_hash)
                .or_insert(entry.manifest_bytes);
            if let Some(name) = &entry.output_name {
                outputs.entry(name.clone()).or_insert(entry.output_bytes);
            }
        });
    orphans
        .manifests
        .iter()
        .enumerate()
        .filter(|(index, _)| !selected.manifests.contains(index))
        .for_each(|(_, manifest)| {
            manifests.entry(manifest.hash).or_insert(manifest.bytes);
        });
    orphans
        .outputs
        .iter()
        .enumerate()
        .filter(|(index, _)| !selected.outputs.contains(index))
        .for_each(|(_, output)| {
            outputs.entry(output.name.clone()).or_insert(output.bytes);
        });

    let chunk_bytes = chunk_store
        .reachable_chunk_bytes(manifests.keys().copied())
        .map_err(chunk_store_error)?;
    chunk_bytes
        .checked_add(orphans.preserved_bytes)
        .and_then(|bytes| bytes.checked_add(manifests.values().copied().sum()))
        .and_then(|bytes| bytes.checked_add(outputs.values().copied().sum::<u64>()))
        .and_then(|bytes| bytes.checked_add(narinfo_bytes))
        .ok_or_else(|| invalid("chunked byte count overflow"))
}

fn chunked_bytes_for_entries<'a>(
    chunk_store: &ChunkStore,
    entries: impl IntoIterator<Item = &'a ChunkedEntry>,
) -> Result<u64, StorageError> {
    let mut manifests = BTreeMap::new();
    let mut outputs = BTreeMap::new();
    let mut narinfo_bytes = 0_u64;
    for entry in entries {
        manifests
            .entry(entry.raw_hash)
            .or_insert(entry.manifest_bytes);
        if let Some(name) = &entry.output_name {
            outputs.entry(name.clone()).or_insert(entry.output_bytes);
        }
        narinfo_bytes = narinfo_bytes
            .checked_add(entry.narinfo_bytes)
            .ok_or_else(|| invalid("narinfo byte count overflow"))?;
    }
    let chunk_bytes = chunk_store
        .reachable_chunk_bytes(manifests.keys().copied())
        .map_err(chunk_store_error)?;
    chunk_bytes
        .checked_add(manifests.values().sum())
        .and_then(|bytes| bytes.checked_add(outputs.values().sum::<u64>()))
        .and_then(|bytes| bytes.checked_add(narinfo_bytes))
        .ok_or_else(|| invalid("chunked byte count overflow"))
}

fn chunked_before_bytes(
    storage: &Storage,
    chunk_store: &ChunkStore,
    entries: &[ChunkedEntry],
) -> Result<u64, StorageError> {
    let physical = chunk_store.physical_bytes().map_err(chunk_store_error)?;
    let nar_directory = storage.nar_directory()?;
    let output_bytes =
        read_dir_names(&nar_directory)?
            .into_iter()
            .try_fold(0_u64, |total, name| {
                if !super::entry_is_regular_at(&nar_directory, &name)? {
                    return Ok(total);
                }
                total
                    .checked_add(open_regular_at(&nar_directory, &name)?.metadata()?.len())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "output byte count overflow")
                    })
            })?;
    let metadata_bytes = entries.iter().try_fold(0_u64, |total, entry| {
        total.checked_add(entry.narinfo_bytes).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "narinfo byte count overflow")
        })
    })?;
    physical
        .chunks
        .checked_add(physical.manifests)
        .and_then(|bytes| bytes.checked_add(output_bytes))
        .and_then(|bytes| bytes.checked_add(metadata_bytes))
        .ok_or_else(|| invalid("chunked byte count overflow"))
}

fn select_chunked(
    root: &File,
    chunk_store: &ChunkStore,
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
    current_bytes: u64,
    policy: RetentionPolicy,
    access: &CollectionAccess<'_>,
) -> Result<ChunkedSelection, StorageError> {
    let mut order = chunked_candidates(entries, orphans)
        .filter(|candidate| {
            policy
                .reason(
                    candidate.modified(entries, orphans),
                    candidate.protected(entries, orphans, access),
                    current_bytes,
                )
                .is_some()
        })
        .collect::<Vec<_>>();
    match policy.budget.eviction_order {
        EvictionOrder::Publication => order.sort_unstable_by(|left, right| {
            left.modified(entries, orphans)
                .cmp(&right.modified(entries, orphans))
                .then_with(|| {
                    left.name(entries, orphans)
                        .cmp(right.name(entries, orphans))
                })
        }),
        EvictionOrder::LastUse => order.sort_by_cached_key(|candidate| {
            (
                policy.eviction_key(candidate.modified(entries, orphans), || {
                    candidate.eviction_time(root, entries, orphans)
                }),
                candidate.name(entries, orphans),
            )
        }),
    }
    let (maximum_age, pressure_candidates): (Vec<_>, Vec<_>) =
        order.into_iter().partition(|candidate| {
            policy.reason(
                candidate.modified(entries, orphans),
                candidate.protected(entries, orphans, access),
                current_bytes,
            ) == Some(CollectionReason::MaximumAge)
        });
    let mut selected = ChunkedSelection::default();
    maximum_age
        .into_iter()
        .take(policy.budget.remaining_deletions(0))
        .for_each(|candidate| selected.include(candidate));
    let age_selected = selected.entries.len() + selected.manifests.len() + selected.outputs.len();
    for candidate in pressure_candidates
        .into_iter()
        .take(policy.budget.remaining_deletions(age_selected))
    {
        let remaining = chunked_projected_bytes(chunk_store, entries, orphans, &selected)?;
        if policy
            .reason(
                candidate.modified(entries, orphans),
                candidate.protected(entries, orphans, access),
                remaining,
            )
            .is_some()
        {
            selected.include(candidate);
        }
    }
    Ok(selected)
}

fn chunked_candidates(
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
) -> impl Iterator<Item = ChunkedCandidate> {
    (0..entries.len())
        .map(ChunkedCandidate::Entry)
        .chain((0..orphans.manifests.len()).map(ChunkedCandidate::Manifest))
        .chain((0..orphans.outputs.len()).map(ChunkedCandidate::Output))
}

impl ChunkedCandidate {
    fn selected(self, selection: &ChunkedSelection) -> bool {
        match self {
            Self::Entry(index) => selection.entries.contains(&index),
            Self::Manifest(index) => selection.manifests.contains(&index),
            Self::Output(index) => selection.outputs.contains(&index),
        }
    }
    fn eviction_time(
        self,
        root: &File,
        entries: &[ChunkedEntry],
        orphans: &ChunkedOrphans,
    ) -> SystemTime {
        match self {
            Self::Entry(index) => entries[index].last_use,
            Self::Manifest(index) => payload_last_use_or_publication_time(
                root,
                Some(super::access::AccessKey::Payload(NarFileName::raw(
                    orphans.manifests[index].hash,
                ))),
                orphans.manifests[index].modified,
            ),
            Self::Output(index) => payload_last_use_or_publication_time(
                root,
                payload_access_key(&orphans.outputs[index].name),
                orphans.outputs[index].modified,
            ),
        }
    }
    fn modified(self, entries: &[ChunkedEntry], orphans: &ChunkedOrphans) -> SystemTime {
        match self {
            Self::Entry(index) => entries[index].modified,
            Self::Manifest(index) => orphans.manifests[index].modified,
            Self::Output(index) => orphans.outputs[index].modified,
        }
    }

    fn protected(
        self,
        entries: &[ChunkedEntry],
        orphans: &ChunkedOrphans,
        access: &CollectionAccess<'_>,
    ) -> bool {
        match self {
            Self::Entry(index) => entries[index].protected,
            Self::Manifest(index) => {
                access.protects(ProtectedObject::CanonicalNar(orphans.manifests[index].hash))
            }
            Self::Output(index) => access.protects_nar_name(&orphans.outputs[index].name),
        }
    }

    fn name<'a>(self, entries: &'a [ChunkedEntry], orphans: &'a ChunkedOrphans) -> &'a OsStr {
        match self {
            Self::Entry(index) => &entries[index].narinfo_name,
            Self::Manifest(index) => &orphans.manifests[index].name,
            Self::Output(index) => &orphans.outputs[index].name,
        }
    }
}

fn retiring_publications<'a>(
    nodes: impl Iterator<Item = (&'a StoreHash, &'a str, &'a [String])>,
    selected: impl Iterator<Item = StoreHash>,
) -> BTreeSet<ProtectedObject> {
    let nodes = nodes.collect::<Vec<_>>();
    let aliases = nodes
        .iter()
        .flat_map(|(store, path, _)| [(*path, **store), (store.as_str(), **store)])
        .collect::<BTreeMap<_, _>>();
    let mut dependents = BTreeMap::<StoreHash, Vec<StoreHash>>::new();
    nodes.iter().for_each(|(store, _, references)| {
        references
            .iter()
            .filter_map(|reference| aliases.get(reference.as_str()))
            .for_each(|reference| {
                dependents.entry(*reference).or_default().push(**store);
            });
    });
    let mut pending = selected.collect::<Vec<_>>();
    let mut retiring = BTreeSet::new();
    std::iter::from_fn(|| {
        let store = pending.pop()?;
        if retiring.insert(ProtectedObject::Publication(store)) {
            pending.extend(dependents.get(&store).into_iter().flatten().copied());
        }
        Some(())
    })
    .for_each(drop);
    retiring
}

fn retained_chunked_manifests<'a>(
    entries: &'a [ChunkedEntry],
    orphans: &'a ChunkedOrphans,
    selected: &ChunkedSelection,
) -> impl Iterator<Item = NarHash> + 'a {
    let entries_selected = selected_index_mask(entries.len(), &selected.entries);
    let manifests_selected = selected_index_mask(orphans.manifests.len(), &selected.manifests);
    entries
        .iter()
        .enumerate()
        .filter(move |(index, _)| !entries_selected[*index])
        .map(|(_, entry)| entry.raw_hash)
        .chain(
            orphans
                .manifests
                .iter()
                .enumerate()
                .filter(move |(index, _)| !manifests_selected[*index])
                .map(|(_, manifest)| manifest.hash),
        )
}

#[cfg(all(test, not(target_os = "macos")))]
fn apply_chunked(
    storage: &Storage,
    chunk_store: &ChunkStore,
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
    selected: &ChunkedSelection,
) -> Result<(usize, usize, usize), StorageError> {
    let sweep = chunk_store
        .mark_retained_manifests(retained_chunked_manifests(entries, orphans, selected))
        .map_err(chunk_store_error)?;
    apply_marked_chunked(
        storage,
        entries,
        orphans,
        selected,
        sweep,
        AdvertisementRemovalContext::Standalone,
    )
}

fn apply_marked_chunked(
    storage: &Storage,
    entries: &[ChunkedEntry],
    orphans: &ChunkedOrphans,
    selected: &ChunkedSelection,
    sweep: MarkedChunkSweep<'_>,
    removal: AdvertisementRemovalContext<'_>,
) -> Result<(usize, usize, usize), StorageError> {
    storage.recovery.require()?;
    let root = storage.root_directory()?;
    let nar_directory = storage.nar_directory()?;
    for &index in &selected.entries {
        storage.remove_narinfo_with_retention_and_unlink(
            &entries[index].store,
            removal,
            unlink_at,
        )?;
    }
    if !selected.entries.is_empty() {
        root.sync_all()?;
    }
    selected.entries.iter().for_each(|&index| {
        super::access::forget(
            &root,
            super::access::AccessKey::Publication(entries[index].store),
        );
    });
    let selected_outputs = selected
        .entries
        .iter()
        .filter_map(|&index| entries[index].output_name.as_ref())
        .cloned()
        .chain(
            selected
                .outputs
                .iter()
                .map(|&index| orphans.outputs[index].name.clone()),
        )
        .collect::<BTreeSet<_>>();
    let live_outputs = entries
        .iter()
        .enumerate()
        .filter(|(index, _)| !selected.entries.contains(index))
        .filter_map(|(_, entry)| entry.output_name.clone())
        .chain(
            orphans
                .outputs
                .iter()
                .enumerate()
                .filter(|(index, _)| !selected.outputs.contains(index))
                .map(|(_, orphan)| orphan.name.clone()),
        )
        .collect::<BTreeSet<_>>();
    let mut deleted_outputs = 0;
    for name in &selected_outputs {
        if live_outputs.contains(name) {
            continue;
        }
        match unlink_at(&nar_directory, name) {
            Ok(()) => deleted_outputs += 1,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    if deleted_outputs > 0 {
        nar_directory.sync_all()?;
    }
    selected_outputs
        .iter()
        .filter(|name| !live_outputs.contains(*name))
        .filter_map(|name| payload_access_key(name))
        .for_each(|key| super::access::forget(&root, key));
    let sweep = sweep.sweep().map_err(chunk_store_error)?;
    let retained = retained_chunked_manifests(entries, orphans, selected).collect::<BTreeSet<_>>();
    entries
        .iter()
        .map(|entry| entry.raw_hash)
        .chain(orphans.manifests.iter().map(|manifest| manifest.hash))
        .filter(|hash| !retained.contains(hash))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .for_each(|hash| {
            super::access::forget(
                &root,
                super::access::AccessKey::Payload(NarFileName::raw(hash)),
            )
        });
    Ok((
        selected.entries.len(),
        sweep.deleted_manifests,
        deleted_outputs,
    ))
}

fn chunked_report(input: ChunkedGcReportInput<'_>) -> GcReport {
    let shared = input
        .before_entries
        .iter()
        .fold(BTreeMap::<NarHash, usize>::new(), |mut counts, entry| {
            *counts.entry(entry.raw_hash).or_default() += 1;
            counts
        })
        .values()
        .filter(|&&count| count > 1)
        .count();
    let shared_bytes = input
        .before_entries
        .iter()
        .fold(
            BTreeMap::<NarHash, (usize, u64)>::new(),
            |mut counts, entry| {
                let item = counts
                    .entry(entry.raw_hash)
                    .or_insert((0, entry.manifest_bytes));
                item.0 += 1;
                item.1 = entry.manifest_bytes;
                counts
            },
        )
        .into_values()
        .filter_map(|(count, bytes)| (count > 1).then_some(bytes))
        .sum();
    let deleted_narinfos = input.deleted.0;
    let deleted_nars = input.deleted.1;
    let deleted_orphans = input.deleted.2;
    GcReport {
        pending_expired: input.pending_expired,
        limit_reached: input.limit_reached,
        physical_space: PhysicalSpaceReport::default(),
        accounting_basis: AccountingBasis::Logical,
        dry_run: input.dry_run,
        before_bytes: input.before_bytes,
        after_bytes: input.after_bytes,
        target_met: input
            .target_bytes
            .is_none_or(|target| input.after_bytes <= target),
        candidates: input.evicted,
        protected: input.protection.protected,
        eligible: input.eligible,
        evicted: input.evicted,
        shared,
        orphaned: input.orphaned,
        temporary: 0,
        malformed: 0,
        missing_roots: input.protection.missing_roots,
        missing_references: input.protection.missing_references,
        protected_bytes: input.protected_bytes,
        eligible_bytes: input.eligible_bytes,
        evicted_bytes: input.before_bytes.saturating_sub(input.after_bytes),
        shared_bytes,
        orphaned_bytes: input.orphaned_bytes,
        temporary_bytes: 0,
        malformed_bytes: 0,
        deleted_narinfos,
        deleted_nars,
        deleted_orphans,
    }
}

fn scan_orphans(storage: &Storage, entries: &[Entry]) -> Result<Vec<Orphan>, StorageError> {
    let referenced = entries
        .iter()
        .flat_map(|entry| {
            [entry.nar_name.clone(), entry.raw_nar_name.clone()]
                .into_iter()
                .map(|name| (name, ()))
        })
        .collect::<BTreeMap<_, _>>();
    let nar_directory = storage.nar_directory()?;
    let mut orphans = Vec::new();
    for name in read_dir_names(&nar_directory)? {
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(_nar_name) = NarFileName::parse(name_str) else {
            continue;
        };
        if !super::entry_is_regular_at(&nar_directory, &name)? {
            continue;
        }
        if referenced.contains_key(OsStr::new(name_str)) {
            continue;
        }
        let metadata = open_regular_at(&nar_directory, &name)?.metadata()?;
        orphans.push(Orphan {
            name,
            bytes: metadata.len(),
            modified: metadata.modified()?,
        });
    }
    Ok(orphans)
}

fn orphan_bytes(orphans: &[Orphan]) -> u64 {
    orphans.iter().map(|orphan| orphan.bytes).sum()
}

fn eligible_count(
    entries: &[Entry],
    orphans: &[Orphan],
    now: SystemTime,
    min_age: Duration,
    access: &CollectionAccess<'_>,
) -> usize {
    entries
        .iter()
        .filter(|entry| {
            !entry.protected && now.duration_since(entry.modified).unwrap_or_default() >= min_age
        })
        .count()
        + orphans
            .iter()
            .filter(|orphan| {
                now.duration_since(orphan.modified).unwrap_or_default() >= min_age
                    && !access.protects_nar_name(&orphan.name)
            })
            .count()
}

fn shared_count(entries: &[Entry]) -> usize {
    reference_counts(entries)
        .values()
        .filter(|&&count| count > 1)
        .count()
}

fn temporary_inventory(storage: &Storage) -> Result<(usize, u64), StorageError> {
    let directories = [
        storage.temp_directory()?,
        storage.nar_temp_directory()?,
        storage.realisations_temp_directory()?,
    ];
    let mut count = 0;
    let mut bytes = 0;
    for directory in directories {
        let (directory_count, directory_bytes) = temporary_inventory_directory(&directory)?;
        count += directory_count;
        bytes += directory_bytes;
    }
    Ok((count, bytes))
}

fn temporary_inventory_directory(directory: &File) -> Result<(usize, u64), StorageError> {
    let mut count = 0;
    let mut bytes = 0;
    for name in read_dir_names(directory)? {
        if super::entry_is_regular_at(directory, &name)? {
            let metadata = super::open_regular_at(directory, &name)?.metadata()?;
            bytes += metadata.len();
            count += 1;
        }
    }
    Ok((count, bytes))
}

fn category_bytes(entries: &[Entry], include: impl Fn(&Entry) -> bool) -> u64 {
    let mut total = 0;
    let mut nars = BTreeMap::new();
    for entry in entries.iter().filter(|entry| include(entry)) {
        total += entry.narinfo_bytes;
        record_entry_payload_sizes(entry, &mut nars);
    }
    total + nars.values().copied().sum::<u64>()
}

fn shared_bytes(entries: &[Entry]) -> u64 {
    let counts = reference_counts(entries);
    let sizes = payload_sizes(entries);
    counts
        .into_iter()
        .filter_map(|(nar, count)| (count > 1).then(|| sizes[&nar]))
        .sum()
}

fn eligible_bytes(
    entries: &[Entry],
    orphans: &[Orphan],
    now: SystemTime,
    min_age: Duration,
    access: &CollectionAccess<'_>,
) -> u64 {
    category_bytes(entries, |entry| {
        !entry.protected && now.duration_since(entry.modified).unwrap_or_default() >= min_age
    }) + orphans
        .iter()
        .filter(|orphan| {
            now.duration_since(orphan.modified).unwrap_or_default() >= min_age
                && !access.protects_nar_name(&orphan.name)
        })
        .map(|orphan| orphan.bytes)
        .sum::<u64>()
}

struct ProtectionNode<'a> {
    store: &'a StoreHash,
    store_path: &'a str,
    references: &'a [String],
    protected: &'a mut bool,
}

fn protect<E>(
    entries: &mut [E],
    roots: &ProtectedRoots,
    project: impl for<'a> Fn(&'a mut E) -> ProtectionNode<'a>,
) -> ProtectionReport {
    let roots = roots.values();
    let mut pending = roots.iter().cloned().collect::<Vec<_>>();
    let mut missing_roots = BTreeSet::new();
    let mut missing_references = BTreeSet::new();
    let mut index = BTreeMap::new();
    let mut visited = BTreeSet::new();
    entries
        .iter_mut()
        .enumerate()
        .for_each(|(position, entry)| {
            let node = project(entry);
            if *node.protected {
                pending.push(node.store_path.to_owned());
            }
            // Preserve the first-match policy if multiple publications share a key.
            index.entry(node.store_path.to_owned()).or_insert(position);
            index
                .entry(node.store.as_str().to_owned())
                .or_insert(position);
        });
    std::iter::from_fn(|| {
        let root = pending.pop()?;
        match index.get(&root) {
            Some(&position) => {
                if visited.insert(position) {
                    let entry = project(&mut entries[position]);
                    *entry.protected = true;
                    pending.extend(entry.references.iter().cloned());
                }
            }
            None => {
                let missing = if roots.contains(&root) {
                    &mut missing_roots
                } else {
                    &mut missing_references
                };
                missing.insert(root);
            }
        }
        Some(())
    })
    .for_each(drop);

    ProtectionReport {
        protected: entries
            .iter_mut()
            .map(project)
            .filter(|entry| *entry.protected)
            .count(),
        missing_roots: missing_roots.len(),
        missing_references: missing_references.len(),
    }
}

fn total_bytes(entries: &[Entry]) -> u64 {
    let mut total = entries.iter().map(|entry| entry.narinfo_bytes).sum();
    total += payload_sizes(entries).values().copied().sum::<u64>();
    total
}

fn entry_payload_names(entry: &Entry) -> impl Iterator<Item = &OsString> {
    std::iter::once(&entry.nar_name)
        .chain((entry.raw_nar_name != entry.nar_name).then_some(&entry.raw_nar_name))
}

fn record_entry_payload_sizes(entry: &Entry, sizes: &mut BTreeMap<OsString, u64>) {
    sizes
        .entry(entry.nar_name.clone())
        .or_insert(entry.nar_bytes);
    if entry.raw_nar_name != entry.nar_name {
        sizes
            .entry(entry.raw_nar_name.clone())
            .or_insert(entry.raw_nar_bytes);
    }
}

fn payload_sizes(entries: &[Entry]) -> BTreeMap<OsString, u64> {
    let mut sizes = BTreeMap::new();
    entries
        .iter()
        .for_each(|entry| record_entry_payload_sizes(entry, &mut sizes));
    sizes
}

fn reference_counts(entries: &[Entry]) -> BTreeMap<OsString, u64> {
    let mut references = BTreeMap::new();
    for entry in entries {
        for name in entry_payload_names(entry) {
            *references.entry(name.clone()).or_insert(0_u64) += 1;
        }
    }
    references
}

fn flat_retention_has_remaining_candidates(
    entries: &[Entry],
    selected: &[usize],
    orphans: &[Orphan],
    selected_orphans: &[usize],
    remaining: u64,
    policy: RetentionPolicy,
    access: &CollectionAccess<'_>,
) -> bool {
    entries.iter().enumerate().any(|(index, entry)| {
        !selected.contains(&index)
            && policy
                .reason(entry.modified, entry.protected, remaining)
                .is_some()
    }) || orphans.iter().enumerate().any(|(index, orphan)| {
        !selected_orphans.contains(&index)
            && policy
                .reason(
                    orphan.modified,
                    access.protects_nar_name(&orphan.name),
                    remaining,
                )
                .is_some()
    })
}

fn payload_access_key(name: &OsStr) -> Option<super::access::AccessKey> {
    name.to_str()
        .and_then(|name| NarFileName::parse(name).ok())
        .map(super::access::AccessKey::Payload)
}

fn payload_last_use_or_publication_time(
    root: &File,
    key: Option<super::access::AccessKey>,
    modified: SystemTime,
) -> SystemTime {
    super::access::last_use(root, key)
        .unwrap_or(modified)
        .max(modified)
}

fn update_flat_last_use(storage: &Storage, entries: &mut [Entry]) {
    entries.iter_mut().for_each(|entry| {
        let keys = std::iter::once(super::access::AccessKey::Publication(entry.store))
            .chain(entry_payload_names(entry).filter_map(|name| payload_access_key(name)));
        entry.last_use = super::access::last_use(&storage.root, keys)
            .unwrap_or(entry.modified)
            .max(entry.modified);
    })
}

fn update_chunked_last_use(storage: &Storage, entries: &mut [ChunkedEntry]) {
    entries.iter_mut().for_each(|entry| {
        let keys = [
            super::access::AccessKey::Publication(entry.store),
            super::access::AccessKey::Payload(NarFileName::raw(entry.raw_hash)),
        ]
        .into_iter()
        .chain(
            entry
                .output_name
                .iter()
                .filter_map(|name| payload_access_key(name)),
        );
        entry.last_use = super::access::last_use(&storage.root, keys)
            .unwrap_or(entry.modified)
            .max(entry.modified);
    })
}

#[derive(Clone, Copy)]
enum FlatCandidate {
    Publication(usize),
    Orphan(usize),
}

#[derive(Default)]
struct FlatSelection {
    publications: Vec<usize>,
    orphans: Vec<usize>,
}

impl FlatCandidate {
    fn modified(self, entries: &[Entry], orphans: &[Orphan]) -> SystemTime {
        match self {
            Self::Publication(index) => entries[index].modified,
            Self::Orphan(index) => orphans[index].modified,
        }
    }

    fn name<'a>(self, entries: &'a [Entry], orphans: &'a [Orphan]) -> &'a OsStr {
        match self {
            Self::Publication(index) => &entries[index].narinfo_name,
            Self::Orphan(index) => &orphans[index].name,
        }
    }

    fn protected(
        self,
        entries: &[Entry],
        orphans: &[Orphan],
        protects_orphan: impl Fn(&Orphan) -> bool,
    ) -> bool {
        match self {
            Self::Publication(index) => entries[index].protected,
            Self::Orphan(index) => protects_orphan(&orphans[index]),
        }
    }
}

fn select_flat_candidates(
    entries: &[Entry],
    orphans: &[Orphan],
    current_bytes: u64,
    policy: RetentionPolicy,
    protects_orphan: impl Fn(&Orphan) -> bool,
    orphan_last_use: impl Fn(&Orphan) -> SystemTime,
) -> FlatSelection {
    let mut references = reference_counts(entries);
    let sizes = payload_sizes(entries);
    let mut order = (0..entries.len())
        .map(FlatCandidate::Publication)
        .chain((0..orphans.len()).map(FlatCandidate::Orphan))
        .filter(|candidate| {
            policy
                .reason(
                    candidate.modified(entries, orphans),
                    candidate.protected(entries, orphans, &protects_orphan),
                    current_bytes,
                )
                .is_some()
        })
        .collect::<Vec<_>>();
    match policy.budget.eviction_order {
        EvictionOrder::Publication => order.sort_unstable_by_key(|candidate| {
            (
                policy.eviction_key(candidate.modified(entries, orphans), || {
                    candidate.modified(entries, orphans)
                }),
                candidate.name(entries, orphans),
            )
        }),
        EvictionOrder::LastUse => order.sort_by_cached_key(|candidate| {
            (
                policy.eviction_key(candidate.modified(entries, orphans), || match *candidate {
                    FlatCandidate::Publication(index) => entries[index].last_use,
                    FlatCandidate::Orphan(index) => orphan_last_use(&orphans[index]),
                }),
                candidate.name(entries, orphans),
            )
        }),
    }

    let mut remaining = current_bytes;
    order
        .into_iter()
        .filter_map(|candidate| {
            policy.reason(candidate.modified(entries, orphans), false, remaining)?;
            let removed = match candidate {
                FlatCandidate::Publication(index) => {
                    remove_publication_bytes(&entries[index], &mut references, &sizes)
                }
                FlatCandidate::Orphan(index) => orphans[index].bytes,
            };
            remaining = remaining.saturating_sub(removed);
            Some(candidate)
        })
        .take(policy.budget.remaining_deletions(0))
        .fold(FlatSelection::default(), |mut selected, candidate| {
            match candidate {
                FlatCandidate::Publication(index) => selected.publications.push(index),
                FlatCandidate::Orphan(index) => selected.orphans.push(index),
            }
            selected
        })
}

fn remove_publication_bytes(
    entry: &Entry,
    references: &mut BTreeMap<OsString, u64>,
    sizes: &BTreeMap<OsString, u64>,
) -> u64 {
    entry_payload_names(entry).fold(entry.narinfo_bytes, |bytes, name| {
        let count = references
            .get_mut(name)
            .expect("scanned payload reference count");
        *count -= 1;
        bytes.saturating_add(match *count {
            0 => sizes[name],
            _ => 0,
        })
    })
}

fn logical_after_bytes(
    entries: &[Entry],
    selected_entries: &[usize],
    orphans: &[Orphan],
    selected_orphans: &[usize],
) -> u64 {
    let selected_orphan_bytes = selected_orphans
        .iter()
        .map(|&index| orphans[index].bytes)
        .sum::<u64>();
    projected_published_bytes(entries, selected_entries)
        .saturating_add(orphan_bytes(orphans))
        .saturating_sub(selected_orphan_bytes)
}

fn projected_published_bytes(entries: &[Entry], selected: &[usize]) -> u64 {
    let mut total = total_bytes(entries);
    let mut references = reference_counts(entries);
    let sizes = payload_sizes(entries);
    for &index in selected {
        total = total.saturating_sub(remove_publication_bytes(
            &entries[index],
            &mut references,
            &sizes,
        ));
    }
    total
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FailurePoint {
    BeforeNarinfoDelete,
    AfterNarinfoDeleteBeforeSync,
    AfterNarinfoSyncBeforeNarDelete,
    AfterNarDeleteBeforeSync,
    DuringOrphanCleanup,
}

fn fail_if(failure: Option<FailurePoint>, point: FailurePoint) -> Result<(), StorageError> {
    if failure == Some(point) {
        Err(invalid(format!("injected GC failure at {point:?}")))
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn apply(
    storage: &Storage,
    entries: &[Entry],
    selected: &[usize],
) -> Result<(usize, usize), StorageError> {
    apply_with_failure(storage, entries, selected, None)
}

#[cfg(test)]
fn apply_with_failure(
    storage: &Storage,
    entries: &[Entry],
    selected: &[usize],
    failure: Option<FailurePoint>,
) -> Result<(usize, usize), StorageError> {
    apply_with_checkpoint(
        storage,
        entries,
        selected,
        AdvertisementRemovalContext::Standalone,
        |boundary| fail_if(failure, boundary),
    )
}

fn apply_with_checkpoint(
    storage: &Storage,
    entries: &[Entry],
    selected: &[usize],
    removal: AdvertisementRemovalContext<'_>,
    mut checkpoint: impl FnMut(FailurePoint) -> Result<(), StorageError>,
) -> Result<(usize, usize), StorageError> {
    storage.recovery.require()?;
    let root = storage.root_directory()?;
    let nar_directory = storage.nar_directory()?;
    let mut references = reference_counts(entries);
    let mut deleted_nars = 0;
    for &index in selected {
        let entry = &entries[index];
        checkpoint(FailurePoint::BeforeNarinfoDelete)?;
        storage.remove_narinfo_with_retention_and_unlink(&entry.store, removal, unlink_at)?;
        checkpoint(FailurePoint::AfterNarinfoDeleteBeforeSync)?;
        root.sync_all()?;
        super::access::forget(&root, super::access::AccessKey::Publication(entry.store));
        checkpoint(FailurePoint::AfterNarinfoSyncBeforeNarDelete)?;
        let mut deleted_payload = false;
        let mut deleted_raw_nar = false;
        for name in entry_payload_names(entry) {
            let count = references
                .get_mut(name)
                .expect("scanned payload reference count");
            *count -= 1;
            if *count != 0 {
                continue;
            }
            unlink_at(&nar_directory, name)?;
            deleted_payload = true;
            deleted_raw_nar |= *name == entry.raw_nar_name;
            checkpoint(FailurePoint::AfterNarDeleteBeforeSync)?;
        }
        if deleted_payload {
            nar_directory.sync_all()?;
            entry_payload_names(entry)
                .filter(|name| references[*name] == 0)
                .filter_map(|name| payload_access_key(name))
                .for_each(|key| super::access::forget(&root, key));
        }
        if deleted_raw_nar {
            deleted_nars += 1;
        }
    }
    Ok((selected.len(), deleted_nars))
}

fn apply_orphans(
    storage: &Storage,
    orphans: &[Orphan],
    selected: &[usize],
) -> Result<usize, StorageError> {
    apply_orphans_with_failure(storage, orphans, selected, None)
}

fn apply_orphans_with_failure(
    storage: &Storage,
    orphans: &[Orphan],
    selected: &[usize],
    failure: Option<FailurePoint>,
) -> Result<usize, StorageError> {
    let nar_directory = storage.nar_directory()?;
    for &index in selected {
        fail_if(failure, FailurePoint::DuringOrphanCleanup)?;
        unlink_at(&nar_directory, &orphans[index].name)?;
    }
    if !selected.is_empty() {
        nar_directory.sync_all()?;
    }
    selected
        .iter()
        .filter_map(|&index| payload_access_key(&orphans[index].name))
        .for_each(|key| super::access::forget(&storage.root, key));
    Ok(selected.len())
}

fn invalid(message: impl Into<String>) -> StorageError {
    io::Error::new(io::ErrorKind::InvalidData, message.into()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::storage::{CacheCreation, Directory, NarUploadPolicy};
    use crate::cache::test_support::symlink;
    use sha2::Digest;
    use std::{
        fs,
        time::{Duration, UNIX_EPOCH},
    };

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Candidate {
        bytes: u64,
        modified: std::time::SystemTime,
        protected: bool,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Policy {
        target_bytes: u64,
        min_age: Duration,
    }

    fn select(entries: &[Entry], current_bytes: u64, policy: RetentionPolicy) -> Vec<usize> {
        select_flat_candidates(
            entries,
            &[],
            current_bytes,
            policy,
            |_| unreachable!(),
            |_| unreachable!(),
        )
        .publications
    }

    fn initialize_storage(path: &Path) -> Result<Storage, StorageError> {
        CacheCreation::prepare(&Directory::open(path)?, SupportedStorageBackend::FLAT)
            .and_then(|creation| creation.create_or_complete())
    }

    #[test]
    fn failed_metadata_unlink_remains_a_gc_candidate_after_restart() {
        let (directory, mut storage, entry) = scannable_pair_fixture();
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
            3.into(),
        );
        storage
            .record_publication_lease(entry.store, identity)
            .unwrap();
        storage
            .expire_advertisement_lease_for_test(entry.store)
            .unwrap();
        let failure = storage.remove_narinfo_with_retention_and_unlink(
            &entry.store,
            AdvertisementRemovalContext::Standalone,
            |_, _| {
                Err(io::Error::from_raw_os_error(
                    crate::cache::test_support::InjectedIoFailure::Busy.code(),
                ))
            },
        );
        assert!(failure.is_err());
        assert!(directory.path().join(&entry.narinfo_name).is_file());
        drop(storage);
        let root = Directory::open(directory.path()).unwrap();
        let storage = Storage::open(&root, SupportedStorageBackend::FLAT).unwrap();
        let trusted = TrustedPublicKeys::load(&root).unwrap();
        let report = run_dry_run(online_options(), &storage, &trusted).unwrap();
        assert_eq!(
            report.eligible, 1,
            "a failed unlink must remain retryable by GC"
        );
        let recovered = storage.recover_for_mutation(&trusted).unwrap();
        let report = run_apply(online_options(), &recovered, &trusted).unwrap();
        assert_eq!(report.deleted_narinfos, 1);
        assert_eq!(report.deleted_nars, 1);
        assert!(!directory.path().join(&entry.narinfo_name).exists());
        assert!(!directory.path().join("nar").join(&entry.nar_name).exists());
    }

    #[test]
    fn gc_keeps_metadata_retryable_when_lease_cleanup_fails() {
        let (directory, mut storage, entry) = scannable_pair_fixture();
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        let lease_path = directory
            .path()
            .join(super::super::advertisement::DIRECTORY)
            .join(format!("{}.lease", entry.store.as_str()));
        fs::create_dir(&lease_path).unwrap();
        let result = apply(&storage, std::slice::from_ref(&entry), &[0]);
        assert!(
            result.is_err(),
            "GC must propagate retention cleanup failures"
        );
        assert!(directory.path().join(&entry.narinfo_name).is_file());
        assert!(directory.path().join("nar").join(&entry.nar_name).is_file());
        fs::remove_dir(&lease_path).unwrap();
        assert_eq!(
            apply(&storage, std::slice::from_ref(&entry), &[0]).unwrap(),
            (1, 1)
        );
        assert!(!directory.path().join(&entry.narinfo_name).exists());
        assert!(!directory.path().join("nar").join(&entry.nar_name).exists());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn chunked_gc_marks_expired_leases_pending_under_its_existing_deletion_permit() {
        let directory = tempfile::tempdir().unwrap();
        let mut storage = initialize_chunked_storage(directory.path()).unwrap();
        let bytes = b"raw NAR";
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(bytes).into()),
            (bytes.len() as u64).into(),
        );
        storage
            .publish_nar(
                NarFileName::raw(identity.hash()),
                bytes.as_slice(),
                bytes.len() as u64,
                NarUploadPolicy::new(1024, 0),
            )
            .unwrap();
        write_signed_raw_metadata(directory.path(), TEST_STORE_HASH, identity, Vec::new());
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        let store = StoreHash::parse(TEST_STORE_HASH).unwrap();
        storage.record_publication_lease(store, identity).unwrap();
        storage.expire_advertisement_lease_for_test(store).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let trusted = TrustedPublicKeys::parse(&format!(
            "online-gc:{}",
            data_encoding::BASE64.encode(key.verifying_key().as_bytes())
        ))
        .unwrap();
        let recovered = storage.recover_for_mutation(&trusted).unwrap();
        let mut options = online_options();
        options.backend = StorageBackend::Chunked;
        let report = run_apply(options, &recovered, &trusted).unwrap();
        assert_eq!(report.deleted_narinfos, 1);
        assert!(storage.open_narinfo(&store).unwrap().is_none());
        assert!(
            storage
                .nar_size(NarFileName::raw(identity.hash()))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn chunked_gc_keeps_metadata_retryable_when_lease_cleanup_fails() {
        let directory = tempfile::tempdir().unwrap();
        let mut storage = initialize_chunked_storage(directory.path()).unwrap();
        let bytes = b"raw NAR";
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(bytes).into()),
            (bytes.len() as u64).into(),
        );
        storage
            .publish_nar(
                NarFileName::raw(identity.hash()),
                bytes.as_slice(),
                bytes.len() as u64,
                NarUploadPolicy::new(1024, 0),
            )
            .unwrap();
        write_signed_raw_metadata(directory.path(), TEST_STORE_HASH, identity, Vec::new());
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        let lease_path = directory
            .path()
            .join(super::super::advertisement::DIRECTORY)
            .join(format!("{TEST_STORE_HASH}.lease"));
        fs::create_dir(&lease_path).unwrap();
        let store = storage.chunk_store().unwrap();
        let entries = [ChunkedEntry {
            last_use: UNIX_EPOCH,
            store: StoreHash::parse(TEST_STORE_HASH).unwrap(),
            store_path: format!("/nix/store/{TEST_STORE_HASH}-narjar"),
            references: Vec::new(),
            narinfo_name: format!("{TEST_STORE_HASH}.narinfo").into(),
            output_name: None,
            output_bytes: 0,
            raw_hash: identity.hash(),
            manifest_bytes: 0,
            narinfo_bytes: 0,
            modified: UNIX_EPOCH,
            protected: false,
        }];
        let selected = ChunkedSelection {
            entries: vec![0],
            ..Default::default()
        };
        assert!(apply_chunked(&storage, store, &entries, &Default::default(), &selected).is_err());
        assert!(directory.path().join(&entries[0].narinfo_name).is_file());
        assert!(store.validate_manifest(identity.hash()).unwrap().is_some());
        fs::remove_dir(&lease_path).unwrap();
        apply_chunked(&storage, store, &entries, &Default::default(), &selected).unwrap();
        assert!(!directory.path().join(&entries[0].narinfo_name).exists());
        assert!(store.validate_manifest(identity.hash()).unwrap().is_none());
    }

    #[test]
    fn durable_advertisement_leases_survive_restart_and_protect_offline_collection() {
        let (directory, mut storage, entry) = scannable_pair_fixture();
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        storage
            .record_publication_lease(
                entry.store,
                crate::cache::object::NarIdentity::new(
                    NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
                    3.into(),
                ),
            )
            .unwrap();
        drop(storage);
        let root = Directory::open(directory.path()).unwrap();
        let storage = Storage::open(&root, SupportedStorageBackend::FLAT).unwrap();
        let trusted = TrustedPublicKeys::load(&root).unwrap();
        let report = run_with_access(
            online_options(),
            &storage,
            &trusted,
            CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
        )
        .unwrap();
        assert_eq!(
            report.deleted_narinfos, 0,
            "restarting must not erase the promise to a client's cached narinfo"
        );
        assert!(directory.path().join(entry.narinfo_name).is_file());
        assert!(directory.path().join("nar").join(entry.nar_name).is_file());
    }

    #[test]
    fn offline_flat_gc_projects_then_removes_an_unreferenced_raw_nar() {
        let directory = tempfile::tempdir().unwrap();
        let storage = initialize_storage(directory.path()).unwrap();
        install_private_cache_policies(directory.path()).unwrap();
        let raw = b"unreferenced raw nar";
        let hash = NarHash::from_digest(sha2::Sha256::digest(raw).into());
        storage
            .publish_nar(
                NarFileName::raw(hash),
                io::Cursor::new(raw),
                raw.len() as u64,
                NarUploadPolicy::new(raw.len() as u64, 0),
            )
            .unwrap();
        drop(storage);
        let payload = directory.path().join(format!("nar/{hash}.nar"));

        for mode in [GcMode::DryRun, GcMode::Apply] {
            let report = run(
                directory.path(),
                GcOptions {
                    retention: Default::default(),
                    max_bytes: None,
                    target_bytes: Some(0),
                    max_age: None,
                    min_age: Duration::ZERO,
                    protected_roots: ProtectedRoots::default(),
                    mode,
                    backend: StorageBackend::Flat,
                },
            )
            .unwrap();
            let dry_run = matches!(mode, GcMode::DryRun);
            assert_eq!(report.dry_run, dry_run);
            assert_eq!(report.before_bytes, raw.len() as u64);
            assert_eq!(report.after_bytes, 0);
            assert!(report.target_met);
            assert_eq!(payload.exists(), dry_run);
        }
    }

    #[test]
    fn a_physical_pressure_cycle_keeps_collecting_between_minimum_and_target() {
        let (directory, storage, _) = scannable_pair_fixture();
        write_signed_raw_metadata(
            directory.path(),
            TEST_SECOND_STORE_HASH,
            crate::cache::object::NarIdentity::new(
                NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
                3.into(),
            ),
            Vec::new(),
        );
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let mut deleted = 0;
        for (before, after) in [(80, 150), (150, 200)] {
            let mut options = online_options();
            options.target_bytes = None;
            options.retention = RetentionOptions {
                max_deletions: std::num::NonZeroUsize::new(1),
                free_space: Some(FreeSpaceThresholds::new(100, 200).unwrap()),
                ..Default::default()
            };
            let mut measurements = [before, after].into_iter();
            let report = run_with_capacity_measurement(
                options,
                &storage,
                &trusted,
                CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
                |storage| {
                    let mut capacity = super::super::capacity::filesystem_space(&storage.root)?;
                    capacity.available_bytes = measurements.next().unwrap();
                    Ok(capacity)
                },
            )
            .unwrap();
            deleted += report.deleted_narinfos;
        }
        assert_eq!(
            deleted, 2,
            "an unfinished cycle must not become idle merely because the minimum was crossed"
        );
    }

    #[test]
    fn expiration_that_meets_the_byte_target_does_not_evict_pressure_candidates() {
        let (_, _, mut entries) = mixed_pair_fixture();
        let (_, _, third) = pair_fixture();
        entries.push(third);
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        for (index, entry) in entries.iter_mut().enumerate() {
            entry.last_use = UNIX_EPOCH + Duration::from_secs(100 * (index as u64 + 1));
            entry.modified = if index == 2 {
                UNIX_EPOCH
            } else {
                now - Duration::from_secs(10)
            };
        }
        let policy = RetentionPolicy {
            budget: RetentionOptions {
                eviction_order: EvictionOrder::LastUse,
                max_deletions: std::num::NonZeroUsize::new(2),
                ..Default::default()
            },
            ..RetentionPolicy::for_limits(
                100,
                Some(92),
                None,
                Some(Duration::from_secs(500)),
                Duration::ZERO,
                now,
            )
        };
        assert_eq!(
            select(&entries, 100, policy),
            [2],
            "expiration alone meets the target; younger pressure candidates must survive"
        );
    }

    #[test]
    fn passive_payload_size_inspection_does_not_record_read_use() {
        let (_directory, storage, entry) = scannable_pair_fixture();
        storage.enable_access_tracking().unwrap();
        let name = NarFileName::parse(entry.nar_name.to_str().unwrap()).unwrap();
        assert_eq!(storage.nar_size(name).unwrap(), Some(3));
        let opened = storage.open_nar_range(name, 0..3).unwrap().unwrap();
        assert_eq!(
            super::super::access::last_use(
                &storage.root,
                [super::super::access::AccessKey::Payload(name)]
            ),
            None
        );
        opened.record_served_access(&storage, name);
        assert!(
            super::super::access::last_use(
                &storage.root,
                [super::super::access::AccessKey::Payload(name)]
            )
            .is_some()
        );
    }

    #[test]
    fn advisory_access_cleanup_cannot_interrupt_authoritative_gc_deletion() {
        let (directory, storage, entry) = pair_fixture();
        storage.enable_access_tracking().unwrap();
        fs::create_dir(
            directory
                .path()
                .join(super::super::access::ACCESS_DIRECTORY)
                .join(&entry.narinfo_name),
        )
        .unwrap();
        apply(&storage, &[entry], &[0]).expect(
            "a malformed access hint must not interrupt metadata fsync and payload deletion",
        );
        assert!(
            !directory
                .path()
                .join(format!("{TEST_STORE_HASH}.narinfo"))
                .exists()
        );
        assert!(
            !directory
                .path()
                .join(format!("nar/{TEST_NAR_ID}.nar"))
                .exists()
        );
    }

    #[test]
    fn bounded_physical_pressure_reports_measured_capacity_not_logical_reclamation() {
        for after in [80, 180] {
            let (directory, storage, _) = scannable_pair_fixture();
            write_signed_raw_metadata(
                directory.path(),
                TEST_SECOND_STORE_HASH,
                crate::cache::object::NarIdentity::new(
                    NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
                    3.into(),
                ),
                Vec::new(),
            );
            let trusted =
                TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
            let mut options = online_options();
            options.target_bytes = None;
            options.retention = RetentionOptions {
                max_deletions: std::num::NonZeroUsize::new(1),
                free_space: Some(FreeSpaceThresholds::new(100, 180).unwrap()),
                ..Default::default()
            };
            let mut measurements = [80, after].into_iter();
            let report = run_with_capacity_measurement(
                options,
                &storage,
                &trusted,
                CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
                |storage| {
                    let mut capacity = super::super::capacity::filesystem_space(&storage.root)?;
                    capacity.available_bytes = measurements
                        .next()
                        .expect("one pre-pass and one post-pass measurement");
                    Ok(capacity)
                },
            )
            .unwrap();
            assert_eq!(report.deleted_narinfos, 1);
            assert!(
                report.limit_reached,
                "the bounded batch leaves another pressure candidate"
            );
            assert_eq!(
                report.target_met,
                after >= 180,
                "a cap does not override a satisfied physical target or invent snapshot reclamation"
            );
            assert!(measurements.next().is_none());
            match report.physical_space {
                PhysicalSpaceReport::Pressure {
                    before_bytes,
                    after_bytes,
                    target_bytes,
                } => assert_eq!((before_bytes, after_bytes, target_bytes), (80, after, 180)),
                _ => panic!("physical pressure must be reported explicitly"),
            }
        }
    }

    #[test]
    fn flat_retirement_preserves_shared_payloads_with_out_of_order_selections() {
        let shared = NarHash::from_digest([1; 32]);
        let unique = NarHash::from_digest([2; 32]);
        let orphan = NarHash::from_digest([3; 32]);
        let entries = [shared, shared, unique]
            .into_iter()
            .enumerate()
            .map(|(index, hash)| {
                let store = StoreHash::parse(&format!("{index:032}")).unwrap();
                let name = OsString::from(NarFileName::raw(hash).to_string());
                Entry {
                    last_use: UNIX_EPOCH,
                    store,
                    store_path: format!("/nix/store/{}-retirement", store.as_str()),
                    references: Vec::new(),
                    narinfo_name: format!("{}.narinfo", store.as_str()).into(),
                    nar_name: name.clone(),
                    raw_nar_name: name,
                    narinfo_bytes: 1,
                    nar_bytes: 1,
                    raw_nar_bytes: 1,
                    modified: UNIX_EPOCH,
                    protected: false,
                }
            })
            .collect::<Vec<_>>();
        let orphans = [shared, orphan].map(|hash| Orphan {
            name: NarFileName::raw(hash).to_string().into(),
            bytes: 1,
            modified: UNIX_EPOCH,
        });
        assert_eq!(
            retiring_flat_objects(&entries, &[2, 0], &orphans, &[1, 0]),
            BTreeSet::from([
                ProtectedObject::Publication(entries[0].store),
                ProtectedObject::Publication(entries[2].store),
                ProtectedObject::CanonicalNar(unique),
                ProtectedObject::CanonicalNar(orphan),
            ]),
            "retained references must protect payloads even when selected entries and orphans share them"
        );
    }

    #[test]
    fn chunked_retention_keeps_unselected_publications_and_orphan_manifests() {
        let hashes = [0, 1, 2, 3, 4, 5].map(|index| NarHash::from_digest([index; 32]));
        let entries = hashes[..3]
            .iter()
            .enumerate()
            .map(|(index, &raw_hash)| {
                let store = StoreHash::parse(&format!("{index:032}")).unwrap();
                ChunkedEntry {
                    last_use: UNIX_EPOCH,
                    store,
                    store_path: format!("/nix/store/{}-retention", store.as_str()),
                    references: Vec::new(),
                    narinfo_name: format!("{}.narinfo", store.as_str()).into(),
                    output_name: None,
                    output_bytes: 0,
                    raw_hash,
                    manifest_bytes: 1,
                    narinfo_bytes: 1,
                    modified: UNIX_EPOCH,
                    protected: false,
                }
            })
            .collect::<Vec<_>>();
        let orphans = ChunkedOrphans {
            manifests: hashes[3..]
                .iter()
                .map(|&hash| ChunkManifestFile {
                    name: hash.to_string().into(),
                    hash,
                    bytes: 1,
                    modified: UNIX_EPOCH,
                })
                .collect(),
            ..ChunkedOrphans::default()
        };
        let selected = ChunkedSelection {
            entries: vec![2, 0],
            manifests: vec![2, 0],
            ..ChunkedSelection::default()
        };
        assert_eq!(
            retained_chunked_manifests(&entries, &orphans, &selected).collect::<Vec<_>>(),
            vec![hashes[1], hashes[4]],
            "publication and orphan selection indexes belong to separate inventories"
        );
    }

    #[test]
    fn capped_age_only_collection_reports_remaining_expiration_work() {
        let (directory, storage, _) = scannable_pair_fixture();
        write_signed_raw_metadata(
            directory.path(),
            TEST_SECOND_STORE_HASH,
            crate::cache::object::NarIdentity::new(
                NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
                3.into(),
            ),
            Vec::new(),
        );
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let mut options = online_options();
        options.target_bytes = None;
        options.max_age = Some(Duration::ZERO);
        options.retention.max_deletions = std::num::NonZeroUsize::new(1);
        let report = run_with_access(
            options,
            &storage,
            &trusted,
            CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
        )
        .unwrap();
        assert_eq!(report.pending_expired, 1);
        assert!(report.limit_reached);
        assert!(
            !report.target_met,
            "age-only passes must not claim they expired everything after reaching the cap"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn chunked_age_and_pressure_selection_share_one_budget_across_orphan_outputs() {
        let directory = tempfile::tempdir().unwrap();
        let storage = initialize_chunked_storage(directory.path()).unwrap();
        let orphans = ChunkedOrphans {
            outputs: (0..3)
                .map(|index| Orphan {
                    name: NarFileName::raw(NarHash::from_digest([index; 32]))
                        .to_string()
                        .into(),
                    bytes: 100,
                    modified: UNIX_EPOCH,
                })
                .collect(),
            ..Default::default()
        };
        for max_age in [None, Some(Duration::ZERO)] {
            let options = GcOptions {
                max_age,
                retention: RetentionOptions {
                    max_deletions: std::num::NonZeroUsize::new(1),
                    ..Default::default()
                },
                ..online_options()
            };
            let selected = select_chunked(
                &storage.root,
                storage.chunk_store().unwrap(),
                &[],
                &orphans,
                300,
                RetentionPolicy::new(&options, 300, Some(0), SystemTime::now()),
                &CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
            )
            .unwrap();
            assert_eq!(selected.outputs.len(), 1);
            assert!(selected.entries.is_empty() && selected.manifests.is_empty());
        }
    }

    #[test]
    fn last_use_keeps_recently_read_flat_orphans_under_pressure_but_not_past_maximum_age() {
        assert_orphan_read_hints_control_pressure_order(SupportedStorageBackend::FLAT, false);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn last_use_keeps_recently_read_chunked_orphans_under_pressure_but_not_past_maximum_age() {
        assert_orphan_read_hints_control_pressure_order(
            SupportedStorageBackend::try_from(StorageBackend::Chunked).unwrap(),
            false,
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn last_use_keeps_recently_read_orphan_outputs_under_pressure_but_not_past_maximum_age() {
        assert_orphan_read_hints_control_pressure_order(
            SupportedStorageBackend::try_from(StorageBackend::Chunked).unwrap(),
            true,
        );
    }

    fn assert_orphan_read_hints_control_pressure_order(
        backend: SupportedStorageBackend,
        output_only: bool,
    ) {
        use crate::cache::object::{CompressionCodec, FileHash, WireEncoding};
        for expire in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut storage =
                CacheCreation::prepare(&Directory::open(directory.path()).unwrap(), backend)
                    .unwrap()
                    .create_or_complete()
                    .unwrap();
            install_private_cache_policies(directory.path()).unwrap();
            let old = SystemTime::now() - Duration::from_secs(86400);
            let names = [
                b"hot older object".as_slice(),
                b"cold newer object".as_slice(),
            ]
            .map(|raw| {
                let hash = NarHash::from_digest(sha2::Sha256::digest(raw).into());
                match output_only {
                    false => {
                        let name = NarFileName::raw(hash);
                        storage
                            .publish_nar(
                                name,
                                io::Cursor::new(raw),
                                raw.len() as u64,
                                NarUploadPolicy::new(1024, 0),
                            )
                            .unwrap();
                        name
                    }
                    true => {
                        // Orphan output scanning treats these bytes as opaque files.
                        let name = NarFileName::new(
                            FileHash::from_digest(sha2::Sha256::digest(raw).into()),
                            WireEncoding::Compressed(CompressionCodec::Zstd),
                        );
                        storage
                            .publish(
                                super::super::publication::PublishTarget::Nar(name),
                                io::Cursor::new(raw),
                            )
                            .unwrap();
                        name
                    }
                }
            });
            for (index, name) in names.iter().enumerate() {
                let file = match (backend.backend(), output_only) {
                    (StorageBackend::Chunked, false) => storage
                        .payloads
                        .chunk_store()
                        .unwrap()
                        .open_manifest(name.raw_hash().unwrap())
                        .unwrap()
                        .unwrap(),
                    (StorageBackend::Flat, _) | (StorageBackend::Chunked, true) => File::options()
                        .write(true)
                        .open(directory.path().join("nar").join(name.to_string()))
                        .unwrap(),
                };
                file.set_modified(old + Duration::from_secs(index as u64))
                    .unwrap();
            }
            storage.collection =
                super::super::collection::CollectionCoordinator::without_startup_grace();
            storage.enable_access_tracking().unwrap();
            storage
                .access
                .record(super::super::access::AccessKey::Payload(names[0]));
            let trusted =
                TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
            let mut options = online_options();
            options.backend = backend.backend();
            options.max_age = expire.then_some(Duration::from_secs(60));
            options.target_bytes = (!expire).then_some(0);
            options.retention = RetentionOptions {
                eviction_order: EvictionOrder::LastUse,
                max_deletions: std::num::NonZeroUsize::new(if expire { 2 } else { 1 }),
                ..Default::default()
            };
            let report = run_online(options, &storage, &trusted).unwrap();
            assert!(report.after_bytes < report.before_bytes);
            assert_eq!(
                storage.nar_size(names[0]).unwrap().is_some(),
                !expire,
                "read recency protects pressure ordering, not age expiration"
            );
            assert!(
                storage.nar_size(names[1]).unwrap().is_none(),
                "the cold orphan is removed first"
            );
        }
    }

    #[test]
    fn last_use_orders_pressure_eviction_without_redefining_publication_age() {
        let (directory, storage, original) = scannable_pair_fixture();
        write_signed_raw_metadata(
            directory.path(),
            TEST_SECOND_STORE_HASH,
            crate::cache::object::NarIdentity::new(
                NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
                3.into(),
            ),
            Vec::new(),
        );
        let old = SystemTime::now() - Duration::from_secs(86400);
        crate::cache::test_support::set_fixture_modified_time(
            directory.path().join(&original.narinfo_name),
            old,
        )
        .unwrap();
        crate::cache::test_support::set_fixture_modified_time(
            directory
                .path()
                .join(format!("{TEST_SECOND_STORE_HASH}.narinfo")),
            old + Duration::from_secs(10),
        )
        .unwrap();
        storage.enable_access_tracking().unwrap();
        assert!(
            storage
                .read_advertised_narinfo(&original.store)
                .unwrap()
                .is_some()
        );
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let mut entries = scan(&storage, &trusted).unwrap();
        update_flat_last_use(&storage, &mut entries);
        let options = GcOptions {
            retention: RetentionOptions {
                eviction_order: EvictionOrder::LastUse,
                max_deletions: std::num::NonZeroUsize::new(1),
                ..Default::default()
            },
            ..online_options()
        };
        let policy =
            RetentionPolicy::new(&options, total_bytes(&entries), Some(0), SystemTime::now());
        let selected = select(&entries, total_bytes(&entries), policy);
        assert_eq!(
            entries[selected[0]].store.as_str(),
            TEST_SECOND_STORE_HASH,
            "the recently read oldest publication is retained under pressure"
        );
        let aged = RetentionPolicy {
            max_age: Some(Duration::from_secs(60)),
            budget: RetentionOptions {
                max_deletions: None,
                ..options.retention
            },
            ..policy
        };
        assert_eq!(
            select(&entries, total_bytes(&entries), aged).len(),
            2,
            "maximum publication age still expires hot and cold entries"
        );
    }

    #[test]
    fn a_bounded_apply_matches_its_projection_and_retains_shared_payloads() {
        let (directory, storage, original) = scannable_pair_fixture();
        write_signed_raw_metadata(
            directory.path(),
            TEST_SECOND_STORE_HASH,
            crate::cache::object::NarIdentity::new(
                NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
                3.into(),
            ),
            Vec::new(),
        );
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let mut options = online_options();
        options.retention.max_deletions = std::num::NonZeroUsize::new(1);
        let report = run_with_access(
            options,
            &storage,
            &trusted,
            CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
        )
        .unwrap();
        assert_eq!(report.deleted_narinfos, 1);
        assert_eq!(report.deleted_nars, 0);
        assert!(report.limit_reached);
        assert!(!report.target_met);
        assert_eq!(
            report.after_bytes,
            total_bytes(&scan(&storage, &trusted).unwrap())
        );
        assert!(
            directory
                .path()
                .join("nar")
                .join(original.nar_name)
                .exists()
        );
    }

    #[test]
    fn capped_last_use_collection_expires_publications_before_evicting_cold_younger_ones() {
        let (_directory, _storage, mut entries) = mixed_pair_fixture();
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        entries[0].modified = UNIX_EPOCH;
        entries[0].last_use = now;
        entries[1].modified = now;
        entries[1].last_use = now - Duration::from_secs(1);
        let options = GcOptions {
            max_age: Some(Duration::from_secs(100)),
            retention: RetentionOptions {
                eviction_order: EvictionOrder::LastUse,
                max_deletions: std::num::NonZeroUsize::new(1),
                ..Default::default()
            },
            ..online_options()
        };
        let bytes = total_bytes(&entries);
        let selected = select(
            &entries,
            bytes,
            RetentionPolicy::new(&options, bytes, Some(0), now),
        );
        assert_eq!(
            selected,
            [0],
            "recency must not defer publication-age expiration"
        );
    }

    #[test]
    fn expired_orphans_precede_pressure_evictions_and_can_satisfy_the_target_alone() {
        for cap in [1, 2] {
            let (directory, storage, entry) = scannable_pair_fixture();
            let orphan = NarFileName::raw(NarHash::from_digest([42; 32])).to_string();
            let orphan_path = directory.path().join("nar").join(&orphan);
            fs::write(&orphan_path, b"old orphan").unwrap();
            crate::cache::test_support::set_fixture_modified_time(&orphan_path, UNIX_EPOCH)
                .unwrap();
            let trusted =
                TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
            let published_bytes = total_bytes(std::slice::from_ref(&entry));
            let options = GcOptions {
                mode: GcMode::DryRun,
                target_bytes: Some(published_bytes),
                max_age: Some(Duration::from_secs(86400)),
                retention: RetentionOptions {
                    max_deletions: std::num::NonZeroUsize::new(cap),
                    ..Default::default()
                },
                ..online_options()
            };
            let mut entries = Some(vec![entry]);
            let pass = run_flat_gc(
                options,
                &storage,
                &trusted,
                Some(published_bytes),
                CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
                |_, _| Ok(entries.take().unwrap()),
            )
            .unwrap();
            assert_eq!(
                pass.report.after_bytes, published_bytes,
                "cap {cap}: only the expired orphan needs eviction"
            );
            assert_eq!(pass.report.evicted, 1);
            assert_eq!(pass.report.pending_expired, 0);
        }
    }

    #[test]
    fn a_flat_pass_caps_publication_deletions_even_when_its_byte_target_is_unmet() {
        let (_, _, entry) = pair_fixture();
        let entries = [entry];
        let policy = RetentionPolicy {
            budget: RetentionOptions {
                max_deletions: std::num::NonZeroUsize::new(1),
                ..Default::default()
            },
            ..RetentionPolicy::for_limits(
                100,
                Some(0),
                None,
                None,
                Duration::ZERO,
                SystemTime::now(),
            )
        };
        let orphans = [Orphan {
            name: OsString::from("orphan"),
            bytes: 100,
            modified: UNIX_EPOCH,
        }];
        let selected = select_flat_candidates(
            &entries,
            &orphans,
            200,
            policy,
            |_| false,
            |orphan| orphan.modified,
        );
        assert_eq!(
            selected.publications.len() + selected.orphans.len(),
            1,
            "publications and orphans share one deletion budget"
        );
    }

    #[test]
    fn an_online_dry_run_does_not_hide_the_publications_it_would_evict() {
        let (directory, mut storage, entry) = pair_fixture();
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let store = entry.store;
        let mut options = online_options();
        options.mode = GcMode::DryRun;
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let mut entries = Some(vec![entry]);
        let pass = run_flat_gc(
            options,
            &storage,
            &trusted,
            Some(0),
            CollectionAccess::Online(storage.collection.snapshot().unwrap()),
            move |_, _| Ok(entries.take().expect("dry run scans once")),
        )
        .unwrap();
        assert_eq!(pass.report.evicted, 1);
        assert!(
            storage
                .collection
                .reader(ProtectedObject::Publication(store))
                .unwrap()
                .is_some(),
            "dry-run authorization must not temporarily withdraw selected metadata"
        );
        drop(pass);
    }

    #[test]
    fn shared_protection_traversal_handles_cycles_aliases_and_missing_paths_once() {
        struct Node {
            store: StoreHash,
            path: String,
            references: Vec<String>,
            protected: bool,
        }
        let a = "00000000000000000000000000000000";
        let b = "11111111111111111111111111111111";
        let missing_root = "22222222222222222222222222222222";
        let missing_reference = "33333333333333333333333333333333";
        let mut entries = [
            Node {
                store: StoreHash::parse(a).unwrap(),
                path: format!("/nix/store/{a}-a"),
                references: vec![b.into(), b.into(), missing_reference.into()],
                protected: false,
            },
            Node {
                store: StoreHash::parse(b).unwrap(),
                path: format!("/nix/store/{b}-b"),
                references: vec![a.into(), missing_reference.into()],
                protected: false,
            },
        ];
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("roots");
        fs::write(
            &path,
            format!("{a}\n/nix/store/{a}-a\n{missing_root}\n{missing_root}\n\n"),
        )
        .unwrap();
        let projections = std::cell::Cell::new(0);
        let roots = ProtectedRoots::load(Some(&path)).unwrap();
        let roots = crate::cache::records::decode_complete::<ProtectedRoots>(
            &postcard::to_allocvec(&roots).unwrap(),
        )
        .unwrap();
        let report = protect(&mut entries, &roots, |entry| {
            projections.set(projections.get() + 1);
            ProtectionNode {
                store: &entry.store,
                store_path: &entry.path,
                references: &entry.references,
                protected: &mut entry.protected,
            }
        });
        assert_eq!(
            (
                report.protected,
                report.missing_roots,
                report.missing_references
            ),
            (2, 1, 1)
        );
        assert!(entries.iter().all(|entry| entry.protected));
        assert_eq!(
            projections.get(),
            6,
            "indexing, traversal, and counting each project a known node once, including aliases and cycles"
        );
    }

    #[cfg(target_os = "linux")]
    fn initialize_chunked_storage(path: &Path) -> Result<Storage, StorageError> {
        let storage = CacheCreation::prepare(
            &Directory::open(path)?,
            StorageBackend::Chunked.try_into().unwrap(),
        )
        .and_then(|creation| creation.create_or_complete())?;
        install_private_cache_policies(path)?;
        Ok(storage)
    }

    fn install_private_cache_policies(path: &Path) -> io::Result<()> {
        crate::cache::test_support::private_directory(&path.join("auth"))?;
        for (name, contents) in [
            (
                "nix-cache-info",
                "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 30\n",
            ),
            ("trusted-public-keys", ""),
            ("auth/write.tokens", ""),
        ] {
            crate::cache::test_support::private_file(path.join(name), contents.as_bytes())?;
        }
        Ok(())
    }

    fn select_candidates(
        entries: &[Candidate],
        current_bytes: u64,
        policy: Policy,
        now: std::time::SystemTime,
    ) -> Vec<usize> {
        let mut eligible = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                !entry.protected
                    && now.duration_since(entry.modified).unwrap_or_default() >= policy.min_age
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();

        eligible.sort_unstable_by_key(|&index| (entries[index].modified, index));

        let mut remaining = current_bytes;
        let mut selected = Vec::new();

        for index in eligible {
            if remaining <= policy.target_bytes {
                break;
            }

            remaining = remaining.saturating_sub(entries[index].bytes);
            selected.push(index);
        }

        selected
    }

    #[test]
    fn retention_selects_oldest_eligible_entries() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let entries = vec![
            Candidate {
                bytes: 70,
                modified: UNIX_EPOCH + Duration::from_secs(100),
                protected: false,
            },
            Candidate {
                bytes: 50,
                modified: UNIX_EPOCH + Duration::from_secs(200),
                protected: false,
            },
            Candidate {
                bytes: 30,
                modified: UNIX_EPOCH + Duration::from_secs(995),
                protected: false,
            },
            Candidate {
                bytes: 40,
                modified: UNIX_EPOCH + Duration::from_secs(10),
                protected: true,
            },
        ];

        assert_eq!(
            select_candidates(
                &entries,
                190,
                Policy {
                    target_bytes: 60,
                    min_age: Duration::from_secs(10),
                },
                now,
            ),
            vec![0, 1]
        );
    }

    #[test]
    fn flat_gc_waits_until_maximum_pressure_is_crossed() {
        let now = SystemTime::now();
        let mut flat_entries = [Entry {
            last_use: UNIX_EPOCH,
            store: StoreHash::parse(TEST_STORE_HASH).unwrap(),
            store_path: String::new(),
            references: Vec::new(),
            narinfo_name: OsString::from("flat.narinfo"),
            nar_name: OsString::from("flat.nar"),
            narinfo_bytes: 1,
            nar_bytes: 99,
            raw_nar_name: OsString::from("flat.nar"),
            raw_nar_bytes: 99,
            modified: now,
            protected: false,
        }];
        assert!(
            select(
                &flat_entries,
                100,
                RetentionPolicy {
                    budget: Default::default(),
                    pressure_target: None,
                    max_age: None,
                    min_age: Duration::ZERO,
                    now,
                },
            )
            .is_empty()
        );
        assert_eq!(
            select(
                &flat_entries,
                100,
                RetentionPolicy {
                    budget: Default::default(),
                    pressure_target: Some(0),
                    max_age: None,
                    min_age: Duration::ZERO,
                    now,
                },
            ),
            vec![0],
            "flat GC should collect toward target after exceeding max_bytes"
        );
        flat_entries[0].protected = true;
        assert!(
            select(
                &flat_entries,
                100,
                RetentionPolicy::for_limits(100, Some(0), Some(99), None, Duration::ZERO, now,),
            )
            .is_empty(),
            "flat GC must preserve protected entries during size pressure"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn chunked_gc_waits_until_maximum_pressure_is_crossed() {
        let now = SystemTime::now();
        let directory = tempfile::tempdir().unwrap();
        let storage = initialize_chunked_storage(directory.path()).unwrap();
        let raw = vec![b'x'; 100_000];
        let raw_hash = NarHash::from_digest(sha2::Sha256::digest(&raw).into());
        storage
            .publish_nar(
                NarFileName::raw(raw_hash),
                io::Cursor::new(&raw),
                raw.len() as u64,
                super::super::NarUploadPolicy::new(raw.len() as u64, 0),
            )
            .unwrap();
        let chunk_store = storage.chunk_store().unwrap();
        let physical = chunk_store.physical_bytes().unwrap();
        let mut entries = [ChunkedEntry {
            last_use: UNIX_EPOCH,
            store: StoreHash::parse(TEST_STORE_HASH).unwrap(),
            store_path: String::new(),
            references: Vec::new(),
            narinfo_name: OsString::from("chunked.narinfo"),
            output_name: Some(NarFileName::raw(raw_hash).to_string().into()),
            output_bytes: raw.len() as u64,
            raw_hash,
            manifest_bytes: physical.manifests,
            narinfo_bytes: 0,
            modified: now,
            protected: false,
        }];
        let before = chunked_before_bytes(&storage, chunk_store, &entries).unwrap();
        let orphans = ChunkedOrphans::default();

        let selected = select_chunked(
            &storage.root,
            chunk_store,
            &entries,
            &orphans,
            before,
            RetentionPolicy::for_limits(
                before,
                Some(0),
                Some(before + 1),
                None,
                Duration::ZERO,
                now,
            ),
            &CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
        )
        .unwrap();
        assert!(selected.entries.is_empty());
        assert!(selected.manifests.is_empty());
        assert!(selected.outputs.is_empty());

        let selected = select_chunked(
            &storage.root,
            chunk_store,
            &entries,
            &orphans,
            before,
            RetentionPolicy::for_limits(
                before,
                Some(0),
                Some(before - 1),
                None,
                Duration::ZERO,
                now,
            ),
            &CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
        )
        .unwrap();
        assert_eq!(
            selected.entries,
            vec![0],
            "chunked GC should collect toward target after exceeding max_bytes"
        );
        entries[0].protected = true;
        let selected = select_chunked(
            &storage.root,
            chunk_store,
            &entries,
            &orphans,
            before,
            RetentionPolicy::for_limits(
                before,
                Some(0),
                Some(before - 1),
                None,
                Duration::ZERO,
                now,
            ),
            &CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
        )
        .unwrap();
        assert!(
            selected.entries.is_empty(),
            "chunked GC must preserve protected entries during size pressure"
        );
    }

    #[test]
    fn temporary_inventory_does_not_follow_symlinks() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let target = directory.path().join("external");
        let temporary = directory.path().join(".tmp");
        fs::create_dir(&temporary).expect("temporary directory should be created");
        fs::write(&target, vec![0; 17]).expect("external target should be written");
        symlink(&target, temporary.join("escaped")).expect("temporary symlink should be created");

        assert_eq!(
            temporary_inventory_directory(
                Directory::open(&temporary)
                    .expect("open temporary directory")
                    .file(),
            )
            .expect("scan temporary directory"),
            (0, 0)
        );
    }

    #[test]
    fn temporary_inventory_rejects_a_symlinked_directory() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let target = directory.path().join("external");
        let temporary = directory.path().join(".tmp");
        fs::create_dir(&target).expect("external directory should be created");
        fs::write(target.join("escaped"), vec![0; 17]).expect("external file should be written");
        symlink(&target, &temporary).expect("temporary directory symlink should be created");

        assert!(Directory::open(&temporary).is_err());
    }

    #[test]
    fn orphan_scan_rejects_a_symlinked_nar_directory() {
        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage = initialize_storage(directory.path()).expect("storage should initialize");
        let nar_dir = storage.layout.nar_dir();
        let real_nar_dir = directory.path().join("nar-real");
        let external = directory.path().join("external");
        fs::rename(&nar_dir, &real_nar_dir).expect("move real NAR directory");
        fs::create_dir(&external).expect("create external directory");
        fs::write(
            external.join("0li9rfm1hh9f00632vd0m0ihhnmwn4yvqvwcvkrfbi47da5a80nl.nar"),
            b"external",
        )
        .expect("write external NAR");
        symlink(&external, &nar_dir).expect("create NAR directory symlink");

        assert!(scan_orphans(&storage, &[]).is_err());
    }

    #[test]
    fn scan_error_preserves_published_files_before_gc_can_apply_deletions() {
        let (directory, storage, entry) = pair_fixture();
        let trusted = TrustedPublicKeys::load(
            &Directory::open(directory.path()).expect("storage root should open"),
        )
        .expect("default trust configuration should load");
        let result = run_flat_gc(
            GcOptions {
                retention: Default::default(),
                max_bytes: None,
                target_bytes: Some(0),
                max_age: None,
                min_age: Duration::ZERO,
                protected_roots: ProtectedRoots::default(),
                mode: GcMode::Apply,
                backend: StorageBackend::Flat,
            },
            &storage,
            &trusted,
            Some(0),
            CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
            |storage, trusted| {
                scan_with_directory_names(storage, trusted, |_| {
                    Err(io::Error::from_raw_os_error(
                        crate::cache::test_support::InjectedIoFailure::ReadFailure.code(),
                    ))
                })
            },
        );

        assert!(result.is_err(), "an incomplete GC scan must abort");
        assert!(
            directory.path().join(&entry.narinfo_name).exists(),
            "GC must not delete metadata after a scan error"
        );
        assert!(
            directory.path().join("nar").join(&entry.nar_name).exists(),
            "GC must not delete a NAR after a scan error"
        );
    }

    const TEST_STORE_HASH: &str = "00000000000000000000000000000000";
    const TEST_SECOND_STORE_HASH: &str = "11111111111111111111111111111111";
    const TEST_NAR_ID: &str = "0li9rfm1hh9f00632vd0m0ihhnmwn4yvqvwcvkrfbi47da5a80nl";
    const TEST_ZSTD_ID: &str = "1li9rfm1hh9f00632vd0m0ihhnmwn4yvqvwcvkrfbi47da5a80nl";

    fn pair_fixture() -> (tempfile::TempDir, Storage, Entry) {
        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage = initialize_storage(directory.path()).expect("storage should initialize");
        let store = StoreHash::parse(TEST_STORE_HASH).expect("store hash should parse");
        let nar = crate::cache::object::NarHash::parse(TEST_NAR_ID).expect("NAR hash should parse");
        let narinfo_name = OsString::from(format!("{TEST_STORE_HASH}.narinfo"));
        let nar_path = storage.layout.nar_path(nar);
        let narinfo_path = directory.path().join(&narinfo_name);
        fs::write(&narinfo_path, b"published").expect("narinfo should be written");
        fs::write(&nar_path, b"nar").expect("NAR should be written");

        let entry = Entry {
            last_use: UNIX_EPOCH,
            store,
            store_path: format!("/nix/store/{TEST_STORE_HASH}-narjar"),
            references: Vec::new(),
            narinfo_name,
            nar_name: OsString::from(format!("{TEST_NAR_ID}.nar")),
            narinfo_bytes: 9,
            nar_bytes: 3,
            raw_nar_name: OsString::from(format!("{TEST_NAR_ID}.nar")),
            raw_nar_bytes: 3,
            modified: SystemTime::now(),
            protected: false,
        };
        (directory, storage, entry)
    }

    fn mixed_pair_fixture() -> (tempfile::TempDir, Storage, Vec<Entry>) {
        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage = initialize_storage(directory.path()).expect("storage should initialize");
        let raw_name = OsString::from(format!("{TEST_NAR_ID}.nar"));
        let zstd_name = OsString::from(format!("{TEST_ZSTD_ID}.nar.zst"));
        fs::write(directory.path().join("nar").join(&raw_name), b"raw")
            .expect("raw NAR should be written");
        fs::write(directory.path().join("nar").join(&zstd_name), b"zstd")
            .expect("Zstd NAR should be written");

        let raw_entry = Entry {
            last_use: UNIX_EPOCH,
            store: StoreHash::parse(TEST_STORE_HASH).expect("store hash should parse"),
            store_path: format!("/nix/store/{TEST_STORE_HASH}-narjar"),
            references: Vec::new(),
            narinfo_name: OsString::from(format!("{TEST_STORE_HASH}.narinfo")),
            nar_name: raw_name.clone(),
            narinfo_bytes: 9,
            nar_bytes: 3,
            raw_nar_name: raw_name.clone(),
            raw_nar_bytes: 3,
            modified: SystemTime::now(),
            protected: false,
        };
        let compressed_entry = Entry {
            last_use: UNIX_EPOCH,
            store: StoreHash::parse(TEST_SECOND_STORE_HASH)
                .expect("second store hash should parse"),
            store_path: format!("/nix/store/{TEST_SECOND_STORE_HASH}-narjar"),
            references: Vec::new(),
            narinfo_name: OsString::from(format!("{TEST_SECOND_STORE_HASH}.narinfo")),
            nar_name: zstd_name,
            narinfo_bytes: 9,
            nar_bytes: 4,
            raw_nar_name: raw_name,
            raw_nar_bytes: 3,
            modified: SystemTime::now(),
            protected: false,
        };
        fs::write(directory.path().join(&raw_entry.narinfo_name), b"published")
            .expect("raw narinfo should be written");
        fs::write(
            directory.path().join(&compressed_entry.narinfo_name),
            b"published",
        )
        .expect("compressed narinfo should be written");
        (directory, storage, vec![raw_entry, compressed_entry])
    }

    #[test]
    fn orphan_scan_distinguishes_raw_and_xz_objects_with_the_same_hash() {
        let (directory, storage, mut entry) = pair_fixture();
        let nar_directory = directory.path().join("nar");
        let raw_name = format!("{TEST_NAR_ID}.nar");
        let xz_name = format!("{TEST_NAR_ID}.nar.xz");
        fs::rename(nar_directory.join(&raw_name), nar_directory.join(&xz_name))
            .expect("rename fixture to XZ object");
        fs::write(nar_directory.join(&raw_name), b"raw").expect("write raw object");
        entry.nar_name = OsString::from(xz_name);
        entry.raw_nar_name = entry.nar_name.clone();
        entry.raw_nar_bytes = 3;

        let orphans = scan_orphans(&storage, &[entry]).expect("scan orphans");

        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].name, OsString::from(raw_name));
    }

    #[test]
    fn gc_unifies_shared_raw_and_output_references() {
        let (directory, storage, entries) = mixed_pair_fixture();
        let raw_path = directory
            .path()
            .join("nar")
            .join(format!("{TEST_NAR_ID}.nar"));
        let zstd_path = directory
            .path()
            .join("nar")
            .join(format!("{TEST_ZSTD_ID}.nar.zst"));

        let result = apply(&storage, &entries, &[0]).expect("first entry should be evicted");
        assert_eq!(result, (1, 0));
        assert!(
            !directory
                .path()
                .join(format!("{TEST_STORE_HASH}.narinfo"))
                .exists()
        );
        assert!(raw_path.exists(), "protected entry still needs its raw NAR");
        assert!(
            zstd_path.exists(),
            "protected entry still needs its output NAR"
        );
    }

    #[test]
    fn gc_deletes_shared_payloads_once_in_either_eviction_order() {
        for selected in [[0, 1], [1, 0]] {
            let (directory, storage, entries) = mixed_pair_fixture();
            let result = apply(&storage, &entries, &selected).expect("entries should be evicted");
            assert_eq!(result, (2, 1));
            assert!(
                !directory
                    .path()
                    .join(format!("nar/{TEST_NAR_ID}.nar"))
                    .exists()
            );
            assert!(
                !directory
                    .path()
                    .join(format!("nar/{TEST_ZSTD_ID}.nar.zst"))
                    .exists()
            );
        }
    }

    #[test]
    fn gc_projection_does_not_double_count_a_raw_only_payload() {
        let (directory, storage, entry) = pair_fixture();
        let entries = [entry];
        assert_eq!(total_bytes(&entries), 12);
        assert_eq!(projected_published_bytes(&entries, &[0]), 0);
        drop(storage);
        drop(directory);
    }

    #[test]
    fn collection_preserves_an_unrelated_live_publication_journal() {
        use crate::cache::storage::publication::PublishTarget;

        let directory = tempfile::tempdir().unwrap();
        let storage = initialize_storage(directory.path()).unwrap();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let publication = storage
            .begin_publication(PublishTarget::CacheInfo, |_| Ok(()))
            .unwrap();
        let journals = directory.path().join(".narjar-transactions");
        let before = fs::read_dir(&journals)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(before.len(), 1, "a staged publication owns a live journal");

        // Exercise the collector core independently of admission; public entry points
        // refuse this live publication rather than granting a collection snapshot.
        let coordinator = super::super::collection::CollectionCoordinator::default();

        let report = run_flat_gc(
            GcOptions {
                retention: Default::default(),
                max_bytes: None,
                target_bytes: Some(0),
                max_age: None,
                min_age: Duration::ZERO,
                protected_roots: ProtectedRoots::default(),
                mode: GcMode::Apply,
                backend: StorageBackend::Flat,
            },
            &storage,
            &trusted,
            Some(0),
            CollectionAccess::Offline(coordinator.snapshot().unwrap()),
            |_, _| Ok(Vec::new()),
        )
        .unwrap();

        assert_eq!(report.report.deleted_narinfos, 0);
        assert!(
            journals.join(&before[0]).exists(),
            "collection must not clear another operation's recovery evidence"
        );
        assert!(
            storage.recovery_required().unwrap(),
            "only exclusive recovery may certify the cache as clean"
        );
        drop(publication);
        assert!(
            !journals.join(&before[0]).exists(),
            "the publication still owns cancellation of its journal"
        );
    }

    fn age_publication(directory: &Path, entry: &Entry) {
        let old = SystemTime::now() - ONLINE_GC_GRACE - Duration::from_secs(1);
        crate::cache::test_support::set_fixture_modified_time(
            directory.join(&entry.narinfo_name),
            old,
        )
        .unwrap();
        crate::cache::test_support::set_fixture_modified_time(
            directory.join("nar").join(&entry.nar_name),
            old,
        )
        .unwrap();
    }

    fn scannable_pair_fixture() -> (tempfile::TempDir, Storage, Entry) {
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};
        let (directory, storage, mut entry) = pair_fixture();
        let hash = NarHash::from_digest(sha2::Sha256::digest(b"nar").into());
        let name = OsString::from(NarFileName::raw(hash).to_string());
        fs::rename(
            directory.path().join("nar").join(&entry.nar_name),
            directory.path().join("nar").join(&name),
        )
        .unwrap();
        entry.nar_name = name.clone();
        entry.raw_nar_name = name;
        let key = SigningKey::from_bytes(&[7; 32]);
        let fingerprint = format!("1;{};sha256:{hash};3;", entry.store_path);
        let signature = BASE64.encode(&key.sign(fingerprint.as_bytes()).to_bytes());
        let bytes = format!(
            "StorePath: {}\nURL: nar/{}\nCompression: none\nFileHash: sha256:{hash}\nFileSize: 3\nNarHash: sha256:{hash}\nNarSize: 3\nReferences: \nSig: online-gc:{signature}\n",
            entry.store_path,
            entry.nar_name.to_str().unwrap()
        );
        fs::write(directory.path().join(&entry.narinfo_name), &bytes).unwrap();
        fs::write(
            directory.path().join("trusted-public-keys"),
            format!(
                "online-gc:{}\n",
                BASE64.encode(key.verifying_key().as_bytes())
            ),
        )
        .unwrap();
        entry.narinfo_bytes = bytes.len() as u64;
        (directory, storage, entry)
    }

    fn online_options() -> GcOptions {
        GcOptions {
            retention: Default::default(),
            max_bytes: None,
            target_bytes: Some(0),
            max_age: None,
            min_age: Duration::ZERO,
            protected_roots: ProtectedRoots::default(),
            mode: GcMode::Apply,
            backend: StorageBackend::Flat,
        }
    }

    fn write_signed_raw_metadata(
        root: &Path,
        store: &str,
        identity: crate::cache::object::NarIdentity,
        references: Vec<String>,
    ) {
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut metadata = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{store}-narjar"),
            None,
            None,
            identity,
            references,
            Vec::new(),
        )
        .unwrap();
        metadata.add_signature(format!(
            "online-gc:{}",
            BASE64.encode(
                &key.sign(metadata.claims().fingerprint().as_bytes())
                    .to_bytes()
            )
        ));
        fs::write(
            root.join(format!("{store}.narinfo")),
            metadata
                .serialize(NarRepresentation::Raw(identity))
                .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn cache_http_requests_complete_while_gc_is_paused_after_a_real_metadata_unlink() {
        use std::{
            io::{Read, Write},
            net::{TcpListener, TcpStream},
            sync::mpsc,
        };
        let (directory, storage, original) = scannable_pair_fixture();
        let hash = NarHash::from_digest(sha2::Sha256::digest(b"nar").into());
        write_signed_raw_metadata(
            directory.path(),
            TEST_SECOND_STORE_HASH,
            crate::cache::object::NarIdentity::new(hash, crate::cache::object::NarSize::new(3)),
            Vec::new(),
        );
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let entries = scan(&storage, &trusted).unwrap();
        let selected = [entries
            .iter()
            .position(|entry| entry.store == original.store)
            .unwrap()];
        let retiring = retiring_flat_objects(&entries, &selected, &[], &[]);
        let permit = storage
            .collection
            .snapshot()
            .unwrap()
            .authorize_retirement(ObjectSelection::Objects(retiring))
            .unwrap();
        fs::create_dir_all(directory.path().join("auth")).unwrap();
        let authorizer =
            crate::cache::auth::Authorizer::load(&Directory::open(directory.path()).unwrap())
                .unwrap();
        let metrics = crate::cache::metrics::Metrics::default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let nar = format!("/nar/{}", original.nar_name.to_str().unwrap());
        let requests = [
            ("GET", format!("/{TEST_STORE_HASH}.narinfo"), "", 404),
            ("GET", format!("/{TEST_SECOND_STORE_HASH}.narinfo"), "", 200),
            ("GET", nar.clone(), "", 200),
            ("HEAD", nar.clone(), "", 200),
            ("GET", nar, "Range: bytes=1-2\r\n", 206),
            ("GET", "/healthz".into(), "", 200),
            ("GET", "/metrics".into(), "", 200),
        ];
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let storage = &storage;
        let entries = &entries;
        let selected = &selected;
        std::thread::scope(|scope| {
            let collection = scope.spawn(move || {
                let _permit = permit;
                apply_with_checkpoint(
                    storage,
                    entries,
                    selected,
                    AdvertisementRemovalContext::Collection(&_permit),
                    |boundary| {
                        if boundary == FailurePoint::AfterNarinfoSyncBeforeNarDelete {
                            entered_tx.send(()).unwrap();
                            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        }
                        Ok(())
                    },
                )
                .unwrap()
            });
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                !directory.path().join(&original.narinfo_name).exists(),
                "the pass must have really deleted metadata"
            );
            let http = scope.spawn(|| {
                for _ in &requests {
                    let (stream, _) = listener.accept().unwrap();
                    let request = crate::cache::http_server::Request::read(stream).unwrap();
                    drop(crate::http::respond(
                        request,
                        crate::http::ReadContext {
                            setup: None,
                            storage,
                            source: &crate::http::ReadSource::FlatCache,
                        },
                        &authorizer,
                        &metrics,
                        0,
                    ));
                }
            });
            for (method, path, headers, status) in &requests {
                let mut client = TcpStream::connect(address).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                write!(client, "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\r\n").unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).unwrap();
                assert!(
                    response.starts_with(&format!("HTTP/1.1 {status}")),
                    "{method} {path}: {response}"
                );
                if *status == 206 {
                    assert!(response.ends_with("ar"));
                }
                assert!(
                    !collection.is_finished(),
                    "every HTTP response must complete before deletion resumes"
                );
            }
            http.join().unwrap();
            release_tx.send(()).unwrap();
            assert_eq!(
                collection.join().unwrap(),
                (1, 0),
                "the retained entry shares the raw payload"
            );
        });
    }

    #[test]
    fn online_collection_preserves_pre_restart_advertisements_during_startup_grace() {
        let (directory, storage, entry) = scannable_pair_fixture();
        age_publication(directory.path(), &entry);
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let report = run_online(online_options(), &storage, &trusted).unwrap();
        assert_eq!(report.deleted_narinfos, 0);
        assert_eq!(report.protected, 1);
        assert!(directory.path().join(&entry.narinfo_name).exists());
        assert!(directory.path().join("nar").join(&entry.nar_name).exists());
    }

    #[test]
    fn a_completed_advertisement_protects_aged_metadata_and_its_payload() {
        let (directory, mut storage, entry) = scannable_pair_fixture();
        age_publication(directory.path(), &entry);
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let advertisement = storage
            .read_advertised_narinfo(&entry.store)
            .unwrap()
            .unwrap();
        assert!(!advertisement.bytes.is_empty());
        let snapshot = storage.collection.snapshot().unwrap();
        assert!(
            snapshot
                .protection
                .contains(ProtectedObject::Publication(entry.store))
        );
        drop(snapshot);
        drop(advertisement);
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let report = run_online(online_options(), &storage, &trusted).unwrap();
        assert_eq!(report.protected, 1);
        assert_eq!(report.deleted_narinfos, 0);
        assert!(directory.path().join("nar").join(&entry.nar_name).exists());
    }

    #[test]
    fn initial_advertisement_protection_traverses_every_dependency_without_an_explicit_root_file() {
        struct Node {
            store: StoreHash,
            path: String,
            references: Vec<String>,
            protected: bool,
        }
        let hashes = [
            "00000000000000000000000000000000",
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
        ];
        let mut nodes = hashes
            .iter()
            .enumerate()
            .map(|(index, hash)| Node {
                store: StoreHash::parse(hash).unwrap(),
                path: format!("/nix/store/{hash}-node"),
                references: hashes
                    .get(index + 1)
                    .into_iter()
                    .map(|hash| (*hash).to_owned())
                    .collect(),
                protected: index == 0,
            })
            .collect::<Vec<_>>();
        let report = protect(&mut nodes, &ProtectedRoots::default(), |node| {
            ProtectionNode {
                store: &node.store,
                store_path: &node.path,
                references: &node.references,
                protected: &mut node.protected,
            }
        });
        assert_eq!(
            report.protected, 3,
            "advertising A must retain A -> B -> C for substitution"
        );
        assert!(nodes.iter().all(|node| node.protected));
    }

    #[test]
    fn advertising_a_signed_root_retains_its_whole_closure_for_both_storage_backends() {
        use crate::cache::{
            narinfo::NarInfoMetadata,
            object::{NarIdentity, NarSize},
        };
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};

        for backend in std::iter::once(SupportedStorageBackend::FLAT)
            .chain(SupportedStorageBackend::try_from(StorageBackend::Chunked).ok())
        {
            let directory = tempfile::tempdir().unwrap();
            let mut storage =
                CacheCreation::prepare(&Directory::open(directory.path()).unwrap(), backend)
                    .unwrap()
                    .create_or_complete()
                    .unwrap();
            let key = SigningKey::from_bytes(&[7; 32]);
            fs::write(
                directory.path().join("trusted-public-keys"),
                format!(
                    "online-gc:{}\n",
                    BASE64.encode(key.verifying_key().as_bytes())
                ),
            )
            .unwrap();
            let paths = [
                "00000000000000000000000000000000",
                "11111111111111111111111111111111",
                "22222222222222222222222222222222",
            ]
            .map(|hash| format!("/nix/store/{hash}-node"));
            let payloads: [&[u8]; 3] = [b"first", b"second", b"third"];
            let old = SystemTime::now() - ONLINE_GC_GRACE - Duration::from_secs(1);
            for (index, raw) in payloads.into_iter().enumerate() {
                let identity = NarIdentity::new(
                    NarHash::from_digest(sha2::Sha256::digest(raw).into()),
                    NarSize::new(raw.len() as u64),
                );
                storage
                    .publish_nar(
                        NarFileName::raw(identity.hash()),
                        io::Cursor::new(raw),
                        raw.len() as u64,
                        NarUploadPolicy::new(1024, 0),
                    )
                    .unwrap();
                let references = paths.get(index + 1).into_iter().cloned().collect();
                let mut metadata = NarInfoMetadata::from_store_metadata(
                    paths[index].clone(),
                    None,
                    None,
                    identity,
                    references,
                    Vec::new(),
                )
                .unwrap();
                metadata.add_signature(format!(
                    "online-gc:{}",
                    BASE64.encode(
                        &key.sign(metadata.claims().fingerprint().as_bytes())
                            .to_bytes()
                    )
                ));
                storage
                    .publish_narinfo_with_claims(
                        metadata.claims(),
                        metadata
                            .serialize(NarRepresentation::Raw(identity))
                            .unwrap(),
                    )
                    .unwrap();
                let metadata_path = directory
                    .path()
                    .join(format!("{}.narinfo", metadata.claims().store().as_str()));
                crate::cache::test_support::set_fixture_modified_time(metadata_path, old).unwrap();
            }
            // Model an aged daemon: reset only the test coordinator, not content or signatures.
            storage.collection =
                super::super::collection::CollectionCoordinator::without_startup_grace();
            let root = StoreHash::parse(TEST_STORE_HASH).unwrap();
            drop(storage.read_advertised_narinfo(&root).unwrap().unwrap());
            let trusted =
                TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
            let mut options = online_options();
            options.backend = backend.backend();
            let report = run_online(options, &storage, &trusted).unwrap();
            assert_eq!(report.protected, 3, "{:?}: A -> B -> C", backend.backend());
            assert_eq!(report.deleted_narinfos, 0);
            assert!(!report.target_met);
            for raw in payloads {
                let hash = NarHash::from_digest(sha2::Sha256::digest(raw).into());
                let mut reader = storage
                    .open_nar_range(NarFileName::raw(hash), 0..raw.len() as u64)
                    .unwrap()
                    .unwrap();
                let mut received = Vec::new();
                std::io::Read::read_to_end(&mut reader.body, &mut received).unwrap();
                assert_eq!(received, raw);
            }
        }
    }

    #[test]
    fn retirement_withdraws_transitive_dependents_but_not_unrelated_metadata() {
        let stores = [
            "00000000000000000000000000000000",
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
            "33333333333333333333333333333333",
        ]
        .map(|hash| StoreHash::parse(hash).unwrap());
        let paths = stores.map(|store| format!("/nix/store/{}-node", store.as_str()));
        let refs = [
            vec![stores[1].as_str().to_owned()],
            vec![paths[2].clone()],
            vec![paths[0].clone()],
            Vec::new(),
        ];
        let nodes = (0..stores.len()).map(|index| {
            (
                &stores[index],
                paths[index].as_str(),
                refs[index].as_slice(),
            )
        });
        let retiring = retiring_publications(nodes, std::iter::once(stores[2]));
        assert_eq!(
            retiring,
            stores[..3]
                .iter()
                .copied()
                .map(ProtectedObject::Publication)
                .collect(),
            "mixed full paths/hash aliases and cycles must withdraw A and B while C retires; unrelated D stays available"
        );
    }

    #[test]
    fn flat_reads_with_missing_lease_evidence_remain_available_and_conservatively_protected() {
        let (directory, mut storage, entry) = scannable_pair_fixture();
        age_publication(directory.path(), &entry);
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let advertised = storage
            .read_advertised_narinfo(&entry.store)
            .expect("flat reads must tolerate missing evidence from an interrupted publication")
            .unwrap();
        assert!(!advertised.bytes.is_empty());
        drop(advertised);
        assert!(matches!(
            storage.advertisement_evidence(entry.store).unwrap(),
            super::super::advertisement::AdvertisementEvidence::Missing
        ));
        // Clear in-memory read protection to test GC's handling of missing retention records.
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let report = run_online(online_options(), &storage, &trusted).unwrap();
        assert_eq!(report.deleted_narinfos, 0);
        assert!(directory.path().join(&entry.narinfo_name).exists());
        assert!(directory.path().join("nar").join(&entry.nar_name).exists());
    }

    #[test]
    fn renewed_aged_publication_survives_gc_after_transient_read_grace_expires() {
        let (directory, mut storage, victim) = scannable_pair_fixture();
        age_publication(directory.path(), &victim);
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
            3.into(),
        );
        let retained = StoreHash::parse(TEST_SECOND_STORE_HASH).unwrap();
        write_signed_raw_metadata(
            directory.path(),
            TEST_SECOND_STORE_HASH,
            identity,
            Vec::new(),
        );
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        [victim.store, retained].into_iter().for_each(|store| {
            storage.record_publication_lease(store, identity).unwrap();
            storage.expire_advertisement_lease_for_test(store).unwrap();
        });
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let retained_entry = scan(&storage, &trusted)
            .unwrap()
            .into_iter()
            .find(|entry| entry.store == retained)
            .unwrap();
        age_publication(directory.path(), &retained_entry);
        let mut options = online_options();
        options.target_bytes = None;
        options.max_age = Some(ONLINE_GC_GRACE);
        let access = CollectionAccess::Online(storage.collection.snapshot().unwrap())
            .with_durable_protection(storage.advertisement_protection(SystemTime::now()).unwrap());
        let pass = run_flat_gc(
            options,
            &storage,
            &trusted,
            None,
            access,
            |storage, trusted| {
                let entries = scan(storage, trusted)?;
                drop(storage.read_advertised_narinfo(&retained)?.unwrap());
                storage.collection.expire_transient_protection_for_test();
                Ok(entries)
            },
        )
        .expect("replacement renewal of retained metadata must not abort online collection");
        let report = pass.finish(&storage, GcMode::Apply).unwrap();
        assert_eq!(report.deleted_narinfos, 1);
        assert!(!directory.path().join(&victim.narinfo_name).exists());
        assert!(
            directory
                .path()
                .join(format!("{TEST_SECOND_STORE_HASH}.narinfo"))
                .exists()
        );
        assert!(directory.path().join("nar").join(&victim.nar_name).exists());
        assert!(
            storage
                .advertisement_protection(SystemTime::now())
                .unwrap()
                .protects(ProtectedObject::Publication(retained))
        );
    }

    #[test]
    fn publication_lease_recording_during_online_gc_still_invalidates_the_scan() {
        let (directory, mut storage, victim) = scannable_pair_fixture();
        age_publication(directory.path(), &victim);
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(b"nar").into()),
            3.into(),
        );
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(3600).unwrap(), 0)
            .unwrap();
        storage
            .record_publication_lease(victim.store, identity)
            .unwrap();
        storage
            .expire_advertisement_lease_for_test(victim.store)
            .unwrap();
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let access = CollectionAccess::Online(storage.collection.snapshot().unwrap())
            .with_durable_protection(storage.advertisement_protection(SystemTime::now()).unwrap());
        let result = run_flat_gc(
            online_options(),
            &storage,
            &trusted,
            Some(0),
            access,
            |storage, trusted| {
                let entries = scan(storage, trusted)?;
                storage.record_publication_lease(victim.store, identity)?;
                Ok(entries)
            },
        );
        assert!(matches!(result, Err(StorageError::CollectionChanged)));
        assert!(directory.path().join(&victim.narinfo_name).exists());
        assert!(directory.path().join("nar").join(&victim.nar_name).exists());
    }

    #[test]
    fn online_collection_aborts_before_unlink_when_publication_changes_the_scan() {
        let (directory, storage, entry) = scannable_pair_fixture();
        age_publication(directory.path(), &entry);
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let access = CollectionAccess::Online(storage.collection.snapshot().unwrap());
        let result = run_flat_gc(
            online_options(),
            &storage,
            &trusted,
            Some(0),
            access,
            |storage, trusted| {
                let entries = scan(storage, trusted)?;
                storage.publish_cache_info(io::Cursor::new(
                    b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n",
                ))?;
                Ok(entries)
            },
        );
        assert!(matches!(result, Err(StorageError::CollectionChanged)));
        assert!(directory.path().join(&entry.narinfo_name).exists());
        assert!(directory.path().join("nar").join(&entry.nar_name).exists());
        assert!(
            storage.collection.snapshot().is_ok(),
            "an invalidated pass releases its capability"
        );
    }

    #[test]
    fn advertisements_during_collection_defer_only_deletion_of_their_dependencies() {
        for depends_on_victim in [false, true] {
            let (directory, mut storage, victim) = scannable_pair_fixture();
            age_publication(directory.path(), &victim);
            let hash = NarHash::from_digest(sha2::Sha256::digest(b"nar").into());
            write_signed_raw_metadata(
                directory.path(),
                TEST_SECOND_STORE_HASH,
                crate::cache::object::NarIdentity::new(hash, crate::cache::object::NarSize::new(3)),
                depends_on_victim
                    .then(|| victim.store_path.clone())
                    .into_iter()
                    .collect(),
            );
            storage.collection =
                super::super::collection::CollectionCoordinator::without_startup_grace();
            let trusted =
                TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
            let mut options = online_options();
            options.target_bytes = None;
            options.max_age = Some(ONLINE_GC_GRACE);
            let access = CollectionAccess::Online(storage.collection.snapshot().unwrap());
            let result = run_flat_gc(
                options,
                &storage,
                &trusted,
                None,
                access,
                |storage, trusted| {
                    let entries = scan(storage, trusted)?;
                    let retained = StoreHash::parse(TEST_SECOND_STORE_HASH).unwrap();
                    for _ in 0..16 {
                        drop(storage.read_advertised_narinfo(&retained)?.unwrap());
                    }
                    Ok(entries)
                },
            );
            let pass =
                result.expect("reads observed during scanning must update candidate protection");
            if depends_on_victim {
                assert_eq!(
                    pass.report.deleted_narinfos, 0,
                    "the protected dependent and its dependency must be excluded before selection"
                );
                assert!(directory.path().join(&victim.narinfo_name).exists());
            } else {
                assert_eq!(pass.report.deleted_narinfos, 1);
                assert!(!directory.path().join(&victim.narinfo_name).exists());
            }
            assert!(
                directory
                    .path()
                    .join(format!("{TEST_SECOND_STORE_HASH}.narinfo"))
                    .exists()
            );
            assert!(
                directory.path().join("nar").join(&victim.nar_name).exists(),
                "the retained publication still needs its shared canonical payload"
            );
        }
    }

    #[test]
    fn online_collection_never_cleans_an_active_publication_journal() {
        let (directory, storage, _entry) = scannable_pair_fixture();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let publication = storage
            .begin_publication(super::super::publication::PublishTarget::CacheInfo, |_| {
                Ok(())
            })
            .unwrap();
        let journals = directory.path().join(".narjar-transactions");
        assert_eq!(fs::read_dir(&journals).unwrap().count(), 1);
        assert!(matches!(
            run_online(online_options(), &storage, &trusted),
            Err(StorageError::CollectionBusy)
        ));
        assert_eq!(fs::read_dir(&journals).unwrap().count(), 1);
        drop(publication);
        assert_eq!(fs::read_dir(&journals).unwrap().count(), 0);
    }

    #[test]
    fn offline_collection_cannot_bypass_daemon_owned_publication_or_another_scan() {
        let (directory, storage, _) = scannable_pair_fixture();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let recovered = storage.recover_for_mutation(&trusted).unwrap();
        let publication = storage
            .begin_publication(super::super::publication::PublishTarget::CacheInfo, |_| {
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            run_dry_run(online_options(), &storage, &trusted),
            Err(StorageError::CollectionBusy)
        ));
        assert!(matches!(
            run_apply(online_options(), &recovered, &trusted),
            Err(StorageError::CollectionBusy)
        ));
        drop(publication);
        let scanning = storage.collection.snapshot().unwrap();
        assert!(matches!(
            run_dry_run(online_options(), &storage, &trusted),
            Err(StorageError::CollectionBusy)
        ));
        assert!(matches!(
            run_online(online_options(), &storage, &trusted),
            Err(StorageError::CollectionBusy)
        ));
        drop(scanning);
        assert!(run_dry_run(online_options(), &storage, &trusted).is_ok());
    }

    #[test]
    fn online_collection_projection_matches_deletion_without_certifying_offline_recovery() {
        let (directory, mut storage, entry) = scannable_pair_fixture();
        age_publication(directory.path(), &entry);
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let journals = directory.path().join(".narjar-transactions");
        let before_journals = fs::read_dir(&journals).unwrap().count();
        assert_eq!(before_journals, 0);
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let report = run_online(online_options(), &storage, &trusted).unwrap();
        assert_eq!(report.deleted_narinfos, 1);
        assert_eq!(report.deleted_nars, 1);
        let remaining = scan(&storage, &trusted).unwrap();
        let orphans = scan_orphans(&storage, &remaining).unwrap();
        assert_eq!(
            report.after_bytes,
            total_bytes(&remaining) + orphan_bytes(&orphans)
        );
        assert_eq!(report.after_bytes, 0);
        assert!(report.target_met);
        assert_eq!(fs::read_dir(&journals).unwrap().count(), before_journals);
        assert!(storage.recovery_required().unwrap());
    }

    #[test]
    fn online_collection_preserves_the_destination_needed_by_an_unresolved_published_journal() {
        let (directory, mut storage, entry) = scannable_pair_fixture();
        age_publication(directory.path(), &entry);
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let mut transaction = storage
            .recovery
            .begin(Path::new("nar/.tmp/nar-123-0000000000000001.part"))
            .unwrap();
        transaction
            .transition(super::super::recovery::PublicationState::Streaming)
            .unwrap();
        transaction
            .transition(super::super::recovery::PublicationState::Validated)
            .unwrap();
        transaction
            .transition(super::super::recovery::PublicationState::Published(
                super::super::location::StorePath::parse(&Path::new("nar").join(&entry.nar_name))
                    .unwrap(),
            ))
            .unwrap();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        assert!(matches!(
            run_online(online_options(), &storage, &trusted),
            Err(StorageError::CollectionBusy)
        ));
        assert!(directory.path().join("nar").join(&entry.nar_name).exists());
        drop(transaction);
        assert!(
            storage.recover_for_mutation(&trusted).is_ok(),
            "deferring collection preserves the recorded destination for restart recovery"
        );
    }

    #[test]
    fn an_accepted_raw_upload_survives_orphan_collection_until_metadata_arrives() {
        let directory = tempfile::tempdir().unwrap();
        let mut storage = initialize_storage(directory.path()).unwrap();
        storage.collection =
            super::super::collection::CollectionCoordinator::without_startup_grace();
        let raw = b"upload awaiting a separate narinfo PUT";
        let hash = NarHash::from_digest(sha2::Sha256::digest(raw).into());
        let name = NarFileName::raw(hash);
        storage
            .publish_nar(
                name,
                io::Cursor::new(raw),
                raw.len() as u64,
                NarUploadPolicy::new(1024, 0),
            )
            .unwrap();
        let path = directory.path().join("nar").join(name.to_string());
        crate::cache::test_support::set_fixture_modified_time(
            &path,
            SystemTime::now() - ONLINE_GC_GRACE - Duration::from_secs(1),
        )
        .unwrap();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let report = run_online(online_options(), &storage, &trusted).unwrap();
        assert_eq!(report.orphaned, 1);
        assert_eq!(report.eligible, 0);
        assert_eq!(report.deleted_orphans, 0);
        assert_eq!(fs::read(path).unwrap(), raw);
    }

    #[test]
    fn an_open_flat_reader_finishes_after_gc_unlinks_its_payload() {
        use std::io::Read;

        let (directory, storage, entry) = pair_fixture();
        let name = NarFileName::raw(NarHash::parse(TEST_NAR_ID).unwrap());
        let mut reader = storage.open_nar(name).unwrap().unwrap();
        let mut prefix = [0; 1];
        reader.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"n");

        assert_eq!(apply(&storage, &[entry], &[0]).unwrap(), (1, 1));
        assert!(storage.open_nar(name).unwrap().is_none());
        assert!(
            !directory
                .path()
                .join(format!("{TEST_STORE_HASH}.narinfo"))
                .exists()
        );

        let mut remaining = Vec::new();
        reader.read_to_end(&mut remaining).unwrap();
        assert_eq!(
            remaining, b"ar",
            "unlink must not interrupt an opened reader"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn online_chunked_gc_does_not_claim_preserved_unknown_files_as_reclaimed() {
        let directory = tempfile::tempdir().unwrap();
        let storage = initialize_chunked_storage(directory.path()).unwrap();
        let trusted = TrustedPublicKeys::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let shard = directory
            .path()
            .join(super::super::CHUNK_DIRECTORY)
            .join("aa");
        fs::create_dir(&shard).unwrap();
        let files = [
            directory.path().join("nar/unknown"),
            directory
                .path()
                .join(super::super::MANIFEST_DIRECTORY)
                .join("unknown"),
            shard.join("unknown"),
        ];
        files
            .iter()
            .for_each(|path| fs::write(path, b"preserve me").unwrap());
        for mode in [GcMode::DryRun, GcMode::Apply] {
            let mut options = online_options();
            options.backend = StorageBackend::Chunked;
            options.mode = mode;
            let report = run_online(options, &storage, &trusted).unwrap();
            assert_eq!(report.before_bytes, 33);
            assert_eq!(
                report.after_bytes, 33,
                "the sweep leaves all three unknown files intact"
            );
            assert_eq!(report.evicted_bytes, 0);
            assert_eq!(report.eligible_bytes, 0);
            assert_eq!(report.orphaned_bytes, 0);
            assert!(!report.target_met);
            files
                .iter()
                .for_each(|path| assert_eq!(fs::read(path).unwrap(), b"preserve me"));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn chunked_gc_sweeps_unreferenced_manifests_and_chunks() {
        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage =
            initialize_chunked_storage(directory.path()).expect("storage should initialize");
        let raw = vec![b'x'; 100_000];
        let hash = NarHash::from_digest(sha2::Sha256::digest(&raw).into());
        storage
            .publish_nar(
                NarFileName::raw(hash),
                io::Cursor::new(&raw),
                raw.len() as u64,
                NarUploadPolicy::new(raw.len() as u64, 0),
            )
            .expect("chunked NAR should be published");
        let before = storage
            .chunk_store()
            .expect("chunked storage should expose its chunk store")
            .physical_bytes()
            .expect("chunked physical bytes should be readable");
        assert!(before.manifests > 0);
        assert!(before.chunks > 0);
        drop(storage);

        let report = run(
            directory.path(),
            GcOptions {
                retention: Default::default(),
                max_bytes: None,
                target_bytes: Some(0),
                max_age: None,
                min_age: Duration::ZERO,
                protected_roots: ProtectedRoots::default(),
                mode: GcMode::Apply,
                backend: StorageBackend::Chunked,
            },
        )
        .expect("chunked GC should complete");

        assert_eq!(report.deleted_narinfos, 0);
        assert_eq!(report.deleted_nars, 1);
        assert_eq!(report.deleted_orphans, 0);
        assert_eq!(report.after_bytes, 0);

        let reopened = initialize_chunked_storage(directory.path()).expect("storage should reopen");
        let after = reopened
            .chunk_store()
            .expect("chunked storage should expose its chunk store")
            .physical_bytes()
            .expect("chunked physical bytes should be readable");
        assert_eq!(after, Default::default());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn chunked_gc_preserves_recent_orphans_then_collects_them_after_the_grace() {
        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage = initialize_chunked_storage(directory.path()).expect("initialize storage");
        let raw = vec![b'x'; 100_000];
        let hash = NarHash::from_digest(sha2::Sha256::digest(&raw).into());
        storage
            .publish_nar(
                NarFileName::raw(hash),
                io::Cursor::new(&raw),
                raw.len() as u64,
                super::super::NarUploadPolicy::new(raw.len() as u64, 0),
            )
            .expect("publish payload without its later narinfo");
        let output = storage.layout.nar_path(hash);
        fs::write(&output, b"unreferenced output derivative")
            .expect("create an output orphan alongside the recent manifest");
        let manifest = storage
            .chunk_store()
            .unwrap()
            .manifest_files()
            .unwrap()
            .into_iter()
            .find(|manifest| manifest.hash == hash)
            .unwrap();
        let manifest_path = directory
            .path()
            .join(super::super::MANIFEST_DIRECTORY)
            .join(manifest.name);
        drop(storage);

        let grace = Duration::from_secs(24 * 60 * 60);
        let gc_options = |mode| GcOptions {
            retention: Default::default(),
            max_bytes: Some(1),
            target_bytes: Some(0),
            max_age: None,
            min_age: grace,
            protected_roots: ProtectedRoots::default(),
            mode,
            backend: StorageBackend::Chunked,
        };
        let recent_dry_run =
            run(directory.path(), gc_options(GcMode::DryRun)).expect("inspect recent orphan");
        assert_eq!(recent_dry_run.evicted, 0);
        assert_eq!(recent_dry_run.orphaned, 2);
        assert_eq!(recent_dry_run.eligible_bytes, 0);
        assert_eq!(recent_dry_run.orphaned_bytes, recent_dry_run.before_bytes);
        assert_eq!(recent_dry_run.after_bytes, recent_dry_run.before_bytes);

        let recent_apply =
            run(directory.path(), gc_options(GcMode::Apply)).expect("retain recent orphan");
        assert_eq!(recent_apply.after_bytes, recent_apply.before_bytes);
        assert!(output.exists());
        assert!(manifest_path.exists());

        let expired = SystemTime::now() - grace - Duration::from_secs(1);
        for path in [&output, &manifest_path] {
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(expired))
                .unwrap();
        }
        let expired_dry_run =
            run(directory.path(), gc_options(GcMode::DryRun)).expect("project expired orphans");
        assert_eq!(expired_dry_run.evicted, 2);
        assert_eq!(expired_dry_run.eligible_bytes, expired_dry_run.before_bytes);
        assert_eq!(expired_dry_run.orphaned_bytes, expired_dry_run.before_bytes);
        assert_eq!(expired_dry_run.after_bytes, 0);

        let expired_apply =
            run(directory.path(), gc_options(GcMode::Apply)).expect("collect expired orphans");
        assert_eq!(expired_apply.after_bytes, expired_dry_run.after_bytes);
        assert!(!output.exists());
        assert!(!manifest_path.exists());
        let reopened = initialize_chunked_storage(directory.path()).expect("reopen storage");
        assert_eq!(
            reopened.chunk_store().unwrap().physical_bytes().unwrap(),
            Default::default()
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn chunked_gc_collects_expired_manifests_without_reading_orphan_chunks() {
        for damage in ["truncated manifest", "missing chunk"] {
            let directory = tempfile::tempdir().expect("fixture directory should be created");
            let storage = initialize_chunked_storage(directory.path()).expect("initialize storage");
            let raw = vec![b'x'; 100_000];
            let hash = NarHash::from_digest(sha2::Sha256::digest(&raw).into());
            storage
                .publish_nar(
                    NarFileName::raw(hash),
                    io::Cursor::new(&raw),
                    raw.len() as u64,
                    super::super::NarUploadPolicy::new(raw.len() as u64, 0),
                )
                .expect("publish an orphan chunk manifest");
            let manifest = storage
                .chunk_store()
                .expect("chunked backend should be active")
                .manifest_files()
                .expect("list orphan manifests")
                .into_iter()
                .find(|manifest| manifest.hash == hash)
                .expect("orphan manifest should exist");
            let manifest_path = directory
                .path()
                .join(super::super::MANIFEST_DIRECTORY)
                .join(manifest.name);
            match damage {
                "truncated manifest" => {
                    fs::write(&manifest_path, b"truncated").expect("truncate orphan manifest");
                }
                "missing chunk" => {
                    let chunks = directory.path().join(super::super::CHUNK_DIRECTORY);
                    let shard = fs::read_dir(chunks)
                        .expect("list chunk shards")
                        .next()
                        .expect("at least one chunk shard")
                        .expect("read chunk shard")
                        .path();
                    let chunk = fs::read_dir(shard)
                        .expect("list shard chunks")
                        .next()
                        .expect("at least one chunk")
                        .expect("read chunk entry")
                        .path();
                    fs::remove_file(chunk).expect("remove one orphan chunk");
                }
                _ => unreachable!(),
            }
            drop(storage);

            let gc_options = |mode| GcOptions {
                retention: Default::default(),
                max_bytes: None,
                target_bytes: None,
                max_age: Some(Duration::ZERO),
                min_age: Duration::ZERO,
                protected_roots: ProtectedRoots::default(),
                mode,
                backend: StorageBackend::Chunked,
            };
            let dry_run = run(directory.path(), gc_options(GcMode::DryRun))
                .unwrap_or_else(|error| panic!("dry-run must collect {damage}: {error}"));
            assert_eq!(dry_run.evicted, 1, "{damage}");
            assert_eq!(dry_run.after_bytes, 0, "{damage}");

            let applied = run(directory.path(), gc_options(GcMode::Apply))
                .unwrap_or_else(|error| panic!("apply must collect {damage}: {error}"));
            assert_eq!(applied.after_bytes, dry_run.after_bytes, "{damage}");
            assert!(!manifest_path.exists(), "{damage}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn collecting_an_old_orphan_manifest_keeps_chunks_reachable_from_a_recent_nar() {
        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage = initialize_chunked_storage(directory.path()).expect("initialize storage");
        let first_nar = (0..2 * 1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let mut retained_nar = first_nar.clone();
        let last_byte = retained_nar.len() - 1;
        retained_nar[last_byte] ^= 1;
        let first_hash = NarHash::from_digest(sha2::Sha256::digest(&first_nar).into());
        let retained_hash = NarHash::from_digest(sha2::Sha256::digest(&retained_nar).into());
        for (hash, nar) in [(first_hash, &first_nar), (retained_hash, &retained_nar)] {
            storage
                .publish_nar(
                    NarFileName::raw(hash),
                    io::Cursor::new(nar),
                    nar.len() as u64,
                    super::super::NarUploadPolicy::new(nar.len() as u64, 0),
                )
                .expect("publish NAR into chunked storage");
        }

        let chunk_store = storage
            .chunk_store()
            .expect("chunked backend should be active");
        let manifests = chunk_store.manifest_files().expect("list chunk manifests");
        let orphan_manifest = manifests
            .iter()
            .find(|manifest| manifest.hash == first_hash)
            .expect("first NAR should have a manifest");
        let retained_manifest = manifests
            .iter()
            .find(|manifest| manifest.hash == retained_hash)
            .expect("retained NAR should have a manifest");
        let first_chunk_bytes = chunk_store
            .reachable_chunk_bytes([first_hash])
            .expect("measure chunks in orphan NAR");
        let retained_chunk_bytes = chunk_store
            .reachable_chunk_bytes([retained_hash])
            .expect("measure chunks in retained NAR");
        let shared_chunk_bytes = chunk_store
            .reachable_chunk_bytes([first_hash, retained_hash])
            .expect("measure chunks shared by both NARs");
        assert!(
            shared_chunk_bytes < first_chunk_bytes + retained_chunk_bytes,
            "fixture must contain at least one shared chunk"
        );
        let orphan_manifest_path = directory
            .path()
            .join(super::super::MANIFEST_DIRECTORY)
            .join(&orphan_manifest.name);
        let expired = SystemTime::now() - Duration::from_secs(2 * 24 * 60 * 60);
        fs::File::options()
            .write(true)
            .open(&orphan_manifest_path)
            .expect("open orphan manifest")
            .set_times(fs::FileTimes::new().set_modified(expired))
            .expect("age orphan manifest");

        let now = SystemTime::now();
        let entries = [ChunkedEntry {
            last_use: UNIX_EPOCH,
            store: StoreHash::parse(TEST_STORE_HASH).unwrap(),
            store_path: String::new(),
            references: Vec::new(),
            narinfo_name: OsString::from("retained.narinfo"),
            output_name: None,
            output_bytes: 0,
            raw_hash: retained_hash,
            manifest_bytes: retained_manifest.bytes,
            narinfo_bytes: 0,
            modified: now,
            protected: false,
        }];
        let orphans =
            scan_chunked_orphans(&storage, chunk_store, &entries).expect("find orphan manifest");
        assert_eq!(orphans.manifests.len(), 1);
        assert_eq!(orphans.manifests[0].hash, first_hash);
        let before_bytes =
            chunked_before_bytes(&storage, chunk_store, &entries).expect("measure chunked storage");
        let expected_reachable_chunk_bytes = chunk_store
            .reachable_chunk_bytes([retained_hash])
            .expect("measure chunks reachable from retained NAR");
        let selected = select_chunked(
            &storage.root,
            chunk_store,
            &entries,
            &orphans,
            before_bytes,
            RetentionPolicy::for_limits(
                before_bytes,
                Some(0),
                Some(before_bytes - 1),
                None,
                Duration::from_secs(24 * 60 * 60),
                now,
            ),
            &CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
        )
        .expect("select aged orphan manifest");
        assert_eq!(selected.manifests, vec![0]);
        assert!(
            selected.entries.is_empty(),
            "the recent NAR must be retained"
        );
        let projected_after = chunked_projected_bytes(chunk_store, &entries, &orphans, &selected)
            .expect("project retained manifest and chunks");
        assert_eq!(
            chunked_eligible_bytes(
                chunk_store,
                &entries,
                &orphans,
                now,
                Duration::from_secs(24 * 60 * 60),
                &CollectionAccess::Offline(storage.collection.snapshot().unwrap()),
            )
            .expect("measure uniquely reclaimable eligible bytes"),
            before_bytes - projected_after,
            "eligible accounting must deduplicate chunks shared with retained manifests"
        );
        assert_eq!(
            chunked_orphan_bytes(chunk_store, &entries, &orphans)
                .expect("measure orphan files and unreferenced chunks"),
            before_bytes
                - chunked_bytes_for_entries(chunk_store, &entries)
                    .expect("measure the retained publication"),
            "orphan accounting must exclude chunks still referenced by the live manifest"
        );

        let trusted =
            TrustedPublicKeys::load(&Directory::open(directory.path()).expect("open storage root"))
                .expect("load default trust configuration");
        storage
            .recover_for_mutation(&trusted)
            .expect("complete storage recovery before GC mutation");
        apply_chunked(&storage, chunk_store, &entries, &orphans, &selected)
            .expect("sweep the old manifest and its unreachable chunks");

        assert!(
            !orphan_manifest_path.exists(),
            "the aged unreferenced manifest should be removed"
        );
        assert!(
            chunk_store
                .manifest_files()
                .expect("list remaining manifests")
                .iter()
                .any(|manifest| manifest.hash == retained_hash),
            "the recent NAR manifest should remain"
        );
        assert_eq!(
            chunk_store
                .reachable_chunk_bytes([retained_hash])
                .expect("measure retained chunks after sweep"),
            expected_reachable_chunk_bytes,
            "GC must preserve every chunk reachable from the retained manifest"
        );
        let mut reconstructed = Vec::new();
        chunk_store
            .read_range(
                retained_hash,
                0..retained_nar.len() as u64,
                super::super::chunk_store::MAX_CHUNK_MANIFEST_BYTES,
                &mut reconstructed,
            )
            .expect("reconstruct the retained NAR after sweeping");
        assert_eq!(reconstructed, retained_nar);
    }

    #[cfg(unix)]
    #[test]
    fn sigterm_after_synced_gc_deletions_retains_recovery_state() {
        use std::{os::unix::process::ExitStatusExt, process::Command};

        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage = initialize_storage(directory.path()).expect("storage should initialize");
        let orphan = storage
            .layout
            .nar_path(NarHash::parse(TEST_NAR_ID).unwrap());
        fs::write(&orphan, b"orphan").expect("orphan should be written");
        drop(storage);

        let output = crate::native_store::gc::test_output(
            Command::new(std::env::current_exe().expect("test executable should be available"))
                .args(["sigterm_at_post_deletion_scan_probe", "--nocapture"])
                .env("NARJAR_GC_SIGTERM_PROBE_DATA", directory.path()),
        )
        .expect("GC interruption child should start");
        assert_eq!(
            output.status.signal(),
            Some(signal_hook::consts::SIGTERM),
            "{output:?}"
        );
        assert!(
            !orphan.exists(),
            "GC must delete the orphan before interruption"
        );
        assert!(
            directory.path().join(".narjar-recovery").exists(),
            "interrupted GC must retain recovery state"
        );

        let root = Directory::open(directory.path()).expect("storage root should reopen");
        let reopened = Storage::open(&root, SupportedStorageBackend::FLAT)
            .expect("lease should be released when the child terminates");
        assert!(reopened.recovery_required().unwrap());
        reopened
            .recover_for_mutation(&TrustedPublicKeys::default())
            .expect("interrupted GC should be recoverable");
        assert!(!reopened.recovery_required().unwrap());
        assert!(!directory.path().join(".narjar-recovery").exists());
    }

    #[cfg(unix)]
    #[test]
    fn sigterm_at_post_deletion_scan_probe() {
        let Some(path) = std::env::var_os("NARJAR_GC_SIGTERM_PROBE_DATA") else {
            return;
        };
        let root = Directory::open(Path::new(&path)).expect("probe root should open");
        let storage =
            Storage::open(&root, SupportedStorageBackend::FLAT).expect("probe storage should open");
        let trusted = TrustedPublicKeys::default();
        let recovered = storage
            .recover_for_mutation(&trusted)
            .expect("probe should start with recovered storage");
        let options = GcOptions {
            retention: Default::default(),
            max_bytes: None,
            target_bytes: Some(0),
            max_age: None,
            min_age: Duration::ZERO,
            protected_roots: ProtectedRoots::default(),
            mode: GcMode::Apply,
            backend: StorageBackend::Flat,
        };
        let mut scanned_before_deletion = false;
        run_flat_gc(
            options,
            recovered.storage(),
            &trusted,
            Some(0),
            CollectionAccess::Offline(recovered.storage().collection.snapshot().unwrap()),
            |storage, trusted| {
                match scanned_before_deletion {
                    false => {
                        scanned_before_deletion = true;
                        scan(storage, trusted)
                    }
                    true => {
                        assert!(
                            storage.recovery_required().unwrap(),
                            "GC cannot clear recovery before its post-deletion scan"
                        );
                        // This probe runs in its own child; parallel tests are not signaled.
                        signal_hook::low_level::raise(signal_hook::consts::SIGTERM)
                            .expect("SIGTERM should be raised in the GC probe");
                        panic!("SIGTERM must terminate the GC probe before completion");
                    }
                }
            },
        )
        .expect("probe must not complete GC");
        panic!("probe must terminate at the post-deletion scan");
    }

    #[test]
    fn deletion_boundaries_preserve_published_pair_invariant() {
        let points = [
            FailurePoint::BeforeNarinfoDelete,
            FailurePoint::AfterNarinfoDeleteBeforeSync,
            FailurePoint::AfterNarinfoSyncBeforeNarDelete,
            FailurePoint::AfterNarDeleteBeforeSync,
        ];

        for point in points {
            let (directory, storage, entry) = pair_fixture();
            let entries = [entry];

            assert!(apply_with_failure(&storage, &entries, &[0], Some(point)).is_err());
            assert!(
                !directory.path().join(&entries[0].narinfo_name).exists()
                    || directory
                        .path()
                        .join("nar")
                        .join(&entries[0].nar_name)
                        .exists()
            );
            assert!(
                storage
                    .recovery_required()
                    .expect("recovery state should be readable")
            );
            drop(storage);
            let reopened = initialize_storage(directory.path()).expect("storage should reopen");
            assert!(
                reopened
                    .recovery_required()
                    .expect("recovery state should be readable")
            );
        }
    }

    #[test]
    fn orphan_cleanup_failure_preserves_orphan() {
        let directory = tempfile::tempdir().expect("fixture directory should be created");
        let storage = initialize_storage(directory.path()).expect("storage should initialize");
        let nar = crate::cache::object::NarHash::parse(
            "0li9rfm1hh9f00632vd0m0ihhnmwn4yvqvwcvkrfbi47da5a80nl",
        )
        .expect("NAR hash should parse");
        let path = storage.layout.nar_path(nar);
        fs::write(&path, b"orphan").expect("orphan should be written");
        let orphan = Orphan {
            name: OsString::from(format!("{TEST_NAR_ID}.nar")),
            bytes: 6,
            modified: SystemTime::now(),
        };

        assert!(
            apply_orphans_with_failure(
                &storage,
                &[orphan],
                &[0],
                Some(FailurePoint::DuringOrphanCleanup),
            )
            .is_err()
        );
        assert!(path.exists());
    }
}
