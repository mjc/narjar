use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::TryLockError,
    time::Instant,
};

#[cfg(test)]
use std::sync::atomic::Ordering;

use crate::cache::nar_compression::encode_and_measure_nar;
use crate::cache::object::{
    CompressedNarIdentity, CompressionCodec, EncodedIdentity, EncodedSize, FileHash, NarFileName,
    NarIdentity, NarRepresentation, WireEncoding,
};
use crate::cache::records::{BoundedRegularFile, read_bounded_regular_file};

use super::chunk_store::{ChunkStore, ChunkedNarReader, MAX_CHUNK_MANIFEST_BYTES};
use super::collection::{ActivityLease, ProtectedObject};
use super::compression::{
    CapacityCheckedStagingWriter, encoded_file_matches, nar_file_size_matches,
};
use super::fs::{open_optional_at, read_dir_names, unlink_at};
use super::operations::{NarMatch, OwnedTemporary};
use super::publication::{NarUploadPolicy, PublishOutcome, PublishTarget, StorageError};
use super::receipt::CompressedNarReceipt;
use super::recovery::PublicationState;
use super::state::{PayloadStorage, Storage};
use super::typestate::{Streaming, Validated};
use super::{CleanupAction, EGRESS_RECEIPT_DIRECTORY, location::TemporaryPath};

pub(super) const MAX_EGRESS_RECEIPT_BYTES: u64 = 256;

/// A canonical NAR whose backing storage is durable and whose identity has been verified.
pub(crate) struct VerifiedCanonicalNar<'storage> {
    storage: &'storage Storage,
    source: StoredNarSource<'storage>,
    identity: NarIdentity,
    _activity: ActivityLease<'storage>,
}

enum StoredNarSource<'storage> {
    Flat(File),
    Chunked(&'storage ChunkStore),
}

pub(crate) enum NarReadBody<'storage> {
    File(File),
    ProtectedFile {
        file: File,
        _activity: ActivityLease<'storage>,
    },
    Chunked {
        reader: Box<ChunkedNarReader<'storage>>,
        _activity: ActivityLease<'storage>,
    },
}

impl Read for NarReadBody<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => file.read(buffer),
            Self::ProtectedFile { file, .. } => file.read(buffer),
            Self::Chunked { reader, .. } => reader.read(buffer),
        }
    }
}

impl<'storage> VerifiedCanonicalNar<'storage> {
    pub(crate) fn identity(&self) -> NarIdentity {
        self.identity
    }

    pub(super) fn storage(&self) -> &Storage {
        self.storage
    }

    fn reader(&self) -> Result<NarReadBody<'storage>, StorageError> {
        match &self.source {
            StoredNarSource::Flat(file) => {
                let mut file = file.try_clone()?;
                file.seek(SeekFrom::Start(0))?;
                Ok(NarReadBody::File(file))
            }
            StoredNarSource::Chunked(store) => {
                // Derivative generation must verify every immutable chunk
                // before encoding the declared canonical NAR.
                let reader = store
                    .open_verified_reader(
                        self.identity.hash(),
                        0..self.identity.size().get(),
                        MAX_CHUNK_MANIFEST_BYTES,
                    )
                    .map_err(|error| StorageError::Io(io::Error::other(error)))?;
                Ok(NarReadBody::Chunked {
                    reader: Box::new(reader),
                    _activity: self
                        .storage
                        .collection
                        .reader(super::collection::ProtectedObject::CanonicalNar(
                            self.identity.hash(),
                        ))?
                        .ok_or(StorageError::CollectionBusy)?,
                })
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct EgressSlot {
    raw: NarIdentity,
    codec: CompressionCodec,
}

impl EgressSlot {
    pub(super) const fn new(raw: NarIdentity, codec: CompressionCodec) -> Self {
        Self { raw, codec }
    }

    pub(super) const fn raw(self) -> NarIdentity {
        self.raw
    }

    pub(super) const fn codec(self) -> CompressionCodec {
        self.codec
    }

    pub(super) fn receipt_name(self) -> OsString {
        OsString::from(format!(
            "{}{}.receipt",
            self.raw.hash(),
            self.codec.suffix()
        ))
    }

    pub(super) fn lock_key(self) -> PathBuf {
        PathBuf::from(EGRESS_RECEIPT_DIRECTORY).join(self.receipt_name())
    }
}

fn retained_upstream_identity(
    upstream: NarRepresentation,
    egress_codec: CompressionCodec,
) -> Option<EncodedIdentity> {
    match upstream {
        NarRepresentation::Compressed(compressed)
            if compressed.encoded().codec() == egress_codec =>
        {
            Some(compressed.encoded())
        }
        NarRepresentation::Raw(_) | NarRepresentation::Compressed(_) => None,
    }
}

enum ExistingDerivative {
    Missing,
    Corrupt,
    Usable(Validated<EncodedIdentity>),
}

enum DerivativeWork {
    Reuse(Validated<EncodedIdentity>),
    Generate(GenerationContract),
}

impl DerivativeWork {
    fn reuse_verified_retained_candidate(
        self,
        storage: &Storage,
        slot: EgressSlot,
        candidate: Option<EncodedIdentity>,
    ) -> Result<Self, StorageError> {
        match candidate {
            Some(candidate) => match storage.inspect_retained_candidate(slot, candidate)? {
                ExistingDerivative::Usable(output) => Ok(Self::Reuse(output)),
                ExistingDerivative::Missing | ExistingDerivative::Corrupt => {
                    Ok(Self::Generate(GenerationContract::ExactOutput(candidate)))
                }
            },
            None => Ok(self),
        }
    }
}

enum GenerationContract {
    AnyOutput,
    ExactOutput(EncodedIdentity),
}

impl GenerationContract {
    fn verify_generated_output(self, output: EncodedIdentity) -> Result<(), StorageError> {
        match self {
            Self::AnyOutput => Ok(()),
            Self::ExactOutput(expected) if expected == output => Ok(()),
            Self::ExactOutput(_) => Err(StorageError::NarMismatch),
        }
    }
}

struct Prepared;

struct Derivative<'storage, State> {
    temporary: OwnedTemporary<'storage>,
    transaction: super::recovery::PublicationTransaction,
    state: State,
}

type StagedDerivative<'storage> = Derivative<'storage, Prepared>;
type StreamingDerivative<'storage> = Derivative<'storage, Streaming>;
type ReadyDerivative<'storage> = Derivative<'storage, Validated<EncodedIdentity>>;

impl<'storage> Derivative<'storage, Prepared> {
    fn begin(storage: &'storage Storage) -> Result<Self, StorageError> {
        let temp_name = storage.next_temp_name_with_prefix("nar");
        let temporary_path = TemporaryPath::nar(temp_name.clone());
        let transaction = storage.recovery.begin(&temporary_path.relative_path())?;
        let file = storage.create_temp_in_directory(storage.nar_temp_directory()?, temp_name)?;
        Ok(Self {
            temporary: OwnedTemporary::new(storage, file),
            transaction,
            state: Prepared,
        })
    }

    fn start_streaming(mut self) -> Result<StreamingDerivative<'storage>, StorageError> {
        self.transaction.transition(PublicationState::Streaming)?;
        Ok(Derivative {
            temporary: self.temporary,
            transaction: self.transaction,
            state: Streaming::new(()),
        })
    }
}

impl<'storage> Derivative<'storage, Streaming> {
    fn encode_canonical_raw_nar(
        self,
        raw: &VerifiedCanonicalNar<'_>,
        slot: EgressSlot,
        policy: NarUploadPolicy,
        contract: GenerationContract,
        before_publish: &mut impl FnMut() -> io::Result<()>,
    ) -> Result<ReadyDerivative<'storage>, StorageError> {
        let Self {
            mut temporary,
            mut transaction,
            state: _,
        } = self;
        let storage = temporary.storage();
        let result = (|| {
            let mut reservation = storage.reserve_staging(0, policy.min_free_bytes())?;
            #[cfg(test)]
            storage.egress_generations.fetch_add(1, Ordering::Relaxed);
            let output = encode_canonical_raw_nar_into_capacity_checked_staging_file(
                raw,
                slot.codec(),
                temporary.file_mut(),
                &mut reservation,
                policy.min_free_bytes(),
                before_publish,
            )?;
            contract.verify_generated_output(output)?;
            before_publish()?;
            temporary.file_mut().sync_all()?;
            transaction.transition(PublicationState::Validated)?;
            Ok::<_, StorageError>(output)
        })();
        match result {
            Ok(output) => Ok(Derivative {
                temporary,
                transaction,
                state: Validated::new(output),
            }),
            Err(error) => {
                if temporary.cleanup().is_ok() {
                    transaction.cancel();
                }
                Err(error)
            }
        }
    }
}

fn encode_canonical_raw_nar_into_capacity_checked_staging_file(
    raw: &VerifiedCanonicalNar<'_>,
    codec: CompressionCodec,
    temporary: &mut File,
    reservation: &mut super::publication::StagingReservation,
    min_free_bytes: u64,
    before_publish: &mut impl FnMut() -> io::Result<()>,
) -> Result<EncodedIdentity, StorageError> {
    let mut destination = CapacityCheckedStagingWriter::new(temporary, reservation, min_free_bytes);
    let mut source = CheckedReader {
        source: raw.reader()?,
        before_read: before_publish,
    };
    let output = encode_and_measure_nar(codec, &mut destination, |output| {
        io::copy(&mut source, output).map(|_| ())
    })?;
    destination.flush()?;
    Ok(output)
}

struct CheckedReader<'check, Source, Check> {
    source: Source,
    before_read: &'check mut Check,
}

impl<Source, Check> Read for CheckedReader<'_, Source, Check>
where
    Source: Read,
    Check: FnMut() -> io::Result<()>,
{
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (self.before_read)()?;
        self.source.read(buffer)
    }
}

impl Derivative<'_, Validated<EncodedIdentity>> {
    fn commit_checked(
        self,
        before_publish: &mut impl FnMut() -> io::Result<()>,
    ) -> Result<(EncodedIdentity, PublishOutcome), StorageError> {
        let output = self.state.into_inner();
        let storage = self.temporary.storage();
        let temporary = self.temporary.into_file();
        let target = PublishTarget::RepairEgressNar(output);
        let destination = target.destination();
        destination.validate_path()?;
        let outcome =
            storage.commit_temporary(destination, &temporary, self.transaction, |boundary| {
                if boundary == super::publication::PublishBoundary::BeforeFinalLink {
                    before_publish()?;
                }
                Ok(())
            })?;
        Ok((output, outcome))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EgressReceiptPurpose {}

pub(super) type EgressReceipt = CompressedNarReceipt<EgressReceiptPurpose>;

impl CompressedNarReceipt<EgressReceiptPurpose> {
    pub(super) fn for_slot(
        slot: EgressSlot,
        encoded_hash: FileHash,
        encoded_size: EncodedSize,
    ) -> Self {
        CompressedNarReceipt::new(
            EncodedIdentity::new(slot.codec(), encoded_hash, encoded_size),
            slot.raw(),
        )
    }

    pub(super) fn file_name(&self) -> OsString {
        self.slot().receipt_name()
    }

    pub(super) fn matches(&self, slot: EgressSlot) -> bool {
        self.slot() == slot
    }

    pub(super) const fn output(&self) -> EncodedIdentity {
        self.encoded()
    }

    pub(super) const fn slot(&self) -> EgressSlot {
        EgressSlot::new(self.raw(), self.output().codec())
    }

    const fn raw(&self) -> NarIdentity {
        self.decoded()
    }
}

impl Storage {
    pub(super) fn open_verified_canonical_nar(
        &self,
        payload: NarRepresentation,
    ) -> Result<VerifiedCanonicalNar<'_>, StorageError> {
        let activity = self.collection.mutation()?;
        let identity = match payload {
            NarRepresentation::Raw(identity) => identity,
            NarRepresentation::Compressed(expectation) => self
                .read_ingestion_receipt(expectation)?
                .ok_or(StorageError::NarMismatch)?
                .decoded_identity(),
        };
        let source = match &self.payloads {
            PayloadStorage::Flat => {
                let file = self.open_durable_nar(NarFileName::raw(identity.hash()))?;
                let actual =
                    self.validated_delivery_identity(NarFileName::raw(identity.hash()), &file)?;
                if actual != identity {
                    return Err(StorageError::NarMismatch);
                }
                StoredNarSource::Flat(file)
            }
            PayloadStorage::Chunked(store) => {
                let Some(manifest) = store
                    .acquire_durable_manifest(identity.hash())
                    .map_err(super::operations::storage_error_for_chunk_store)?
                else {
                    return Err(StorageError::MissingNar);
                };
                if manifest.identity() != identity {
                    return Err(StorageError::NarMismatch);
                }
                store
                    .check_nar_availability(identity)
                    .map_err(super::operations::storage_error_for_chunk_store)?;
                StoredNarSource::Chunked(store)
            }
        };
        Ok(VerifiedCanonicalNar {
            storage: self,
            source,
            identity,
            _activity: activity,
        })
    }

    pub(crate) fn verify_read_through_payloads(
        &self,
        output: NarRepresentation,
    ) -> Result<(), StorageError> {
        let identity = output.identity();
        match &self.payloads {
            PayloadStorage::Flat => self.verify_flat_payload_identity(
                NarFileName::raw(identity.hash()),
                identity,
                identity.size().get(),
            )?,
            PayloadStorage::Chunked(store) => {
                self.verify_chunked_payload_identity(store, identity)?
            }
        }
        if let NarRepresentation::Compressed(compressed) = output {
            self.verify_flat_payload_identity(
                compressed.encoded().file_name(),
                compressed.decoded(),
                compressed.encoded().size().get(),
            )?;
        }
        Ok(())
    }

    fn verify_chunked_payload_identity(
        &self,
        store: &ChunkStore,
        expected: NarIdentity,
    ) -> Result<(), StorageError> {
        let _activity = self
            .collection
            .reader(ProtectedObject::CanonicalNar(expected.hash()))?
            .ok_or(StorageError::CollectionBusy)?;
        store
            .verify_nar_content(expected)
            .map_err(read_through_chunk_error)
    }

    fn verify_flat_payload_identity(
        &self,
        name: NarFileName,
        expected_nar: NarIdentity,
        expected_file_size: u64,
    ) -> Result<(), StorageError> {
        let file = self.open_nar(name)?.ok_or(StorageError::MissingNar)?;
        if file.metadata()?.len() != expected_file_size
            || self.validated_delivery_identity(name, &file)? != expected_nar
        {
            return Err(StorageError::NarMismatch);
        }
        Ok(())
    }

    pub(super) fn select_egress(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        encoding: WireEncoding,
        policy: NarUploadPolicy,
        before_publish: &mut impl FnMut() -> io::Result<()>,
    ) -> Result<NarRepresentation, StorageError> {
        match encoding {
            WireEncoding::Raw => Ok(NarRepresentation::Raw(raw.identity())),
            WireEncoding::Compressed(codec) => self.select_compressed_checked(
                raw,
                EgressSlot::new(raw.identity(), codec),
                policy,
                before_publish,
            ),
        }
    }

    pub(crate) fn retained_egress_candidate_is_usable(
        &self,
        raw: NarIdentity,
        candidate: EncodedIdentity,
    ) -> Result<bool, StorageError> {
        let slot = EgressSlot::new(raw, candidate.codec());
        let lock = self.destination_lock(slot.lock_key());
        let waiting_since = Instant::now();
        let _guard = match lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                self.activity
                    .record_egress_coalesced_wait(waiting_since.elapsed());
                guard
            }
        };
        match self.inspect_retained_candidate(slot, candidate)? {
            ExistingDerivative::Usable(_) => Ok(true),
            ExistingDerivative::Missing | ExistingDerivative::Corrupt => Ok(false),
        }
    }

    pub(super) fn select_read_through_egress(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        upstream: NarRepresentation,
        encoding: WireEncoding,
        policy: NarUploadPolicy,
    ) -> Result<NarRepresentation, StorageError> {
        match encoding {
            WireEncoding::Raw => Ok(NarRepresentation::Raw(raw.identity())),
            WireEncoding::Compressed(codec) => {
                let slot = EgressSlot::new(raw.identity(), codec);
                let retained = retained_upstream_identity(upstream, codec);
                self.select_compressed_with_retained_candidate(raw, slot, policy, retained)
            }
        }
    }

    #[cfg(test)]
    fn select_compressed(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        slot: EgressSlot,
        policy: NarUploadPolicy,
    ) -> Result<NarRepresentation, StorageError> {
        self.select_compressed_checked(raw, slot, policy, &mut || Ok(()))
    }

    fn select_compressed_checked(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        slot: EgressSlot,
        policy: NarUploadPolicy,
        before_publish: &mut impl FnMut() -> io::Result<()>,
    ) -> Result<NarRepresentation, StorageError> {
        self.select_compressed_with_retained_candidate_checked(
            raw,
            slot,
            policy,
            None,
            before_publish,
        )
    }

    fn select_compressed_with_retained_candidate(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        slot: EgressSlot,
        policy: NarUploadPolicy,
        retained_candidate: Option<EncodedIdentity>,
    ) -> Result<NarRepresentation, StorageError> {
        self.select_compressed_with_retained_candidate_checked(
            raw,
            slot,
            policy,
            retained_candidate,
            &mut || Ok(()),
        )
    }

    fn select_compressed_with_retained_candidate_checked(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        slot: EgressSlot,
        policy: NarUploadPolicy,
        retained_candidate: Option<EncodedIdentity>,
        before_publish: &mut impl FnMut() -> io::Result<()>,
    ) -> Result<NarRepresentation, StorageError> {
        let lock = self.destination_lock(slot.lock_key());
        let waiting_since = Instant::now();
        let _guard = match lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                self.activity
                    .record_egress_coalesced_wait(waiting_since.elapsed());
                guard
            }
        };
        before_publish()?;
        let decision = self
            .resolve_derivative_work(slot)?
            .reuse_verified_retained_candidate(self, slot, retained_candidate)?;
        let (output, derivative_committed) = match decision {
            DerivativeWork::Reuse(output) => {
                self.activity.record_egress_reuse();
                (output.into_inner(), false)
            }
            DerivativeWork::Generate(contract) => {
                let (output, outcome) = self.materialize_compressed_nar_checked(
                    raw,
                    slot,
                    policy,
                    contract,
                    before_publish,
                )?;
                (output, outcome == PublishOutcome::Created)
            }
        };
        let receipt = EgressReceipt::for_slot(slot, output.hash(), output.size());
        if derivative_committed {
            self.publish_egress_receipt_checked(receipt, &mut || Ok(()))?;
        } else {
            before_publish()?;
            self.publish_egress_receipt_checked(receipt, before_publish)?;
        }
        Ok(NarRepresentation::Compressed(CompressedNarIdentity::new(
            output,
            raw.identity(),
        )))
    }

    fn resolve_derivative_work(&self, slot: EgressSlot) -> Result<DerivativeWork, StorageError> {
        self.read_egress_receipt(slot)?.map_or(
            Ok(DerivativeWork::Generate(GenerationContract::AnyOutput)),
            |receipt| self.work_for_receipt(receipt),
        )
    }

    fn work_for_receipt(&self, receipt: EgressReceipt) -> Result<DerivativeWork, StorageError> {
        match self.inspect_egress_derivative_for_slot(receipt.slot(), receipt.output())? {
            ExistingDerivative::Usable(output) => Ok(DerivativeWork::Reuse(output)),
            ExistingDerivative::Missing | ExistingDerivative::Corrupt => Ok(
                DerivativeWork::Generate(GenerationContract::ExactOutput(receipt.output())),
            ),
        }
    }

    #[cfg(test)]
    fn materialize_compressed_nar(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        slot: EgressSlot,
        policy: NarUploadPolicy,
        contract: GenerationContract,
    ) -> Result<EncodedIdentity, StorageError> {
        self.materialize_compressed_nar_checked(raw, slot, policy, contract, &mut || Ok(()))
            .map(|(output, _)| output)
    }

    fn materialize_compressed_nar_checked(
        &self,
        raw: &VerifiedCanonicalNar<'_>,
        slot: EgressSlot,
        policy: NarUploadPolicy,
        contract: GenerationContract,
        before_publish: &mut impl FnMut() -> io::Result<()>,
    ) -> Result<(EncodedIdentity, PublishOutcome), StorageError> {
        self.activity.record_egress_generation_started();
        let result = (|| {
            StagedDerivative::begin(self)?
                .start_streaming()?
                .encode_canonical_raw_nar(raw, slot, policy, contract, before_publish)?
                .commit_checked(before_publish)
        })();
        match result {
            Ok(output) => {
                self.activity.record_egress_generation_succeeded();
                Ok(output)
            }
            Err(error) => {
                self.activity.record_egress_generation_failed();
                Err(error)
            }
        }
    }

    fn inspect_egress_derivative_for_slot(
        &self,
        slot: EgressSlot,
        output: EncodedIdentity,
    ) -> Result<ExistingDerivative, StorageError> {
        let nar = self.nar_directory()?;
        open_optional_at(&nar, output.file_name().to_string().as_ref())?.map_or(
            Ok(ExistingDerivative::Missing),
            |file| {
                let cached_identity = self.delivery_validation.get(output.file_name(), &file)?;
                let identity_matches = match cached_identity {
                    Some(identity) => identity == slot.raw(),
                    None => encoded_file_matches(&file, output)?,
                };
                if identity_matches {
                    File::sync_all(&nar)?;
                    if cached_identity.is_none() {
                        self.delivery_validation
                            .insert(output.file_name(), &file, slot.raw())?;
                    }
                    Ok(ExistingDerivative::Usable(Validated::new(output)))
                } else {
                    Ok(ExistingDerivative::Corrupt)
                }
            },
        )
    }

    fn inspect_retained_candidate(
        &self,
        slot: EgressSlot,
        candidate: EncodedIdentity,
    ) -> Result<ExistingDerivative, StorageError> {
        let nar = self.nar_directory()?;
        open_optional_at(&nar, candidate.file_name().to_string().as_ref())?.map_or(
            Ok(ExistingDerivative::Missing),
            |file| match self.delivery_validation.get(candidate.file_name(), &file)? {
                Some(identity) => match identity == slot.raw() {
                    true => {
                        File::sync_all(&nar)?;
                        Ok(ExistingDerivative::Usable(Validated::new(candidate)))
                    }
                    false => Ok(ExistingDerivative::Corrupt),
                },
                None => {
                    let expected = CompressedNarIdentity::new(candidate, slot.raw());
                    match super::compression::validate_compressed_nar(&file, expected)? {
                        Some(identity) if identity == slot.raw() => {
                            File::sync_all(&nar)?;
                            self.delivery_validation.insert(
                                candidate.file_name(),
                                &file,
                                identity,
                            )?;
                            Ok(ExistingDerivative::Usable(Validated::new(candidate)))
                        }
                        Some(_) | None => Ok(ExistingDerivative::Corrupt),
                    }
                }
            },
        )
    }

    #[cfg(test)]
    fn inspect_derivative_with_directory_sync(
        &self,
        output: EncodedIdentity,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<ExistingDerivative, StorageError> {
        let nar = self.nar_directory()?;
        open_optional_at(&nar, output.file_name().to_string().as_ref())?.map_or(
            Ok(ExistingDerivative::Missing),
            |file| {
                Ok(match encoded_file_matches(&file, output)? {
                    true => {
                        // A failed repair can leave valid replacement bytes
                        // visible without completing its directory barrier.
                        sync_directory(&nar)?;
                        ExistingDerivative::Usable(Validated::new(output))
                    }
                    false => ExistingDerivative::Corrupt,
                })
            },
        )
    }

    fn publish_egress_receipt(
        &self,
        receipt: EgressReceipt,
    ) -> Result<PublishOutcome, StorageError> {
        self.publish(
            PublishTarget::EgressReceipt(&receipt),
            Cursor::new(receipt.bytes()),
        )
    }

    fn publish_egress_receipt_checked(
        &self,
        receipt: EgressReceipt,
        before_publish: &mut impl FnMut() -> io::Result<()>,
    ) -> Result<PublishOutcome, StorageError> {
        self.publish_checked(
            PublishTarget::EgressReceipt(&receipt),
            Cursor::new(receipt.bytes()),
            before_publish,
        )
    }

    pub(super) fn publish_retained_egress_receipt(
        &self,
        raw: NarIdentity,
        output: EncodedIdentity,
    ) -> Result<(), StorageError> {
        let slot = EgressSlot::new(raw, output.codec());
        if output.size().get() == 0 {
            return Err(StorageError::NarMismatch);
        }
        let lock = self.destination_lock(slot.lock_key());
        let _guard = lock
            .lock()
            .map_err(|_| io::Error::other("egress publication lock poisoned"))?;
        if self.read_egress_receipt(slot)?.is_some() {
            return Ok(());
        }
        let file = self.open_durable_nar(output.file_name())?;
        if file.metadata()?.len() != output.size().get() {
            return Err(StorageError::NarMismatch);
        }
        self.delivery_validation
            .insert(output.file_name(), &file, raw)?;
        self.publish_egress_receipt(EgressReceipt::for_slot(slot, output.hash(), output.size()))?;
        Ok(())
    }

    fn read_egress_receipt(&self, slot: EgressSlot) -> Result<Option<EgressReceipt>, StorageError> {
        let directory = self.egress_receipt_directory()?;
        let name = slot.receipt_name();
        match read_bounded_regular_file(&directory, &name, MAX_EGRESS_RECEIPT_BYTES)?
            .parse(|bytes| EgressReceipt::parse(bytes).filter(|receipt| receipt.matches(slot)))
        {
            BoundedRegularFile::Valid(receipt) => Ok(Some(receipt)),
            BoundedRegularFile::Missing | BoundedRegularFile::Invalid => Ok(None),
        }
    }

    pub(super) fn remove_orphan_egress_receipts(&self) -> Result<(), StorageError> {
        let directory = self.egress_receipt_directory()?;
        let action = read_dir_names(&directory)?.into_iter().try_fold(
            CleanupAction::Keep,
            |action, name| {
                self.remove_orphan_egress_receipt(&directory, &name)
                    .map(|entry_action| action.combine(entry_action))
            },
        )?;
        if action == CleanupAction::Remove {
            directory.sync_all()?;
        }
        Ok(())
    }

    fn remove_orphan_egress_receipt(
        &self,
        directory: &File,
        name: &OsStr,
    ) -> Result<CleanupAction, StorageError> {
        match read_bounded_regular_file(directory, name, MAX_EGRESS_RECEIPT_BYTES)?
            .parse(|bytes| Self::parse_named_egress_receipt(bytes, name))
        {
            BoundedRegularFile::Missing => Ok(CleanupAction::Keep),
            BoundedRegularFile::Invalid => {
                unlink_at(directory, name)?;
                Ok(CleanupAction::Remove)
            }
            BoundedRegularFile::Valid(receipt) => {
                self.retain_or_remove_egress_receipt(directory, name, receipt)
            }
        }
    }

    fn parse_named_egress_receipt(bytes: &[u8], name: &OsStr) -> Option<EgressReceipt> {
        EgressReceipt::parse(bytes).filter(|receipt| receipt.file_name().as_os_str() == name)
    }

    fn retain_or_remove_egress_receipt(
        &self,
        directory: &File,
        name: &OsStr,
        receipt: EgressReceipt,
    ) -> Result<CleanupAction, StorageError> {
        match self.canonical_raw_status(receipt.slot().raw())? {
            NarMatch::Match => Ok(CleanupAction::Keep),
            NarMatch::Missing | NarMatch::Mismatch => {
                unlink_at(directory, name)?;
                Ok(CleanupAction::Remove)
            }
        }
    }

    pub(super) fn canonical_raw_status(
        &self,
        identity: NarIdentity,
    ) -> Result<NarMatch, StorageError> {
        match &self.payloads {
            PayloadStorage::Chunked(store) => Ok(
                match store
                    .validate_manifest(identity.hash())
                    .map_err(super::operations::storage_error_for_chunk_store)?
                {
                    None => NarMatch::Missing,
                    Some(manifest) if manifest.identity() == identity => NarMatch::Match,
                    Some(_) => NarMatch::Mismatch,
                },
            ),
            PayloadStorage::Flat => self.open_nar(NarFileName::raw(identity.hash()))?.map_or(
                Ok(NarMatch::Missing),
                |file| {
                    nar_file_size_matches(&file, identity.size().get())
                        .map(NarMatch::from_content_match)
                        .map_err(Into::into)
                },
            ),
        }
    }

    pub(super) fn egress_receipt_directory(&self) -> Result<File, StorageError> {
        let root = self.root_directory()?;
        Ok(super::fs::open_directory_at(
            &root,
            OsStr::new(EGRESS_RECEIPT_DIRECTORY),
        )?)
    }

    #[cfg(test)]
    pub(super) fn compressed_representation_for_test(
        &self,
        identity: NarIdentity,
        codec: CompressionCodec,
        min_free_bytes: u64,
    ) -> Result<(NarFileName, EncodedSize), StorageError> {
        let raw = self.open_verified_canonical_nar(NarRepresentation::Raw(identity))?;
        self.select_compressed(
            &raw,
            EgressSlot::new(identity, codec),
            NarUploadPolicy::new(u64::MAX, min_free_bytes),
        )
        .map(|output| (output.file_name(), output.encoded_size()))
    }

    #[cfg(test)]
    pub(super) fn materialize_compressed_nar_for_test(
        &self,
        raw: &File,
        identity: NarIdentity,
        codec: CompressionCodec,
        min_free_bytes: u64,
    ) -> Result<(), StorageError> {
        let stored = VerifiedCanonicalNar {
            storage: self,
            source: StoredNarSource::Flat(raw.try_clone()?),
            identity,
            _activity: self.collection.mutation()?,
        };
        self.materialize_compressed_nar(
            &stored,
            EgressSlot::new(identity, codec),
            NarUploadPolicy::new(u64::MAX, min_free_bytes),
            GenerationContract::AnyOutput,
        )
        .map(|_| ())
    }

    #[cfg(test)]
    pub(crate) fn egress_generations(&self) -> u64 {
        self.egress_generations.load(Ordering::Relaxed)
    }
}

fn read_through_chunk_error(error: super::chunk_store::ChunkStoreError) -> StorageError {
    use super::chunk_store::ChunkStoreError;

    match error {
        ChunkStoreError::MissingNar => StorageError::MissingNar,
        ChunkStoreError::NarHashMismatch { .. } | ChunkStoreError::NarSizeMismatch { .. } => {
            StorageError::NarMismatch
        }
        ChunkStoreError::Manifest(super::chunked::ManifestError::Io(error))
            if error.kind() == io::ErrorKind::InvalidData
                || error.kind() == io::ErrorKind::NotFound =>
        {
            StorageError::NarMismatch
        }
        ChunkStoreError::Manifest(super::chunked::ManifestError::Io(error)) => {
            StorageError::from(error)
        }
        ChunkStoreError::Manifest(_) => StorageError::NarMismatch,
        ChunkStoreError::Io(error)
            if error.kind() == io::ErrorKind::InvalidData
                || error.kind() == io::ErrorKind::NotFound =>
        {
            StorageError::NarMismatch
        }
        ChunkStoreError::Io(error) => StorageError::from(error),
        error => super::operations::storage_error_for_chunk_store(error),
    }
}

#[cfg(test)]
mod durability_tests {
    use super::*;
    use crate::cache::{
        object::{NarHash, NarSize},
        storage::{
            CacheCreation, Directory, SupportedStorageBackend, publication::PublishBoundary,
        },
    };
    use sha2::{Digest, Sha256};
    use std::{cell::Cell, fs, io::Cursor};

    #[test]
    fn expired_request_does_not_publish_a_compressed_derivative() {
        let directory = tempfile::tempdir().unwrap();
        let root = Directory::open(directory.path()).unwrap();
        let storage = CacheCreation::prepare(&root, SupportedStorageBackend::FLAT)
            .unwrap()
            .create_or_complete()
            .unwrap();
        let raw_bytes = b"canonical raw NAR for request-scoped egress";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(raw_bytes).into()),
            NarSize::new(raw_bytes.len() as u64),
        );
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(identity.hash())),
                Cursor::new(raw_bytes),
            )
            .unwrap();
        let raw = storage
            .open_verified_canonical_nar(NarRepresentation::Raw(identity))
            .unwrap();
        let checks = Cell::new(0);

        let result = storage.select_compressed_checked(
            &raw,
            EgressSlot::new(identity, CompressionCodec::Zstd),
            NarUploadPolicy::new(u64::MAX, 0),
            &mut || {
                checks.set(checks.get() + 1);
                if checks.get() == 1 {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "request expired before derivative publication",
                    ))
                }
            },
        );

        std::assert_matches!(
            result,
            Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
        );
        let published_derivatives = fs::read_dir(directory.path().join("nar"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().to_string_lossy().ends_with(".nar.zst"))
            .count();
        assert_eq!(
            published_derivatives, 0,
            "an expired request must not publish a compressed derivative"
        );
        assert_eq!(
            fs::read_dir(directory.path().join(EGRESS_RECEIPT_DIRECTORY))
                .unwrap()
                .count(),
            0,
            "an expired request must not publish an egress receipt"
        );
    }

    #[test]
    fn expired_request_does_not_publish_a_receipt_for_an_existing_derivative() {
        let directory = tempfile::tempdir().unwrap();
        let root = Directory::open(directory.path()).unwrap();
        let storage = CacheCreation::prepare(&root, SupportedStorageBackend::FLAT)
            .unwrap()
            .create_or_complete()
            .unwrap();
        let raw_bytes = b"existing compressed derivative without its egress receipt";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(raw_bytes).into()),
            NarSize::new(raw_bytes.len() as u64),
        );
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(identity.hash())),
                Cursor::new(raw_bytes),
            )
            .unwrap();
        let raw = storage
            .open_verified_canonical_nar(NarRepresentation::Raw(identity))
            .unwrap();
        let slot = EgressSlot::new(identity, CompressionCodec::Zstd);
        let checks = Cell::new(0);

        storage
            .select_compressed_checked(&raw, slot, NarUploadPolicy::new(u64::MAX, 0), &mut || {
                checks.set(checks.get() + 1);
                Ok(())
            })
            .expect("publish an initial derivative and receipt");
        let checks_before_initial_receipt = checks.get();
        let receipt_directory = directory.path().join(EGRESS_RECEIPT_DIRECTORY);
        let receipt_path = fs::read_dir(&receipt_directory)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::remove_file(receipt_path).unwrap();

        checks.set(0);
        let result = storage.select_compressed_checked(
            &raw,
            slot,
            NarUploadPolicy::new(u64::MAX, 0),
            &mut || {
                checks.set(checks.get() + 1);
                if checks.get() == checks_before_initial_receipt {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "request expired before publishing a receipt for an existing derivative",
                    ))
                } else {
                    Ok(())
                }
            },
        );

        std::assert_matches!(
            result,
            Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
        );
        let published_derivatives = fs::read_dir(directory.path().join("nar"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().to_string_lossy().ends_with(".nar.zst"))
            .count();
        assert_eq!(published_derivatives, 1, "the existing derivative remains");
        assert_eq!(
            fs::read_dir(&receipt_directory).unwrap().count(),
            0,
            "an expired request must not add a receipt for a derivative it did not create"
        );
    }

    #[test]
    fn request_expiring_during_derivative_encoding_cleans_staging_and_transaction() {
        let directory = tempfile::tempdir().unwrap();
        let root = Directory::open(directory.path()).unwrap();
        let storage = CacheCreation::prepare(&root, SupportedStorageBackend::FLAT)
            .unwrap()
            .create_or_complete()
            .unwrap();
        let raw_bytes = vec![b'x'; 256 * 1024];
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&raw_bytes).into()),
            NarSize::new(raw_bytes.len() as u64),
        );
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(identity.hash())),
                Cursor::new(&raw_bytes),
            )
            .unwrap();
        let raw = storage
            .open_verified_canonical_nar(NarRepresentation::Raw(identity))
            .unwrap();
        let checks = Cell::new(0);

        let result = storage.select_compressed_checked(
            &raw,
            EgressSlot::new(identity, CompressionCodec::Zstd),
            NarUploadPolicy::new(u64::MAX, 0),
            &mut || {
                checks.set(checks.get() + 1);
                if checks.get() < 4 {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "request expired during derivative encoding",
                    ))
                }
            },
        );

        std::assert_matches!(
            result,
            Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::TimedOut
        );
        let published_derivatives = fs::read_dir(directory.path().join("nar"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().to_string_lossy().ends_with(".nar.zst"))
            .count();
        assert_eq!(published_derivatives, 0);
        assert_eq!(storage.temporary_objects(), 0);
        assert_eq!(
            fs::read_dir(directory.path().join(".narjar-transactions"))
                .unwrap()
                .count(),
            0,
            "an aborted derivative must cancel its publication transaction"
        );
        assert!(
            checks.get() >= 4,
            "the request check must run during encoding"
        );
    }

    #[test]
    fn derivative_reuse_completes_a_failed_repair_barrier_even_with_an_earlier_raw_handle() {
        let directory = tempfile::tempdir().unwrap();
        let root = Directory::open(directory.path()).unwrap();
        let storage = CacheCreation::prepare(&root, SupportedStorageBackend::FLAT)
            .unwrap()
            .create_or_complete()
            .unwrap();
        let bytes = b"canonical raw NAR for a repaired derivative";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(bytes).into()),
            NarSize::new(bytes.len() as u64),
        );
        storage
            .publish(
                PublishTarget::Nar(NarFileName::raw(identity.hash())),
                Cursor::new(bytes),
            )
            .unwrap();
        let raw = storage
            .open_verified_canonical_nar(NarRepresentation::Raw(identity))
            .unwrap();
        for codec in [CompressionCodec::Xz, CompressionCodec::Zstd] {
            let slot = EgressSlot::new(identity, codec);
            let NarRepresentation::Compressed(compressed) = storage
                .select_compressed(&raw, slot, NarUploadPolicy::new(u64::MAX, 0))
                .unwrap()
            else {
                panic!("compressed egress expected")
            };
            let output = compressed.encoded();
            let path = directory
                .path()
                .join("nar")
                .join(output.file_name().to_string());
            let encoded = fs::read(&path).unwrap();
            let mut corrupt = encoded.clone();
            corrupt[0] ^= 1;
            fs::write(&path, corrupt).unwrap();
            let result = storage.publish_with(
                PublishTarget::RepairEgressNar(output),
                Cursor::new(&encoded),
                |boundary| match boundary {
                    PublishBoundary::BeforeParentSync => {
                        Err(io::Error::other("injected repair sync failure").into())
                    }
                    _ => Ok(()),
                },
            );
            assert!(result.is_err());
            assert_eq!(
                fs::read(&path).unwrap(),
                encoded,
                "repair rename left valid but unacknowledged bytes"
            );

            let result = storage.inspect_derivative_with_directory_sync(output, |_| {
                Err(io::Error::other("injected reuse sync failure"))
            });
            assert!(matches!(result, Err(StorageError::Io(error))
                if error.to_string() == "injected reuse sync failure"));
            let reused = storage
                .select_compressed(&raw, slot, NarUploadPolicy::new(u64::MAX, u64::MAX))
                .unwrap();
            assert_eq!(reused, NarRepresentation::Compressed(compressed));
        }
        assert_eq!(
            storage.egress_generations(),
            2,
            "reuse must not regenerate either codec"
        );
    }
}
