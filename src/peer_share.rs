//! Decide which local Nix store paths this daemon may offer to a peer, and
//! serve the narinfo and raw NAR for a path that decision kept.
//!
//! The index is off until a store root is configured. Store paths are resolved
//! on demand through [`ShareIndex::resolve_narinfo`], using Nix's indexed
//! `ValidPaths` SQLite database when `state_dir` is configured and keeping only
//! a small bounded LRU cache of hot narinfos ([`MAX_OFFERED_PATHS`] /
//! [`MAX_OFFERED_BYTES`]) plus compact NAR URL routes ([`MAX_NAR_URL_ROUTES`])
//! in memory. It does not retain NAR bytes; [`ShareIndex::write_nar`] streams a
//! raw NAR to the caller and keeps nothing after it returns. Periodic
//! maintenance ([`ShareIndex::refresh`]) clears transient negative misses and
//! prunes cached entries whose store paths disappeared from disk without
//! pre-scanning the entire store into RAM.

#[cfg(test)]
use std::collections::{BinaryHeap, HashSet};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::{OsStr, OsString},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sqlite::{Connection, ConnectionThreadSafe, OpenFlags, State};

use crate::{
    cache::narinfo::{MAX_NARINFO_BYTES, NarInfoClaims, NarInfoMetadata, NixStorePath},
    cache::storage::{StoreHash, validate_store_basename},
    http_client::{get_retrying_stale_reset, idle_agent_allowing_status},
    http_url::HttpUrl,
    narinfo_signing::NixSigningKey,
    push::{hash_store_nar_cancellable, write_store_nar_cancellable},
};
use narjar::object::{NarHash, NarIdentity, NarRepresentation, NarSize};

/// Paths examined in one explicit refresh pass. The scan keeps the
/// lexicographically first names and leaves the rest to on-demand resolution.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const MAX_SCANNED_PATHS: usize = 4_096;
/// Hot narinfo documents retained in memory. Each document is at most [`MAX_NARINFO_BYTES`].
/// Sized just under 2,048 * 7/8 so hashbrown stays at 2,048 buckets instead of doubling to 4,096.
pub(crate) const MAX_OFFERED_PATHS: usize = 1_792;
/// Hot narinfo bytes retained in memory.
pub(crate) const MAX_OFFERED_BYTES: usize = 2 * 1024 * 1024;
/// Compact NAR URL -> store-path routes retained so `/nar/...` fetches stay
/// O(1) even after the larger narinfo text is evicted from the hot cache.
/// Sized under 8,192 * 7/8 so hashbrown stays at 8,192 buckets instead of doubling to 16,384,
/// while still exceeding the mesh client's 4,096-entry route table.
const MAX_NAR_URL_ROUTES: usize = 6_144;
/// Maximum store paths hashed concurrently during background refresh or on-demand misses.
pub(crate) const SCAN_CONCURRENCY: usize = 4;
/// Maximum out-of-order completed results buffered while waiting for the oldest
/// in-flight refresh worker to commit in lexicographic order.
#[cfg_attr(not(test), allow(dead_code))]
const MAX_REFRESH_PENDING_COMMITS: usize = SCAN_CONCURRENCY * 4;
/// Maximum concurrent NAR body streams served from the store.
const MAX_CONCURRENT_NAR_STREAMS: usize = 16;
/// Time between periodic cache maintenance passes when the caller does not ask for one.
pub(crate) const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
/// TTL for cached negative on-demand misses before rechecking disk/upstream.
const NEGATIVE_MISS_TTL: Duration = Duration::from_secs(60);
/// TTL for confirmed upstream 404 misses.
const UPSTREAM_MISS_TTL: Duration = Duration::from_secs(24 * 3600);
/// Bound on negative miss cache entries.
const MAX_NEGATIVE_MISSES: usize = 4_096;
/// Bound on confirmed upstream 404 miss cache entries.
const MAX_UPSTREAM_MISSES: usize = 4_096;
/// SQLite page cache limit in KiB (negative per SQLite PRAGMA cache_size).
const SQLITE_CACHE_SIZE_KIB: i64 = -512;
/// SQLite busy timeout in milliseconds for concurrent Nix daemon writes.
const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;
/// Wake bounded refresh workers so cancellation stays responsive if a commit stalls.
#[cfg(test)]
const REFRESH_COMMIT_WAIT_INTERVAL: Duration = Duration::from_millis(50);
const PEER_JOIN_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Maximum time a filesystem watcher can remain asleep after shutdown.
const STORE_WATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);
const STORE_WATCH_READ_BUFFER_BYTES: usize = 16 * 1024;

/// Owns the shared index and the background work that keeps it current.
///
/// Peer services read the same index. The server supervisor owns this service
/// alongside the existing protocol runtimes, while framing and trust rules
/// stay with each protocol adapter.
#[cfg(unix)]
pub(crate) struct PeerShareService {
    index: Arc<ShareIndex>,
    refresh: thread::JoinHandle<()>,
    watcher: Option<thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl PeerShareService {
    pub(crate) fn start(
        settings: PeerShareSettings,
        stopping: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        Self::start_with_snapshot(settings, stopping, |index| index.populate_basenames())
    }

    fn start_with_snapshot(
        settings: PeerShareSettings,
        stopping: Arc<AtomicBool>,
        snapshot: impl FnOnce(&Arc<ShareIndex>),
    ) -> Result<Self, String> {
        let index = Arc::new(ShareIndex::new_with_stopping(
            settings,
            Arc::clone(&stopping),
        ));
        // Start the required refresh owner first. If thread creation fails,
        // there is no watcher left detached from a service owner.
        let refresh_index = Arc::clone(&index);
        let refresh_stopping = Arc::clone(&stopping);
        let (watcher_ready, wait_for_watcher) = std::sync::mpsc::sync_channel::<()>(0);
        let refresh = thread::Builder::new()
            .name("narjar-peer-share".to_owned())
            .spawn(move || {
                // Do not start a reconciliation until the watcher is installed.
                if wait_for_watcher.recv().is_err() {
                    return;
                }
                let interval = refresh_index.refresh_interval();
                while !refresh_stopping.load(Ordering::Acquire) {
                    if let Err(error) = refresh_index.refresh(&refresh_stopping) {
                        eprintln!("narjar: peer share refresh failed: {error}");
                    }
                    if refresh_stopping.load(Ordering::Acquire) {
                        break;
                    }
                    thread::park_timeout(interval);
                }
            })
            .map_err(|error| format!("cannot start peer share refresh: {error}"))?;

        let (scan_done, wait_for_scan) = std::sync::mpsc::channel();
        let watcher = match ShareIndex::watch_store(Arc::clone(&index), stopping, wait_for_scan) {
            Ok(handle) => Some(handle),
            Err(error) => {
                eprintln!(
                    "narjar: peer share store watcher unavailable, using periodic refresh: {error}"
                );
                None
            }
        };
        // Events are queued after registration and applied only after this snapshot.
        snapshot(&index);
        drop(scan_done);
        // A failed watcher falls back to periodic reconciliation.
        let _ = watcher_ready.send(());
        Ok(Self {
            index,
            refresh,
            watcher,
        })
    }

    pub(crate) fn index(&self) -> Arc<ShareIndex> {
        Arc::clone(&self.index)
    }

    pub(crate) fn unpark(&self) {
        self.refresh.thread().unpark();
        if let Some(watcher) = &self.watcher {
            watcher.thread().unpark();
        }
    }

    #[cfg(test)]
    pub(crate) fn is_finished(&self) -> bool {
        self.refresh.is_finished()
            && self
                .watcher
                .as_ref()
                .is_none_or(thread::JoinHandle::is_finished)
    }

    pub(crate) fn join(self) -> Result<(), &'static str> {
        let refresh_result = self
            .refresh
            .join()
            .map_err(|_| "peer share refresh panicked");
        let watcher_result = self
            .watcher
            .map(|watcher| watcher.join().map_err(|_| "peer share watcher panicked"))
            .unwrap_or(Ok(()));
        refresh_result.and(watcher_result)
    }

    /// Join both workers before the shutdown deadline. If they do not finish
    /// in time, a cleanup thread retains and joins their handles after the
    /// caller returns instead of detaching workers that still own the index.
    pub(crate) fn join_until(self, deadline: Instant) -> Result<(), &'static str> {
        let (joined, result) = std::sync::mpsc::sync_channel(1);
        let joiner = thread::Builder::new()
            .name("narjar-peer-share-join".to_owned())
            .spawn(move || {
                let _ = joined.send(self.join());
            })
            .map_err(|_| "cannot start peer share cleanup worker")?;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("peer share shutdown grace period expired");
            }
            if joiner.is_finished() {
                if Instant::now() >= deadline {
                    return Err("peer share shutdown grace period expired");
                }
                break;
            }
            thread::sleep(remaining.min(PEER_JOIN_POLL_INTERVAL));
        }
        joiner
            .join()
            .map_err(|_| "peer share cleanup worker panicked")?;
        result
            .recv()
            .unwrap_or(Err("peer share cleanup worker exited without a result"))
    }
}

#[derive(Clone)]
pub(crate) struct PeerShareSettings {
    pub(crate) store_root: PathBuf,
    pub(crate) upstream: HttpUrl,
    pub(crate) publish_all: bool,
    pub(crate) signing_key: Option<NixSigningKey>,
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) refresh_interval: Duration,
    pub(crate) request_timeout: Duration,
}

impl std::fmt::Debug for PeerShareSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerShareSettings")
            .field("store_root", &self.store_root)
            .field("upstream", &self.upstream)
            .field("publish_all", &self.publish_all)
            .field("has_signing_key", &self.signing_key.is_some())
            .field("state_dir", &self.state_dir)
            .field("refresh_interval", &self.refresh_interval)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

fn parse_raw_nar_url(url: &str) -> Option<NarHash> {
    let hash_str = url.strip_prefix("nar/")?.strip_suffix(".nar")?;
    NarHash::parse(hash_str).ok()
}

struct OfferedEntry {
    narinfo: Box<[u8]>,
    access_seq: u64,
}

struct NarTarget {
    store_name: Box<str>,
    identity: NarIdentity,
    /// `None` means the standard raw NAR URL `nar/<identity.hash()>.nar`,
    /// avoiding a duplicate 32-byte `NarHash` or heap string for the common case.
    custom_url: Option<Box<str>>,
    access_seq: u64,
}

struct Offered {
    entries: HashMap<StoreHash, OfferedEntry>,
    lru: BTreeMap<u64, StoreHash>,
    total_bytes: usize,
    routes_by_hash: HashMap<StoreHash, NarTarget>,
    routes_by_raw_nar: HashMap<NarHash, StoreHash>,
    routes_by_other_url: HashMap<Box<str>, StoreHash>,
    routes_lru: BTreeMap<u64, StoreHash>,
    next_seq: u64,
}

impl Offered {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            lru: BTreeMap::new(),
            total_bytes: 0,
            routes_by_hash: HashMap::new(),
            routes_by_raw_nar: HashMap::new(),
            routes_by_other_url: HashMap::new(),
            routes_lru: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    fn get(&mut self, hash: &StoreHash) -> Option<Vec<u8>> {
        let next_seq = self.alloc_seq();
        let (bytes, old_seq) = {
            let entry = self.entries.get_mut(hash)?;
            let old = entry.access_seq;
            entry.access_seq = next_seq;
            (entry.narinfo.to_vec(), old)
        };
        self.lru.remove(&old_seq);
        self.lru.insert(next_seq, *hash);
        self.touch_route(hash);
        Some(bytes)
    }

    #[cfg(test)]
    fn entry_len(&self, hash: &StoreHash) -> Option<usize> {
        self.entries.get(hash).map(|entry| entry.narinfo.len())
    }

    #[cfg(test)]
    fn contains_entry(&self, hash: &StoreHash) -> bool {
        self.entries.contains_key(hash)
    }

    fn touch_route(&mut self, hash: &StoreHash) {
        let Some(old_seq) = self
            .routes_by_hash
            .get(hash)
            .map(|target| target.access_seq)
        else {
            return;
        };
        let next_seq = self.alloc_seq();
        if let Some(target) = self.routes_by_hash.get_mut(hash) {
            target.access_seq = next_seq;
        }
        self.routes_lru.remove(&old_seq);
        self.routes_lru.insert(next_seq, *hash);
    }

    fn unlink_route_url(&mut self, hash: &StoreHash, target: &NarTarget) {
        match &target.custom_url {
            None => {
                let nar_hash = target.identity.hash();
                if self.routes_by_raw_nar.get(&nar_hash) == Some(hash) {
                    self.routes_by_raw_nar.remove(&nar_hash);
                }
            }
            Some(url) => {
                if let Some(nar_hash) = parse_raw_nar_url(url) {
                    if self.routes_by_raw_nar.get(&nar_hash) == Some(hash) {
                        self.routes_by_raw_nar.remove(&nar_hash);
                    }
                } else if self.routes_by_other_url.get(url.as_ref()) == Some(hash) {
                    self.routes_by_other_url.remove(url.as_ref());
                }
            }
        }
    }

    fn remove_route(&mut self, hash: &StoreHash) {
        if let Some(removed) = self.routes_by_hash.remove(hash) {
            self.routes_lru.remove(&removed.access_seq);
            self.unlink_route_url(hash, &removed);
        }
    }

    fn record_route(&mut self, hash: StoreHash, narinfo: &[u8]) {
        let Ok(claims) = NarInfoClaims::parse_external_logical_claims(&hash, narinfo) else {
            return;
        };
        let Some(url) = narinfo_url(narinfo) else {
            return;
        };
        let Some(store_name) = claims
            .store_path()
            .strip_prefix("/nix/store/")
            .and_then(|basename| basename.strip_prefix(hash.as_str()))
            .and_then(|rest| rest.strip_prefix('-'))
            .filter(|name| !name.is_empty() && !name.contains('/'))
        else {
            return;
        };
        self.remove_route(&hash);
        while self.routes_by_hash.len() >= MAX_NAR_URL_ROUTES {
            let Some((_, oldest)) = self.routes_lru.pop_first() else {
                break;
            };
            if let Some(evicted) = self.routes_by_hash.remove(&oldest) {
                self.unlink_route_url(&oldest, &evicted);
            }
        }
        let identity = claims.identity();
        let access_seq = self.alloc_seq();
        let custom_url = match parse_raw_nar_url(url) {
            Some(nar_hash) if nar_hash == identity.hash() => {
                self.routes_by_raw_nar.insert(nar_hash, hash);
                None
            }
            Some(nar_hash) => {
                self.routes_by_raw_nar.insert(nar_hash, hash);
                Some(Box::<str>::from(url))
            }
            None => {
                let boxed = Box::<str>::from(url);
                self.routes_by_other_url.insert(boxed.clone(), hash);
                Some(boxed)
            }
        };
        self.routes_by_hash.insert(
            hash,
            NarTarget {
                store_name: store_name.into(),
                identity,
                custom_url,
                access_seq,
            },
        );
        self.routes_lru.insert(access_seq, hash);
    }

    #[cfg(test)]
    fn insert_within_limit(
        &mut self,
        hash: StoreHash,
        narinfo: Vec<u8>,
        byte_limit: usize,
    ) -> bool {
        let narinfo = narinfo.into_boxed_slice();
        if let Some(existing) = self.entries.get(&hash) {
            let new_total = self
                .total_bytes
                .saturating_sub(existing.narinfo.len())
                .saturating_add(narinfo.len());
            if new_total > byte_limit {
                return false;
            }
            let old_seq = existing.access_seq;
            let access_seq = self.alloc_seq();
            self.total_bytes = new_total;
            self.lru.remove(&old_seq);
            self.lru.insert(access_seq, hash);
            self.record_route(hash, &narinfo);
            self.entries.insert(
                hash,
                OfferedEntry {
                    narinfo,
                    access_seq,
                },
            );
            return true;
        }
        if self.entries.len() >= MAX_OFFERED_PATHS
            || self.total_bytes.saturating_add(narinfo.len()) > byte_limit
        {
            return false;
        }
        let access_seq = self.alloc_seq();
        self.total_bytes += narinfo.len();
        self.record_route(hash, &narinfo);
        self.entries.insert(
            hash,
            OfferedEntry {
                narinfo,
                access_seq,
            },
        );
        self.lru.insert(access_seq, hash);
        true
    }

    fn insert_evicting(&mut self, hash: StoreHash, narinfo: Vec<u8>, byte_limit: usize) -> bool {
        if narinfo.len() > byte_limit {
            return false;
        }
        let narinfo = narinfo.into_boxed_slice();
        if let Some(existing) = self.entries.get(&hash) {
            let candidate_total = self
                .total_bytes
                .saturating_sub(existing.narinfo.len())
                .saturating_add(narinfo.len());
            let old_seq = existing.access_seq;
            if candidate_total <= byte_limit {
                let access_seq = self.alloc_seq();
                self.total_bytes = candidate_total;
                self.lru.remove(&old_seq);
                self.lru.insert(access_seq, hash);
                self.record_route(hash, &narinfo);
                self.entries.insert(
                    hash,
                    OfferedEntry {
                        narinfo,
                        access_seq,
                    },
                );
                return true;
            }
            if let Some(removed) = self.entries.remove(&hash) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.narinfo.len());
                self.lru.remove(&removed.access_seq);
            }
        }
        while self.entries.len() >= MAX_OFFERED_PATHS
            || self.total_bytes.saturating_add(narinfo.len()) > byte_limit
        {
            let Some((_, evict)) = self.lru.pop_first() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&evict) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.narinfo.len());
            }
        }
        if self.entries.len() >= MAX_OFFERED_PATHS
            || self.total_bytes.saturating_add(narinfo.len()) > byte_limit
        {
            return false;
        }
        let access_seq = self.alloc_seq();
        self.total_bytes += narinfo.len();
        self.record_route(hash, &narinfo);
        self.entries.insert(
            hash,
            OfferedEntry {
                narinfo,
                access_seq,
            },
        );
        self.lru.insert(access_seq, hash);
        true
    }

    fn hash_for_nar_request(&mut self, query: &str) -> Option<StoreHash> {
        if let Ok(hash) = StoreHash::parse(query) {
            if self.entries.contains_key(&hash) || self.routes_by_hash.contains_key(&hash) {
                self.touch_route(&hash);
                return Some(hash);
            }
            return None;
        }
        let found = match parse_raw_nar_url(query) {
            Some(nar_hash) => self.routes_by_raw_nar.get(&nar_hash).copied(),
            None => self.routes_by_other_url.get(query).copied(),
        };
        if let Some(hash) = found {
            self.touch_route(&hash);
        }
        found
    }

    fn nar_target(&mut self, hash: &StoreHash) -> Option<(String, NarIdentity)> {
        let (basename, identity) = {
            let target = self.routes_by_hash.get(hash)?;
            (
                format!("{}-{}", hash.as_str(), target.store_name),
                target.identity,
            )
        };
        self.touch_route(hash);
        Some((basename, identity))
    }

    fn cached_store_paths(&self) -> Vec<(StoreHash, String)> {
        let mut items = Vec::with_capacity(self.routes_by_hash.len());
        for (hash, target) in &self.routes_by_hash {
            items.push((*hash, format!("{}-{}", hash.as_str(), target.store_name)));
        }
        for (hash, entry) in &self.entries {
            if self.routes_by_hash.contains_key(hash) {
                continue;
            }
            if let Ok(claims) = NarInfoClaims::parse_external_logical_claims(hash, &entry.narinfo)
                && let Some(basename) = claims.store_path().strip_prefix("/nix/store/")
            {
                items.push((*hash, basename.to_owned()));
            }
        }
        items
    }

    fn retain(&mut self, mut keep: impl FnMut(&StoreHash) -> bool) {
        let mut total = 0usize;
        let lru = &mut self.lru;
        self.entries.retain(|hash, entry| {
            if keep(hash) {
                total += entry.narinfo.len();
                true
            } else {
                lru.remove(&entry.access_seq);
                false
            }
        });
        self.total_bytes = total;
        let mut removed_routes = Vec::new();
        for hash in self.routes_by_hash.keys() {
            if !keep(hash) {
                removed_routes.push(*hash);
            }
        }
        for hash in removed_routes {
            self.remove_route(&hash);
        }
    }

    fn remove(&mut self, hash: &StoreHash) {
        if let Some(removed) = self.entries.remove(hash) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.narinfo.len());
            self.lru.remove(&removed.access_seq);
        }
        self.remove_route(hash);
    }
}

#[derive(Clone, Copy)]
struct BasenameSlot {
    hash: StoreHash,
    offset: u32,
    len: u16,
}

/// Compact in-memory store basename map used only when Nix's `ValidPaths`
/// SQLite index is unavailable. Stores only the name suffixes after `<hash>-`
/// in a single contiguous buffer plus a sorted slot table.
#[derive(Default)]
struct CompactBasenames {
    slots: Vec<BasenameSlot>,
    arena: Vec<u8>,
    delta: HashMap<StoreHash, Option<Box<str>>>,
}

impl CompactBasenames {
    fn from_dir(store_root: &Path, stopping: Option<&AtomicBool>) -> Result<Option<Self>, String> {
        let entries = fs::read_dir(store_root)
            .map_err(|error| format!("reading {}: {error}", store_root.display()))?;
        let mut slots = Vec::new();
        let mut arena = Vec::new();
        for entry in entries.flatten() {
            if stopping.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return Ok(None);
            }
            let name = entry.file_name();
            if let Some(text) = name.to_str()
                && let Ok((hash, suffix)) = validate_store_basename(text)
                && let Ok(offset) = u32::try_from(arena.len())
                && let Ok(len) = u16::try_from(suffix.len())
            {
                arena.extend_from_slice(suffix.as_bytes());
                slots.push(BasenameSlot { hash, offset, len });
            }
        }
        slots.sort_unstable_by_key(|slot| slot.hash);
        slots.dedup_by_key(|slot| slot.hash);
        slots.shrink_to_fit();
        arena.shrink_to_fit();
        Ok(Some(Self {
            slots,
            arena,
            delta: HashMap::new(),
        }))
    }

    fn suffix(&self, hash: &StoreHash) -> Option<&str> {
        if let Some(entry) = self.delta.get(hash) {
            return entry.as_deref();
        }
        let idx = self
            .slots
            .binary_search_by_key(hash, |slot| slot.hash)
            .ok()?;
        let slot = self.slots[idx];
        let start = slot.offset as usize;
        let end = start + slot.len as usize;
        std::str::from_utf8(&self.arena[start..end]).ok()
    }

    fn get(&self, hash: &StoreHash) -> Option<OsString> {
        let suffix = self.suffix(hash)?;
        let mut basename = String::with_capacity(33 + suffix.len());
        basename.push_str(hash.as_str());
        basename.push('-');
        basename.push_str(suffix);
        Some(OsString::from(basename))
    }

    fn contains_key(&self, hash: &StoreHash) -> bool {
        self.suffix(hash).is_some()
    }

    fn insert(&mut self, hash: StoreHash, suffix: &str) {
        self.delta.insert(hash, Some(suffix.into()));
    }

    #[cfg(any(target_os = "linux", test))]
    fn remove_matching(&mut self, hash: &StoreHash, suffix: &str) {
        if self.suffix(hash) == Some(suffix) {
            if self
                .slots
                .binary_search_by_key(hash, |slot| slot.hash)
                .is_ok()
            {
                self.delta.insert(*hash, None);
            } else {
                self.delta.remove(hash);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        let mut count = self.slots.len();
        for (hash, entry) in &self.delta {
            let in_slots = self
                .slots
                .binary_search_by_key(hash, |slot| slot.hash)
                .is_ok();
            match (in_slots, entry) {
                (true, None) => count = count.saturating_sub(1),
                (false, Some(_)) => count += 1,
                _ => {}
            }
        }
        count
    }
}

#[derive(Default)]
enum BasenameIndexMode {
    #[default]
    Unpopulated,
    /// Indexed directly via Nix's `ValidPaths` SQLite B-tree; zero resident basename map.
    Database,
    Memory(CompactBasenames),
}

#[derive(Default)]
struct KnownBasenames {
    mode: BasenameIndexMode,
}

impl KnownBasenames {
    #[cfg(test)]
    fn is_populated(&self) -> bool {
        !matches!(self.mode, BasenameIndexMode::Unpopulated)
    }

    #[cfg(test)]
    fn is_db_backed(&self) -> bool {
        matches!(self.mode, BasenameIndexMode::Database)
    }

    #[cfg(test)]
    fn memory_entry_count(&self) -> usize {
        match &self.mode {
            BasenameIndexMode::Memory(mem) => mem.len(),
            BasenameIndexMode::Unpopulated | BasenameIndexMode::Database => 0,
        }
    }

    #[cfg(test)]
    fn get(&self, hash: &StoreHash) -> Option<OsString> {
        match &self.mode {
            BasenameIndexMode::Memory(mem) => mem.get(hash),
            BasenameIndexMode::Unpopulated | BasenameIndexMode::Database => None,
        }
    }

    #[cfg(test)]
    fn contains_key(&self, hash: &StoreHash) -> bool {
        match &self.mode {
            BasenameIndexMode::Memory(mem) => mem.contains_key(hash),
            BasenameIndexMode::Unpopulated | BasenameIndexMode::Database => false,
        }
    }
}

struct InFlightLookup {
    done: Mutex<Option<Option<Vec<u8>>>>,
    ready: Condvar,
}

impl InFlightLookup {
    fn new() -> Self {
        Self {
            done: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn finish(&self, result: Option<Vec<u8>>) {
        let mut guard = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(result);
        self.ready.notify_all();
    }

    fn wait(&self) -> Option<Vec<u8>> {
        let mut guard = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(result) = guard.as_ref() {
                return result.clone();
            }
            guard = self
                .ready
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Why a peer read did not succeed.
#[derive(Debug)]
pub(crate) enum ShareServeError {
    /// The share decision does not offer this store-path hash.
    Miss,
    /// The store path could not be read, or the caller stopped reading.
    Failed(String),
    /// The streamed NAR hash or size does not match the offered narinfo.
    Mismatch,
}

pub(crate) struct ShareIndex {
    offered: Mutex<Offered>,
    known_basenames: RwLock<KnownBasenames>,
    recent_misses: Mutex<HashMap<StoreHash, Instant>>,
    upstream_misses: Mutex<HashMap<StoreHash, Instant>>,
    in_flight: Mutex<HashMap<StoreHash, Arc<InFlightLookup>>>,
    reference_db: Mutex<Option<ReferenceDatabase>>,
    watcher_active: AtomicBool,
    stopping: Arc<AtomicBool>,
    on_demand_permits: Arc<tokio::sync::Semaphore>,
    nar_stream_permits: Arc<tokio::sync::Semaphore>,
    upstream_agent: OnceLock<ureq::Agent>,
    settings: PeerShareSettings,
}

#[derive(Clone)]
struct LocalPath {
    store_path: NixStorePath,
    nar_hash: NarHash,
    nar_size: u64,
    references: Option<Vec<String>>,
}

#[cfg(test)]
#[derive(Clone)]
enum ScanCandidate {
    Ready(LocalPath),
    Pending { store_path: NixStorePath },
}

#[cfg(test)]
impl ScanCandidate {
    fn hash(&self) -> &StoreHash {
        match self {
            Self::Ready(local) => local.store_path.store(),
            Self::Pending { store_path } => store_path.store(),
        }
    }

    fn is_pending(&self) -> bool {
        matches!(self, Self::Pending { .. })
    }
}

#[cfg(test)]
trait PathSource: Sync {
    /// `None` means the scan stopped before finishing. The caller keeps the previous index.
    fn candidates(&self, stopping: &AtomicBool) -> Result<Option<Vec<ScanCandidate>>, String>;

    fn resolve(
        &self,
        candidate: &ScanCandidate,
        stopping: &AtomicBool,
    ) -> Result<Option<LocalPath>, String>;

    fn resolve_offered(
        &self,
        _candidate: &ScanCandidate,
        _settings: &PeerShareSettings,
    ) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }

    fn verify_unchanged(&self, candidate: &ScanCandidate) -> bool;

    fn keep_unseen_after_scan(&self, hash: &StoreHash, index: &ShareIndex) -> bool;
}

trait UpstreamNarinfo: Sync {
    fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String>;
}

impl ShareIndex {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(settings: PeerShareSettings) -> Self {
        Self::new_with_stopping(settings, Arc::new(AtomicBool::new(false)))
    }

    pub(crate) fn new_with_stopping(
        settings: PeerShareSettings,
        stopping: Arc<AtomicBool>,
    ) -> Self {
        Self {
            offered: Mutex::new(Offered::new()),
            known_basenames: RwLock::new(KnownBasenames::default()),
            recent_misses: Mutex::new(HashMap::new()),
            upstream_misses: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            reference_db: Mutex::new(None),
            watcher_active: AtomicBool::new(false),
            stopping,
            on_demand_permits: Arc::new(tokio::sync::Semaphore::new(SCAN_CONCURRENCY)),
            nar_stream_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_NAR_STREAMS)),
            upstream_agent: OnceLock::new(),
            settings,
        }
    }

    fn upstream_agent(&self) -> ureq::Agent {
        self.upstream_agent
            .get_or_init(|| idle_agent_allowing_status(self.settings.request_timeout))
            .clone()
    }

    pub(crate) async fn acquire_nar_stream_permit(
        &self,
        timeout: Duration,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        tokio::time::timeout(
            timeout,
            Arc::clone(&self.nar_stream_permits).acquire_owned(),
        )
        .await
        .ok()?
        .ok()
    }

    fn with_reference_db<T>(
        &self,
        op: impl Fn(&ReferenceDatabase) -> Result<T, sqlite::Error>,
    ) -> Option<T> {
        let state_dir = self.settings.state_dir.as_deref()?;
        with_cached_reference_db(&self.reference_db, state_dir, op)
    }

    /// Initialize basename lookup mode: probe `ValidPaths` (zero resident
    /// basename map) when `state_dir` is configured, or build a compact
    /// in-memory basename table when no Nix SQLite DB is available.
    pub(crate) fn populate_basenames(&self) {
        let _ = self.reconcile_basenames();
    }

    /// Reconcile cached basename state, `recent_misses`, and `offered` against
    /// the current store directory (or `ValidPaths` when `state_dir` is set).
    pub(crate) fn reconcile_basenames(&self) -> Result<(), String> {
        self.reconcile_basenames_with_snapshot_hook(|| {})
    }

    fn reconcile_basenames_with_snapshot_hook(
        &self,
        snapshot_ready: impl FnOnce(),
    ) -> Result<(), String> {
        if self
            .with_reference_db(|db| db.probe_valid_paths())
            .is_some()
        {
            {
                let mut known = self
                    .known_basenames
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                known.mode = BasenameIndexMode::Database;
            }
            self.clear_recent_misses();
            self.prune_missing_offered(&self.stopping);
            return Ok(());
        }
        let Some(next) =
            CompactBasenames::from_dir(&self.settings.store_root, Some(&self.stopping))?
        else {
            return Ok(());
        };
        snapshot_ready();
        {
            let mut misses = self
                .recent_misses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            misses.retain(|hash, _| !next.contains_key(hash));
        }
        {
            let mut offered = self
                .offered
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            offered.retain(|hash| next.contains_key(hash));
        }
        {
            let mut known = self
                .known_basenames
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            known.mode = BasenameIndexMode::Memory(next);
        }
        Ok(())
    }

    fn prune_missing_offered(&self, stopping: &AtomicBool) {
        let candidates = {
            let offered = self
                .offered
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            offered.cached_store_paths()
        };
        if candidates.is_empty() {
            return;
        }
        let mut missing = Vec::new();
        for (hash, basename) in candidates {
            if stopping.load(Ordering::Acquire) {
                return;
            }
            if fs::symlink_metadata(self.settings.store_root.join(&basename)).is_err() {
                missing.push(hash);
            }
        }
        if !missing.is_empty() {
            let mut offered = self
                .offered
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for hash in &missing {
                offered.remove(hash);
            }
            drop(offered);
            let mut upstream = self
                .upstream_misses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for hash in &missing {
                upstream.remove(hash);
            }
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn note_store_path_added(&self, basename: OsString) {
        let Some(text) = basename.to_str() else {
            return;
        };
        let Ok((hash, suffix)) = validate_store_basename(text) else {
            return;
        };
        {
            let mut known = self
                .known_basenames
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let BasenameIndexMode::Memory(mem) = &mut known.mode {
                mem.insert(hash, suffix);
            }
        }
        self.recent_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&hash);
        self.upstream_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&hash);
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn note_store_path_removed(&self, basename: &OsStr) {
        let Some(text) = basename.to_str() else {
            return;
        };
        let Ok((hash, suffix)) = validate_store_basename(text) else {
            return;
        };
        if fs::symlink_metadata(self.settings.store_root.join(basename)).is_ok() {
            return;
        }
        {
            let mut known = self
                .known_basenames
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let BasenameIndexMode::Memory(mem) = &mut known.mode {
                mem.remove_matching(&hash, suffix);
            }
        }
        self.offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&hash);
        self.upstream_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&hash);
    }

    fn is_recent_upstream_miss(&self, hash: &StoreHash) -> bool {
        let mut misses = self
            .upstream_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match misses.get(hash).copied() {
            Some(at) if at.elapsed() < UPSTREAM_MISS_TTL => true,
            Some(_) => {
                misses.remove(hash);
                false
            }
            None => false,
        }
    }

    fn record_upstream_miss(&self, hash: StoreHash) {
        let mut misses = self
            .upstream_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if misses.len() >= MAX_UPSTREAM_MISSES && !misses.contains_key(&hash) {
            misses.retain(|_, at| at.elapsed() < UPSTREAM_MISS_TTL);
            if misses.len() >= MAX_UPSTREAM_MISSES
                && let Some(oldest) = misses
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(oldest_hash, _)| *oldest_hash)
            {
                misses.remove(&oldest);
            }
        }
        misses.insert(hash, Instant::now());
    }

    fn clear_upstream_miss(&self, hash: &StoreHash) {
        let mut misses = self
            .upstream_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !misses.is_empty() {
            misses.remove(hash);
        }
    }

    pub(crate) fn clear_recent_misses(&self) {
        self.recent_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub(crate) fn watch_store(
        index: Arc<Self>,
        stopping: Arc<AtomicBool>,
        wait_for_scan: std::sync::mpsc::Receiver<()>,
    ) -> Result<thread::JoinHandle<()>, String> {
        spawn_store_watcher(index, stopping, wait_for_scan)
    }

    pub(crate) fn refresh_interval(&self) -> Duration {
        self.settings.refresh_interval
    }

    /// Snapshot currently offered paths for tracker registration.
    pub(crate) fn offered_hashes(&self) -> Vec<String> {
        let offered = self
            .offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut hashes: Vec<_> = offered
            .entries
            .keys()
            .map(|hash| hash.as_str().to_owned())
            .collect();
        hashes.sort_unstable();
        hashes
    }

    pub(crate) fn narinfo(&self, hash: &StoreHash) -> Option<Vec<u8>> {
        self.offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(hash)
    }

    /// Resolve a store-path hash for async callers without blocking runtime threads.
    pub(crate) async fn resolve_narinfo_async(
        index: &Arc<Self>,
        hash: StoreHash,
        timeout: Duration,
    ) -> Option<Vec<u8>> {
        if let Some(narinfo) = index.narinfo(&hash) {
            return Some(narinfo);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let _permit = tokio::time::timeout_at(
            deadline,
            Arc::clone(&index.on_demand_permits).acquire_owned(),
        )
        .await
        .ok()?
        .ok()?;
        let cloned = Arc::clone(index);
        tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || cloned.resolve_narinfo(&hash)),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
    }

    /// Resolve a store-path hash on demand when absent from the in-memory index.
    ///
    /// Performs local disk hashing, SQLite reference lookups, and HTTP upstream
    /// fetches; async callers must execute this off runtime worker threads.
    pub(crate) fn resolve_narinfo(&self, hash: &StoreHash) -> Option<Vec<u8>> {
        if let Some(narinfo) = self.narinfo(hash) {
            return Some(narinfo);
        }
        if self.is_recent_miss(hash) {
            return None;
        }
        let (lookup, is_leader) = {
            let mut map = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = map.get(hash) {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(InFlightLookup::new());
                map.insert(*hash, Arc::clone(&created));
                (created, true)
            }
        };
        if !is_leader {
            return lookup.wait();
        }
        struct InFlightGuard<'a> {
            index: &'a ShareIndex,
            hash: StoreHash,
            lookup: Arc<InFlightLookup>,
            result: Option<Vec<u8>>,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                self.index
                    .in_flight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&self.hash);
                self.lookup.finish(self.result.clone());
            }
        }
        let mut guard = InFlightGuard {
            index: self,
            hash: *hash,
            lookup,
            result: None,
        };
        let resolved = self.resolve_uncached(hash);
        guard.result = resolved.clone();
        resolved
    }

    fn resolve_uncached(&self, hash: &StoreHash) -> Option<Vec<u8>> {
        if let Some(narinfo) = self.narinfo(hash) {
            return Some(narinfo);
        }
        if !self.settings.publish_all && self.is_recent_upstream_miss(hash) {
            return None;
        }
        let Some(basename) = self.locate_store_basename(hash) else {
            self.record_recent_miss(hash);
            return None;
        };
        let store_path = basename
            .to_str()
            .and_then(|name| NixStorePath::from_basename(name).ok())?;
        if fs::symlink_metadata(self.settings.store_root.join(&basename)).is_err() {
            self.record_recent_miss(hash);
            return None;
        }
        if let Some(narinfo) = self.resolve_from_valid_paths(&store_path) {
            return self.store_resolved_narinfo(hash, narinfo);
        }
        let upstream = HttpUpstream {
            upstream: &self.settings.upstream,
            agent: self.upstream_agent(),
        };
        if !self.settings.publish_all {
            let fetched = match upstream.fetch(hash) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    self.record_upstream_miss(*hash);
                    self.record_recent_miss(hash);
                    return None;
                }
                Err(_) => {
                    self.record_recent_miss(hash);
                    return None;
                }
            };
            // Verify the upstream narinfo claims this exact store path before hashing disk.
            let Ok(claims) = NarInfoClaims::parse_external_logical_claims(hash, &fetched) else {
                self.record_recent_miss(hash);
                return None;
            };
            if claims.store_path() != store_path.as_str() {
                self.record_recent_miss(hash);
                return None;
            }
            let db_meta = self
                .with_reference_db(|db| db.valid_path_metadata(store_path.as_str()))
                .flatten();
            let local = match db_meta {
                Some(meta) => LocalPath {
                    store_path,
                    nar_hash: meta.nar_hash,
                    nar_size: meta.nar_size,
                    references: Some(meta.references),
                },
                None => local_path_with_references(
                    &self.settings.store_root,
                    &basename,
                    None,
                    &self.stopping,
                )
                .ok()
                .flatten()?,
            };
            if claims.identity().hash() != local.nar_hash {
                self.record_recent_miss(hash);
                return None;
            }
            self.clear_upstream_miss(hash);
            return self.store_resolved_narinfo(hash, fetched);
        }
        let local = self.resolve_local_path(&store_path, &basename)?;
        let fetched = match upstream.fetch(hash) {
            Ok(bytes) => bytes,
            Err(_) => {
                self.record_recent_miss(hash);
                return None;
            }
        };
        let narinfo = match offer_narinfo(&local, fetched.as_deref(), &self.settings) {
            Ok(Some(narinfo)) => narinfo,
            Ok(None) | Err(_) => {
                self.record_recent_miss(hash);
                return None;
            }
        };
        self.store_resolved_narinfo(hash, narinfo)
    }

    fn store_resolved_narinfo(&self, hash: &StoreHash, narinfo: Vec<u8>) -> Option<Vec<u8>> {
        let stored = self
            .offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert_evicting(*hash, narinfo.clone(), MAX_OFFERED_BYTES);
        if stored {
            self.recent_misses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(hash);
            Some(narinfo)
        } else {
            None
        }
    }

    fn resolve_from_valid_paths(&self, store_path: &NixStorePath) -> Option<Vec<u8>> {
        if !self.settings.publish_all {
            return None;
        }
        let db_meta = self
            .with_reference_db(|db| db.valid_path_metadata(store_path.as_str()))
            .flatten()?;
        narinfo_from_db_meta(store_path, db_meta, self.settings.signing_key.as_ref())
    }

    fn resolve_local_path(&self, store_path: &NixStorePath, basename: &OsStr) -> Option<LocalPath> {
        if let Some(Some(db_meta)) =
            self.with_reference_db(|db| db.valid_path_metadata(store_path.as_str()))
        {
            return Some(LocalPath {
                store_path: store_path.clone(),
                nar_hash: db_meta.nar_hash,
                nar_size: db_meta.nar_size,
                references: Some(db_meta.references),
            });
        }
        let references = self
            .settings
            .publish_all
            .then(|| {
                self.with_reference_db(|db| db.references(store_path.as_str()))
                    .flatten()
            })
            .flatten();
        local_path_with_references(
            &self.settings.store_root,
            basename,
            references,
            &self.stopping,
        )
        .ok()
        .flatten()
    }

    fn locate_store_basename(&self, hash: &StoreHash) -> Option<OsString> {
        enum LookupState {
            Found(OsString),
            Database,
            MemoryMiss,
            Unpopulated,
        }
        let state = {
            let known = self
                .known_basenames
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &known.mode {
                BasenameIndexMode::Unpopulated => LookupState::Unpopulated,
                BasenameIndexMode::Database => LookupState::Database,
                BasenameIndexMode::Memory(mem) => match mem.get(hash) {
                    Some(basename) => LookupState::Found(basename),
                    None => LookupState::MemoryMiss,
                },
            }
        };
        match state {
            LookupState::Found(basename) => return Some(basename),
            LookupState::Database => {
                return self
                    .with_reference_db(|db| db.store_basename(&self.settings.store_root, hash))
                    .flatten();
            }
            LookupState::Unpopulated => {
                self.populate_basenames();
                let known = self
                    .known_basenames
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match &known.mode {
                    BasenameIndexMode::Database => {
                        drop(known);
                        return self
                            .with_reference_db(|db| {
                                db.store_basename(&self.settings.store_root, hash)
                            })
                            .flatten();
                    }
                    BasenameIndexMode::Memory(mem) => {
                        if let Some(basename) = mem.get(hash) {
                            return Some(basename);
                        }
                    }
                    BasenameIndexMode::Unpopulated => {}
                }
            }
            LookupState::MemoryMiss => {}
        }
        if let Some(Some(basename)) =
            self.with_reference_db(|db| db.store_basename(&self.settings.store_root, hash))
        {
            return Some(basename);
        }
        if self.settings.state_dir.is_some() || self.watcher_active.load(Ordering::Acquire) {
            return None;
        }
        let found = find_store_basename(&self.settings.store_root, hash)?;
        if let Some(text) = found.to_str()
            && let Ok((parsed_hash, suffix)) = validate_store_basename(text)
        {
            let mut known = self
                .known_basenames
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let BasenameIndexMode::Memory(mem) = &mut known.mode {
                mem.insert(parsed_hash, suffix);
            }
        }
        Some(found)
    }

    fn is_recent_miss(&self, hash: &StoreHash) -> bool {
        let mut misses = self
            .recent_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&recorded) = misses.get(hash) {
            if recorded.elapsed() < NEGATIVE_MISS_TTL {
                return true;
            }
            misses.remove(hash);
        }
        false
    }

    fn record_recent_miss(&self, hash: &StoreHash) {
        let mut misses = self
            .recent_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if misses.len() >= MAX_NEGATIVE_MISSES {
            misses.retain(|_, ts| now.duration_since(*ts) < NEGATIVE_MISS_TTL);
            if misses.len() >= MAX_NEGATIVE_MISSES {
                misses.clear();
            }
        }
        misses.insert(*hash, now);
    }

    /// Return the expected [`NarIdentity`] for an offered store-path hash
    /// without cloning the cached narinfo document.
    pub(crate) fn nar_identity(&self, hash: &StoreHash) -> Option<NarIdentity> {
        let mut offered = self
            .offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, identity)) = offered.nar_target(hash) {
            return Some(identity);
        }
        if let Some(narinfo) = offered.get(hash) {
            return NarInfoClaims::parse_external_logical_claims(hash, &narinfo)
                .ok()
                .map(|claims| claims.identity());
        }
        None
    }

    /// Stream the raw NAR for an offered store-path hash.
    ///
    /// Bytes start leaving before the store file has been read in full, and
    /// this call keeps none of them. `Ok` means the streamed NarHash and
    /// NarSize match the offered narinfo. Peer protocols share this identity
    /// check while keeping their own framing and response-commit behavior.
    pub(crate) fn write_nar<W: Write>(
        &self,
        hash: &StoreHash,
        output: W,
    ) -> Result<(), ShareServeError> {
        let (path, identity) = {
            let mut offered = self
                .offered
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((basename, identity)) = offered.nar_target(hash) {
                (self.settings.store_root.join(basename), identity)
            } else if let Some(narinfo) = offered.get(hash) {
                let claims =
                    NarInfoClaims::parse_external_logical_claims(hash, &narinfo).map_err(|_| {
                        ShareServeError::Failed("peer share narinfo is invalid".to_owned())
                    })?;
                let path = offered_store_file(&self.settings.store_root, &claims)?;
                (path, claims.identity())
            } else {
                return Err(ShareServeError::Miss);
            }
        };
        let (digest, size) = write_store_nar_cancellable(&path, output, &self.stopping)
            .map_err(ShareServeError::Failed)?;
        let actual = NarHash::from_digest(digest);
        if identity.hash() != actual || identity.size().get() != size {
            return Err(ShareServeError::Mismatch);
        }
        Ok(())
    }

    /// Resolve a peerix or mesh NAR query to an offered store-path hash.
    ///
    /// The query is the narinfo `URL` value. A bare store-path hash is also
    /// accepted when that path is offered.
    pub(crate) fn hash_for_nar_request(&self, query: &str) -> Option<StoreHash> {
        let query = query.trim();
        if query.is_empty() || query.len() > 1024 {
            return None;
        }
        self.offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hash_for_nar_request(query)
    }

    #[cfg(test)]
    pub(crate) fn insert_offered_for_test(&self, hash: StoreHash, narinfo: Vec<u8>) {
        let mut offered = self
            .offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = offered.insert_within_limit(hash, narinfo, MAX_OFFERED_BYTES);
    }

    /// Periodic maintenance for the on-demand peer-share caches.
    ///
    /// Clears transient negative misses, expires old upstream 404 entries,
    /// prunes cached entries whose store paths disappeared from disk, and
    /// refreshes the compact basename map only when neither `ValidPaths` nor
    /// a store watcher is active. Never pre-scans the full store into RAM.
    pub(crate) fn refresh(&self, stopping: &AtomicBool) -> Result<(), String> {
        if stopping.load(Ordering::Acquire) {
            return Ok(());
        }
        self.clear_recent_misses();
        self.upstream_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, at| at.elapsed() < UPSTREAM_MISS_TTL);
        self.prune_missing_offered(stopping);
        if stopping.load(Ordering::Acquire) {
            return Ok(());
        }
        let needs_reconcile = {
            let known = self
                .known_basenames
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            matches!(known.mode, BasenameIndexMode::Unpopulated)
                || (matches!(known.mode, BasenameIndexMode::Memory(_))
                    && !self.watcher_active.load(Ordering::Acquire))
        };
        if needs_reconcile {
            self.reconcile_basenames()?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn refresh_from(
        &self,
        source: &impl PathSource,
        upstream: &impl UpstreamNarinfo,
        stopping: &AtomicBool,
        offered_byte_limit: usize,
    ) -> Result<RefreshOutcome, String> {
        let settings = &self.settings;
        self.clear_recent_misses();
        self.upstream_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, at| at.elapsed() < UPSTREAM_MISS_TTL);
        let Some(candidates) = source.candidates(stopping)? else {
            return Ok(RefreshOutcome::Stopped);
        };
        let workers = SCAN_CONCURRENCY.min(candidates.len()).max(1);
        let stop_pass = AtomicBool::new(false);

        enum CandidateResult {
            KeepExisting,
            Offered(Vec<u8>),
            Skip,
            UpstreamFailed(String),
            SigningFailed(String),
            ReadFailed(String),
        }

        struct OrderedState {
            completed: BTreeMap<usize, CandidateResult>,
            next_dispatch: usize,
            next_commit: usize,
            seen: HashSet<StoreHash>,
            offered_count: usize,
            offered_bytes: usize,
            upstream_failure: Option<String>,
            signing_failure: Option<String>,
            read_failure: Option<String>,
            limit_reached: bool,
        }

        let ordered = Mutex::new(OrderedState {
            completed: BTreeMap::new(),
            next_dispatch: 0,
            next_commit: 0,
            seen: HashSet::new(),
            offered_count: 0,
            offered_bytes: 0,
            upstream_failure: None,
            signing_failure: None,
            read_failure: None,
            limit_reached: false,
        });
        let committed = Condvar::new();

        let process_candidate = |candidate: &ScanCandidate| -> CandidateResult {
            let hash = candidate.hash();
            let already_offered = self
                .offered
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_entry(hash);
            if candidate.is_pending() && already_offered && source.verify_unchanged(candidate) {
                return CandidateResult::KeepExisting;
            }
            if candidate.is_pending()
                && !settings.publish_all
                && !already_offered
                && self.is_recent_upstream_miss(hash)
            {
                return CandidateResult::Skip;
            }
            if let Ok(Some(narinfo)) = source.resolve_offered(candidate, settings) {
                return CandidateResult::Offered(narinfo);
            }
            if candidate.is_pending() && !settings.publish_all {
                if !source.verify_unchanged(candidate) {
                    return CandidateResult::Skip;
                }
                let fetched = match upstream.fetch(hash) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        self.record_upstream_miss(*hash);
                        return CandidateResult::Skip;
                    }
                    Err(error) => return CandidateResult::UpstreamFailed(error),
                };
                let local = match source.resolve(candidate, stopping) {
                    Ok(Some(local)) => local,
                    Ok(None) => return CandidateResult::Skip,
                    Err(error) => return CandidateResult::ReadFailed(error),
                };
                return match offer_narinfo(&local, Some(&fetched), settings) {
                    Ok(Some(narinfo)) => {
                        self.clear_upstream_miss(hash);
                        CandidateResult::Offered(narinfo)
                    }
                    Ok(None) => CandidateResult::Skip,
                    Err(error) => CandidateResult::SigningFailed(error),
                };
            }
            let local = match source.resolve(candidate, stopping) {
                Ok(Some(local)) => local,
                Ok(None) => return CandidateResult::Skip,
                Err(error) => return CandidateResult::ReadFailed(error),
            };
            let fetched = match upstream.fetch(hash) {
                Ok(bytes) => bytes,
                Err(error) => return CandidateResult::UpstreamFailed(error),
            };
            match offer_narinfo(&local, fetched.as_deref(), settings) {
                Ok(Some(narinfo)) => {
                    if !settings.publish_all {
                        self.clear_upstream_miss(hash);
                    }
                    CandidateResult::Offered(narinfo)
                }
                Ok(None) => {
                    if !settings.publish_all && fetched.is_none() {
                        self.record_upstream_miss(*hash);
                    }
                    CandidateResult::Skip
                }
                Err(error) => CandidateResult::SigningFailed(error),
            }
        };

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        let idx = {
                            let mut state = ordered
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            while !stopping.load(Ordering::Acquire)
                                && !stop_pass.load(Ordering::Acquire)
                                && state.next_dispatch < candidates.len()
                                && state.next_dispatch.saturating_sub(state.next_commit)
                                    >= MAX_REFRESH_PENDING_COMMITS
                            {
                                state = committed
                                    .wait_timeout(state, REFRESH_COMMIT_WAIT_INTERVAL)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .0;
                            }
                            if stopping.load(Ordering::Acquire)
                                || stop_pass.load(Ordering::Acquire)
                                || state.next_dispatch >= candidates.len()
                            {
                                break;
                            }
                            let idx = state.next_dispatch;
                            state.next_dispatch += 1;
                            idx
                        };
                        let candidate = &candidates[idx];
                        let outcome = process_candidate(candidate);
                        let mut state = ordered
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        state.completed.insert(idx, outcome);
                        let mut advanced = false;
                        loop {
                            let commit_idx = state.next_commit;
                            let Some(entry) = state.completed.remove(&commit_idx) else {
                                break;
                            };
                            state.next_commit += 1;
                            advanced = true;
                            let hash = *candidates[commit_idx].hash();
                            match entry {
                                CandidateResult::Skip => {}
                                CandidateResult::UpstreamFailed(error) => {
                                    state.upstream_failure.get_or_insert(error);
                                }
                                CandidateResult::SigningFailed(error) => {
                                    state.signing_failure.get_or_insert(error);
                                }
                                CandidateResult::ReadFailed(error) => {
                                    state.read_failure.get_or_insert(error);
                                    stop_pass.store(true, Ordering::Release);
                                }
                                CandidateResult::KeepExisting => {
                                    let existing_len = self
                                        .offered
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .entry_len(&hash);
                                    if let Some(len) = existing_len {
                                        if state.offered_count >= MAX_OFFERED_PATHS
                                            || state.offered_bytes.saturating_add(len)
                                                > offered_byte_limit
                                        {
                                            state.limit_reached = true;
                                            stop_pass.store(true, Ordering::Release);
                                            break;
                                        }
                                        state.offered_count += 1;
                                        state.offered_bytes += len;
                                        state.seen.insert(hash);
                                    }
                                }
                                CandidateResult::Offered(narinfo) => {
                                    let narinfo_len = narinfo.len();
                                    if state.offered_count >= MAX_OFFERED_PATHS
                                        || state.offered_bytes.saturating_add(narinfo_len)
                                            > offered_byte_limit
                                    {
                                        state.limit_reached = true;
                                        stop_pass.store(true, Ordering::Release);
                                        break;
                                    }
                                    let inserted = self
                                        .offered
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .insert_within_limit(hash, narinfo, offered_byte_limit);
                                    if !inserted {
                                        state.limit_reached = true;
                                        stop_pass.store(true, Ordering::Release);
                                        break;
                                    }
                                    state.offered_count += 1;
                                    state.offered_bytes += narinfo_len;
                                    state.seen.insert(hash);
                                }
                            }
                        }
                        if advanced || stop_pass.load(Ordering::Acquire) {
                            committed.notify_all();
                        }
                    }
                });
            }
        });

        let state = ordered
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(error) = state.read_failure {
            return Err(error);
        }
        if stopping.load(Ordering::Acquire) {
            return Ok(RefreshOutcome::Stopped);
        }
        let seen = &state.seen;
        self.offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|hash| seen.contains(hash) || source.keep_unseen_after_scan(hash, self));
        Ok(RefreshOutcome::Complete(refresh_warning(
            state.upstream_failure,
            state.signing_failure,
            state.limit_reached,
        )))
    }
}

#[cfg(test)]
fn refresh_warning(
    upstream_failure: Option<String>,
    signing_failure: Option<String>,
    limit_reached: bool,
) -> Option<String> {
    let mut warnings = Vec::new();
    if let Some(error) = upstream_failure {
        warnings.push(format!(
            "peer share upstream lookup failed; unmatched paths stay unoffered: {error}"
        ));
    }
    if let Some(error) = signing_failure {
        warnings.push(format!(
            "peer share left a path unoffered because its narinfo could not be built: {error}"
        ));
    }
    if limit_reached {
        warnings.push("peer share offer limit reached; later paths stay unoffered".to_owned());
    }
    (!warnings.is_empty()).then(|| warnings.join(" "))
}

#[cfg(test)]
#[derive(Debug)]
enum RefreshOutcome {
    Complete(Option<String>),
    Stopped,
}

/// Fail before the daemon reports ready when the configured store cannot be listed.
pub(crate) fn ensure_store_readable(store_root: &Path) -> Result<(), String> {
    fs::read_dir(store_root)
        .map_err(|error| format!("cannot read Nix store {}: {error}", store_root.display()))?;
    Ok(())
}

const _: () = assert!(SCAN_CONCURRENCY >= 1 && SCAN_CONCURRENCY <= 8);

fn offer_narinfo(
    local: &LocalPath,
    upstream: Option<&[u8]>,
    settings: &PeerShareSettings,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(bytes) = upstream
        && upstream_matches(local, bytes)
    {
        return Ok(Some(bytes.to_vec()));
    }
    if !settings.publish_all {
        return Ok(None);
    }
    let Some(signing_key) = &settings.signing_key else {
        return Ok(None);
    };
    let Some(references) = &local.references else {
        return Ok(None);
    };
    signed_narinfo(local, references, signing_key).map(Some)
}

fn offered_store_file(
    store_root: &Path,
    claims: &NarInfoClaims,
) -> Result<PathBuf, ShareServeError> {
    let path = NixStorePath::parse(claims.store_path().to_owned()).map_err(|_| {
        ShareServeError::Failed("peer share narinfo store path is invalid".to_owned())
    })?;
    let basename = path
        .as_str()
        .strip_prefix("/nix/store/")
        .filter(|basename| !basename.is_empty() && !basename.contains('/'))
        .ok_or_else(|| {
            ShareServeError::Failed("peer share narinfo store path is invalid".to_owned())
        })?;
    Ok(store_root.join(basename))
}

fn narinfo_url(narinfo: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(narinfo).ok()?;
    text.lines().find_map(|line| {
        let value = line.strip_prefix("URL:")?.trim();
        (!value.is_empty()).then_some(value)
    })
}

impl std::fmt::Display for ShareServeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Miss => formatter.write_str("share miss"),
            Self::Failed(error) => formatter.write_str(error),
            Self::Mismatch => formatter.write_str("nar mismatch"),
        }
    }
}

fn upstream_matches(local: &LocalPath, bytes: &[u8]) -> bool {
    NarInfoClaims::parse_external_logical_claims(local.store_path.store(), bytes).is_ok_and(
        |claims| {
            claims.store_path() == local.store_path.as_str()
                && claims.identity().hash() == local.nar_hash
        },
    )
}

fn signed_narinfo(
    local: &LocalPath,
    references: &[String],
    signing_key: &NixSigningKey,
) -> Result<Vec<u8>, String> {
    let identity = NarIdentity::new(local.nar_hash, NarSize::new(local.nar_size));
    let mut metadata = NarInfoMetadata::from_store_metadata(
        local.store_path.as_str().to_owned(),
        None,
        None,
        identity,
        references.to_vec(),
        Vec::new(),
    )
    .map_err(|_| "peer share narinfo claims are invalid".to_owned())?;
    metadata.add_signature(signing_key.sign_fingerprint(&metadata.claims().fingerprint()));
    metadata
        .serialize(NarRepresentation::Raw(identity))
        .map_err(|_| "peer share narinfo is too large".to_owned())
}

fn narinfo_from_db_meta(
    store_path: &NixStorePath,
    db_meta: DbPathMetadata,
    signing_key: Option<&NixSigningKey>,
) -> Option<Vec<u8>> {
    let identity = NarIdentity::new(db_meta.nar_hash, NarSize::new(db_meta.nar_size));
    if !db_meta.signatures.is_empty() {
        let metadata = NarInfoMetadata::from_store_metadata(
            store_path.as_str().to_owned(),
            db_meta.content_address,
            db_meta.deriver,
            identity,
            db_meta.references,
            db_meta.signatures,
        )
        .ok()?;
        return metadata.serialize(NarRepresentation::Raw(identity)).ok();
    }
    let signing_key = signing_key?;
    let mut metadata = NarInfoMetadata::from_store_metadata(
        store_path.as_str().to_owned(),
        db_meta.content_address,
        db_meta.deriver,
        identity,
        db_meta.references,
        Vec::new(),
    )
    .ok()?;
    metadata.add_signature(signing_key.sign_fingerprint(&metadata.claims().fingerprint()));
    metadata.serialize(NarRepresentation::Raw(identity)).ok()
}

#[cfg(test)]
struct FilesystemSource<'a> {
    store_root: &'a Path,
    state_dir: Option<&'a Path>,
    publish_all: bool,
    known_basenames: Option<&'a RwLock<KnownBasenames>>,
    reference_db: Option<&'a Mutex<Option<ReferenceDatabase>>>,
}

#[cfg(test)]
impl PathSource for FilesystemSource<'_> {
    fn candidates(&self, stopping: &AtomicBool) -> Result<Option<Vec<ScanCandidate>>, String> {
        if stopping.load(Ordering::Acquire) {
            return Ok(None);
        }
        let entries = fs::read_dir(self.store_root)
            .map_err(|error| format!("reading {}: {error}", self.store_root.display()))?
            .map(|entry| {
                entry
                    .map_err(|error| format!("reading {}: {error}", self.store_root.display()))
                    .map(|entry| entry.file_name())
            });
        let use_db = self
            .state_dir
            .and_then(|state_dir| {
                if let Some(cache) = self.reference_db {
                    with_cached_reference_db(cache, state_dir, |db| db.probe_valid_paths())
                } else {
                    ReferenceDatabase::open(state_dir).and_then(|db| db.probe_valid_paths().ok())
                }
            })
            .is_some();
        let mut compact =
            (!use_db && self.known_basenames.is_some()).then(CompactBasenames::default);
        let Some(names) = bounded_directory_names_with_index(
            entries,
            MAX_SCANNED_PATHS,
            stopping,
            compact.as_mut(),
        )?
        else {
            return Ok(None);
        };
        if let Some(target) = self.known_basenames {
            let mut guard = target
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if use_db {
                guard.mode = BasenameIndexMode::Database;
            } else if let Some(mut mem) = compact {
                mem.slots.sort_unstable_by_key(|slot| slot.hash);
                mem.slots.dedup_by_key(|slot| slot.hash);
                mem.slots.shrink_to_fit();
                mem.arena.shrink_to_fit();
                guard.mode = BasenameIndexMode::Memory(mem);
            }
        }
        let candidates = names
            .into_iter()
            .filter_map(|basename| {
                let store_path = basename
                    .to_str()
                    .and_then(|s| NixStorePath::from_basename(s).ok())?;
                Some(ScanCandidate::Pending { store_path })
            })
            .collect();
        Ok(Some(candidates))
    }

    fn resolve_offered(
        &self,
        candidate: &ScanCandidate,
        settings: &PeerShareSettings,
    ) -> Result<Option<Vec<u8>>, String> {
        if !self.publish_all {
            return Ok(None);
        }
        let ScanCandidate::Pending { store_path } = candidate else {
            return Ok(None);
        };
        if fs::symlink_metadata(self.store_root.join(store_path.basename())).is_err() {
            return Ok(None);
        }
        let db_meta = if let (Some(cache), Some(state_dir)) = (self.reference_db, self.state_dir) {
            with_cached_reference_db(cache, state_dir, |db| {
                db.valid_path_metadata(store_path.as_str())
            })
            .flatten()
        } else {
            self.state_dir
                .and_then(ReferenceDatabase::open)
                .and_then(|db| db.valid_path_metadata(store_path.as_str()).ok().flatten())
        };
        Ok(db_meta
            .and_then(|meta| narinfo_from_db_meta(store_path, meta, settings.signing_key.as_ref())))
    }

    fn resolve(
        &self,
        candidate: &ScanCandidate,
        stopping: &AtomicBool,
    ) -> Result<Option<LocalPath>, String> {
        match candidate {
            ScanCandidate::Ready(local) => Ok(Some(local.clone())),
            ScanCandidate::Pending { store_path } => {
                let basename = OsStr::new(store_path.basename());
                if fs::symlink_metadata(self.store_root.join(basename)).is_err() {
                    return Ok(None);
                }
                let db_meta = if let (Some(cache), Some(state_dir)) =
                    (self.reference_db, self.state_dir)
                {
                    with_cached_reference_db(cache, state_dir, |db| {
                        db.valid_path_metadata(store_path.as_str())
                    })
                    .flatten()
                } else {
                    self.state_dir
                        .and_then(ReferenceDatabase::open)
                        .and_then(|db| db.valid_path_metadata(store_path.as_str()).ok().flatten())
                };
                if let Some(meta) = db_meta {
                    return Ok(Some(LocalPath {
                        store_path: store_path.clone(),
                        nar_hash: meta.nar_hash,
                        nar_size: meta.nar_size,
                        references: Some(meta.references),
                    }));
                }
                let references = if self.publish_all {
                    if let (Some(cache), Some(state_dir)) = (self.reference_db, self.state_dir) {
                        with_cached_reference_db(cache, state_dir, |db| {
                            db.references(store_path.as_str())
                        })
                        .flatten()
                    } else {
                        self.state_dir
                            .and_then(ReferenceDatabase::open)
                            .and_then(|db| db.references(store_path.as_str()).ok().flatten())
                    }
                } else {
                    None
                };
                local_path_with_references(self.store_root, basename, references, stopping)
            }
        }
    }

    fn verify_unchanged(&self, candidate: &ScanCandidate) -> bool {
        match candidate {
            ScanCandidate::Ready(_) => false,
            ScanCandidate::Pending { store_path } => {
                fs::symlink_metadata(self.store_root.join(store_path.basename())).is_ok()
            }
        }
    }

    fn keep_unseen_after_scan(&self, hash: &StoreHash, index: &ShareIndex) -> bool {
        let known = index
            .known_basenames
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &known.mode {
            BasenameIndexMode::Memory(mem) => mem.contains_key(hash),
            BasenameIndexMode::Database => {
                drop(known);
                index
                    .with_reference_db(|db| db.store_basename(self.store_root, hash))
                    .flatten()
                    .is_some()
            }
            BasenameIndexMode::Unpopulated => false,
        }
    }
}

#[cfg(test)]
impl FilesystemSource<'_> {
    fn list_limited(
        &self,
        stopping: &AtomicBool,
        limit: usize,
    ) -> Result<Option<Vec<LocalPath>>, String> {
        if stopping.load(Ordering::Acquire) {
            return Ok(None);
        }
        let references = self
            .publish_all
            .then(|| self.state_dir.and_then(ReferenceDatabase::open))
            .flatten();
        let entries = fs::read_dir(self.store_root)
            .map_err(|error| format!("reading {}: {error}", self.store_root.display()))?
            .map(|entry| {
                entry
                    .map_err(|error| format!("reading {}: {error}", self.store_root.display()))
                    .map(|entry| entry.file_name())
            });
        let Some(names) = bounded_directory_names(entries, limit, stopping)? else {
            return Ok(None);
        };
        let mut paths = Vec::new();
        for name in names {
            if stopping.load(Ordering::Acquire) {
                return Ok(None);
            }
            if let Some(path) = local_path(self.store_root, &name, references.as_ref(), stopping)? {
                paths.push(path);
            }
        }
        Ok(Some(paths))
    }
}

fn find_store_basename(store_root: &Path, hash: &StoreHash) -> Option<OsString> {
    let prefix = format!("{}-", hash.as_str());
    let entries = fs::read_dir(store_root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(text) = name.to_str()
            && text.starts_with(&prefix)
            && validate_store_basename(text).is_ok()
        {
            return Some(name);
        }
    }
    None
}

/// Keeps at most `limit` names while the iterator is consumed. `None` means
/// shutdown was requested and the caller should keep the previous index.
#[cfg(test)]
fn bounded_directory_names(
    entries: impl Iterator<Item = Result<OsString, String>>,
    limit: usize,
    stopping: &AtomicBool,
) -> Result<Option<Vec<OsString>>, String> {
    bounded_directory_names_with_index(entries, limit, stopping, None)
}

#[cfg(test)]
fn bounded_directory_names_with_index(
    mut entries: impl Iterator<Item = Result<OsString, String>>,
    limit: usize,
    stopping: &AtomicBool,
    mut all_basenames: Option<&mut CompactBasenames>,
) -> Result<Option<Vec<OsString>>, String> {
    let mut selected = BinaryHeap::new();
    loop {
        if stopping.load(Ordering::Acquire) {
            return Ok(None);
        }
        let Some(entry) = entries.next() else {
            break;
        };
        let name = entry?;
        if let Some(basenames) = all_basenames.as_deref_mut()
            && let Some(text) = name.to_str()
            && let Ok((hash, suffix)) = validate_store_basename(text)
            && let Ok(offset) = u32::try_from(basenames.arena.len())
            && let Ok(len) = u16::try_from(suffix.len())
        {
            basenames.arena.extend_from_slice(suffix.as_bytes());
            basenames.slots.push(BasenameSlot { hash, offset, len });
        }
        if selected.len() < limit {
            selected.push(name);
        } else if selected.peek().is_some_and(|largest| &name < largest) {
            selected.pop();
            selected.push(name);
        }
    }
    let mut names = Vec::from(selected);
    names.sort();
    Ok(Some(names))
}

#[cfg(test)]
fn local_path(
    store_root: &Path,
    name: &std::ffi::OsStr,
    references: Option<&ReferenceDatabase>,
    stopping: &AtomicBool,
) -> Result<Option<LocalPath>, String> {
    let Some(basename) = name.to_str() else {
        return Ok(None);
    };
    let Ok(store_path) = NixStorePath::from_basename(basename) else {
        return Ok(None);
    };
    let refs =
        references.and_then(|database| database.references(store_path.as_str()).ok().flatten());
    local_path_with_references(store_root, name, refs, stopping)
}

fn local_path_with_references(
    store_root: &Path,
    name: &std::ffi::OsStr,
    references: Option<Vec<String>>,
    stopping: &AtomicBool,
) -> Result<Option<LocalPath>, String> {
    let Some(basename) = name.to_str() else {
        return Ok(None);
    };
    let Ok(store_path) = NixStorePath::from_basename(basename) else {
        return Ok(None);
    };
    let path = store_root.join(name);
    let (digest, nar_size) = match hash_store_nar_cancellable(&path, stopping) {
        Ok(hashed) => hashed,
        Err(_) => return Ok(None),
    };
    Ok(Some(LocalPath {
        references,
        store_path,
        nar_hash: NarHash::from_digest(digest),
        nar_size,
    }))
}

struct DbPathMetadata {
    nar_hash: NarHash,
    nar_size: u64,
    deriver: Option<String>,
    signatures: Vec<String>,
    content_address: Option<String>,
    references: Vec<String>,
}

fn parse_valid_path_hash(value: &str) -> Option<NarHash> {
    if let Ok(parsed) = NarHash::parse(value) {
        return Some(parsed);
    }
    let hex = value.strip_prefix("sha256:")?;
    if hex.len() != 64 {
        return None;
    }
    let mut digest = [0u8; 32];
    data_encoding::HEXLOWER_PERMISSIVE
        .decode_mut(hex.as_bytes(), &mut digest)
        .ok()?;
    Some(NarHash::from_digest(digest))
}

fn with_cached_reference_db<T>(
    cache: &Mutex<Option<ReferenceDatabase>>,
    state_dir: &Path,
    op: impl Fn(&ReferenceDatabase) -> Result<T, sqlite::Error>,
) -> Option<T> {
    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.is_none() {
        *guard = ReferenceDatabase::open(state_dir);
    }
    let db = guard.as_ref()?;
    match op(db) {
        Ok(value) => Some(value),
        Err(_) => {
            *guard = ReferenceDatabase::open(state_dir);
            guard.as_ref().and_then(|reopened| op(reopened).ok())
        }
    }
}

struct ReferenceDatabase {
    connection: ConnectionThreadSafe,
}

impl ReferenceDatabase {
    fn open(state_dir: &Path) -> Option<Self> {
        let path = state_dir.join("db/db.sqlite");
        let connection =
            Connection::open_thread_safe_with_flags(&path, OpenFlags::new().with_read_only())
                .ok()?;
        let _ = connection.execute(format!(
            "PRAGMA query_only = ON; PRAGMA cache_size = {SQLITE_CACHE_SIZE_KIB}; PRAGMA mmap_size = 0; PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS};"
        ));
        Some(Self { connection })
    }

    fn probe_valid_paths(&self) -> Result<(), sqlite::Error> {
        let mut query = self
            .connection
            .prepare("SELECT path FROM ValidPaths LIMIT 1")?;
        let _ = query.next()?;
        Ok(())
    }

    fn store_basename(
        &self,
        store_root: &Path,
        hash: &StoreHash,
    ) -> Result<Option<OsString>, sqlite::Error> {
        let low = format!("/nix/store/{}-", hash.as_str());
        let high = format!("/nix/store/{}.", hash.as_str());
        let mut query = self
            .connection
            .prepare("SELECT path FROM ValidPaths WHERE path >= ? AND path < ? LIMIT 1")?;
        query.bind((1, low.as_str()))?;
        query.bind((2, high.as_str()))?;
        match query.next()? {
            State::Row => {
                let path = query.read::<String, _>("path")?;
                let Some(basename) = path.strip_prefix("/nix/store/") else {
                    return Ok(None);
                };
                if basename.contains('/') {
                    return Ok(None);
                }
                let candidate = OsString::from(basename);
                Ok(fs::symlink_metadata(store_root.join(&candidate))
                    .ok()
                    .map(|_| candidate))
            }
            State::Done => Ok(None),
        }
    }

    fn valid_path_metadata(
        &self,
        store_path: &str,
    ) -> Result<Option<DbPathMetadata>, sqlite::Error> {
        let mut query = match self
            .connection
            .prepare("SELECT id, hash, narSize, deriver, sigs, ca FROM ValidPaths WHERE path = ?")
        {
            Ok(statement) => statement,
            // Minimal test schemas without full Nix ValidPaths columns fall back to disk hashing.
            Err(_) => return Ok(None),
        };
        query.bind((1, store_path))?;
        if query.next()? != State::Row {
            return Ok(None);
        }
        let id = query.read::<i64, _>("id")?;
        let hash_text = query.read::<String, _>("hash")?;
        let nar_size_raw = query.read::<i64, _>("narSize")?;
        let deriver = query
            .read::<Option<String>, _>("deriver")?
            .filter(|value| !value.trim().is_empty());
        let signatures = query
            .read::<Option<String>, _>("sigs")?
            .map(|value| value.split_ascii_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let content_address = query
            .read::<Option<String>, _>("ca")?
            .filter(|value| !value.trim().is_empty());
        let Some(nar_hash) = parse_valid_path_hash(&hash_text) else {
            return Ok(None);
        };
        let Ok(nar_size) = u64::try_from(nar_size_raw) else {
            return Ok(None);
        };
        if nar_size == 0 {
            return Ok(None);
        }
        let Some(references) = self.references_by_id(id)? else {
            return Ok(None);
        };
        Ok(Some(DbPathMetadata {
            nar_hash,
            nar_size,
            deriver,
            signatures,
            content_address,
            references,
        }))
    }

    fn references(&self, store_path: &str) -> Result<Option<Vec<String>>, sqlite::Error> {
        let mut identity = self
            .connection
            .prepare("SELECT id FROM ValidPaths WHERE path = ?")?;
        identity.bind((1, store_path))?;
        let id = match identity.next()? {
            State::Row => identity.read::<i64, _>("id")?,
            State::Done => return Ok(None),
        };
        self.references_by_id(id)
    }

    fn references_by_id(&self, id: i64) -> Result<Option<Vec<String>>, sqlite::Error> {
        let mut references = self.connection.prepare(
            "SELECT reference.path FROM Refs \
             JOIN ValidPaths AS reference ON reference.id = Refs.reference \
             WHERE Refs.referrer = ? ORDER BY reference.path",
        )?;
        references.bind((1, id))?;
        let mut paths = Vec::new();
        loop {
            match references.next()? {
                State::Row => paths.push(references.read::<String, _>("path")?),
                State::Done => return Ok(Some(paths)),
            }
        }
    }
}

struct WatcherActiveGuard<'a>(&'a AtomicBool);

impl Drop for WatcherActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
fn spawn_store_watcher(
    index: Arc<ShareIndex>,
    stopping: Arc<AtomicBool>,
    wait_for_scan: std::sync::mpsc::Receiver<()>,
) -> Result<thread::JoinHandle<()>, String> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)
        .map_err(|error| format!("cannot initialize inotify store watcher: {error}"))?;
    let store_wd = inotify::add_watch(
        &fd,
        &index.settings.store_root,
        WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::DELETE | WatchFlags::MOVED_FROM,
    )
    .map_err(|error| {
        format!(
            "cannot watch Nix store {}: {error}",
            index.settings.store_root.display()
        )
    })?;
    let db_wd = index.settings.state_dir.as_ref().and_then(|state_dir| {
        let db_dir = state_dir.join("db");
        inotify::add_watch(
            &fd,
            &db_dir,
            WatchFlags::CLOSE_WRITE | WatchFlags::MOVED_TO | WatchFlags::CREATE,
        )
        .ok()
    });
    index.watcher_active.store(true, Ordering::Release);
    let watcher_index = Arc::clone(&index);
    thread::Builder::new()
        .name("narjar-store-watch".to_owned())
        .spawn(move || {
            let _active = WatcherActiveGuard(&watcher_index.watcher_active);
            let _ = wait_for_scan.recv();
            let mut buf = [MaybeUninit::<u8>::uninit(); STORE_WATCH_READ_BUFFER_BYTES];
            let timeout = Timespec {
                tv_sec: STORE_WATCH_POLL_INTERVAL.as_secs() as i64,
                tv_nsec: STORE_WATCH_POLL_INTERVAL.subsec_nanos() as i64,
            };
            while !stopping.load(Ordering::Acquire) {
                let mut fds = [PollFd::new(&fd, PollFlags::IN)];
                match poll(&mut fds, Some(&timeout)) {
                    Ok(0) => continue,
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => {
                        eprintln!("narjar: store watcher poll failed: {error}");
                        break;
                    }
                }
                let mut reader = inotify::Reader::new(&fd, &mut buf);
                let mut needs_reconcile = false;
                let mut db_changed = false;
                loop {
                    match reader.next() {
                        Ok(event) => {
                            let flags = event.events();
                            if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
                                needs_reconcile = true;
                                continue;
                            }
                            if event.wd() == store_wd {
                                let Some(name) = event.file_name() else {
                                    continue;
                                };
                                if flags.contains(ReadFlags::CREATE)
                                    || flags.contains(ReadFlags::MOVED_TO)
                                {
                                    watcher_index.note_store_path_added(OsString::from_vec(
                                        name.to_bytes().to_vec(),
                                    ));
                                } else if flags.contains(ReadFlags::DELETE)
                                    || flags.contains(ReadFlags::MOVED_FROM)
                                {
                                    watcher_index.note_store_path_removed(OsStr::from_bytes(
                                        name.to_bytes(),
                                    ));
                                }
                            } else if db_wd.is_some_and(|wd| event.wd() == wd) {
                                db_changed = true;
                            }
                        }
                        Err(rustix::io::Errno::AGAIN) => break,
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(error) => {
                            eprintln!("narjar: store watcher read failed: {error}");
                            return;
                        }
                    }
                }
                if needs_reconcile {
                    if let Err(error) = watcher_index.reconcile_basenames() {
                        eprintln!("narjar: store watcher reconcile failed: {error}");
                    }
                } else if db_changed {
                    watcher_index.clear_recent_misses();
                }
            }
        })
        .map_err(|error| {
            index.watcher_active.store(false, Ordering::Release);
            format!("cannot spawn store watcher thread: {error}")
        })
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn spawn_store_watcher(
    index: Arc<ShareIndex>,
    stopping: Arc<AtomicBool>,
    wait_for_scan: std::sync::mpsc::Receiver<()>,
) -> Result<thread::JoinHandle<()>, String> {
    use rustix::event::kqueue::{self, Event, EventFilter, EventFlags, VnodeEvents};
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;

    let store_dir = fs::File::open(&index.settings.store_root).map_err(|error| {
        format!(
            "cannot open Nix store {} for watching: {error}",
            index.settings.store_root.display()
        )
    })?;
    let db_dir = index
        .settings
        .state_dir
        .as_ref()
        .and_then(|state_dir| fs::File::open(state_dir.join("db")).ok());
    let kq = kqueue::kqueue()
        .map_err(|error| format!("cannot initialize kqueue store watcher: {error}"))?;
    let mut changes = vec![Event::new(
        EventFilter::Vnode {
            vnode: store_dir.as_raw_fd(),
            flags: VnodeEvents::WRITE | VnodeEvents::RENAME | VnodeEvents::DELETE,
        },
        EventFlags::ADD | EventFlags::CLEAR,
        std::ptr::null_mut(),
    )];
    if let Some(dir) = &db_dir {
        changes.push(Event::new(
            EventFilter::Vnode {
                vnode: dir.as_raw_fd(),
                flags: VnodeEvents::WRITE | VnodeEvents::RENAME | VnodeEvents::EXTEND,
            },
            EventFlags::ADD | EventFlags::CLEAR,
            std::ptr::null_mut(),
        ));
    }
    // SAFETY: `store_dir` and `db_dir` are moved into the watcher thread and
    // stay open until after `kq` is dropped.
    let mut empty: [MaybeUninit<Event>; 0] = [];
    unsafe { kqueue::kevent(&kq, &changes, &mut empty, Some(Duration::ZERO)) }
        .map_err(|error| format!("cannot register kqueue store watcher: {error}"))?;

    index.watcher_active.store(true, Ordering::Release);
    let watcher_index = Arc::clone(&index);
    thread::Builder::new()
        .name("narjar-store-watch".to_owned())
        .spawn(move || {
            let _active = WatcherActiveGuard(&watcher_index.watcher_active);
            let _ = wait_for_scan.recv();
            // Keep watched directory fds alive until `kq` is dropped first.
            let _watched_dirs = (store_dir, db_dir);
            let kq = kq;
            let mut events = [MaybeUninit::<Event>::uninit(); 8];
            let timeout = STORE_WATCH_POLL_INTERVAL;
            while !stopping.load(Ordering::Acquire) {
                // SAFETY: `_watched_dirs` outlives `kq` in this scope.
                let ready = unsafe { kqueue::kevent(&kq, &[], &mut events, Some(timeout)) };
                match ready {
                    Ok(([], _)) => continue,
                    Ok(_) => {
                        if let Err(error) = watcher_index.reconcile_basenames() {
                            eprintln!("narjar: store watcher reconcile failed: {error}");
                        }
                        watcher_index.clear_recent_misses();
                    }
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(error) => {
                        eprintln!("narjar: store watcher wait failed: {error}");
                        break;
                    }
                }
            }
            drop(kq);
        })
        .map_err(|error| {
            index.watcher_active.store(false, Ordering::Release);
            format!("cannot spawn store watcher thread: {error}")
        })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
fn spawn_store_watcher(
    _index: Arc<ShareIndex>,
    _stopping: Arc<AtomicBool>,
    _wait_for_scan: std::sync::mpsc::Receiver<()>,
) -> Result<thread::JoinHandle<()>, String> {
    Err("store watcher is not supported on this platform".to_owned())
}

struct HttpUpstream<'a> {
    upstream: &'a HttpUrl,
    agent: ureq::Agent,
}

impl UpstreamNarinfo for HttpUpstream<'_> {
    fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
        let url = format!(
            "{}/{}.narinfo",
            self.upstream.as_str().trim_end_matches('/'),
            hash.as_str()
        );
        let response = get_retrying_stale_reset(|| self.agent.get(&url).call())
            .map_err(|error| format!("GET {url} failed: {error}"))?;
        match response.status().as_u16() {
            200 => read_narinfo(response, &url).map(Some),
            404 => Ok(None),
            status => Err(format!("GET {url} returned {status}")),
        }
    }
}

fn read_narinfo(response: ureq::http::Response<ureq::Body>, url: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_NARINFO_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("reading GET {url} failed: {error}"))?;
    if bytes.len() as u64 > MAX_NARINFO_BYTES {
        return Err(format!(
            "GET {url} narinfo exceeds {MAX_NARINFO_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::hash_store_nar;
    use data_encoding::BASE64;
    use ed25519_dalek::SigningKey;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn refresh(
        index: &ShareIndex,
        source: &impl PathSource,
        upstream: &impl UpstreamNarinfo,
    ) -> RefreshOutcome {
        index
            .refresh_from(source, upstream, &AtomicBool::new(false), MAX_OFFERED_BYTES)
            .expect("peer share refresh")
    }

    const HASH: &str = "0123456789abcdfghijklmnpqrsvwxyz";
    const OTHER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct Listed(Vec<LocalPath>);

    impl PathSource for Listed {
        fn candidates(&self, _: &AtomicBool) -> Result<Option<Vec<ScanCandidate>>, String> {
            Ok(Some(
                self.0.iter().cloned().map(ScanCandidate::Ready).collect(),
            ))
        }

        fn resolve(
            &self,
            candidate: &ScanCandidate,
            _: &AtomicBool,
        ) -> Result<Option<LocalPath>, String> {
            match candidate {
                ScanCandidate::Ready(local) => Ok(Some(local.clone())),
                ScanCandidate::Pending { .. } => Ok(None),
            }
        }

        fn verify_unchanged(&self, _: &ScanCandidate) -> bool {
            false
        }

        fn keep_unseen_after_scan(&self, _: &StoreHash, _: &ShareIndex) -> bool {
            false
        }
    }

    struct MapUpstream(BTreeMap<String, Vec<u8>>);

    impl UpstreamNarinfo for MapUpstream {
        fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
            Ok(self.0.get(hash.as_str()).cloned())
        }
    }

    fn settings(publish_all: bool, signing_key: Option<NixSigningKey>) -> PeerShareSettings {
        PeerShareSettings {
            store_root: PathBuf::from("/nix/store"),
            upstream: "https://cache.nixos.org".parse().unwrap(),
            publish_all,
            signing_key,
            state_dir: None,
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            request_timeout: Duration::from_secs(1),
        }
    }

    #[cfg(unix)]
    #[test]
    fn peer_share_service_owns_and_joins_its_refresh_and_watcher() {
        let store = tempfile::tempdir().unwrap();
        let stopping = Arc::new(AtomicBool::new(true));
        let mut configured = settings(false, None);
        configured.store_root = store.path().to_owned();

        let service = PeerShareService::start(configured, stopping)
            .expect("service should start even when the optional watcher is unavailable");
        let index = service.index();
        assert!(Arc::ptr_eq(&index, &service.index()));
        service.unpark();

        let deadline = Instant::now() + Duration::from_secs(2);
        while !service.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            service.is_finished(),
            "service workers should observe shutdown"
        );
        service.join().expect("service workers should join cleanly");
    }

    #[cfg(unix)]
    #[test]
    fn peer_share_cleanup_joins_a_blocked_worker_after_cancellation() {
        let stopping = Arc::new(AtomicBool::new(false));
        let worker_stopping = Arc::clone(&stopping);
        let (entered, wait_for_entry) = std::sync::mpsc::channel();
        let (exited, wait_for_exit) = std::sync::mpsc::channel();
        let refresh = thread::spawn(move || {
            entered.send(()).unwrap();
            while !worker_stopping.load(Ordering::Acquire) {
                thread::park();
            }
            exited.send(()).unwrap();
        });
        wait_for_entry
            .recv_timeout(Duration::from_secs(1))
            .expect("worker entered its blocking wait");

        let service = PeerShareService {
            index: Arc::new(ShareIndex::new_with_stopping(
                settings(false, None),
                Arc::clone(&stopping),
            )),
            refresh,
            watcher: None,
        };
        stopping.store(true, Ordering::Release);
        service.unpark();
        service
            .join_until(Instant::now() + Duration::from_secs(2))
            .expect("blocked worker should wake and join");
        wait_for_exit
            .recv_timeout(Duration::from_secs(1))
            .expect("worker terminated before cleanup returned");
    }

    fn local(
        hash: &str,
        nar_hash: NarHash,
        nar_size: u64,
        references: Option<Vec<String>>,
    ) -> LocalPath {
        LocalPath {
            store_path: NixStorePath::parse(format!("/nix/store/{hash}-package")).unwrap(),
            nar_hash,
            nar_size,
            references,
        }
    }

    fn signing_key() -> NixSigningKey {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut secret = [0; 64];
        secret[..32].copy_from_slice(&key.to_bytes());
        secret[32..].copy_from_slice(key.verifying_key().as_bytes());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        std::fs::write(&path, format!("test:{}", BASE64.encode(&secret))).unwrap();
        NixSigningKey::read(&path).unwrap()
    }

    fn upstream_narinfo(path: &LocalPath) -> Vec<u8> {
        let identity = NarIdentity::new(path.nar_hash, NarSize::new(path.nar_size));
        NarInfoMetadata::from_store_metadata(
            path.store_path.as_str().to_owned(),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap()
    }

    #[test]
    fn a_matching_upstream_narinfo_is_offered_unchanged() {
        let path = local(HASH, NarHash::from_digest([1; 32]), 32, None);
        let narinfo = upstream_narinfo(&path);
        let index = ShareIndex::new(settings(false, None));
        let mut upstream = BTreeMap::new();
        upstream.insert(HASH.to_owned(), narinfo.clone());
        refresh(&index, &Listed(vec![path]), &MapUpstream(upstream));
        assert_eq!(
            index.narinfo(&StoreHash::parse(HASH).unwrap()).as_deref(),
            Some(narinfo.as_slice())
        );
    }

    #[test]
    fn a_path_missing_upstream_is_not_offered() {
        let path = local(OTHER, NarHash::from_digest([2; 32]), 8, Some(Vec::new()));
        let index = ShareIndex::new(settings(false, Some(signing_key())));
        refresh(&index, &Listed(vec![path]), &MapUpstream(BTreeMap::new()));
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_none());
    }

    #[test]
    fn publish_all_signs_a_path_the_upstream_does_not_have() {
        let path = local(OTHER, NarHash::from_digest([3; 32]), 8, Some(Vec::new()));
        let index = ShareIndex::new(settings(true, Some(signing_key())));
        refresh(&index, &Listed(vec![path]), &MapUpstream(BTreeMap::new()));
        let narinfo = index.narinfo(&StoreHash::parse(OTHER).unwrap()).unwrap();
        let text = String::from_utf8(narinfo).unwrap();
        assert!(text.contains("Sig: test:"));
        assert!(text.contains(&format!("/nix/store/{OTHER}-package")));
    }

    #[test]
    fn publish_all_without_a_signing_key_omits_the_path() {
        let path = local(OTHER, NarHash::from_digest([4; 32]), 8, Some(Vec::new()));
        let index = ShareIndex::new(settings(true, None));
        refresh(&index, &Listed(vec![path]), &MapUpstream(BTreeMap::new()));
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_none());
    }

    #[test]
    fn publish_all_without_known_references_omits_the_path() {
        let path = local(OTHER, NarHash::from_digest([5; 32]), 8, None);
        let index = ShareIndex::new(settings(true, Some(signing_key())));
        refresh(&index, &Listed(vec![path]), &MapUpstream(BTreeMap::new()));
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_none());
    }

    #[test]
    fn an_upstream_lookup_error_omits_the_path() {
        let path = local(OTHER, NarHash::from_digest([6; 32]), 8, Some(Vec::new()));
        let index = ShareIndex::new(settings(true, Some(signing_key())));
        let outcome = refresh(&index, &Listed(vec![path]), &FailingUpstream);
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_none());
        match outcome {
            RefreshOutcome::Complete(Some(warning)) => {
                assert!(warning.contains("upstream lookup failed"));
            }
            other => panic!("expected an upstream warning, got {other:?}"),
        }
    }

    #[test]
    fn publish_all_signs_references_from_the_nix_database() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let basename = format!("{OTHER}-package");
        std::fs::write(root.path().join(&basename), b"world").unwrap();
        let db_dir = state.path().join("db");
        std::fs::create_dir(&db_dir).unwrap();
        let database = sqlite::Connection::open(db_dir.join("db.sqlite")).unwrap();
        database
            .execute("CREATE TABLE ValidPaths (id INTEGER PRIMARY KEY, path TEXT)")
            .unwrap();
        database
            .execute("CREATE TABLE Refs (referrer INTEGER, reference INTEGER)")
            .unwrap();
        let store_path = format!("/nix/store/{basename}");
        let reference = format!("/nix/store/{HASH}-dep");
        database
            .execute(format!(
                "INSERT INTO ValidPaths (id, path) VALUES (1, '{store_path}'), (2, '{reference}')"
            ))
            .unwrap();
        database
            .execute("INSERT INTO Refs (referrer, reference) VALUES (1, 2)")
            .unwrap();
        let mut configured = settings(true, Some(signing_key()));
        configured.store_root = root.path().to_path_buf();
        configured.state_dir = Some(state.path().to_path_buf());
        let index = ShareIndex::new(configured);
        let source = FilesystemSource {
            store_root: root.path(),
            state_dir: Some(state.path()),
            publish_all: true,
            known_basenames: None,
            reference_db: None,
        };
        refresh(&index, &source, &MapUpstream(BTreeMap::new()));
        let text =
            String::from_utf8(index.narinfo(&StoreHash::parse(OTHER).unwrap()).unwrap()).unwrap();
        assert!(text.contains(&format!("References: {HASH}-dep\n")));
        assert!(text.contains("Sig: test:"));
    }

    #[test]
    fn a_store_file_whose_nar_matches_upstream_is_offered() {
        let root = tempfile::tempdir().unwrap();
        let basename = format!("{HASH}-package");
        std::fs::write(root.path().join(&basename), b"hello").unwrap();
        let (digest, nar_size) = hash_store_nar(&root.path().join(&basename)).unwrap();
        let path = local(HASH, NarHash::from_digest(digest), nar_size, None);
        let narinfo = upstream_narinfo(&path);
        let mut settings = settings(false, None);
        settings.store_root = root.path().to_path_buf();
        let reads = AtomicUsize::new(0);
        let index = ShareIndex::new(settings);
        let source = CountingSource {
            inner: FilesystemSource {
                store_root: root.path(),
                state_dir: None,
                publish_all: false,
                known_basenames: Some(&index.known_basenames),
                reference_db: None,
            },
            reads: &reads,
        };
        let mut upstream = BTreeMap::new();
        upstream.insert(HASH.to_owned(), narinfo.clone());
        refresh(&index, &source, &MapUpstream(upstream));
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        assert_eq!(
            index.narinfo(&StoreHash::parse(HASH).unwrap()).as_deref(),
            Some(narinfo.as_slice())
        );
    }

    struct CountingSource<'a> {
        inner: FilesystemSource<'a>,
        reads: &'a AtomicUsize,
    }

    impl PathSource for CountingSource<'_> {
        fn candidates(&self, stopping: &AtomicBool) -> Result<Option<Vec<ScanCandidate>>, String> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.candidates(stopping)
        }

        fn resolve(
            &self,
            candidate: &ScanCandidate,
            stopping: &AtomicBool,
        ) -> Result<Option<LocalPath>, String> {
            self.inner.resolve(candidate, stopping)
        }

        fn verify_unchanged(&self, candidate: &ScanCandidate) -> bool {
            self.inner.verify_unchanged(candidate)
        }

        fn keep_unseen_after_scan(&self, hash: &StoreHash, index: &ShareIndex) -> bool {
            self.inner.keep_unseen_after_scan(hash, index)
        }
    }

    struct FailingUpstream;

    impl UpstreamNarinfo for FailingUpstream {
        fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
            Err(format!("GET {} failed", hash.as_str()))
        }
    }

    #[test]
    fn a_matching_upstream_narinfo_with_another_url_layout_is_offered_unchanged() {
        let nar_hash =
            NarHash::parse("0li9rfm1hh9f00632vd0m0ihhnmwn4yvqvwcvkrfbi47da5a80nl").unwrap();
        let path = local(HASH, nar_hash, 32, Some(Vec::new()));
        let narinfo = format!(
            "StorePath: {}\n\
             URL: https://cache.example/objects/package.nar.xz\n\
             Compression: xz\n\
             FileHash: sha256:1111111111111111111111111111111111111111111111111111\n\
             FileSize: 12\n\
             NarHash: sha256:0li9rfm1hh9f00632vd0m0ihhnmwn4yvqvwcvkrfbi47da5a80nl\n\
             NarSize: 32\n\
             Sig: cache.example:AAAA\n",
            path.store_path.as_str(),
        )
        .into_bytes();
        let index = ShareIndex::new(settings(true, Some(signing_key())));
        let mut upstream = BTreeMap::new();
        upstream.insert(HASH.to_owned(), narinfo.clone());
        refresh(&index, &Listed(vec![path]), &MapUpstream(upstream));
        assert_eq!(
            index.narinfo(&StoreHash::parse(HASH).unwrap()).as_deref(),
            Some(narinfo.as_slice())
        );
    }

    #[test]
    fn publish_all_signs_when_the_upstream_returns_not_found() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request);
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        });
        let upstream_url: HttpUrl = format!("http://{address}").parse().unwrap();
        let mut configured = settings(true, Some(signing_key()));
        configured.upstream = upstream_url.clone();
        configured.request_timeout = Duration::from_secs(5);
        let index = ShareIndex::new(configured);
        let path = local(OTHER, NarHash::from_digest([8; 32]), 8, Some(Vec::new()));
        let outcome = refresh(
            &index,
            &Listed(vec![path]),
            &HttpUpstream {
                upstream: &upstream_url,
                agent: idle_agent_allowing_status(Duration::from_secs(5)),
            },
        );
        server.join().unwrap();
        std::assert_matches!(outcome, RefreshOutcome::Complete(None), "{outcome:?}");
        let text =
            String::from_utf8(index.narinfo(&StoreHash::parse(OTHER).unwrap()).unwrap()).unwrap();
        assert!(text.contains("Sig: test:"));
        assert!(text.contains(&format!("/nix/store/{OTHER}-package")));
    }

    #[test]
    fn a_directory_scan_keeps_the_lexicographically_first_names() {
        let names = ["m", "a", "z", "b", "c"]
            .into_iter()
            .map(|name| Ok(OsString::from(name)));
        let selected = bounded_directory_names(names, 2, &AtomicBool::new(false))
            .unwrap()
            .unwrap();
        let selected: Vec<_> = selected
            .iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        assert_eq!(selected, ["a", "b"]);
    }

    #[test]
    fn a_directory_scan_stops_before_reading_every_name() {
        let stopping = AtomicBool::new(false);
        let mut reads = 0usize;
        let names = ["m", "a", "z", "b", "c"].into_iter().map(|name| {
            reads += 1;
            if reads == 3 {
                stopping.store(true, Ordering::Release);
            }
            Ok(OsString::from(name))
        });
        let selected = bounded_directory_names(names, 2, &stopping).unwrap();
        assert!(selected.is_none());
        assert_eq!(reads, 3);
    }

    #[test]
    fn a_store_scan_hashes_only_the_first_paths_within_the_limit() {
        let root = tempfile::tempdir().unwrap();
        let kept = [format!("{HASH}-a"), format!("{OTHER}-b")];
        let skipped = [
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-c".to_owned(),
            "cccccccccccccccccccccccccccccccc-d".to_owned(),
        ];
        for name in kept.iter().chain(skipped.iter()) {
            std::fs::write(root.path().join(name), b"x").unwrap();
        }
        let source = FilesystemSource {
            store_root: root.path(),
            state_dir: None,
            publish_all: false,
            known_basenames: None,
            reference_db: None,
        };
        let paths = source
            .list_limited(&AtomicBool::new(false), 2)
            .unwrap()
            .unwrap();
        let mut offered: Vec<_> = paths
            .into_iter()
            .map(|path| path.store_path.as_str().to_owned())
            .collect();
        offered.sort();
        assert_eq!(
            offered,
            vec![
                format!("/nix/store/{HASH}-a"),
                format!("/nix/store/{OTHER}-b"),
            ]
        );
    }

    #[test]
    fn an_offer_stops_before_the_byte_limit_and_keeps_earlier_paths() {
        let first = local(HASH, NarHash::from_digest([1; 32]), 32, None);
        let second = local(OTHER, NarHash::from_digest([2; 32]), 32, None);
        let first_narinfo = upstream_narinfo(&first);
        let second_narinfo = upstream_narinfo(&second);
        let index = ShareIndex::new(settings(false, None));
        let mut upstream = BTreeMap::new();
        upstream.insert(HASH.to_owned(), first_narinfo.clone());
        upstream.insert(OTHER.to_owned(), second_narinfo);
        let outcome = index
            .refresh_from(
                &Listed(vec![first, second]),
                &MapUpstream(upstream),
                &AtomicBool::new(false),
                first_narinfo.len(),
            )
            .expect("peer share refresh");
        assert_eq!(
            index.narinfo(&StoreHash::parse(HASH).unwrap()).as_deref(),
            Some(first_narinfo.as_slice())
        );
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_none());
        match outcome {
            RefreshOutcome::Complete(Some(warning)) => {
                assert!(warning.contains("offer limit reached"));
            }
            other => panic!("expected the offer limit warning, got {other:?}"),
        }
    }

    #[test]
    fn a_path_whose_narinfo_cannot_be_built_does_not_abort_the_refresh() {
        let invalid = local(
            OTHER,
            NarHash::from_digest([3; 32]),
            8,
            Some(vec!["not-a-store-path".to_owned()]),
        );
        let valid = local(HASH, NarHash::from_digest([4; 32]), 8, Some(Vec::new()));
        let index = ShareIndex::new(settings(true, Some(signing_key())));
        let outcome = refresh(
            &index,
            &Listed(vec![invalid, valid]),
            &MapUpstream(BTreeMap::new()),
        );
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_none());
        let text =
            String::from_utf8(index.narinfo(&StoreHash::parse(HASH).unwrap()).unwrap()).unwrap();
        assert!(text.contains("Sig: test:"));
        match outcome {
            RefreshOutcome::Complete(Some(warning)) => {
                assert!(warning.contains("could not be built"));
                assert!(warning.contains("claims are invalid"));
            }
            other => panic!("expected a signing warning, got {other:?}"),
        }
    }

    fn offer_store_file(bytes: &[u8]) -> (tempfile::TempDir, ShareIndex, Vec<u8>) {
        let root = tempfile::tempdir().unwrap();
        let basename = format!("{HASH}-package");
        std::fs::write(root.path().join(&basename), bytes).unwrap();
        let (digest, nar_size) = hash_store_nar(&root.path().join(&basename)).unwrap();
        let path = local(HASH, NarHash::from_digest(digest), nar_size, None);
        let narinfo = upstream_narinfo(&path);
        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        let index = ShareIndex::new(configured);
        let source = FilesystemSource {
            store_root: root.path(),
            state_dir: None,
            publish_all: false,
            known_basenames: None,
            reference_db: None,
        };
        let mut upstream = BTreeMap::new();
        upstream.insert(HASH.to_owned(), narinfo.clone());
        refresh(&index, &source, &MapUpstream(upstream));
        (root, index, narinfo)
    }

    #[test]
    fn an_offered_path_returns_the_upstream_narinfo_and_streams_its_nar() {
        let (root, index, narinfo) = offer_store_file(b"hello");
        let hash = StoreHash::parse(HASH).unwrap();
        assert_eq!(index.narinfo(&hash).as_deref(), Some(narinfo.as_slice()));
        let mut served = Vec::new();
        index.write_nar(&hash, &mut served).unwrap();
        let mut direct = Vec::new();
        crate::push::write_store_nar(&root.path().join(format!("{HASH}-package")), &mut direct)
            .unwrap();
        assert_eq!(served, direct);
        assert_eq!(index.hash_for_nar_request(HASH), Some(hash));
        let text = String::from_utf8(narinfo.clone()).unwrap();
        let url = text
            .lines()
            .find_map(|line| line.strip_prefix("URL:"))
            .unwrap()
            .trim();
        assert_eq!(index.hash_for_nar_request(url), Some(hash));
        assert!(index.hash_for_nar_request("nar/missing.nar").is_none());
        assert!(served.len() > 8);
        assert_eq!(
            std::fs::read_dir(root.path()).unwrap().count(),
            1,
            "the NAR is not retained beside the store path"
        );
    }

    #[test]
    fn nar_identity_matches_streamed_nar_and_is_none_for_unknown_hash() {
        use sha2::{Digest, Sha256};

        let (_root, index, _) = offer_store_file(b"hello");
        let hash = StoreHash::parse(HASH).unwrap();
        let unknown = StoreHash::parse(OTHER).unwrap();
        let mut served = Vec::new();
        index.write_nar(&hash, &mut served).unwrap();
        let identity = index.nar_identity(&hash).unwrap();
        let expected_hash = NarHash::from_digest(Sha256::digest(&served).into());
        assert_eq!(identity.hash(), expected_hash);
        assert_eq!(identity.size().get(), served.len() as u64);
        assert!(index.nar_identity(&unknown).is_none());
    }

    #[test]
    fn a_path_the_share_decision_rejected_is_a_miss_while_the_file_exists() {
        let root = tempfile::tempdir().unwrap();
        let basename = format!("{HASH}-package");
        std::fs::write(root.path().join(&basename), b"hello").unwrap();
        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        let index = ShareIndex::new(configured);
        refresh(
            &index,
            &FilesystemSource {
                store_root: root.path(),
                state_dir: None,
                publish_all: false,
                known_basenames: None,
                reference_db: None,
            },
            &MapUpstream(BTreeMap::new()),
        );
        let error = index
            .write_nar(&StoreHash::parse(HASH).unwrap(), std::io::sink())
            .unwrap_err();
        std::assert_matches!(error, ShareServeError::Miss);
        assert!(root.path().join(basename).is_file());
    }

    #[test]
    fn a_changed_store_file_is_a_mismatch_rather_than_a_successful_nar() {
        let (root, index, _) = offer_store_file(b"hello");
        std::fs::write(root.path().join(format!("{HASH}-package")), b"hellp").unwrap();
        let mut served = Vec::new();
        let error = index
            .write_nar(&StoreHash::parse(HASH).unwrap(), &mut served)
            .unwrap_err();
        std::assert_matches!(error, ShareServeError::Mismatch);
        assert!(!served.is_empty());
    }

    #[test]
    fn a_deleted_offered_path_is_a_failure_not_a_miss() {
        let (root, index, narinfo) = offer_store_file(b"hello");
        let hash = StoreHash::parse(HASH).unwrap();
        std::fs::remove_file(root.path().join(format!("{HASH}-package"))).unwrap();
        let error = index.write_nar(&hash, &mut Vec::new()).unwrap_err();
        std::assert_matches!(error, ShareServeError::Failed(_));
        assert_eq!(index.narinfo(&hash).as_deref(), Some(narinfo.as_slice()));
    }

    struct StopAfter {
        accepted: usize,
        limit: usize,
    }

    impl std::io::Write for StopAfter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.accepted >= self.limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "client stopped",
                ));
            }
            let take = buf.len().min(self.limit - self.accepted);
            self.accepted += take;
            Ok(take)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_client_that_stops_reading_does_not_finish_the_nar() {
        let (root, index, _) = offer_store_file(b"hello");
        let mut writer = StopAfter {
            accepted: 0,
            limit: 8,
        };
        let error = index
            .write_nar(&StoreHash::parse(HASH).unwrap(), &mut writer)
            .unwrap_err();
        match error {
            ShareServeError::Failed(message) => assert!(message.contains("client stopped")),
            other => panic!("expected the client stop, got {other:?}"),
        }
        assert_eq!(writer.accepted, 8);
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn an_unreadable_store_root_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing");
        let error = ensure_store_readable(&missing).unwrap_err();
        assert!(error.contains("cannot read Nix store"));
        assert!(error.contains("missing"));
        ensure_store_readable(root.path()).unwrap();
    }

    #[test]
    fn http_upstream_retries_once_when_reused_connection_resets_before_headers() {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            first
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut first);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .unwrap();

            let mut next_request_byte = [0; 1];
            reader.get_mut().read_exact(&mut next_request_byte).unwrap();
            drop(first);

            let (mut second, _) = listener.accept().unwrap();
            second
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut second);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody")
                .unwrap();
        });

        let upstream = HttpUpstream {
            upstream: &format!("http://{address}").parse().unwrap(),
            agent: idle_agent_allowing_status(Duration::from_secs(5)),
        };
        assert_eq!(
            upstream.fetch(&StoreHash::parse(HASH).unwrap()).unwrap(),
            None
        );
        let second = upstream.fetch(&StoreHash::parse(OTHER).unwrap()).unwrap();
        server.join().unwrap();
        assert_eq!(second.as_deref(), Some(b"body".as_slice()));
    }

    #[test]
    fn a_refresh_offers_earlier_paths_before_later_paths_finish() {
        use std::sync::{Arc, Barrier};

        let first = local(HASH, NarHash::from_digest([1; 32]), 32, None);
        let second = local(OTHER, NarHash::from_digest([2; 32]), 32, None);
        let first_narinfo = upstream_narinfo(&first);
        let second_narinfo = upstream_narinfo(&second);
        let entered_second = Arc::new(Barrier::new(2));
        let release_second = Arc::new(Barrier::new(2));

        struct BlockingSecond {
            first_hash: String,
            entries: BTreeMap<String, Vec<u8>>,
            entered_second: Arc<Barrier>,
            release_second: Arc<Barrier>,
        }

        impl UpstreamNarinfo for BlockingSecond {
            fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
                if hash.as_str() != self.first_hash {
                    self.entered_second.wait();
                    self.release_second.wait();
                }
                Ok(self.entries.get(hash.as_str()).cloned())
            }
        }

        let mut entries = BTreeMap::new();
        entries.insert(HASH.to_owned(), first_narinfo.clone());
        entries.insert(OTHER.to_owned(), second_narinfo);
        let upstream = BlockingSecond {
            first_hash: HASH.to_owned(),
            entries,
            entered_second: Arc::clone(&entered_second),
            release_second: Arc::clone(&release_second),
        };
        let index = Arc::new(ShareIndex::new(settings(false, None)));
        let worker_index = Arc::clone(&index);
        let handle = std::thread::spawn(move || {
            refresh(&worker_index, &Listed(vec![first, second]), &upstream);
        });

        entered_second.wait();
        let first_hash = StoreHash::parse(HASH).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let immediate = loop {
            if let Some(found) = index.narinfo(&first_hash) {
                break Some(found);
            }
            if Instant::now() >= deadline {
                break None;
            }
            thread::sleep(Duration::from_millis(5));
        };
        release_second.wait();
        handle.join().unwrap();

        assert_eq!(immediate.as_deref(), Some(first_narinfo.as_slice()));
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_some());
    }

    #[test]
    fn a_second_refresh_keeps_existing_entries_while_scanning_and_prunes_removed_at_completion() {
        use std::sync::{Arc, Barrier};

        let first = local(HASH, NarHash::from_digest([1; 32]), 32, None);
        let second = local(OTHER, NarHash::from_digest([2; 32]), 32, None);
        let first_narinfo = upstream_narinfo(&first);
        let second_narinfo = upstream_narinfo(&second);
        let mut entries = BTreeMap::new();
        entries.insert(HASH.to_owned(), first_narinfo.clone());
        entries.insert(OTHER.to_owned(), second_narinfo.clone());
        let index = Arc::new(ShareIndex::new(settings(false, None)));
        refresh(
            &index,
            &Listed(vec![first.clone(), second]),
            &MapUpstream(entries.clone()),
        );

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        struct BlockingUpstream {
            entries: BTreeMap<String, Vec<u8>>,
            entered: Arc<Barrier>,
            release: Arc<Barrier>,
        }

        impl UpstreamNarinfo for BlockingUpstream {
            fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
                self.entered.wait();
                self.release.wait();
                Ok(self.entries.get(hash.as_str()).cloned())
            }
        }

        let upstream = BlockingUpstream {
            entries,
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        };
        let worker_index = Arc::clone(&index);
        let handle = std::thread::spawn(move || {
            refresh(&worker_index, &Listed(vec![first]), &upstream);
        });

        entered.wait();
        let during_refresh = index.narinfo(&StoreHash::parse(OTHER).unwrap());
        release.wait();
        handle.join().unwrap();

        assert_eq!(during_refresh.as_deref(), Some(second_narinfo.as_slice()));
        assert!(index.narinfo(&StoreHash::parse(HASH).unwrap()).is_some());
        assert!(index.narinfo(&StoreHash::parse(OTHER).unwrap()).is_none());
    }

    #[test]
    fn unchanged_offered_paths_are_not_refetched_on_subsequent_refresh() {
        let root = tempfile::tempdir().unwrap();
        let basename = format!("{HASH}-package");
        std::fs::write(root.path().join(&basename), b"hello").unwrap();
        let (digest, nar_size) = hash_store_nar(&root.path().join(&basename)).unwrap();
        let path = local(HASH, NarHash::from_digest(digest), nar_size, None);
        let narinfo = upstream_narinfo(&path);

        struct CountingUpstream {
            entries: BTreeMap<String, Vec<u8>>,
            fetches: AtomicUsize,
        }

        impl UpstreamNarinfo for CountingUpstream {
            fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
                self.fetches.fetch_add(1, Ordering::Relaxed);
                Ok(self.entries.get(hash.as_str()).cloned())
            }
        }

        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        let index = ShareIndex::new(configured);
        let source = FilesystemSource {
            store_root: root.path(),
            state_dir: None,
            publish_all: false,
            known_basenames: Some(&index.known_basenames),
            reference_db: None,
        };
        let mut entries = BTreeMap::new();
        entries.insert(HASH.to_owned(), narinfo.clone());
        let upstream = CountingUpstream {
            entries,
            fetches: AtomicUsize::new(0),
        };

        refresh(&index, &source, &upstream);
        refresh(&index, &source, &upstream);

        assert_eq!(upstream.fetches.load(Ordering::Relaxed), 1);
        assert_eq!(
            index.narinfo(&StoreHash::parse(HASH).unwrap()).as_deref(),
            Some(narinfo.as_slice())
        );
    }

    #[test]
    fn resolve_narinfo_offers_an_unindexed_store_path_on_demand_and_caches_miss() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            thread,
        };

        let root = tempfile::tempdir().unwrap();
        let basename = format!("{HASH}-package");
        std::fs::write(root.path().join(&basename), b"hello").unwrap();
        let (digest, nar_size) = hash_store_nar(&root.path().join(&basename)).unwrap();
        let path = local(HASH, NarHash::from_digest(digest), nar_size, None);
        let narinfo = upstream_narinfo(&path);
        let response_body = narinfo.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&response_body).unwrap();
        });

        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        configured.upstream = format!("http://{address}").parse().unwrap();
        configured.request_timeout = Duration::from_secs(5);
        let index = ShareIndex::new(configured);

        let hash = StoreHash::parse(HASH).unwrap();
        assert!(index.narinfo(&hash).is_none());
        let resolved = index.resolve_narinfo(&hash);
        server.join().unwrap();

        assert_eq!(resolved.as_deref(), Some(narinfo.as_slice()));
        assert_eq!(index.narinfo(&hash).as_deref(), Some(narinfo.as_slice()));
        assert!(
            index
                .resolve_narinfo(&StoreHash::parse(OTHER).unwrap())
                .is_none()
        );
    }

    #[test]
    fn absent_store_path_miss_is_cached_and_cleared_when_path_arrives() {
        let root = tempfile::tempdir().unwrap();
        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        let index = ShareIndex::new(configured);
        let hash = StoreHash::parse(HASH).unwrap();

        assert!(index.resolve_narinfo(&hash).is_none());
        assert!(index.is_recent_miss(&hash));
        assert!(index.known_basenames.read().unwrap().is_populated());

        let basename = OsString::from(format!("{HASH}-arrived"));
        std::fs::write(root.path().join(&basename), b"new").unwrap();
        index.note_store_path_added(basename.clone());

        assert!(!index.is_recent_miss(&hash));
        assert_eq!(
            index.known_basenames.read().unwrap().get(&hash),
            Some(basename.clone())
        );

        std::fs::remove_file(root.path().join(&basename)).unwrap();
        index.insert_offered_for_test(hash, b"StorePath: /nix/store/x\n".to_vec());
        index.note_store_path_removed(&basename);
        assert!(!index.known_basenames.read().unwrap().contains_key(&hash));
        assert!(index.narinfo(&hash).is_none());
    }

    #[test]
    fn valid_paths_sqlite_resolves_signed_and_publish_all_without_upstream_or_reopening() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let db_dir = state.path().join("db");
        std::fs::create_dir_all(&db_dir).unwrap();

        let signed_basename = format!("{HASH}-signed");
        let unsigned_basename = format!("{OTHER}-local");
        std::fs::write(root.path().join(&signed_basename), b"signed-body").unwrap();
        std::fs::write(root.path().join(&unsigned_basename), b"local-body").unwrap();
        let (signed_digest, signed_size) =
            hash_store_nar(&root.path().join(&signed_basename)).unwrap();
        let (unsigned_digest, unsigned_size) =
            hash_store_nar(&root.path().join(&unsigned_basename)).unwrap();

        let signed_hex = format!("sha256:{}", data_encoding::HEXLOWER.encode(&signed_digest));
        let unsigned_hex = format!(
            "sha256:{}",
            data_encoding::HEXLOWER.encode(&unsigned_digest)
        );
        let database = Connection::open(db_dir.join("db.sqlite")).unwrap();
        database
            .execute(
                "CREATE TABLE ValidPaths (id INTEGER PRIMARY KEY, path TEXT UNIQUE, hash TEXT, narSize INTEGER, deriver TEXT, sigs TEXT, ca TEXT)",
            )
            .unwrap();
        database
            .execute("CREATE TABLE Refs (referrer INTEGER, reference INTEGER)")
            .unwrap();
        database
            .execute(format!(
                "INSERT INTO ValidPaths (id, path, hash, narSize, deriver, sigs, ca) VALUES \
                 (1, '/nix/store/{signed_basename}', '{signed_hex}', {signed_size}, NULL, 'cache.nixos.org-1:AAAA', NULL), \
                 (2, '/nix/store/{unsigned_basename}', '{unsigned_hex}', {unsigned_size}, NULL, NULL, NULL)"
            ))
            .unwrap();
        database
            .execute("INSERT INTO Refs (referrer, reference) VALUES (2, 1)")
            .unwrap();

        let mut configured = settings(true, Some(signing_key()));
        configured.store_root = root.path().to_path_buf();
        configured.state_dir = Some(state.path().to_path_buf());
        // Unreachable upstream ensures resolution came strictly from ValidPaths without HTTP.
        configured.upstream = "http://127.0.0.1:1".parse().unwrap();
        let index = ShareIndex::new(configured);
        index.populate_basenames();
        {
            let known = index.known_basenames.read().unwrap();
            assert!(known.is_populated());
            assert!(known.is_db_backed());
            assert_eq!(known.memory_entry_count(), 0);
        }
        assert!(index.reference_db.lock().unwrap().is_some());

        let signed_hash = StoreHash::parse(HASH).unwrap();
        let signed_doc = index.resolve_narinfo(&signed_hash).expect("signed from db");
        let signed_text = String::from_utf8(signed_doc).unwrap();
        assert!(signed_text.contains("Sig: cache.nixos.org-1:AAAA\n"));
        assert!(signed_text.contains(&format!("NarSize: {signed_size}\n")));

        let unsigned_hash = StoreHash::parse(OTHER).unwrap();
        let unsigned_doc = index
            .resolve_narinfo(&unsigned_hash)
            .expect("unsigned signed by publish_all key");
        let unsigned_text = String::from_utf8(unsigned_doc).unwrap();
        assert!(unsigned_text.contains("Sig: test:"));
        assert!(unsigned_text.contains(&format!("References: {signed_basename}\n")));
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    #[test]
    fn service_applies_events_queued_during_initial_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let mut configured = settings(false, None);
        configured.store_root = root.path().to_owned();
        let stopping = Arc::new(AtomicBool::new(false));
        let startup_stopping = Arc::clone(&stopping);
        let (snapshot_ready, wait_for_snapshot) = std::sync::mpsc::channel();
        let (resume_snapshot, wait_for_resume) = std::sync::mpsc::channel();
        let startup = thread::spawn(move || {
            PeerShareService::start_with_snapshot(configured, startup_stopping, |index| {
                index
                    .reconcile_basenames_with_snapshot_hook(|| {
                        snapshot_ready.send(Arc::clone(index)).unwrap();
                        wait_for_resume
                            .recv_timeout(Duration::from_secs(5))
                            .unwrap();
                    })
                    .unwrap();
            })
            .unwrap()
        });
        let index = wait_for_snapshot
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let watcher_registered = index.watcher_active.load(Ordering::Acquire);
        let hash = StoreHash::parse(HASH).unwrap();
        std::fs::write(root.path().join(format!("{HASH}-queued")), b"data").unwrap();
        resume_snapshot.send(()).unwrap();
        let service = startup.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !index.known_basenames.read().unwrap().contains_key(&hash)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        let found = index.known_basenames.read().unwrap().contains_key(&hash);
        stopping.store(true, Ordering::Release);
        service.unpark();
        service.join().unwrap();
        assert!(
            watcher_registered,
            "watch must be registered before scanning"
        );
        assert!(
            found,
            "event queued during initial scan must update the snapshot"
        );
    }

    #[test]
    fn store_watcher_tracks_added_and_removed_paths_and_clears_negative_misses() {
        let root = tempfile::tempdir().unwrap();
        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        let index = Arc::new(ShareIndex::new(configured));
        index.populate_basenames();

        let hash = StoreHash::parse(HASH).unwrap();
        assert!(index.resolve_narinfo(&hash).is_none());
        assert!(index.is_recent_miss(&hash));

        let stopping = Arc::new(AtomicBool::new(false));
        let (scan_done, wait_for_scan) = std::sync::mpsc::channel();
        drop(scan_done);
        let watcher =
            ShareIndex::watch_store(Arc::clone(&index), Arc::clone(&stopping), wait_for_scan)
                .expect("store watcher starts on Unix");

        let basename = format!("{HASH}-watched");
        let file_path = root.path().join(&basename);
        std::fs::write(&file_path, b"watched-data").unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let known = index.known_basenames.read().unwrap();
            if known.contains_key(&hash) && !index.is_recent_miss(&hash) {
                break;
            }
            drop(known);
            thread::sleep(Duration::from_millis(20));
        }
        assert!(index.known_basenames.read().unwrap().contains_key(&hash));
        assert!(!index.is_recent_miss(&hash));

        index.insert_offered_for_test(hash, b"StorePath: /nix/store/x\n".to_vec());
        std::fs::remove_file(&file_path).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !index.known_basenames.read().unwrap().contains_key(&hash)
                && index.narinfo(&hash).is_none()
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!index.known_basenames.read().unwrap().contains_key(&hash));
        assert!(index.narinfo(&hash).is_none());

        stopping.store(true, Ordering::Release);
        watcher.join().unwrap();
    }

    #[test]
    fn refresh_caches_confirmed_upstream_404_but_retries_transient_errors() {
        struct CountingSource(Vec<ScanCandidate>);
        impl PathSource for CountingSource {
            fn candidates(&self, _: &AtomicBool) -> Result<Option<Vec<ScanCandidate>>, String> {
                Ok(Some(self.0.clone()))
            }
            fn resolve(
                &self,
                candidate: &ScanCandidate,
                _: &AtomicBool,
            ) -> Result<Option<LocalPath>, String> {
                let ScanCandidate::Pending { store_path } = candidate else {
                    return Ok(None);
                };
                Ok(Some(LocalPath {
                    store_path: store_path.clone(),
                    nar_hash: NarHash::from_digest([1; 32]),
                    nar_size: 8,
                    references: None,
                }))
            }
            fn verify_unchanged(&self, _: &ScanCandidate) -> bool {
                true
            }
            fn keep_unseen_after_scan(&self, _: &StoreHash, _: &ShareIndex) -> bool {
                false
            }
        }
        struct FlakyUpstream {
            calls: AtomicUsize,
            result: Mutex<Result<Option<Vec<u8>>, String>>,
        }
        impl UpstreamNarinfo for FlakyUpstream {
            fn fetch(&self, _: &StoreHash) -> Result<Option<Vec<u8>>, String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.result.lock().unwrap().clone()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let index = ShareIndex::new(PeerShareSettings {
            store_root: dir.path().to_path_buf(),
            upstream: "https://cache.nixos.org".parse().unwrap(),
            publish_all: false,
            signing_key: None,
            state_dir: None,
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            request_timeout: Duration::from_secs(5),
        });
        let basename = format!("{HASH}-miss");
        let source = CountingSource(vec![ScanCandidate::Pending {
            store_path: NixStorePath::from_basename(&basename).unwrap(),
        }]);
        let upstream = FlakyUpstream {
            calls: AtomicUsize::new(0),
            result: Mutex::new(Err("timeout".to_owned())),
        };
        let stop = AtomicBool::new(false);

        let _ = index
            .refresh_from(&source, &upstream, &stop, MAX_OFFERED_BYTES)
            .unwrap();
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);

        *upstream.result.lock().unwrap() = Ok(None);
        let _ = index
            .refresh_from(&source, &upstream, &stop, MAX_OFFERED_BYTES)
            .unwrap();
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);

        let _ = index
            .refresh_from(&source, &upstream, &stop, MAX_OFFERED_BYTES)
            .unwrap();
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn refresh_offers_valid_paths_without_upstream_or_hashing() {
        struct PanicUpstream;
        impl UpstreamNarinfo for PanicUpstream {
            fn fetch(&self, _: &StoreHash) -> Result<Option<Vec<u8>>, String> {
                panic!("ValidPaths offer must not query upstream");
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let state = dir.path().join("state");
        fs::create_dir_all(state.join("db")).unwrap();
        fs::create_dir_all(&store).unwrap();
        let basename = format!("{HASH}-signed");
        let path_str = format!("/nix/store/{basename}");
        fs::write(store.join(&basename), b"placeholder").unwrap();
        let nar_hash = NarHash::from_digest([7; 32]);
        let db = Connection::open(state.join("db/db.sqlite")).unwrap();
        db.execute(
            "CREATE TABLE ValidPaths (
                id INTEGER PRIMARY KEY,
                path TEXT UNIQUE NOT NULL,
                hash TEXT NOT NULL,
                registrationTime INTEGER NOT NULL,
                deriver TEXT,
                narSize INTEGER,
                ultimate INTEGER,
                sigs TEXT,
                ca TEXT
            );
            CREATE TABLE Refs (referrer INTEGER NOT NULL, reference INTEGER NOT NULL);",
        )
        .unwrap();
        let mut insert = db
            .prepare(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize, sigs)
                 VALUES (1, ?, ?, 0, 16, 'cache.nixos.org-1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==')",
            )
            .unwrap();
        insert.bind((1, path_str.as_str())).unwrap();
        insert.bind((2, nar_hash.to_string().as_str())).unwrap();
        assert_eq!(insert.next().unwrap(), State::Done);

        let index = ShareIndex::new(PeerShareSettings {
            store_root: store.clone(),
            upstream: "https://cache.nixos.org".parse().unwrap(),
            publish_all: true,
            signing_key: None,
            state_dir: Some(state.clone()),
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            request_timeout: Duration::from_secs(5),
        });
        let source = FilesystemSource {
            store_root: &store,
            state_dir: Some(&state),
            publish_all: true,
            known_basenames: Some(&index.known_basenames),
            reference_db: Some(&index.reference_db),
        };
        let outcome = index
            .refresh_from(
                &source,
                &PanicUpstream,
                &AtomicBool::new(false),
                MAX_OFFERED_BYTES,
            )
            .unwrap();
        std::assert_matches!(outcome, RefreshOutcome::Complete(None));
        assert!(index.narinfo(&StoreHash::parse(HASH).unwrap()).is_some());
    }

    fn nix32_hash_from_u64(index: u64) -> StoreHash {
        const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";
        let mut bytes = [b'0'; 32];
        let mut value = index;
        for slot in bytes.iter_mut().rev() {
            *slot = ALPHABET[(value & 31) as usize];
            value >>= 5;
        }
        StoreHash::parse(std::str::from_utf8(&bytes).unwrap()).unwrap()
    }

    #[test]
    fn offered_lru_evicts_cold_narinfos_while_preserving_nar_routes_within_bounds() {
        let root = tempfile::tempdir().unwrap();
        let first_hash = nix32_hash_from_u64(1);
        let first_basename = format!("{}-first", first_hash.as_str());
        fs::write(root.path().join(&first_basename), b"first-payload").unwrap();
        let (digest, nar_size) = hash_store_nar(&root.path().join(&first_basename)).unwrap();
        let first_path = LocalPath {
            store_path: NixStorePath::from_basename(&first_basename).unwrap(),
            nar_hash: NarHash::from_digest(digest),
            nar_size,
            references: None,
        };
        let first_narinfo = upstream_narinfo(&first_path);
        let first_url = narinfo_url(&first_narinfo).unwrap().to_owned();

        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        let index = ShareIndex::new(configured);

        // Insert the first entry, then overflow MAX_OFFERED_PATHS so the hot
        // narinfo cache evicts it while the compact NAR route cache retains it.
        assert!(
            index
                .store_resolved_narinfo(&first_hash, first_narinfo.clone())
                .is_some()
        );
        let hot_hash = nix32_hash_from_u64(2);
        let hot_path = local(hot_hash.as_str(), NarHash::from_digest([2; 32]), 16, None);
        let hot_narinfo = upstream_narinfo(&hot_path);
        assert!(
            index
                .store_resolved_narinfo(&hot_hash, hot_narinfo.clone())
                .is_some()
        );

        // Fill past MAX_OFFERED_PATHS, periodically touching `hot_hash` to verify LRU.
        for i in 3..=(MAX_OFFERED_PATHS as u64 + 64) {
            if i % 512 == 0 {
                assert!(index.narinfo(&hot_hash).is_some());
            }
            let h = nix32_hash_from_u64(i);
            let mut d = [0u8; 32];
            d[..8].copy_from_slice(&i.to_le_bytes());
            let p = local(h.as_str(), NarHash::from_digest(d), 16, None);
            let doc = upstream_narinfo(&p);
            assert!(index.store_resolved_narinfo(&h, doc).is_some());
        }

        {
            let offered = index.offered.lock().unwrap();
            assert!(offered.entries.len() <= MAX_OFFERED_PATHS);
            assert!(offered.total_bytes <= MAX_OFFERED_BYTES);
            assert_eq!(offered.entries.len(), offered.lru.len());
            assert!(offered.routes_by_hash.len() <= MAX_NAR_URL_ROUTES);
            assert_eq!(offered.routes_by_hash.len(), offered.routes_lru.len());
        }

        // `hot_hash` was touched so LRU kept it; `first_hash` was evicted from
        // the narinfo cache, yet its compact NAR route still resolves and streams.
        assert_eq!(
            index.narinfo(&hot_hash).as_deref(),
            Some(hot_narinfo.as_slice())
        );
        assert!(index.narinfo(&first_hash).is_none());
        assert_eq!(index.hash_for_nar_request(&first_url), Some(first_hash));
        assert_eq!(
            index.hash_for_nar_request(first_hash.as_str()),
            Some(first_hash)
        );
        let mut streamed = Vec::new();
        index.write_nar(&first_hash, &mut streamed).unwrap();
        let mut direct = Vec::new();
        crate::push::write_store_nar(&root.path().join(&first_basename), &mut direct).unwrap();
        assert_eq!(streamed, direct);
    }

    #[test]
    fn nar_routes_and_upstream_misses_respect_hard_entry_bounds() {
        let index = ShareIndex::new(settings(false, None));
        for i in 1..=(MAX_NAR_URL_ROUTES as u64 + 128) {
            let h = nix32_hash_from_u64(i);
            let mut d = [0u8; 32];
            d[..8].copy_from_slice(&i.to_le_bytes());
            let p = local(h.as_str(), NarHash::from_digest(d), 16, None);
            let doc = upstream_narinfo(&p);
            let _ = index.store_resolved_narinfo(&h, doc);
        }
        {
            let offered = index.offered.lock().unwrap();
            assert_eq!(offered.routes_by_hash.len(), MAX_NAR_URL_ROUTES);
            assert_eq!(offered.routes_lru.len(), MAX_NAR_URL_ROUTES);
            assert!(offered.routes_by_raw_nar.len() <= MAX_NAR_URL_ROUTES);
            assert!(offered.entries.len() <= MAX_OFFERED_PATHS);
            assert!(offered.total_bytes <= MAX_OFFERED_BYTES);
        }

        for i in 1..=(MAX_UPSTREAM_MISSES as u64 + 128) {
            index.record_upstream_miss(nix32_hash_from_u64(i));
        }
        assert_eq!(
            index.upstream_misses.lock().unwrap().len(),
            MAX_UPSTREAM_MISSES
        );
    }

    #[test]
    fn daemon_refresh_with_valid_paths_keeps_memory_empty_and_prunes_deleted_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let state = dir.path().join("state");
        fs::create_dir_all(state.join("db")).unwrap();
        fs::create_dir_all(&store).unwrap();

        let db = Connection::open(state.join("db/db.sqlite")).unwrap();
        db.execute(
            "CREATE TABLE ValidPaths (
                id INTEGER PRIMARY KEY,
                path TEXT UNIQUE NOT NULL,
                hash TEXT NOT NULL,
                registrationTime INTEGER NOT NULL,
                deriver TEXT,
                narSize INTEGER,
                ultimate INTEGER,
                sigs TEXT,
                ca TEXT
            );
            CREATE TABLE Refs (referrer INTEGER NOT NULL, reference INTEGER NOT NULL);",
        )
        .unwrap();
        db.execute("BEGIN").unwrap();
        for i in 1..=5_000_u64 {
            let h = nix32_hash_from_u64(i);
            let path_str = format!("/nix/store/{}-pkg-{i}", h.as_str());
            let mut d = [0u8; 32];
            d[..8].copy_from_slice(&i.to_le_bytes());
            let nar_hash = NarHash::from_digest(d);
            let mut insert = db
                .prepare(
                    "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize, sigs)
                     VALUES (?, ?, ?, 0, 16, 'cache.nixos.org-1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==')",
                )
                .unwrap();
            insert.bind((1, i as i64)).unwrap();
            insert.bind((2, path_str.as_str())).unwrap();
            insert.bind((3, nar_hash.to_string().as_str())).unwrap();
            assert_eq!(insert.next().unwrap(), State::Done);
        }
        db.execute("COMMIT").unwrap();
        drop(db);

        let present_hash = nix32_hash_from_u64(4_242);
        let present_basename = format!("{}-pkg-4242", present_hash.as_str());
        fs::write(store.join(&present_basename), b"hello").unwrap();

        let index = ShareIndex::new(PeerShareSettings {
            store_root: store.clone(),
            upstream: "http://127.0.0.1:1".parse().unwrap(),
            publish_all: true,
            signing_key: None,
            state_dir: Some(state),
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            request_timeout: Duration::from_secs(1),
        });
        index.populate_basenames();
        {
            let known = index.known_basenames.read().unwrap();
            assert!(known.is_db_backed());
            assert_eq!(known.memory_entry_count(), 0);
        }

        // Periodic daemon refresh must NOT pre-load all 5,000 ValidPaths rows into RAM.
        index.refresh(&AtomicBool::new(false)).unwrap();
        {
            let offered = index.offered.lock().unwrap();
            assert_eq!(offered.entries.len(), 0);
            assert_eq!(offered.routes_by_hash.len(), 0);
        }

        // On-demand lookup resolves from ValidPaths without touching upstream or loading basenames.
        let doc = index
            .resolve_narinfo(&present_hash)
            .expect("on-demand ValidPaths hit");
        assert!(String::from_utf8(doc).unwrap().contains(&present_basename));
        assert_eq!(
            index.known_basenames.read().unwrap().memory_entry_count(),
            0
        );

        // Removing the file on disk lets the next maintenance refresh prune it cleanly.
        fs::remove_file(store.join(&present_basename)).unwrap();
        index.refresh(&AtomicBool::new(false)).unwrap();
        assert!(index.narinfo(&present_hash).is_none());
        assert!(index.hash_for_nar_request(present_hash.as_str()).is_none());
    }

    #[test]
    fn refresh_from_bounds_pending_commits_when_first_worker_blocks() {
        use std::sync::{Arc, Barrier};

        let count = MAX_REFRESH_PENDING_COMMITS * 3;
        let paths: Vec<LocalPath> = (1..=count as u64)
            .map(|i| {
                let h = nix32_hash_from_u64(i);
                let mut d = [0u8; 32];
                d[..8].copy_from_slice(&i.to_le_bytes());
                local(h.as_str(), NarHash::from_digest(d), 16, None)
            })
            .collect();
        let first_hash = paths[0].store_path.store().as_str().to_owned();
        let entries: BTreeMap<String, Vec<u8>> = paths
            .iter()
            .map(|p| {
                (
                    p.store_path.store().as_str().to_owned(),
                    upstream_narinfo(p),
                )
            })
            .collect();

        struct GatedUpstream {
            first_hash: String,
            entries: BTreeMap<String, Vec<u8>>,
            first_entered: Arc<Barrier>,
            first_release: Arc<Barrier>,
            dispatched: AtomicUsize,
        }
        impl UpstreamNarinfo for GatedUpstream {
            fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
                self.dispatched.fetch_add(1, Ordering::SeqCst);
                if hash.as_str() == self.first_hash {
                    self.first_entered.wait();
                    self.first_release.wait();
                }
                Ok(self.entries.get(hash.as_str()).cloned())
            }
        }

        let first_entered = Arc::new(Barrier::new(2));
        let first_release = Arc::new(Barrier::new(2));
        let upstream = Arc::new(GatedUpstream {
            first_hash,
            entries,
            first_entered: Arc::clone(&first_entered),
            first_release: Arc::clone(&first_release),
            dispatched: AtomicUsize::new(0),
        });
        struct ArcUpstream(Arc<GatedUpstream>);
        impl UpstreamNarinfo for ArcUpstream {
            fn fetch(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, String> {
                self.0.fetch(hash)
            }
        }

        let index = Arc::new(ShareIndex::new(settings(false, None)));
        let worker_index = Arc::clone(&index);
        let worker_upstream = Arc::clone(&upstream);
        let handle = thread::spawn(move || {
            refresh(&worker_index, &Listed(paths), &ArcUpstream(worker_upstream));
        });

        first_entered.wait();
        // Give sibling workers ample time to race ahead as far as the window allows.
        thread::sleep(Duration::from_millis(80));
        let dispatched_while_blocked = upstream.dispatched.load(Ordering::SeqCst);
        first_release.wait();
        handle.join().unwrap();

        assert!(
            dispatched_while_blocked <= MAX_REFRESH_PENDING_COMMITS,
            "workers dispatched {dispatched_while_blocked} items while item 0 was blocked (limit {MAX_REFRESH_PENDING_COMMITS})"
        );
    }

    #[test]
    fn cancellable_nar_hashing_stops_promptly_when_stopping_is_set() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("big-store-entry");
        fs::write(&file, vec![b'a'; 256 * 1024]).unwrap();
        let stopping = AtomicBool::new(true);
        let error = hash_store_nar_cancellable(&file, &stopping).unwrap_err();
        assert!(error.contains("cancelled"), "{error}");
    }

    #[test]
    fn on_demand_non_publish_all_skips_disk_hashing_and_caches_upstream_404() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };

        let root = tempfile::tempdir().unwrap();
        let basename = format!("{HASH}-local-only");
        fs::write(root.path().join(&basename), b"local-content").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = Arc::clone(&requests);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            server_requests.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        });

        let mut configured = settings(false, None);
        configured.store_root = root.path().to_path_buf();
        configured.upstream = format!("http://{address}").parse().unwrap();
        configured.request_timeout = Duration::from_secs(5);
        let index = ShareIndex::new(configured);

        let hash = StoreHash::parse(HASH).unwrap();
        assert!(index.resolve_narinfo(&hash).is_none());
        server.join().unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        // Even after clearing short-lived negative misses, the 24h upstream 404 cache prevents re-querying.
        index.clear_recent_misses();
        assert!(index.resolve_narinfo(&hash).is_none());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn compact_basenames_supports_lookup_insert_and_tombstones() {
        let root = tempfile::tempdir().unwrap();
        let a_hash = nix32_hash_from_u64(10);
        let b_hash = nix32_hash_from_u64(20);
        let c_hash = nix32_hash_from_u64(30);
        fs::write(root.path().join(format!("{}-alpha", a_hash.as_str())), b"1").unwrap();
        fs::write(root.path().join(format!("{}-beta", b_hash.as_str())), b"2").unwrap();

        let mut compact = CompactBasenames::from_dir(root.path(), None)
            .unwrap()
            .unwrap();
        assert_eq!(compact.len(), 2);
        assert_eq!(
            compact.get(&a_hash),
            Some(OsString::from(format!("{}-alpha", a_hash.as_str())))
        );
        assert_eq!(
            compact.get(&b_hash),
            Some(OsString::from(format!("{}-beta", b_hash.as_str())))
        );
        assert!(compact.get(&c_hash).is_none());

        compact.insert(c_hash, "gamma");
        assert_eq!(compact.len(), 3);
        assert_eq!(
            compact.get(&c_hash),
            Some(OsString::from(format!("{}-gamma", c_hash.as_str())))
        );

        compact.remove_matching(&a_hash, "wrong");
        assert!(compact.contains_key(&a_hash));
        compact.remove_matching(&a_hash, "alpha");
        assert!(!compact.contains_key(&a_hash));
        assert_eq!(compact.len(), 2);

        compact.remove_matching(&c_hash, "gamma");
        assert!(!compact.contains_key(&c_hash));
        assert_eq!(compact.len(), 1);
    }

    #[cfg(target_os = "linux")]
    fn current_rss_kib() -> (u64, u64, u64) {
        let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        let parse = |prefix: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|val| val.parse::<u64>().ok())
                .unwrap_or(0)
        };
        (parse("VmRSS:"), parse("RssAnon:"), parse("RssFile:"))
    }

    /// Run with `cargo test --test cli peer_share::tests::measure_tali_scale_178k_valid_paths_rss -- --ignored --nocapture`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn measure_tali_scale_178k_valid_paths_rss() {
        const TOTAL_PATHS: u64 = 178_248;
        const RESOLVED_HOT_PATHS: u64 = 10_000;

        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let state = dir.path().join("state");
        fs::create_dir_all(state.join("db")).unwrap();
        fs::create_dir_all(&store).unwrap();

        let db = Connection::open(state.join("db/db.sqlite")).unwrap();
        db.execute(
            "PRAGMA synchronous = OFF;
             PRAGMA journal_mode = OFF;
             CREATE TABLE ValidPaths (
                id INTEGER PRIMARY KEY,
                path TEXT UNIQUE NOT NULL,
                hash TEXT NOT NULL,
                registrationTime INTEGER NOT NULL,
                deriver TEXT,
                narSize INTEGER,
                ultimate INTEGER,
                sigs TEXT,
                ca TEXT
            );
            CREATE TABLE Refs (referrer INTEGER NOT NULL, reference INTEGER NOT NULL);
            CREATE INDEX IndexReferrer ON Refs(referrer);",
        )
        .unwrap();
        db.execute("BEGIN").unwrap();
        let mut insert_path = db
            .prepare(
                "INSERT INTO ValidPaths (id, path, hash, registrationTime, narSize, sigs)
                 VALUES (?, ?, ?, 0, 4096, 'cache.nixos.org-1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==')",
            )
            .unwrap();
        let mut insert_ref = db
            .prepare("INSERT INTO Refs (referrer, reference) VALUES (?, ?)")
            .unwrap();
        for i in 1..=TOTAL_PATHS {
            let h = nix32_hash_from_u64(i);
            let path_str = format!(
                "/nix/store/{}-example-package-version-1.2.3-{i}",
                h.as_str()
            );
            let mut d = [0u8; 32];
            d[..8].copy_from_slice(&i.to_le_bytes());
            let nar_hash = NarHash::from_digest(d);
            insert_path.reset().unwrap();
            insert_path.bind((1, i as i64)).unwrap();
            insert_path.bind((2, path_str.as_str())).unwrap();
            insert_path
                .bind((3, nar_hash.to_string().as_str()))
                .unwrap();
            assert_eq!(insert_path.next().unwrap(), State::Done);
            if i > 10 {
                // Give each path 10 references (~800-1000 byte realistic narinfos).
                for r in 1..=10_u64 {
                    insert_ref.reset().unwrap();
                    insert_ref.bind((1, i as i64)).unwrap();
                    insert_ref.bind((2, (i - r) as i64)).unwrap();
                    assert_eq!(insert_ref.next().unwrap(), State::Done);
                }
            }
        }
        db.execute("COMMIT").unwrap();
        drop(insert_path);
        drop(insert_ref);
        drop(db);

        // Materialize files for the paths we will resolve on demand.
        for i in 1..=RESOLVED_HOT_PATHS {
            let h = nix32_hash_from_u64(i);
            let basename = format!("{}-example-package-version-1.2.3-{i}", h.as_str());
            fs::write(store.join(basename), b"x").unwrap();
        }

        let (rss_before, anon_before, file_before) = current_rss_kib();
        let index = ShareIndex::new(PeerShareSettings {
            store_root: store,
            upstream: "http://127.0.0.1:1".parse().unwrap(),
            publish_all: true,
            signing_key: None,
            state_dir: Some(state),
            refresh_interval: DEFAULT_REFRESH_INTERVAL,
            request_timeout: Duration::from_secs(1),
        });
        index.populate_basenames();
        let (rss_after_populate, anon_after_populate, file_after_populate) = current_rss_kib();

        index.refresh(&AtomicBool::new(false)).unwrap();
        let (rss_after_refresh, anon_after_refresh, file_after_refresh) = current_rss_kib();

        for i in 1..=RESOLVED_HOT_PATHS {
            let h = nix32_hash_from_u64(i);
            assert!(index.resolve_narinfo(&h).is_some());
        }
        let (rss_after_10k, anon_after_10k, file_after_10k) = current_rss_kib();

        let (offered_entries, offered_bytes, route_entries, mem_basenames) = {
            let offered = index.offered.lock().unwrap();
            let known = index.known_basenames.read().unwrap();
            (
                offered.entries.len(),
                offered.total_bytes,
                offered.routes_by_hash.len(),
                known.memory_entry_count(),
            )
        };
        let (cache_size_pragma, mmap_size_pragma) = index
            .with_reference_db(|db| {
                let mut c = db.connection.prepare("PRAGMA cache_size")?;
                let cs = if c.next()? == State::Row {
                    c.read::<i64, _>(0)?
                } else {
                    0
                };
                let mut m = db.connection.prepare("PRAGMA mmap_size")?;
                let ms = if m.next()? == State::Row {
                    m.read::<i64, _>(0)?
                } else {
                    -1
                };
                Ok((cs, ms))
            })
            .unwrap();
        eprintln!(
            "178k ValidPaths RSS (KiB): before=(rss={rss_before}, anon={anon_before}, file={file_before}), after_populate=(rss={rss_after_populate}, anon={anon_after_populate}, file={file_after_populate}, anon_delta={}), after_refresh=(rss={rss_after_refresh}, anon={anon_after_refresh}, file={file_after_refresh}, anon_delta={}), after_10k_resolves=(rss={rss_after_10k}, anon={anon_after_10k}, file={file_after_10k}, anon_delta={})",
            anon_after_populate.saturating_sub(anon_before),
            anon_after_refresh.saturating_sub(anon_before),
            anon_after_10k.saturating_sub(anon_before),
        );
        eprintln!(
            "bounds: offered_entries={offered_entries} (<= {MAX_OFFERED_PATHS}), offered_bytes={offered_bytes} (<= {MAX_OFFERED_BYTES}), route_entries={route_entries} (<= {MAX_NAR_URL_ROUTES}), mem_basenames={mem_basenames}, sqlite_cache_size={cache_size_pragma}, sqlite_mmap_size={mmap_size_pragma}"
        );
        eprintln!(
            "struct sizes: StoreHash={}B, NarIdentity={}B, OfferedEntry={}B, NarTarget={}B, BasenameSlot={}B",
            std::mem::size_of::<StoreHash>(),
            std::mem::size_of::<NarIdentity>(),
            std::mem::size_of::<OfferedEntry>(),
            std::mem::size_of::<NarTarget>(),
            std::mem::size_of::<BasenameSlot>(),
        );
        assert_eq!(cache_size_pragma, SQLITE_CACHE_SIZE_KIB);
        assert_eq!(mmap_size_pragma, 0);
        assert_eq!(mem_basenames, 0);
        assert!(offered_entries <= MAX_OFFERED_PATHS);
        assert!(offered_bytes <= MAX_OFFERED_BYTES);
        assert_eq!(route_entries, MAX_NAR_URL_ROUTES);
        // Anonymous heap delta after startup populate + refresh must stay tiny (< 2 MiB).
        assert!(
            anon_after_refresh.saturating_sub(anon_before) < 2 * 1024,
            "startup anonymous heap delta exceeded 2 MiB: {} KiB",
            anon_after_refresh.saturating_sub(anon_before)
        );
        // Anonymous heap delta even after resolving 10,000 distinct paths (saturating every cache) must stay < 12 MiB.
        assert!(
            anon_after_10k.saturating_sub(anon_before) < 12 * 1024,
            "saturated cache anonymous heap delta exceeded 12 MiB: {} KiB",
            anon_after_10k.saturating_sub(anon_before)
        );
    }
}
