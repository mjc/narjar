//! Peerix tracker and endpoint discovery for the loopback substituter.

use std::{
    collections::{BTreeSet, VecDeque},
    io::Read,
    net::{SocketAddr, UdpSocket},
    str::FromStr,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use iroh::{EndpointAddr, EndpointId, RelayUrl};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use crate::{
    cache::{narinfo::NarInfoClaims, object::NarRepresentation, storage::StoreHash},
    http_url::HttpUrl,
    peer_share::ShareIndex,
    peerix_endpoint::PeerEndpoint,
    store_mesh::{
        MAX_PEER_PROVIDER_CANDIDATES, PeerNarFetcher, PeerProvider, PeerProviderCandidate,
        PeerProviderFuture, PeerProviderHit,
    },
};

const MAX_TRACKER_PEERS: usize = 10_000;
const LAN_DISCOVERY_PORT: u16 = 12_304;
const LAN_DISCOVERY_WINDOW: Duration = Duration::from_millis(350);
const LAN_MAX_PEERS: usize = 64;
const LAN_PACKET_HEADER: usize = 5;
const MAX_PARALLEL_ENDPOINT_PROBES: usize = 8;
const MAX_BLOCKING_DISCOVERY_WORKERS: usize = 8;
// Keep tracker and LAN workers isolated while bounding their combined pool.
const MAX_TRACKER_DISCOVERY_WORKERS: usize = MAX_BLOCKING_DISCOVERY_WORKERS / 2;
const MAX_LAN_DISCOVERY_WORKERS: usize = MAX_BLOCKING_DISCOVERY_WORKERS / 2;
const PEERIX_DISCOVERY_CHANNEL_CAPACITY: usize = 1;
// Match the batch lookup's bound while streaming static and tracker results.
const MAX_PEERIX_ENDPOINT_ATTEMPTS: usize = MAX_PEER_PROVIDER_CANDIDATES;

static TRACKER_DISCOVERY: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
    std::sync::OnceLock::new();
static LAN_DISCOVERY: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
static TRACKER_PROBES: std::sync::OnceLock<FairAdmission> = std::sync::OnceLock::new();
static LAN_PROBES: std::sync::OnceLock<FairAdmission> = std::sync::OnceLock::new();

struct FairAdmission {
    limit: usize,
    state: Mutex<AdmissionState>,
    changed: Condvar,
}

struct AdmissionState {
    active: usize,
    next_ticket: u64,
    queue: std::collections::VecDeque<u64>,
}

struct AdmissionPermit<'a>(&'a FairAdmission);

struct DiscoveryCancellationGuard(Arc<AtomicBool>);

impl Drop for DiscoveryCancellationGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
struct DiscoveryEmitter {
    sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
    reserved: Arc<std::sync::atomic::AtomicUsize>,
    emitted: Arc<std::sync::atomic::AtomicUsize>,
    cancelled: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
    deadline: tokio::time::Instant,
}

impl DiscoveryEmitter {
    fn new(
        sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
        reserved: Arc<std::sync::atomic::AtomicUsize>,
        emitted: Arc<std::sync::atomic::AtomicUsize>,
        cancelled: Arc<AtomicBool>,
        timed_out: Arc<AtomicBool>,
        deadline: tokio::time::Instant,
    ) -> Self {
        Self {
            sender,
            reserved,
            emitted,
            cancelled,
            timed_out,
            deadline,
        }
    }

    fn mark_timed_out(&self) {
        self.timed_out.store(true, Ordering::Release);
        self.cancelled.store(true, Ordering::Release);
    }

    fn finish(&self) -> Result<(), String> {
        if self.timed_out.load(Ordering::Acquire) {
            Err("peerix candidate discovery deadline expired".to_owned())
        } else {
            Ok(())
        }
    }

    async fn emit(&self, hit: PeerProviderHit) -> bool {
        if !reserve_discovery_candidate(&self.reserved) {
            return false;
        }
        let sent = tokio::select! {
            result = self.sender.send(PeerProviderCandidate::Hit(hit)) => result.is_ok(),
            _ = self.sender.closed() => false,
            _ = wait_for_cancel(&self.cancelled) => false,
            _ = tokio::time::sleep_until(self.deadline) => {
                self.mark_timed_out();
                false
            }
        };
        if !sent {
            self.reserved.fetch_sub(1, Ordering::AcqRel);
            self.cancelled.store(true, Ordering::Release);
            return false;
        }
        let emitted = self.emitted.fetch_add(1, Ordering::AcqRel) + 1;
        if emitted >= MAX_PEER_PROVIDER_CANDIDATES {
            self.cancelled.store(true, Ordering::Release);
        }
        true
    }

    async fn send_failure(&self) -> bool {
        let sent = tokio::select! {
            result = self.sender.send(PeerProviderCandidate::Failure) => result.is_ok(),
            _ = self.sender.closed() => false,
            _ = wait_for_cancel(&self.cancelled) => false,
            _ = tokio::time::sleep_until(self.deadline) => {
                self.mark_timed_out();
                false
            }
        };
        if !sent {
            self.cancelled.store(true, Ordering::Release);
        }
        sent
    }
}

async fn collect_peerix_candidates<'a>(
    mut discovery: PeerProviderFuture<'a, ()>,
    mut receiver: tokio::sync::mpsc::Receiver<PeerProviderCandidate>,
) -> Result<Vec<PeerProviderHit>, String> {
    let mut discovery_done = false;
    let mut receiver_closed = false;
    let mut failed = false;
    let mut hits = Vec::new();
    loop {
        if discovery_done && receiver_closed {
            break;
        }
        tokio::select! {
            biased;
            // Record discovery failure before treating a closed stream as a miss.
            result = &mut discovery, if !discovery_done => {
                failed |= result.is_err();
                discovery_done = true;
            }
            candidate = receiver.recv(), if !receiver_closed => match candidate {
                Some(PeerProviderCandidate::Hit(hit)) => hits.push(hit),
                Some(PeerProviderCandidate::Failure) => failed = true,
                None => receiver_closed = true,
            }
        }
    }
    if hits.is_empty() && failed {
        Err("peerix candidate discovery or lookup failed".to_owned())
    } else {
        Ok(hits)
    }
}

impl FairAdmission {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            state: Mutex::new(AdmissionState {
                active: 0,
                next_ticket: 0,
                queue: std::collections::VecDeque::new(),
            }),
            changed: Condvar::new(),
        }
    }

    #[cfg(test)]
    fn acquire_until(&self, deadline: Instant) -> Option<AdmissionPermit<'_>> {
        let never_cancelled = AtomicBool::new(false);
        self.acquire_until_cancellable(deadline, &never_cancelled)
    }

    fn acquire_until_cancellable(
        &self,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Option<AdmissionPermit<'_>> {
        let mut state = self.state.lock().ok()?;
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        state.queue.push_back(ticket);
        loop {
            if cancelled.load(Ordering::Acquire) {
                state.queue.retain(|queued| *queued != ticket);
                self.changed.notify_all();
                return None;
            }
            if state.active < self.limit && state.queue.front() == Some(&ticket) {
                state.queue.pop_front();
                state.active += 1;
                self.changed.notify_all();
                return Some(AdmissionPermit(self));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.queue.retain(|queued| *queued != ticket);
                self.changed.notify_all();
                return None;
            }
            let (next, _) = self
                .changed
                .wait_timeout(state, remaining.min(Duration::from_millis(25)))
                .ok()?;
            state = next;
        }
    }
}

impl Drop for AdmissionPermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.active -= 1;
            self.0.changed.notify_all();
        }
    }
}

async fn blocking_discovery_permit(
    lan: bool,
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    let (pool, limit) = if lan {
        (&LAN_DISCOVERY, MAX_LAN_DISCOVERY_WORKERS)
    } else {
        (&TRACKER_DISCOVERY, MAX_TRACKER_DISCOVERY_WORKERS)
    };
    blocking_discovery_permit_from(
        Arc::clone(pool.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(limit)))),
        deadline,
    )
    .await
}

async fn blocking_discovery_permit_from(
    semaphore: Arc<tokio::sync::Semaphore>,
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    let pool = semaphore.acquire_owned();
    tokio::time::timeout_at(deadline, pool)
        .await
        .map_err(|_| "peerix discovery worker admission deadline expired".to_owned())?
        .map_err(|_| "peerix discovery worker pool closed".to_owned())
}

static NEXT_LAN_REQUEST_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub(crate) trackers: Vec<HttpUrl>,
    pub(crate) endpoint_ids: Vec<String>,
    pub(crate) timeout: Duration,
    pub(crate) lan: bool,
}

pub(crate) struct Provider {
    endpoint: Arc<PeerEndpoint>,
    trackers: Vec<HttpUrl>,
    endpoint_ids: Vec<String>,
    timeout: Duration,
    lan: bool,
    _registration: Option<Registration>,
    #[cfg(test)]
    discovery_test_hooks: Option<Arc<DiscoveryTestHooks>>,
}

#[cfg(test)]
struct DiscoveryTestHooks {
    lan_pool: Arc<tokio::sync::Semaphore>,
    lan_entered: mpsc::Sender<()>,
    lan_target: SocketAddr,
}

impl Provider {
    pub(crate) fn new(
        endpoint: Arc<PeerEndpoint>,
        settings: Settings,
        share: Option<Arc<ShareIndex>>,
        http_port: u16,
    ) -> Result<Self, String> {
        let mut seen = BTreeSet::new();
        for id in &settings.endpoint_ids {
            EndpointId::from_str(id)
                .map_err(|error| format!("invalid peerix endpoint id: {error}"))?;
            if !seen.insert(id.clone()) {
                return Err(format!("peerix endpoint id {id} is listed twice"));
            }
        }
        if settings.timeout.is_zero() {
            return Err("peerix discovery timeout must be non-zero".to_owned());
        }
        let registration = Registration::start(
            &settings.trackers,
            Arc::clone(&endpoint),
            share,
            http_port,
            settings.timeout,
        )?;
        Ok(Self {
            endpoint,
            trackers: settings.trackers,
            endpoint_ids: settings.endpoint_ids,
            timeout: settings.timeout,
            lan: settings.lan,
            _registration: registration,
            #[cfg(test)]
            discovery_test_hooks: None,
        })
    }
}

impl PeerProvider for Provider {
    fn source(&self) -> crate::cache::metrics::PeerSubstituterSource {
        crate::cache::metrics::PeerSubstituterSource::Peerix
    }

    fn lookup<'a>(
        &'a self,
        hash: &'a StoreHash,
    ) -> PeerProviderFuture<'a, Option<PeerProviderHit>> {
        Box::pin(async move {
            let mut hits = self.lookup_candidates(hash).await?;
            Ok(hits.drain(..).next())
        })
    }

    fn lookup_candidates<'a>(
        &'a self,
        hash: &'a StoreHash,
    ) -> PeerProviderFuture<'a, Vec<PeerProviderHit>> {
        Box::pin(async move {
            let (sender, receiver) = tokio::sync::mpsc::channel(PEERIX_DISCOVERY_CHANNEL_CAPACITY);
            collect_peerix_candidates(self.discover(hash, sender), receiver).await
        })
    }

    fn discover<'a>(
        &'a self,
        hash: &'a StoreHash,
        sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
    ) -> PeerProviderFuture<'a, ()> {
        Box::pin(async move {
            let query = hash.as_str().to_owned();
            let reserved = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let cancelled = Arc::new(AtomicBool::new(false));
            let timed_out = Arc::new(AtomicBool::new(false));
            let peer_cancelled = Arc::new(AtomicBool::new(false));
            let _cancellation_guard = DiscoveryCancellationGuard(Arc::clone(&cancelled));
            let deadline = tokio::time::Instant::now() + self.timeout;
            let output = DiscoveryEmitter::new(
                sender.clone(),
                Arc::clone(&reserved),
                Arc::clone(&emitted),
                Arc::clone(&cancelled),
                Arc::clone(&timed_out),
                deadline,
            );
            let mut sources = tokio::task::JoinSet::new();
            let mut static_peers =
                Vec::with_capacity(self.endpoint_ids.len().min(MAX_PEERIX_ENDPOINT_ATTEMPTS));
            for id in self.endpoint_ids.iter().take(MAX_PEERIX_ENDPOINT_ATTEMPTS) {
                let endpoint_id = EndpointId::from_str(id)
                    .map_err(|error| format!("invalid peerix endpoint id: {error}"))?;
                static_peers.push(EndpointAddr::new(endpoint_id));
            }

            let (peer_batch_sender, peer_batch_receiver) =
                tokio::sync::mpsc::channel(PEERIX_DISCOVERY_CHANNEL_CAPACITY);
            if !static_peers.is_empty() || !self.trackers.is_empty() {
                let endpoint = Arc::clone(&self.endpoint);
                let query = query.clone();
                let output = output.clone();
                let probe_peer_cancelled = Arc::clone(&peer_cancelled);
                sources.spawn(async move {
                    emit_peerix_endpoint_hits(
                        endpoint,
                        peer_batch_receiver,
                        query,
                        output,
                        probe_peer_cancelled,
                    )
                    .await;
                });
                if !static_peers.is_empty() && peer_batch_sender.send(static_peers).await.is_err() {
                    peer_cancelled.store(true, Ordering::Release);
                }
            }
            if !self.trackers.is_empty() {
                let trackers = self.trackers.clone();
                let query = query.clone();
                let output = output.clone();
                let peer_cancelled = Arc::clone(&peer_cancelled);
                let peer_batch_sender = peer_batch_sender.clone();
                sources.spawn(async move {
                    let tracker_query = query.clone();
                    let permit = tokio::select! {
                        permit = blocking_discovery_permit(false, deadline) => permit,
                        _ = output.sender.closed() => {
                            output.cancelled.store(true, Ordering::Release);
                            peer_cancelled.store(true, Ordering::Release);
                            return;
                        }
                        _ = wait_for_cancel(&output.cancelled) => {
                            peer_cancelled.store(true, Ordering::Release);
                            return;
                        }
                        _ = wait_for_cancel(&peer_cancelled) => return,
                    };
                    let permit = match permit {
                        Ok(permit) => permit,
                        Err(_) => {
                            let _ = output.send_failure().await;
                            return;
                        }
                    };
                    if deadline <= tokio::time::Instant::now() {
                        output.mark_timed_out();
                        return;
                    }
                    let tracker_deadline = deadline.into_std();
                    let (tracker_batch_sender, mut tracker_batch_receiver) =
                        tokio::sync::mpsc::channel(PEERIX_DISCOVERY_CHANNEL_CAPACITY);
                    let discovery_cancelled = Arc::clone(&peer_cancelled);
                    let discovery = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        tracker_peers_stream_until(
                            &trackers,
                            &tracker_query,
                            tracker_deadline,
                            Arc::clone(&discovery_cancelled),
                            |peers| {
                                let sent = tracker_batch_sender.blocking_send(peers).is_ok();
                                if !sent {
                                    discovery_cancelled.store(true, Ordering::Release);
                                }
                                sent
                            },
                        )
                    });
                    loop {
                        let peers = tokio::select! {
                            peers = tracker_batch_receiver.recv() => peers,
                            _ = output.sender.closed() => {
                                output.cancelled.store(true, Ordering::Release);
                                peer_cancelled.store(true, Ordering::Release);
                                break;
                            }
                            _ = wait_for_cancel(&output.cancelled) => {
                                peer_cancelled.store(true, Ordering::Release);
                                break;
                            }
                            _ = wait_for_cancel(&peer_cancelled) => {
                                break;
                            }
                        };
                        let Some(peers) = peers else { break };
                        if peer_batch_sender.send(peers).await.is_err() {
                            peer_cancelled.store(true, Ordering::Release);
                            break;
                        }
                    }
                    drop(tracker_batch_receiver);
                    if !matches!(discovery.await, Ok(Ok(()))) {
                        let _ = output.send_failure().await;
                    }
                });
            }
            drop(peer_batch_sender);
            if self.lan {
                let hash = *hash;
                let output = output.clone();
                #[cfg(test)]
                let test_hooks = self.discovery_test_hooks.clone();
                sources.spawn(async move {
                    #[cfg(test)]
                    let permit_future = async {
                        let semaphore =
                            test_hooks.as_ref().map(|hooks| Arc::clone(&hooks.lan_pool));
                        match semaphore {
                            Some(semaphore) => {
                                blocking_discovery_permit_from(semaphore, deadline).await
                            }
                            None => blocking_discovery_permit(true, deadline).await,
                        }
                    };
                    #[cfg(not(test))]
                    let permit_future = async { blocking_discovery_permit(true, deadline).await };
                    let permit = tokio::select! {
                        permit = permit_future => permit,
                        _ = output.sender.closed() => {
                            output.cancelled.store(true, Ordering::Release);
                            return;
                        }
                        _ = wait_for_cancel(&output.cancelled) => return,
                    };
                    let permit = match permit {
                        Ok(permit) => permit,
                        Err(_) => {
                            let _ = output.send_failure().await;
                            return;
                        }
                    };
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        output.mark_timed_out();
                        return;
                    }
                    let (hit_sender, hit_receiver) =
                        tokio::sync::mpsc::channel(PEERIX_DISCOVERY_CHANNEL_CAPACITY);
                    let discovery_cancelled = Arc::clone(&output.cancelled);
                    #[cfg(test)]
                    let lan_target = test_hooks.as_ref().map(|hooks| hooks.lan_target);
                    #[cfg(not(test))]
                    let lan_target = None;
                    let discovery = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        #[cfg(test)]
                        let entered = test_hooks.as_ref().map(|hooks| hooks.lan_entered.clone());
                        #[cfg(not(test))]
                        let entered: Option<mpsc::Sender<()>> = None;
                        lan_hits_stream_observed_until(
                            &hash,
                            deadline.into_std(),
                            Arc::clone(&discovery_cancelled),
                            lan_target,
                            move || {
                                if let Some(entered) = entered {
                                    let _ = entered.send(());
                                }
                            },
                            |hit| {
                                let sent = hit_sender.blocking_send(hit).is_ok();
                                if !sent {
                                    discovery_cancelled.store(true, Ordering::Release);
                                }
                                sent
                            },
                        )
                    });
                    forward_lan_discovery_hits(hit_receiver, discovery, output).await;
                });
            }
            drop(sender);
            while sources.join_next().await.is_some() {}
            output.finish()
        })
    }
}

async fn forward_lan_discovery_hits(
    mut hit_receiver: tokio::sync::mpsc::Receiver<PeerProviderHit>,
    discovery: tokio::task::JoinHandle<Result<(), String>>,
    output: DiscoveryEmitter,
) {
    let mut output_limit_reached = false;
    loop {
        let hit = tokio::select! {
            hit = hit_receiver.recv() => hit,
            _ = output.sender.closed() => {
                output.cancelled.store(true, Ordering::Release);
                break;
            }
            _ = wait_for_cancel(&output.cancelled) => break,
            _ = tokio::time::sleep_until(output.deadline) => {
                output.mark_timed_out();
                break;
            }
        };
        let Some(hit) = hit else { break };
        if !output_limit_reached && !output.emit(hit).await {
            if output.cancelled.load(Ordering::Acquire) {
                break;
            }
            output_limit_reached = true;
        }
    }
    drop(hit_receiver);
    if !matches!(discovery.await, Ok(Ok(()))) {
        let _ = output.send_failure().await;
    }
}

async fn emit_peerix_endpoint_hits(
    endpoint: Arc<PeerEndpoint>,
    mut peer_batches: tokio::sync::mpsc::Receiver<Vec<EndpointAddr>>,
    query: String,
    output: DiscoveryEmitter,
    peer_cancelled: Arc<AtomicBool>,
) {
    let mut peers = VecDeque::new();
    let mut seen = BTreeSet::new();
    let mut pending = tokio::task::JoinSet::new();
    let mut peer_batches_closed = false;
    loop {
        if output.cancelled.load(Ordering::Acquire)
            || output.emitted.load(Ordering::Relaxed) >= MAX_PEER_PROVIDER_CANDIDATES
        {
            peer_cancelled.store(true, Ordering::Release);
            break;
        }
        if tokio::time::Instant::now() >= output.deadline {
            output.mark_timed_out();
            peer_cancelled.store(true, Ordering::Release);
            break;
        }
        while pending.len() < MAX_PARALLEL_ENDPOINT_PROBES && !peers.is_empty() {
            let Some(addr) = peers.pop_front() else {
                break;
            };
            let endpoint = Arc::clone(&endpoint);
            let query = query.clone();
            let cancelled = Arc::clone(&output.cancelled);
            let deadline = output.deadline;
            pending.spawn(async move {
                let result = tokio::select! {
                    result = tokio::time::timeout_at(deadline, endpoint.fetch_narinfo(&addr, &query)) => {
                        Some(result
                            .map_err(|_| "peerix endpoint discovery deadline expired".to_owned())
                            .and_then(|result| result))
                    },
                    _ = wait_for_cancel(&cancelled) => return None,
                };
                result.map(|result| (addr, endpoint, query, result))
            });
        }
        if pending.is_empty() && peer_batches_closed && peers.is_empty() {
            break;
        }
        if seen.len() >= MAX_PEERIX_ENDPOINT_ATTEMPTS && peers.is_empty() && pending.is_empty() {
            peer_cancelled.store(true, Ordering::Release);
            break;
        }
        tokio::select! {
            batch = peer_batches.recv(), if !peer_batches_closed && seen.len() < MAX_PEERIX_ENDPOINT_ATTEMPTS => {
                match batch {
                    Some(batch) => enqueue_peerix_endpoints(batch, &mut seen, &mut peers),
                    None => peer_batches_closed = true,
                }
            }
            result = pending.join_next(), if !pending.is_empty() => {
                match result {
                    Some(Ok(Some((addr, endpoint, query, Ok(Some(narinfo)))))) => {
                        let hit = PeerProviderHit {
                            narinfo,
                            fetcher: Arc::new(Fetcher::Iroh {
                                endpoint,
                                addr,
                                query,
                            }),
                        };
                        if !output.emit(hit).await {
                            peer_cancelled.store(true, Ordering::Release);
                            break;
                        }
                    }
                    Some(Ok(Some((_, _, _, Ok(None))))) => {}
                    Some(Ok(Some((_, _, _, Err(_))))) | Some(Err(_)) => {
                        let _ = output.send_failure().await;
                    }
                    Some(Ok(None)) | None => {}
                }
            }
            _ = output.sender.closed() => {
                output.cancelled.store(true, Ordering::Release);
                peer_cancelled.store(true, Ordering::Release);
                break;
            }
            _ = wait_for_cancel(&output.cancelled) => {
                peer_cancelled.store(true, Ordering::Release);
                break;
            }
            _ = wait_for_cancel(&peer_cancelled) => break,
            _ = tokio::time::sleep_until(output.deadline) => {
                output.mark_timed_out();
                peer_cancelled.store(true, Ordering::Release);
                break;
            }
        }
    }
}

fn enqueue_peerix_endpoints(
    batch: Vec<EndpointAddr>,
    seen: &mut BTreeSet<EndpointAddr>,
    pending: &mut VecDeque<EndpointAddr>,
) {
    for addr in batch {
        if seen.len() >= MAX_PEERIX_ENDPOINT_ATTEMPTS {
            break;
        }
        if seen.insert(addr.clone()) {
            pending.push_back(addr);
        }
    }
}

fn reserve_discovery_candidate(reserved: &std::sync::atomic::AtomicUsize) -> bool {
    reserved
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < MAX_PEER_PROVIDER_CANDIDATES).then_some(count + 1)
        })
        .is_ok()
}

async fn wait_for_cancel(cancelled: &AtomicBool) {
    while !cancelled.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

struct Registration {
    stopping: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Registration {
    fn start(
        trackers: &[HttpUrl],
        endpoint: Arc<PeerEndpoint>,
        share: Option<Arc<ShareIndex>>,
        port: u16,
        timeout: Duration,
    ) -> Result<Option<Self>, String> {
        if trackers.is_empty() {
            return Ok(None);
        }
        let trackers = trackers.to_vec();
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopping);
        let handle = thread::Builder::new()
            .name("narjar-peerix-announce".into())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let hashes = share
                        .as_ref()
                        .map_or_else(Vec::new, |index| index.offered_hashes());
                    register_endpoint(
                        &trackers,
                        &endpoint.id().to_string(),
                        &endpoint.addr(),
                        port,
                        &hashes,
                        timeout,
                    );
                    if !stop.load(Ordering::Acquire) {
                        thread::park_timeout(crate::peerix_tracker::REFRESH_INTERVAL);
                    }
                }
            })
            .map_err(|e| format!("cannot start peerix registration: {e}"))?;
        Ok(Some(Self {
            stopping,
            handle: Some(handle),
        }))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

enum Fetcher {
    Iroh {
        endpoint: Arc<PeerEndpoint>,
        addr: EndpointAddr,
        query: String,
    },
    Http {
        url: String,
        size: u64,
    },
}

impl PeerNarFetcher for Fetcher {
    fn fetch<'a>(
        &'a self,
        identity: crate::cache::object::NarIdentity,
        output: &'a mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        _timeout: Duration,
    ) -> PeerProviderFuture<'a, ()> {
        Box::pin(async move {
            match self {
                Self::Iroh {
                    endpoint,
                    addr,
                    query,
                } => endpoint.fetch_nar(addr, query, identity, output).await,
                Self::Http { url, size } if *size == identity.size().get() => {
                    fetch_http_nar(url.clone(), *size, output, _timeout).await
                }
                Self::Http { .. } => Err("peerix LAN NAR size changed".to_owned()),
            }
        })
    }

    fn supports_chunk_fetch(&self) -> bool {
        matches!(self, Self::Iroh { .. })
    }

    fn fetch_chunks<'a>(
        &'a self,
        identity: crate::cache::object::NarIdentity,
        tx: tokio::sync::mpsc::Sender<Vec<bytes::Bytes>>,
        _timeout: Duration,
    ) -> PeerProviderFuture<'a, ()> {
        Box::pin(async move {
            match self {
                Self::Iroh {
                    endpoint,
                    addr,
                    query,
                } => endpoint.fetch_nar_chunks(addr, query, identity, tx).await,
                Self::Http { .. } => Err("chunked peer NAR fetch is unsupported".to_owned()),
            }
        })
    }
}

enum LanEvent {
    Peer(SocketAddr),
    DiscoveryDone(Result<(), String>),
    Probe(Result<Option<PeerProviderHit>, String>),
}

fn lan_hits_stream_observed_until(
    hash: &StoreHash,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    target: Option<SocketAddr>,
    on_receive_loop: impl FnOnce() + Send + 'static,
    mut on_hit: impl FnMut(PeerProviderHit) -> bool,
) -> Result<(), String> {
    let now = Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    let discovery_deadline = now + (remaining / 2).min(LAN_DISCOVERY_WINDOW);
    let target =
        target.unwrap_or_else(|| SocketAddr::from(([255, 255, 255, 255], LAN_DISCOVERY_PORT)));
    let query_hash = *hash;
    lan_hits_stream_until(
        hash,
        deadline,
        move |discover_cancelled, on_peer| {
            discover_lan_peers_stream_on_deadline(
                &query_hash,
                discovery_deadline,
                target,
                discover_cancelled,
                on_receive_loop,
                on_peer,
            )
        },
        cancelled,
        &mut on_hit,
    )
}

#[cfg(test)]
fn lan_hits_stream_with(
    hash: &StoreHash,
    timeout: Duration,
    discover: impl FnOnce(&AtomicBool, &mut dyn FnMut(SocketAddr) -> bool) -> Result<(), String> + Send,
    cancelled: Arc<AtomicBool>,
    on_hit: impl FnMut(PeerProviderHit) -> bool,
) -> Result<(), String> {
    lan_hits_stream_until(hash, Instant::now() + timeout, discover, cancelled, on_hit)
}

fn lan_hits_stream_until(
    hash: &StoreHash,
    deadline: Instant,
    discover: impl FnOnce(&AtomicBool, &mut dyn FnMut(SocketAddr) -> bool) -> Result<(), String> + Send,
    cancelled: Arc<AtomicBool>,
    on_hit: impl FnMut(PeerProviderHit) -> bool,
) -> Result<(), String> {
    lan_hits_stream_until_with_probe(hash, deadline, discover, cancelled, lan_peer_hit, on_hit)
}

fn lan_hits_stream_until_with_probe(
    hash: &StoreHash,
    deadline: Instant,
    discover: impl FnOnce(&AtomicBool, &mut dyn FnMut(SocketAddr) -> bool) -> Result<(), String> + Send,
    cancelled: Arc<AtomicBool>,
    probe: impl Fn(SocketAddr, &StoreHash, Duration) -> Result<Option<PeerProviderHit>, String>
    + Send
    + Sync
    + 'static,
    mut on_hit: impl FnMut(PeerProviderHit) -> bool,
) -> Result<(), String> {
    if deadline <= Instant::now() {
        return Err("peerix LAN discovery deadline expired".to_owned());
    }
    if cancelled.load(Ordering::Acquire) {
        return Ok(());
    }
    let mut last_error = None;
    let mut emitted_hit = false;
    let mut deadline_expired = false;
    let mut probe_timed_out = false;
    let mut discovery_done = false;
    let mut active = 0usize;
    let mut pending_peers = VecDeque::new();
    let mut seen_peers = BTreeSet::new();
    let (event_sender, event_receiver) = mpsc::channel();
    let probe = Arc::new(probe);
    let caller_cancelled = Arc::clone(&cancelled);
    let discovery_sender = event_sender.clone();
    thread::scope(|scope| {
        let discovery_handle = match thread::Builder::new()
            .name("narjar-peerix-lan-discover".into())
            .spawn_scoped(scope, move || {
                let mut emit = |peer: SocketAddr| {
                    if caller_cancelled.load(Ordering::Acquire) {
                        return false;
                    }
                    discovery_sender.send(LanEvent::Peer(peer)).is_ok()
                };
                let outcome = discover(&caller_cancelled, &mut emit);
                let _ = discovery_sender.send(LanEvent::DiscoveryDone(outcome));
            }) {
            Ok(handle) => handle,
            Err(error) => {
                return Err(format!("cannot start peerix LAN discovery thread: {error}"));
            }
        };
        loop {
            while active < MAX_PARALLEL_ENDPOINT_PROBES {
                let Some(peer) = pending_peers.pop_front() else {
                    break;
                };
                let hash = *hash;
                let sender = event_sender.clone();
                let cancelled = Arc::clone(&cancelled);
                let probe = Arc::clone(&probe);
                let pool =
                    LAN_PROBES.get_or_init(|| FairAdmission::new(MAX_PARALLEL_ENDPOINT_PROBES));
                active += 1;
                thread::spawn(move || {
                    if cancelled.load(Ordering::Acquire) {
                        return;
                    }
                    let Some(_permit) = pool.acquire_until_cancellable(deadline, &cancelled) else {
                        let _ = sender.send(LanEvent::Probe(Err(
                            "peerix LAN probe admission deadline expired".into(),
                        )));
                        return;
                    };
                    if cancelled.load(Ordering::Acquire) {
                        return;
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let result = if remaining.is_zero() {
                        Err("peerix LAN probe deadline expired".into())
                    } else {
                        probe(peer, &hash, remaining)
                    };
                    let _ = sender.send(LanEvent::Probe(result));
                });
            }
            if active == 0 && pending_peers.is_empty() && discovery_done {
                break;
            }
            if cancelled.load(Ordering::Acquire) {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                deadline_expired = true;
                probe_timed_out |= active > 0;
                break;
            }
            match event_receiver.recv_timeout(remaining.min(Duration::from_millis(25))) {
                Ok(LanEvent::Peer(peer)) => {
                    if seen_peers.len() < LAN_MAX_PEERS && seen_peers.insert(peer) {
                        pending_peers.push_back(peer);
                    }
                }
                Ok(LanEvent::DiscoveryDone(outcome)) => {
                    discovery_done = true;
                    if let Err(error) = outcome {
                        last_error = Some(error);
                    }
                    if !cancelled.load(Ordering::Acquire) && Instant::now() >= deadline {
                        deadline_expired = true;
                    }
                }
                Ok(LanEvent::Probe(Ok(Some(hit)))) => {
                    active -= 1;
                    if !cancelled.load(Ordering::Acquire) && Instant::now() >= deadline {
                        deadline_expired = true;
                        probe_timed_out = true;
                    }
                    emitted_hit = true;
                    if !on_hit(hit) {
                        cancelled.store(true, Ordering::Release);
                        break;
                    }
                }
                Ok(LanEvent::Probe(Ok(None))) => {
                    active -= 1;
                    if !cancelled.load(Ordering::Acquire) && Instant::now() >= deadline {
                        deadline_expired = true;
                        probe_timed_out = true;
                    }
                }
                Ok(LanEvent::Probe(Err(error))) => {
                    active -= 1;
                    if !cancelled.load(Ordering::Acquire) && Instant::now() >= deadline {
                        deadline_expired = true;
                        probe_timed_out = true;
                    }
                    last_error = Some(error);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        drop(event_receiver);
        if !discovery_done || deadline_expired {
            cancelled.store(true, Ordering::Release);
        }
        if discovery_handle.join().is_err() && last_error.is_none() {
            last_error = Some("peerix LAN discovery thread panicked".to_owned());
        }
        if deadline_expired {
            let message = if probe_timed_out {
                "peerix LAN probe deadline expired"
            } else {
                "peerix LAN discovery deadline expired"
            };
            Err(message.to_owned())
        } else if emitted_hit {
            Ok(())
        } else {
            match last_error {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }
    })
}

#[cfg(test)]
fn discover_lan_peers_on(
    hash: &StoreHash,
    timeout: Duration,
    target: SocketAddr,
    cancelled: &AtomicBool,
) -> Result<Vec<SocketAddr>, String> {
    discover_lan_peers_on_observed(hash, timeout, target, cancelled, || {})
}

#[cfg(test)]
fn discover_lan_peers_on_observed(
    hash: &StoreHash,
    timeout: Duration,
    target: SocketAddr,
    cancelled: &AtomicBool,
    on_receive_loop: impl FnOnce(),
) -> Result<Vec<SocketAddr>, String> {
    discover_lan_peers_on_deadline(
        hash,
        Instant::now() + timeout,
        target,
        cancelled,
        on_receive_loop,
    )
}

#[cfg(test)]
fn discover_lan_peers_on_deadline(
    hash: &StoreHash,
    deadline: Instant,
    target: SocketAddr,
    cancelled: &AtomicBool,
    on_receive_loop: impl FnOnce(),
) -> Result<Vec<SocketAddr>, String> {
    let mut peers = Vec::new();
    discover_lan_peers_stream_on_deadline(
        hash,
        deadline,
        target,
        cancelled,
        on_receive_loop,
        |peer| {
            peers.push(peer);
            true
        },
    )?;
    Ok(peers)
}

fn discover_lan_peers_stream_on_deadline(
    hash: &StoreHash,
    deadline: Instant,
    target: SocketAddr,
    cancelled: &AtomicBool,
    on_receive_loop: impl FnOnce(),
    mut on_peer: impl FnMut(SocketAddr) -> bool,
) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) || deadline <= Instant::now() {
        return Ok(());
    }
    let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
        .map_err(|error| format!("cannot open peerix LAN discovery socket: {error}"))?;
    socket
        .set_broadcast(true)
        .map_err(|error| format!("cannot enable peerix LAN broadcast: {error}"))?;
    let request_id = NEXT_LAN_REQUEST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut request = Vec::with_capacity(LAN_PACKET_HEADER + 32);
    request.push(0);
    request.extend_from_slice(&request_id.to_be_bytes());
    request.extend_from_slice(hash.as_str().as_bytes());
    socket
        .send_to(&request, target)
        .map_err(|error| format!("cannot send peerix LAN discovery request: {error}"))?;

    on_receive_loop();
    let mut peers = BTreeSet::new();
    let mut response = [0; LAN_PACKET_HEADER + 2];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if cancelled.load(Ordering::Acquire) || remaining.is_zero() || peers.len() >= LAN_MAX_PEERS
        {
            break;
        }
        socket
            .set_read_timeout(Some(remaining.min(Duration::from_millis(25))))
            .map_err(|error| format!("cannot set peerix LAN timeout: {error}"))?;
        match socket.recv_from(&mut response) {
            Ok((length, source))
                if (length == LAN_PACKET_HEADER || length == LAN_PACKET_HEADER + 2)
                    && response[0] == 1
                    && response[1..LAN_PACKET_HEADER] == request_id.to_be_bytes()
                    && (crate::store_mesh::is_mesh_addr(source.ip())
                        || (cfg!(test) && source.ip().is_loopback())) =>
            {
                let port = if length == LAN_PACKET_HEADER + 2 {
                    u16::from_be_bytes([
                        response[LAN_PACKET_HEADER],
                        response[LAN_PACKET_HEADER + 1],
                    ])
                } else {
                    LAN_DISCOVERY_PORT
                };
                if port != 0 {
                    let peer = SocketAddr::new(source.ip(), port);
                    if peers.insert(peer) && !on_peer(peer) {
                        break;
                    }
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("peerix LAN receive failed: {error}")),
        }
    }
    Ok(())
}

fn lan_peer_hit(
    peer: SocketAddr,
    hash: &StoreHash,
    timeout: Duration,
) -> Result<Option<PeerProviderHit>, String> {
    let origin: HttpUrl = format!("http://{peer}")
        .parse()
        .map_err(|error| format!("invalid peerix LAN address: {error}"))?;
    let info_url = origin.endpoint(&[&format!("{}.narinfo", hash.as_str())]);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build()
        .into();
    let mut response = agent
        .get(info_url.as_str())
        .call()
        .map_err(|error| error.to_string())?;
    if response.status() == 404 {
        return Ok(None);
    }
    if response.status() != 200 {
        return Err(format!(
            "peerix LAN peer returned HTTP {}",
            response.status()
        ));
    }
    let narinfo = response
        .body_mut()
        .with_config()
        .limit(crate::cache::narinfo::MAX_NARINFO_BYTES)
        .read_to_vec()
        .map_err(|error| error.to_string())?;
    let Ok((claims, representation, resource)) =
        NarInfoClaims::parse_external_transport(hash, &narinfo)
    else {
        return Ok(None);
    };
    let identity = claims.identity();
    if representation != NarRepresentation::Raw(identity) {
        return Ok(None);
    }
    let url = origin
        .resolve_trusted_cache_resource(&resource)
        .map_err(|error| error.to_string())?;
    Ok(Some(PeerProviderHit {
        narinfo,
        fetcher: Arc::new(Fetcher::Http {
            url: url.as_str().to_owned(),
            size: identity.size().get(),
        }),
    }))
}

async fn fetch_http_nar(
    url: String,
    expected_size: u64,
    output: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    timeout: Duration,
) -> Result<(), String> {
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(4);
    let transfer = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(timeout))
            .build()
            .into();
        let mut response = agent.get(&url).call().map_err(|error| error.to_string())?;
        if response.status() != 200 {
            return Err(format!(
                "peerix LAN NAR returned HTTP {}",
                response.status()
            ));
        }
        let mut reader = response.body_mut().as_reader();
        let mut received = 0_u64;
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            let count = reader
                .read(&mut buffer)
                .map_err(|error| error.to_string())?;
            if count == 0 {
                break;
            }
            received = received.saturating_add(count as u64);
            if received > expected_size {
                return Err("peerix LAN NAR exceeded its declared size".to_owned());
            }
            sender
                .blocking_send(Ok(buffer[..count].to_vec()))
                .map_err(|_| "peerix LAN NAR receiver closed".to_owned())?;
        }
        if received != expected_size {
            return Err("peerix LAN NAR ended before its declared size".to_owned());
        }
        Ok(())
    });
    while let Some(chunk) = receiver.recv().await {
        output
            .write_all(&chunk?)
            .await
            .map_err(|error| error.to_string())?;
    }
    transfer
        .await
        .map_err(|error| format!("peerix LAN transfer task failed: {error}"))?
}

#[cfg(test)]
fn tracker_peers(
    trackers: &[HttpUrl],
    hash: &str,
    timeout: Duration,
) -> Result<Vec<EndpointAddr>, String> {
    let mut by_id = std::collections::BTreeMap::new();
    tracker_peers_stream(
        trackers,
        hash,
        timeout,
        Arc::new(AtomicBool::new(false)),
        |peers| {
            by_id.extend(peers.into_iter().map(|addr| (addr.id.to_string(), addr)));
            true
        },
    )?;
    Ok(by_id.into_values().collect())
}

#[cfg(test)]
fn tracker_peers_stream(
    trackers: &[HttpUrl],
    hash: &str,
    timeout: Duration,
    cancelled: Arc<AtomicBool>,
    on_peers: impl FnMut(Vec<EndpointAddr>) -> bool,
) -> Result<(), String> {
    tracker_peers_stream_until(
        trackers,
        hash,
        Instant::now() + timeout,
        cancelled,
        on_peers,
    )
}

fn tracker_peers_stream_until(
    trackers: &[HttpUrl],
    hash: &str,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    mut on_peers: impl FnMut(Vec<EndpointAddr>) -> bool,
) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) || deadline <= Instant::now() {
        return Ok(());
    }
    let mut last_error = None;
    let mut succeeded = false;
    let (sender, receiver) = mpsc::channel();
    let mut next = 0;
    let mut active = 0;
    while next < trackers.len() && active < MAX_PARALLEL_ENDPOINT_PROBES {
        if spawn_tracker_probe(
            &trackers[next],
            hash,
            deadline,
            sender.clone(),
            Arc::clone(&cancelled),
        ) {
            active += 1;
        }
        next += 1;
    }
    while active > 0 {
        if cancelled.load(Ordering::Acquire) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match receiver.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(Ok(peers)) => {
                succeeded = true;
                if !on_peers(peers) {
                    cancelled.store(true, Ordering::Release);
                    return Ok(());
                }
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        active -= 1;
        if next < trackers.len() {
            if spawn_tracker_probe(
                &trackers[next],
                hash,
                deadline,
                sender.clone(),
                Arc::clone(&cancelled),
            ) {
                active += 1;
            }
            next += 1;
        }
    }
    if !succeeded && let Some(error) = last_error {
        return Err(error);
    }
    Ok(())
}

fn spawn_tracker_probe(
    tracker: &HttpUrl,
    hash: &str,
    deadline: Instant,
    sender: mpsc::Sender<Result<Vec<EndpointAddr>, String>>,
    cancelled: Arc<AtomicBool>,
) -> bool {
    let pool = TRACKER_PROBES.get_or_init(|| FairAdmission::new(MAX_PARALLEL_ENDPOINT_PROBES));
    let tracker = tracker.clone();
    let hash = hash.to_owned();
    thread::spawn(move || {
        if cancelled.load(Ordering::Acquire) {
            return;
        }
        let Some(_permit) = pool.acquire_until_cancellable(deadline, &cancelled) else {
            let _ = sender.send(Err("peerix tracker admission deadline expired".to_owned()));
            return;
        };
        if cancelled.load(Ordering::Acquire) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = sender.send(Err("peerix tracker deadline expired".to_owned()));
            return;
        }
        let result = tracker_peers_one(&tracker, &hash, remaining);
        let _ = sender.send(result);
    });
    true
}

fn tracker_peers_one(
    tracker: &HttpUrl,
    hash: &str,
    timeout: Duration,
) -> Result<Vec<EndpointAddr>, String> {
    let deadline = Instant::now() + timeout;
    let mut by_id = std::collections::BTreeMap::<String, EndpointAddr>::new();
    let find = tracker.endpoint(&["find", hash]);
    let peers = get_json(find.as_str(), timeout)?;
    let Some(providers) = peers.get("providers").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if providers.len() > MAX_TRACKER_PEERS {
        return Err("peerix tracker returned too many providers".to_owned());
    }
    let wanted: BTreeSet<&str> = providers
        .iter()
        .filter_map(|peer| peer.get("peer_id").and_then(Value::as_str))
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let iroh = tracker.endpoint(&["iroh", "peers"]);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("peerix tracker deadline expired".to_owned());
    }
    let list = get_json(iroh.as_str(), remaining)?;
    let Some(rows) = list.get("peers").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if rows.len() > MAX_TRACKER_PEERS {
        return Err("peerix tracker returned too many peers".to_owned());
    }
    for row in rows {
        let Some(peer_id) = row.get("peer_id").and_then(Value::as_str) else {
            continue;
        };
        if !wanted.contains(peer_id) {
            continue;
        }
        let Some(addr) = parse_endpoint_addr(row) else {
            continue;
        };
        by_id.insert(addr.id.to_string(), addr);
    }
    Ok(by_id.into_values().collect())
}

fn parse_endpoint_addr(value: &Value) -> Option<EndpointAddr> {
    let id = EndpointId::from_str(value.get("node_id")?.as_str()?).ok()?;
    let mut addr = EndpointAddr::new(id);
    if let Some(relay) = value.get("relay_url").and_then(Value::as_str)
        && let Ok(relay) = RelayUrl::from_str(relay)
    {
        addr = addr.with_relay_url(relay);
    }
    if let Some(direct) = value.get("direct_addrs").and_then(Value::as_array) {
        for socket in direct
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|s| s.parse::<SocketAddr>().ok())
        {
            addr = addr.with_ip_addr(socket);
        }
    }
    (!addr.is_empty()).then_some(addr)
}

fn get_json(url: &str, timeout: Duration) -> Result<Value, String> {
    let bytes = crate::peerix_tracker::fetch_get(url, timeout)?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

fn register_endpoint(
    trackers: &[HttpUrl],
    node_id: &str,
    addr: &EndpointAddr,
    port: u16,
    hashes: &[String],
    timeout: Duration,
) {
    let relay_url = addr.relay_urls().next().map(ToString::to_string);
    let direct_addrs: Vec<String> = addr.ip_addrs().map(ToString::to_string).collect();
    for tracker in trackers {
        let url = tracker.endpoint(&["iroh", "announce"]);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(true)
            .timeout_global(Some(timeout))
            .build()
            .into();
        let body = serde_json::to_vec(&json!({
            "node_id": node_id,
            "peer_id": node_id,
            "relay_url": relay_url,
            "direct_addrs": direct_addrs,
        }))
        .expect("peerix announce body serializes");
        let announce = tracker.endpoint(&["announce"]);
        let batch = tracker.endpoint(&["packages", "batch"]);
        for (url, body) in [
            (announce.as_str(), json!({"peer_id": node_id, "port": port})),
            (
                url.as_str(),
                serde_json::from_slice(&body).expect("valid endpoint body"),
            ),
            (
                batch.as_str(),
                json!({"peer_id": node_id, "hashes": hashes}),
            ),
        ] {
            if let Err(_error) = agent
                .post(url)
                .header("Content-Type", "application/json")
                .send(serde_json::to_vec(&body).expect("peerix registration body serializes"))
            {
                eprintln!("narjar: peerix tracker registration failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{narinfo::NarInfoMetadata, object::NarHash};
    use serde_json::json;
    use sha2::Digest;

    fn test_hit() -> PeerProviderHit {
        PeerProviderHit {
            narinfo: Vec::new(),
            fetcher: Arc::new(Fetcher::Http {
                url: "http://127.0.0.1/".to_owned(),
                size: 0,
            }),
        }
    }

    #[test]
    fn unavailable_tracker_does_not_hide_later_tracker() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).unwrap();
            let body = b"{\"providers\":[]}";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(body).unwrap();
        });
        let bad = "http://127.0.0.1:9".parse().unwrap();
        let good = format!("http://{address}").parse().unwrap();
        assert!(
            tracker_peers(
                &[bad, good],
                "00000000000000000000000000000000",
                Duration::from_secs(2)
            )
            .is_ok()
        );
        worker.join().unwrap();
    }

    #[test]
    fn stalled_tracker_does_not_block_a_later_tracker() {
        use std::io::{Read, Write};
        let slow = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_address = slow.local_addr().unwrap();
        let slow_worker = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = slow.accept() {
                let mut request = [0; 2048];
                let _ = stream.read(&mut request);
                std::thread::sleep(Duration::from_millis(300));
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"providers\":[]}",
                );
            }
        });
        let fast = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_address = fast.local_addr().unwrap();
        let fast_worker = std::thread::spawn(move || {
            let id = "0c7c7b9f1f98f89e7cce1095efbb4d3868f3ff01145c4bfb52a90f5c7d0b3410";
            for (index, body) in [
                format!("{{\"providers\":[{{\"peer_id\":\"{id}\"}}]}}"),
                format!(
                    "{{\"peers\":[{{\"peer_id\":\"{id}\",\"node_id\":\"{id}\",\"direct_addrs\":[\"100.64.0.7:9722\"]}}]}}"
                ),
            ]
            .iter()
            .enumerate()
            {
                let (mut stream, _) = fast.accept().unwrap();
                let mut request = [0; 2048];
                let _ = stream.read(&mut request);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
                if index == 1 {
                    break;
                }
            }
        });

        let slow: HttpUrl = format!("http://{slow_address}").parse().unwrap();
        let fast: HttpUrl = format!("http://{fast_address}").parse().unwrap();
        let peers = tracker_peers(&[slow, fast], "hash", Duration::from_millis(200)).unwrap();
        assert_eq!(peers.len(), 1);
        slow_worker.join().unwrap();
        fast_worker.join().unwrap();
    }

    #[test]
    fn stale_tracker_does_not_suppress_later_healthy_tracker_stream() {
        use std::io::{Read, Write};
        const ID: &str = "0c7c7b9f1f98f89e7cce1095efbb4d3868f3ff01145c4bfb52a90f5c7d0b3410";
        fn tracker_server(
            id: &'static str,
            has_endpoint: bool,
            response_delay: Duration,
        ) -> (HttpUrl, thread::JoinHandle<()>) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let worker = thread::spawn(move || {
                for (index, body) in [
                    format!("{{\"providers\":[{{\"peer_id\":\"{id}\"}}]}}"),
                    if has_endpoint {
                        format!("{{\"peers\":[{{\"peer_id\":\"{id}\",\"node_id\":\"{id}\",\"direct_addrs\":[\"100.64.0.7:9722\"]}}]}}")
                    } else {
                        "{\"peers\":[]}".to_owned()
                    },
                ]
                .into_iter()
                .enumerate()
                {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = [0; 2048];
                    let _ = stream.read(&mut request);
                    if index == 0 {
                        thread::sleep(response_delay);
                    }
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
                }
            });
            (format!("http://{address}").parse().unwrap(), worker)
        }
        let (stale, stale_worker) = tracker_server(ID, false, Duration::ZERO);
        let (healthy, healthy_worker) = tracker_server(ID, true, Duration::from_millis(75));
        let (sender, receiver) = mpsc::channel();
        let discovery = thread::spawn(move || {
            tracker_peers_stream(
                &[stale, healthy],
                "hash",
                Duration::from_millis(500),
                Arc::new(AtomicBool::new(false)),
                |peers| {
                    sender.send(peers).unwrap();
                    true
                },
            )
            .unwrap();
        });
        let first = receiver.recv_timeout(Duration::from_millis(250)).unwrap();
        let second = receiver.recv_timeout(Duration::from_millis(250)).unwrap();
        assert!(first.is_empty(), "the stale tracker response is observed");
        assert_eq!(second.len(), 1, "the later healthy tracker is streamed");
        discovery.join().unwrap();
        stale_worker.join().unwrap();
        healthy_worker.join().unwrap();
    }

    #[test]
    fn saturated_admission_is_fifo_and_deadline_bounded() {
        let admission = Arc::new(FairAdmission::new(1));
        let holder = admission
            .acquire_until(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let (done_sender, done_receiver) = mpsc::channel();
        let first_admission = Arc::clone(&admission);
        let first_done = done_sender.clone();
        let first = thread::spawn(move || {
            let _permit = first_admission
                .acquire_until(Instant::now() + Duration::from_secs(1))
                .unwrap();
            first_done.send(1).unwrap();
        });
        while admission.state.lock().unwrap().queue.len() != 1 {
            thread::yield_now();
        }
        let second_admission = Arc::clone(&admission);
        let second = thread::spawn(move || {
            let _permit = second_admission
                .acquire_until(Instant::now() + Duration::from_secs(1))
                .unwrap();
            done_sender.send(2).unwrap();
        });
        while admission.state.lock().unwrap().queue.len() != 2 {
            thread::yield_now();
        }
        drop(holder);
        assert_eq!(
            done_receiver.recv_timeout(Duration::from_secs(1)).unwrap(),
            1
        );
        assert_eq!(
            done_receiver.recv_timeout(Duration::from_secs(1)).unwrap(),
            2
        );
        first.join().unwrap();
        second.join().unwrap();

        let _held = admission
            .acquire_until(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let started = Instant::now();
        assert!(
            admission
                .acquire_until(started + Duration::from_millis(25))
                .is_none()
        );
        assert!(started.elapsed() < Duration::from_millis(150));
    }

    #[test]
    fn cancelled_saturated_waiter_leaves_fifo_for_live_request() {
        let admission = Arc::new(FairAdmission::new(1));
        let holder = admission
            .acquire_until(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let waiting_pool = Arc::clone(&admission);
        let waiting_cancel = Arc::clone(&cancelled);
        let cancelled_waiter = thread::spawn(move || {
            waiting_pool
                .acquire_until_cancellable(Instant::now() + Duration::from_secs(1), &waiting_cancel)
                .is_none()
        });
        while admission.state.lock().unwrap().queue.len() != 1 {
            thread::yield_now();
        }
        cancelled.store(true, Ordering::Release);
        assert!(cancelled_waiter.join().unwrap());
        assert!(admission.state.lock().unwrap().queue.is_empty());

        let live_pool = Arc::clone(&admission);
        let live = thread::spawn(move || {
            live_pool
                .acquire_until(Instant::now() + Duration::from_secs(1))
                .is_some()
        });
        drop(holder);
        assert!(live.join().unwrap());
    }

    #[test]
    fn blocking_discovery_admission_respects_its_absolute_deadline() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(25);
        let started = Instant::now();
        let permit = runtime.block_on(blocking_discovery_permit_from(
            Arc::new(tokio::sync::Semaphore::new(0)),
            deadline,
        ));

        assert!(permit.is_err());
        assert!(started.elapsed() >= Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[test]
    fn blocked_candidate_send_respects_deadline_and_releases_reservation() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        assert!(sender.try_send(PeerProviderCandidate::Failure).is_ok());
        let reserved = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cancelled = Arc::new(AtomicBool::new(false));
        let timed_out = Arc::new(AtomicBool::new(false));
        let output = DiscoveryEmitter::new(
            sender,
            Arc::clone(&reserved),
            Arc::clone(&emitted),
            Arc::clone(&cancelled),
            Arc::clone(&timed_out),
            tokio::time::Instant::now() + Duration::from_millis(25),
        );
        let started = Instant::now();

        assert!(!runtime.block_on(output.emit(test_hit())));

        assert!(started.elapsed() >= Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_millis(250));
        assert_eq!(reserved.load(Ordering::Acquire), 0);
        assert_eq!(emitted.load(Ordering::Acquire), 0);
        assert!(cancelled.load(Ordering::Acquire));
        assert!(timed_out.load(Ordering::Acquire));
        assert!(output.finish().is_err());
        assert!(matches!(
            receiver.try_recv(),
            Ok(PeerProviderCandidate::Failure)
        ));
    }

    #[test]
    fn reserved_candidate_does_not_cancel_an_in_flight_final_send() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        assert!(sender.try_send(PeerProviderCandidate::Failure).is_ok());
        let reserved = Arc::new(std::sync::atomic::AtomicUsize::new(
            MAX_PEER_PROVIDER_CANDIDATES - 1,
        ));
        let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(
            MAX_PEER_PROVIDER_CANDIDATES - 1,
        ));
        let cancelled = Arc::new(AtomicBool::new(false));
        let output = DiscoveryEmitter::new(
            sender,
            Arc::clone(&reserved),
            Arc::clone(&emitted),
            Arc::clone(&cancelled),
            Arc::new(AtomicBool::new(false)),
            tokio::time::Instant::now() + Duration::from_secs(1),
        );

        runtime.block_on(async {
            let in_flight_output = output.clone();
            let in_flight = tokio::spawn(async move { in_flight_output.emit(test_hit()).await });
            while reserved.load(Ordering::Acquire) < MAX_PEER_PROVIDER_CANDIDATES {
                tokio::task::yield_now().await;
            }

            assert!(!output.emit(test_hit()).await);
            assert!(!cancelled.load(Ordering::Acquire));
            assert_eq!(
                emitted.load(Ordering::Acquire),
                MAX_PEER_PROVIDER_CANDIDATES - 1
            );
            assert!(matches!(
                receiver.recv().await,
                Some(PeerProviderCandidate::Failure)
            ));
            assert!(in_flight.await.unwrap());
        });

        assert_eq!(
            reserved.load(Ordering::Acquire),
            MAX_PEER_PROVIDER_CANDIDATES
        );
        assert_eq!(
            emitted.load(Ordering::Acquire),
            MAX_PEER_PROVIDER_CANDIDATES
        );
        assert!(cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn timeout_remains_an_error_after_a_candidate_was_delivered() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let output = DiscoveryEmitter::new(
            sender,
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::clone(&emitted),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            tokio::time::Instant::now() + Duration::from_secs(1),
        );

        assert!(runtime.block_on(output.emit(test_hit())));
        assert_eq!(emitted.load(Ordering::Acquire), 1);
        output.mark_timed_out();

        assert!(output.finish().is_err());
    }

    #[test]
    fn blocked_failure_send_respects_deadline() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        assert!(sender.try_send(PeerProviderCandidate::Failure).is_ok());
        let timed_out = Arc::new(AtomicBool::new(false));
        let output = DiscoveryEmitter::new(
            sender,
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&timed_out),
            tokio::time::Instant::now() + Duration::from_millis(25),
        );
        let started = Instant::now();

        assert!(!runtime.block_on(output.send_failure()));

        assert!(started.elapsed() >= Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_millis(250));
        assert!(timed_out.load(Ordering::Acquire));
        assert!(output.finish().is_err());
    }

    #[test]
    fn peerix_endpoint_deadline_without_candidates_is_an_error() {
        let state = tempfile::tempdir().unwrap();
        let endpoint = Arc::new(
            PeerEndpoint::start_local(
                &crate::peerix_endpoint::EndpointSettings {
                    state_dir: state.path().to_path_buf(),
                    stall_timeout: Duration::from_secs(2),
                    lan_discovery: false,
                },
                None,
            )
            .unwrap(),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let output = DiscoveryEmitter::new(
            sender,
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            tokio::time::Instant::now() + Duration::from_millis(25),
        );
        let peer_cancelled = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now();

        runtime.block_on(async {
            let (_batch_sender, batch_receiver) = tokio::sync::mpsc::channel(1);
            emit_peerix_endpoint_hits(
                endpoint,
                batch_receiver,
                "hash".to_owned(),
                output.clone(),
                Arc::clone(&peer_cancelled),
            )
            .await;
        });

        assert!(deadline.elapsed() >= Duration::from_millis(20));
        assert!(deadline.elapsed() < Duration::from_millis(250));
        assert!(peer_cancelled.load(Ordering::Acquire));
        assert!(output.timed_out.load(Ordering::Acquire));
        assert!(output.finish().is_err());
    }

    #[test]
    fn dropping_provider_discovery_releases_lan_worker_permit() {
        let state = tempfile::tempdir().unwrap();
        let endpoint = Arc::new(
            PeerEndpoint::start_local(
                &crate::peerix_endpoint::EndpointSettings {
                    state_dir: state.path().to_path_buf(),
                    stall_timeout: Duration::from_secs(2),
                    lan_discovery: false,
                },
                None,
            )
            .unwrap(),
        );
        let pool = Arc::new(tokio::sync::Semaphore::new(1));
        let lan_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (entered, wait_entered) = mpsc::channel();
        let provider = Arc::new(Provider {
            endpoint,
            trackers: Vec::new(),
            endpoint_ids: Vec::new(),
            timeout: Duration::from_secs(4),
            lan: true,
            _registration: None,
            discovery_test_hooks: Some(Arc::new(DiscoveryTestHooks {
                lan_pool: Arc::clone(&pool),
                lan_entered: entered,
                lan_target: lan_socket.local_addr().unwrap(),
            })),
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let (sender, _receiver) = tokio::sync::mpsc::channel(1);
            let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
            let discovery = tokio::spawn(async move { provider.discover(&hash, sender).await });
            tokio::task::spawn_blocking(move || wait_entered.recv_timeout(Duration::from_secs(2)))
                .await
                .unwrap()
                .expect("LAN receive loop starts");
            assert_eq!(pool.available_permits(), 0);
            discovery.abort();
            let _ = discovery.await;
            let permit =
                tokio::time::timeout(Duration::from_secs(1), Arc::clone(&pool).acquire_owned())
                    .await
                    .expect("cancelled worker releases permit")
                    .unwrap();
            assert_eq!(pool.available_permits(), 0);
            drop(permit);
        });
    }

    #[test]
    fn dropping_discovery_cancellation_guard_signals_waiters() {
        let cancelled = Arc::new(AtomicBool::new(false));
        {
            let _guard = DiscoveryCancellationGuard(Arc::clone(&cancelled));
            assert!(!cancelled.load(Ordering::Acquire));
        }
        assert!(cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn peerix_endpoint_batches_deduplicate_and_cap_attempts() {
        const ID: &str = "0c7c7b9f1f98f89e7cce1095efbb4d3868f3ff01145c4bfb52a90f5c7d0b3410";
        let first = EndpointAddr::new(EndpointId::from_str(ID).unwrap())
            .with_ip_addr(SocketAddr::from(([100, 64, 0, 1], 9722)));
        let mut batch = vec![first.clone(), first.clone()];
        batch.extend((2..=(MAX_PEERIX_ENDPOINT_ATTEMPTS + 1)).map(|index| {
            EndpointAddr::new(EndpointId::from_str(ID).unwrap())
                .with_ip_addr(SocketAddr::from(([100, 64, 0, index as u8], 9722)))
        }));
        let mut seen = BTreeSet::new();
        let mut pending = VecDeque::new();

        enqueue_peerix_endpoints(batch, &mut seen, &mut pending);

        assert_eq!(seen.len(), MAX_PEERIX_ENDPOINT_ATTEMPTS);
        assert_eq!(pending.len(), MAX_PEERIX_ENDPOINT_ATTEMPTS);
        assert_eq!(pending.iter().filter(|addr| *addr == &first).count(), 1);
    }

    #[test]
    fn peerix_candidate_reservation_stops_at_shared_limit() {
        let reserved = std::sync::atomic::AtomicUsize::new(MAX_PEER_PROVIDER_CANDIDATES - 1);

        assert!(reserve_discovery_candidate(&reserved));
        assert!(!reserve_discovery_candidate(&reserved));
        assert_eq!(
            reserved.load(Ordering::Acquire),
            MAX_PEER_PROVIDER_CANDIDATES
        );
    }

    #[test]
    fn empty_provider_batch_finishes_after_stream_closes() {
        let state = tempfile::tempdir().unwrap();
        let endpoint = Arc::new(
            PeerEndpoint::start_local(
                &crate::peerix_endpoint::EndpointSettings {
                    state_dir: state.path().to_path_buf(),
                    stall_timeout: Duration::from_secs(1),
                    lan_discovery: false,
                },
                None,
            )
            .unwrap(),
        );
        let provider = Provider {
            endpoint,
            trackers: Vec::new(),
            endpoint_ids: Vec::new(),
            timeout: Duration::from_secs(1),
            lan: false,
            _registration: None,
            discovery_test_hooks: None,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();

        assert!(
            runtime
                .block_on(provider.lookup_candidates(&hash))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn peerix_batch_consumer_returns_queued_hits_after_discovery_error() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        let discovery: PeerProviderFuture<'static, ()> = Box::pin(async move {
            if sender
                .send(PeerProviderCandidate::Hit(test_hit()))
                .await
                .is_err()
            {
                return Ok(());
            }
            Err("scripted discovery failure".to_owned())
        });

        let hits = runtime
            .block_on(collect_peerix_candidates(discovery, receiver))
            .unwrap();

        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn peerix_batch_consumer_observes_error_after_receiver_closes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let discovery: PeerProviderFuture<'static, ()> = Box::pin(async move {
            drop(sender);
            tokio::task::yield_now().await;
            Err("scripted discovery failure".to_owned())
        });

        assert!(
            runtime
                .block_on(collect_peerix_candidates(discovery, receiver))
                .is_err()
        );
    }

    #[test]
    fn registration_announces_endpoint_and_offered_hashes() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut bytes = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&bytes[..end]);
                        let length = header
                            .lines()
                            .find_map(|line| {
                                line.split_once(':')
                                    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                            })
                            .unwrap();
                        if bytes.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8(bytes).unwrap());
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .unwrap();
            }
            requests
        });
        let tracker: HttpUrl = format!("http://{address}/peerix").parse().unwrap();
        let id = EndpointId::from_str(
            "0c7c7b9f1f98f89e7cce1095efbb4d3868f3ff01145c4bfb52a90f5c7d0b3410",
        )
        .unwrap();
        register_endpoint(
            &[tracker],
            &id.to_string(),
            &EndpointAddr::new(id),
            5102,
            &["0123456789abcdfghijklmnpqrsvwxyz".into()],
            Duration::from_secs(3),
        );
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("POST /peerix/announce "));
        assert!(requests[1].starts_with("POST /peerix/iroh/announce "));
        assert!(requests[2].starts_with("POST /peerix/packages/batch "));
        assert!(requests[2].contains("0123456789abcdfghijklmnpqrsvwxyz"));
    }

    #[test]
    fn tracker_endpoint_rows_preserve_relay_and_direct_addresses() {
        let row = json!({
            "node_id": "0c7c7b9f1f98f89e7cce1095efbb4d3868f3ff01145c4bfb52a90f5c7d0b3410",
            "relay_url": "https://relay.example.test/",
            "direct_addrs": ["192.0.2.4:3389", "bad"]
        });
        let address = parse_endpoint_addr(&row).expect("valid tracker peer");
        assert_eq!(address.ip_addrs().count(), 1);
        assert_eq!(address.relay_urls().count(), 1);
    }

    #[test]
    fn empty_tracker_list_returns_without_network_traffic() {
        assert!(
            tracker_peers(
                &[],
                "0123456789abcdfghijklmnpqrsvwxyz",
                Duration::from_secs(1),
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn lan_discovery_matches_request_id_and_returns_peer_http_port() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = server.local_addr().unwrap();
        let responder = std::thread::spawn(move || {
            let mut request = [0; 64];
            let (length, client) = server.recv_from(&mut request).unwrap();
            assert_eq!(request[0], 0);
            assert_eq!(
                &request[LAN_PACKET_HEADER..length],
                b"0123456789abcdfghijklmnpqrsvwxyz"
            );
            let mut response = [0; LAN_PACKET_HEADER + 2];
            response[0] = 1;
            response[1..LAN_PACKET_HEADER].copy_from_slice(&request[1..LAN_PACKET_HEADER]);
            response[LAN_PACKET_HEADER..].copy_from_slice(&LAN_DISCOVERY_PORT.to_be_bytes());
            server.send_to(&response, client).unwrap();
        });
        let peers = discover_lan_peers_on(
            &StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap(),
            Duration::from_millis(200),
            target,
            &AtomicBool::new(false),
        )
        .unwrap();
        responder.join().unwrap();
        assert_eq!(
            peers,
            [SocketAddr::from(([127, 0, 0, 1], LAN_DISCOVERY_PORT))]
        );
    }

    #[test]
    fn cancelled_lan_broadcast_releases_its_receive_window_promptly() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = udp.local_addr().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (entered_sender, entered_receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            discover_lan_peers_on_observed(
                &StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap(),
                Duration::from_secs(2),
                target,
                &worker_cancelled,
                || entered_sender.send(()).unwrap(),
            )
        });
        entered_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("LAN worker entered its receive loop");
        cancelled.store(true, Ordering::Release);
        let started = Instant::now();
        let peers = worker.join().unwrap().unwrap();
        assert!(peers.is_empty());
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[test]
    fn lan_discovery_hit_fetches_narinfo_from_advertised_http_port() {
        use std::io::{Read, Write};
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let nar = b"lan peer nar";
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(nar).into()),
            (nar.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-lan", hash.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let expected_narinfo = narinfo.clone();

        let http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http.local_addr().unwrap().port();
        let http_worker = std::thread::spawn(move || {
            let (mut stream, _) = http.accept().unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                narinfo.len()
            )
            .unwrap();
            stream.write_all(&narinfo).unwrap();
        });

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = udp.local_addr().unwrap();
        let responder = std::thread::spawn(move || {
            let mut request = [0; 64];
            let (length, source) = udp.recv_from(&mut request).unwrap();
            assert!(length >= LAN_PACKET_HEADER);
            let mut response = vec![1];
            response.extend_from_slice(&request[1..LAN_PACKET_HEADER]);
            response.extend_from_slice(&http_port.to_be_bytes());
            udp.send_to(&response, source).unwrap();
        });

        let peers = discover_lan_peers_on(
            &hash,
            Duration::from_millis(500),
            target,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(peers.len(), 1);
        let hit = lan_peer_hit(peers[0], &hash, Duration::from_secs(1))
            .unwrap()
            .expect("LAN peer hit");
        assert_eq!(hit.narinfo, expected_narinfo);
        responder.join().unwrap();
        http_worker.join().unwrap();
    }

    #[test]
    fn stalled_lan_candidate_does_not_hide_healthy_candidate_before_deadline() {
        use std::io::{Read, Write};
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let nar = b"lan peer nar";
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(nar).into()),
            (nar.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-lan", hash.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();

        let stalled = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled_port = stalled.local_addr().unwrap().port();
        let stalled_worker = thread::spawn(move || {
            if let Ok((mut stream, _)) = stalled.accept() {
                let mut request = [0; 2048];
                let _ = stream.read(&mut request);
                thread::sleep(Duration::from_millis(450));
            }
        });
        let healthy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let healthy_port = healthy.local_addr().unwrap().port();
        let expected_narinfo = narinfo.clone();
        let healthy_worker = thread::spawn(move || {
            let (mut stream, _) = healthy.accept().unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                narinfo.len()
            )
            .unwrap();
            stream.write_all(&narinfo).unwrap();
        });

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = udp.local_addr().unwrap();
        let responder = thread::spawn(move || {
            let mut request = [0; 64];
            let (length, source) = udp.recv_from(&mut request).unwrap();
            assert!(length >= LAN_PACKET_HEADER);
            for port in [stalled_port, healthy_port] {
                let mut response = vec![1];
                response.extend_from_slice(&request[1..LAN_PACKET_HEADER]);
                response.extend_from_slice(&port.to_be_bytes());
                udp.send_to(&response, source).unwrap();
            }
        });
        let (sender, receiver) = mpsc::channel();
        let probe = thread::spawn(move || {
            lan_hits_stream_with(
                &hash,
                Duration::from_secs(1),
                move |cancelled, on_peer| {
                    discover_lan_peers_stream_on_deadline(
                        &hash,
                        Instant::now() + Duration::from_millis(350),
                        target,
                        cancelled,
                        || {},
                        on_peer,
                    )
                },
                Arc::new(AtomicBool::new(false)),
                |hit| sender.send(hit).is_ok(),
            )
        });
        let hit = receiver.recv_timeout(Duration::from_millis(600)).unwrap();
        assert_eq!(hit.narinfo, expected_narinfo);
        assert!(probe.join().unwrap().is_ok());
        responder.join().unwrap();
        stalled_worker.join().unwrap();
        healthy_worker.join().unwrap();
    }

    #[test]
    fn fast_lan_responder_streams_hit_before_discovery_window_expires() {
        use std::io::{Read, Write};
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let nar = b"fast lan peer nar";
        let identity = crate::cache::object::NarIdentity::new(
            NarHash::from_digest(sha2::Sha256::digest(nar).into()),
            (nar.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-fast-lan", hash.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let expected_narinfo = narinfo.clone();

        let http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http.local_addr().unwrap().port();
        let http_worker = thread::spawn(move || {
            let (mut stream, _) = http.accept().unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                narinfo.len()
            )
            .unwrap();
            stream.write_all(&narinfo).unwrap();
        });

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = udp.local_addr().unwrap();
        let responder = thread::spawn(move || {
            let mut request = [0; 64];
            let (length, source) = udp.recv_from(&mut request).unwrap();
            assert!(length >= LAN_PACKET_HEADER);
            let mut response = vec![1];
            response.extend_from_slice(&request[1..LAN_PACKET_HEADER]);
            response.extend_from_slice(&http_port.to_be_bytes());
            udp.send_to(&response, source).unwrap();
        });

        let started = Instant::now();
        let mut received = None;
        let result = lan_hits_stream_observed_until(
            &hash,
            started + Duration::from_secs(30),
            Arc::new(AtomicBool::new(false)),
            Some(target),
            || {},
            |hit| {
                received = Some(hit.narinfo);
                false
            },
        );
        let elapsed = started.elapsed();

        assert_eq!(result, Ok(()));
        assert_eq!(received.as_deref(), Some(expected_narinfo.as_slice()));
        assert!(
            elapsed < Duration::from_millis(250),
            "expected streamed LAN hit before receive window expired, took {elapsed:?}"
        );
        responder.join().unwrap();
        http_worker.join().unwrap();
    }

    #[test]
    fn lan_miss_completes_within_bounded_discovery_window() {
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = silent.local_addr().unwrap();
        let started = Instant::now();
        let mut hits = 0usize;

        let result = lan_hits_stream_observed_until(
            &hash,
            started + Duration::from_secs(30),
            Arc::new(AtomicBool::new(false)),
            Some(target),
            || {},
            |_hit| {
                hits += 1;
                true
            },
        );
        let elapsed = started.elapsed();

        assert_eq!(result, Ok(()));
        assert_eq!(hits, 0);
        assert!(
            elapsed < LAN_DISCOVERY_WINDOW + Duration::from_millis(500),
            "expected LAN miss to complete within bounded discovery window, took {elapsed:?}"
        );
    }

    #[test]
    fn lan_discovery_deadline_without_cancellation_is_reported_as_error() {
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let result = lan_hits_stream_until_with_probe(
            &hash,
            Instant::now() + Duration::from_millis(120),
            |cancelled, _emit| {
                let stop = Instant::now() + Duration::from_millis(300);
                while !cancelled.load(Ordering::Acquire) && Instant::now() < stop {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(())
            },
            Arc::new(AtomicBool::new(false)),
            |_peer, _, _| Ok(None),
            |_hit| true,
        );

        assert_eq!(
            result,
            Err("peerix LAN discovery deadline expired".to_owned())
        );
    }

    #[test]
    fn early_hit_with_probe_error_before_deadline_is_successful() {
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let fast_peer = SocketAddr::from(([127, 0, 0, 1], 9_701));
        let failed_peer = SocketAddr::from(([127, 0, 0, 1], 9_702));
        let (hit_sender, hit_receiver) = mpsc::channel();
        let result = lan_hits_stream_until_with_probe(
            &hash,
            Instant::now() + Duration::from_secs(1),
            move |_cancelled, emit| {
                assert!(emit(fast_peer));
                assert!(emit(failed_peer));
                Ok(())
            },
            Arc::new(AtomicBool::new(false)),
            move |peer, _, _| {
                if peer == fast_peer {
                    Ok(Some(test_hit()))
                } else {
                    Err("scripted LAN peer failure".to_owned())
                }
            },
            move |hit| hit_sender.send(hit).is_ok(),
        );

        assert!(
            hit_receiver
                .recv_timeout(Duration::from_millis(100))
                .is_ok()
        );
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn lan_deadline_with_active_probe_is_reported_after_an_early_hit() {
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let fast_peer = SocketAddr::from(([127, 0, 0, 1], 9_701));
        let slow_peer = SocketAddr::from(([127, 0, 0, 1], 9_702));
        let (hit_sender, hit_receiver) = mpsc::channel();
        let result = lan_hits_stream_until_with_probe(
            &hash,
            Instant::now() + Duration::from_millis(200),
            move |_cancelled, emit| {
                assert!(emit(fast_peer));
                assert!(emit(slow_peer));
                Ok(())
            },
            Arc::new(AtomicBool::new(false)),
            move |peer, _, _| {
                if peer == fast_peer {
                    Ok(Some(test_hit()))
                } else {
                    thread::sleep(Duration::from_millis(400));
                    Ok(None)
                }
            },
            move |hit| hit_sender.send(hit).is_ok(),
        );

        assert!(
            hit_receiver
                .recv_timeout(Duration::from_millis(100))
                .is_ok()
        );
        assert_eq!(result, Err("peerix LAN probe deadline expired".to_owned()));
    }

    #[test]
    fn closed_lan_hit_channel_does_not_hide_worker_error() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (hit_sender, hit_receiver) = tokio::sync::mpsc::channel(1);
        let (candidate_sender, mut candidate_receiver) = tokio::sync::mpsc::channel(1);
        let output = DiscoveryEmitter::new(
            candidate_sender,
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            tokio::time::Instant::now() + Duration::from_secs(1),
        );

        runtime.block_on(async {
            let discovery = tokio::spawn(async move {
                drop(hit_sender);
                tokio::task::yield_now().await;
                Err("scripted LAN deadline failure".to_owned())
            });
            forward_lan_discovery_hits(hit_receiver, discovery, output).await;
        });

        assert!(matches!(
            candidate_receiver.try_recv(),
            Ok(PeerProviderCandidate::Failure)
        ));
    }

    #[test]
    fn provider_streams_and_collects_hits_through_shared_discovery() {
        let hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let root = tempfile::tempdir().unwrap();
        let basename = format!("{}-package", hash.as_str());
        let store_path = root.path().join(&basename);
        std::fs::write(&store_path, b"peerix discovery integration").unwrap();
        let (digest, nar_size) = crate::push::hash_store_nar(&store_path).unwrap();
        let identity =
            crate::cache::object::NarIdentity::new(NarHash::from_digest(digest), nar_size.into());
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{basename}"),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let share = ShareIndex::new(crate::peer_share::PeerShareSettings {
            store_root: root.path().to_path_buf(),
            upstream: "https://cache.nixos.org".parse().unwrap(),
            publish_all: false,
            signing_key: None,
            state_dir: None,
            refresh_interval: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(1),
        });
        share.insert_offered_for_test(hash, narinfo);
        let remote_state = tempfile::tempdir().unwrap();
        let remote = Arc::new(
            PeerEndpoint::start_local(
                &crate::peerix_endpoint::EndpointSettings {
                    state_dir: remote_state.path().to_path_buf(),
                    stall_timeout: Duration::from_secs(2),
                    lan_discovery: false,
                },
                Some(Arc::new(share)),
            )
            .unwrap(),
        );
        let client_state = tempfile::tempdir().unwrap();
        let client = Arc::new(
            PeerEndpoint::start_local(
                &crate::peerix_endpoint::EndpointSettings {
                    state_dir: client_state.path().to_path_buf(),
                    stall_timeout: Duration::from_secs(2),
                    lan_discovery: false,
                },
                None,
            )
            .unwrap(),
        );
        let tracker_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tracker_address = tracker_listener.local_addr().unwrap();
        let peer_id = remote.id().to_string();
        let direct_addrs: Vec<_> = remote.addr().ip_addrs().map(ToString::to_string).collect();
        assert!(!direct_addrs.is_empty());
        let tracker_worker = thread::spawn(move || {
            use std::io::{Read, Write};
            for _lookup in 0..2 {
                for body in [
                    json!({"providers": [{"peer_id": peer_id.clone()}]}),
                    json!({"peers": [{"peer_id": peer_id.clone(), "node_id": peer_id.clone(), "direct_addrs": direct_addrs.clone()}]}),
                ] {
                    let (mut stream, _) = tracker_listener.accept().unwrap();
                    let mut request = [0; 2048];
                    let _ = stream.read(&mut request);
                    let body = serde_json::to_vec(&body).unwrap();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    stream.write_all(&body).unwrap();
                }
            }
        });
        let provider = Arc::new(Provider {
            endpoint: client,
            trackers: vec![format!("http://{tracker_address}").parse().unwrap()],
            endpoint_ids: Vec::new(),
            timeout: Duration::from_secs(2),
            lan: false,
            _registration: None,
            discovery_test_hooks: None,
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
            let discovery_provider = Arc::clone(&provider);
            let discovery_hash = hash;
            let discover =
                tokio::spawn(
                    async move { discovery_provider.discover(&discovery_hash, sender).await },
                );
            let candidate = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
                .await
                .expect("discover streams without waiting for its source task")
                .expect("real peer hit");
            let PeerProviderCandidate::Hit(hit) = candidate else {
                panic!("expected a peer hit candidate");
            };
            assert!(!hit.narinfo.is_empty());
            drop(receiver);
            tokio::time::timeout(Duration::from_secs(2), discover)
                .await
                .expect("discovery exits after the receiver closes")
                .unwrap()
                .unwrap();
            let hits = provider.lookup_candidates(&hash).await.unwrap();
            assert_eq!(hits.len(), 1, "batch lookup collects the streamed peer hit");
        });
        tracker_worker.join().unwrap();
    }
}
