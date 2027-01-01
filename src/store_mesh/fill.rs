//! Peer fills use Narjar's publication API. No Nix store handle is available here.
use super::{
    Bytes, H2Response, MeshNarRoute, MeshState, NarProvider, NarRepresentation, Storage, StoreHash,
    WireEncoding, listener_addresses, locked, mdns_agent, parse_content_length,
};
use crate::cache::{
    narinfo::TrustedPublicKeys,
    storage::{NarUploadPolicy, StorageError},
};
use std::{
    collections::HashMap,
    io::{self, Read},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Default)]
pub(super) struct FillGate {
    entries: Mutex<HashMap<StoreHash, FillSlot>>,
}

struct FillSlot {
    lock: Arc<tokio::sync::Mutex<()>>,
    users: usize,
}

pub(super) struct FillPermit {
    gate: Arc<FillGate>,
    hash: StoreHash,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for FillPermit {
    fn drop(&mut self) {
        drop(self.guard.take());
        self.gate.release(&self.hash);
    }
}

#[cfg(test)]
struct WaitRegistration {
    gate: Arc<FillGate>,
    hash: StoreHash,
    armed: bool,
}

#[cfg(test)]
impl Drop for WaitRegistration {
    fn drop(&mut self) {
        if self.armed {
            self.gate.release(&self.hash);
        }
    }
}

impl FillGate {
    #[cfg(test)]
    pub(super) async fn lock(self: &Arc<Self>, hash: StoreHash) -> FillPermit {
        let lock = {
            let mut entries = locked(&self.entries);
            let slot = entries.entry(hash).or_insert_with(|| FillSlot {
                lock: Arc::new(tokio::sync::Mutex::new(())),
                users: 0,
            });
            slot.users += 1;
            Arc::clone(&slot.lock)
        };
        let mut registration = WaitRegistration {
            gate: Arc::clone(self),
            hash,
            armed: true,
        };
        let guard = lock.lock_owned().await;
        registration.armed = false;
        FillPermit {
            gate: Arc::clone(self),
            hash,
            guard: Some(guard),
        }
    }

    pub(super) fn try_lock(self: &Arc<Self>, hash: StoreHash) -> Option<FillPermit> {
        let lock = {
            let mut entries = locked(&self.entries);
            let slot = entries.entry(hash).or_insert_with(|| FillSlot {
                lock: Arc::new(tokio::sync::Mutex::new(())),
                users: 0,
            });
            slot.users += 1;
            Arc::clone(&slot.lock)
        };
        match lock.try_lock_owned() {
            Ok(guard) => Some(FillPermit {
                gate: Arc::clone(self),
                hash,
                guard: Some(guard),
            }),
            Err(_) => {
                self.release(&hash);
                None
            }
        }
    }

    fn release(&self, hash: &StoreHash) {
        let mut entries = locked(&self.entries);
        if let Some(slot) = entries.get_mut(hash) {
            slot.users -= 1;
            if slot.users == 0 {
                entries.remove(hash);
            }
        }
    }
}

pub(crate) struct LocalCache {
    pub(crate) storage: Arc<Storage>,
    pub(crate) fill: Option<PeerFill>,
}

impl LocalCache {
    pub(super) fn narinfo(&self, hash: &StoreHash) -> Result<Option<Vec<u8>>, StorageError> {
        if self.fill.is_some() {
            self.storage
                .read_advertised_narinfo(hash)
                .map(|info| info.map(|v| v.bytes))
        } else {
            self.storage.read_peer_narinfo(hash)
        }
    }
}

pub(crate) struct PeerFill {
    pub(crate) keys: Arc<TrustedPublicKeys>,
    pub(crate) policy: NarUploadPolicy,
    pub(crate) encoding: WireEncoding,
}

#[derive(Debug)]
pub(super) enum FillError {
    QueueTimeout,
    Failed(String),
}

impl std::fmt::Display for FillError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueTimeout => formatter.write_str("peer fill queue timed out"),
            Self::Failed(message) => formatter.write_str(message),
        }
    }
}

impl From<String> for FillError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl From<&str> for FillError {
    fn from(message: &str) -> Self {
        Self::Failed(message.to_owned())
    }
}

impl PeerFill {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn publish(
        &self,
        state: &MeshState,
        storage: &Arc<Storage>,
        hash: &StoreHash,
        normalized: &[u8],
        route: &MeshNarRoute,
        attempt_deadline: tokio::time::Instant,
        fill_permit: FillPermit,
    ) -> Result<(), FillError> {
        let metadata = self
            .keys
            .verify_external_narinfo_for_transfer(hash, normalized.to_vec())
            .map_err(|error| format!("invalid or untrusted peer narinfo: {error}"))?
            .into_publication();
        let identity = metadata.claims().identity();
        if route.identity != identity || route.representation.identity() != identity {
            return Err("peer identity changed".into());
        }
        let size = route.representation.encoded_size().get();
        self.policy
            .ensure_encoded_size_within_limit(size)
            .map_err(|e| e.to_string())?;
        let worker = tokio::time::timeout_at(
            attempt_deadline,
            Arc::clone(&state.peer_fills).acquire_owned(),
        )
        .await
        .map_err(|_| FillError::QueueTimeout)?
        .map_err(|_| "peer fill queue closed")?;
        let decoder = match route.representation.file_name().encoding() {
            WireEncoding::Raw => None,
            WireEncoding::Compressed(_) => Some(
                Arc::clone(&state.mdns_decoders)
                    .try_acquire_owned()
                    .map_err(|_| "decoder busy")?,
            ),
        };
        let context = FillContext::from_state(state);
        let storage = Arc::clone(storage);
        let policy = self.policy;
        let encoding = self.encoding;
        let route = route.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_on_drop = CancelOnDrop(Arc::clone(&cancelled));
        let work = tokio::task::spawn_blocking(move || {
            publish_blocking(
                &context,
                &storage,
                metadata,
                &route,
                size,
                policy,
                encoding,
                attempt_deadline,
                cancelled,
                fill_permit,
                worker,
                decoder,
            )
        });
        match tokio::time::timeout_at(attempt_deadline, work).await {
            Ok(Ok(result)) => {
                drop(cancel_on_drop);
                result.map_err(FillError::Failed)
            }
            Ok(Err(error)) => Err(FillError::Failed(format!("peer fill task failed: {error}"))),
            Err(_) => Err(FillError::Failed("peer fill deadline expired".to_owned())),
        }
    }
}

#[derive(Clone)]
struct FillContext {
    http2_pool: Arc<Mutex<super::Http2Pool>>,
    blocking_peer_io: Arc<tokio::sync::Semaphore>,
    connect_timeout: Duration,
    mdns_catalog: Arc<super::MdnsCatalog>,
    stall: Duration,
}

impl FillContext {
    fn from_state(state: &MeshState) -> Self {
        Self {
            http2_pool: Arc::clone(&state.http2_pool),
            blocking_peer_io: Arc::clone(&state.blocking_peer_io),
            connect_timeout: state.connect_timeout,
            mdns_catalog: Arc::clone(&state.mdns_catalog),
            stall: state.stall,
        }
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_blocking(
    context: &FillContext,
    storage: &Storage,
    metadata: crate::cache::narinfo::ValidatedNarInfo,
    route: &MeshNarRoute,
    size: u64,
    policy: NarUploadPolicy,
    encoding: WireEncoding,
    deadline: tokio::time::Instant,
    cancelled: Arc<AtomicBool>,
    _fill_permit: FillPermit,
    _worker: tokio::sync::OwnedSemaphorePermit,
    _decoder: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) || tokio::time::Instant::now() >= deadline {
        return Err("peer fill cancelled or deadline expired".to_owned());
    }
    match storage.verify_read_through_payloads(NarRepresentation::Raw(route.identity)) {
        Ok(()) => {}
        Err(StorageError::MissingNar) => {
            let staging = storage
                .reserve_read_through_staging(route.identity, size, policy.min_free_bytes(), None)
                .map_err(|error| error.to_string())?;
            let reader = open_peer(context, route, deadline)?;
            let reader = CancellableReader {
                inner: reader,
                cancelled,
                deadline,
            };
            storage
                .publish_read_through_nar(
                    route.representation.file_name(),
                    Box::new(reader),
                    size,
                    policy.bounded_by_nar_size(route.identity),
                    staging,
                )
                .map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    if tokio::time::Instant::now() >= deadline {
        return Err("peer fill deadline expired".to_owned());
    }
    storage
        .bind_read_through_narinfo(metadata, encoding, policy)
        .and_then(|bound| bound.publish_read_through(None))
        .map(|_| ())
        .map_err(|error| error.to_string())
}

struct CancellableReader {
    inner: Box<dyn Read>,
    cancelled: Arc<AtomicBool>,
    deadline: tokio::time::Instant,
}

impl Read for CancellableReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "peer fill cancelled",
            ));
        }
        if tokio::time::Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer fill deadline expired",
            ));
        }
        let read = self.inner.read(output)?;
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "peer fill cancelled",
            ));
        }
        if tokio::time::Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer fill deadline expired",
            ));
        }
        Ok(read)
    }
}

fn open_peer(
    state: &FillContext,
    route: &MeshNarRoute,
    deadline: tokio::time::Instant,
) -> Result<Box<dyn Read>, String> {
    let size = route.representation.encoded_size().get();
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err("peer fill deadline expired".into());
    }
    match &route.provider {
        NarProvider::Mesh(host) => {
            let response = tokio::runtime::Handle::current()
                .block_on(super::http2_open_with(
                    &state.http2_pool,
                    host.name(),
                    &route.upstream_url,
                    deadline,
                    || {
                        super::connect_host(
                            host,
                            deadline,
                            state.connect_timeout,
                            &state.blocking_peer_io,
                        )
                    },
                ))
                .map_err(|e| e.to_string())?;
            if response.status != 200 || response.content_length.is_some_and(|n| n != size) {
                return Err("invalid mesh NAR response".into());
            }
            Ok(Box::new(MeshReader {
                response,
                chunk: Bytes::new(),
                stall: state.stall,
                deadline,
            }))
        }
        NarProvider::Mdns(cache) => {
            let catalog = &state.mdns_catalog;
            if catalog.is_self(
                cache,
                &locked(&catalog.self_names),
                &listener_addresses(catalog.listener),
            ) {
                return Err("refusing a peer fill from this cache".into());
            }
            let response = mdns_agent(cache, catalog.listener, remaining)
                .get(&route.upstream_url)
                .header("Accept-Encoding", "identity")
                .call()
                .map_err(|_| "mDNS NAR request failed")?;
            if response.status() != 200
                || parse_content_length(response.headers())?.is_some_and(|n| n != size)
                || response
                    .headers()
                    .get_all("content-encoding")
                    .iter()
                    .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Err("invalid mDNS NAR response".into());
            }
            Ok(Box::new(response.into_body().into_reader()))
        }
        NarProvider::External(fetcher) => {
            let (mut writer, reader) = tokio::io::duplex(32 * 1024);
            let identity = route.identity;
            let timeout = remaining.min(state.stall);
            let fetcher = Arc::clone(fetcher);
            let transfer =
                tokio::spawn(async move { fetcher.fetch(identity, &mut writer, timeout).await });
            Ok(Box::new(ExternalReader {
                reader,
                transfer: Some(transfer),
                stall: timeout,
                deadline,
            }))
        }
        NarProvider::Local => Err("unsupported peer fill source".into()),
    }
}

/// Expose a bounded async peer stream to the blocking storage verifier.
struct ExternalReader {
    reader: tokio::io::DuplexStream,
    transfer: Option<tokio::task::JoinHandle<Result<(), String>>>,
    stall: Duration,
    deadline: tokio::time::Instant,
}

impl Drop for ExternalReader {
    fn drop(&mut self) {
        if let Some(transfer) = self.transfer.take() {
            transfer.abort();
        }
    }
}

impl Read for ExternalReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let count = tokio::runtime::Handle::current().block_on(async {
            let remaining = self
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "peer fill deadline expired",
                ));
            }
            tokio::time::timeout(
                remaining.min(self.stall),
                tokio::io::AsyncReadExt::read(&mut self.reader, output),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer NAR transfer stalled"))?
        })?;
        if count == 0
            && let Some(mut transfer) = self.transfer.take()
        {
            tokio::runtime::Handle::current().block_on(async {
                match tokio::time::timeout_at(self.deadline, &mut transfer).await {
                    Ok(result) => result.map_err(io::Error::other)?.map_err(io::Error::other),
                    Err(_) => {
                        transfer.abort();
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "peer fill deadline expired while joining fetch",
                        ))
                    }
                }
            })?;
        }
        Ok(count)
    }
}

/// Bridge HTTP/2 flow control to the blocking, bounded storage decoder.
struct MeshReader {
    response: H2Response,
    chunk: Bytes,
    stall: Duration,
    deadline: tokio::time::Instant,
}

impl Read for MeshReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.chunk.is_empty() {
            let remaining = self
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "peer fill deadline expired",
                ));
            }
            self.chunk = tokio::runtime::Handle::current().block_on(async {
                tokio::time::timeout(remaining.min(self.stall), async {
                    while let Some(frame) = self.response.body.data().await {
                        let chunk = frame.map_err(io::Error::other)?;
                        if !chunk.is_empty() {
                            return Ok::<_, io::Error>(chunk);
                        }
                    }
                    Ok(Bytes::new())
                })
                .await
                .map_err(|_| io::ErrorKind::TimedOut)?
            })?;
        }
        let n = buf.len().min(self.chunk.len());
        buf[..n].copy_from_slice(&self.chunk.split_to(n));
        self.response
            .flow
            .release_capacity(n)
            .map_err(io::Error::other)?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::super::PeerNarFetcher;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;

    struct StreamingFetcher(Vec<u8>);

    struct CloseThenHangFetcher;

    impl super::super::PeerNarFetcher for StreamingFetcher {
        fn fetch<'a>(
            &'a self,
            _identity: super::super::NarIdentity,
            output: &'a mut (dyn tokio::io::AsyncWrite + Unpin + Send),
            _timeout: Duration,
        ) -> super::super::PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                for chunk in self.0.chunks(3) {
                    output
                        .write_all(chunk)
                        .await
                        .map_err(|error| error.to_string())?;
                }
                Ok(())
            })
        }
    }

    impl super::super::PeerNarFetcher for CloseThenHangFetcher {
        fn fetch<'a>(
            &'a self,
            _identity: super::super::NarIdentity,
            output: &'a mut (dyn tokio::io::AsyncWrite + Unpin + Send),
            _timeout: Duration,
        ) -> super::super::PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                output.shutdown().await.map_err(|error| error.to_string())?;
                std::future::pending().await
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn external_reader_bounds_fetch_join_after_writer_closes() {
        let identity = super::super::NarIdentity::new(
            crate::cache::object::NarHash::from_digest([7; 32]),
            1_u64.into(),
        );
        let (mut writer, reader) = tokio::io::duplex(32);
        let fetcher = Arc::new(CloseThenHangFetcher);
        let transfer = tokio::spawn(async move {
            fetcher
                .fetch(identity, &mut writer, Duration::from_secs(1))
                .await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
        let input = ExternalReader {
            reader,
            transfer: Some(transfer),
            stall: Duration::from_secs(1),
            deadline,
        };
        let error = tokio::task::spawn_blocking(move || {
            let mut input = input;
            input.read(&mut [0; 1]).unwrap_err()
        })
        .await
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(tokio::time::Instant::now() < deadline + Duration::from_millis(250));
    }

    #[test]
    fn fill_reader_observes_cancellation_after_another_provider_wins() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancellation = CancelOnDrop(Arc::clone(&cancelled));
        let mut reader = CancellableReader {
            inner: Box::new(io::Cursor::new(b"must not publish".to_vec())),
            cancelled: Arc::clone(&cancelled),
            deadline: tokio::time::Instant::now() + Duration::from_secs(1),
        };
        drop(cancellation);
        let error = reader.read(&mut [0; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[tokio::test]
    async fn fill_gate_serializes_same_hash_and_cleans_up_cancelled_waiters() {
        let gate = Arc::new(FillGate::default());
        let hash = StoreHash::parse("00000000000000000000000000000000").unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));

        let holder = gate.lock(hash).await;
        active.store(1, Ordering::SeqCst);
        max_active.store(1, Ordering::SeqCst);

        let gate_cancel = Arc::clone(&gate);
        let cancelled = tokio::spawn(async move {
            let _permit = gate_cancel.lock(hash).await;
        });
        tokio::task::yield_now().await;
        cancelled.abort();
        let _ = cancelled.await;

        let gate_wait = Arc::clone(&gate);
        let active_wait = Arc::clone(&active);
        let max_wait = Arc::clone(&max_active);
        let waiter = tokio::spawn(async move {
            let _permit = gate_wait.lock(hash).await;
            let now = active_wait.fetch_add(1, Ordering::SeqCst) + 1;
            max_wait.fetch_max(now, Ordering::SeqCst);
            tokio::task::yield_now().await;
            active_wait.fetch_sub(1, Ordering::SeqCst);
        });
        tokio::task::yield_now().await;
        active.fetch_sub(1, Ordering::SeqCst);
        drop(holder);
        waiter.await.unwrap();

        assert_eq!(max_active.load(Ordering::SeqCst), 1);
        assert!(locked(&gate.entries).is_empty());
    }

    #[tokio::test]
    async fn healthy_later_fill_can_race_without_waiting_for_an_active_fill() {
        let gate = Arc::new(FillGate::default());
        let hash = StoreHash::parse("00000000000000000000000000000000").unwrap();
        let first = gate.lock(hash).await;
        assert!(gate.try_lock(hash).is_none());
        drop(first);
        assert!(gate.try_lock(hash).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_caller_keeps_gate_owned_by_blocking_worker() {
        let gate = Arc::new(FillGate::default());
        let hash = StoreHash::parse("00000000000000000000000000000000").unwrap();
        let permit = gate.try_lock(hash).unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _ = started_tx.send(());
            let _ = release_rx.recv();
        });
        started_rx.await.unwrap();

        // Dropping/aborting the async caller cannot stop an already-running
        // blocking task; its permit must continue to exclude overlapping fills.
        worker.abort();
        assert!(gate.try_lock(hash).is_none());
        release_tx.send(()).unwrap();
        while gate.try_lock(hash).is_none() {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn external_peer_fill_reader_streams_with_bounded_buffering() {
        let body = (0..128 * 1024).map(|value| value as u8).collect::<Vec<_>>();
        let (mut writer, reader) = tokio::io::duplex(32 * 1024);
        let fetcher = Arc::new(StreamingFetcher(body.clone()));
        let transfer = tokio::spawn(async move {
            super::super::PeerNarFetcher::fetch(
                fetcher.as_ref(),
                super::super::NarIdentity::new(
                    super::super::NarHash::from_digest([0; 32]),
                    (body.len() as u64).into(),
                ),
                &mut writer,
                Duration::from_secs(1),
            )
            .await
        });
        let mut input = ExternalReader {
            reader,
            transfer: Some(transfer),
            stall: Duration::from_secs(1),
            deadline: tokio::time::Instant::now() + Duration::from_secs(1),
        };
        let mut received = Vec::new();
        tokio::task::block_in_place(|| input.read_to_end(&mut received)).unwrap();
        assert_eq!(
            received,
            (0..128 * 1024).map(|value| value as u8).collect::<Vec<_>>()
        );
    }
}
