//! Iroh endpoint for the peerix narinfo and NAR protocols.
//!
//! The endpoint stays down until serve is configured with it. A configured
//! endpoint keeps a 32-byte secret so its id survives restart, accepts
//! `peerix/narinfo/1` and `peerix/nar/1`, and answers from the share index.
//! Direct addresses are used when the peer has them. The public relay is only
//! a fallback, and tests bind loopback with that fallback removed.

use std::{
    collections::BTreeMap,
    fmt::Display,
    fs::{self, OpenOptions},
    future::Future,
    io::{self, Seek, SeekFrom, Write},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use crate::{cache::storage::StoreHash, peer_backoff::PeerBackoff, peer_share::ShareIndex};
use bytes::{Bytes, BytesMut};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey,
    endpoint::{
        AckFrequencyConfig, Connection, ConnectionError, QuicTransportConfig, ReadToEndError,
        RecvStream, SendStream, VarInt, presets,
    },
};
use narjar::object::{NarHash, NarIdentity};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub(crate) const NARINFO_ALPN: &[u8] = b"peerix/narinfo/1";
pub(crate) const NAR_ALPN: &[u8] = b"peerix/nar/1";
pub(crate) const SECRET_FILE_NAME: &str = "iroh_secret.key";
const NOT_FOUND: &[u8] = b"NOTFOUND";
const NARINFO_QUERY_LIMIT: usize = 64;
const NAR_QUERY_LIMIT: usize = 1024;
#[cfg_attr(not(test), allow(dead_code))]
const NARINFO_RESPONSE_LIMIT: usize = crate::cache::narinfo::MAX_NARINFO_BYTES as usize;
const SPOOL_CHUNK: usize = 128 * 1024;
const QUIC_STREAM_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
const QUIC_RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;
const QUIC_SEND_WINDOW: u64 = 16 * 1024 * 1024;
const QUIC_NAR_STREAM_CHANNEL_CAPACITY: usize = 8;
const QUIC_NAR_STREAM_CHUNK: usize = 128 * 1024;
const QUIC_NAR_WITHHOLD_BYTES: usize = 64 * 1024;
const FETCH_NAR_CHUNK_BATCH: usize = 64;
const FETCH_NAR_COALESCE_MIN_BYTES: usize = 128 * 1024;
const FETCH_NAR_COALESCE_CAP_BYTES: usize = 512 * 1024;
const LAN_DISCOVERY_PORT: u16 = 12_304;
const LAN_REQUEST_HEADER: usize = 5;
const LAN_PACKET_LIMIT: usize = 128;
const MIN_ENDPOINT_RUNTIME_WORKERS: usize = 2;
const MAX_ENDPOINT_RUNTIME_WORKERS: usize = 8;

fn endpoint_runtime_workers() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(MIN_ENDPOINT_RUNTIME_WORKERS, MAX_ENDPOINT_RUNTIME_WORKERS)
}
const LAN_HTTP_REQUEST_LIMIT: usize = 8 * 1024;
const LAN_HTTP_MAX_CONNECTIONS: usize = 32;
const MAX_CONCURRENT_LAN_UDP_RESOLVES: usize = 16;
const LAN_UDP_RESOLVE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_IN_MEMORY_NAR_SPOOL: usize = 1024 * 1024;
const SPOOL_READ_BUFFERS: usize = 2;
const MAX_STREAMS_PER_CONNECTION: usize = 16;
#[cfg_attr(not(test), allow(dead_code))]
const MAX_POOLED_CONNECTIONS: usize = 128;
#[cfg_attr(not(test), allow(dead_code))]
const MAX_NAR_CONNS_PER_PEER: usize = 6;
#[cfg_attr(not(test), allow(dead_code))]
const SINGLE_STREAM_COOLDOWN: Duration = Duration::from_secs(600);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_JOIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

type PoolKey = (EndpointId, &'static [u8]);

#[cfg_attr(not(test), allow(dead_code))]
fn max_conns_for_alpn(alpn: &'static [u8]) -> usize {
    if alpn == NAR_ALPN {
        MAX_NAR_CONNS_PER_PEER
    } else {
        1
    }
}

#[cfg_attr(not(test), allow(dead_code))]
struct ActiveStreamGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg_attr(not(test), allow(dead_code))]
struct PooledConnection {
    connection: Connection,
    active: Arc<AtomicUsize>,
    last_used: u64,
}

#[derive(Default)]
#[cfg_attr(not(test), allow(dead_code))]
struct ConnectionPool {
    entries: BTreeMap<PoolKey, Vec<PooledConnection>>,
    single_stream: BTreeMap<PoolKey, Instant>,
    next_seq: u64,
}

impl ConnectionPool {
    fn clear(&mut self) {
        self.entries.clear();
        self.single_stream.clear();
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn total_connections(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn prune_closed(&mut self) {
        self.entries.retain(|_, conns| {
            conns.retain(|entry| entry.connection.close_reason().is_none());
            !conns.is_empty()
        });
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn eviction_index(conns: &[PooledConnection]) -> Option<usize> {
        conns
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| (entry.active.load(Ordering::Acquire) > 0, entry.last_used))
            .map(|(index, _)| index)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn evict_one_global(&mut self) -> bool {
        let Some((key, index)) = self
            .entries
            .iter()
            .flat_map(|(key, conns)| {
                conns.iter().enumerate().map(move |(index, entry)| {
                    (
                        *key,
                        index,
                        (entry.active.load(Ordering::Acquire) > 0, entry.last_used),
                    )
                })
            })
            .min_by_key(|(_, _, priority)| *priority)
            .map(|(key, index, _)| (key, index))
        else {
            return false;
        };
        if let Some(conns) = self.entries.get_mut(&key) {
            conns.swap_remove(index);
            if conns.is_empty() {
                self.entries.remove(&key);
            }
        }
        true
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn get(&mut self, key: PoolKey) -> Option<(Connection, ActiveStreamGuard)> {
        if self.is_single_stream(key, Instant::now()) {
            return None;
        }
        let max_conns = max_conns_for_alpn(key.1);
        let conns = self.entries.get_mut(&key)?;
        conns.retain(|entry| entry.connection.close_reason().is_none());
        if conns.is_empty() {
            self.entries.remove(&key);
            return None;
        }
        let (index, min_active) = conns
            .iter()
            .enumerate()
            .map(|(index, entry)| (index, entry.active.load(Ordering::Acquire), entry.last_used))
            .min_by_key(|&(_, active, last_used)| (active, std::cmp::Reverse(last_used)))
            .map(|(index, active, _)| (index, active))?;
        if min_active >= 1 && conns.len() < max_conns {
            return None;
        }
        let next_seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let entry = &mut conns[index];
        entry.last_used = next_seq;
        entry.active.fetch_add(1, Ordering::AcqRel);
        Some((
            entry.connection.clone(),
            ActiveStreamGuard {
                active: Arc::clone(&entry.active),
            },
        ))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn insert(&mut self, key: PoolKey, connection: Connection) {
        if connection.close_reason().is_some() || self.is_single_stream(key, Instant::now()) {
            return;
        }
        let next_seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let max_conns = max_conns_for_alpn(key.1);
        let conn_id = connection.stable_id();
        if let Some(conns) = self.entries.get_mut(&key) {
            conns.retain(|entry| entry.connection.close_reason().is_none());
            if let Some(existing) = conns
                .iter_mut()
                .find(|entry| entry.connection.stable_id() == conn_id)
            {
                existing.last_used = next_seq;
                return;
            }
            if conns.is_empty() {
                self.entries.remove(&key);
            } else if conns.len() >= max_conns
                && let Some(index) = Self::eviction_index(conns)
            {
                conns.swap_remove(index);
            }
        }
        if self.total_connections() >= MAX_POOLED_CONNECTIONS {
            self.prune_closed();
        }
        while self.total_connections() >= MAX_POOLED_CONNECTIONS {
            if !self.evict_one_global() {
                break;
            }
        }
        self.entries.entry(key).or_default().push(PooledConnection {
            connection,
            active: Arc::new(AtomicUsize::new(0)),
            last_used: next_seq,
        });
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn remove_if_same(&mut self, key: PoolKey, connection: &Connection) {
        let conn_id = connection.stable_id();
        let Some(conns) = self.entries.get_mut(&key) else {
            return;
        };
        conns.retain(|entry| entry.connection.stable_id() != conn_id);
        if conns.is_empty() {
            self.entries.remove(&key);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn mark_single_stream(&mut self, key: PoolKey) {
        let now = Instant::now();
        self.entries.remove(&key);
        if !self.single_stream.contains_key(&key)
            && self.single_stream.len() >= MAX_POOLED_CONNECTIONS
        {
            self.single_stream.retain(|_, until| *until > now);
        }
        while !self.single_stream.contains_key(&key)
            && self.single_stream.len() >= MAX_POOLED_CONNECTIONS
        {
            let Some(oldest) = self
                .single_stream
                .iter()
                .min_by_key(|(_, until)| *until)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.single_stream.remove(&oldest);
        }
        if let Some(until) = now.checked_add(SINGLE_STREAM_COOLDOWN) {
            self.single_stream.insert(key, until);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn is_single_stream(&mut self, key: PoolKey, now: Instant) -> bool {
        let Some(&until) = self.single_stream.get(&key) else {
            return false;
        };
        if now >= until {
            self.single_stream.remove(&key);
            return false;
        }
        true
    }

    #[cfg(test)]
    fn connection_id(&self, key: PoolKey) -> Option<usize> {
        self.entries
            .get(&key)
            .and_then(|conns| conns.first())
            .map(|entry| entry.connection.stable_id())
    }

    #[cfg(test)]
    fn connection_ids(&self, key: PoolKey) -> Vec<usize> {
        self.entries
            .get(&key)
            .map(|conns| {
                conns
                    .iter()
                    .map(|entry| entry.connection.stable_id())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[cfg(test)]
    fn active_counts(&self, key: PoolKey) -> Vec<usize> {
        self.entries
            .get(&key)
            .map(|conns| {
                conns
                    .iter()
                    .map(|entry| entry.active.load(Ordering::Acquire))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn lock_pool(pool: &Mutex<ConnectionPool>) -> std::sync::MutexGuard<'_, ConnectionPool> {
    pool.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug)]
enum PeerFetchError {
    Peer(String),
    Consumer(String),
}

impl PeerFetchError {
    fn peer(error: impl Display) -> Self {
        Self::Peer(error.to_string())
    }

    fn consumer(error: impl Display) -> Self {
        Self::Consumer(error.to_string())
    }
}

async fn with_peer_backoff<K, T>(
    backoff: &PeerBackoff<K>,
    peer: K,
    attempt: impl Future<Output = Result<T, PeerFetchError>>,
) -> Result<T, String>
where
    K: Clone + Display + Ord,
{
    if backoff.is_backed_off(&peer) {
        return Err(format!("peer {peer} is backed off"));
    }
    match attempt.await {
        Ok(value) => {
            backoff.clear(&peer);
            Ok(value)
        }
        Err(PeerFetchError::Peer(error)) => {
            backoff.record_failure(peer);
            Err(error)
        }
        Err(PeerFetchError::Consumer(error)) => Err(error),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EndpointSettings {
    pub(crate) state_dir: PathBuf,
    pub(crate) stall_timeout: Duration,
    pub(crate) lan_discovery: bool,
}

pub(crate) struct PeerEndpoint {
    runtime: Option<tokio::runtime::Runtime>,
    endpoint: Endpoint,
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    shutdown_deadline: Mutex<Option<Instant>>,
    backoff: PeerBackoff<EndpointId>,
    pool: Mutex<ConnectionPool>,
    #[cfg_attr(not(test), allow(dead_code))]
    stall_timeout: Duration,
}

impl PeerEndpoint {
    /// Bind with direct connections first and the public relay as fallback.
    pub(crate) fn start(
        settings: &EndpointSettings,
        share: Option<Arc<ShareIndex>>,
    ) -> Result<Self, String> {
        Self::bind(settings, share, false)
    }

    /// Shut down after the last user has released its endpoint handle, then
    /// join the endpoint runtime cleanup before returning.
    pub(crate) fn shutdown_until(self: Arc<Self>, deadline: Instant) -> Result<(), String> {
        let deadline = self.retain_shutdown_deadline(deadline);
        while Arc::strong_count(&self) > 1 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("peerix endpoint still has owners at the shutdown deadline".to_owned());
            }
            thread::sleep(remaining.min(SHUTDOWN_JOIN_POLL_INTERVAL));
        }
        let mut endpoint = Arc::try_unwrap(self)
            .map_err(|_| "peerix endpoint still has owners at the shutdown deadline".to_owned())?;
        endpoint.shutdown_runtime_until(deadline)
    }

    fn retain_shutdown_deadline(&self, deadline: Instant) -> Instant {
        let mut shutdown_deadline = self
            .shutdown_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *shutdown_deadline.get_or_insert(deadline)
    }

    fn shutdown_runtime_until(&mut self, deadline: Instant) -> Result<(), String> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        lock_pool(&self.pool).clear();
        let Some(runtime) = self.runtime.take() else {
            return Ok(());
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        let close_result = if remaining.is_zero() {
            Err("peerix endpoint shutdown grace period expired".to_owned())
        } else {
            match runtime
                .block_on(async { tokio::time::timeout(remaining, self.endpoint.close()).await })
            {
                Ok(()) => Ok(()),
                Err(_) => Err("peerix endpoint close exceeded the shutdown deadline".to_owned()),
            }
        };
        runtime.shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
        if Instant::now() >= deadline {
            return Err("peerix endpoint runtime exceeded the shutdown deadline".to_owned());
        }
        close_result
    }
}

/// Client calls used by tests now and by the loopback substituter once it exists.
#[cfg_attr(not(test), allow(dead_code))]
impl PeerEndpoint {
    /// Bind on loopback with relays and address lookup removed.
    pub(crate) fn start_local(
        settings: &EndpointSettings,
        share: Option<Arc<ShareIndex>>,
    ) -> Result<Self, String> {
        Self::bind(settings, share, true)
    }

    pub(crate) fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub(crate) fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    pub(crate) async fn fetch_narinfo(
        &self,
        addr: &EndpointAddr,
        hash: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let attempt =
            fetch_narinfo_pooled(&self.endpoint, &self.pool, addr, hash, self.stall_timeout);
        with_peer_backoff(&self.backoff, addr.id, attempt).await
    }

    /// Ask peers until one returns a narinfo. A backed-off peer is skipped.
    /// `Ok(None)` means a peer answered and none of them have the path.
    pub(crate) async fn fetch_narinfo_from_peers(
        &self,
        peers: &[EndpointAddr],
        hash: &str,
    ) -> Result<Option<(EndpointId, Vec<u8>)>, String> {
        if peers.is_empty() {
            return Err("no peerix peers".to_owned());
        }
        let store = StoreHash::parse(hash).map_err(|error| error.to_string())?;
        let mut saw_miss = false;
        let mut last_error = None;
        let mut skipped = 0usize;
        for peer in peers {
            if self.is_backed_off(peer.id) {
                skipped += 1;
                continue;
            }
            match self.fetch_narinfo(peer, hash).await {
                Ok(Some(body)) => {
                    if crate::cache::narinfo::NarInfoClaims::parse_external_logical_claims(
                        &store, &body,
                    )
                    .is_ok()
                    {
                        return Ok(Some((peer.id, body)));
                    }
                    last_error = Some("peer returned invalid narinfo".to_owned());
                }
                Ok(None) => saw_miss = true,
                Err(error) => last_error = Some(error),
            }
        }
        if saw_miss {
            return Ok(None);
        }
        Err(last_error.unwrap_or_else(|| {
            if skipped == peers.len() {
                "peerix peers are backed off".to_owned()
            } else {
                "peerix narinfo lookup failed".to_owned()
            }
        }))
    }

    pub(crate) async fn fetch_nar<W: AsyncWrite + Unpin + ?Sized>(
        &self,
        addr: &EndpointAddr,
        query: &str,
        expected: NarIdentity,
        output: &mut W,
    ) -> Result<(), String> {
        let mut sink = NarOutput::Writer {
            output,
            hasher: Sha256::new(),
        };
        let attempt = fetch_nar_pooled(
            &self.endpoint,
            &self.pool,
            addr,
            query,
            expected,
            &mut sink,
            self.stall_timeout,
        );
        with_peer_backoff(&self.backoff, addr.id, attempt).await
    }

    pub(crate) async fn fetch_nar_chunks(
        &self,
        addr: &EndpointAddr,
        query: &str,
        expected: NarIdentity,
        tx: tokio::sync::mpsc::Sender<Bytes>,
    ) -> Result<(), String> {
        let mut sink: NarOutput<'_, tokio::io::Sink> = NarOutput::Chunks {
            tx,
            buf: BytesMut::new(),
        };
        let attempt = fetch_nar_pooled(
            &self.endpoint,
            &self.pool,
            addr,
            query,
            expected,
            &mut sink,
            self.stall_timeout,
        );
        with_peer_backoff(&self.backoff, addr.id, attempt).await
    }

    fn bind(
        settings: &EndpointSettings,
        share: Option<Arc<ShareIndex>>,
        local_only: bool,
    ) -> Result<Self, String> {
        if settings.stall_timeout.is_zero() {
            return Err("peerix stall timeout must be non-zero".to_owned());
        }
        let secret = SecretKey::from_bytes(&load_or_create_secret(&settings.state_dir)?);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(endpoint_runtime_workers())
            .enable_io()
            .enable_time()
            .thread_name("narjar-peerix")
            .build()
            .map_err(|error| format!("cannot start peerix endpoint runtime: {error}"))?;
        let endpoint = runtime
            .block_on(bind_endpoint(secret, local_only))
            .map_err(|error| format!("cannot bind peerix endpoint: {error}"))?;
        let lan_socket = if settings.lan_discovery {
            Some(
                runtime
                    .block_on(UdpSocket::bind(SocketAddr::from((
                        [0, 0, 0, 0],
                        LAN_DISCOVERY_PORT,
                    ))))
                    .map_err(|error| format!("cannot bind peerix LAN discovery socket: {error}"))?,
            )
        } else {
            None
        };
        let lan_http = if settings.lan_discovery && share.is_some() {
            Some(
                runtime
                    .block_on(TcpListener::bind(("0.0.0.0", LAN_DISCOVERY_PORT)))
                    .map_err(|error| format!("cannot bind peerix LAN HTTP listener: {error}"))?,
            )
        } else {
            None
        };
        let (shutdown, watch) = tokio::sync::watch::channel(false);
        let stall_timeout = settings.stall_timeout;
        let accepting = endpoint.clone();
        runtime.spawn(accept_loop(
            accepting,
            share.clone(),
            stall_timeout,
            watch.clone(),
        ));
        if let (Some(socket), Some(listener)) = (lan_socket, lan_http) {
            let port = listener
                .local_addr()
                .map_err(|error| error.to_string())?
                .port();
            runtime.spawn(lan_http_accept(
                listener,
                share.clone(),
                watch.clone(),
                stall_timeout,
            ));
            runtime.spawn(lan_accept_loop(share, watch, socket, port, stall_timeout));
        }
        let id = endpoint.id();
        eprintln!("narjar: peerix endpoint {id}");
        Ok(Self {
            runtime: Some(runtime),
            endpoint,
            shutdown: Some(shutdown),
            shutdown_deadline: Mutex::new(None),
            backoff: PeerBackoff::default(),
            pool: Mutex::new(ConnectionPool::default()),
            stall_timeout,
        })
    }

    fn is_backed_off(&self, id: EndpointId) -> bool {
        self.backoff.is_backed_off(&id)
    }
}

async fn lan_http_accept(
    listener: TcpListener,
    share: Option<Arc<ShareIndex>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    timeout: Duration,
) {
    let permits = Arc::new(tokio::sync::Semaphore::new(LAN_HTTP_MAX_CONNECTIONS));
    loop {
        tokio::select! {
            changed = shutdown.changed() => if changed.is_err() || *shutdown.borrow() { break },
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { break };
                if !crate::store_mesh::is_mesh_addr(peer.ip()) && !peer.ip().is_loopback() { continue; }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else { continue };
                let _ = stream.set_nodelay(true);
                let share = share.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(share) = share { let _ = lan_http_request(stream, share, timeout).await; }
                });
            }
        }
    }
}

async fn lan_http_request(
    mut stream: TcpStream,
    share: Arc<ShareIndex>,
    timeout: Duration,
) -> Result<(), String> {
    let mut request = Vec::new();
    let mut buf = [0; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(timeout, stream.read(&mut buf))
            .await
            .map_err(|_| "request stalled")?
            .map_err(|e| e.to_string())?;
        if n == 0 || request.len() + n > LAN_HTTP_REQUEST_LIMIT {
            return Err("invalid LAN request".into());
        }
        request.extend_from_slice(&buf[..n]);
    }
    let line = request
        .split(|b| *b == b'\n')
        .next()
        .ok_or("missing request")?;
    let line = std::str::from_utf8(line)
        .map_err(|_| "invalid request")?
        .trim_end_matches('\r');
    let mut fields = line.split_whitespace();
    if fields.next() != Some("GET") {
        return Err("unsupported method".into());
    }
    let path = fields.next().ok_or("missing path")?;
    if !matches!(fields.next(), Some("HTTP/1.1" | "HTTP/1.0")) || fields.next().is_some() {
        return Err("invalid request line".into());
    }
    if let Some(hash) = path
        .strip_prefix('/')
        .and_then(|p| p.strip_suffix(".narinfo"))
        .and_then(|h| StoreHash::parse(h).ok())
    {
        if let Some(body) = ShareIndex::resolve_narinfo_async(&share, hash, timeout).await {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut response = Vec::with_capacity(header.len() + body.len());
            response.extend_from_slice(header.as_bytes());
            response.extend_from_slice(&body);
            return wait_for(timeout, "LAN narinfo", stream.write_all(&response)).await;
        }
    } else if let Some(query) = path.strip_prefix("/nar/")
        && let Some(hash) = share.hash_for_nar_request(&format!("nar/{query}"))
    {
        let share = Arc::clone(&share);
        let spool = tokio::task::spawn_blocking(move || checked_nar(&share, &hash))
            .await
            .map_err(|e| e.to_string())??;
        let size = spool.len().map_err(|e| e.to_string())?;
        let header =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n");
        wait_for(timeout, "LAN headers", stream.write_all(header.as_bytes())).await?;
        return stream_checked_nar(&mut stream, spool, timeout, "LAN NAR").await;
    }
    wait_for(
        timeout,
        "LAN miss",
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await
}

async fn lan_accept_loop(
    share: Option<Arc<ShareIndex>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    socket: UdpSocket,
    http_port: u16,
    stall_timeout: Duration,
) {
    let socket = Arc::new(socket);
    let resolve_permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_LAN_UDP_RESOLVES));
    let resolve_timeout = stall_timeout.min(LAN_UDP_RESOLVE_TIMEOUT);
    let mut packet = [0; LAN_PACKET_LIMIT];
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            received = socket.recv_from(&mut packet) => {
                let Ok((length, peer)) = received else { continue; };
                let Some((request_id, hash)) = parse_lan_request(&packet[..length]) else {
                    continue;
                };
                let Some(index) = share.as_ref() else {
                    continue;
                };
                if index.narinfo(&hash).is_some() {
                    let response = format_lan_response(request_id, http_port);
                    let _ = socket.send_to(&response, peer).await;
                    continue;
                }
                let Ok(permit) = Arc::clone(&resolve_permits).try_acquire_owned() else {
                    continue;
                };
                let index = Arc::clone(index);
                let socket = Arc::clone(&socket);
                let mut task_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if *task_shutdown.borrow() {
                        return;
                    }
                    let offered = tokio::select! {
                        biased;
                        _ = task_shutdown.wait_for(|shutting_down| *shutting_down) => return,
                        resolved = ShareIndex::resolve_narinfo_async(&index, hash, resolve_timeout) => {
                            resolved.is_some()
                        }
                    };
                    if offered {
                        let response = format_lan_response(request_id, http_port);
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
        }
    }
}

fn parse_lan_request(packet: &[u8]) -> Option<([u8; LAN_REQUEST_HEADER - 1], StoreHash)> {
    if packet.len() < LAN_REQUEST_HEADER + 32 || packet[0] != 0 {
        return None;
    }
    let hash_text = std::str::from_utf8(&packet[LAN_REQUEST_HEADER..]).ok()?;
    let hash = StoreHash::parse(hash_text).ok()?;
    let mut request_id = [0_u8; LAN_REQUEST_HEADER - 1];
    request_id.copy_from_slice(&packet[1..LAN_REQUEST_HEADER]);
    Some((request_id, hash))
}

fn format_lan_response(
    request_id: [u8; LAN_REQUEST_HEADER - 1],
    http_port: u16,
) -> [u8; LAN_REQUEST_HEADER + 2] {
    let mut response = [0_u8; LAN_REQUEST_HEADER + 2];
    response[0] = 1;
    response[1..LAN_REQUEST_HEADER].copy_from_slice(&request_id);
    response[LAN_REQUEST_HEADER..].copy_from_slice(&http_port.to_be_bytes());
    response
}

#[cfg(test)]
fn lan_response(
    packet: &[u8],
    share: Option<&Arc<ShareIndex>>,
    http_port: u16,
) -> Option<[u8; LAN_REQUEST_HEADER + 2]> {
    let (request_id, hash) = parse_lan_request(packet)?;
    if !share.is_some_and(|index| index.narinfo(&hash).is_some()) {
        return None;
    }
    Some(format_lan_response(request_id, http_port))
}

impl Drop for PeerEndpoint {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        lock_pool(&self.pool).clear();
        if let Some(runtime) = self.runtime.take() {
            let endpoint = self.endpoint.clone();
            let deadline = {
                let mut shutdown_deadline = self
                    .shutdown_deadline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *shutdown_deadline.get_or_insert_with(|| {
                    Instant::now()
                        .checked_add(SHUTDOWN_TIMEOUT)
                        .unwrap_or_else(Instant::now)
                })
            };
            let runtime = Arc::new(Mutex::new(Some(runtime)));
            let worker_runtime = Arc::clone(&runtime);
            if thread::Builder::new()
                .name("narjar-peerix-shutdown".into())
                .spawn(move || {
                    let runtime = worker_runtime.lock().unwrap().take().unwrap();
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if !remaining.is_zero() {
                        let _ = runtime.block_on(async {
                            tokio::time::timeout(remaining, endpoint.close()).await
                        });
                    }
                    runtime.shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
                })
                .is_err()
            {
                runtime
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .shutdown_background();
            }
        }
    }
}

fn load_or_create_secret(state_dir: &Path) -> Result<[u8; 32], String> {
    fs::create_dir_all(state_dir).map_err(|error| {
        format!(
            "cannot create peerix endpoint state directory {}: {error}",
            state_dir.display()
        )
    })?;
    let path = state_dir.join(SECRET_FILE_NAME);
    if let Some(secret) = read_secret(&path)? {
        restrict_secret(&path)?;
        return Ok(secret);
    }
    if path.exists() {
        return Err(format!(
            "peerix endpoint secret {} is invalid",
            path.display()
        ));
    }
    let secret = SecretKey::generate().to_bytes();
    match publish_secret(state_dir, &path, &secret) {
        Ok(()) => Ok(secret),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => read_secret(&path)?
            .ok_or_else(|| format!("peerix endpoint secret {} is invalid", path.display())),
        Err(error) => Err(format!(
            "cannot create peerix endpoint secret {}: {error}",
            path.display()
        )),
    }
}

fn publish_secret(state_dir: &Path, path: &Path, secret: &[u8; 32]) -> io::Result<()> {
    let temporary = state_dir.join(format!(".{}.{}.tmp", SECRET_FILE_NAME, std::process::id()));
    if let Err(error) = write_secret(&temporary, secret) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    let published = fs::hard_link(&temporary, path);
    let _ = fs::remove_file(&temporary);
    published
}

fn read_secret(path: &Path) -> Result<Option<[u8; 32]>, String> {
    match fs::read(path) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut secret = [0_u8; 32];
            secret.copy_from_slice(&bytes);
            Ok(Some(secret))
        }
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "cannot read peerix endpoint secret {}: {error}",
            path.display()
        )),
    }
}

fn write_secret(path: &Path, secret: &[u8; 32]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(secret)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

fn restrict_secret(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
        format!(
            "cannot restrict peerix endpoint secret {}: {error}",
            path.display()
        )
    })
}

fn peerix_transport_config() -> QuicTransportConfig {
    // noq-proto 1.7.0 defaults stream_receive_window to 1.25 MB and send_window
    // to 10 MB (100 Mbps / 100 ms RTT). Size windows for 4–16 MiB NAR streams
    // while keeping per-connection receive memory bounded (default is VarInt::MAX).
    // Cut excessive ACKs (default is every 2nd packet) while keeping max_ack_delay
    // short so small requests (< threshold packets) do not stall waiting 25 ms.
    let mut ack_frequency = AckFrequencyConfig::default();
    ack_frequency
        .ack_eliciting_threshold(VarInt::from_u32(10))
        .max_ack_delay(Some(Duration::from_millis(1)));
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(QUIC_STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(QUIC_RECEIVE_WINDOW))
        .send_window(QUIC_SEND_WINDOW)
        .ack_frequency_config(Some(ack_frequency))
        .initial_rtt(Duration::from_millis(10))
        .build()
}

async fn bind_endpoint(secret: SecretKey, local_only: bool) -> Result<Endpoint, String> {
    let alpns = vec![NARINFO_ALPN.to_vec(), NAR_ALPN.to_vec()];
    let builder = if local_only {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_relay_transports()
            .clear_address_lookup()
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .map_err(|error| error.to_string())?
    } else {
        Endpoint::builder(presets::N0)
    };
    builder
        .transport_config(peerix_transport_config())
        .secret_key(secret)
        .alpns(alpns)
        .bind()
        .await
        .map_err(|error| error.to_string())
}

async fn accept_loop(
    endpoint: Endpoint,
    share: Option<Arc<ShareIndex>>,
    stall_timeout: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let share = share.clone();
                let connection_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    serve_connection(connection, share, stall_timeout, connection_shutdown).await;
                });
            }
        }
    }
}

fn is_clean_connection_close(error: &ConnectionError) -> bool {
    matches!(
        error,
        ConnectionError::ApplicationClosed(_)
            | ConnectionError::LocallyClosed
            | ConnectionError::TimedOut
    )
}

async fn serve_connection(
    connection: Connection,
    share: Option<Arc<ShareIndex>>,
    stall_timeout: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let alpn = connection.alpn().to_vec();
    let is_narinfo = if alpn.as_slice() == NARINFO_ALPN {
        true
    } else if alpn.as_slice() == NAR_ALPN {
        false
    } else {
        eprintln!("narjar: peerix request failed: peerix connection used an unknown protocol");
        return;
    };
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS_PER_CONNECTION));
    loop {
        if *shutdown.borrow() {
            break;
        }
        let permit = tokio::select! {
            biased;
            _ = shutdown.wait_for(|shutting_down| *shutting_down) => break,
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            _ = shutdown.wait_for(|shutting_down| *shutting_down) => break,
            accepted = tokio::time::timeout(stall_timeout, connection.accept_bi()) => accepted,
        };
        let (send, recv) = match accepted {
            Ok(Ok(streams)) => streams,
            Ok(Err(error)) => {
                if !is_clean_connection_close(&error) {
                    eprintln!("narjar: peerix request failed: {error}");
                }
                break;
            }
            Err(_elapsed) => {
                if permits.available_permits() < MAX_STREAMS_PER_CONNECTION {
                    continue;
                }
                break;
            }
        };
        let share = share.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let served = if is_narinfo {
                serve_narinfo_stream(send, recv, share, stall_timeout).await
            } else {
                serve_nar_stream(send, recv, share, stall_timeout).await
            };
            if let Err(error) = served {
                eprintln!("narjar: peerix request failed: {error}");
            }
        });
    }
}

async fn wait_for<T, E: std::fmt::Display>(
    timeout: Duration,
    what: &str,
    work: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, String> {
    match tokio::time::timeout(timeout, work).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_elapsed) => Err(format!("peerix {what} stalled")),
    }
}

async fn serve_narinfo_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    share: Option<Arc<ShareIndex>>,
    stall_timeout: Duration,
) -> Result<(), String> {
    let result = async {
        let query = wait_for(
            stall_timeout,
            "narinfo read",
            recv.read_to_end(NARINFO_QUERY_LIMIT),
        )
        .await?;
        let hash = std::str::from_utf8(&query)
            .map_err(|_| "peerix narinfo query is not UTF-8".to_owned())?
            .trim();
        let body = match (StoreHash::parse(hash).ok(), share.as_ref()) {
            (Some(hash), Some(share)) => {
                ShareIndex::resolve_narinfo_async(share, hash, stall_timeout).await
            }
            _ => None,
        };
        let response = body.as_deref().unwrap_or(NOT_FOUND);
        wait_for(stall_timeout, "narinfo write", send.write_all(response)).await?;
        send.finish().map_err(|error| error.to_string())
    }
    .await;
    if result.is_err() {
        let _ = send.reset(VarInt::from_u32(1));
    }
    result
}

struct TailWithholdingChanWriter {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    expected_size: u64,
    written: u64,
    buf: BytesMut,
}

impl TailWithholdingChanWriter {
    fn new(tx: tokio::sync::mpsc::Sender<Bytes>, expected_size: u64) -> Self {
        Self {
            tx,
            expected_size,
            written: 0,
            buf: BytesMut::new(),
        }
    }

    fn check_and_append(&mut self, data: &[u8]) -> io::Result<()> {
        let next_written = self
            .written
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "NAR size overflow"))?;
        if next_written > self.expected_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NAR exceeded offered NarSize",
            ));
        }
        if self.buf.capacity() - self.buf.len() < data.len() {
            let remaining = (self.expected_size - self.written).min(usize::MAX as u64) as usize;
            let max_slab =
                (QUIC_NAR_STREAM_CHUNK * 4).min(self.buf.len().saturating_add(remaining));
            let reserve = max_slab.saturating_sub(self.buf.len()).max(data.len());
            self.buf.reserve(reserve);
        }
        self.buf.extend_from_slice(data);
        self.written = next_written;
        Ok(())
    }

    fn flush_ready(&mut self) -> io::Result<()> {
        let hold_threshold = QUIC_NAR_STREAM_CHUNK + QUIC_NAR_WITHHOLD_BYTES;
        while self.buf.len() >= hold_threshold {
            let chunk = self.buf.split_to(QUIC_NAR_STREAM_CHUNK).freeze();
            self.tx.blocking_send(chunk).map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "peerix NAR receiver stopped")
            })?;
        }
        Ok(())
    }

    fn finish_verified(mut self) -> io::Result<()> {
        if self.written != self.expected_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "NAR was shorter than offered NarSize",
            ));
        }
        while !self.buf.is_empty() {
            let len = self.buf.len().min(QUIC_NAR_STREAM_CHUNK);
            let chunk = self.buf.split_to(len).freeze();
            self.tx.blocking_send(chunk).map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "peerix NAR receiver stopped")
            })?;
        }
        Ok(())
    }
}

impl Write for TailWithholdingChanWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.check_and_append(data)?;
        self.flush_ready()?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn serve_nar_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    share: Option<Arc<ShareIndex>>,
    stall_timeout: Duration,
) -> Result<(), String> {
    let result = async {
        let query = wait_for(stall_timeout, "NAR read", recv.read_to_end(NAR_QUERY_LIMIT)).await?;
        let query = std::str::from_utf8(&query)
            .map_err(|_| "peerix NAR query is not UTF-8".to_owned())?
            .trim()
            .to_owned();
        let Some(share) = share else {
            return Err("peerix NAR request has no share index".to_owned());
        };
        let Some(hash) = share.hash_for_nar_request(&query) else {
            return Err("peerix NAR request is not offered".to_owned());
        };
        let Some(expected) = share.nar_identity(&hash) else {
            return Err("peerix NAR request is not offered".to_owned());
        };
        let expected_size = expected.size().get();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(QUIC_NAR_STREAM_CHANNEL_CAPACITY);
        let share_for_body = Arc::clone(&share);
        let joined = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let mut writer = TailWithholdingChanWriter::new(tx, expected_size);
            share_for_body
                .write_nar(&hash, &mut writer)
                .map_err(|error| error.to_string())?;
            writer
                .finish_verified()
                .map_err(|error| format!("cannot finish the peerix NAR stream: {error}"))
        });
        let stream_result: Result<bool, String> = async {
            let Some(first) = tokio::time::timeout(stall_timeout, rx.recv())
                .await
                .map_err(|_| "peerix NAR chunk stalled".to_owned())?
            else {
                return Ok(false);
            };
            wait_for(
                stall_timeout,
                "NAR length",
                send.write_all(&expected_size.to_be_bytes()),
            )
            .await?;
            wait_for(stall_timeout, "NAR body", send.write_chunk(first)).await?;
            while let Some(chunk) = tokio::time::timeout(stall_timeout, rx.recv())
                .await
                .map_err(|_| "peerix NAR chunk stalled".to_owned())?
            {
                wait_for(stall_timeout, "NAR body", send.write_chunk(chunk)).await?;
            }
            Ok(true)
        }
        .await;
        drop(rx);
        let sent_body = match stream_result {
            Ok(sent_body) => sent_body,
            Err(error) => {
                drop(joined);
                return Err(error);
            }
        };
        joined
            .await
            .map_err(|error| format!("peerix NAR streaming task failed: {error}"))??;
        if !sent_body {
            if expected_size != 0 {
                return Err("peerix NAR stream ended without a body".to_owned());
            }
            wait_for(
                stall_timeout,
                "NAR length",
                send.write_all(&0_u64.to_be_bytes()),
            )
            .await?;
        }
        send.finish().map_err(|error| error.to_string())
    }
    .await;
    if result.is_err() {
        let _ = send.reset(VarInt::from_u32(1));
    }
    result
}

enum CheckedNar {
    InMemory(Vec<u8>),
    Spool(tempfile::NamedTempFile),
}

impl CheckedNar {
    fn len(&self) -> io::Result<u64> {
        match self {
            Self::InMemory(bytes) => Ok(bytes.len() as u64),
            Self::Spool(file) => Ok(file.as_file().metadata()?.len()),
        }
    }

    #[cfg(test)]
    fn read_to_end(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        match self {
            Self::InMemory(bytes) => {
                out.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            Self::Spool(file) => io::Read::read_to_end(file, out),
        }
    }
}

enum NarSpoolWriter {
    InMemory { bytes: Vec<u8>, limit: usize },
    Spool(io::BufWriter<tempfile::NamedTempFile>),
}

impl NarSpoolWriter {
    fn new(limit: usize) -> Self {
        Self::InMemory {
            bytes: Vec::new(),
            limit,
        }
    }

    fn new_spilled() -> io::Result<Self> {
        let file = tempfile::NamedTempFile::new()?;
        Ok(Self::Spool(io::BufWriter::with_capacity(SPOOL_CHUNK, file)))
    }

    fn try_write_in_memory(&mut self, buf: &[u8]) -> bool {
        let Self::InMemory { bytes, limit } = self else {
            return false;
        };
        let Some(target) = bytes.len().checked_add(buf.len()) else {
            return false;
        };
        if target > *limit {
            return false;
        }
        if target > bytes.capacity() {
            let next_cap = bytes.capacity().saturating_mul(2).max(target).min(*limit);
            bytes.reserve_exact(next_cap - bytes.len());
        }
        bytes.extend_from_slice(buf);
        true
    }

    fn spill(&mut self) -> io::Result<&mut io::BufWriter<tempfile::NamedTempFile>> {
        if let Self::InMemory { bytes, .. } = self {
            let file = tempfile::NamedTempFile::new()?;
            let mut writer = io::BufWriter::with_capacity(SPOOL_CHUNK, file);
            writer.write_all(bytes)?;
            *bytes = Vec::new();
            *self = Self::Spool(writer);
        }
        match self {
            Self::Spool(writer) => Ok(writer),
            Self::InMemory { .. } => unreachable!("just transitioned to spool"),
        }
    }

    fn finish(self) -> Result<CheckedNar, String> {
        match self {
            Self::InMemory { bytes, .. } => Ok(CheckedNar::InMemory(bytes)),
            Self::Spool(writer) => {
                let mut file = writer
                    .into_inner()
                    .map_err(|error| format!("cannot flush the peerix NAR: {}", error.error()))?;
                file.seek(SeekFrom::Start(0))
                    .map_err(|error| format!("cannot rewind the peerix NAR: {error}"))?;
                Ok(CheckedNar::Spool(file))
            }
        }
    }
}

impl Write for NarSpoolWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.try_write_in_memory(buf) {
            return Ok(buf.len());
        }
        self.spill()?.write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.try_write_in_memory(buf) {
            return Ok(());
        }
        self.spill()?.write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::InMemory { .. } => Ok(()),
            Self::Spool(writer) => writer.flush(),
        }
    }
}

fn offered_nar_size_hint(share: &ShareIndex, hash: &StoreHash) -> Option<u64> {
    let narinfo = share.narinfo(hash)?;
    std::str::from_utf8(&narinfo)
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("NarSize:")
                .and_then(|value| value.trim().parse::<u64>().ok())
        })
}

/// Serialize the NAR once, check it, and keep those bytes for the frame.
///
/// The length prefix cannot be taken back. A second read of the store path
/// could send different bytes after the hash had already passed.
fn checked_nar(share: &ShareIndex, hash: &StoreHash) -> Result<CheckedNar, String> {
    let mut spool = if offered_nar_size_hint(share, hash)
        .is_some_and(|size| size > MAX_IN_MEMORY_NAR_SPOOL as u64)
    {
        NarSpoolWriter::new_spilled()
            .map_err(|error| format!("cannot create the peerix NAR spool: {error}"))?
    } else {
        NarSpoolWriter::new(MAX_IN_MEMORY_NAR_SPOOL)
    };
    share
        .write_nar(hash, &mut spool)
        .map_err(|error| error.to_string())?;
    spool.finish()
}

trait NarSink {
    const PREFERS_OWNED_CHUNKS: bool;

    async fn write_nar_bytes(
        &mut self,
        bytes: &[u8],
        timeout: Duration,
        label: &str,
    ) -> Result<(), String>;

    async fn write_nar_chunk(
        &mut self,
        bytes: Bytes,
        timeout: Duration,
        label: &str,
    ) -> Result<(), String>;
}

impl NarSink for TcpStream {
    const PREFERS_OWNED_CHUNKS: bool = false;

    async fn write_nar_bytes(
        &mut self,
        bytes: &[u8],
        timeout: Duration,
        label: &str,
    ) -> Result<(), String> {
        wait_for(timeout, label, self.write_all(bytes)).await
    }

    async fn write_nar_chunk(
        &mut self,
        bytes: Bytes,
        timeout: Duration,
        label: &str,
    ) -> Result<(), String> {
        wait_for(timeout, label, self.write_all(&bytes)).await
    }
}

impl NarSink for SendStream {
    const PREFERS_OWNED_CHUNKS: bool = true;

    async fn write_nar_bytes(
        &mut self,
        bytes: &[u8],
        timeout: Duration,
        label: &str,
    ) -> Result<(), String> {
        wait_for(timeout, label, self.write_all(bytes)).await
    }

    async fn write_nar_chunk(
        &mut self,
        bytes: Bytes,
        timeout: Duration,
        label: &str,
    ) -> Result<(), String> {
        // noq moves Bytes > 1452 B into its send buffer without copying.
        wait_for(timeout, label, self.write_chunk(bytes)).await
    }
}

fn read_spool_chunk(file: &mut tempfile::NamedTempFile, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match io::Read::read(file, &mut buf[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

async fn stream_spooled_nar_chunks<S: NarSink>(
    sink: &mut S,
    mut file: tempfile::NamedTempFile,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel::<Bytes>(SPOOL_READ_BUFFERS);
    let reader = tokio::task::spawn_blocking(move || -> io::Result<()> {
        loop {
            let mut buf = vec![0_u8; SPOOL_CHUNK];
            let count = read_spool_chunk(&mut file, &mut buf)?;
            if count == 0 {
                return Ok(());
            }
            buf.truncate(count);
            if count < SPOOL_CHUNK / 2 {
                buf.shrink_to_fit();
            }
            if ready_tx.blocking_send(Bytes::from(buf)).is_err() {
                return Ok(());
            }
        }
    });
    let write_result: Result<(), String> = async {
        while let Some(chunk) = tokio::time::timeout(timeout, ready_rx.recv())
            .await
            .map_err(|_| format!("peerix {label} chunk stalled"))?
        {
            sink.write_nar_chunk(chunk, timeout, label).await?;
        }
        Ok(())
    }
    .await;
    drop(ready_rx);
    if let Err(error) = write_result {
        drop(reader);
        return Err(error);
    }
    reader
        .await
        .map_err(|error| format!("peerix {label} stream task failed: {error}"))?
        .map_err(|error| format!("cannot read the peerix NAR: {error}"))
}

async fn stream_spooled_nar_reused<S: NarSink>(
    sink: &mut S,
    mut file: tempfile::NamedTempFile,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let (ready_tx, mut ready_rx) =
        tokio::sync::mpsc::channel::<(Vec<u8>, usize)>(SPOOL_READ_BUFFERS);
    let (free_tx, mut free_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(SPOOL_READ_BUFFERS);
    for _ in 0..SPOOL_READ_BUFFERS {
        let _ = free_tx.try_send(vec![0_u8; SPOOL_CHUNK]);
    }
    let reader = tokio::task::spawn_blocking(move || -> io::Result<()> {
        while let Some(mut buf) = free_rx.blocking_recv() {
            let count = read_spool_chunk(&mut file, &mut buf)?;
            if count == 0 {
                return Ok(());
            }
            if ready_tx.blocking_send((buf, count)).is_err() {
                return Ok(());
            }
        }
        Ok(())
    });
    let write_result: Result<(), String> = async {
        while let Some((buf, count)) = tokio::time::timeout(timeout, ready_rx.recv())
            .await
            .map_err(|_| format!("peerix {label} chunk stalled"))?
        {
            sink.write_nar_bytes(&buf[..count], timeout, label).await?;
            let _ = free_tx.try_send(buf);
        }
        Ok(())
    }
    .await;
    // Drop both channels before returning so the blocking reader exits
    // promptly if it is waiting to send or receive a buffer.
    drop(ready_rx);
    drop(free_tx);
    if let Err(error) = write_result {
        drop(reader);
        return Err(error);
    }
    reader
        .await
        .map_err(|error| format!("peerix {label} stream task failed: {error}"))?
        .map_err(|error| format!("cannot read the peerix NAR: {error}"))
}

async fn stream_checked_nar<S: NarSink>(
    sink: &mut S,
    spool: CheckedNar,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    match spool {
        CheckedNar::InMemory(bytes) => {
            let mut remaining = Bytes::from(bytes);
            while !remaining.is_empty() {
                let len = remaining.len().min(SPOOL_CHUNK);
                let chunk = remaining.split_to(len);
                sink.write_nar_chunk(chunk, timeout, label).await?;
            }
            Ok(())
        }
        CheckedNar::Spool(file) if S::PREFERS_OWNED_CHUNKS => {
            stream_spooled_nar_chunks(sink, file, timeout, label).await
        }
        CheckedNar::Spool(file) => stream_spooled_nar_reused(sink, file, timeout, label).await,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
struct FetchFailure {
    error: PeerFetchError,
    before_response: bool,
    stalled: bool,
}

#[cfg_attr(not(test), allow(dead_code))]
impl FetchFailure {
    fn pre_response(error: PeerFetchError) -> Self {
        Self {
            error,
            before_response: true,
            stalled: false,
        }
    }

    fn pre_response_stalled(error: PeerFetchError) -> Self {
        Self {
            error,
            before_response: true,
            stalled: true,
        }
    }

    fn after_response(error: PeerFetchError) -> Self {
        Self {
            error,
            before_response: false,
            stalled: false,
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
async fn connect_fresh(
    endpoint: &Endpoint,
    addr: &EndpointAddr,
    alpn: &'static [u8],
    stall_timeout: Duration,
    stall_label: &str,
    connect_label: &str,
) -> Result<Connection, PeerFetchError> {
    tokio::time::timeout(stall_timeout, endpoint.connect(addr.clone(), alpn))
        .await
        .map_err(|_| {
            PeerFetchError::peer(format!(
                "peerix {stall_label} connection to {} stalled",
                addr.id
            ))
        })?
        .map_err(|error| {
            PeerFetchError::peer(format!(
                "cannot connect to {} for {connect_label}: {error}",
                addr.id
            ))
        })
}

#[cfg_attr(not(test), allow(dead_code))]
async fn connect_pooled(
    endpoint: &Endpoint,
    pool: &Mutex<ConnectionPool>,
    addr: &EndpointAddr,
    alpn: &'static [u8],
    stall_timeout: Duration,
    stall_label: &str,
    connect_label: &str,
) -> Result<(Connection, Option<ActiveStreamGuard>), PeerFetchError> {
    let key = (addr.id, alpn);
    if let Some((connection, guard)) = lock_pool(pool).get(key) {
        return Ok((connection, Some(guard)));
    }
    let connection = connect_fresh(
        endpoint,
        addr,
        alpn,
        stall_timeout,
        stall_label,
        connect_label,
    )
    .await?;
    Ok((connection, None))
}

#[cfg_attr(not(test), allow(dead_code))]
async fn fetch_narinfo_pooled(
    endpoint: &Endpoint,
    pool: &Mutex<ConnectionPool>,
    addr: &EndpointAddr,
    hash: &str,
    stall_timeout: Duration,
) -> Result<Option<Vec<u8>>, PeerFetchError> {
    let key = (addr.id, NARINFO_ALPN);
    let (connection, guard) = connect_pooled(
        endpoint,
        pool,
        addr,
        NARINFO_ALPN,
        stall_timeout,
        "narinfo",
        "narinfo",
    )
    .await?;
    let reused = guard.is_some();
    match fetch_narinfo_on_connection(&connection, addr.id, hash, stall_timeout).await {
        Ok(response) => {
            drop(guard);
            if !reused {
                lock_pool(pool).insert(key, connection);
            }
            Ok(response)
        }
        Err(failure) => {
            drop(guard);
            if reused {
                lock_pool(pool).remove_if_same(key, &connection);
                drop(connection);
            }
            if reused && failure.before_response {
                let fresh = connect_fresh(
                    endpoint,
                    addr,
                    NARINFO_ALPN,
                    stall_timeout,
                    "narinfo",
                    "narinfo",
                )
                .await?;
                match fetch_narinfo_on_connection(&fresh, addr.id, hash, stall_timeout).await {
                    Ok(response) => {
                        if failure.stalled {
                            lock_pool(pool).mark_single_stream(key);
                        } else {
                            lock_pool(pool).insert(key, fresh);
                        }
                        Ok(response)
                    }
                    Err(retry_failure) => Err(retry_failure.error),
                }
            } else {
                Err(failure.error)
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
async fn fetch_narinfo_on_connection(
    connection: &Connection,
    peer_id: EndpointId,
    hash: &str,
    stall_timeout: Duration,
) -> Result<Option<Vec<u8>>, FetchFailure> {
    let (mut send, mut recv) = tokio::time::timeout(stall_timeout, connection.open_bi())
        .await
        .map_err(|_| {
            FetchFailure::pre_response_stalled(PeerFetchError::peer(format!(
                "opening a narinfo stream to {peer_id} stalled"
            )))
        })?
        .map_err(|error| FetchFailure::pre_response(PeerFetchError::peer(error)))?;
    tokio::time::timeout(stall_timeout, send.write_all(hash.trim().as_bytes()))
        .await
        .map_err(|_| {
            FetchFailure::pre_response_stalled(PeerFetchError::peer(format!(
                "writing a narinfo request to {peer_id} stalled"
            )))
        })?
        .map_err(|error| FetchFailure::pre_response(PeerFetchError::peer(error)))?;
    send.finish()
        .map_err(|error| FetchFailure::pre_response(PeerFetchError::peer(error)))?;
    let response = tokio::time::timeout(stall_timeout, recv.read_to_end(NARINFO_RESPONSE_LIMIT))
        .await
        .map_err(|_| {
            FetchFailure::pre_response_stalled(PeerFetchError::peer(format!(
                "peerix narinfo read from {peer_id} stalled"
            )))
        })?
        .map_err(|error| {
            let failure =
                PeerFetchError::peer(format!("cannot read narinfo from {peer_id}: {error}"));
            match error {
                ReadToEndError::TooLong => FetchFailure::after_response(failure),
                ReadToEndError::Read(_) => FetchFailure::pre_response(failure),
            }
        })?;
    if response.is_empty() {
        return Err(FetchFailure::pre_response(PeerFetchError::peer(format!(
            "peer {peer_id} closed narinfo without a body"
        ))));
    }
    if response.as_slice() == NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(response))
}

#[cfg_attr(not(test), allow(dead_code))]
enum NarOutput<'a, W: ?Sized> {
    Writer {
        output: &'a mut W,
        hasher: Sha256,
    },
    Chunks {
        tx: tokio::sync::mpsc::Sender<Bytes>,
        buf: BytesMut,
    },
}

#[cfg_attr(not(test), allow(dead_code))]
impl<W: AsyncWrite + Unpin + ?Sized> NarOutput<'_, W> {
    async fn send_bytes_chunk(
        tx: &tokio::sync::mpsc::Sender<Bytes>,
        chunk: Bytes,
        peer_id: EndpointId,
        stall_timeout: Duration,
    ) -> Result<(), FetchFailure> {
        tokio::time::timeout(stall_timeout, tx.send(chunk))
            .await
            .map_err(|_| {
                FetchFailure::after_response(PeerFetchError::consumer(format!(
                    "sending peerix NAR chunk from {peer_id} stalled"
                )))
            })?
            .map_err(|error| {
                FetchFailure::after_response(PeerFetchError::consumer(format!(
                    "cannot deliver peerix NAR chunk: {error}"
                )))
            })
    }

    async fn write_chunk(
        &mut self,
        chunk: Bytes,
        peer_id: EndpointId,
        stall_timeout: Duration,
    ) -> Result<(), FetchFailure> {
        match self {
            Self::Writer { output, hasher } => {
                hasher.update(&chunk);
                tokio::time::timeout(stall_timeout, output.write_all(&chunk))
                    .await
                    .map_err(|_| {
                        FetchFailure::after_response(PeerFetchError::consumer(format!(
                            "writing peerix NAR from {peer_id} stalled"
                        )))
                    })?
                    .map_err(|error| {
                        FetchFailure::after_response(PeerFetchError::consumer(format!(
                            "cannot write peerix NAR: {error}"
                        )))
                    })
            }
            Self::Chunks { tx, buf } => {
                // Coalesce small QUIC packet payloads up to >= 128 KiB so
                // VerifiedNarWriter hits its zero-shift fast path and mpsc
                // wakeups drop sharply compared to forwarding 1.4 KiB datagrams.
                if buf.is_empty() && chunk.len() >= FETCH_NAR_COALESCE_MIN_BYTES {
                    return Self::send_bytes_chunk(tx, chunk, peer_id, stall_timeout).await;
                }
                if buf.is_empty() && buf.capacity() < FETCH_NAR_COALESCE_MIN_BYTES + 16 * 1024 {
                    *buf = BytesMut::with_capacity(FETCH_NAR_COALESCE_CAP_BYTES.max(chunk.len()));
                }
                buf.extend_from_slice(&chunk);
                if buf.len() >= FETCH_NAR_COALESCE_MIN_BYTES {
                    let frame = buf.split().freeze();
                    return Self::send_bytes_chunk(tx, frame, peer_id, stall_timeout).await;
                }
                Ok(())
            }
        }
    }

    async fn flush(
        &mut self,
        peer_id: EndpointId,
        stall_timeout: Duration,
    ) -> Result<(), FetchFailure> {
        if let Self::Chunks { tx, buf } = self
            && !buf.is_empty()
        {
            let frame = buf.split().freeze();
            Self::send_bytes_chunk(tx, frame, peer_id, stall_timeout).await?;
        }
        Ok(())
    }

    fn finish(&mut self, peer_id: EndpointId, expected: NarIdentity) -> Result<(), FetchFailure> {
        match self {
            Self::Writer { hasher, .. } => {
                let digest = std::mem::replace(hasher, Sha256::new()).finalize();
                if NarHash::from_digest(digest.into()) != expected.hash() {
                    return Err(FetchFailure::after_response(PeerFetchError::peer(format!(
                        "peer {peer_id} sent a NAR with the wrong hash"
                    ))));
                }
                Ok(())
            }
            Self::Chunks { .. } => Ok(()),
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
async fn fetch_nar_pooled<W: AsyncWrite + Unpin + ?Sized>(
    endpoint: &Endpoint,
    pool: &Mutex<ConnectionPool>,
    addr: &EndpointAddr,
    query: &str,
    expected: NarIdentity,
    output: &mut NarOutput<'_, W>,
    stall_timeout: Duration,
) -> Result<(), PeerFetchError> {
    let key = (addr.id, NAR_ALPN);
    let (connection, guard) = connect_pooled(
        endpoint,
        pool,
        addr,
        NAR_ALPN,
        stall_timeout,
        "NAR",
        "a NAR",
    )
    .await?;
    let reused = guard.is_some();
    match fetch_nar_on_connection(&connection, addr.id, query, expected, output, stall_timeout)
        .await
    {
        Ok(()) => {
            drop(guard);
            if !reused {
                lock_pool(pool).insert(key, connection);
            }
            Ok(())
        }
        Err(failure) => {
            drop(guard);
            if reused {
                lock_pool(pool).remove_if_same(key, &connection);
                drop(connection);
            }
            if reused && failure.before_response {
                let fresh =
                    connect_fresh(endpoint, addr, NAR_ALPN, stall_timeout, "NAR", "a NAR").await?;
                match fetch_nar_on_connection(
                    &fresh,
                    addr.id,
                    query,
                    expected,
                    output,
                    stall_timeout,
                )
                .await
                {
                    Ok(()) => {
                        if failure.stalled {
                            lock_pool(pool).mark_single_stream(key);
                        } else {
                            lock_pool(pool).insert(key, fresh);
                        }
                        Ok(())
                    }
                    Err(retry_failure) => Err(retry_failure.error),
                }
            } else {
                Err(failure.error)
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
async fn fetch_nar_on_connection<W: AsyncWrite + Unpin + ?Sized>(
    connection: &Connection,
    peer_id: EndpointId,
    query: &str,
    expected: NarIdentity,
    output: &mut NarOutput<'_, W>,
    stall_timeout: Duration,
) -> Result<(), FetchFailure> {
    let (mut send, mut recv) = tokio::time::timeout(stall_timeout, connection.open_bi())
        .await
        .map_err(|_| {
            FetchFailure::pre_response_stalled(PeerFetchError::peer(format!(
                "opening a NAR stream to {peer_id} stalled"
            )))
        })?
        .map_err(|error| FetchFailure::pre_response(PeerFetchError::peer(error)))?;
    tokio::time::timeout(stall_timeout, send.write_all(query.trim().as_bytes()))
        .await
        .map_err(|_| {
            FetchFailure::pre_response_stalled(PeerFetchError::peer(format!(
                "writing a NAR request to {peer_id} stalled"
            )))
        })?
        .map_err(|error| FetchFailure::pre_response(PeerFetchError::peer(error)))?;
    send.finish()
        .map_err(|error| FetchFailure::pre_response(PeerFetchError::peer(error)))?;
    let mut length = [0_u8; 8];
    tokio::time::timeout(stall_timeout, recv.read_exact(&mut length))
        .await
        .map_err(|_| {
            FetchFailure::pre_response_stalled(PeerFetchError::peer(format!(
                "peerix NAR length from {peer_id} stalled"
            )))
        })?
        .map_err(|error| {
            FetchFailure::pre_response(PeerFetchError::peer(format!(
                "peer {peer_id} closed the NAR stream: {error}"
            )))
        })?;
    let mut remaining = u64::from_be_bytes(length);
    if remaining != expected.size().get() {
        return Err(FetchFailure::after_response(PeerFetchError::peer(format!(
            "peer {peer_id} declared NAR size {remaining}, expected {}",
            expected.size().get()
        ))));
    }
    let mut chunks = std::array::from_fn::<_, FETCH_NAR_CHUNK_BATCH, _>(|_| Bytes::new());
    while remaining > 0 {
        let count = tokio::time::timeout(stall_timeout, recv.read_many_chunks(&mut chunks))
            .await
            .map_err(|_| {
                FetchFailure::after_response(PeerFetchError::peer(format!(
                    "peerix NAR body from {peer_id} stalled"
                )))
            })?
            .map_err(|error| {
                FetchFailure::after_response(PeerFetchError::peer(format!(
                    "peer {peer_id} ended the NAR early: {error}"
                )))
            })?
            .ok_or_else(|| {
                FetchFailure::after_response(PeerFetchError::peer(format!(
                    "peer {peer_id} ended the NAR early: unexpected EOF"
                )))
            })?;
        for chunk in &mut chunks[..count] {
            let chunk = std::mem::take(chunk);
            if chunk.is_empty() {
                continue;
            }
            let chunk_len = chunk.len() as u64;
            if chunk_len > remaining {
                return Err(FetchFailure::after_response(PeerFetchError::peer(format!(
                    "peer {peer_id} sent bytes after its NAR"
                ))));
            }
            output.write_chunk(chunk, peer_id, stall_timeout).await?;
            remaining -= chunk_len;
        }
    }
    output.flush(peer_id, stall_timeout).await?;
    let trailing_count = tokio::time::timeout(stall_timeout, recv.read_chunk(1))
        .await
        .map_err(|_| {
            FetchFailure::after_response(PeerFetchError::peer(format!(
                "peerix NAR completion from {peer_id} stalled"
            )))
        })?
        .map_err(|error| {
            FetchFailure::after_response(PeerFetchError::peer(format!(
                "cannot finish peerix NAR from {peer_id}: {error}"
            )))
        })?;
    if trailing_count.is_some_and(|chunk| !chunk.is_empty()) {
        return Err(FetchFailure::after_response(PeerFetchError::peer(format!(
            "peer {peer_id} sent bytes after its NAR"
        ))));
    }
    output.finish(peer_id, expected)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    use super::*;
    use crate::{
        cache::narinfo::NarInfoMetadata,
        peer_share::{PeerShareSettings, ShareIndex},
        push::hash_store_nar,
    };
    use narjar::object::{NarHash, NarIdentity, NarRepresentation, NarSize};

    const HASH: &str = "0123456789abcdfghijklmnpqrsvwxyz";

    fn settings(dir: &Path, stall: Duration) -> EndpointSettings {
        EndpointSettings {
            state_dir: dir.to_path_buf(),
            stall_timeout: stall,
            lan_discovery: false,
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("test runtime")
    }

    #[tokio::test]
    async fn cancellation_and_local_sink_errors_do_not_poison_peer_backoff() {
        let backoff = Arc::new(PeerBackoff::<u8>::with_capacity(4));
        let (started, wait_started) = tokio::sync::oneshot::channel();
        let task_backoff = Arc::clone(&backoff);
        let task = tokio::spawn(async move {
            with_peer_backoff(task_backoff.as_ref(), 7, async move {
                started.send(()).expect("test receiver remains open");
                std::future::pending::<Result<(), PeerFetchError>>().await
            })
            .await
        });
        wait_started.await.expect("cancelled fetch was polled");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!backoff.is_backed_off(&7));

        let sink_error = with_peer_backoff(backoff.as_ref(), 7, async {
            Err::<(), _>(PeerFetchError::Consumer("local sink closed".to_owned()))
        })
        .await
        .unwrap_err();
        assert_eq!(sink_error, "local sink closed");
        assert!(!backoff.is_backed_off(&7));

        let peer_error = with_peer_backoff(backoff.as_ref(), 7, async {
            Err::<(), _>(PeerFetchError::Peer("peer reset the stream".to_owned()))
        })
        .await
        .unwrap_err();
        assert_eq!(peer_error, "peer reset the stream");
        assert!(backoff.is_backed_off(&7));
    }

    fn offered_share(bytes: &[u8]) -> (tempfile::TempDir, Arc<ShareIndex>, Vec<u8>) {
        let root = tempfile::tempdir().expect("store root");
        let basename = format!("{HASH}-package");
        fs::write(root.path().join(&basename), bytes).expect("store file");
        let (digest, nar_size) =
            hash_store_nar(&root.path().join(&basename)).expect("hash store file");
        let identity = NarIdentity::new(NarHash::from_digest(digest), NarSize::new(nar_size));
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{basename}"),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .expect("narinfo")
        .serialize(NarRepresentation::Raw(identity))
        .expect("serialize narinfo");
        let index = ShareIndex::new(PeerShareSettings {
            store_root: root.path().to_path_buf(),
            upstream: "https://cache.nixos.org".parse().expect("upstream"),
            publish_all: false,
            signing_key: None,
            state_dir: None,
            refresh_interval: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(1),
        });
        index.insert_offered_for_test(StoreHash::parse(HASH).expect("hash"), narinfo.clone());
        (root, Arc::new(index), narinfo)
    }

    #[test]
    fn lan_http_serves_the_shared_store_path() {
        let (_root, share, info) = offered_share(b"peerix LAN payload");
        let mut raw = Vec::new();
        share
            .write_nar(&StoreHash::parse(HASH).unwrap(), &mut raw)
            .unwrap();
        let url = std::str::from_utf8(&info)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("URL: "))
            .unwrap()
            .to_owned();
        runtime().block_on(async {
            for (path, expected) in [(format!("/{HASH}.narinfo"), info), (format!("/{url}"), raw)] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let client = TcpStream::connect(listener.local_addr().unwrap());
                let (client, accepted) = tokio::join!(client, listener.accept());
                let mut client = client.unwrap();
                let (server, _) = accepted.unwrap();
                let task = tokio::spawn(lan_http_request(
                    server,
                    Arc::clone(&share),
                    Duration::from_secs(5),
                ));
                client
                    .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut response = Vec::new();
                client.read_to_end(&mut response).await.unwrap();
                task.await.unwrap().unwrap();
                let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let expected_header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    expected.len()
                );
                assert_eq!(&response[..split], expected_header.as_bytes());
                assert_eq!(&response[split..], expected);
            }
        });
    }

    #[test]
    fn lan_discovery_answers_only_for_offered_hashes_and_echoes_request_id() {
        let (_root, share, _) = offered_share(b"peerix LAN cache");
        let mut request = vec![0];
        request.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        request.extend_from_slice(HASH.as_bytes());
        let response = lan_response(&request, Some(&share), 8080).unwrap();
        assert_eq!(response[0], 1);
        assert_eq!(&response[1..LAN_REQUEST_HEADER], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(
            u16::from_be_bytes([
                response[LAN_REQUEST_HEADER],
                response[LAN_REQUEST_HEADER + 1]
            ]),
            8080
        );

        let mut missing = request;
        missing[LAN_REQUEST_HEADER] = b'a';
        assert!(lan_response(&missing, Some(&share), 8080).is_none());
        assert!(lan_response(&missing, None, 8080).is_none());
    }

    #[test]
    fn lan_discovery_answers_cold_valid_paths_without_prewarming_hot_lru() {
        let root = tempfile::tempdir().expect("store root");
        let state = tempfile::tempdir().expect("state dir");
        let db_dir = state.path().join("db");
        fs::create_dir_all(&db_dir).expect("db dir");

        let basename = format!("{HASH}-cold");
        fs::write(root.path().join(&basename), b"cold valid path payload").expect("store file");
        let (digest, nar_size) =
            hash_store_nar(&root.path().join(&basename)).expect("hash store file");
        let nar_hash = format!("sha256:{}", data_encoding::HEXLOWER.encode(&digest));
        {
            let database = sqlite::Connection::open(db_dir.join("db.sqlite")).expect("sqlite db");
            database
                .execute(
                    "CREATE TABLE ValidPaths (id INTEGER PRIMARY KEY, path TEXT UNIQUE, hash TEXT, narSize INTEGER, deriver TEXT, sigs TEXT, ca TEXT)",
                )
                .expect("ValidPaths table");
            database
                .execute("CREATE TABLE Refs (referrer INTEGER, reference INTEGER)")
                .expect("Refs table");
            database
                .execute(format!(
                    "INSERT INTO ValidPaths (id, path, hash, narSize, deriver, sigs, ca) VALUES \
                     (1, '/nix/store/{basename}', '{nar_hash}', {nar_size}, NULL, 'cache.nixos.org-1:AAAA', NULL)"
                ))
                .expect("insert ValidPaths row");
        }

        let share = Arc::new(ShareIndex::new(PeerShareSettings {
            store_root: root.path().to_path_buf(),
            upstream: "http://127.0.0.1:1".parse().expect("upstream"),
            publish_all: true,
            signing_key: None,
            state_dir: Some(state.path().to_path_buf()),
            refresh_interval: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(1),
        }));
        share.populate_basenames();
        let hash = StoreHash::parse(HASH).expect("hash");
        assert!(share.narinfo(&hash).is_none());

        runtime().block_on(async {
            let server_socket = UdpSocket::bind("127.0.0.1:0").await.expect("server udp");
            let server_addr = server_socket.local_addr().expect("server addr");
            let (shutdown, watch) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(lan_accept_loop(
                Some(Arc::clone(&share)),
                watch,
                server_socket,
                8080,
                Duration::from_secs(2),
            ));

            let client_socket = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
            let mut request = vec![0];
            request.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
            request.extend_from_slice(HASH.as_bytes());
            client_socket
                .send_to(&request, server_addr)
                .await
                .expect("send probe");

            let mut reply = [0_u8; LAN_PACKET_LIMIT];
            let (length, _) =
                tokio::time::timeout(Duration::from_secs(2), client_socket.recv_from(&mut reply))
                    .await
                    .expect("UDP reply timeout")
                    .expect("recv reply");
            assert_eq!(length, LAN_REQUEST_HEADER + 2);
            assert_eq!(reply[0], 1);
            assert_eq!(&reply[1..LAN_REQUEST_HEADER], &[0x12, 0x34, 0x56, 0x78]);
            assert_eq!(
                u16::from_be_bytes([reply[LAN_REQUEST_HEADER], reply[LAN_REQUEST_HEADER + 1]]),
                8080
            );
            assert!(share.narinfo(&hash).is_some());

            let _ = shutdown.send(true);
            task.await.expect("lan_accept_loop exited");
        });
    }

    #[test]
    fn the_endpoint_secret_stays_private_and_the_id_survives_restart() {
        let state = tempfile::tempdir().expect("state");
        let first =
            PeerEndpoint::start_local(&settings(state.path(), Duration::from_secs(2)), None)
                .expect("first endpoint");
        let id = first.id();
        let addr = first.addr();
        assert!(addr.relay_urls().next().is_none());
        assert!(addr.ip_addrs().any(|socket| socket.ip().is_loopback()));
        let path = state.path().join(SECRET_FILE_NAME);
        let secret = fs::read(&path).expect("secret");
        assert_eq!(secret.len(), 32);
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(first);

        let second =
            PeerEndpoint::start_local(&settings(state.path(), Duration::from_secs(2)), None)
                .expect("second endpoint");
        assert_eq!(second.id(), id);
        assert_eq!(fs::read(path).expect("reused secret"), secret);
    }

    #[test]
    fn endpoint_can_be_dropped_from_a_tokio_worker() {
        let state = tempfile::tempdir().expect("state");
        let endpoint =
            PeerEndpoint::start_local(&settings(state.path(), Duration::from_secs(2)), None)
                .expect("endpoint");
        runtime().block_on(async move {
            tokio::spawn(async move { drop(endpoint) })
                .await
                .expect("drop task must not panic");
        });
    }

    #[test]
    fn explicit_endpoint_shutdown_waits_for_last_owner_and_joins_runtime() {
        let state = tempfile::tempdir().expect("state");
        let endpoint = Arc::new(
            PeerEndpoint::start_local(&settings(state.path(), Duration::from_secs(2)), None)
                .expect("endpoint"),
        );
        let retained = Arc::clone(&endpoint);
        let (release_owner, wait_for_release) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            wait_for_release.recv().unwrap();
            drop(retained);
        });
        let (started, wait_for_start) = std::sync::mpsc::channel();
        let (finished, wait_for_finish) = std::sync::mpsc::channel();
        let shutdown = std::thread::spawn(move || {
            started.send(()).unwrap();
            let result = endpoint.shutdown_until(Instant::now() + Duration::from_secs(2));
            finished.send(result).unwrap();
        });
        wait_for_start
            .recv_timeout(Duration::from_secs(1))
            .expect("endpoint shutdown worker started");
        assert!(matches!(
            wait_for_finish.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        release_owner.send(()).unwrap();
        wait_for_finish
            .recv_timeout(Duration::from_secs(2))
            .expect("shutdown should finish after the last owner releases the endpoint")
            .expect("endpoint runtime should close and join");
        owner.join().expect("endpoint owner should finish");
        shutdown.join().expect("shutdown worker should finish");
    }

    #[test]
    fn an_invalid_secret_file_is_kept_and_refused() {
        let state = tempfile::tempdir().expect("state");
        let path = state.path().join(SECRET_FILE_NAME);
        fs::write(&path, b"short").expect("invalid secret");
        let started =
            PeerEndpoint::start_local(&settings(state.path(), Duration::from_secs(2)), None);
        let Err(error) = started else {
            panic!("invalid secret was accepted");
        };
        assert!(error.contains("invalid"), "{error}");
        assert_eq!(fs::read(&path).expect("kept"), b"short");
    }

    #[test]
    fn the_checked_nar_remains_the_serialization_that_matched() {
        let (root, share, _) = offered_share(b"hello peer");
        let hash = StoreHash::parse(HASH).expect("hash");
        let mut expected = Vec::new();
        share.write_nar(&hash, &mut expected).expect("original nar");
        let mut spool = checked_nar(&share, &hash).expect("checked nar");
        assert!(matches!(spool, CheckedNar::InMemory(_)));
        fs::write(root.path().join(format!("{HASH}-package")), b"mutated").expect("replace");
        let mut got = Vec::new();
        spool.read_to_end(&mut got).expect("read spool");
        assert_eq!(got, expected);
        assert!(checked_nar(&share, &hash).is_err());
    }

    #[test]
    fn a_large_checked_nar_spills_to_disk_and_stays_isolated_after_mutation() {
        let payload = vec![0x42_u8; MAX_IN_MEMORY_NAR_SPOOL + 1];
        let (root, share, _) = offered_share(&payload);
        let hash = StoreHash::parse(HASH).expect("hash");
        let mut expected = Vec::new();
        share.write_nar(&hash, &mut expected).expect("original nar");
        assert!(expected.len() > MAX_IN_MEMORY_NAR_SPOOL);
        let mut spool = checked_nar(&share, &hash).expect("checked nar");
        assert!(matches!(spool, CheckedNar::Spool(_)));
        assert_eq!(spool.len().expect("spool len"), expected.len() as u64);
        fs::write(root.path().join(format!("{HASH}-package")), b"mutated").expect("replace");
        let mut got = Vec::new();
        spool.read_to_end(&mut got).expect("read spool");
        assert_eq!(got, expected);
        assert!(checked_nar(&share, &hash).is_err());
    }

    #[test]
    fn lan_http_streams_a_spilled_nar_over_tcp() {
        let payload = vec![0x5a_u8; MAX_IN_MEMORY_NAR_SPOOL + 1];
        let (_root, share, info) = offered_share(&payload);
        let mut expected = Vec::new();
        share
            .write_nar(&StoreHash::parse(HASH).unwrap(), &mut expected)
            .unwrap();
        assert!(expected.len() > MAX_IN_MEMORY_NAR_SPOOL);
        let url = std::str::from_utf8(&info)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("URL: "))
            .unwrap()
            .to_owned();
        runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap());
            let (client, accepted) = tokio::join!(client, listener.accept());
            let mut client = client.unwrap();
            let (server, _) = accepted.unwrap();
            let task = tokio::spawn(lan_http_request(
                server,
                Arc::clone(&share),
                Duration::from_secs(5),
            ));
            client
                .write_all(format!("GET /{url} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            task.await.unwrap().unwrap();
            let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            assert!(response.starts_with(b"HTTP/1.1 200"));
            assert_eq!(&response[split..], expected);
        });
    }

    #[test]
    fn a_replaced_store_file_is_not_a_successful_nar() {
        let (root, share, _) = offered_share(b"hello peer");
        let mut original_nar = Vec::new();
        share
            .write_nar(&StoreHash::parse(HASH).expect("hash"), &mut original_nar)
            .expect("original NAR");
        let expected = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&original_nar).into()),
            NarSize::new(original_nar.len() as u64),
        );
        let state = tempfile::tempdir().expect("state");
        let server = PeerEndpoint::start_local(
            &settings(state.path(), Duration::from_secs(2)),
            Some(Arc::clone(&share)),
        )
        .expect("server");
        fs::write(root.path().join(format!("{HASH}-package")), b"mutated").expect("replace");
        let client_state = tempfile::tempdir().expect("client state");
        let client =
            PeerEndpoint::start_local(&settings(client_state.path(), Duration::from_secs(2)), None)
                .expect("client");
        let mut nar = tokio::io::sink();
        let error = runtime().block_on(async {
            client
                .fetch_nar(&server.addr(), HASH, expected, &mut nar)
                .await
                .expect_err("replaced store file")
        });
        assert!(
            error.contains("closed the NAR stream") || error.contains("early"),
            "{error}"
        );
    }

    #[test]
    fn large_streamed_nar_succeeds_when_valid_and_withholds_tail_when_mutated() {
        let payload: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        let (root, share, narinfo) = offered_share(&payload);
        let hash = StoreHash::parse(HASH).expect("hash");
        let mut original_nar = Vec::new();
        share
            .write_nar(&hash, &mut original_nar)
            .expect("original large NAR");
        assert!(original_nar.len() > 256 * 1024);
        let expected = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&original_nar).into()),
            NarSize::new(original_nar.len() as u64),
        );
        let url = std::str::from_utf8(&narinfo)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("URL:"))
            .expect("url")
            .trim()
            .to_owned();

        let server_state = tempfile::tempdir().expect("server state");
        let server = PeerEndpoint::start_local(
            &settings(server_state.path(), Duration::from_secs(2)),
            Some(Arc::clone(&share)),
        )
        .expect("server");
        let client_state = tempfile::tempdir().expect("client state");
        let client =
            PeerEndpoint::start_local(&settings(client_state.path(), Duration::from_secs(2)), None)
                .expect("client");

        // Valid large NAR streams cleanly end-to-end without spooling.
        let mut received = Vec::new();
        runtime()
            .block_on(client.fetch_nar(&server.addr(), &url, expected, &mut received))
            .expect("valid large NAR stream");
        assert_eq!(received, original_nar);

        // Mutating the large store file (same length, flipped byte) fails with
        // RESET_STREAM / early EOF and never delivers the withheld tail.
        let mut mutated = payload;
        mutated[0] ^= 0xff;
        fs::write(root.path().join(format!("{HASH}-package")), &mut mutated)
            .expect("mutate large store file");

        let mut partial = Vec::new();
        let error = runtime()
            .block_on(client.fetch_nar(&server.addr(), &url, expected, &mut partial))
            .expect_err("mutated large NAR must fail");
        assert!(
            error.contains("closed the NAR stream") || error.contains("early"),
            "{error}"
        );
        assert!(
            (partial.len() as u64) <= expected.size().get() - QUIC_NAR_WITHHOLD_BYTES as u64,
            "delivered {} of {} bytes; withheld tail leaked",
            partial.len(),
            expected.size().get()
        );
    }

    #[test]
    fn peerix_nar_adapter_rejects_invalid_framing_and_hashes() {
        let runtime = runtime();
        let body = b"verified nar payload";
        let expected = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(body).into()),
            NarSize::new(body.len() as u64),
        );
        let wrong_hash = NarIdentity::new(
            NarHash::from_digest([0x5a; 32]),
            NarSize::new(body.len() as u64),
        );

        let cases = vec![
            (
                body.len() as u64 + 1,
                body.to_vec(),
                expected,
                "declared NAR size",
            ),
            (
                body.len() as u64,
                body[..body.len() - 1].to_vec(),
                expected,
                "ended the NAR early",
            ),
            (
                body.len() as u64,
                [body.as_slice(), b"x"].concat(),
                expected,
                "sent bytes after its NAR",
            ),
            (body.len() as u64, body.to_vec(), wrong_hash, "wrong hash"),
        ];

        for (declared_size, payload, requested_identity, expected_error) in cases {
            let peer = runtime
                .block_on(bind_endpoint(SecretKey::generate(), true))
                .expect("malformed peer");
            let peer_addr = peer.addr();
            let framed_payload = payload;
            let serving = peer.clone();
            let serve = runtime.spawn(async move {
                let incoming = serving.accept().await.expect("incoming");
                let connection = incoming.await.expect("connection");
                let (mut send, mut recv) = connection.accept_bi().await.expect("streams");
                let _query = recv.read_to_end(NAR_QUERY_LIMIT).await.expect("query");
                send.write_all(&declared_size.to_be_bytes())
                    .await
                    .expect("length");
                send.write_all(&framed_payload).await.expect("payload");
                send.finish().expect("finish");
                connection.closed().await;
            });
            let client_state = tempfile::tempdir().expect("client state");
            let client = PeerEndpoint::start_local(
                &settings(client_state.path(), Duration::from_secs(2)),
                None,
            )
            .expect("client");
            let error = runtime.block_on(async {
                client
                    .fetch_nar(&peer_addr, HASH, requested_identity, &mut tokio::io::sink())
                    .await
                    .expect_err("invalid peer frame")
            });
            assert!(error.contains(expected_error), "{error}");
            runtime.block_on(serve).expect("server task");
        }
    }

    #[test]
    fn fetch_nar_chunks_streams_bytes_rejects_framing_and_skips_backoff_on_drop() {
        let runtime = runtime();
        let body: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&body).into()),
            NarSize::new(body.len() as u64),
        );

        let cases = [
            (body.len() as u64, body.clone(), false, None),
            (
                body.len() as u64 + 1,
                body.clone(),
                false,
                Some("declared NAR size"),
            ),
            (
                body.len() as u64,
                [body.as_slice(), b"x"].concat(),
                false,
                Some("sent bytes after its NAR"),
            ),
            (
                body.len() as u64,
                body.clone(),
                true,
                Some("cannot deliver peerix NAR chunk"),
            ),
        ];

        for (declared_size, payload, drop_rx, expected_error) in cases {
            let peer = runtime
                .block_on(bind_endpoint(SecretKey::generate(), true))
                .expect("chunk peer");
            let peer_addr = peer.addr();
            let serving = peer.clone();
            let serve = runtime.spawn(async move {
                let incoming = serving.accept().await.expect("incoming");
                let connection = incoming.await.expect("connection");
                let (mut send, mut recv) = connection.accept_bi().await.expect("streams");
                let _query = recv.read_to_end(NAR_QUERY_LIMIT).await.expect("query");
                let _ = send.write_all(&declared_size.to_be_bytes()).await;
                let _ = send.write_all(&payload).await;
                let _ = send.finish();
                connection.closed().await;
            });
            let client_state = tempfile::tempdir().expect("client state");
            let client = PeerEndpoint::start_local(
                &settings(client_state.path(), Duration::from_secs(2)),
                None,
            )
            .expect("client");

            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            if drop_rx {
                drop(rx);
                let error = runtime
                    .block_on(client.fetch_nar_chunks(&peer_addr, HASH, expected, tx))
                    .expect_err("dropped receiver should fail");
                assert!(
                    error.contains(expected_error.expect("error substring")),
                    "{error}"
                );
                assert!(
                    !client.is_backed_off(peer_addr.id),
                    "dropped receiver must not poison peer backoff"
                );
            } else {
                let (result, received) = runtime.block_on(async {
                    tokio::join!(
                        client.fetch_nar_chunks(&peer_addr, HASH, expected, tx),
                        async {
                            let mut out = Vec::new();
                            while let Some(chunk) = rx.recv().await {
                                out.extend_from_slice(&chunk);
                            }
                            out
                        }
                    )
                });
                match expected_error {
                    None => {
                        result.expect("valid chunk stream");
                        assert_eq!(received, body);
                    }
                    Some(needle) => {
                        let error = result.expect_err("invalid framing should fail");
                        assert!(error.contains(needle), "{error}");
                    }
                }
            }

            drop(client);
            runtime.block_on(serve).expect("server task");
        }
    }

    #[test]
    fn peerix_narinfo_adapter_accepts_exact_limit_and_rejects_oversize() {
        let runtime = runtime();
        for length in [NARINFO_RESPONSE_LIMIT, NARINFO_RESPONSE_LIMIT + 1] {
            let peer = runtime
                .block_on(bind_endpoint(SecretKey::generate(), true))
                .expect("narinfo peer");
            let peer_addr = peer.addr();
            let response = vec![b'x'; length];
            let serving = peer.clone();
            let serve = runtime.spawn(async move {
                let incoming = serving.accept().await.expect("incoming");
                let connection = incoming.await.expect("connection");
                let (mut send, mut recv) = connection.accept_bi().await.expect("streams");
                let _query = recv.read_to_end(NARINFO_QUERY_LIMIT).await.expect("query");
                send.write_all(&response).await.expect("narinfo body");
                send.finish().expect("finish");
                connection.closed().await;
            });
            let client_state = tempfile::tempdir().expect("client state");
            let client = PeerEndpoint::start_local(
                &settings(client_state.path(), Duration::from_secs(2)),
                None,
            )
            .expect("client");
            let fetched = runtime.block_on(client.fetch_narinfo(&peer_addr, HASH));
            if length == NARINFO_RESPONSE_LIMIT {
                assert_eq!(
                    fetched.expect("exact maximum response").unwrap().len(),
                    length
                );
            } else {
                assert!(fetched.is_err(), "oversize narinfo response was accepted");
            }
            drop(client);
            runtime.block_on(serve).expect("server task");
        }
    }

    #[test]
    fn a_peerix_peer_and_a_narjar_endpoint_exchange_narinfo_and_nar() {
        let (_root, share, narinfo) = offered_share(b"hello peer");
        let state = tempfile::tempdir().expect("state");
        let server = PeerEndpoint::start_local(
            &settings(state.path(), Duration::from_secs(2)),
            Some(Arc::clone(&share)),
        )
        .expect("server");
        let server_addr = server.addr();

        let runtime = runtime();
        let peer = runtime
            .block_on(bind_endpoint(SecretKey::generate(), true))
            .expect("raw peer");
        let answer = narinfo.clone();
        let body = {
            let mut direct = Vec::new();
            share
                .write_nar(&StoreHash::parse(HASH).unwrap(), &mut direct)
                .unwrap();
            direct
        };
        let peer_body = body.clone();
        let accepting = peer.clone();
        runtime.spawn(async move {
            let peer = accepting;
            while let Some(incoming) = peer.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                let answer = answer.clone();
                let peer_body = peer_body.clone();
                tokio::spawn(async move {
                    let alpn = connection.alpn().to_vec();
                    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                        return;
                    };
                    let Ok(query) = recv.read_to_end(1024).await else {
                        return;
                    };
                    if alpn.as_slice() == NARINFO_ALPN {
                        let hash = String::from_utf8_lossy(&query);
                        let response = if hash.trim() == HASH {
                            answer
                        } else {
                            NOT_FOUND.to_vec()
                        };
                        if send.write_all(&response).await.is_err() {
                            return;
                        }
                    } else if alpn.as_slice() == NAR_ALPN {
                        if send
                            .write_all(&peer_body.len().to_be_bytes())
                            .await
                            .is_err()
                            || send.write_all(&peer_body).await.is_err()
                        {
                            return;
                        }
                    } else {
                        return;
                    }
                    if send.finish().is_err() {
                        return;
                    }
                    // Stay up until the Narjar client has read the bytes.
                    connection.closed().await;
                });
            }
        });
        let peer_addr = peer.addr();

        let client_state = tempfile::tempdir().expect("client state");
        let client =
            PeerEndpoint::start_local(&settings(client_state.path(), Duration::from_secs(2)), None)
                .expect("client");
        let fetched = runtime
            .block_on(client.fetch_narinfo(&peer_addr, HASH))
            .expect("narinfo from raw peer");
        assert_eq!(fetched.as_deref(), Some(narinfo.as_slice()));
        assert!(
            runtime
                .block_on(client.fetch_narinfo(&peer_addr, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",))
                .expect("missing hash")
                .is_none()
        );
        let mut nar = Vec::new();
        let expected = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&body).into()),
            NarSize::new(body.len() as u64),
        );
        runtime
            .block_on(client.fetch_nar(&peer_addr, HASH, expected, &mut nar))
            .expect("nar from raw peer");
        assert_eq!(nar, body);

        let raw_narinfo = runtime.block_on(async {
            let connection = peer
                .connect(server_addr.clone(), NARINFO_ALPN)
                .await
                .expect("raw client narinfo");
            let (mut send, mut recv) = connection.open_bi().await.expect("open");
            send.write_all(HASH.as_bytes()).await.expect("write hash");
            send.finish().expect("finish");
            recv.read_to_end(NARINFO_RESPONSE_LIMIT)
                .await
                .expect("read narinfo")
        });
        assert_eq!(raw_narinfo, narinfo);
        let raw_missing = runtime.block_on(async {
            let connection = peer
                .connect(server_addr.clone(), NARINFO_ALPN)
                .await
                .expect("raw client miss");
            let (mut send, mut recv) = connection.open_bi().await.expect("open");
            send.write_all(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .await
                .expect("write");
            send.finish().expect("finish");
            recv.read_to_end(NARINFO_RESPONSE_LIMIT)
                .await
                .expect("read")
        });
        assert_eq!(raw_missing, NOT_FOUND);
        let raw_nar = runtime.block_on(async {
            let connection = peer
                .connect(server_addr.clone(), NAR_ALPN)
                .await
                .expect("raw client nar");
            let (mut send, mut recv) = connection.open_bi().await.expect("open");
            let url = std::str::from_utf8(&narinfo)
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("URL:"))
                .expect("url")
                .trim()
                .to_owned();
            send.write_all(url.as_bytes()).await.expect("write url");
            send.finish().expect("finish");
            let mut length = [0_u8; 8];
            recv.read_exact(&mut length).await.expect("length");
            let size = u64::from_be_bytes(length) as usize;
            let mut received = vec![0_u8; size];
            recv.read_exact(&mut received).await.expect("body");
            received
        });
        assert_eq!(raw_nar, body);
    }

    #[test]
    fn a_stalled_peer_is_backed_off_and_the_next_peer_answers() {
        let runtime = runtime();
        let attempts = Arc::new(AtomicUsize::new(0));
        let hang = runtime
            .block_on(bind_endpoint(SecretKey::generate(), true))
            .expect("hang peer");
        let hang_addr = hang.addr();
        let seen = Arc::clone(&attempts);
        runtime.spawn(async move {
            while let Some(incoming) = hang.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok((_send, _recv)) = connection.accept_bi().await else {
                        return;
                    };
                    std::future::pending::<()>().await;
                });
            }
        });

        let (_root, share, narinfo) = offered_share(b"next");
        let good_state = tempfile::tempdir().expect("good state");
        let good = PeerEndpoint::start_local(
            &settings(good_state.path(), Duration::from_secs(2)),
            Some(share),
        )
        .expect("good peer");
        let good_addr = good.addr();
        let client_state = tempfile::tempdir().expect("client state");
        let stall = Duration::from_millis(300);
        let client =
            PeerEndpoint::start_local(&settings(client_state.path(), stall), None).expect("client");
        let started = Instant::now();
        let found = runtime
            .block_on(
                client.fetch_narinfo_from_peers(&[hang_addr.clone(), good_addr.clone()], HASH),
            )
            .expect("lookup");
        assert_eq!(
            found.map(|(_peer, body)| body).as_deref(),
            Some(narinfo.as_slice())
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() >= stall);

        let started = Instant::now();
        let again = runtime
            .block_on(client.fetch_narinfo_from_peers(&[hang_addr, good_addr], HASH))
            .expect("second lookup");
        assert_eq!(
            again.map(|(_peer, body)| body).as_deref(),
            Some(narinfo.as_slice())
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < stall);
    }

    #[test]
    fn pooled_connections_reuse_across_requests_and_recover_after_server_close() {
        let (_root, share, narinfo) = offered_share(b"pooled peerix payload");
        let mut body = Vec::new();
        share
            .write_nar(&StoreHash::parse(HASH).expect("hash"), &mut body)
            .expect("nar body");
        let expected = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&body).into()),
            NarSize::new(body.len() as u64),
        );

        let runtime = runtime();
        let server = runtime
            .block_on(bind_endpoint(SecretKey::generate(), true))
            .expect("pooled server");
        let server_addr = server.addr();
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let active_connections: Arc<Mutex<Vec<Connection>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_connections = Arc::clone(&accepted_connections);
        let tracked = Arc::clone(&active_connections);
        let answer = narinfo.clone();
        let server_body = body.clone();
        runtime.spawn(async move {
            while let Some(incoming) = server.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };
                seen_connections.fetch_add(1, Ordering::SeqCst);
                tracked
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(connection.clone());
                let answer = answer.clone();
                let server_body = server_body.clone();
                tokio::spawn(async move {
                    let alpn = connection.alpn().to_vec();
                    loop {
                        let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                            break;
                        };
                        let Ok(_query) = recv.read_to_end(NAR_QUERY_LIMIT).await else {
                            break;
                        };
                        if alpn.as_slice() == NARINFO_ALPN {
                            if send.write_all(&answer).await.is_err() || send.finish().is_err() {
                                break;
                            }
                        } else if alpn.as_slice() == NAR_ALPN {
                            if send
                                .write_all(&server_body.len().to_be_bytes())
                                .await
                                .is_err()
                                || send.write_all(&server_body).await.is_err()
                                || send.finish().is_err()
                            {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                });
            }
        });

        let client_state = tempfile::tempdir().expect("client state");
        let client =
            PeerEndpoint::start_local(&settings(client_state.path(), Duration::from_secs(2)), None)
                .expect("client");

        // Two sequential narinfo requests reuse one QUIC connection.
        let first_info = runtime
            .block_on(client.fetch_narinfo(&server_addr, HASH))
            .expect("first narinfo");
        assert_eq!(first_info.as_deref(), Some(narinfo.as_slice()));
        let info_conn_1 = lock_pool(&client.pool)
            .connection_id((server_addr.id, NARINFO_ALPN))
            .expect("pooled narinfo connection");
        let second_info = runtime
            .block_on(client.fetch_narinfo(&server_addr, HASH))
            .expect("second narinfo");
        assert_eq!(second_info.as_deref(), Some(narinfo.as_slice()));
        let info_conn_2 = lock_pool(&client.pool)
            .connection_id((server_addr.id, NARINFO_ALPN))
            .expect("reused narinfo connection");
        assert_eq!(info_conn_1, info_conn_2);
        assert_eq!(accepted_connections.load(Ordering::SeqCst), 1);

        // Two sequential NAR requests reuse one QUIC connection.
        let mut first_nar = Vec::new();
        runtime
            .block_on(client.fetch_nar(&server_addr, HASH, expected, &mut first_nar))
            .expect("first nar");
        assert_eq!(first_nar, body);
        let nar_conn_1 = lock_pool(&client.pool)
            .connection_id((server_addr.id, NAR_ALPN))
            .expect("pooled nar connection");
        let mut second_nar = Vec::new();
        runtime
            .block_on(client.fetch_nar(&server_addr, HASH, expected, &mut second_nar))
            .expect("second nar");
        assert_eq!(second_nar, body);
        let nar_conn_2 = lock_pool(&client.pool)
            .connection_id((server_addr.id, NAR_ALPN))
            .expect("reused nar connection");
        assert_eq!(nar_conn_1, nar_conn_2);
        assert_eq!(accepted_connections.load(Ordering::SeqCst), 2);

        // Closing the pooled server connections recovers transparently on the next calls.
        let to_close: Vec<Connection> = active_connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect();
        for conn in to_close {
            conn.close(VarInt::from_u32(0), b"restart");
        }
        let recovered_info = runtime
            .block_on(client.fetch_narinfo(&server_addr, HASH))
            .expect("recovered narinfo");
        assert_eq!(recovered_info.as_deref(), Some(narinfo.as_slice()));
        let info_conn_3 = lock_pool(&client.pool)
            .connection_id((server_addr.id, NARINFO_ALPN))
            .expect("reconnected narinfo connection");
        assert_ne!(info_conn_1, info_conn_3);

        let mut recovered_nar = Vec::new();
        runtime
            .block_on(client.fetch_nar(&server_addr, HASH, expected, &mut recovered_nar))
            .expect("recovered nar");
        assert_eq!(recovered_nar, body);
        let nar_conn_3 = lock_pool(&client.pool)
            .connection_id((server_addr.id, NAR_ALPN))
            .expect("reconnected nar connection");
        assert_ne!(nar_conn_1, nar_conn_3);
        assert_eq!(accepted_connections.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn single_stream_clients_closing_immediately_and_idle_pool_shutdown_cleanly() {
        let (_root, share, narinfo) = offered_share(b"single-stream payload");
        let mut body = Vec::new();
        share
            .write_nar(&StoreHash::parse(HASH).expect("hash"), &mut body)
            .expect("nar body");
        let url = std::str::from_utf8(&narinfo)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("URL:"))
            .expect("url")
            .trim()
            .to_owned();

        let server_state = tempfile::tempdir().expect("server state");
        let server = Arc::new(
            PeerEndpoint::start_local(
                &settings(server_state.path(), Duration::from_secs(2)),
                Some(share),
            )
            .expect("server"),
        );
        let server_addr = server.addr();

        let runtime = runtime();
        let raw_client = runtime
            .block_on(bind_endpoint(SecretKey::generate(), true))
            .expect("raw client");
        runtime.block_on(async {
            let conn = raw_client
                .connect(server_addr.clone(), NARINFO_ALPN)
                .await
                .expect("connect narinfo");
            let (mut send, mut recv) = conn.open_bi().await.expect("open narinfo");
            send.write_all(HASH.as_bytes()).await.expect("write hash");
            send.finish().expect("finish hash");
            let got = recv
                .read_to_end(NARINFO_RESPONSE_LIMIT)
                .await
                .expect("read narinfo");
            assert_eq!(got, narinfo);
            conn.close(VarInt::from_u32(0), b"");
            drop(conn);

            let conn = raw_client
                .connect(server_addr.clone(), NAR_ALPN)
                .await
                .expect("connect nar");
            let (mut send, mut recv) = conn.open_bi().await.expect("open nar");
            send.write_all(url.as_bytes()).await.expect("write url");
            send.finish().expect("finish url");
            let mut length = [0_u8; 8];
            recv.read_exact(&mut length).await.expect("read length");
            let size = u64::from_be_bytes(length) as usize;
            let mut got = vec![0_u8; size];
            recv.read_exact(&mut got).await.expect("read nar");
            assert_eq!(got, body);
            conn.close(VarInt::from_u32(0), b"");
            drop(conn);
        });

        // Leave an idle pooled connection open and verify explicit server shutdown exits promptly.
        let pooled_state = tempfile::tempdir().expect("pooled client state");
        let pooled_client =
            PeerEndpoint::start_local(&settings(pooled_state.path(), Duration::from_secs(5)), None)
                .expect("pooled client");
        let fetched = runtime
            .block_on(pooled_client.fetch_narinfo(&server_addr, HASH))
            .expect("pooled fetch");
        assert_eq!(fetched.as_deref(), Some(narinfo.as_slice()));

        server
            .shutdown_until(Instant::now() + Duration::from_secs(2))
            .expect("server shutdown should not hang on idle pooled connection");
        drop(pooled_client);
    }

    #[test]
    fn nar_spool_writer_caps_in_memory_growth_and_supports_direct_spill() {
        let mut writer = NarSpoolWriter::new(1024);
        writer.write_all(&vec![0x11_u8; 600]).expect("first chunk");
        if let NarSpoolWriter::InMemory { bytes, limit } = &writer {
            assert_eq!(*limit, 1024);
            assert!(bytes.capacity() <= 1024);
        } else {
            panic!("expected in-memory writer");
        }
        writer.write_all(&vec![0x22_u8; 424]).expect("second chunk");
        if let NarSpoolWriter::InMemory { bytes, limit } = &writer {
            assert_eq!(bytes.len(), 1024);
            assert!(bytes.capacity() <= *limit);
        } else {
            panic!("expected in-memory writer at exact limit");
        }
        writer.write_all(b"!").expect("overflow spills");
        assert!(matches!(writer, NarSpoolWriter::Spool(_)));
        let mut checked = writer.finish().expect("finish spilled");
        assert_eq!(checked.len().expect("len"), 1025);
        let mut out = Vec::new();
        checked.read_to_end(&mut out).expect("read");
        assert_eq!(out.last(), Some(&b'!'));

        let mut direct = NarSpoolWriter::new_spilled().expect("direct spill");
        assert!(matches!(direct, NarSpoolWriter::Spool(_)));
        direct.write_all(b"direct").expect("write direct");
        let mut checked_direct = direct.finish().expect("finish direct");
        assert!(matches!(checked_direct, CheckedNar::Spool(_)));
        let mut direct_out = Vec::new();
        checked_direct
            .read_to_end(&mut direct_out)
            .expect("read direct");
        assert_eq!(direct_out, b"direct");
    }

    #[test]
    fn connection_pool_stripes_concurrent_nar_and_caps_narinfo() {
        let runtime = runtime();
        let server = runtime
            .block_on(bind_endpoint(SecretKey::generate(), true))
            .expect("server endpoint");
        let server_addr = server.addr();
        let client = runtime
            .block_on(bind_endpoint(SecretKey::generate(), true))
            .expect("client endpoint");
        let server_task = runtime.spawn(async move {
            let mut accepted = Vec::new();
            while let Some(incoming) = server.accept().await {
                if let Ok(conn) = incoming.await {
                    accepted.push(conn);
                }
            }
            drop(accepted);
        });

        let open = |alpn: &'static [u8]| {
            runtime
                .block_on(client.connect(server_addr.clone(), alpn))
                .expect("connect")
        };

        let mut pool = ConnectionPool::default();
        let nar_key = (server_addr.id, NAR_ALPN);
        let info_key = (server_addr.id, NARINFO_ALPN);

        // Sequential NAR requests reuse one connection and active returns to zero.
        let nar_c1 = open(NAR_ALPN);
        pool.insert(nar_key, nar_c1.clone());
        let (got1, g1) = pool.get(nar_key).expect("first nar acquire");
        assert_eq!(got1.stable_id(), nar_c1.stable_id());
        assert_eq!(pool.active_counts(nar_key), vec![1]);
        drop(g1);
        assert_eq!(pool.active_counts(nar_key), vec![0]);

        let (got2, g2) = pool.get(nar_key).expect("sequential nar reuse");
        assert_eq!(got2.stable_id(), nar_c1.stable_id());
        assert_eq!(pool.active_counts(nar_key), vec![1]);

        // Concurrent NAR requests expand up to MAX_NAR_CONNS_PER_PEER.
        let mut conns = vec![nar_c1.clone()];
        let mut guards = vec![Some(g2)];
        for _ in 1..MAX_NAR_CONNS_PER_PEER {
            assert!(pool.get(nar_key).is_none());
            let next = open(NAR_ALPN);
            pool.insert(nar_key, next.clone());
            let (got, guard) = pool.get(nar_key).expect("expanded nar connection");
            assert_eq!(got.stable_id(), next.stable_id());
            conns.push(next);
            guards.push(Some(guard));
        }
        assert_eq!(pool.connection_ids(nar_key).len(), MAX_NAR_CONNS_PER_PEER);
        assert_eq!(pool.active_counts(nar_key), vec![1; MAX_NAR_CONNS_PER_PEER]);

        // At MAX_NAR_CONNS_PER_PEER, additional concurrent requests multiplex
        // onto an existing connection instead of expanding further.
        let (got_extra, g_extra) = pool.get(nar_key).expect("reuse at nar cap");
        assert_eq!(
            got_extra.stable_id(),
            conns.last().expect("last conn").stable_id()
        );
        assert_eq!(pool.connection_ids(nar_key).len(), MAX_NAR_CONNS_PER_PEER);
        assert!(pool.active_counts(nar_key).contains(&2));

        // Dropping a guard makes that connection the least-active choice.
        guards[1].take();
        let (got_idle, g_idle) = pool.get(nar_key).expect("least-active nar choice");
        assert_eq!(got_idle.stable_id(), conns[1].stable_id());

        // Insert past MAX_NAR_CONNS_PER_PEER evicts an idle connection first.
        drop(g_idle);
        let nar_evictor = open(NAR_ALPN);
        pool.insert(nar_key, nar_evictor.clone());
        let ids_after_evict = pool.connection_ids(nar_key);
        assert_eq!(ids_after_evict.len(), MAX_NAR_CONNS_PER_PEER);
        assert!(!ids_after_evict.contains(&conns[1].stable_id()));
        assert!(ids_after_evict.contains(&nar_evictor.stable_id()));
        for (idx, conn) in conns.iter().enumerate() {
            if idx != 1 {
                assert!(ids_after_evict.contains(&conn.stable_id()));
            }
        }

        // remove_if_same removes only the matching connection, keeping siblings.
        pool.remove_if_same(nar_key, &nar_evictor);
        let ids_after_remove = pool.connection_ids(nar_key);
        assert_eq!(ids_after_remove.len(), MAX_NAR_CONNS_PER_PEER - 1);
        assert!(!ids_after_remove.contains(&nar_evictor.stable_id()));
        for (idx, conn) in conns.iter().enumerate() {
            if idx != 1 {
                assert!(ids_after_remove.contains(&conn.stable_id()));
            }
        }
        pool.remove_if_same(nar_key, &nar_evictor);
        assert_eq!(
            pool.connection_ids(nar_key).len(),
            MAX_NAR_CONNS_PER_PEER - 1
        );

        drop((guards, g_extra));
        assert_eq!(
            pool.active_counts(nar_key),
            vec![0; MAX_NAR_CONNS_PER_PEER - 1]
        );

        // NARINFO_ALPN stays capped at 1 connection even when active >= 1.
        let info_c1 = open(NARINFO_ALPN);
        pool.insert(info_key, info_c1.clone());
        let (ig1, guard_i1) = pool.get(info_key).expect("first narinfo acquire");
        let (ig2, guard_i2) = pool.get(info_key).expect("narinfo stays capped at 1");
        assert_eq!(ig1.stable_id(), info_c1.stable_id());
        assert_eq!(ig2.stable_id(), info_c1.stable_id());
        assert_eq!(pool.active_counts(info_key), vec![2]);
        drop((guard_i1, guard_i2));
        assert_eq!(pool.active_counts(info_key), vec![0]);

        let info_c2 = open(NARINFO_ALPN);
        pool.insert(info_key, info_c2.clone());
        assert_eq!(pool.connection_ids(info_key), vec![info_c2.stable_id()]);

        // mark_single_stream clears all pooled connections for that key only.
        pool.mark_single_stream(nar_key);
        assert!(pool.connection_ids(nar_key).is_empty());
        assert!(pool.is_single_stream(nar_key, Instant::now()));
        assert_eq!(pool.connection_ids(info_key), vec![info_c2.stable_id()]);

        pool.clear();
        server_task.abort();
    }
}
