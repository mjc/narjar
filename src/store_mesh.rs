//! HTTP exchange with nix-store-mesh peers.
//!
//! The integration stays down until serve has a host map or a listen address.
//! A host map makes `127.0.0.1:9740` a loopback substituter: Nix asks for a
//! narinfo, and the NAR request goes back to the host that answered. Outbound
//! requests are HTTP/2 and are dialed only when the address is inside the
//! Tailscale ranges. A listen address publishes shareable paths over HTTP/2.
//! Inbound access stays source-IP allowlisted unless autodiscovery is explicitly
//! enabled, which authorizes private LAN and Tailscale source ranges.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::{Future, poll_fn},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::Poll,
    thread,
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use mdns_sd::{DaemonEvent, DaemonStatus, ServiceDaemon, ServiceEvent};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore, watch},
};
use ureq::{
    Agent, Error as UreqError,
    config::Config,
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};

use crate::{
    cache::{
        narinfo::{MAX_NARINFO_BYTES, NarInfoClaims},
        object::{NarFileName, NarHash, NarIdentity, NarRepresentation, NarSize, WireEncoding},
        storage::{Storage, StoreHash},
    },
    discovery::{
        advertisement::{AdvertisedCache, Catalog, SERVICE_TYPES, is_permitted_probe_destination},
        hosting::SelfMdnsNames,
    },
    http_url::HttpUrl,
    peer_share::ShareIndex,
};

mod fill;
use fill::{FillError, FillGate};
pub(crate) use fill::{LocalCache, PeerFill};

pub(crate) const DEFAULT_PORT: u16 = 9722;
pub(crate) const SUBSTITUTER_PORT: u16 = 9740;
const NAR_CHUNK: usize = 64 * 1024;
const NAR_SLAB_BYTES: usize = NAR_CHUNK * 4;
// RFC 9113-compliant frame limit; h2 automatically caps outgoing DATA frames
// to whatever SETTINGS_MAX_FRAME_SIZE the remote peer advertises (16 KiB default).
const MESH_H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
// Flow-control windows bound unread buffered data per stream and per connection
// (even with up to 64 concurrent streams, connection buffering stays capped at 4 MiB).
const MESH_H2_INITIAL_WINDOW_SIZE: u32 = 1024 * 1024;
const MESH_H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
const MAX_H2_CONNS_PER_HOST: usize = 2;
// 8 * 64 KiB = 512 KiB max buffered per active NAR stream for encoder/h2 overlap.
const NAR_STREAM_CHANNEL_CAPACITY: usize = 8;
const SUBSTITUTER_CACHE_INFO: &[u8] = b"StoreDir: /nix/store\nWantMassQuery: 0\nPriority: 35\n";
const MESH_LISTENER_CACHE_INFO: &[u8] = b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 50\n";
const NAR_TAIL_BYTES: usize = 64 * 1024;
const SUBSTITUTER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const SUBSTITUTER_KEEP_ALIVE_IDLE: Duration = Duration::from_secs(30);
const MAX_SUBSTITUTER_CONNECTIONS: usize = 128;
const MAX_PEER_FETCHES: usize = 64;
const MAX_BLOCKING_PEER_IO: usize = 16;
const MAX_PEER_FILLS: usize = 16;
/// Bound all provider supplied candidates before they enter a lookup phase.
pub(crate) const MAX_PEER_PROVIDER_CANDIDATES: usize = 64;
const MAX_CONCURRENT_MDNS_DECODERS: usize = 1;
const MIN_PEER_ATTEMPT_WINDOW: Duration = Duration::from_millis(200);
// Let discoveries already completing at the request boundary flush their final candidates.
const PEER_DISCOVERY_DRAIN_GRACE: Duration = Duration::from_millis(50);
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const PEER_BACKOFF: Duration = Duration::from_secs(60);
const MAX_NAR_ROUTES: usize = 4096;
/// Routes are in-memory hints and may be evicted sooner. Only a dedicated
/// cache with peer read-through can retain the bytes across restarts.
pub(crate) const NAR_ROUTE_TTL: Duration = Duration::from_secs(60 * 86400 + 3600);
#[cfg_attr(not(test), allow(dead_code))]
const DEFAULT_MAX_NAR_BYTES: u64 = 17_179_869_184;
const MAX_MDNS_CACHES: usize = 64;
const MAX_MDNS_MESH_ADDRESSES: usize = 4;
const STORE_MESH_SERVICE_TYPE: &str = "_narjar-store-mesh._tcp.local.";
const OUTSIDE_MESH_RANGES: &str = "mesh address is outside the private LAN and tailscale ranges";
const ALLOW_REFRESH: Duration = Duration::from_secs(60);
const ALLOW_RETRY: Duration = Duration::from_secs(5);

fn jittered_peer_backoff(_key: &str, base: Duration) -> Duration {
    crate::retry::randomized_delay(base)
}

pub(crate) fn substituter_socket() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), SUBSTITUTER_PORT)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshHost {
    name: String,
    target: HostTarget,
    fetch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostTarget {
    Socket(SocketAddr),
    Name { host: String, port: u16 },
}

#[derive(Clone, Debug)]
pub(crate) struct MeshSettings {
    pub(crate) hosts: Vec<MeshHost>,
    pub(crate) listen: Option<SocketAddr>,
    pub(crate) mdns_enabled: bool,
    pub(crate) autodiscover_enabled: bool,
    pub(crate) stall_timeout: Duration,
    pub(crate) substituter: SocketAddr,
    pub(crate) max_nar_bytes: u64,
    pub(crate) max_encoded_nar_bytes: u64,
    pub(crate) max_decoder_memory_bytes: u64,
}

impl MeshHost {
    fn literal_ip(&self) -> Option<IpAddr> {
        match self.target {
            HostTarget::Socket(addr) => Some(addr.ip()),
            HostTarget::Name { .. } => None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn socket(&self) -> Option<SocketAddr> {
        match self.target {
            HostTarget::Socket(addr) => Some(addr),
            HostTarget::Name { .. } => None,
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn fetch_enabled(&self) -> bool {
        self.fetch
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MeshResourceLimits {
    pub(crate) max_nar_bytes: u64,
    pub(crate) max_encoded_nar_bytes: u64,
    pub(crate) max_decoder_memory_bytes: u64,
}

impl Default for MeshResourceLimits {
    fn default() -> Self {
        Self {
            max_nar_bytes: DEFAULT_MAX_NAR_BYTES,
            max_encoded_nar_bytes: DEFAULT_MAX_NAR_BYTES,
            max_decoder_memory_bytes: 128 * 1024 * 1024,
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn settings_from_cli(
    hosts: &[String],
    listen: Option<&str>,
    mdns_enabled: bool,
    stall_timeout: Duration,
) -> Result<Option<MeshSettings>, String> {
    settings_from_cli_with_allow_and_resource_limits(
        hosts,
        &[],
        listen,
        mdns_enabled,
        false,
        stall_timeout,
        MeshResourceLimits::default(),
    )
}

pub(crate) fn settings_from_cli_with_allow_and_resource_limits(
    hosts: &[String],
    allow: &[String],
    listen: Option<&str>,
    mdns_enabled: bool,
    autodiscover_enabled: bool,
    stall_timeout: Duration,
    limits: MeshResourceLimits,
) -> Result<Option<MeshSettings>, String> {
    settings_from_cli_with_providers(
        hosts,
        allow,
        listen,
        (mdns_enabled, autodiscover_enabled),
        stall_timeout,
        limits,
        false,
    )
}

pub(crate) fn settings_from_cli_with_providers(
    hosts: &[String],
    allow: &[String],
    listen: Option<&str>,
    discovery: (bool, bool),
    stall_timeout: Duration,
    limits: MeshResourceLimits,
    provider_enabled: bool,
) -> Result<Option<MeshSettings>, String> {
    let (mdns_enabled, autodiscover_enabled) = discovery;
    if hosts.is_empty()
        && allow.is_empty()
        && listen.is_none()
        && !mdns_enabled
        && !autodiscover_enabled
        && !provider_enabled
    {
        return Ok(None);
    }
    if stall_timeout.is_zero() {
        return Err("store mesh stall timeout must be non-zero".to_owned());
    }
    let mut parsed = Vec::with_capacity(hosts.len() + allow.len());
    let mut seen = BTreeSet::new();
    for spec in hosts {
        let host = parse_host(spec)?;
        if !seen.insert(host.name().to_owned()) {
            return Err(format!("store mesh host {} is listed twice", host.name()));
        }
        parsed.push(host);
    }
    for spec in allow {
        let host = parse_allow(spec)?;
        if !seen.insert(host.name().to_owned()) {
            return Err(format!("store mesh host {} is listed twice", host.name()));
        }
        parsed.push(host);
    }
    let listen = listen.map(parse_listen).transpose()?;
    Ok(Some(MeshSettings {
        hosts: parsed,
        listen,
        mdns_enabled,
        autodiscover_enabled,
        stall_timeout,
        substituter: substituter_socket(),
        max_nar_bytes: limits.max_nar_bytes,
        max_encoded_nar_bytes: limits.max_encoded_nar_bytes,
        max_decoder_memory_bytes: limits.max_decoder_memory_bytes,
    }))
}

pub(crate) fn parse_host(spec: &str) -> Result<MeshHost, String> {
    parse_peer(spec, true)
}

pub(crate) fn parse_allow(spec: &str) -> Result<MeshHost, String> {
    parse_peer(spec, false)
}

fn parse_peer(spec: &str, fetch: bool) -> Result<MeshHost, String> {
    let Some((name, target)) = spec.split_once('=') else {
        return Err(format!("store mesh host must be NAME=TARGET: {spec}"));
    };
    if !valid_token(name) {
        return Err(format!("store mesh host name is invalid: {name}"));
    }
    Ok(MeshHost {
        name: name.to_owned(),
        target: parse_target(target)?,
        fetch,
    })
}

fn parse_listen(value: &str) -> Result<SocketAddr, String> {
    value
        .parse()
        .map_err(|_| format!("store mesh listen address is invalid: {value}"))
}

fn parse_target(target: &str) -> Result<HostTarget, String> {
    if target.is_empty() {
        return Err("store mesh target is empty".to_owned());
    }
    if let Some(rest) = target.strip_prefix('[') {
        let (addr, port) = split_bracket(rest)?;
        let ip = addr
            .parse()
            .map_err(|_| format!("store mesh address is invalid: {target}"))?;
        return Ok(HostTarget::Socket(SocketAddr::new(ip, port)));
    }
    if target.matches(':').count() > 1 {
        return Err(format!("store mesh IPv6 address needs brackets: {target}"));
    }
    if let Some((host, port_text)) = target.rsplit_once(':')
        && let Ok(port) = port_text.parse::<u16>()
        && port != 0
    {
        return host_target(host, port);
    }
    host_target(target, DEFAULT_PORT)
}

fn split_bracket(rest: &str) -> Result<(&str, u16), String> {
    let Some((addr, after)) = rest.split_once(']') else {
        return Err("store mesh IPv6 address needs brackets".to_owned());
    };
    if addr.is_empty() {
        return Err("store mesh address is invalid".to_owned());
    }
    if after.is_empty() {
        return Ok((addr, DEFAULT_PORT));
    }
    let Some(port_text) = after.strip_prefix(':') else {
        return Err("store mesh address is invalid".to_owned());
    };
    let port = port_text
        .parse::<u16>()
        .map_err(|_| "store mesh port is invalid".to_owned())?;
    if port == 0 {
        return Err("store mesh port is invalid".to_owned());
    }
    Ok((addr, port))
}

fn host_target(host: &str, port: u16) -> Result<HostTarget, String> {
    if host.is_empty() {
        return Err("store mesh target is empty".to_owned());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(HostTarget::Socket(SocketAddr::new(ip, port)));
    }
    if !valid_token(host) {
        return Err(format!("store mesh target is invalid: {host}"));
    }
    Ok(HostTarget::Name {
        host: host.to_owned(),
        port,
    })
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.'
        })
}

pub(crate) fn is_tailscale(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(addr) => {
            let octets = addr.octets();
            octets[0] == 100 && (octets[1] & 0xc0) == 0x40
        }
        IpAddr::V6(addr) => {
            let segments = addr.segments();
            segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
        }
    }
}

pub(crate) fn is_lan_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(addr) => addr.is_private(),
        IpAddr::V6(addr) => {
            let segments = addr.segments();
            let is_ula = (segments[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
            (is_ula && !is_tailscale(ip)) || is_link_local
        }
    }
}

pub(crate) fn is_mesh_addr(ip: IpAddr) -> bool {
    is_lan_private(ip) || is_tailscale(ip)
}

pub(crate) fn choose_addr(addrs: &[SocketAddr]) -> Result<SocketAddr, String> {
    addrs
        .iter()
        .copied()
        .find(|addr| is_lan_private(addr.ip()))
        .or_else(|| addrs.iter().copied().find(|addr| is_tailscale(addr.ip())))
        .ok_or_else(|| OUTSIDE_MESH_RANGES.to_owned())
}

/// Dial only after [`choose_addr`] accepts the address.
///
/// The closure is the dial. Addresses outside the private LAN and Tailscale
/// ranges return before the closure runs, and private LAN addresses are chosen
/// before Tailscale addresses when both are present.
#[cfg(test)]
pub(crate) fn dial_resolved<T>(
    addrs: &[SocketAddr],
    connect: impl FnOnce(SocketAddr) -> Result<T, String>,
) -> Result<T, String> {
    connect(choose_addr(addrs)?)
}

pub(crate) fn source_allowed(ip: IpAddr, hosts: &[MeshHost]) -> bool {
    let canonical = ip.to_canonical();
    is_mesh_addr(canonical)
        && hosts
            .iter()
            .any(|host| host.literal_ip().map(|addr| addr.to_canonical()) == Some(canonical))
}

fn client_allowed(ip: IpAddr, hosts: &[MeshHost], resolved: &[IpAddr], autodiscover: bool) -> bool {
    let canonical = ip.to_canonical();
    is_mesh_addr(canonical)
        && (source_allowed(canonical, hosts)
            || resolved.iter().any(|addr| addr.to_canonical() == canonical)
            || autodiscover)
}

pub(crate) fn fetch_targets<'a>(hosts: &'a [MeshHost], own: &[u8]) -> Vec<&'a MeshHost> {
    hosts
        .iter()
        .filter(|host| host.fetch_enabled() && host.name().as_bytes() != own)
        .collect()
}

fn own_hostname() -> Vec<u8> {
    rustix::system::uname().nodename().to_bytes().to_vec()
}

fn substituter_line(addr: SocketAddr) -> String {
    format!("narjar: peer substituter http://{addr}")
}

enum FetchMode {
    Http,
    #[cfg(test)]
    Script(HostScript),
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScriptReply {
    Miss,
    Body(Vec<u8>),
    Pending,
}

#[cfg(test)]
type HostScript = Arc<dyn Fn(&MeshHost, &str) -> Result<ScriptReply, String> + Send + Sync>;

struct NameAllow {
    by_host: BTreeMap<String, Vec<IpAddr>>,
    refreshed: Instant,
    retry_soon: bool,
}

#[derive(Clone)]
struct PooledH2Client {
    id: u64,
    sender: h2::client::SendRequest<Bytes>,
    active: Arc<AtomicUsize>,
}

struct ActiveStreamGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ConnectGuard {
    pool: Option<Arc<Mutex<Http2Pool>>>,
    host: String,
}

impl ConnectGuard {
    fn commit(mut self, sender: h2::client::SendRequest<Bytes>) -> (u64, ActiveStreamGuard) {
        let pool = self.pool.take().expect("connect guard already consumed");
        locked(&pool).finish_connect(&self.host, sender)
    }
}

impl Drop for ConnectGuard {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            locked(&pool).cancel_connect(&self.host);
        }
    }
}

enum PoolAction {
    Reuse {
        id: u64,
        sender: h2::client::SendRequest<Bytes>,
        active: ActiveStreamGuard,
    },
    Connect(ConnectGuard),
    Wait(watch::Receiver<u64>),
}

struct HostH2Pool {
    conns: Vec<PooledH2Client>,
    connecting: usize,
    notify: watch::Sender<u64>,
}

impl Default for HostH2Pool {
    fn default() -> Self {
        let (notify, _) = watch::channel(0);
        Self {
            conns: Vec::new(),
            connecting: 0,
            notify,
        }
    }
}

impl HostH2Pool {
    fn wake_waiters(&self) {
        self.notify
            .send_modify(|version| *version = version.wrapping_add(1));
    }
}

#[derive(Default)]
struct Http2Pool {
    next_id: u64,
    hosts: BTreeMap<String, HostH2Pool>,
}

impl Http2Pool {
    fn select_or_reserve(
        &mut self,
        host: &str,
        allow_expand: bool,
        pool: &Arc<Mutex<Http2Pool>>,
    ) -> PoolAction {
        let entry = self.hosts.entry(host.to_owned()).or_default();
        let least_active = entry
            .conns
            .iter()
            .map(|conn| (conn, conn.active.load(Ordering::Acquire)))
            .min_by_key(|(_, active)| *active);
        match least_active {
            Some((conn, min_active)) => {
                let should_expand = allow_expand
                    && min_active >= 1
                    && entry.conns.len() + entry.connecting < MAX_H2_CONNS_PER_HOST;
                if should_expand {
                    entry.connecting += 1;
                    PoolAction::Connect(ConnectGuard {
                        pool: Some(Arc::clone(pool)),
                        host: host.to_owned(),
                    })
                } else {
                    conn.active.fetch_add(1, Ordering::AcqRel);
                    PoolAction::Reuse {
                        id: conn.id,
                        sender: conn.sender.clone(),
                        active: ActiveStreamGuard {
                            active: Arc::clone(&conn.active),
                        },
                    }
                }
            }
            None => {
                let can_connect = if allow_expand {
                    entry.connecting < MAX_H2_CONNS_PER_HOST
                } else {
                    entry.connecting == 0
                };
                if can_connect {
                    entry.connecting += 1;
                    PoolAction::Connect(ConnectGuard {
                        pool: Some(Arc::clone(pool)),
                        host: host.to_owned(),
                    })
                } else {
                    PoolAction::Wait(entry.notify.subscribe())
                }
            }
        }
    }

    fn finish_connect(
        &mut self,
        host: &str,
        sender: h2::client::SendRequest<Bytes>,
    ) -> (u64, ActiveStreamGuard) {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let active = Arc::new(AtomicUsize::new(1));
        let entry = self.hosts.entry(host.to_owned()).or_default();
        entry.connecting = entry.connecting.saturating_sub(1);
        if entry.conns.len() >= MAX_H2_CONNS_PER_HOST
            && let Some(pos) = entry
                .conns
                .iter()
                .enumerate()
                .min_by_key(|(_, conn)| conn.active.load(Ordering::Acquire))
                .map(|(pos, _)| pos)
        {
            entry.conns.remove(pos);
        }
        entry.conns.push(PooledH2Client {
            id,
            sender,
            active: Arc::clone(&active),
        });
        entry.wake_waiters();
        (id, ActiveStreamGuard { active })
    }

    fn cancel_connect(&mut self, host: &str) {
        if let Some(entry) = self.hosts.get_mut(host) {
            entry.connecting = entry.connecting.saturating_sub(1);
            entry.wake_waiters();
            if entry.conns.is_empty() && entry.connecting == 0 {
                self.hosts.remove(host);
            }
        }
    }

    fn has_conns(&self, host: &str) -> bool {
        self.hosts
            .get(host)
            .is_some_and(|entry| !entry.conns.is_empty())
    }

    #[cfg(test)]
    fn insert(&mut self, host: String, sender: h2::client::SendRequest<Bytes>) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let entry = self.hosts.entry(host).or_default();
        if entry.conns.len() >= MAX_H2_CONNS_PER_HOST {
            entry.conns.remove(0);
        }
        entry.conns.push(PooledH2Client {
            id,
            sender,
            active: Arc::new(AtomicUsize::new(0)),
        });
        entry.wake_waiters();
        id
    }

    fn evict_if_id(&mut self, host: &str, id: u64) {
        if let Some(entry) = self.hosts.get_mut(host) {
            let before = entry.conns.len();
            entry.conns.retain(|existing| existing.id != id);
            if entry.conns.len() != before {
                entry.wake_waiters();
            }
            if entry.conns.is_empty() && entry.connecting == 0 {
                self.hosts.remove(host);
            }
        }
    }

    fn remove(&mut self, host: &str) {
        if let Some(entry) = self.hosts.get_mut(host) {
            entry.conns.clear();
            entry.wake_waiters();
            if entry.connecting == 0 {
                self.hosts.remove(host);
            }
        }
    }
}

struct MeshState {
    hosts: Vec<MeshHost>,
    autodiscover: bool,
    own: Vec<u8>,
    allow: Mutex<NameAllow>,
    usable: Mutex<BTreeSet<String>>,
    probing: Mutex<BTreeSet<String>>,
    peer_backoff: Mutex<BTreeMap<String, Instant>>,
    http2_pool: Arc<Mutex<Http2Pool>>,
    routes: Arc<Mutex<MeshRoutes>>,
    substituter_connections: Arc<Semaphore>,
    peer_fetches: Arc<Semaphore>,
    blocking_peer_io: Arc<Semaphore>,
    peer_fills: Arc<Semaphore>,
    mdns_decoders: Arc<Semaphore>,
    mdns_catalog: Arc<MdnsCatalog>,
    peer_providers: Vec<Arc<dyn PeerProvider>>,
    external_discoveries: Arc<Mutex<BTreeMap<String, Arc<ExternalDiscovery>>>>,
    fetch: FetchMode,
    stall: Duration,
    connect_timeout: Duration,
    max_nar_bytes: u64,
    max_encoded_nar_bytes: u64,
    max_decoder_memory_bytes: u64,
    local_storage: Option<LocalCache>,
    fill_gate: Arc<FillGate>,
    metrics: Arc<crate::cache::metrics::Metrics>,
    index: Option<Arc<ShareIndex>>,
}

#[derive(Clone)]
struct MeshNarRoute {
    provider: NarProvider,
    upstream_url: String,
    identity: NarIdentity,
    representation: NarRepresentation,
    external_fallbacks: Vec<Arc<dyn PeerNarFetcher>>,
}

#[derive(Default)]
struct ExternalDiscovery {
    pending: AtomicUsize,
    changed: Notify,
}

impl ExternalDiscovery {
    fn begin(&self) {
        self.pending.fetch_add(1, Ordering::AcqRel);
    }

    fn finish(&self) {
        self.pending.fetch_sub(1, Ordering::AcqRel);
        self.changed.notify_waiters();
    }
}

impl MeshNarRoute {
    fn local(identity: NarIdentity) -> Self {
        Self {
            provider: NarProvider::Local,
            upstream_url: String::new(),
            identity,
            representation: NarRepresentation::Raw(identity),
            external_fallbacks: Vec::new(),
        }
    }
}

#[derive(Clone)]
enum NarProvider {
    Mesh(MeshHost),
    Mdns(MdnsCache),
    External(Arc<dyn PeerNarFetcher>),
    Local,
}

#[derive(Debug)]
enum PeerTransferFailure {
    Peer(String),
    Downstream(String),
}

impl PeerTransferFailure {
    fn is_peer_failure(&self) -> bool {
        matches!(self, Self::Peer(_))
    }
}

fn should_invalidate_peer_route(error: &PeerTransferFailure) -> bool {
    error.is_peer_failure()
}

impl std::fmt::Display for PeerTransferFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Peer(error) | Self::Downstream(error) => formatter.write_str(error),
        }
    }
}

impl From<String> for PeerTransferFailure {
    fn from(error: String) -> Self {
        Self::Peer(error)
    }
}

pub(crate) type PeerProviderFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

/// A provider that can find a raw NAR for a store hash.
///
/// Implementations own discovery and transport details. The substituter still
/// validates the returned narinfo and verifies the raw NAR before releasing
/// its withheld tail to Nix.
pub(crate) trait PeerProvider: Send + Sync {
    fn source(&self) -> crate::cache::metrics::PeerSubstituterSource;

    fn lookup<'a>(&'a self, hash: &'a StoreHash)
    -> PeerProviderFuture<'a, Option<PeerProviderHit>>;

    /// Return independently retryable candidates. The default keeps existing
    /// providers source-compatible while providers with multiple transports
    /// can expose each endpoint to the common coordinator.
    fn lookup_candidates<'a>(
        &'a self,
        hash: &'a StoreHash,
    ) -> PeerProviderFuture<'a, Vec<PeerProviderHit>> {
        Box::pin(async move { Ok(self.lookup(hash).await?.into_iter().collect()) })
    }

    /// Stream candidates as independent discovery transports produce them.
    /// The default adapts the bounded batch API for existing providers.
    fn discover<'a>(
        &'a self,
        hash: &'a StoreHash,
        sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
    ) -> PeerProviderFuture<'a, ()> {
        Box::pin(async move {
            match self.lookup_candidates(hash).await {
                Ok(hits) => {
                    for hit in hits.into_iter().take(MAX_PEER_PROVIDER_CANDIDATES) {
                        if sender.send(PeerProviderCandidate::Hit(hit)).await.is_err() {
                            break;
                        }
                    }
                    Ok(())
                }
                Err(error) => {
                    let _ = sender.send(PeerProviderCandidate::Failure).await;
                    Err(error)
                }
            }
        })
    }
}

pub(crate) enum PeerProviderCandidate {
    Hit(PeerProviderHit),
    Failure,
}

/// A peer response that the substituter can validate and route to later.
pub(crate) struct PeerProviderHit {
    pub(crate) narinfo: Vec<u8>,
    pub(crate) fetcher: Arc<dyn PeerNarFetcher>,
}

/// Streams raw NAR bytes into the substituter's bounded verification path.
pub(crate) trait PeerNarFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        identity: NarIdentity,
        output: &'a mut (dyn AsyncWrite + Unpin + Send),
        timeout: Duration,
    ) -> PeerProviderFuture<'a, ()>;

    fn supports_chunk_fetch(&self) -> bool {
        false
    }

    fn fetch_chunks<'a>(
        &'a self,
        _identity: NarIdentity,
        _tx: tokio::sync::mpsc::Sender<Vec<Bytes>>,
        _timeout: Duration,
    ) -> PeerProviderFuture<'a, ()> {
        Box::pin(async { Err("chunked peer NAR fetch is unsupported".to_owned()) })
    }
}

struct MeshRouteEntry {
    route: MeshNarRoute,
    expires_at: Instant,
    last_used: u64,
}

#[derive(Default)]
struct MeshRoutes {
    entries: BTreeMap<String, MeshRouteEntry>,
    next_use: u64,
}

impl MeshRoutes {
    fn insert(&mut self, path: String, route: MeshNarRoute, now: Instant) {
        self.insert_until(path, route, now, now + NAR_ROUTE_TTL);
    }

    fn insert_until(
        &mut self,
        path: String,
        route: MeshNarRoute,
        now: Instant,
        expires_at: Instant,
    ) {
        self.expire(now);
        if expires_at <= now {
            return;
        }
        if self.entries.len() >= MAX_NAR_ROUTES
            && !self.entries.contains_key(&path)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(path, _)| path.clone())
        {
            self.entries.remove(&oldest);
        }
        let last_used = self.next_use;
        self.next_use = self.next_use.wrapping_add(1);
        self.entries.insert(
            path,
            MeshRouteEntry {
                route,
                expires_at,
                last_used,
            },
        );
    }

    fn get(&mut self, path: &str, now: Instant) -> Option<MeshNarRoute> {
        self.expire(now);
        let entry = self.entries.get_mut(path)?;
        entry.last_used = self.next_use;
        self.next_use = self.next_use.wrapping_add(1);
        Some(entry.route.clone())
    }

    fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    fn remove(&mut self, path: &str) {
        self.entries.remove(path);
    }
}

#[derive(Clone)]
struct MdnsCache {
    fullname: String,
    cache: AdvertisedCache,
    #[cfg(test)]
    allow_loopback_for_test: bool,
}

struct MdnsCatalog {
    caches: Mutex<BTreeMap<String, MdnsCache>>,
    backoff: Mutex<BTreeMap<String, Instant>>,
    self_names: SelfMdnsNames,
    public_origin: Option<String>,
    listener: SocketAddr,
    mesh_peers: Mutex<BTreeMap<String, Vec<MeshHost>>>,
    autodiscover_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AdvertisedMeshPeer {
    hosts: Vec<MeshHost>,
}

#[derive(Default)]
struct MeshPeerCatalog {
    peers: BTreeMap<String, AdvertisedMeshPeer>,
}

impl MeshPeerCatalog {
    fn record(&mut self, event: ServiceEvent) {
        match event {
            ServiceEvent::ServiceResolved(service) => {
                self.peers.remove(service.get_fullname());
                if let Ok(peer) = AdvertisedMeshPeer::try_from(service.as_ref()) {
                    self.peers.insert(service.get_fullname().to_owned(), peer);
                    while self.peers.len() > MAX_MDNS_CACHES {
                        let Some(first) = self.peers.keys().next().cloned() else {
                            break;
                        };
                        self.peers.remove(&first);
                    }
                }
            }
            ServiceEvent::ServiceRemoved(_, fullname) => {
                self.peers.remove(&fullname);
            }
            _ => {}
        }
    }
}

impl TryFrom<&mdns_sd::ResolvedService> for AdvertisedMeshPeer {
    type Error = &'static str;

    fn try_from(service: &mdns_sd::ResolvedService) -> Result<Self, Self::Error> {
        if service.ty_domain != STORE_MESH_SERVICE_TYPE
            || service.get_property_val_str("narjar") != Some("1")
            || service.get_property_val_str("store-mesh") != Some("1")
            || !service.is_valid()
            || service.get_fullname().len() > 255
        {
            return Err("unsupported store-mesh advertisement");
        }
        let name = service
            .get_hostname()
            .trim_end_matches('.')
            .strip_suffix(".local")
            .ok_or("store-mesh hostname is not local")?;
        if !valid_token(name) {
            return Err("invalid store-mesh hostname");
        }
        let hosts = service
            .get_addresses()
            .iter()
            .filter_map(|address| scoped_socket_address(address, service.get_port()))
            .filter(|address| is_mesh_addr(address.ip()))
            .take(MAX_MDNS_MESH_ADDRESSES)
            .map(|address| MeshHost {
                name: name.to_owned(),
                target: HostTarget::Socket(address),
                fetch: true,
            })
            .collect::<Vec<_>>();
        if hosts.is_empty() {
            return Err("store-mesh advertisement has no private address");
        }
        Ok(Self { hosts })
    }
}

#[derive(Debug)]
struct MdnsResolver {
    addresses: Vec<SocketAddr>,
    listener: SocketAddr,
    #[cfg(test)]
    allow_loopback_for_test: bool,
}

impl MdnsResolver {
    fn for_cache(cache: &MdnsCache, listener: SocketAddr) -> Self {
        Self {
            addresses: cache.cache.addresses.clone(),
            listener,
            #[cfg(test)]
            allow_loopback_for_test: cache.allow_loopback_for_test,
        }
    }

    fn permitted_addresses(
        &self,
        addresses: &ResolvedSocketAddrs,
    ) -> Result<ResolvedSocketAddrs, UreqError> {
        let listeners = listener_addresses(self.listener);
        let mut permitted = self.empty();
        for address in addresses.iter().copied().take(16) {
            if matches_listener_address(address, &listeners) {
                continue;
            }
            #[cfg(test)]
            if self.allow_loopback_for_test {
                permitted.push(address);
                continue;
            }
            if is_permitted_probe_destination(address.ip()) {
                permitted.push(address);
            }
        }
        if permitted.is_empty() {
            Err(UreqError::HostNotFound)
        } else {
            Ok(permitted)
        }
    }
}

impl Resolver for MdnsResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, UreqError> {
        let addresses = if uri
            .host()
            .is_some_and(|host| host.to_ascii_lowercase().ends_with(".local"))
        {
            let mut resolved = self.empty();
            self.addresses
                .iter()
                .copied()
                .take(16)
                .for_each(|address| resolved.push(address));
            resolved
        } else {
            DefaultResolver::default().resolve(uri, config, timeout)?
        };
        self.permitted_addresses(&addresses)
    }
}

#[derive(Debug)]
struct MdnsHttpResponse {
    status: u16,
    content_length: Option<u64>,
    body: Vec<u8>,
}

enum MdnsFetchError {
    LocalCapacity,
    Deadline,
    Peer,
}

fn bounded_connect_timeout(remaining: Duration, cap: Duration) -> (Duration, bool) {
    if remaining > cap {
        (cap, true)
    } else {
        (remaining, false)
    }
}

fn mdns_ureq_error(error: UreqError) -> MdnsFetchError {
    mdns_ureq_error_with_cap(error, false)
}

fn mdns_ureq_error_with_cap(error: UreqError, capped_connect: bool) -> MdnsFetchError {
    match error {
        UreqError::Timeout(ureq::Timeout::Connect) if capped_connect => MdnsFetchError::Peer,
        UreqError::Timeout(_) => MdnsFetchError::Deadline,
        _ => MdnsFetchError::Peer,
    }
}

fn parse_content_length(headers: &http::HeaderMap) -> Result<Option<u64>, String> {
    let mut parsed = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH).iter() {
        let current = value
            .to_str()
            .map_err(|error| format!("invalid content-length: {error}"))?
            .parse::<u64>()
            .map_err(|error| format!("invalid content-length: {error}"))?;
        if parsed.is_some_and(|previous| previous != current) {
            return Err("conflicting content-length headers".to_owned());
        }
        parsed = Some(current);
    }
    Ok(parsed)
}

async fn fetch_mdns_bytes(
    cache: MdnsCache,
    url: HttpUrl,
    limit: usize,
    timeout: Duration,
    blocking_fetches: &Arc<Semaphore>,
    listener: SocketAddr,
) -> Result<MdnsHttpResponse, MdnsFetchError> {
    if timeout.is_zero() {
        return Err(MdnsFetchError::Deadline);
    }
    let blocking_permit = Arc::clone(blocking_fetches)
        .try_acquire_owned()
        .map_err(|_| MdnsFetchError::LocalCapacity)?;
    let (connect_timeout, capped_connect) = bounded_connect_timeout(timeout, PEER_CONNECT_TIMEOUT);
    tokio::task::spawn_blocking(move || {
        let _blocking_permit = blocking_permit;
        let agent = Agent::with_parts(
            Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_global(Some(timeout))
                .timeout_resolve(Some(timeout))
                .timeout_connect(Some(connect_timeout))
                .build(),
            DefaultConnector::default(),
            MdnsResolver::for_cache(&cache, listener),
        );
        let mut response = agent
            .get(url.as_str())
            .header("Accept-Encoding", "identity")
            .call()
            .map_err(|error| mdns_ureq_error_with_cap(error, capped_connect))?;
        let content_length =
            parse_content_length(response.headers()).map_err(|_| MdnsFetchError::Peer)?;
        let content_encoding = response
            .headers()
            .get("content-encoding")
            .and_then(|value| value.to_str().ok());
        if content_encoding.is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
            || content_length.is_some_and(|length| length > limit as u64)
        {
            return Err(MdnsFetchError::Peer);
        }
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .with_config()
            .limit(limit as u64)
            .read_to_vec()
            .map_err(mdns_ureq_error)?;
        Ok(MdnsHttpResponse {
            status,
            content_length,
            body,
        })
    })
    .await
    .map_err(|_| MdnsFetchError::Peer)?
}

impl MdnsCatalog {
    fn new(
        self_names: SelfMdnsNames,
        public_origin: Option<String>,
        listener: SocketAddr,
        autodiscover_enabled: bool,
    ) -> Self {
        Self {
            caches: Mutex::new(BTreeMap::new()),
            backoff: Mutex::new(BTreeMap::new()),
            self_names,
            public_origin: public_origin.map(|origin| origin.to_ascii_lowercase()),
            listener,
            mesh_peers: Mutex::new(BTreeMap::new()),
            autodiscover_enabled,
        }
    }

    fn replace(&self, catalog: &Catalog) {
        let mut caches = locked(&self.caches);
        let mut next = BTreeMap::new();
        for (fullname, cache) in catalog.instances().take(MAX_MDNS_CACHES) {
            next.insert(
                fullname.to_ascii_lowercase(),
                MdnsCache {
                    fullname: fullname.to_owned(),
                    cache: cache.clone(),
                    #[cfg(test)]
                    allow_loopback_for_test: false,
                },
            );
        }
        *caches = next;
    }

    fn replace_mesh(&self, catalog: &MeshPeerCatalog) {
        let mut peers = locked(&self.mesh_peers);
        *peers = catalog
            .peers
            .iter()
            .take(MAX_MDNS_CACHES)
            .map(|(fullname, peer)| (fullname.to_ascii_lowercase(), peer.hosts.clone()))
            .collect();
    }

    fn mesh_candidates(&self, own: &[u8]) -> Vec<MeshHost> {
        let listeners = listener_addresses(self.listener);
        locked(&self.mesh_peers)
            .values()
            .flat_map(|hosts| hosts.iter())
            .filter(|host| host.name().as_bytes() != own)
            .filter(|host| {
                host.socket()
                    .is_some_and(|addr| !matches_listener_address(addr, &listeners))
            })
            .map(|host| {
                let mut host = host.clone();
                host.name = format!(
                    "{}@{}",
                    host.name,
                    host.socket().expect("socket filtered above")
                );
                host
            })
            .collect()
    }

    fn candidates(&self, now: Instant) -> Vec<MdnsCache> {
        let self_names = locked(&self.self_names);
        let caches = locked(&self.caches);
        if caches.is_empty() {
            return Vec::new();
        }
        let listeners = listener_addresses(self.listener);
        caches
            .values()
            .filter(|candidate| !self.is_self(candidate, &self_names, &listeners))
            .filter(|candidate| {
                !locked(&self.backoff)
                    .get(&candidate.fullname.to_ascii_lowercase())
                    .is_some_and(|until| *until > now)
            })
            .cloned()
            .collect()
    }

    fn is_self(
        &self,
        candidate: &MdnsCache,
        names: &BTreeSet<String>,
        listeners: &[SocketAddr],
    ) -> bool {
        if names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&candidate.fullname))
        {
            return true;
        }
        if self
            .public_origin
            .as_deref()
            .is_some_and(|origin| candidate.cache.origin.as_str().eq_ignore_ascii_case(origin))
        {
            return true;
        }
        candidate
            .cache
            .addresses
            .iter()
            .any(|address| matches_listener_address(*address, listeners))
    }

    fn back_off(&self, fullname: &str, now: Instant) {
        let mut backoff = locked(&self.backoff);
        backoff.retain(|_, until| *until > now);
        if backoff.len() >= MAX_MDNS_CACHES
            && !backoff.contains_key(&fullname.to_ascii_lowercase())
            && let Some(oldest) = backoff
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(name, _)| name.clone())
        {
            backoff.remove(&oldest);
        }
        let key = fullname.to_ascii_lowercase();
        backoff.insert(key.clone(), now + jittered_peer_backoff(&key, PEER_BACKOFF));
    }
}

fn invalidate_mdns_route(
    catalog: &MdnsCatalog,
    routes: &Mutex<MeshRoutes>,
    fullname: &str,
    route_path: &str,
    now: Instant,
) {
    catalog.back_off(fullname, now);
    locked(routes).remove(route_path);
}

fn invalidate_mdns_transfer_error(
    catalog: &MdnsCatalog,
    routes: &Mutex<MeshRoutes>,
    fullname: &str,
    route_path: &str,
    error: &PeerTransferFailure,
    now: Instant,
) -> bool {
    if !should_invalidate_peer_route(error) {
        return false;
    }
    invalidate_mdns_route(catalog, routes, fullname, route_path, now);
    true
}

struct MdnsBrowser {
    stopping: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl MdnsBrowser {
    fn start(
        catalog: Arc<MdnsCatalog>,
        browse_caches: bool,
        autodiscover: bool,
        listen: Option<SocketAddr>,
    ) -> Result<Self, String> {
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = Arc::clone(&stopping);
        let (started, ready) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("narjar-peer-mdns".to_owned())
            .spawn(move || {
                run_mdns_browser(
                    catalog,
                    browse_caches,
                    autodiscover,
                    listen,
                    worker_stop,
                    started,
                )
            })
            .map_err(|error| format!("cannot start peer mDNS browser: {error}"))?;
        match ready.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(())) => Ok(Self {
                stopping,
                worker: Some(worker),
            }),
            Ok(Err(error)) => {
                let _ = worker.join();
                Err(error)
            }
            Err(_) => {
                stopping.store(true, Ordering::Release);
                let _ = worker.join();
                Err("peer mDNS browser did not start within three seconds".to_owned())
            }
        }
    }
}

impl Drop for MdnsBrowser {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            eprintln!("narjar: peer mDNS browser panicked");
        }
    }
}

fn run_mdns_browser(
    shared: Arc<MdnsCatalog>,
    browse_caches: bool,
    autodiscover: bool,
    listen: Option<SocketAddr>,
    stopping: Arc<std::sync::atomic::AtomicBool>,
    started: mpsc::SyncSender<Result<(), String>>,
) {
    let daemon = match ServiceDaemon::new() {
        Ok(daemon) => daemon,
        Err(error) => {
            let _ = started.send(Err(format!("cannot start peer mDNS daemon: {error}")));
            return;
        }
    };
    let events = match daemon.monitor() {
        Ok(events) => events,
        Err(error) => {
            let _ = started.send(Err(format!("cannot monitor peer mDNS daemon: {error}")));
            let _ = shutdown_mdns(&daemon);
            return;
        }
    };
    let mut service_types = Vec::new();
    if browse_caches {
        service_types.extend(SERVICE_TYPES);
    }
    if autodiscover {
        service_types.push(STORE_MESH_SERVICE_TYPE);
    }
    let receivers = match service_types
        .iter()
        .map(|kind| daemon.browse(kind))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(receivers) => receivers,
        Err(error) => {
            let _ = started.send(Err(format!("cannot browse peer mDNS services: {error}")));
            let _ = shutdown_mdns(&daemon);
            return;
        }
    };
    let registration = if autodiscover {
        listen
            .map(|address| {
                let hostname = own_hostname();
                let hostname = String::from_utf8_lossy(&hostname);
                let hostname = hostname.trim_end_matches('.');
                let instance = format!("narjar-{hostname}");
                let local_hostname = if hostname.ends_with(".local") {
                    format!("{hostname}.")
                } else {
                    format!("{hostname}.local.")
                };
                let addresses = if address.ip().is_unspecified() {
                    String::new()
                } else {
                    address.ip().to_string()
                };
                mdns_sd::ServiceInfo::new(
                    STORE_MESH_SERVICE_TYPE,
                    &instance,
                    &local_hostname,
                    &addresses,
                    address.port(),
                    [("narjar", "1"), ("store-mesh", "1")].as_slice(),
                )
                .and_then(|info| {
                    let info = if address.ip().is_unspecified() {
                        info.enable_addr_auto()
                    } else {
                        info
                    };
                    let fullname = info.get_fullname().to_owned();
                    daemon.register(info).map(|_| fullname)
                })
            })
            .transpose()
    } else {
        Ok(None)
    };
    let registration = match registration {
        Ok(registration) => registration,
        Err(error) => {
            let _ = started.send(Err(format!("cannot advertise store-mesh service: {error}")));
            let _ = shutdown_mdns(&daemon);
            return;
        }
    };
    let _ = started.send(Ok(()));
    let mut catalog = Catalog::new(MAX_MDNS_CACHES);
    let mut mesh_catalog = MeshPeerCatalog::default();
    let mut receiver = 0usize;
    while !stopping.load(Ordering::Acquire) {
        for event in events.try_iter().take(100) {
            if let DaemonEvent::Error(error) = event {
                eprintln!("narjar: peer mDNS browser error: {error}");
            }
        }
        let source = &receivers[receiver % receivers.len()];
        receiver = receiver.wrapping_add(1);
        match source.recv_timeout(Duration::from_millis(50)) {
            Ok(event) => {
                if source_type_is_mesh(&event) {
                    mesh_catalog.record(event);
                    shared.replace_mesh(&mesh_catalog);
                } else {
                    catalog.record(event);
                    shared.replace(&catalog);
                }
            }
            Err(mdns_sd::RecvTimeoutError::Timeout) => {}
            Err(mdns_sd::RecvTimeoutError::Disconnected) => {
                eprintln!("narjar: peer mDNS event stream closed");
                break;
            }
        }
    }
    service_types.iter().for_each(|kind| {
        let _ = daemon.stop_browse(kind);
    });
    if let Some(registration) = registration {
        let _ = daemon.unregister(&registration);
    }
    if let Err(error) = shutdown_mdns(&daemon) {
        eprintln!("narjar: cannot stop peer mDNS browser: {error}");
    }
}

fn shutdown_mdns(daemon: &ServiceDaemon) -> Result<(), String> {
    match daemon
        .shutdown()
        .map_err(|error| error.to_string())?
        .recv_timeout(Duration::from_millis(500))
        .map_err(|error| error.to_string())?
    {
        DaemonStatus::Shutdown => Ok(()),
        _ => Err("peer mDNS daemon did not shut down".to_owned()),
    }
}

fn source_type_is_mesh(event: &ServiceEvent) -> bool {
    match event {
        ServiceEvent::ServiceResolved(service) => service.ty_domain == STORE_MESH_SERVICE_TYPE,
        ServiceEvent::ServiceRemoved(service_type, _) => service_type == STORE_MESH_SERVICE_TYPE,
        ServiceEvent::SearchStarted(service_type)
        | ServiceEvent::SearchStopped(service_type)
        | ServiceEvent::ServiceFound(service_type, _) => service_type == STORE_MESH_SERVICE_TYPE,
        _ => false,
    }
}

fn scoped_socket_address(address: &mdns_sd::ScopedIp, port: u16) -> Option<SocketAddr> {
    match address {
        mdns_sd::ScopedIp::V4(address) => Some(SocketAddr::from((*address.addr(), port))),
        mdns_sd::ScopedIp::V6(address) => Some(
            std::net::SocketAddrV6::new(*address.addr(), port, 0, address.scope_id().index).into(),
        ),
        _ => None,
    }
}

fn listener_addresses(listener: SocketAddr) -> Vec<SocketAddr> {
    let mut addresses = vec![listener];
    if listener.ip().is_unspecified()
        && let Ok(interfaces) = if_addrs::get_if_addrs()
    {
        addresses.extend(
            interfaces
                .into_iter()
                .map(|interface| SocketAddr::new(interface.ip(), listener.port())),
        );
    }
    addresses
}

fn matches_listener_address(address: SocketAddr, listeners: &[SocketAddr]) -> bool {
    listeners.iter().any(|local| {
        local.port() == address.port() && local.ip().to_canonical() == address.ip().to_canonical()
    })
}

pub(crate) struct StoreMesh {
    runtime: Option<tokio::runtime::Runtime>,
    shutdown: Option<watch::Sender<bool>>,
    substituter_addr: Option<SocketAddr>,
    listen_addr: Option<SocketAddr>,
    _mdns_browser: Option<MdnsBrowser>,
}

struct MdnsIdentity {
    listener: SocketAddr,
    public_origin: Option<String>,
    self_names: SelfMdnsNames,
}

pub(crate) struct StoreMeshServices {
    pub(crate) listener: SocketAddr,
    pub(crate) public_origin: Option<String>,
    pub(crate) self_names: SelfMdnsNames,
    pub(crate) local_storage: Option<LocalCache>,
    pub(crate) metrics: Arc<crate::cache::metrics::Metrics>,
    pub(crate) peer_providers: Vec<Arc<dyn PeerProvider>>,
}

impl MdnsIdentity {
    #[cfg_attr(not(test), allow(dead_code))]
    fn test_default(settings: &MeshSettings) -> Self {
        Self {
            listener: settings.substituter,
            public_origin: None,
            self_names: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }
}

impl StoreMesh {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn start(
        settings: &MeshSettings,
        share: Option<Arc<ShareIndex>>,
    ) -> Result<Self, String> {
        Self::spawn(
            settings,
            share,
            FetchMode::Http,
            MdnsIdentity::test_default(settings),
            None,
            Arc::new(crate::cache::metrics::Metrics::default()),
            Vec::new(),
        )
    }

    pub(crate) fn start_with_mdns_identity(
        settings: &MeshSettings,
        share: Option<Arc<ShareIndex>>,
        services: StoreMeshServices,
    ) -> Result<Self, String> {
        Self::spawn(
            settings,
            share,
            FetchMode::Http,
            MdnsIdentity {
                listener: services.listener,
                public_origin: services.public_origin,
                self_names: services.self_names,
            },
            services.local_storage,
            services.metrics,
            services.peer_providers,
        )
    }

    #[cfg(test)]
    pub(crate) fn start_scripted(
        settings: MeshSettings,
        script: HostScript,
    ) -> Result<Self, String> {
        Self::spawn(
            &settings,
            None,
            FetchMode::Script(script),
            MdnsIdentity::test_default(&settings),
            None,
            Arc::new(crate::cache::metrics::Metrics::default()),
            Vec::new(),
        )
    }

    pub(crate) fn substituter_addr(&self) -> Option<SocketAddr> {
        self.substituter_addr
    }

    pub(crate) fn listen_addr(&self) -> Option<SocketAddr> {
        self.listen_addr
    }

    fn spawn(
        settings: &MeshSettings,
        share: Option<Arc<ShareIndex>>,
        fetch: FetchMode,
        mdns_identity: MdnsIdentity,
        local_storage: Option<LocalCache>,
        metrics: Arc<crate::cache::metrics::Metrics>,
        peer_providers: Vec<Arc<dyn PeerProvider>>,
    ) -> Result<Self, String> {
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .clamp(2, 8);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_io()
            .enable_time()
            .thread_name("narjar-mesh")
            .build()
            .map_err(|error| format!("cannot start store mesh runtime: {error}"))?;
        let blocking_peer_io = Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO));
        let (substituter, listen, allow) = runtime.block_on(bind_listeners(
            settings,
            !peer_providers.is_empty(),
            &blocking_peer_io,
        ))?;
        let mdns_catalog = Arc::new(MdnsCatalog::new(
            mdns_identity.self_names,
            mdns_identity.public_origin,
            mdns_identity.listener,
            settings.autodiscover_enabled,
        ));
        let substituter_addr = substituter
            .as_ref()
            .map(|substituter| {
                substituter
                    .local_addr()
                    .map_err(|error| format!("cannot inspect store mesh substituter: {error}"))
            })
            .transpose()?;
        let listen_addr = listen
            .as_ref()
            .map(|listener| listener.local_addr())
            .transpose()
            .map_err(|error| format!("cannot inspect store mesh listener: {error}"))?;
        let mdns_browser = if (settings.mdns_enabled || settings.autodiscover_enabled)
            && matches!(&fetch, FetchMode::Http)
        {
            Some(MdnsBrowser::start(
                Arc::clone(&mdns_catalog),
                settings.mdns_enabled,
                settings.autodiscover_enabled,
                listen_addr,
            )?)
        } else {
            None
        };
        let (shutdown, watch_rx) = watch::channel(false);
        let state = Arc::new(MeshState {
            hosts: settings.hosts.clone(),
            autodiscover: settings.autodiscover_enabled,
            own: own_hostname(),
            allow: Mutex::new(allow),
            usable: Mutex::new(BTreeSet::new()),
            probing: Mutex::new(BTreeSet::new()),
            peer_backoff: Mutex::new(BTreeMap::new()),
            http2_pool: Arc::new(Mutex::new(Http2Pool::default())),
            routes: Arc::new(Mutex::new(MeshRoutes::default())),
            substituter_connections: Arc::new(Semaphore::new(MAX_SUBSTITUTER_CONNECTIONS)),
            peer_fetches: Arc::new(Semaphore::new(MAX_PEER_FETCHES)),
            blocking_peer_io,
            peer_fills: Arc::new(Semaphore::new(MAX_PEER_FILLS)),
            mdns_decoders: Arc::new(Semaphore::new(MAX_CONCURRENT_MDNS_DECODERS)),
            mdns_catalog,
            peer_providers,
            external_discoveries: Arc::new(Mutex::new(BTreeMap::new())),
            fetch,
            stall: settings.stall_timeout,
            connect_timeout: PEER_CONNECT_TIMEOUT,
            max_nar_bytes: settings.max_nar_bytes,
            max_encoded_nar_bytes: settings.max_encoded_nar_bytes,
            max_decoder_memory_bytes: settings.max_decoder_memory_bytes,
            local_storage,
            fill_gate: Arc::new(FillGate::default()),
            metrics,
            index: share,
        });
        if let Some(substituter) = substituter {
            runtime.spawn(serve_substituter(
                substituter,
                Arc::clone(&state),
                watch_rx.clone(),
            ));
        }
        if let Some(listener) = listen {
            runtime.spawn(serve_listener(listener, Arc::clone(&state), watch_rx));
        }
        let mesh = Self {
            runtime: Some(runtime),
            shutdown: Some(shutdown),
            substituter_addr,
            listen_addr,
            _mdns_browser: mdns_browser,
        };
        if let Some(addr) = mesh.substituter_addr() {
            eprintln!("{}", substituter_line(addr));
        }
        if let Some(addr) = mesh.listen_addr() {
            eprintln!("narjar: store mesh listening {addr}");
        }
        Ok(mesh)
    }
}

impl Drop for StoreMesh {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

async fn bind_listeners(
    settings: &MeshSettings,
    has_providers: bool,
    blocking_peer_io: &Arc<Semaphore>,
) -> Result<(Option<TcpListener>, Option<TcpListener>, NameAllow), String> {
    let substituter_enabled = settings.hosts.iter().any(MeshHost::fetch_enabled)
        || settings.mdns_enabled
        || settings.autodiscover_enabled
        || has_providers;
    let substituter = if substituter_enabled {
        Some(
            TcpListener::bind(settings.substituter)
                .await
                .map_err(|error| {
                    format!("cannot listen for the store mesh substituter: {error}")
                })?,
        )
    } else {
        None
    };
    let listen = match settings.listen {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|error| format!("cannot listen for the store mesh: {error}"))?,
        ),
        None => None,
    };
    let allow = resolve_names(
        &settings.hosts,
        &BTreeMap::new(),
        settings.stall_timeout,
        blocking_peer_io,
    )
    .await;
    Ok((substituter, listen, allow))
}

fn allow_due(allow: &NameAllow) -> bool {
    let age = allow.refreshed.elapsed();
    if allow.retry_soon {
        age >= ALLOW_RETRY
    } else {
        age >= ALLOW_REFRESH
    }
}

/// Keep the last addresses when a lookup fails. A new answer replaces them.
fn apply_resolution(
    previous: Option<&Vec<IpAddr>>,
    result: Result<Vec<IpAddr>, String>,
) -> Option<Vec<IpAddr>> {
    match result {
        Ok(ips) => Some(ips),
        Err(_) => previous.cloned(),
    }
}

async fn resolve_names(
    hosts: &[MeshHost],
    previous: &BTreeMap<String, Vec<IpAddr>>,
    stall: Duration,
    blocking_peer_io: &Arc<Semaphore>,
) -> NameAllow {
    let mut by_host = BTreeMap::new();
    let mut retry_soon = false;
    for host in hosts {
        let HostTarget::Name { host: name, port } = &host.target else {
            continue;
        };
        let result = resolve_name(name, *port, stall, blocking_peer_io)
            .await
            .map_err(|error| error.to_string())
            .map(|addrs| addrs.into_iter().map(|addr| addr.ip()).collect::<Vec<_>>());
        if let Err(error) = &result {
            eprintln!(
                "narjar: store mesh host {} is not on the allow list: {error}",
                host.name()
            );
            if !previous.contains_key(host.name()) {
                retry_soon = true;
            }
        }
        if let Some(ips) = apply_resolution(previous.get(host.name()), result) {
            by_host.insert(host.name().to_owned(), ips);
        }
    }
    NameAllow {
        by_host,
        refreshed: Instant::now(),
        retry_soon,
    }
}

async fn current_allow(state: &MeshState) -> Vec<IpAddr> {
    if allow_due(&locked(&state.allow)) {
        let previous = locked(&state.allow).by_host.clone();
        let next = resolve_names(
            &state.hosts,
            &previous,
            state.stall,
            &state.blocking_peer_io,
        )
        .await;
        *locked(&state.allow) = next;
    }
    locked(&state.allow)
        .by_host
        .values()
        .flatten()
        .copied()
        .collect()
}

async fn resolve_name(
    host: &str,
    port: u16,
    stall: Duration,
    blocking_peer_io: &Arc<Semaphore>,
) -> Result<Vec<SocketAddr>, MeshFetchError> {
    let permit = reserve_blocking_peer_io(blocking_peer_io)?;
    let label = host.to_owned();
    let lookup = label.clone();
    tokio::time::timeout(
        stall,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            (lookup.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<_>>())
                .map_err(|error| error.to_string())
        }),
    )
    .await
    .map_err(|_| MeshFetchError::Deadline)?
    .map_err(|_| MeshFetchError::Peer(format!("mesh resolve failed for {label}")))?
    .map_err(MeshFetchError::Peer)
}

async fn resolve_host(
    host: &MeshHost,
    stall: Duration,
    blocking_peer_io: &Arc<Semaphore>,
) -> Result<Vec<SocketAddr>, MeshFetchError> {
    match &host.target {
        HostTarget::Socket(addr) => Ok(vec![*addr]),
        HostTarget::Name { host, port } => resolve_name(host, *port, stall, blocking_peer_io).await,
    }
}

#[derive(Debug)]
enum MeshFetchError {
    LocalCapacity,
    ProbeInProgress,
    BackedOff,
    Deadline,
    Peer(String),
}

impl std::fmt::Display for MeshFetchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalCapacity => formatter.write_str("blocking peer I/O capacity is full"),
            Self::ProbeInProgress => formatter.write_str("mesh peer probe is already in progress"),
            Self::BackedOff => formatter.write_str("mesh peer is backed off"),
            Self::Deadline => formatter.write_str("mesh peer attempt deadline expired"),
            Self::Peer(message) => formatter.write_str(message),
        }
    }
}

#[cfg(test)]
fn mesh_dial_error(error: io::Error, name: &str) -> MeshFetchError {
    mesh_dial_error_with_cap(error, name, false)
}

fn mesh_dial_error_with_cap(error: io::Error, name: &str, capped_connect: bool) -> MeshFetchError {
    if error.kind() == io::ErrorKind::TimedOut && !capped_connect {
        MeshFetchError::Deadline
    } else {
        MeshFetchError::Peer(format!("cannot dial {name}: {error}"))
    }
}

fn reserve_blocking_peer_io(
    capacity: &Arc<Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, MeshFetchError> {
    Arc::clone(capacity)
        .try_acquire_owned()
        .map_err(|_| MeshFetchError::LocalCapacity)
}

async fn connect_host(
    host: &MeshHost,
    deadline: tokio::time::Instant,
    connect_cap: Duration,
    blocking_peer_io: &Arc<Semaphore>,
) -> Result<TcpStream, MeshFetchError> {
    let resolve_timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
    if resolve_timeout.is_zero() {
        return Err(MeshFetchError::Deadline);
    }
    let addrs = resolve_host(host, resolve_timeout, blocking_peer_io).await?;
    let dial_deadline = deadline.into_std();
    if dial_deadline <= std::time::Instant::now() {
        return Err(MeshFetchError::Deadline);
    }
    let address = choose_addr(&addrs).map_err(MeshFetchError::Peer)?;
    let permit = reserve_blocking_peer_io(blocking_peer_io)?;
    let name = host.name().to_owned();
    let dial_name = name.clone();
    let std_stream = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let remaining = dial_deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(MeshFetchError::Deadline);
        }
        let (dial_timeout, capped_connect) = bounded_connect_timeout(remaining, connect_cap);
        std::net::TcpStream::connect_timeout(&address, dial_timeout)
            .map_err(|error| mesh_dial_error_with_cap(error, &dial_name, capped_connect))
    })
    .await
    .map_err(|_| MeshFetchError::Peer(format!("cannot dial {name}")))??;
    std_stream
        .set_nonblocking(true)
        .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    let stream =
        TcpStream::from_std(std_stream).map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn serve_listener(
    listener: TcpListener,
    state: Arc<MeshState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { break };
                let allow = current_allow(&state).await;
                if !client_allowed(peer.ip(), &state.hosts, &allow, state.autodiscover) {
                    drop(stream);
                    continue;
                }
                let index = state.index.clone();
                let stall = state.stall;
                let connection_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    serve_connection(stream, index, stall, connection_shutdown).await;
                });
            }
        }
    }
}

async fn serve_connection(
    io: TcpStream,
    index: Option<Arc<ShareIndex>>,
    stall: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut connection = match tokio::time::timeout(
        stall,
        h2::server::Builder::new()
            .max_frame_size(MESH_H2_MAX_FRAME_SIZE)
            .initial_window_size(MESH_H2_INITIAL_WINDOW_SIZE)
            .initial_connection_window_size(MESH_H2_INITIAL_CONNECTION_WINDOW_SIZE)
            .max_concurrent_streams(64)
            .handshake::<_, Bytes>(io),
    )
    .await
    {
        Ok(Ok(connection)) => connection,
        _ => return,
    };
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = connection.accept() => {
                match accepted {
                    Some(Ok((request, respond))) => {
                        let index = index.clone();
                        tokio::spawn(async move {
                            if let Err(error) = handle_request(index, request, respond, stall).await {
                                eprintln!("narjar: store mesh request failed: {error}");
                            }
                        });
                    }
                    _ => break,
                }
            }
        }
    }
}

async fn handle_request(
    index: Option<Arc<ShareIndex>>,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    stall: Duration,
) -> Result<(), String> {
    let (parts, _body) = request.into_parts();
    if parts.method != http::Method::GET || parts.uri.query().is_some() {
        return send_status(&mut respond, http::StatusCode::NOT_FOUND).await;
    }
    let path = parts.uri.path();
    if path == "/nix-cache-info" {
        return send_bytes(
            &mut respond,
            http::StatusCode::OK,
            "text/x-nix-cache-info",
            MESH_LISTENER_CACHE_INFO,
            stall,
        )
        .await;
    }
    if let Some(hash) = narinfo_hash(path) {
        let body = match index.as_ref() {
            Some(index) => ShareIndex::resolve_narinfo_async(index, hash, stall)
                .await
                .filter(|body| mesh_shaped(body)),
            None => None,
        };
        return match body {
            Some(body) => {
                send_bytes(
                    &mut respond,
                    http::StatusCode::OK,
                    "text/x-nix-narinfo",
                    &body,
                    stall,
                )
                .await
            }
            None => send_status(&mut respond, http::StatusCode::NOT_FOUND).await,
        };
    }
    if let Some(query) = offered_nar_query(path) {
        return serve_nar(index, &query, &mut respond, stall).await;
    }
    send_status(&mut respond, http::StatusCode::NOT_FOUND).await
}

fn narinfo_hash(path: &str) -> Option<StoreHash> {
    let name = path.strip_circumfix('/', ".narinfo")?;
    StoreHash::parse(name).ok()
}

fn nar_request_path(narinfo: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(narinfo).ok()?;
    let url = text.lines().find_map(|line| {
        let value = line.strip_prefix("URL:")?.trim();
        (!value.is_empty()).then_some(value)
    })?;
    let rest = url.strip_prefix("nar/")?;
    if rest.is_empty()
        || rest.split('/').any(|component| {
            component.is_empty()
                || component == "."
                || component == ".."
                || !component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        })
    {
        return None;
    }
    Some(format!("/nar/{rest}"))
}

fn nar_route_id(store_hash: &StoreHash, identity: NarIdentity) -> String {
    format!(
        "narjar-{}-{}-{}.nar",
        store_hash.as_str(),
        identity.hash(),
        identity.size()
    )
}

fn parse_nar_route(path: &str) -> Option<(StoreHash, NarIdentity)> {
    let name = path.strip_circumfix("/nar/narjar-", ".nar")?;
    let (prefix, size_text) = name.rsplit_once('-')?;
    let (store_hash, nar_hash) = prefix.split_once('-')?;
    let store_hash = StoreHash::parse(store_hash).ok()?;
    let nar_hash = NarHash::parse(nar_hash).ok()?;
    let size = size_text.parse::<u64>().ok()?;
    let mut buffer = std::fmt::NumBuffer::new();
    if size.format_into(&mut buffer) != size_text {
        return None;
    }
    Some((store_hash, NarIdentity::new(nar_hash, NarSize::new(size))))
}

fn peer_attempt_deadline(
    total_deadline: tokio::time::Instant,
    attempts_remaining: usize,
    total_budget: Duration,
) -> (tokio::time::Instant, bool) {
    let now = tokio::time::Instant::now();
    let remaining = total_deadline.saturating_duration_since(now);
    let divisor = u32::try_from(attempts_remaining.max(1)).unwrap_or(u32::MAX);
    let attempt_budget = (remaining / divisor).max(MIN_PEER_ATTEMPT_WINDOW.min(remaining));
    let attempt_deadline = now
        .checked_add(attempt_budget)
        .unwrap_or(total_deadline)
        .min(total_deadline);
    // A small amount of elapsed time before the first attempt must not turn a
    // full-budget stall into a miss. Later attempts are shares when earlier
    // work has consumed a meaningful part of the overall budget.
    let elapsed = total_budget.saturating_sub(remaining);
    let scheduling_tolerance = (total_budget / 10).min(Duration::from_millis(50));
    let attempt_is_share =
        attempts_remaining > 1 || (elapsed > scheduling_tolerance && attempt_budget < total_budget);
    (attempt_deadline, attempt_is_share)
}

fn should_back_off_mesh_attempt(error: &MeshFetchError, attempt_is_share: bool) -> bool {
    match error {
        MeshFetchError::LocalCapacity
        | MeshFetchError::ProbeInProgress
        | MeshFetchError::BackedOff => false,
        MeshFetchError::Deadline if attempt_is_share => false,
        MeshFetchError::Deadline | MeshFetchError::Peer(_) => true,
    }
}

fn should_back_off_mdns_attempt(error: &MdnsFetchError, attempt_is_share: bool) -> bool {
    match error {
        MdnsFetchError::LocalCapacity => false,
        MdnsFetchError::Deadline if attempt_is_share => false,
        MdnsFetchError::Deadline | MdnsFetchError::Peer => true,
    }
}

#[cfg(test)]
fn peer_provider_error_outcome(
    attempt_is_share: bool,
) -> crate::cache::metrics::PeerSubstituterOutcome {
    if attempt_is_share {
        crate::cache::metrics::PeerSubstituterOutcome::Miss
    } else {
        crate::cache::metrics::PeerSubstituterOutcome::Failure
    }
}

async fn acquire_decoder_permit(
    decoders: &Arc<Semaphore>,
    timeout: Duration,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tokio::time::timeout(timeout, Arc::clone(decoders).acquire_owned())
        .await
        .ok()?
        .ok()
}

async fn acquire_mdns_transfer_permits(
    fetch_permit: tokio::sync::OwnedSemaphorePermit,
    peer_fetches: &Arc<Semaphore>,
    decoders: &Arc<Semaphore>,
    needs_decoder: bool,
    timeout: Duration,
) -> Option<(
    tokio::sync::OwnedSemaphorePermit,
    Option<tokio::sync::OwnedSemaphorePermit>,
)> {
    drop(fetch_permit);
    let decoder_permit = if needs_decoder {
        Some(acquire_decoder_permit(decoders, timeout).await?)
    } else {
        None
    };
    let fetch_permit = Arc::clone(peer_fetches).try_acquire_owned().ok()?;
    Some((fetch_permit, decoder_permit))
}

fn offered_nar_query(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/nar/")?;
    if rest.is_empty()
        || rest.contains('\\')
        || rest
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    Some(format!("nar/{rest}"))
}

fn mesh_shaped(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let mut urls = text.lines().filter_map(|line| {
        let value = line.strip_prefix("URL:")?.trim();
        (!value.is_empty()).then_some(value)
    });
    let Some(url) = urls.next() else {
        return false;
    };
    urls.next().is_none()
        && url.starts_with("nar/")
        && !url.contains('?')
        && !url.contains(' ')
        && raw_nar_claim(text)
}

/// The listener streams a raw NAR, so the narinfo has to describe those bytes.
fn raw_nar_claim(text: &str) -> bool {
    if single_field(text, "Compression") != Some("none") {
        return false;
    }
    match (
        single_field(text, "FileHash"),
        single_field(text, "FileSize"),
    ) {
        (None, None) => true,
        (Some(file_hash), Some(file_size)) => {
            single_field(text, "NarHash") == Some(file_hash)
                && single_field(text, "NarSize") == Some(file_size)
        }
        _ => false,
    }
}

fn single_field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let mut found = None;
    let header = format!("{name}:");
    for line in text.lines() {
        let Some(value) = line.strip_prefix(&header) else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        found = Some(value.trim());
    }
    found
}

async fn serve_nar(
    index: Option<Arc<ShareIndex>>,
    query: &str,
    respond: &mut h2::server::SendResponse<Bytes>,
    stall: Duration,
) -> Result<(), String> {
    let Some(index) = index else {
        return send_status(respond, http::StatusCode::NOT_FOUND).await;
    };
    let Some(hash) = index.hash_for_nar_request(query) else {
        return send_status(respond, http::StatusCode::NOT_FOUND).await;
    };
    let Some(stream_permit) = index.acquire_nar_stream_permit(stall).await else {
        return send_status(respond, http::StatusCode::NOT_FOUND).await;
    };
    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/x-nix-nar")
        .body(())
        .map_err(|error| error.to_string())?;
    let mut stream = respond
        .send_response(response, false)
        .map_err(|error| error.to_string())?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(NAR_STREAM_CHANNEL_CAPACITY);
    let writing = Arc::clone(&index);
    let joined = tokio::task::spawn_blocking(move || {
        let _stream_permit = stream_permit;
        let mut writer = ChanWriter::new(tx);
        writing.write_nar(&hash, &mut writer)?;
        writer
            .flush_buffer()
            .map_err(|error| crate::peer_share::ShareServeError::Failed(error.to_string()))
    });
    let mut forward_error = None;
    while let Some(chunk) = rx.recv().await {
        if let Err(error) = write_data(&mut stream, chunk, false, stall).await {
            forward_error = Some(error);
            break;
        }
    }
    drop(rx);
    let wrote = joined
        .await
        .map_err(|_| "mesh nar task panicked".to_owned())?;
    if forward_error.is_none() && wrote.is_ok() {
        return write_data(&mut stream, Bytes::new(), true, stall).await;
    }
    stream.send_reset(h2::Reason::INTERNAL_ERROR);
    Err(forward_error.unwrap_or_else(|| wrote.unwrap_err().to_string()))
}

struct ChanWriter {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    buffer: BytesMut,
}

impl ChanWriter {
    fn new(tx: tokio::sync::mpsc::Sender<Bytes>) -> Self {
        Self {
            tx,
            buffer: BytesMut::with_capacity(NAR_SLAB_BYTES),
        }
    }

    fn ensure_capacity(&mut self, needed: usize) {
        let spare = self.buffer.capacity() - self.buffer.len();
        if spare < needed {
            let reserve = NAR_SLAB_BYTES.saturating_sub(self.buffer.len()).max(needed);
            self.buffer.reserve(reserve);
        }
    }

    fn send_bytes(&self, chunk: Bytes) -> io::Result<()> {
        self.tx
            .blocking_send(chunk)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mesh client stopped"))
    }

    fn flush_buffer(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let chunk = self.buffer.split().freeze();
        self.send_bytes(chunk)
    }
}

impl Write for ChanWriter {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let written = buf.len();
        if !self.buffer.is_empty() {
            let take = buf.len().min(NAR_CHUNK - self.buffer.len());
            self.ensure_capacity(take);
            self.buffer.extend_from_slice(&buf[..take]);
            buf = &buf[take..];
            if self.buffer.len() == NAR_CHUNK {
                let chunk = self.buffer.split_to(NAR_CHUNK).freeze();
                self.send_bytes(chunk)?;
            }
        }
        while buf.len() >= NAR_CHUNK {
            let (chunk, rest) = buf.split_at(NAR_CHUNK);
            self.ensure_capacity(NAR_CHUNK);
            self.buffer.extend_from_slice(chunk);
            let frame = self.buffer.split_to(NAR_CHUNK).freeze();
            self.send_bytes(frame)?;
            buf = rest;
        }
        if !buf.is_empty() {
            self.ensure_capacity(buf.len());
            self.buffer.extend_from_slice(buf);
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buffer()
    }
}

async fn send_status(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: http::StatusCode,
) -> Result<(), String> {
    let response = http::Response::builder()
        .status(status)
        .body(())
        .map_err(|error| error.to_string())?;
    respond
        .send_response(response, true)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

async fn send_bytes(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: http::StatusCode,
    content_type: &str,
    body: &[u8],
    stall: Duration,
) -> Result<(), String> {
    let mut len_buffer = std::fmt::NumBuffer::new();
    let response = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, content_type)
        .header(
            http::header::CONTENT_LENGTH,
            body.len().format_into(&mut len_buffer),
        )
        .body(())
        .map_err(|error| error.to_string())?;
    let mut stream = respond
        .send_response(response, false)
        .map_err(|error| error.to_string())?;
    if body.is_empty() {
        return write_data(&mut stream, Bytes::new(), true, stall).await;
    }
    let mut offset = 0;
    while offset < body.len() {
        let end = offset.saturating_add(NAR_CHUNK).min(body.len());
        write_data(
            &mut stream,
            Bytes::copy_from_slice(&body[offset..end]),
            end == body.len(),
            stall,
        )
        .await?;
        offset = end;
    }
    Ok(())
}

async fn write_data(
    stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end: bool,
    stall: Duration,
) -> Result<(), String> {
    // A peer may grant a stream window smaller than this buffer. Send the
    // granted prefix now; waiting for the rest leaves the peer nothing to read,
    // so the window never grows. h2 splits each sent slice to the peer's
    // negotiated SETTINGS_MAX_FRAME_SIZE.
    if data.is_empty() {
        return stream
            .send_data(data, end)
            .map_err(|error| error.to_string());
    }
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let available = if stream.capacity() > 0 {
            stream.capacity()
        } else {
            let granted = tokio::time::timeout(stall, poll_fn(|cx| stream.poll_capacity(cx)))
                .await
                .map_err(|_| "mesh send stalled".to_owned())?
                .ok_or_else(|| "mesh send closed".to_owned())?
                .map_err(|error| error.to_string())?;
            if granted == 0 {
                return Err("mesh send closed".to_owned());
            }
            granted
        };
        let take = available.min(data.len());
        if take == 0 {
            return Err("mesh send closed".to_owned());
        }
        let piece = data.split_to(take);
        stream
            .send_data(piece, end && data.is_empty())
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn serve_substituter(
    listener: TcpListener,
    state: Arc<MeshState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { break };
                if !peer.ip().is_loopback() {
                    drop(stream);
                    continue;
                }
                let Ok(connection_permit) = Arc::clone(&state.substituter_connections)
                    .try_acquire_owned()
                else {
                    drop(stream);
                    continue;
                };
                let state = Arc::clone(&state);
                let connection_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _connection_permit = connection_permit;
                    let _ = stream.set_nodelay(true);
                    if let Err(error) =
                        handle_substituter(stream, &state, connection_shutdown).await
                        && !is_substituter_client_disconnect(&error)
                    {
                        eprintln!("narjar: store mesh substituter failed: {error}");
                    }
                });
            }
        }
    }
}

fn is_substituter_client_disconnect(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.starts_with("broken pipe")
        || lower.starts_with("connection reset by peer")
        || lower.starts_with("connection aborted")
        || lower == "loopback client closed"
}

async fn handle_substituter(
    mut stream: TcpStream,
    state: &MeshState,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut read_buf = Vec::with_capacity(4096);
    let mut requests_served = 0u64;
    loop {
        let idle_timeout = if requests_served == 0 {
            state.stall
        } else {
            state.stall.min(SUBSTITUTER_KEEP_ALIVE_IDLE)
        };
        let request = match read_substituter_request(
            &mut stream,
            &mut read_buf,
            idle_timeout,
            requests_served > 0,
            &mut shutdown,
        )
        .await
        {
            Ok(ReadSubstituterRequest::Request(request)) => request,
            Ok(ReadSubstituterRequest::Closed) => return Ok(()),
            Err(error) => {
                let _ = write_fixed(
                    &mut stream,
                    400,
                    "Bad Request",
                    "text/plain",
                    error.as_bytes(),
                )
                .await;
                return Ok(());
            }
        };
        requests_served += 1;
        let include_body = match request.method.as_str() {
            "GET" => true,
            "HEAD" => false,
            _ => {
                write_method_not_allowed(&mut stream).await?;
                return Ok(());
            }
        };
        if request.path.is_empty() || request.path.contains('?') {
            write_fixed_with_body(
                &mut stream,
                400,
                "Bad Request",
                "text/plain",
                b"mesh substituter path is invalid",
                include_body,
            )
            .await?;
            return Ok(());
        }
        let keep_open = if request.path == "/nix-cache-info" {
            write_fixed_with_body_conn(
                &mut stream,
                200,
                "OK",
                "text/x-nix-cache-info",
                SUBSTITUTER_CACHE_INFO,
                include_body,
                request.keep_alive,
            )
            .await?;
            request.keep_alive
        } else if narinfo_hash(&request.path).is_some() {
            substituter_narinfo_conn(
                &mut stream,
                state,
                &request.path,
                include_body,
                request.keep_alive,
            )
            .await?
        } else if request.path.starts_with("/nar/") {
            substituter_nar_conn(
                &mut stream,
                state,
                &request.path,
                include_body,
                request.keep_alive,
            )
            .await?
        } else {
            write_fixed_with_body_conn(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                include_body,
                request.keep_alive,
            )
            .await?;
            request.keep_alive
        };
        if !keep_open || *shutdown.borrow() {
            return Ok(());
        }
    }
}

struct SubstituterRequest {
    method: String,
    path: String,
    keep_alive: bool,
}

enum ReadSubstituterRequest {
    Request(SubstituterRequest),
    Closed,
}

fn header_requests_keep_alive(version: Option<u8>, headers: &[httparse::Header<'_>]) -> bool {
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case("connection")
            && let Ok(value) = std::str::from_utf8(header.value)
        {
            for token in value.split(',') {
                let token = token.trim();
                if token.eq_ignore_ascii_case("close") {
                    saw_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    if saw_close {
        false
    } else if version == Some(1) {
        true
    } else {
        saw_keep_alive
    }
}

async fn read_substituter_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    timeout: Duration,
    idle_reuse: bool,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<ReadSubstituterRequest, String> {
    const MAX_REQUEST_BYTES: usize = 4096;
    let mut chunk = [0_u8; 4096];
    loop {
        if !buf.is_empty() {
            let mut headers = [httparse::EMPTY_HEADER; 48];
            let mut request = httparse::Request::new(&mut headers);
            match request.parse(buf) {
                Ok(httparse::Status::Complete(header_len)) => {
                    let path = request.path.unwrap_or("");
                    let method = request.method.unwrap_or("");
                    if method.is_empty() {
                        return Err("mesh substituter method is missing".to_owned());
                    }
                    let keep_alive = header_requests_keep_alive(request.version, request.headers);
                    let parsed = SubstituterRequest {
                        method: method.to_owned(),
                        path: path.to_owned(),
                        keep_alive,
                    };
                    buf.drain(..header_len);
                    return Ok(ReadSubstituterRequest::Request(parsed));
                }
                Ok(httparse::Status::Partial) if buf.len() >= MAX_REQUEST_BYTES => {
                    return Err("mesh substituter request is too large".to_owned());
                }
                Ok(httparse::Status::Partial) => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        let remaining = MAX_REQUEST_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            return Err("mesh substituter request is too large".to_owned());
        }
        let read_result = tokio::select! {
            changed = shutdown.changed(), if idle_reuse && buf.is_empty() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(ReadSubstituterRequest::Closed);
                }
                continue;
            }
            result = tokio::time::timeout(timeout, stream.read(&mut chunk[..remaining])) => result,
        };
        let read = match read_result {
            Ok(Ok(count)) => count,
            Ok(Err(error)) => {
                if idle_reuse && buf.is_empty() {
                    return Ok(ReadSubstituterRequest::Closed);
                }
                return Err(error.to_string());
            }
            Err(_) => {
                if idle_reuse && buf.is_empty() {
                    return Ok(ReadSubstituterRequest::Closed);
                }
                return Err("mesh substituter read stalled".to_owned());
            }
        };
        if read == 0 {
            if buf.is_empty() && idle_reuse {
                return Ok(ReadSubstituterRequest::Closed);
            }
            return Err("mesh substituter client closed".to_owned());
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
async fn substituter_narinfo(
    stream: &mut TcpStream,
    state: &MeshState,
    path: &str,
    include_body: bool,
) -> Result<(), String> {
    let _ = substituter_narinfo_conn(stream, state, path, include_body, false).await?;
    Ok(())
}

async fn substituter_narinfo_conn(
    stream: &mut TcpStream,
    state: &MeshState,
    path: &str,
    include_body: bool,
    keep_alive: bool,
) -> Result<bool, String> {
    let hash = narinfo_hash(path).expect("caller validated narinfo path");
    let local_lease_started = Instant::now();
    if let Some(cache) = &state.local_storage
        && let Ok(Some(body)) = tokio::task::block_in_place(|| cache.narinfo(&hash))
        && let Ok(claims) = NarInfoClaims::parse_external_logical_claims(&hash, &body)
    {
        let identity = claims.identity();
        if identity.size().get() <= state.max_nar_bytes {
            let available = tokio::task::block_in_place(|| {
                cache
                    .storage
                    .open_nar_range(NarFileName::raw(identity.hash()), 0..identity.size().get())
            })
            .ok()
            .flatten()
            .is_some_and(|opened| opened.identity() == identity);
            if available {
                let route_id = nar_route_id(&hash, identity);
                let local_path = format!("/nar/{route_id}");
                if let Ok(normalized) = normalize_mesh_narinfo(&body, &claims, &route_id) {
                    locked(&state.routes).insert_until(
                        local_path,
                        MeshNarRoute::local(identity),
                        Instant::now(),
                        local_lease_started + NAR_ROUTE_TTL,
                    );
                    state.metrics.peer_substituter_lookup(
                        crate::cache::metrics::PeerSubstituterSource::Local,
                        crate::cache::metrics::PeerSubstituterOutcome::Hit,
                    );
                    write_fixed_with_body_conn(
                        stream,
                        200,
                        "OK",
                        "text/x-nix-narinfo",
                        &normalized,
                        include_body,
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
            }
        }
    }
    if state.local_storage.is_some() {
        state.metrics.peer_substituter_lookup(
            crate::cache::metrics::PeerSubstituterSource::Local,
            crate::cache::metrics::PeerSubstituterOutcome::Miss,
        );
    }
    let Ok(fetch_permit) = Arc::clone(&state.peer_fetches).try_acquire_owned() else {
        write_fixed_with_body_conn(
            stream,
            404,
            "Not Found",
            "text/plain",
            b"",
            include_body,
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    };
    let deadline = tokio::time::Instant::now()
        .checked_add(state.stall)
        .ok_or_else(|| "peer lookup deadline is out of range".to_owned())?;
    let lookup = lookup_peer_narinfo(state, &hash, path, None, deadline).await;
    drop(fetch_permit);
    match lookup {
        Some(body) => {
            write_fixed_with_body_conn(
                stream,
                200,
                "OK",
                "text/x-nix-narinfo",
                &body,
                include_body,
                keep_alive,
            )
            .await?;
        }
        None => {
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                include_body,
                keep_alive,
            )
            .await?;
        }
    }
    Ok(keep_alive)
}

struct ConcurrentPool<'a, T> {
    pending: Vec<Pin<Box<dyn Future<Output = T> + Send + 'a>>>,
}

impl<'a, T> ConcurrentPool<'a, T> {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    fn push(&mut self, fut: impl Future<Output = T> + Send + 'a) {
        self.pending.push(Box::pin(fut));
    }

    async fn next(&mut self) -> Option<T> {
        if self.pending.is_empty() {
            return None;
        }
        poll_fn(|cx| {
            let mut index = 0;
            while index < self.pending.len() {
                if let Poll::Ready(value) = self.pending[index].as_mut().poll(cx) {
                    drop(self.pending.swap_remove(index));
                    return Poll::Ready(Some(value));
                }
                index += 1;
            }
            Poll::Pending
        })
        .await
    }
}

enum PeerLookupResult {
    Hit {
        source: crate::cache::metrics::PeerSubstituterSource,
        normalized: Vec<u8>,
    },
    MeshMiss {
        failed: bool,
    },
    MdnsMiss {
        failed: bool,
    },
    ExternalMiss {
        source: crate::cache::metrics::PeerSubstituterSource,
        outcome: crate::cache::metrics::PeerSubstituterOutcome,
    },
}

impl PeerLookupResult {
    fn miss(source: crate::cache::metrics::PeerSubstituterSource, failed: bool) -> Self {
        use crate::cache::metrics::{PeerSubstituterOutcome, PeerSubstituterSource};

        match source {
            PeerSubstituterSource::Mesh => Self::MeshMiss { failed },
            PeerSubstituterSource::Mdns => Self::MdnsMiss { failed },
            PeerSubstituterSource::Peerix => Self::ExternalMiss {
                source,
                outcome: if failed {
                    PeerSubstituterOutcome::Failure
                } else {
                    PeerSubstituterOutcome::Miss
                },
            },
            PeerSubstituterSource::Local => {
                unreachable!("local lookups do not produce peer misses")
            }
        }
    }
}

enum PeerNarinfoCheck {
    Candidate {
        identity: NarIdentity,
        normalized: Vec<u8>,
    },
    Ineligible,
    Invalid,
}

enum PeerCandidateBackoff {
    Mesh(MeshHost),
    Mdns(MdnsCache),
    None,
}

struct PeerCandidate {
    source: crate::cache::metrics::PeerSubstituterSource,
    narinfo: Vec<u8>,
    claims: NarInfoClaims,
    route: MeshNarRoute,
    transport_url: Result<String, String>,
    backoff: PeerCandidateBackoff,
    encoded_size_limit: Option<u64>,
}

/// Shared second stage for every transport: apply narinfo identity and size
/// policy, normalize the response, and commit a route or verified read-through
/// fill through the same acceptance path.
async fn accept_peer_candidate(
    state: &MeshState,
    hash: &StoreHash,
    expected_identity: Option<NarIdentity>,
    mut candidate: PeerCandidate,
    attempt_deadline: tokio::time::Instant,
    attempt_is_share: bool,
) -> PeerLookupResult {
    let check = prepare_peer_narinfo(
        hash,
        &candidate.narinfo,
        &candidate.claims,
        expected_identity,
        state.max_nar_bytes,
        candidate
            .encoded_size_limit
            .map(|limit| (candidate.route.representation.encoded_size().get(), limit)),
    );
    let (identity, normalized) = match check {
        PeerNarinfoCheck::Candidate {
            identity,
            normalized,
        } => (identity, normalized),
        PeerNarinfoCheck::Ineligible => return PeerLookupResult::miss(candidate.source, false),
        PeerNarinfoCheck::Invalid => {
            back_off_candidate(state, &candidate.backoff);
            return PeerLookupResult::miss(candidate.source, true);
        }
    };
    candidate.route.upstream_url = match candidate.transport_url {
        Ok(url) => url,
        Err(_) => {
            back_off_candidate(state, &candidate.backoff);
            return PeerLookupResult::miss(candidate.source, true);
        }
    };
    if let PeerCandidateBackoff::Mesh(host) = &candidate.backoff {
        clear_mesh_peer_backoff(state, host);
    }
    candidate.route.identity = identity;
    candidate.route.representation = match candidate.route.representation {
        NarRepresentation::Raw(_) => NarRepresentation::Raw(identity),
        compressed => compressed,
    };
    accept_peer_hit(
        state,
        hash,
        candidate.source,
        normalized,
        candidate.route,
        attempt_deadline,
        attempt_is_share,
    )
    .await
}

fn back_off_candidate(state: &MeshState, target: &PeerCandidateBackoff) {
    match target {
        PeerCandidateBackoff::Mesh(host) => back_off_mesh_peer(state, host, Instant::now()),
        PeerCandidateBackoff::Mdns(cache) => {
            state.mdns_catalog.back_off(&cache.fullname, Instant::now())
        }
        PeerCandidateBackoff::None => {}
    }
}

/// Apply the identity and resource policy shared by mesh, mDNS, and Peerix
/// after each transport has parsed its own narinfo format.
fn prepare_peer_narinfo(
    hash: &StoreHash,
    body: &[u8],
    claims: &NarInfoClaims,
    expected_identity: Option<NarIdentity>,
    max_nar_bytes: u64,
    encoded_size: Option<(u64, u64)>,
) -> PeerNarinfoCheck {
    let identity = claims.identity();
    if identity.size().get() == 0 {
        return PeerNarinfoCheck::Invalid;
    }
    if expected_identity.is_some_and(|expected| expected != identity)
        || identity.size().get() > max_nar_bytes
        || encoded_size.is_some_and(|(size, limit)| size > limit)
    {
        return PeerNarinfoCheck::Ineligible;
    }
    let route_id = nar_route_id(hash, identity);
    match normalize_mesh_narinfo(body, claims, &route_id) {
        Ok(normalized) => PeerNarinfoCheck::Candidate {
            identity,
            normalized,
        },
        Err(_) => PeerNarinfoCheck::Invalid,
    }
}

async fn lookup_mesh_host(
    state: &MeshState,
    host: &MeshHost,
    hash: &StoreHash,
    path: &str,
    expected_identity: Option<NarIdentity>,
    attempt_deadline: tokio::time::Instant,
    attempt_is_share: bool,
) -> PeerLookupResult {
    let attempt = tokio::time::timeout_at(attempt_deadline, async {
        ensure_usable(state, host, attempt_deadline, attempt_is_share).await?;
        fetch_bytes(state, host, path, narinfo_limit(), attempt_deadline).await
    })
    .await;
    match attempt {
        Ok(Ok(Some(body))) => {
            let Ok(claims) = NarInfoClaims::parse_external_logical_claims(hash, &body) else {
                back_off_mesh_peer(state, host, Instant::now());
                return PeerLookupResult::MeshMiss { failed: true };
            };
            let identity = claims.identity();
            let upstream_path =
                nar_request_path(&body).ok_or_else(|| "invalid mesh NAR URL".to_owned());
            accept_peer_candidate(
                state,
                hash,
                expected_identity,
                PeerCandidate {
                    source: crate::cache::metrics::PeerSubstituterSource::Mesh,
                    narinfo: body,
                    claims,
                    route: MeshNarRoute {
                        provider: NarProvider::Mesh((*host).clone()),
                        upstream_url: String::new(),
                        identity,
                        representation: NarRepresentation::Raw(identity),
                        external_fallbacks: Vec::new(),
                    },
                    transport_url: upstream_path,
                    backoff: PeerCandidateBackoff::Mesh((*host).clone()),
                    encoded_size_limit: None,
                },
                attempt_deadline,
                attempt_is_share,
            )
            .await
        }
        Ok(Ok(None)) => PeerLookupResult::MeshMiss { failed: false },
        Ok(Err(MeshFetchError::BackedOff)) => PeerLookupResult::MeshMiss { failed: true },
        Ok(Err(error)) => {
            let failed = should_back_off_mesh_attempt(&error, attempt_is_share);
            if failed {
                back_off_mesh_peer(state, host, Instant::now());
            }
            PeerLookupResult::MeshMiss { failed }
        }
        Err(_) if attempt_is_share => PeerLookupResult::MeshMiss { failed: false },
        Err(_) => {
            back_off_mesh_peer(state, host, Instant::now());
            PeerLookupResult::MeshMiss { failed: true }
        }
    }
}

async fn lookup_mdns_cache(
    state: &MeshState,
    cache: MdnsCache,
    hash: &StoreHash,
    expected_identity: Option<NarIdentity>,
    attempt_deadline: tokio::time::Instant,
    attempt_is_share: bool,
) -> PeerLookupResult {
    let name = format!("{}.narinfo", hash.as_str());
    let info_url = cache.cache.origin.url().endpoint(&[&name]);
    let attempt = tokio::time::timeout_at(
        attempt_deadline,
        fetch_mdns_bytes(
            cache.clone(),
            info_url,
            narinfo_limit(),
            attempt_deadline.saturating_duration_since(tokio::time::Instant::now()),
            &state.blocking_peer_io,
            state.mdns_catalog.listener,
        ),
    )
    .await;
    let response = match attempt {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            let failed = should_back_off_mdns_attempt(&error, attempt_is_share);
            if failed {
                state.mdns_catalog.back_off(&cache.fullname, Instant::now());
            }
            return PeerLookupResult::MdnsMiss { failed };
        }
        Err(_) if attempt_is_share => return PeerLookupResult::MdnsMiss { failed: false },
        Err(_) => {
            state.mdns_catalog.back_off(&cache.fullname, Instant::now());
            return PeerLookupResult::MdnsMiss { failed: true };
        }
    };
    if response.status == 401 || response.status == 403 {
        state.mdns_catalog.back_off(&cache.fullname, Instant::now());
        return PeerLookupResult::MdnsMiss { failed: true };
    }
    if response.status != 200
        || response
            .content_length
            .is_some_and(|length| length != response.body.len() as u64)
    {
        let failed = response.status != 404;
        if failed {
            state.mdns_catalog.back_off(&cache.fullname, Instant::now());
        }
        return PeerLookupResult::MdnsMiss { failed };
    }
    let Ok((claims, representation, download_url)) =
        NarInfoClaims::parse_external_transport(hash, &response.body)
    else {
        state.mdns_catalog.back_off(&cache.fullname, Instant::now());
        return PeerLookupResult::MdnsMiss { failed: true };
    };
    let identity = claims.identity();
    let upstream_url = cache
        .cache
        .origin
        .url()
        .resolve_trusted_cache_resource(&download_url)
        .map(|url| url.as_str().to_owned())
        .map_err(|error| error.to_string());
    accept_peer_candidate(
        state,
        hash,
        expected_identity,
        PeerCandidate {
            source: crate::cache::metrics::PeerSubstituterSource::Mdns,
            narinfo: response.body,
            claims,
            route: MeshNarRoute {
                provider: NarProvider::Mdns(cache.clone()),
                upstream_url: String::new(),
                identity,
                representation,
                external_fallbacks: Vec::new(),
            },
            transport_url: upstream_url,
            backoff: PeerCandidateBackoff::Mdns(cache),
            encoded_size_limit: Some(state.max_encoded_nar_bytes),
        },
        attempt_deadline,
        attempt_is_share,
    )
    .await
}

#[derive(Default)]
struct PeerCandidateBudget(usize);

impl PeerCandidateBudget {
    fn admit_hit(&mut self) -> bool {
        if self.0 >= MAX_PEER_PROVIDER_CANDIDATES {
            return false;
        }
        self.0 += 1;
        true
    }
}

fn retain_external_fallback_in(
    routes: &Mutex<MeshRoutes>,
    route_path: &str,
    identity: NarIdentity,
    fetcher: Arc<dyn PeerNarFetcher>,
) {
    let mut routes = locked(routes);
    let Some(route) = routes.entries.get_mut(route_path) else {
        return;
    };
    if route.route.identity != identity
        || !matches!(route.route.provider, NarProvider::External(_))
        || route.route.external_fallbacks.len() >= MAX_PEER_PROVIDER_CANDIDATES - 1
    {
        return;
    }
    route.route.external_fallbacks.push(fetcher);
}

async fn lookup_external_provider(
    state: &MeshState,
    provider: &Arc<dyn PeerProvider>,
    hash: &StoreHash,
    expected_identity: Option<NarIdentity>,
    attempt_deadline: tokio::time::Instant,
    attempt_is_share: bool,
) -> PeerLookupResult {
    let source = provider.source();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(MAX_PEER_PROVIDER_CANDIDATES);
    let owned_provider = Arc::clone(provider);
    let owned_hash = *hash;
    let mut discovery: PeerProviderFuture<'static, ()> =
        Box::pin(async move { owned_provider.discover(&owned_hash, sender).await });
    let mut discovery_finished = false;
    let mut receiver_closed = false;
    let mut failed = false;
    let mut candidate_budget = PeerCandidateBudget::default();
    loop {
        if discovery_finished && receiver_closed {
            break;
        }
        let candidate = tokio::select! {
            _ = tokio::time::sleep_until(attempt_deadline) => {
                failed |= !attempt_is_share;
                break;
            }
            result = &mut discovery, if !discovery_finished => {
                discovery_finished = true;
                if result.is_err() { failed |= !attempt_is_share; }
                continue;
            }
            candidate = receiver.recv(), if !receiver_closed => candidate,
        };
        let Some(candidate) = candidate else {
            receiver_closed = true;
            continue;
        };
        let hit = match candidate {
            PeerProviderCandidate::Hit(hit) => hit,
            PeerProviderCandidate::Failure => {
                failed |= !attempt_is_share;
                if tokio::time::Instant::now() >= attempt_deadline {
                    break;
                }
                continue;
            }
        };
        if !candidate_budget.admit_hit() {
            break;
        }
        let Ok(claims) = NarInfoClaims::parse_external_logical_claims(hash, &hit.narinfo) else {
            failed = true;
            continue;
        };
        let identity = claims.identity();
        let route_id = nar_route_id(hash, identity);
        let fill_enabled = state
            .local_storage
            .as_ref()
            .is_some_and(|cache| cache.fill.is_some());
        // Preserve the lookup budget for large provider fills. Narinfo
        // discovery has already completed, so a connect-only deadline here
        // would incorrectly cap the whole transfer at two seconds.
        let candidate_deadline = attempt_deadline;
        let result = accept_peer_candidate(
            state,
            hash,
            expected_identity,
            PeerCandidate {
                source,
                narinfo: hit.narinfo,
                claims,
                route: MeshNarRoute {
                    provider: NarProvider::External(hit.fetcher),
                    upstream_url: String::new(),
                    identity,
                    representation: NarRepresentation::Raw(identity),
                    external_fallbacks: Vec::new(),
                },
                transport_url: Ok(String::new()),
                backoff: PeerCandidateBackoff::None,
                encoded_size_limit: None,
            },
            candidate_deadline,
            attempt_is_share,
        )
        .await;
        match result {
            PeerLookupResult::Hit { .. } => {
                if !fill_enabled {
                    // Keep consuming this discovery stream in the background
                    // so additional same-object fetchers remain available for
                    // retries, while releasing the caller as soon as the
                    // first valid provider answers.
                    let route_path = format!("/nar/{route_id}");
                    let tracker = {
                        let mut discoveries = locked(&state.external_discoveries);
                        if discoveries.len() >= MAX_NAR_ROUTES {
                            discoveries.retain(|_, discovery| {
                                discovery.pending.load(Ordering::Acquire) != 0
                            });
                        }
                        if discoveries.len() >= MAX_NAR_ROUTES
                            && !discoveries.contains_key(&route_path)
                        {
                            None
                        } else {
                            let tracker =
                                Arc::clone(discoveries.entry(route_path.clone()).or_default());
                            tracker.begin();
                            Some(tracker)
                        }
                    };
                    if let Some(tracker) = tracker {
                        tokio::spawn(retain_external_alternates(
                            discovery,
                            receiver,
                            Arc::clone(&state.routes),
                            route_path,
                            identity,
                            attempt_deadline
                                .checked_add(PEER_DISCOVERY_DRAIN_GRACE)
                                .unwrap_or(attempt_deadline),
                            tracker,
                            Arc::clone(&state.external_discoveries),
                        ));
                    }
                }
                return result;
            }
            PeerLookupResult::ExternalMiss {
                outcome: crate::cache::metrics::PeerSubstituterOutcome::Failure,
                ..
            } => {
                failed = true;
            }
            _ => {}
        }
        if tokio::time::Instant::now() >= attempt_deadline {
            break;
        }
    }
    PeerLookupResult::miss(source, failed)
}

#[allow(clippy::too_many_arguments)]
async fn retain_external_alternates(
    mut discovery: PeerProviderFuture<'static, ()>,
    mut receiver: tokio::sync::mpsc::Receiver<PeerProviderCandidate>,
    routes: Arc<Mutex<MeshRoutes>>,
    route_path: String,
    identity: NarIdentity,
    deadline: tokio::time::Instant,
    tracker: Arc<ExternalDiscovery>,
    discoveries: Arc<Mutex<BTreeMap<String, Arc<ExternalDiscovery>>>>,
) {
    let mut discovery_finished = false;
    let mut budget = PeerCandidateBudget::default();
    loop {
        let candidate = tokio::select! {
            biased;
            // Discovery completion may enqueue its final hit on the deadline.
            // Prefer draining the channel before the timeout branch.
            candidate = receiver.recv() => candidate,
            result = &mut discovery, if !discovery_finished => {
                discovery_finished = true;
                let _discovery_result = result;
                continue;
            }
            _ = tokio::time::sleep_until(deadline) => break,
        };
        let Some(candidate) = candidate else {
            break;
        };
        let PeerProviderCandidate::Hit(hit) = candidate else {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            continue;
        };
        if !budget.admit_hit() {
            break;
        }
        let Some(store_hash) = parse_nar_route(&route_path).map(|(hash, _)| hash) else {
            break;
        };
        let Ok(claims) = NarInfoClaims::parse_external_logical_claims(&store_hash, &hit.narinfo)
        else {
            continue;
        };
        if claims.identity() == identity {
            let route_id = nar_route_id(&store_hash, identity);
            if normalize_mesh_narinfo(&hit.narinfo, &claims, &route_id).is_ok() {
                retain_external_fallback_in(&routes, &route_path, identity, hit.fetcher);
                tracker.changed.notify_waiters();
            }
        }
    }
    let mut entries = locked(&discoveries);
    tracker.finish();
    if tracker.pending.load(Ordering::Acquire) == 0
        && entries
            .get(&route_path)
            .is_some_and(|value| Arc::ptr_eq(value, &tracker))
    {
        entries.remove(&route_path);
    }
}

fn local_fill_hit(cache: &LocalCache, hash: &StoreHash, expected: NarIdentity) -> Option<Vec<u8>> {
    let body = cache.narinfo(hash).ok()??;
    let claims = NarInfoClaims::parse_external_logical_claims(hash, &body).ok()?;
    let identity = claims.identity();
    if identity != expected {
        return None;
    }
    let available = cache
        .storage
        .open_nar_range(NarFileName::raw(identity.hash()), 0..identity.size().get())
        .ok()
        .flatten()
        .is_some_and(|opened| opened.identity() == identity);
    if !available {
        return None;
    }
    let route_id = nar_route_id(hash, identity);
    normalize_mesh_narinfo(&body, &claims, &route_id).ok()
}

async fn accept_peer_hit(
    state: &MeshState,
    hash: &StoreHash,
    source: crate::cache::metrics::PeerSubstituterSource,
    normalized: Vec<u8>,
    mut route: MeshNarRoute,
    attempt_deadline: tokio::time::Instant,
    attempt_is_share: bool,
) -> PeerLookupResult {
    if let Some(
        cache @ LocalCache {
            storage,
            fill: Some(fill),
        },
    ) = &state.local_storage
    {
        if let Some(local_body) =
            tokio::task::block_in_place(|| local_fill_hit(cache, hash, route.identity))
        {
            let path = format!("/nar/{}", nar_route_id(hash, route.identity));
            locked(&state.routes).insert(path, MeshNarRoute::local(route.identity), Instant::now());
            return PeerLookupResult::Hit {
                source: crate::cache::metrics::PeerSubstituterSource::Local,
                normalized: local_body,
            };
        }
        let Some(fill_permit) = state.fill_gate.try_lock(*hash) else {
            // Another provider is already filling this hash. Let its bounded
            // worker continue while this independently validated route races
            // for the caller; a winning route cancels the other lookup.
            let path = format!("/nar/{}", nar_route_id(hash, route.identity));
            locked(&state.routes).insert(path, route, Instant::now());
            return PeerLookupResult::Hit { source, normalized };
        };
        if let Err(error) = fill
            .publish(
                state,
                storage,
                hash,
                &normalized,
                &route,
                attempt_deadline,
                fill_permit,
            )
            .await
        {
            eprintln!(
                "narjar: peer cache fill for {} failed: {error}",
                hash.as_str()
            );
            let failed = match error {
                FillError::QueueTimeout => !attempt_is_share,
                FillError::Failed(_) => true,
            };
            return PeerLookupResult::miss(source, failed);
        }
        route = MeshNarRoute::local(route.identity);
    }
    let path = format!("/nar/{}", nar_route_id(hash, route.identity));
    locked(&state.routes).insert(path, route, Instant::now());
    PeerLookupResult::Hit { source, normalized }
}

#[derive(Default)]
struct PeerLookupFailures {
    mesh: bool,
    mdns: bool,
}

/// Drain any phase's provider futures using one winner and metrics policy.
/// Dropping the pool after a hit cancels the other in-flight transports.
async fn select_peer_candidate(
    state: &MeshState,
    pool: &mut ConcurrentPool<'_, PeerLookupResult>,
    failures: &mut PeerLookupFailures,
) -> Option<Vec<u8>> {
    while let Some(outcome) = pool.next().await {
        match outcome {
            PeerLookupResult::Hit { source, normalized } => {
                state.metrics.peer_substituter_lookup(
                    source,
                    crate::cache::metrics::PeerSubstituterOutcome::Hit,
                );
                return Some(normalized);
            }
            PeerLookupResult::MeshMiss { failed } => failures.mesh |= failed,
            PeerLookupResult::MdnsMiss { failed } => failures.mdns |= failed,
            PeerLookupResult::ExternalMiss { source, outcome } => {
                state.metrics.peer_substituter_lookup(source, outcome)
            }
        }
    }
    None
}

async fn lookup_peer_narinfo(
    state: &MeshState,
    hash: &StoreHash,
    path: &str,
    expected_identity: Option<NarIdentity>,
    deadline: tokio::time::Instant,
) -> Option<Vec<u8>> {
    let mut failures = PeerLookupFailures::default();
    let mut usable_hosts = Vec::new();
    let mut unverified_hosts = Vec::new();
    let mut all_hosts = state.hosts.clone();
    if state.mdns_catalog.autodiscover_enabled {
        all_hosts.extend(state.mdns_catalog.mesh_candidates(&state.own));
    }
    for host in fetch_targets(&all_hosts, &state.own) {
        if mesh_peer_is_backed_off(state, host, Instant::now()) {
            failures.mesh = true;
        } else if locked(&state.usable).contains(host.name()) {
            usable_hosts.push(host);
        } else {
            unverified_hosts.push(host);
        }
    }
    let mdns_candidates = state.mdns_catalog.candidates(Instant::now());
    let mdns_attempted = !mdns_candidates.is_empty();
    let has_phase_two = !unverified_hosts.is_empty()
        || !mdns_candidates.is_empty()
        || !state.peer_providers.is_empty();

    // Phase 1: fan out across already-verified mesh peers concurrently first so
    // healthy hits never touch unverified or sleeping peers.
    if !usable_hosts.is_empty() && tokio::time::Instant::now() < deadline {
        let phase_count = if has_phase_two { 2 } else { 1 };
        let (phase_deadline, phase_is_share) =
            peer_attempt_deadline(deadline, phase_count, state.stall);
        let mut pool = ConcurrentPool::new();
        for host in usable_hosts {
            pool.push(lookup_mesh_host(
                state,
                host,
                hash,
                path,
                expected_identity,
                phase_deadline,
                phase_is_share,
            ));
        }
        if let Some(hit) = select_peer_candidate(state, &mut pool, &mut failures).await {
            return Some(hit);
        }
    }

    // Phase 2: fan out across unverified mesh hosts, mDNS caches, and external
    // providers concurrently; return on the first valid hit and cancel the rest.
    if has_phase_two && tokio::time::Instant::now() < deadline {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let elapsed = state.stall.saturating_sub(remaining);
        let scheduling_tolerance = (state.stall / 10).min(Duration::from_millis(50));
        let phase_is_share = elapsed > scheduling_tolerance && remaining < state.stall;
        let mut pool = ConcurrentPool::new();
        for host in unverified_hosts {
            pool.push(lookup_mesh_host(
                state,
                host,
                hash,
                path,
                expected_identity,
                deadline,
                phase_is_share,
            ));
        }
        for cache in mdns_candidates {
            pool.push(lookup_mdns_cache(
                state,
                cache,
                hash,
                expected_identity,
                deadline,
                phase_is_share,
            ));
        }
        for provider in &state.peer_providers {
            pool.push(lookup_external_provider(
                state,
                provider,
                hash,
                expected_identity,
                deadline,
                phase_is_share,
            ));
        }
        if let Some(hit) = select_peer_candidate(state, &mut pool, &mut failures).await {
            return Some(hit);
        }
    }

    if state.hosts.iter().any(MeshHost::fetch_enabled) {
        state.metrics.peer_substituter_lookup(
            crate::cache::metrics::PeerSubstituterSource::Mesh,
            if failures.mesh {
                crate::cache::metrics::PeerSubstituterOutcome::Failure
            } else {
                crate::cache::metrics::PeerSubstituterOutcome::Miss
            },
        );
    }
    if mdns_attempted {
        state.metrics.peer_substituter_lookup(
            crate::cache::metrics::PeerSubstituterSource::Mdns,
            if failures.mdns {
                crate::cache::metrics::PeerSubstituterOutcome::Failure
            } else {
                crate::cache::metrics::PeerSubstituterOutcome::Miss
            },
        );
    }
    None
}

#[cfg(test)]
async fn substituter_nar(
    stream: &mut TcpStream,
    state: &MeshState,
    path: &str,
    include_body: bool,
) -> Result<(), String> {
    let _ = substituter_nar_conn(stream, state, path, include_body, false).await?;
    Ok(())
}

async fn substituter_nar_conn(
    stream: &mut TcpStream,
    state: &MeshState,
    path: &str,
    include_body: bool,
    keep_alive: bool,
) -> Result<bool, String> {
    let cached_route = locked(&state.routes).get(path, Instant::now());
    let route = match cached_route {
        Some(route) => route,
        None => {
            let Some((store_hash, identity)) = parse_nar_route(path) else {
                write_fixed_with_body_conn(
                    stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"",
                    include_body,
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            };
            if identity.size().get() == 0 || identity.size().get() > state.max_nar_bytes {
                write_fixed_with_body_conn(
                    stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"",
                    include_body,
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }
            if let Some(cache) = &state.local_storage {
                let lease_started = Instant::now();
                let local_narinfo =
                    tokio::task::block_in_place(|| cache.storage.read_peer_narinfo(&store_hash))
                        .ok()
                        .flatten();
                if let Some(body) = local_narinfo
                    && let Ok(claims) =
                        NarInfoClaims::parse_external_logical_claims(&store_hash, &body)
                    && claims.identity() == identity
                {
                    let available = tokio::task::block_in_place(|| {
                        cache.storage.open_nar_range(
                            NarFileName::raw(identity.hash()),
                            0..identity.size().get(),
                        )
                    })
                    .ok()
                    .flatten()
                    .is_some_and(|opened| opened.identity() == identity);
                    if available {
                        locked(&state.routes).insert_until(
                            path.to_owned(),
                            MeshNarRoute::local(identity),
                            Instant::now(),
                            lease_started + NAR_ROUTE_TTL,
                        );
                    }
                }
            }
            let local_route = locked(&state.routes).get(path, Instant::now());
            if local_route.is_none() {
                let Ok(lookup_permit) = Arc::clone(&state.peer_fetches).try_acquire_owned() else {
                    write_fixed_with_body_conn(
                        stream,
                        404,
                        "Not Found",
                        "text/plain",
                        b"",
                        include_body,
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                };
                let deadline = tokio::time::Instant::now()
                    .checked_add(state.stall)
                    .ok_or_else(|| "peer lookup deadline is out of range".to_owned())?;
                let narinfo_path = format!("/{}.narinfo", store_hash.as_str());
                let _ = lookup_peer_narinfo(
                    state,
                    &store_hash,
                    &narinfo_path,
                    Some(identity),
                    deadline,
                )
                .await;
                drop(lookup_permit);
            }
            let route = locked(&state.routes).get(path, Instant::now());
            let Some(route) = route else {
                eprintln!(
                    "narjar: peer substituter could not resolve NAR route {path} (store hash {})",
                    store_hash.as_str()
                );
                write_fixed_with_body_conn(
                    stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"",
                    include_body,
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            };
            route
        }
    };
    if !include_body {
        write_nar_headers_conn(stream, route.identity.size().get(), keep_alive).await?;
        return Ok(keep_alive);
    }
    if route.identity.size().get() > state.max_nar_bytes {
        write_fixed_with_body_conn(
            stream,
            404,
            "Not Found",
            "text/plain",
            b"",
            true,
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    }
    if let NarProvider::Local = route.provider {
        let Some(cache) = &state.local_storage else {
            invalidate_route(&state.routes, path);
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await?;
            return Ok(keep_alive);
        };
        let opened = match tokio::task::block_in_place(|| {
            cache.storage.open_nar_range(
                NarFileName::raw(route.identity.hash()),
                0..route.identity.size().get(),
            )
        }) {
            Ok(Some(opened)) if opened.identity() == route.identity => opened,
            _ => {
                invalidate_route(&state.routes, path);
                write_fixed_with_body_conn(
                    stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"",
                    true,
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }
        };
        return match write_verified_local_nar(
            opened.body,
            route.identity,
            state.stall,
            stream,
            keep_alive,
        )
        .await
        {
            Ok(true) => Ok(keep_alive),
            Ok(false) => {
                invalidate_route(&state.routes, path);
                Ok(false)
            }
            Err(error) => Err(error),
        };
    }
    let Ok(fetch_permit) = Arc::clone(&state.peer_fetches).try_acquire_owned() else {
        write_fixed_with_body_conn(
            stream,
            404,
            "Not Found",
            "text/plain",
            b"",
            true,
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    };
    #[cfg(test)]
    if let FetchMode::Script(script) = &state.fetch {
        let NarProvider::Mesh(host) = &route.provider else {
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await?;
            return Ok(keep_alive);
        };
        let body = match script(host, &route.upstream_url)? {
            ScriptReply::Body(body) => body,
            ScriptReply::Miss => {
                write_fixed_with_body_conn(
                    stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"",
                    true,
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }
            ScriptReply::Pending => std::future::pending().await,
        };
        if body.len() as u64 != route.identity.size().get()
            || NarHash::from_digest(Sha256::digest(&body).into()) != route.identity.hash()
        {
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await?;
            return Ok(keep_alive);
        }
        write_nar_headers_conn(stream, route.identity.size().get(), keep_alive).await?;
        stream
            .write_all(&body)
            .await
            .map_err(|error| error.to_string())?;
        return Ok(keep_alive);
    }
    match &route.provider {
        NarProvider::Mesh(_) => {
            let mut current_route = route.clone();
            for attempt in 0..2 {
                let NarProvider::Mesh(host) = &current_route.provider else {
                    break;
                };
                let deadline = tokio::time::Instant::now()
                    .checked_add(state.stall)
                    .ok_or_else(|| "mesh NAR deadline is out of range".to_owned())?;
                let mut opened =
                    match http2_open(state, host, &current_route.upstream_url, deadline).await {
                        Ok(opened) if opened.status == 200 => opened,
                        Err(MeshFetchError::LocalCapacity) => {
                            write_fixed_with_body_conn(
                                stream,
                                404,
                                "Not Found",
                                "text/plain",
                                b"",
                                true,
                                keep_alive,
                            )
                            .await?;
                            return Ok(keep_alive);
                        }
                        _ => {
                            invalidate_mesh_route(state, path, host);
                            if attempt == 0 {
                                let Some((store_hash, _)) = parse_nar_route(path) else {
                                    write_fixed_with_body_conn(
                                        stream,
                                        404,
                                        "Not Found",
                                        "text/plain",
                                        b"",
                                        true,
                                        keep_alive,
                                    )
                                    .await?;
                                    return Ok(keep_alive);
                                };
                                let lookup_deadline = tokio::time::Instant::now() + state.stall;
                                let narinfo_path = format!("/{}.narinfo", store_hash.as_str());
                                let _ = lookup_peer_narinfo(
                                    state,
                                    &store_hash,
                                    &narinfo_path,
                                    Some(current_route.identity),
                                    lookup_deadline,
                                )
                                .await;
                                let retry_route = locked(&state.routes).get(path, Instant::now());
                                if let Some(retry_route) = retry_route {
                                    if !matches!(&retry_route.provider, NarProvider::Mesh(_)) {
                                        drop(fetch_permit);
                                        return Box::pin(substituter_nar_conn(
                                            stream,
                                            state,
                                            path,
                                            include_body,
                                            keep_alive,
                                        ))
                                        .await;
                                    }
                                    current_route = retry_route;
                                    continue;
                                }
                            }
                            write_fixed_with_body_conn(
                                stream,
                                404,
                                "Not Found",
                                "text/plain",
                                b"",
                                true,
                                keep_alive,
                            )
                            .await?;
                            return Ok(keep_alive);
                        }
                    };
                if opened
                    .content_length
                    .is_some_and(|length| length != current_route.identity.size().get())
                {
                    invalidate_mesh_route(state, path, host);
                    if attempt == 0 {
                        let Some((store_hash, _)) = parse_nar_route(path) else {
                            break;
                        };
                        let lookup_deadline = tokio::time::Instant::now() + state.stall;
                        let narinfo_path = format!("/{}.narinfo", store_hash.as_str());
                        let _ = lookup_peer_narinfo(
                            state,
                            &store_hash,
                            &narinfo_path,
                            Some(current_route.identity),
                            lookup_deadline,
                        )
                        .await;
                        let retry_route = locked(&state.routes).get(path, Instant::now());
                        if let Some(retry_route) = retry_route {
                            if !matches!(&retry_route.provider, NarProvider::Mesh(_)) {
                                drop(fetch_permit);
                                return Box::pin(substituter_nar_conn(
                                    stream,
                                    state,
                                    path,
                                    include_body,
                                    keep_alive,
                                ))
                                .await;
                            }
                            current_route = retry_route;
                            continue;
                        }
                    }
                    write_fixed_with_body_conn(
                        stream,
                        404,
                        "Not Found",
                        "text/plain",
                        b"",
                        true,
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                let mut verifier =
                    VerifiedNarWriter::new(stream, current_route.identity, state.stall, keep_alive);
                match write_verified_h2_nar(&mut opened, &mut verifier).await {
                    Ok(()) => return Ok(keep_alive),
                    Err(error) => {
                        eprintln!("narjar: store mesh nar stream failed: {error}");
                        if should_invalidate_peer_route(&error) {
                            invalidate_mesh_route(state, path, host);
                        }
                        if attempt == 0 && !verifier.headers_started && error.is_peer_failure() {
                            let Some((store_hash, _)) = parse_nar_route(path) else {
                                break;
                            };
                            let lookup_deadline = tokio::time::Instant::now() + state.stall;
                            let narinfo_path = format!("/{}.narinfo", store_hash.as_str());
                            let _ = lookup_peer_narinfo(
                                state,
                                &store_hash,
                                &narinfo_path,
                                Some(current_route.identity),
                                lookup_deadline,
                            )
                            .await;
                            let retry_route = locked(&state.routes).get(path, Instant::now());
                            if let Some(retry_route) = retry_route {
                                if !matches!(&retry_route.provider, NarProvider::Mesh(_)) {
                                    drop(fetch_permit);
                                    return Box::pin(substituter_nar_conn(
                                        stream,
                                        state,
                                        path,
                                        include_body,
                                        keep_alive,
                                    ))
                                    .await;
                                }
                                current_route = retry_route;
                                continue;
                            }
                            write_fixed_with_body_conn(
                                stream,
                                404,
                                "Not Found",
                                "text/plain",
                                b"",
                                true,
                                keep_alive,
                            )
                            .await?;
                            return Ok(keep_alive);
                        }
                        return Ok(false);
                    }
                }
            }
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await?;
            Ok(keep_alive)
        }
        NarProvider::Mdns(cache) => {
            if state.mdns_catalog.is_self(
                cache,
                &locked(&state.mdns_catalog.self_names),
                &listener_addresses(state.mdns_catalog.listener),
            ) {
                invalidate_route(&state.routes, path);
                write_fixed_with_body_conn(
                    stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"",
                    true,
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }
            let result = MdnsNarTransfer {
                cache: cache.clone(),
                url: route.upstream_url.clone(),
                representation: route.representation,
                identity: route.identity,
                catalog: Arc::clone(&state.mdns_catalog),
                routes: &state.routes,
                route_path: path.to_owned(),
                max_nar_bytes: state.max_nar_bytes,
                max_encoded_nar_bytes: state.max_encoded_nar_bytes,
                max_decoder_memory_bytes: state.max_decoder_memory_bytes,
                blocking_fetches: Arc::clone(&state.blocking_peer_io),
                decoders: Arc::clone(&state.mdns_decoders),
                peer_fetches: Arc::clone(&state.peer_fetches),
                fetch_permit,
                timeout: state.stall,
            }
            .stream(stream, keep_alive)
            .await;
            if let Err(error) = &result {
                invalidate_mdns_transfer_error(
                    &state.mdns_catalog,
                    &state.routes,
                    &cache.fullname,
                    path,
                    error,
                    Instant::now(),
                );
            }
            result.map_err(|error| error.to_string())
        }
        NarProvider::External(fetcher) => {
            let deadline = tokio::time::Instant::now() + state.stall;
            let tracker = locked(&state.external_discoveries).get(path).cloned();
            let mut tried: Vec<Arc<dyn PeerNarFetcher>> = Vec::new();
            let mut initial = Some(Arc::clone(fetcher));
            loop {
                let notified = tracker.as_ref().map(|t| t.changed.notified());
                tokio::pin!(notified);
                if let Some(future) = notified.as_mut().as_pin_mut() {
                    future.enable();
                }
                let current = locked(&state.routes).get(path, Instant::now());
                let mut fetchers: Vec<_> = initial.take().into_iter().collect();
                if let Some(current) = current.filter(|current| current.identity == route.identity)
                {
                    fetchers.extend(current.external_fallbacks);
                }
                fetchers.retain(|candidate| !tried.iter().any(|old| Arc::ptr_eq(old, candidate)));
                for candidate in fetchers {
                    tried.push(Arc::clone(&candidate));
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match write_verified_provider_nar(
                        candidate,
                        route.identity,
                        remaining,
                        stream,
                        keep_alive,
                    )
                    .await
                    {
                        Ok(ProviderNarOutcome::Complete) => return Ok(keep_alive),
                        Ok(ProviderNarOutcome::FailedBeforeHeaders) => {}
                        Err(error) => {
                            if should_invalidate_peer_route(&error) {
                                invalidate_route(&state.routes, path);
                            }
                            return Err(error.to_string());
                        }
                    }
                }
                let Some(t) = &tracker else { break };
                if t.pending.load(Ordering::Acquire) == 0 {
                    let untried =
                        locked(&state.routes)
                            .get(path, Instant::now())
                            .is_some_and(|current| {
                                current.identity == route.identity
                                    && current.external_fallbacks.iter().any(|candidate| {
                                        !tried.iter().any(|old| Arc::ptr_eq(old, candidate))
                                    })
                            });
                    if untried {
                        continue;
                    }
                    break;
                }
                let Some(future) = notified.as_mut().as_pin_mut() else {
                    break;
                };
                if tokio::time::timeout_at(deadline, future).await.is_err() {
                    break;
                }
            }
            invalidate_route(&state.routes, path);
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await?;
            Ok(keep_alive)
        }
        NarProvider::Local => unreachable!("local route returned before peer dispatch"),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ProviderNarOutcome {
    Complete,
    FailedBeforeHeaders,
}

#[cfg(test)]
async fn write_provider_nar_with_fallbacks(
    fetchers: Vec<Arc<dyn PeerNarFetcher>>,
    identity: NarIdentity,
    timeout: Duration,
    stream: &mut TcpStream,
    keep_alive: bool,
) -> Result<bool, PeerTransferFailure> {
    for fetcher in fetchers {
        match write_verified_provider_nar(fetcher, identity, timeout, stream, keep_alive).await? {
            ProviderNarOutcome::Complete => return Ok(true),
            ProviderNarOutcome::FailedBeforeHeaders => {}
        }
    }
    Ok(false)
}

async fn write_verified_provider_nar(
    fetcher: Arc<dyn PeerNarFetcher>,
    identity: NarIdentity,
    timeout: Duration,
    stream: &mut TcpStream,
    keep_alive: bool,
) -> Result<ProviderNarOutcome, PeerTransferFailure> {
    let mut writer = VerifiedNarWriter::new(stream, identity, timeout, keep_alive);
    let (mut transfer, result) = if fetcher.supports_chunk_fetch() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Bytes>>(NAR_STREAM_CHANNEL_CAPACITY);
        let transfer =
            tokio::spawn(async move { fetcher.fetch_chunks(identity, tx, timeout).await });
        let result = async {
            loop {
                let Some(batch) = tokio::time::timeout(timeout, rx.recv())
                    .await
                    .map_err(|_| {
                        PeerTransferFailure::Peer("peer NAR transfer stalled".to_owned())
                    })?
                else {
                    break;
                };
                if !batch.is_empty() {
                    writer.push_bytes_batch(batch).await?;
                }
            }
            Ok::<(), PeerTransferFailure>(())
        }
        .await;
        (transfer, result)
    } else {
        // Size above 128 KiB read_many_chunks bursts to avoid partial duplex writes and wakeups.
        let (mut sender, mut receiver) = tokio::io::duplex(NAR_CHUNK * 4);
        let transfer =
            tokio::spawn(async move { fetcher.fetch(identity, &mut sender, timeout).await });
        let result = async {
            let mut chunk = vec![0; NAR_CHUNK];
            loop {
                let count = tokio::time::timeout(timeout, receiver.read(&mut chunk))
                    .await
                    .map_err(|_| PeerTransferFailure::Peer("peer NAR transfer stalled".to_owned()))?
                    .map_err(|error| PeerTransferFailure::Peer(error.to_string()))?;
                if count == 0 {
                    break;
                }
                writer.push(&chunk[..count]).await?;
            }
            Ok::<(), PeerTransferFailure>(())
        }
        .await;
        (transfer, result)
    };
    let abort = transfer.abort_handle();
    let result = async {
        result?;
        tokio::time::timeout(timeout, &mut transfer)
            .await
            .map_err(|_| PeerTransferFailure::Peer("peer NAR verification stalled".to_owned()))?
            .map_err(|error| {
                PeerTransferFailure::Peer(format!("peer NAR task failed: {error}"))
            })??;
        writer.finish().await?;
        Ok(())
    }
    .await;
    if result.is_err() {
        abort.abort();
        if !writer.headers_started {
            return Ok(ProviderNarOutcome::FailedBeforeHeaders);
        }
    }
    result.map(|()| ProviderNarOutcome::Complete)
}

enum WithheldNarTail {
    Small(Vec<u8>),
    Bytes(Bytes),
    Queue {
        chunks: std::collections::VecDeque<Bytes>,
        len: usize,
    },
}

impl WithheldNarTail {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Small(bytes) => bytes.as_slice(),
            Self::Bytes(bytes) => bytes.as_ref(),
            Self::Queue { .. } => &[],
        }
    }

    fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        match self {
            Self::Small(vec) => vec,
            Self::Bytes(bytes) => {
                let vec = bytes.to_vec();
                *self = Self::Small(vec);
                match self {
                    Self::Small(vec) => vec,
                    _ => unreachable!(),
                }
            }
            Self::Queue { chunks, len } => {
                let mut vec = Vec::with_capacity(*len);
                for chunk in chunks.drain(..) {
                    vec.extend_from_slice(&chunk);
                }
                *self = Self::Small(vec);
                match self {
                    Self::Small(vec) => vec,
                    _ => unreachable!(),
                }
            }
        }
    }

    fn as_mut_queue(&mut self) -> (&mut std::collections::VecDeque<Bytes>, &mut usize) {
        if !matches!(self, Self::Queue { .. }) {
            let mut chunks = std::collections::VecDeque::new();
            let mut len = 0usize;
            match std::mem::replace(
                self,
                Self::Queue {
                    chunks: std::collections::VecDeque::new(),
                    len: 0,
                },
            ) {
                Self::Small(vec) if !vec.is_empty() => {
                    len = vec.len();
                    chunks.push_back(Bytes::from(vec));
                }
                Self::Bytes(bytes) if !bytes.is_empty() => {
                    len = bytes.len();
                    chunks.push_back(bytes);
                }
                Self::Small(_) | Self::Bytes(_) => {}
                Self::Queue { .. } => unreachable!(),
            }
            *self = Self::Queue { chunks, len };
        }
        match self {
            Self::Queue { chunks, len } => (chunks, len),
            _ => unreachable!(),
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Small(vec) => vec.clear(),
            Self::Bytes(_) => *self = Self::Small(Vec::new()),
            Self::Queue { chunks, len } => {
                chunks.clear();
                *len = 0;
            }
        }
    }
}

async fn write_bytes_vectored<W: AsyncWrite + Unpin>(
    stream: &mut W,
    timeout: Duration,
    slices: &[Bytes],
) -> Result<(), PeerTransferFailure> {
    const MAX_IOVS: usize = 64;
    if slices.is_empty() {
        return Ok(());
    }
    tokio::time::timeout(timeout, async {
        let mut idx = 0usize;
        let mut offset = 0usize;
        while idx < slices.len() {
            let mut iovs = [std::io::IoSlice::new(&[]); MAX_IOVS];
            let mut count = 0usize;
            let mut scan = idx;
            while scan < slices.len() && count < MAX_IOVS {
                let slice = if scan == idx {
                    &slices[scan][offset..]
                } else {
                    &slices[scan][..]
                };
                if !slice.is_empty() {
                    iovs[count] = std::io::IoSlice::new(slice);
                    count += 1;
                }
                scan += 1;
            }
            if count == 0 {
                break;
            }
            let written = if count == 1 {
                stream.write(iovs[0].as_ref()).await?
            } else {
                stream.write_vectored(&iovs[..count]).await?
            };
            if written == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write zero bytes to loopback stream",
                ));
            }
            let mut rem = written;
            while idx < slices.len() && rem > 0 {
                let avail = slices[idx].len() - offset;
                if rem < avail {
                    offset += rem;
                    rem = 0;
                } else {
                    rem -= avail;
                    idx += 1;
                    offset = 0;
                }
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| PeerTransferFailure::Downstream("loopback NAR write stalled".to_owned()))?
    .map_err(|error| PeerTransferFailure::Downstream(error.to_string()))
}

/// Shared streaming verifier for peer and local NARs. It bounds bytes, hashes
/// the raw decoded stream, and withholds the tail until identity verification
/// passes. Callers keep their transport-specific decoding and can choose when
/// headers commit by calling `commit_headers` (mDNS commits after its HTTP
/// status).
struct VerifiedNarWriter<'a, W = TcpStream> {
    stream: &'a mut W,
    identity: NarIdentity,
    timeout: Duration,
    keep_alive: bool,
    headers_started: bool,
    received: u64,
    hasher: Sha256,
    withheld: WithheldNarTail,
    ready_slices: Vec<Bytes>,
}

impl<'a, W: AsyncWrite + Unpin> VerifiedNarWriter<'a, W> {
    fn new(stream: &'a mut W, identity: NarIdentity, timeout: Duration, keep_alive: bool) -> Self {
        Self {
            stream,
            identity,
            timeout,
            keep_alive,
            headers_started: false,
            received: 0,
            hasher: Sha256::new(),
            withheld: WithheldNarTail::Small(Vec::new()),
            ready_slices: Vec::new(),
        }
    }

    async fn commit_headers(&mut self) -> Result<(), PeerTransferFailure> {
        if self.headers_started {
            return Ok(());
        }
        // Treat an attempted header write as committed. `write_all` can fail
        // after a partial write, and retrying then would corrupt the response.
        self.headers_started = true;
        write_nar_headers_conn(self.stream, self.identity.size().get(), self.keep_alive)
            .await
            .map_err(PeerTransferFailure::Downstream)
    }

    async fn write_pair(&mut self, first: &[u8], second: &[u8]) -> Result<(), PeerTransferFailure> {
        let mut a = first;
        let mut b = second;
        tokio::time::timeout(self.timeout, async {
            while !a.is_empty() && !b.is_empty() {
                let bufs = [std::io::IoSlice::new(a), std::io::IoSlice::new(b)];
                let written = self.stream.write_vectored(&bufs).await?;
                if written == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write zero bytes to loopback stream",
                    ));
                }
                if written < a.len() {
                    a = &a[written..];
                } else {
                    let rem = written - a.len();
                    a = &[];
                    b = &b[rem..];
                }
            }
            if !a.is_empty() {
                self.stream.write_all(a).await?;
            }
            if !b.is_empty() {
                self.stream.write_all(b).await?;
            }
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| PeerTransferFailure::Downstream("loopback NAR write stalled".to_owned()))?
        .map_err(|error| PeerTransferFailure::Downstream(error.to_string()))
    }

    async fn push_bytes_batch(&mut self, batch: Vec<Bytes>) -> Result<(), PeerTransferFailure> {
        let mut total_added = 0u64;
        for chunk in &batch {
            if chunk.is_empty() {
                continue;
            }
            self.hasher.update(chunk);
            total_added = total_added
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| PeerTransferFailure::Peer("decoded NAR size overflow".to_owned()))?;
        }
        if total_added == 0 {
            return Ok(());
        }
        let next_received = self
            .received
            .checked_add(total_added)
            .ok_or_else(|| PeerTransferFailure::Peer("decoded NAR size overflow".to_owned()))?;
        if next_received > self.identity.size().get() {
            return Err(PeerTransferFailure::Peer(
                "decoded NAR exceeds NarSize".to_owned(),
            ));
        }
        self.received = next_received;

        let to_send = {
            let (chunks, len) = self.withheld.as_mut_queue();
            for chunk in batch {
                if !chunk.is_empty() {
                    *len += chunk.len();
                    chunks.push_back(chunk);
                }
            }
            len.saturating_sub(NAR_TAIL_BYTES)
        };
        if to_send == 0 {
            return Ok(());
        }
        self.commit_headers().await?;
        self.ready_slices.clear();
        {
            let (chunks, len) = self.withheld.as_mut_queue();
            let mut rem = to_send;
            while rem > 0 {
                let mut front = chunks.pop_front().expect("queue len tracks bytes");
                if front.len() <= rem {
                    rem -= front.len();
                    *len -= front.len();
                    self.ready_slices.push(front);
                } else {
                    let prefix = front.split_to(rem);
                    *len -= rem;
                    rem = 0;
                    chunks.push_front(front);
                    self.ready_slices.push(prefix);
                }
            }
        }
        let result = write_bytes_vectored(self.stream, self.timeout, &self.ready_slices).await;
        self.ready_slices.clear();
        result
    }

    async fn push_bytes(&mut self, chunk: Bytes) -> Result<(), PeerTransferFailure> {
        if chunk.len() < NAR_TAIL_BYTES {
            return self.push(&chunk).await;
        }
        self.hasher.update(&chunk);
        let next_received = self
            .received
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| PeerTransferFailure::Peer("decoded NAR size overflow".to_owned()))?;
        if next_received > self.identity.size().get() {
            return Err(PeerTransferFailure::Peer(
                "decoded NAR exceeds NarSize".to_owned(),
            ));
        }
        self.received = next_received;
        self.commit_headers().await?;
        let direct_len = chunk.len() - NAR_TAIL_BYTES;
        let prev = std::mem::replace(
            &mut self.withheld,
            WithheldNarTail::Bytes(chunk.slice(direct_len..)),
        );
        match prev {
            WithheldNarTail::Queue { chunks, .. } => {
                let mut slices: Vec<Bytes> = chunks.into_iter().collect();
                if direct_len > 0 {
                    slices.push(chunk.slice(..direct_len));
                }
                write_bytes_vectored(self.stream, self.timeout, &slices).await
            }
            _ => self.write_pair(prev.as_slice(), &chunk[..direct_len]).await,
        }
    }

    async fn push(&mut self, chunk: &[u8]) -> Result<(), PeerTransferFailure> {
        self.hasher.update(chunk);
        if chunk.len() >= NAR_TAIL_BYTES {
            let next_received = self
                .received
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| PeerTransferFailure::Peer("decoded NAR size overflow".to_owned()))?;
            if next_received > self.identity.size().get() {
                return Err(PeerTransferFailure::Peer(
                    "decoded NAR exceeds NarSize".to_owned(),
                ));
            }
            self.received = next_received;
            self.commit_headers().await?;
            let withheld = self.withheld.as_slice();
            if !withheld.is_empty() {
                tokio::time::timeout(self.timeout, self.stream.write_all(withheld))
                    .await
                    .map_err(|_| {
                        PeerTransferFailure::Downstream("loopback NAR write stalled".to_owned())
                    })?
                    .map_err(|error| PeerTransferFailure::Downstream(error.to_string()))?;
            }
            let direct_len = chunk.len() - NAR_TAIL_BYTES;
            if direct_len > 0 {
                tokio::time::timeout(self.timeout, self.stream.write_all(&chunk[..direct_len]))
                    .await
                    .map_err(|_| {
                        PeerTransferFailure::Downstream("loopback NAR write stalled".to_owned())
                    })?
                    .map_err(|error| PeerTransferFailure::Downstream(error.to_string()))?;
            }
            match &mut self.withheld {
                WithheldNarTail::Small(withheld) if withheld.len() == NAR_TAIL_BYTES => {
                    withheld.copy_from_slice(&chunk[direct_len..]);
                }
                WithheldNarTail::Small(withheld) => {
                    withheld.clear();
                    withheld.extend_from_slice(&chunk[direct_len..]);
                }
                WithheldNarTail::Bytes(_) | WithheldNarTail::Queue { .. } => {
                    self.withheld = WithheldNarTail::Small(Vec::from(&chunk[direct_len..]));
                }
            }
            return Ok(());
        }
        let withheld = self.withheld.as_mut_vec();
        let send_length = append_unverified_nar_chunk(
            withheld,
            &mut self.received,
            chunk,
            self.identity.size().get(),
        )
        .map_err(PeerTransferFailure::Peer)?;
        if send_length == 0 {
            return Ok(());
        }
        self.commit_headers().await?;
        let withheld = self.withheld.as_mut_vec();
        tokio::time::timeout(
            self.timeout,
            self.stream.write_all(&withheld[..send_length]),
        )
        .await
        .map_err(|_| PeerTransferFailure::Downstream("loopback NAR write stalled".to_owned()))?
        .map_err(|error| PeerTransferFailure::Downstream(error.to_string()))?;
        withheld.drain(..send_length);
        Ok(())
    }

    async fn finish(&mut self) -> Result<(), PeerTransferFailure> {
        if self.received != self.identity.size().get()
            || NarHash::from_digest(self.hasher.clone().finalize().into()) != self.identity.hash()
        {
            return Err(PeerTransferFailure::Peer(
                "peer NAR does not match its advertised identity".to_owned(),
            ));
        }
        self.commit_headers().await?;
        match &mut self.withheld {
            WithheldNarTail::Queue { chunks, len } => {
                self.ready_slices.clear();
                self.ready_slices.extend(chunks.drain(..));
                *len = 0;
                let result =
                    write_bytes_vectored(self.stream, self.timeout, &self.ready_slices).await;
                self.ready_slices.clear();
                result?;
            }
            _ => {
                let withheld = self.withheld.as_slice();
                tokio::time::timeout(self.timeout, self.stream.write_all(withheld))
                    .await
                    .map_err(|_| {
                        PeerTransferFailure::Downstream("loopback NAR write stalled".to_owned())
                    })?
                    .map_err(|error| PeerTransferFailure::Downstream(error.to_string()))?;
                self.withheld.clear();
            }
        }
        Ok(())
    }
}

async fn write_verified_local_nar(
    mut body: crate::cache::storage::NarReadBody<'_>,
    identity: NarIdentity,
    timeout: Duration,
    stream: &mut TcpStream,
    keep_alive: bool,
) -> Result<bool, String> {
    let mut verifier = VerifiedNarWriter::new(stream, identity, timeout, keep_alive);
    verifier
        .commit_headers()
        .await
        .map_err(|error| error.to_string())?;
    let mut buffer = vec![0; NAR_CHUNK];
    loop {
        let count = tokio::task::block_in_place(|| body.read(&mut buffer))
            .map_err(|error| error.to_string())?;
        if count == 0 {
            break;
        }
        match verifier.push(&buffer[..count]).await {
            Ok(()) => {}
            Err(error) if error.is_peer_failure() => return Ok(false),
            Err(error) => return Err(error.to_string()),
        }
    }
    match verifier.finish().await {
        Ok(()) => Ok(true),
        Err(error) if error.is_peer_failure() => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

fn invalidate_route(routes: &Mutex<MeshRoutes>, path: &str) {
    locked(routes).remove(path);
}

fn invalidate_mesh_route(state: &MeshState, path: &str, host: &MeshHost) {
    invalidate_route(&state.routes, path);
    back_off_mesh_peer(state, host, Instant::now());
}

struct MdnsNarTransfer<'a> {
    cache: MdnsCache,
    url: String,
    representation: NarRepresentation,
    identity: NarIdentity,
    catalog: Arc<MdnsCatalog>,
    routes: &'a Mutex<MeshRoutes>,
    route_path: String,
    max_nar_bytes: u64,
    max_encoded_nar_bytes: u64,
    max_decoder_memory_bytes: u64,
    blocking_fetches: Arc<Semaphore>,
    decoders: Arc<Semaphore>,
    peer_fetches: Arc<Semaphore>,
    fetch_permit: tokio::sync::OwnedSemaphorePermit,
    timeout: Duration,
}

impl MdnsNarTransfer<'_> {
    async fn stream<W: AsyncWrite + Unpin>(
        self,
        stream: &mut W,
        keep_alive: bool,
    ) -> Result<bool, PeerTransferFailure> {
        let Self {
            cache,
            url,
            representation,
            identity,
            catalog,
            routes,
            route_path,
            max_nar_bytes,
            max_encoded_nar_bytes,
            max_decoder_memory_bytes,
            blocking_fetches,
            decoders,
            peer_fetches,
            fetch_permit,
            timeout,
        } = self;
        if representation.encoded_size().get() > max_encoded_nar_bytes {
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await
            .map_err(PeerTransferFailure::Downstream)?;
            return Ok(keep_alive);
        }
        let needs_decoder = match representation.file_name().encoding() {
            WireEncoding::Compressed(_) => true,
            WireEncoding::Raw => false,
        };
        let Some((fetch_permit, decoder_permit)) = acquire_mdns_transfer_permits(
            fetch_permit,
            &peer_fetches,
            &decoders,
            needs_decoder,
            timeout,
        )
        .await
        else {
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await
            .map_err(PeerTransferFailure::Downstream)?;
            return Ok(keep_alive);
        };
        let Ok(blocking_permit) = blocking_fetches.try_acquire_owned() else {
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await
            .map_err(PeerTransferFailure::Downstream)?;
            return Ok(keep_alive);
        };
        let (header_tx, header_rx) = tokio::sync::oneshot::channel();
        let (complete_tx, complete_rx) = tokio::sync::oneshot::channel();
        let (body_tx, mut body_rx) = tokio::sync::mpsc::channel(2);
        let request_cache = cache.clone();
        let listener = catalog.listener;
        let mut header_tx = Some(header_tx);
        let worker = tokio::task::spawn_blocking(move || {
            let _blocking_permit = blocking_permit;
            let _decoder_permit = decoder_permit;
            let _fetch_permit = fetch_permit;
            let result = (|| {
                let agent = mdns_agent(&request_cache, listener, timeout);
                let response = agent
                    .get(&url)
                    .header("Accept-Encoding", "identity")
                    .call()
                    .map_err(|error| error.to_string())?;
                let status = response.status().as_u16();
                let content_length = parse_content_length(response.headers())?;
                let content_encoding = response
                    .headers()
                    .get("content-encoding")
                    .and_then(|value| value.to_str().ok());
                if content_encoding.is_some_and(|value| !value.eq_ignore_ascii_case("identity")) {
                    return Err("mDNS NAR response used an unsupported content encoding".to_owned());
                }
                if content_length
                    .is_some_and(|length| length != representation.encoded_size().get())
                {
                    return Err("mDNS NAR content-length differs from its narinfo".to_owned());
                }
                if header_tx
                    .take()
                    .is_none_or(|sender| sender.send(Ok((status, content_length))).is_err())
                {
                    return Err("loopback client closed before NAR headers".to_owned());
                }
                if status != 200 {
                    return Err(format!("mDNS cache returned HTTP {status}"));
                }
                let source = response.into_body().into_reader();
                let mut destination = ChannelWriter(body_tx);
                crate::cache::storage::receive_peer_nar(
                    source,
                    &mut destination,
                    representation,
                    max_nar_bytes,
                    max_decoder_memory_bytes,
                )
                .map_err(|error| error.to_string())
            })();
            let completion = match result {
                Ok(received) if received == identity => Ok(()),
                Ok(_) => Err("peer NAR differs from its narinfo identity".to_owned()),
                Err(error) => Err(error),
            };
            let header_error = completion.as_ref().err().cloned();
            let _ = complete_tx.send(completion);
            if let (Some(sender), Some(error)) = (header_tx, header_error) {
                let _ = sender.send(Err(error));
            }
        });
        let status = match tokio::time::timeout(timeout, header_rx).await {
            Ok(Ok(Ok((status, content_length)))) => {
                if content_length
                    .is_some_and(|length| length != representation.encoded_size().get())
                {
                    write_fixed_with_body_conn(
                        stream,
                        404,
                        "Not Found",
                        "text/plain",
                        b"",
                        true,
                        keep_alive,
                    )
                    .await
                    .map_err(PeerTransferFailure::Downstream)?;
                    return Ok(keep_alive);
                }
                status
            }
            Ok(Ok(Err(_))) | Ok(Err(_)) | Err(_) => {
                invalidate_mdns_route(
                    &catalog,
                    routes,
                    &cache.fullname,
                    &route_path,
                    Instant::now(),
                );
                write_fixed_with_body_conn(
                    stream,
                    404,
                    "Not Found",
                    "text/plain",
                    b"",
                    true,
                    keep_alive,
                )
                .await
                .map_err(PeerTransferFailure::Downstream)?;
                return Ok(keep_alive);
            }
        };
        if status == 401 || status == 403 {
            invalidate_mdns_route(
                &catalog,
                routes,
                &cache.fullname,
                &route_path,
                Instant::now(),
            );
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await
            .map_err(PeerTransferFailure::Downstream)?;
            return Ok(keep_alive);
        }
        if status != 200 {
            invalidate_mdns_route(
                &catalog,
                routes,
                &cache.fullname,
                &route_path,
                Instant::now(),
            );
            write_fixed_with_body_conn(
                stream,
                404,
                "Not Found",
                "text/plain",
                b"",
                true,
                keep_alive,
            )
            .await
            .map_err(PeerTransferFailure::Downstream)?;
            return Ok(keep_alive);
        }
        let mut verifier = VerifiedNarWriter::new(stream, identity, timeout, keep_alive);
        verifier.commit_headers().await?;
        while let Some(chunk) = tokio::time::timeout(timeout, body_rx.recv())
            .await
            .map_err(|_| "mDNS NAR transfer stalled".to_owned())?
        {
            if let Err(error) = verifier.push(&chunk).await {
                if error.is_peer_failure() {
                    eprintln!("narjar: mDNS NAR exceeded its advertised size: {error}");
                    invalidate_mdns_route(
                        &catalog,
                        routes,
                        &cache.fullname,
                        &route_path,
                        Instant::now(),
                    );
                    return Ok(false);
                }
                return Err(error);
            }
        }
        let completed = tokio::time::timeout(timeout, complete_rx)
            .await
            .map_err(|_| "mDNS NAR verification stalled".to_owned())?
            .map_err(|_| "mDNS NAR verification worker stopped".to_owned())?;
        if let Err(error) = completed {
            eprintln!("narjar: mDNS NAR verification failed: {error}");
            invalidate_mdns_route(
                &catalog,
                routes,
                &cache.fullname,
                &route_path,
                Instant::now(),
            );
            return Ok(false);
        }
        worker
            .await
            .map_err(|error| format!("mDNS NAR task failed: {error}"))?;
        if let Err(error) = verifier.finish().await {
            if !error.is_peer_failure() {
                return Err(error);
            }
            eprintln!("narjar: mDNS NAR verification failed: {error}");
            invalidate_mdns_route(
                &catalog,
                routes,
                &cache.fullname,
                &route_path,
                Instant::now(),
            );
            return Ok(false);
        }
        Ok(keep_alive)
    }
}

fn append_unverified_nar_chunk(
    withheld: &mut Vec<u8>,
    received: &mut u64,
    chunk: &[u8],
    expected_size: u64,
) -> Result<usize, String> {
    let next_received = received
        .checked_add(chunk.len() as u64)
        .ok_or_else(|| "decoded NAR size overflow".to_owned())?;
    if next_received > expected_size {
        return Err("decoded NAR exceeds NarSize".to_owned());
    }
    *received = next_received;
    withheld.extend_from_slice(chunk);
    Ok(withheld.len().saturating_sub(NAR_TAIL_BYTES))
}

struct ChannelWriter(tokio::sync::mpsc::Sender<Vec<u8>>);

impl Write for ChannelWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.0
            .blocking_send(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "loopback client closed"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn mdns_agent(cache: &MdnsCache, listener: SocketAddr, timeout: Duration) -> Agent {
    crate::http_client::idle_agent_with_resolver(timeout, MdnsResolver::for_cache(cache, listener))
}

struct ProbeGuard<'a> {
    probing: &'a Mutex<BTreeSet<String>>,
    name: String,
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        locked(self.probing).remove(&self.name);
    }
}

async fn ensure_usable(
    state: &MeshState,
    host: &MeshHost,
    deadline: tokio::time::Instant,
    attempt_is_share: bool,
) -> Result<(), MeshFetchError> {
    if locked(&state.usable).contains(host.name()) {
        return Ok(());
    }
    if !locked(&state.probing).insert(host.name().to_owned()) {
        return Err(MeshFetchError::ProbeInProgress);
    }
    let _probe_guard = ProbeGuard {
        probing: &state.probing,
        name: host.name().to_owned(),
    };
    if locked(&state.usable).contains(host.name()) {
        return Ok(());
    }
    if mesh_peer_is_backed_off(state, host, Instant::now()) {
        return Err(MeshFetchError::BackedOff);
    }
    let now = tokio::time::Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        return Err(MeshFetchError::Deadline);
    }
    let (probe_timeout, capped_probe) = bounded_connect_timeout(remaining, state.connect_timeout);
    let probe_deadline = now
        .checked_add(probe_timeout)
        .unwrap_or(deadline)
        .min(deadline);
    let result = match tokio::time::timeout_at(
        probe_deadline,
        fetch_bytes(state, host, "/nix-cache-info", 64 * 1024, probe_deadline),
    )
    .await
    {
        Ok(Ok(Some(_))) => {
            locked(&state.usable).insert(host.name().to_owned());
            locked(&state.peer_backoff).remove(host.name());
            return Ok(());
        }
        Ok(Ok(None)) => Err(MeshFetchError::Peer(format!(
            "mesh host {} has no cache info",
            host.name()
        ))),
        Ok(Err(MeshFetchError::Deadline)) | Err(_) if capped_probe => Err(MeshFetchError::Peer(
            format!("mesh host {} cache info timed out", host.name()),
        )),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(MeshFetchError::Deadline),
    };
    if let Err(error) = &result
        && should_back_off_mesh_attempt(error, attempt_is_share)
    {
        back_off_mesh_peer(state, host, Instant::now());
    }
    result
}

fn mesh_peer_is_backed_off(state: &MeshState, host: &MeshHost, now: Instant) -> bool {
    let mut backoff = locked(&state.peer_backoff);
    if let Some(until) = backoff.get(host.name()).copied() {
        if until > now {
            return true;
        }
        backoff.remove(host.name());
    }
    false
}

fn back_off_mesh_peer(state: &MeshState, host: &MeshHost, now: Instant) {
    locked(&state.usable).remove(host.name());
    locked(&state.http2_pool).remove(host.name());
    let name = host.name().to_owned();
    locked(&state.peer_backoff).insert(
        name.clone(),
        now + jittered_peer_backoff(&name, PEER_BACKOFF),
    );
}

fn clear_mesh_peer_backoff(state: &MeshState, host: &MeshHost) {
    locked(&state.peer_backoff).remove(host.name());
}

async fn fetch_bytes(
    state: &MeshState,
    host: &MeshHost,
    path: &str,
    limit: usize,
    deadline: tokio::time::Instant,
) -> Result<Option<Vec<u8>>, MeshFetchError> {
    match &state.fetch {
        FetchMode::Http => {
            let mut opened = http2_open(state, host, path, deadline).await?;
            if opened.status == 404 {
                return Ok(None);
            }
            if opened.status != 200 {
                return Err(MeshFetchError::Peer(format!(
                    "mesh host {} returned {} for {path}",
                    host.name(),
                    opened.status
                )));
            }
            let body = read_limited(&mut opened, limit, deadline).await?;
            Ok(Some(body))
        }
        #[cfg(test)]
        FetchMode::Script(script) => match script(host, path).map_err(MeshFetchError::Peer)? {
            ScriptReply::Miss => Ok(None),
            ScriptReply::Body(body) if body.len() > limit => Err(MeshFetchError::Peer(
                "mesh response is too large".to_owned(),
            )),
            ScriptReply::Body(body) => Ok(Some(body)),
            ScriptReply::Pending => std::future::pending().await,
        },
    }
}

struct H2Response {
    status: u16,
    content_length: Option<u64>,
    body: h2::RecvStream,
    flow: h2::FlowControl,
    _active: Option<ActiveStreamGuard>,
}

fn is_nar_path(path: &str) -> bool {
    path.starts_with("/nar/")
}

async fn http2_open(
    state: &MeshState,
    host: &MeshHost,
    path: &str,
    deadline: tokio::time::Instant,
) -> Result<H2Response, MeshFetchError> {
    http2_open_with(&state.http2_pool, host.name(), path, deadline, || {
        connect_host(
            host,
            deadline,
            state.connect_timeout,
            &state.blocking_peer_io,
        )
    })
    .await
}

async fn http2_open_with<F, Fut>(
    pool: &Arc<Mutex<Http2Pool>>,
    host_name: &str,
    path: &str,
    deadline: tokio::time::Instant,
    connect: F,
) -> Result<H2Response, MeshFetchError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<TcpStream, MeshFetchError>>,
{
    let allow_expand = is_nar_path(path);
    let mut pooled_retries = 0;
    let reservation = loop {
        let action = locked(pool).select_or_reserve(host_name, allow_expand, pool);
        match action {
            PoolAction::Reuse { id, sender, active } => {
                match http2_send(sender, path, deadline, Some(active)).await {
                    Ok(response) => return Ok(response),
                    Err(MeshFetchError::Deadline) => {
                        locked(pool).evict_if_id(host_name, id);
                        return Err(MeshFetchError::Deadline);
                    }
                    Err(error) => {
                        let still_has_conns = {
                            let mut locked_pool = locked(pool);
                            locked_pool.evict_if_id(host_name, id);
                            locked_pool.has_conns(host_name)
                        };
                        pooled_retries += 1;
                        if still_has_conns && pooled_retries >= MAX_H2_CONNS_PER_HOST {
                            return Err(error);
                        }
                    }
                }
            }
            PoolAction::Connect(reservation) => break reservation,
            PoolAction::Wait(mut rx) => {
                let _ = tokio::time::timeout_at(deadline, rx.changed())
                    .await
                    .map_err(|_| MeshFetchError::Deadline)?;
            }
        }
    };
    let stream = connect().await?;
    let (client, connection) = tokio::time::timeout_at(
        deadline,
        h2::client::Builder::new()
            .max_frame_size(MESH_H2_MAX_FRAME_SIZE)
            .initial_window_size(MESH_H2_INITIAL_WINDOW_SIZE)
            .initial_connection_window_size(MESH_H2_INITIAL_CONNECTION_WINDOW_SIZE)
            .handshake::<_, Bytes>(stream),
    )
    .await
    .map_err(|_| MeshFetchError::Deadline)?
    .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    let owned_host = host_name.to_owned();
    let (id, active) = reservation.commit(client.clone());
    let pool_clone = Arc::clone(pool);
    tokio::spawn(async move {
        let _ = connection.await;
        locked(&pool_clone).evict_if_id(&owned_host, id);
    });
    let result = http2_send(client, path, deadline, Some(active)).await;
    if result.is_err() {
        locked(pool).evict_if_id(host_name, id);
    }
    result
}

async fn http2_send(
    client: h2::client::SendRequest<Bytes>,
    path: &str,
    deadline: tokio::time::Instant,
    active: Option<ActiveStreamGuard>,
) -> Result<H2Response, MeshFetchError> {
    let mut client = tokio::time::timeout_at(deadline, client.ready())
        .await
        .map_err(|_| MeshFetchError::Deadline)?
        .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    let request = http::Request::builder()
        .method(http::Method::GET)
        .version(http::Version::HTTP_2)
        .uri(mesh_uri(path).map_err(MeshFetchError::Peer)?)
        .body(())
        .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    let (response, _send) = client
        .send_request(request, true)
        .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    let response = tokio::time::timeout_at(deadline, response)
        .await
        .map_err(|_| MeshFetchError::Deadline)?
        .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    let (parts, mut body) = response.into_parts();
    let flow = body.flow_control().clone();
    let content_length = parse_content_length(&parts.headers).map_err(MeshFetchError::Peer)?;
    Ok(H2Response {
        status: parts.status.as_u16(),
        content_length,
        body,
        flow,
        _active: active,
    })
}

#[cfg(test)]
async fn http2_exchange(
    stream: TcpStream,
    path: &str,
    deadline: tokio::time::Instant,
) -> Result<H2Response, MeshFetchError> {
    let (client, connection) = tokio::time::timeout_at(deadline, h2::client::handshake(stream))
        .await
        .map_err(|_| MeshFetchError::Deadline)?
        .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    http2_send(client, path, deadline, None).await
}

fn mesh_uri(path: &str) -> Result<http::Uri, String> {
    if !path.starts_with('/') {
        return Err(format!("mesh path is invalid: {path}"));
    }
    format!("https://mesh{path}")
        .parse()
        .map_err(|error| format!("mesh path is invalid: {error}"))
}

async fn read_limited(
    got: &mut H2Response,
    limit: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, MeshFetchError> {
    if got
        .content_length
        .is_some_and(|length| length > limit as u64)
    {
        return Err(MeshFetchError::Peer(
            "mesh response is too large".to_owned(),
        ));
    }
    let mut out = Vec::new();
    loop {
        let next = tokio::time::timeout_at(deadline, got.body.data())
            .await
            .map_err(|_| MeshFetchError::Deadline)?;
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|error| MeshFetchError::Peer(error.to_string()))?;
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(MeshFetchError::Peer(
                "mesh response is too large".to_owned(),
            ));
        }
        out.extend_from_slice(&chunk);
        got.flow
            .release_capacity(chunk.len())
            .map_err(|error| MeshFetchError::Peer(error.to_string()))?;
    }
    if got
        .content_length
        .is_some_and(|length| length != out.len() as u64)
    {
        return Err(MeshFetchError::Peer(
            "mesh response length does not match content-length".to_owned(),
        ));
    }
    Ok(out)
}

async fn write_verified_h2_nar(
    got: &mut H2Response,
    verifier: &mut VerifiedNarWriter<'_>,
) -> Result<(), PeerTransferFailure> {
    loop {
        let next = tokio::time::timeout(verifier.timeout, got.body.data())
            .await
            .map_err(|_| PeerTransferFailure::Peer("mesh body stalled".to_owned()))?;
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|error| PeerTransferFailure::Peer(error.to_string()))?;
        let chunk_len = chunk.len();
        verifier.push_bytes(chunk).await?;
        got.flow
            .release_capacity(chunk_len)
            .map_err(|error| PeerTransferFailure::Peer(error.to_string()))?;
    }
    verifier.finish().await
}

fn normalize_mesh_narinfo(
    original: &[u8],
    claims: &NarInfoClaims,
    route_id: &str,
) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(original).map_err(|error| error.to_string())?;
    let mut output = String::with_capacity(text.len() + route_id.len());
    let mut transport_written = false;
    for line in text.lines() {
        let Some((key, raw_value)) = line.split_once(':') else {
            output.push_str(line);
            output.push('\n');
            continue;
        };
        if ["URL", "Compression", "FileHash", "FileSize"].contains(&key) {
            continue;
        }
        let value = raw_value.strip_prefix(' ').unwrap_or(raw_value);
        if ["Deriver", "CA"].contains(&key) && value.trim().is_empty() {
            continue;
        }
        if key == "Sig" {
            if !transport_written {
                write_raw_transport_fields(&mut output, claims, route_id);
                transport_written = true;
            }
            output.push_str("Sig: ");
            output.push_str(value);
            output.push('\n');
        } else {
            output.push_str(key);
            output.push_str(": ");
            output.push_str(value);
            output.push('\n');
        }
    }
    if !transport_written {
        write_raw_transport_fields(&mut output, claims, route_id);
    }
    if output.len() > narinfo_limit() {
        return Err("normalized mesh narinfo exceeds the configured limit".to_owned());
    }
    Ok(output.into_bytes())
}

fn write_raw_transport_fields(output: &mut String, claims: &NarInfoClaims, route_id: &str) {
    use std::fmt::Write as _;
    let identity = claims.identity();
    let _ = writeln!(output, "URL: nar/{route_id}");
    let _ = writeln!(output, "Compression: none");
    let _ = writeln!(output, "FileHash: sha256:{}", identity.hash());
    let _ = writeln!(output, "FileSize: {}", identity.size());
}

fn narinfo_limit() -> usize {
    usize::try_from(MAX_NARINFO_BYTES).unwrap_or(1024 * 1024)
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn write_fixed(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), String> {
    write_fixed_with_body(stream, status, reason, content_type, body, true).await
}

async fn write_fixed_with_body(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    include_body: bool,
) -> Result<(), String> {
    write_fixed_with_body_conn(
        stream,
        status,
        reason,
        content_type,
        body,
        include_body,
        false,
    )
    .await
}

async fn write_fixed_with_body_conn<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    include_body: bool,
    keep_alive: bool,
) -> Result<(), String> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: {connection}\r\n\r\n",
        body.len()
    );
    write_substituter_bytes(stream, header.as_bytes()).await?;
    if include_body {
        write_substituter_bytes(stream, body).await?;
    }
    Ok(())
}

async fn write_method_not_allowed(stream: &mut TcpStream) -> Result<(), String> {
    write_substituter_bytes(
        stream,
        b"HTTP/1.1 405 Method Not Allowed\r\nallow: GET, HEAD\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await
}

async fn write_nar_headers_conn<W: AsyncWrite + Unpin>(
    stream: &mut W,
    length: u64,
    keep_alive: bool,
) -> Result<(), String> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let header = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/x-nix-nar\r\ncontent-length: {length}\r\nconnection: {connection}\r\n\r\n"
    );
    tokio::time::timeout(
        SUBSTITUTER_WRITE_TIMEOUT,
        stream.write_all(header.as_bytes()),
    )
    .await
    .map_err(|_| "loopback response write stalled".to_owned())?
    .map_err(|error| error.to_string())
}

async fn write_substituter_bytes<W: AsyncWrite + Unpin>(
    stream: &mut W,
    bytes: &[u8],
) -> Result<(), String> {
    tokio::time::timeout(SUBSTITUTER_WRITE_TIMEOUT, stream.write_all(bytes))
        .await
        .map_err(|_| "loopback response write stalled".to_owned())?
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        io::Read,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use tokio::{
        net::{TcpListener, TcpStream},
        sync::watch,
    };

    use super::*;
    use crate::{cache::storage::StoreHash, peer_share::ShareIndex};

    struct TestPeerFetcher(Vec<u8>);

    struct ChunkedPeerFetcher {
        chunks: Vec<Bytes>,
        error: Option<&'static str>,
        fetch_calls: Arc<AtomicUsize>,
        chunk_calls: Arc<AtomicUsize>,
    }

    impl ChunkedPeerFetcher {
        fn new(chunks: Vec<Bytes>, error: Option<&'static str>) -> Self {
            Self {
                chunks,
                error,
                fetch_calls: Arc::new(AtomicUsize::new(0)),
                chunk_calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl PeerNarFetcher for ChunkedPeerFetcher {
        fn fetch<'a>(
            &'a self,
            _identity: NarIdentity,
            _output: &'a mut (dyn AsyncWrite + Unpin + Send),
            _timeout: Duration,
        ) -> PeerProviderFuture<'a, ()> {
            self.fetch_calls.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {
                Err("duplex fetch should not be used for chunked fetcher".to_owned())
            })
        }

        fn supports_chunk_fetch(&self) -> bool {
            true
        }

        fn fetch_chunks<'a>(
            &'a self,
            _identity: NarIdentity,
            tx: tokio::sync::mpsc::Sender<Vec<Bytes>>,
            _timeout: Duration,
        ) -> PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                self.chunk_calls.fetch_add(1, Ordering::Relaxed);
                for chunk in &self.chunks {
                    if tx.send(vec![chunk.clone()]).await.is_err() {
                        break;
                    }
                }
                if let Some(error) = self.error {
                    return Err(error.to_owned());
                }
                Ok(())
            })
        }
    }

    struct CountingPeerFetcher {
        body: Vec<u8>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl PeerNarFetcher for CountingPeerFetcher {
        fn fetch<'a>(
            &'a self,
            _identity: NarIdentity,
            output: &'a mut (dyn AsyncWrite + Unpin + Send),
            _timeout: Duration,
        ) -> PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::Relaxed);
                output
                    .write_all(&self.body)
                    .await
                    .map_err(|error| error.to_string())
            })
        }
    }

    impl PeerNarFetcher for TestPeerFetcher {
        fn fetch<'a>(
            &'a self,
            _identity: NarIdentity,
            output: &'a mut (dyn AsyncWrite + Unpin + Send),
            _timeout: Duration,
        ) -> PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                output
                    .write_all(&self.0)
                    .await
                    .map_err(|error| error.to_string())
            })
        }
    }

    struct TestPeerProvider {
        narinfo: Vec<u8>,
        fetcher: Arc<dyn PeerNarFetcher>,
    }

    struct MultiCandidateProvider {
        hits: Vec<PeerProviderHit>,
        last_hit_at: Option<tokio::time::Instant>,
        finish_delay: Duration,
    }

    struct FailureThenHitProvider(PeerProviderHit);

    struct FailureFloodProvider(Arc<std::sync::atomic::AtomicBool>);

    struct CloseThenErrorProvider;

    impl PeerProvider for FailureThenHitProvider {
        fn source(&self) -> crate::cache::metrics::PeerSubstituterSource {
            crate::cache::metrics::PeerSubstituterSource::Peerix
        }

        fn lookup<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Option<PeerProviderHit>> {
            Box::pin(async { Ok(None) })
        }

        fn lookup_candidates<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Vec<PeerProviderHit>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn discover<'a>(
            &'a self,
            _hash: &'a StoreHash,
            sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
        ) -> PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                for _ in 0..MAX_PEER_PROVIDER_CANDIDATES + 8 {
                    if sender.send(PeerProviderCandidate::Failure).await.is_err() {
                        return Ok(());
                    }
                }
                let _ = sender
                    .send(PeerProviderCandidate::Hit(PeerProviderHit {
                        narinfo: self.0.narinfo.clone(),
                        fetcher: Arc::clone(&self.0.fetcher),
                    }))
                    .await;
                Ok(())
            })
        }
    }

    impl PeerProvider for FailureFloodProvider {
        fn source(&self) -> crate::cache::metrics::PeerSubstituterSource {
            crate::cache::metrics::PeerSubstituterSource::Peerix
        }

        fn lookup<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Option<PeerProviderHit>> {
            Box::pin(async { Ok(None) })
        }

        fn lookup_candidates<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Vec<PeerProviderHit>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn discover<'a>(
            &'a self,
            _hash: &'a StoreHash,
            sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
        ) -> PeerProviderFuture<'a, ()> {
            struct CancellationObserved(Arc<std::sync::atomic::AtomicBool>);

            impl Drop for CancellationObserved {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }

            let cancelled = Arc::clone(&self.0);
            Box::pin(async move {
                let _observed = CancellationObserved(cancelled);
                loop {
                    if sender.send(PeerProviderCandidate::Failure).await.is_err() {
                        return Ok(());
                    }
                }
            })
        }
    }

    impl PeerProvider for CloseThenErrorProvider {
        fn source(&self) -> crate::cache::metrics::PeerSubstituterSource {
            crate::cache::metrics::PeerSubstituterSource::Peerix
        }

        fn lookup<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Option<PeerProviderHit>> {
            Box::pin(async { Ok(None) })
        }

        fn discover<'a>(
            &'a self,
            _hash: &'a StoreHash,
            sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
        ) -> PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                drop(sender);
                tokio::task::yield_now().await;
                Err("scripted provider discovery failure".to_owned())
            })
        }
    }

    impl PeerProvider for MultiCandidateProvider {
        fn source(&self) -> crate::cache::metrics::PeerSubstituterSource {
            crate::cache::metrics::PeerSubstituterSource::Peerix
        }

        fn lookup<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Option<PeerProviderHit>> {
            Box::pin(async { Ok(None) })
        }

        fn lookup_candidates<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Vec<PeerProviderHit>> {
            Box::pin(async move {
                Ok(self
                    .hits
                    .iter()
                    .map(|hit| PeerProviderHit {
                        narinfo: hit.narinfo.clone(),
                        fetcher: Arc::clone(&hit.fetcher),
                    })
                    .collect())
            })
        }

        fn discover<'a>(
            &'a self,
            hash: &'a StoreHash,
            sender: tokio::sync::mpsc::Sender<PeerProviderCandidate>,
        ) -> PeerProviderFuture<'a, ()> {
            Box::pin(async move {
                let mut hits = self.lookup_candidates(hash).await?.into_iter().peekable();
                while let Some(hit) = hits.next() {
                    if let (true, Some(last_hit_at)) = (hits.peek().is_none(), self.last_hit_at) {
                        tokio::time::sleep_until(last_hit_at).await;
                    }
                    if sender.send(PeerProviderCandidate::Hit(hit)).await.is_err() {
                        return Ok(());
                    }
                }
                tokio::time::sleep(self.finish_delay).await;
                Ok(())
            })
        }
    }

    struct DelayedTestPeerProvider {
        delay: Duration,
    }

    impl PeerProvider for DelayedTestPeerProvider {
        fn source(&self) -> crate::cache::metrics::PeerSubstituterSource {
            crate::cache::metrics::PeerSubstituterSource::Peerix
        }

        fn lookup<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Option<PeerProviderHit>> {
            Box::pin(async move {
                tokio::time::sleep(self.delay).await;
                Ok(None)
            })
        }
    }

    impl PeerProvider for TestPeerProvider {
        fn source(&self) -> crate::cache::metrics::PeerSubstituterSource {
            crate::cache::metrics::PeerSubstituterSource::Peerix
        }

        fn lookup<'a>(
            &'a self,
            _hash: &'a StoreHash,
        ) -> PeerProviderFuture<'a, Option<PeerProviderHit>> {
            Box::pin(async move {
                Ok(Some(PeerProviderHit {
                    narinfo: self.narinfo.clone(),
                    fetcher: Arc::clone(&self.fetcher),
                }))
            })
        }
    }

    fn host(spec: &str) -> MeshHost {
        parse_host(spec).expect("host")
    }

    #[test]
    fn shared_peer_narinfo_policy_preserves_identity_and_encoded_size_bounds() {
        use crate::cache::narinfo::NarInfoMetadata;

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let body = b"bounded peer NAR";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(body).into()),
            (body.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-bounded", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let claims = NarInfoClaims::parse_external_logical_claims(&store, &narinfo).unwrap();

        assert!(matches!(
            prepare_peer_narinfo(&store, &narinfo, &claims, Some(identity), 1024, Some((16, 16))),
            PeerNarinfoCheck::Candidate { identity: found, .. } if found == identity
        ));
        assert!(matches!(
            prepare_peer_narinfo(
                &store,
                &narinfo,
                &claims,
                Some(identity),
                1024,
                Some((17, 16))
            ),
            PeerNarinfoCheck::Ineligible
        ));
        let mismatched = NarIdentity::new(NarHash::from_digest([0x5a; 32]), identity.size());
        assert!(matches!(
            prepare_peer_narinfo(&store, &narinfo, &claims, Some(mismatched), 1024, None),
            PeerNarinfoCheck::Ineligible
        ));
        assert!(matches!(
            prepare_peer_narinfo(
                &store,
                &narinfo,
                &claims,
                None,
                identity.size().get() - 1,
                None
            ),
            PeerNarinfoCheck::Ineligible
        ));

        let empty_identity =
            NarIdentity::new(NarHash::from_digest(Sha256::digest([]).into()), 0u64.into());
        let empty_claims = NarInfoClaims::new(
            format!("/nix/store/{}-empty", store.as_str()),
            Vec::new(),
            empty_identity,
        )
        .unwrap();
        assert!(matches!(
            prepare_peer_narinfo(&store, b"", &empty_claims, None, 1024, None),
            PeerNarinfoCheck::Invalid
        ));
    }

    fn scripted_state(
        hosts: Vec<MeshHost>,
        fetch: FetchMode,
        blocking_peer_io: Arc<Semaphore>,
        max_nar_bytes: u64,
    ) -> MeshState {
        MeshState {
            hosts,
            autodiscover: false,
            own: own_hostname(),
            allow: Mutex::new(NameAllow {
                by_host: BTreeMap::new(),
                refreshed: Instant::now(),
                retry_soon: false,
            }),
            usable: Mutex::new(BTreeSet::new()),
            probing: Mutex::new(BTreeSet::new()),
            peer_backoff: Mutex::new(BTreeMap::new()),
            http2_pool: Arc::new(Mutex::new(Http2Pool::default())),
            routes: Arc::new(Mutex::new(MeshRoutes::default())),
            substituter_connections: Arc::new(Semaphore::new(1)),
            peer_fetches: Arc::new(Semaphore::new(1)),
            blocking_peer_io,
            peer_fills: Arc::new(Semaphore::new(MAX_PEER_FILLS)),
            mdns_decoders: Arc::new(Semaphore::new(MAX_CONCURRENT_MDNS_DECODERS)),
            mdns_catalog: Arc::new(MdnsCatalog::new(
                Arc::new(Mutex::new(BTreeSet::new())),
                None,
                "127.0.0.1:9740".parse().unwrap(),
                false,
            )),
            peer_providers: Vec::new(),
            external_discoveries: Arc::new(Mutex::new(BTreeMap::new())),
            fetch,
            stall: Duration::from_secs(2),
            connect_timeout: PEER_CONNECT_TIMEOUT,
            max_nar_bytes,
            max_encoded_nar_bytes: max_nar_bytes,
            max_decoder_memory_bytes: 1024 * 1024,
            local_storage: None,
            fill_gate: Arc::new(FillGate::default()),
            metrics: Arc::new(crate::cache::metrics::Metrics::default()),
            index: None,
        }
    }

    #[test]
    fn host_map_accepts_ports_brackets_and_names() {
        let plain = host("other=100.64.0.2");
        assert_eq!(plain.name(), "other");
        assert_eq!(
            plain.socket(),
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
                9722
            ))
        );
        let port = host("other=100.64.0.2:9733");
        assert_eq!(port.socket().expect("socket").port(), 9733);
        let v6 = host("other=[fd7a:115c:a1e0::8]");
        assert_eq!(v6.socket().expect("socket").port(), 9722);
        assert!(is_tailscale(v6.socket().expect("socket").ip()));
        let v6_port = host("other=[fd7a:115c:a1e0::8]:9730");
        assert_eq!(v6_port.socket().expect("socket").port(), 9730);
        let name = host("other=machine.tail.ts.net");
        assert!(name.socket().is_none());
        let named_port = host("other=machine.tail.ts.net:9731");
        assert!(named_port.socket().is_none());
        assert!(parse_host("bad name=100.64.0.2").is_err());
        assert!(parse_host("other=").is_err());
        assert!(parse_host("other=fd7a:115c:a1e0::8").is_err());
        assert!(
            settings_from_cli(&[], None, false, Duration::from_secs(1))
                .unwrap()
                .is_none()
        );
        let mdns = settings_from_cli(&[], None, true, Duration::from_secs(1))
            .expect("mDNS settings")
            .expect("mDNS enables peer service");
        assert!(mdns.mdns_enabled);
        assert!(mdns.hosts.is_empty());
        let settings = settings_from_cli(
            &["self=100.64.0.1".to_owned(), "other=100.64.0.2".to_owned()],
            Some("100.64.0.1:9722"),
            false,
            Duration::from_secs(5),
        )
        .expect("settings");
        let settings = settings.expect("on");
        assert_eq!(settings.substituter, substituter_socket());
        assert_eq!(settings.listen, Some("100.64.0.1:9722".parse().unwrap()));
        let targets = fetch_targets(&settings.hosts, b"self");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name(), "other");
        assert!(source_allowed(
            Ipv4Addr::new(100, 64, 0, 1).into(),
            &settings.hosts
        ));
        assert!(
            settings_from_cli(
                &["other=100.64.0.2".to_owned(), "other=100.64.0.3".to_owned()],
                None,
                false,
                Duration::from_secs(1),
            )
            .is_err()
        );
        let allow_only = settings_from_cli_with_allow_and_resource_limits(
            &["peer=100.64.0.2".to_owned()],
            &["cache=100.64.0.3".to_owned()],
            Some("100.64.0.1:9722"),
            false,
            false,
            Duration::from_secs(1),
            MeshResourceLimits::default(),
        )
        .expect("allow settings")
        .expect("on");
        let targets = fetch_targets(&allow_only.hosts, b"self");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name(), "peer");
        assert!(source_allowed(
            Ipv4Addr::new(100, 64, 0, 3).into(),
            &allow_only.hosts
        ));
        assert!(
            settings_from_cli_with_allow_and_resource_limits(
                &["peer=100.64.0.2".to_owned()],
                &["peer=100.64.0.3".to_owned()],
                Some("100.64.0.1:9722"),
                false,
                false,
                Duration::from_secs(1),
                MeshResourceLimits::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn mdns_mesh_catalog_accepts_only_versioned_private_mesh_advertisements() {
        let advertisement = |name: &str, address: &str| {
            mdns_sd::ServiceInfo::new(
                STORE_MESH_SERVICE_TYPE,
                name,
                "peer.local.",
                address,
                9722,
                [("narjar", "1"), ("store-mesh", "1")].as_slice(),
            )
            .expect("service info")
            .as_resolved_service()
        };
        let peer = AdvertisedMeshPeer::try_from(&advertisement("peer", "192.168.1.9"))
            .expect("private LAN peer");
        assert_eq!(peer.hosts.len(), 1);
        assert_eq!(peer.hosts[0].name(), "peer");
        assert_eq!(peer.hosts[0].socket().unwrap().port(), 9722);
        assert!(AdvertisedMeshPeer::try_from(&advertisement("peer", "203.0.113.9")).is_err());
        assert!(AdvertisedMeshPeer::try_from(&advertisement("peer", "127.0.0.1")).is_err());
    }

    #[test]
    fn discovered_addresses_have_independent_connection_and_backoff_keys() {
        let catalog = MdnsCatalog::new(
            Arc::new(Mutex::new(BTreeSet::new())),
            None,
            "127.0.0.1:9740".parse().unwrap(),
            true,
        );
        locked(&catalog.mesh_peers).insert(
            "peer".into(),
            vec![host("peer=192.168.1.9:9722"), host("peer=100.64.0.9:9722")],
        );
        let candidates = catalog.mesh_candidates(b"self");
        assert_eq!(candidates.len(), 2);
        assert_ne!(candidates[0].name(), candidates[1].name());
        assert!(catalog.mesh_candidates(b"peer").is_empty());
    }

    #[test]
    fn mdns_content_length_distinguishes_absence_from_invalid_values() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(parse_content_length(&headers).unwrap(), None);
        headers.insert(http::header::CONTENT_LENGTH, "12".parse().unwrap());
        assert_eq!(parse_content_length(&headers).unwrap(), Some(12));
        headers.insert(http::header::CONTENT_LENGTH, "twelve".parse().unwrap());
        assert!(parse_content_length(&headers).is_err());
        headers.clear();
        headers.append(http::header::CONTENT_LENGTH, "12".parse().unwrap());
        headers.append(http::header::CONTENT_LENGTH, "13".parse().unwrap());
        assert!(parse_content_length(&headers).is_err());
    }

    #[test]
    fn decoded_peer_chunks_never_exceed_the_advertised_nar_size() {
        let mut withheld = vec![0; NAR_TAIL_BYTES];
        let mut received = NAR_TAIL_BYTES as u64;
        let next = vec![1; 4096];
        let expected_size = received + next.len() as u64 - 1;

        assert!(
            append_unverified_nar_chunk(&mut withheld, &mut received, &next, expected_size,)
                .is_err()
        );
        assert_eq!(received, NAR_TAIL_BYTES as u64);
        assert_eq!(withheld.len(), NAR_TAIL_BYTES);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_transfer_verifies_raw_bytes_before_releasing_withheld_tail() {
        let expected = b"verified provider bytes";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(expected).into()),
            (expected.len() as u64).into(),
        );
        let (mut client, mut server) = loopback_stream_pair().await;
        assert_eq!(
            write_verified_provider_nar(
                Arc::new(TestPeerFetcher(expected.to_vec())),
                identity,
                Duration::from_secs(1),
                &mut server,
                false,
            )
            .await
            .expect("verified provider transfer"),
            ProviderNarOutcome::Complete
        );
        drop(server);
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, expected);

        let (mut client, mut server) = loopback_stream_pair().await;
        assert_eq!(
            write_verified_provider_nar(
                Arc::new(TestPeerFetcher(b"corrupt provider bytes".to_vec())),
                identity,
                Duration::from_secs(1),
                &mut server,
                false,
            )
            .await
            .expect("corrupt small objects fail before headers"),
            ProviderNarOutcome::FailedBeforeHeaders
        );
        drop(server);
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read empty pre-header response");
        assert!(response.is_empty());

        let (mut client, mut server) = loopback_stream_pair().await;
        assert_eq!(
            write_verified_provider_nar(
                Arc::new(TestPeerFetcher(Vec::new())),
                identity,
                Duration::from_secs(1),
                &mut server,
                false,
            )
            .await
            .expect("empty provider transfer returns a miss"),
            ProviderNarOutcome::FailedBeforeHeaders
        );
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_transfer_retries_before_headers_but_never_after_downstream_failure() {
        let expected = b"healthy alternate provider";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(expected).into()),
            (expected.len() as u64).into(),
        );
        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let alternate_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first: Arc<dyn PeerNarFetcher> = Arc::new(CountingPeerFetcher {
            body: Vec::new(),
            calls: Arc::clone(&first_calls),
        });
        let alternate: Arc<dyn PeerNarFetcher> = Arc::new(CountingPeerFetcher {
            body: expected.to_vec(),
            calls: Arc::clone(&alternate_calls),
        });
        let (mut client, mut server) = loopback_stream_pair().await;
        assert!(
            write_provider_nar_with_fallbacks(
                vec![first, Arc::clone(&alternate)],
                identity,
                Duration::from_secs(1),
                &mut server,
                false,
            )
            .await
            .unwrap()
        );
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(split_http_response(&response).1, expected);
        assert_eq!(first_calls.load(Ordering::Relaxed), 1);
        assert_eq!(alternate_calls.load(Ordering::Relaxed), 1);

        let large = vec![7; NAR_TAIL_BYTES + NAR_CHUNK * 2];
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&large).into()),
            (large.len() as u64).into(),
        );
        let primary_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let never_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let primary: Arc<dyn PeerNarFetcher> = Arc::new(CountingPeerFetcher {
            body: large,
            calls: Arc::clone(&primary_calls),
        });
        let never: Arc<dyn PeerNarFetcher> = Arc::new(CountingPeerFetcher {
            body: vec![8; NAR_TAIL_BYTES + NAR_CHUNK * 2],
            calls: Arc::clone(&never_calls),
        });
        let (client, mut server) = loopback_stream_pair().await;
        drop(client);
        assert!(
            write_provider_nar_with_fallbacks(
                vec![primary, never],
                identity,
                Duration::from_secs(1),
                &mut server,
                false,
            )
            .await
            .is_err()
        );
        assert_eq!(primary_calls.load(Ordering::Relaxed), 1);
        assert_eq!(never_calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_chunk_fetch_streams_and_verifies_without_duplex() {
        let first = vec![b'a'; NAR_CHUNK];
        let second = vec![b'b'; NAR_TAIL_BYTES + 123];
        let mut expected = Vec::with_capacity(first.len() + second.len());
        expected.extend_from_slice(&first);
        expected.extend_from_slice(&second);
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&expected).into()),
            (expected.len() as u64).into(),
        );

        let fetcher = Arc::new(ChunkedPeerFetcher::new(
            vec![Bytes::from(first), Bytes::new(), Bytes::from(second)],
            None,
        ));
        let (mut client, mut server) = loopback_stream_pair().await;
        let reader = tokio::spawn(async move {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        assert_eq!(
            write_verified_provider_nar(
                Arc::clone(&fetcher) as Arc<dyn PeerNarFetcher>,
                identity,
                Duration::from_secs(1),
                &mut server,
                false,
            )
            .await
            .expect("chunked provider transfer"),
            ProviderNarOutcome::Complete
        );
        drop(server);
        let response = reader.await.unwrap();
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, expected.as_slice());
        assert_eq!(fetcher.fetch_calls.load(Ordering::Relaxed), 0);
        assert_eq!(fetcher.chunk_calls.load(Ordering::Relaxed), 1);

        let mut corrupt = expected.clone();
        *corrupt.last_mut().unwrap() ^= 0xff;
        let split_at = NAR_CHUNK;
        let corrupt_fetcher = Arc::new(ChunkedPeerFetcher::new(
            vec![
                Bytes::copy_from_slice(&corrupt[..split_at]),
                Bytes::copy_from_slice(&corrupt[split_at..]),
            ],
            None,
        ));
        let (mut client, mut server) = loopback_stream_pair().await;
        let reader = tokio::spawn(async move {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let mismatch = write_verified_provider_nar(
            Arc::clone(&corrupt_fetcher) as Arc<dyn PeerNarFetcher>,
            identity,
            Duration::from_secs(1),
            &mut server,
            false,
        )
        .await;
        assert!(matches!(mismatch, Err(PeerTransferFailure::Peer(_))));
        drop(server);
        let response = reader.await.unwrap();
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, &corrupt[..corrupt.len() - NAR_TAIL_BYTES]);
        assert_eq!(corrupt_fetcher.fetch_calls.load(Ordering::Relaxed), 0);
        assert_eq!(corrupt_fetcher.chunk_calls.load(Ordering::Relaxed), 1);

        let failing_fetcher = Arc::new(ChunkedPeerFetcher::new(
            vec![Bytes::from_static(b"partial")],
            Some("peer stream failed"),
        ));
        let (mut client, mut server) = loopback_stream_pair().await;
        assert_eq!(
            write_verified_provider_nar(
                Arc::clone(&failing_fetcher) as Arc<dyn PeerNarFetcher>,
                identity,
                Duration::from_secs(1),
                &mut server,
                false,
            )
            .await
            .expect("pre-header failure returns miss"),
            ProviderNarOutcome::FailedBeforeHeaders
        );
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.is_empty());
        assert_eq!(failing_fetcher.fetch_calls.load(Ordering::Relaxed), 0);
        assert_eq!(failing_fetcher.chunk_calls.load(Ordering::Relaxed), 1);

        // Exercise 1,452-byte QUIC-sized fragments batched zero-copy across
        // the NAR_TAIL_BYTES boundary (valid + corrupt tail withheld).
        let (mut client, mut server) = loopback_stream_pair().await;
        let reader = tokio::spawn(async move {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let mut writer =
            VerifiedNarWriter::new(&mut server, identity, Duration::from_secs(1), false);
        let fragments: Vec<Bytes> = expected.chunks(1452).map(Bytes::copy_from_slice).collect();
        for batch in fragments.chunks(32) {
            writer.push_bytes_batch(batch.to_vec()).await.unwrap();
        }
        writer.finish().await.unwrap();
        drop(server);
        let response = reader.await.unwrap();
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, expected.as_slice());

        let (mut client, mut server) = loopback_stream_pair().await;
        let reader = tokio::spawn(async move {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let mut writer =
            VerifiedNarWriter::new(&mut server, identity, Duration::from_secs(1), false);
        let corrupt_frags: Vec<Bytes> = corrupt.chunks(1452).map(Bytes::copy_from_slice).collect();
        for batch in corrupt_frags.chunks(32) {
            writer.push_bytes_batch(batch.to_vec()).await.unwrap();
        }
        assert!(matches!(
            writer.finish().await,
            Err(PeerTransferFailure::Peer(_))
        ));
        drop(server);
        let response = reader.await.unwrap();
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, &corrupt[..corrupt.len() - NAR_TAIL_BYTES]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verified_nar_writer_push_bytes_verifies_and_withholds_tail() {
        let first = vec![b'x'; NAR_TAIL_BYTES];
        let second = vec![b'y'; NAR_TAIL_BYTES + 1024];
        let third = vec![b'z'; 123];
        let mut expected = Vec::with_capacity(first.len() + second.len() + third.len());
        expected.extend_from_slice(&first);
        expected.extend_from_slice(&second);
        expected.extend_from_slice(&third);
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&expected).into()),
            (expected.len() as u64).into(),
        );

        let (mut client, mut server) = loopback_stream_pair().await;
        let reader = tokio::spawn(async move {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let mut writer =
            VerifiedNarWriter::new(&mut server, identity, Duration::from_secs(1), false);
        writer.push_bytes(Bytes::from(first.clone())).await.unwrap();
        assert!(matches!(writer.withheld, WithheldNarTail::Bytes(_)));
        writer
            .push_bytes(Bytes::from(second.clone()))
            .await
            .unwrap();
        assert!(matches!(writer.withheld, WithheldNarTail::Bytes(_)));
        writer.push_bytes(Bytes::from(third.clone())).await.unwrap();
        assert!(matches!(writer.withheld, WithheldNarTail::Small(_)));
        writer.finish().await.unwrap();
        drop(server);
        let response = reader.await.unwrap();
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(body, expected.as_slice());

        // Hash mismatch when withheld tail is still `WithheldNarTail::Bytes`.
        let mut corrupt_bytes_tail = expected.clone();
        *corrupt_bytes_tail.last_mut().unwrap() ^= 0xff;
        let mid = NAR_TAIL_BYTES;
        let (mut client, mut server) = loopback_stream_pair().await;
        let reader = tokio::spawn(async move {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let mut writer =
            VerifiedNarWriter::new(&mut server, identity, Duration::from_secs(1), false);
        writer
            .push_bytes(Bytes::copy_from_slice(&corrupt_bytes_tail[..mid]))
            .await
            .unwrap();
        writer
            .push_bytes(Bytes::copy_from_slice(&corrupt_bytes_tail[mid..]))
            .await
            .unwrap();
        assert!(matches!(writer.withheld, WithheldNarTail::Bytes(_)));
        assert!(matches!(
            writer.finish().await,
            Err(PeerTransferFailure::Peer(_))
        ));
        drop(server);
        let response = reader.await.unwrap();
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(
            body,
            &corrupt_bytes_tail[..corrupt_bytes_tail.len() - NAR_TAIL_BYTES]
        );

        // Hash mismatch after a small tail chunk follows full `Bytes` chunks.
        let mut corrupt_small_tail = expected.clone();
        *corrupt_small_tail.last_mut().unwrap() ^= 0xff;
        let (mut client, mut server) = loopback_stream_pair().await;
        let reader = tokio::spawn(async move {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let mut writer =
            VerifiedNarWriter::new(&mut server, identity, Duration::from_secs(1), false);
        let second_end = first.len() + second.len();
        writer
            .push_bytes(Bytes::copy_from_slice(&corrupt_small_tail[..first.len()]))
            .await
            .unwrap();
        writer
            .push_bytes(Bytes::copy_from_slice(
                &corrupt_small_tail[first.len()..second_end],
            ))
            .await
            .unwrap();
        writer
            .push_bytes(Bytes::copy_from_slice(&corrupt_small_tail[second_end..]))
            .await
            .unwrap();
        assert!(matches!(
            writer.finish().await,
            Err(PeerTransferFailure::Peer(_))
        ));
        drop(server);
        let response = reader.await.unwrap();
        let (headers, body) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(
            body,
            &corrupt_small_tail[..corrupt_small_tail.len() - NAR_TAIL_BYTES]
        );
    }

    #[tokio::test]
    async fn decoder_permit_wait_is_bounded_and_does_not_claim_missing_data() {
        let decoders = Arc::new(Semaphore::new(1));
        let held = decoders.clone().acquire_owned().await.unwrap();
        let waiting_decoders = Arc::clone(&decoders);
        let waiter = tokio::spawn(async move {
            acquire_decoder_permit(&waiting_decoders, Duration::from_millis(200)).await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(held);
        assert!(waiter.await.unwrap().is_some());

        let held = decoders.clone().acquire_owned().await.unwrap();
        assert!(
            acquire_decoder_permit(&decoders, Duration::from_millis(10))
                .await
                .is_none()
        );
        drop(held);
    }

    #[tokio::test]
    async fn mdns_decoder_wait_does_not_hold_a_peer_fetch_slot() {
        let peer_fetches = Arc::new(Semaphore::new(1));
        let decoders = Arc::new(Semaphore::new(1));
        let fetch_permit = peer_fetches.clone().acquire_owned().await.unwrap();
        let decoder_permit = decoders.clone().acquire_owned().await.unwrap();
        let peer_fetches_for_waiter = Arc::clone(&peer_fetches);
        let decoders_for_waiter = Arc::clone(&decoders);
        let waiter = tokio::spawn(async move {
            acquire_mdns_transfer_permits(
                fetch_permit,
                &peer_fetches_for_waiter,
                &decoders_for_waiter,
                true,
                Duration::from_secs(1),
            )
            .await
        });
        tokio::task::yield_now().await;
        assert_eq!(peer_fetches.available_permits(), 1);
        drop(decoder_permit);
        let (fetch_permit, decoder_permit) = waiter.await.unwrap().expect("permits acquired");
        assert_eq!(peer_fetches.available_permits(), 0);
        assert!(decoder_permit.is_some());
        drop((fetch_permit, decoder_permit));
    }

    #[tokio::test]
    async fn mdns_blocking_capacity_exhaustion_is_local_and_does_not_contact_cache() {
        let cache = MdnsCache {
            fullname: "cache._http._tcp.local.".to_owned(),
            cache: crate::discovery::advertisement::AdvertisedCache {
                origin: "http://cache.local".parse().unwrap(),
                setup: crate::discovery::advertisement::SetupPage::NotAdvertised,
                addresses: vec!["192.0.2.10:80".parse().unwrap()],
            },
            allow_loopback_for_test: false,
        };
        let blocking_fetches = Arc::new(Semaphore::new(0));
        let error = fetch_mdns_bytes(
            cache,
            "http://cache.local/test.narinfo".parse().unwrap(),
            1024,
            Duration::from_secs(1),
            &blocking_fetches,
            "127.0.0.1:9740".parse().unwrap(),
        )
        .await
        .expect_err("local capacity is exhausted");
        assert!(matches!(error, MdnsFetchError::LocalCapacity));
    }

    #[test]
    fn provider_candidate_budget_counts_hits_and_admits_after_failures() {
        let mut budget = PeerCandidateBudget::default();
        for _ in 0..MAX_PEER_PROVIDER_CANDIDATES {
            assert!(budget.admit_hit());
        }
        assert!(!budget.admit_hit());
        // Failure notifications do not call admit_hit, so they cannot spend
        // any of the bounded hit slots.
        let mut after_many_failures = PeerCandidateBudget::default();
        assert!(after_many_failures.admit_hit());
    }

    #[tokio::test]
    async fn provider_discovery_admits_hit_after_more_than_sixty_four_failures() {
        use crate::cache::narinfo::NarInfoMetadata;

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let body = b"late provider hit";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(body).into()),
            (body.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let provider: Arc<dyn PeerProvider> = Arc::new(FailureThenHitProvider(PeerProviderHit {
            narinfo,
            fetcher: Arc::new(TestPeerFetcher(body.to_vec())),
        }));
        let state = scripted_state(
            Vec::new(),
            FetchMode::Http,
            Arc::new(Semaphore::new(1)),
            DEFAULT_MAX_NAR_BYTES,
        );
        let result = lookup_external_provider(
            &state,
            &provider,
            &store,
            None,
            tokio::time::Instant::now() + Duration::from_secs(2),
            false,
        )
        .await;
        assert!(matches!(result, PeerLookupResult::Hit { .. }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn continuous_provider_failures_cannot_starve_deadline_or_cancellation() {
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let provider: Arc<dyn PeerProvider> =
            Arc::new(FailureFloodProvider(Arc::clone(&cancelled)));
        let state = scripted_state(
            Vec::new(),
            FetchMode::Http,
            Arc::new(Semaphore::new(1)),
            DEFAULT_MAX_NAR_BYTES,
        );
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            lookup_external_provider(
                &state,
                &provider,
                &store,
                None,
                started + Duration::from_millis(25),
                false,
            ),
        )
        .await
        .expect("ready failure notifications cannot starve the lookup deadline");
        assert!(matches!(
            result,
            PeerLookupResult::ExternalMiss {
                outcome: crate::cache::metrics::PeerSubstituterOutcome::Failure,
                ..
            }
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(
            cancelled.load(Ordering::Acquire),
            "deadline must drop the live discovery future"
        );
    }

    #[tokio::test]
    async fn provider_channel_close_does_not_hide_pending_discovery_error() {
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let provider: Arc<dyn PeerProvider> = Arc::new(CloseThenErrorProvider);
        let state = scripted_state(
            Vec::new(),
            FetchMode::Http,
            Arc::new(Semaphore::new(1)),
            DEFAULT_MAX_NAR_BYTES,
        );

        let result = lookup_external_provider(
            &state,
            &provider,
            &store,
            None,
            tokio::time::Instant::now() + Duration::from_secs(1),
            false,
        )
        .await;

        assert!(matches!(
            result,
            PeerLookupResult::ExternalMiss {
                outcome: crate::cache::metrics::PeerSubstituterOutcome::Failure,
                ..
            }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_hit_returns_while_discovery_is_pending_and_retains_alternates() {
        use crate::cache::{
            narinfo::NarInfoMetadata,
            storage::{CacheCreation, Directory, SupportedStorageBackend},
        };

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let body = b"prompt provider NAR";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(body).into()),
            (body.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-prompt", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let hit = || PeerProviderHit {
            narinfo: narinfo.clone(),
            fetcher: Arc::new(TestPeerFetcher(body.to_vec())),
        };
        let provider: Arc<dyn PeerProvider> = Arc::new(MultiCandidateProvider {
            hits: vec![hit(), hit()],
            last_hit_at: None,
            finish_delay: Duration::from_secs(5),
        });
        let root = tempfile::tempdir().unwrap();
        let directory = Directory::open(root.path()).unwrap();
        let storage = CacheCreation::prepare(&directory, SupportedStorageBackend::FLAT)
            .and_then(CacheCreation::create_or_complete)
            .unwrap();
        let mut state = scripted_state(
            Vec::new(),
            FetchMode::Http,
            Arc::new(Semaphore::new(1)),
            DEFAULT_MAX_NAR_BYTES,
        );
        state.local_storage = Some(LocalCache {
            storage: Arc::new(storage),
            fill: None,
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let result = tokio::time::timeout(
            Duration::from_millis(250),
            lookup_external_provider(&state, &provider, &store, Some(identity), deadline, false),
        )
        .await
        .expect("healthy hit must not await discovery completion");
        assert!(matches!(result, PeerLookupResult::Hit { .. }));

        let route_path = format!("/nar/{}", nar_route_id(&store, identity));
        tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if locked(&state.routes)
                    .get(&route_path, Instant::now())
                    .is_some_and(|route| route.external_fallbacks.len() == 1)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("alternate provider should be retained while discovery drains");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn final_alternate_is_retained_when_discovery_finishes_at_deadline() {
        use crate::cache::narinfo::NarInfoMetadata;

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let body = b"deadline alternate NAR";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(body).into()),
            (body.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-deadline", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let hit = || PeerProviderHit {
            narinfo: narinfo.clone(),
            fetcher: Arc::new(TestPeerFetcher(body.to_vec())),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let provider: Arc<dyn PeerProvider> = Arc::new(MultiCandidateProvider {
            hits: vec![hit(), hit()],
            last_hit_at: Some(deadline),
            finish_delay: Duration::ZERO,
        });
        let state = scripted_state(
            Vec::new(),
            FetchMode::Http,
            Arc::new(Semaphore::new(1)),
            DEFAULT_MAX_NAR_BYTES,
        );
        let result =
            lookup_external_provider(&state, &provider, &store, Some(identity), deadline, false)
                .await;
        assert!(matches!(result, PeerLookupResult::Hit { .. }));

        let route_path = format!("/nar/{}", nar_route_id(&store, identity));
        tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if locked(&state.routes)
                    .get(&route_path, Instant::now())
                    .is_some_and(|route| route.external_fallbacks.len() == 1)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("final candidate queued at discovery completion must be retained");
    }

    #[test]
    fn registered_provider_alone_enables_the_substituter() {
        let address = "127.0.0.1:0".parse().unwrap();
        let settings = MeshSettings {
            hosts: Vec::new(),
            listen: None,
            mdns_enabled: false,
            autodiscover_enabled: false,
            stall_timeout: Duration::from_secs(1),
            substituter: address,
            max_nar_bytes: DEFAULT_MAX_NAR_BYTES,
            max_encoded_nar_bytes: DEFAULT_MAX_NAR_BYTES,
            max_decoder_memory_bytes: DEFAULT_MAX_NAR_BYTES,
        };
        let mesh = StoreMesh::start_with_mdns_identity(
            &settings,
            None,
            StoreMeshServices {
                listener: address,
                public_origin: None,
                self_names: Arc::new(Mutex::new(BTreeSet::new())),
                local_storage: None,
                metrics: Arc::new(crate::cache::metrics::Metrics::default()),
                peer_providers: vec![Arc::new(TestPeerProvider {
                    narinfo: Vec::new(),
                    fetcher: Arc::new(TestPeerFetcher(Vec::new())),
                })],
            },
        )
        .unwrap();
        assert!(mesh.substituter_addr().is_some());
        assert!(mesh.listen_addr().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registered_peer_provider_serves_a_validated_narinfo_and_nar() {
        use crate::cache::narinfo::NarInfoMetadata;

        let body = b"raw peer provider NAR";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(body).into()),
            (body.len() as u64).into(),
        );
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").expect("store hash");
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .expect("narinfo metadata")
        .serialize(NarRepresentation::Raw(identity))
        .expect("narinfo body");
        let provider = Arc::new(TestPeerProvider {
            narinfo,
            fetcher: Arc::new(TestPeerFetcher(body.to_vec())),
        });
        let other_body = b"different valid NAR";
        let other_identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(other_body).into()),
            (other_body.len() as u64).into(),
        );
        let other_narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", store.as_str()),
            None,
            None,
            other_identity,
            Vec::new(),
            Vec::new(),
        )
        .expect("other narinfo metadata")
        .serialize(NarRepresentation::Raw(other_identity))
        .expect("other narinfo body");
        let mismatched_provider = Arc::new(TestPeerProvider {
            narinfo: other_narinfo,
            fetcher: Arc::new(TestPeerFetcher(other_body.to_vec())),
        });
        let retry_provider: Arc<dyn PeerProvider> = Arc::new(MultiCandidateProvider {
            hits: vec![
                PeerProviderHit {
                    narinfo: mismatched_provider.narinfo.clone(),
                    fetcher: Arc::clone(&mismatched_provider.fetcher),
                },
                PeerProviderHit {
                    narinfo: provider.narinfo.clone(),
                    fetcher: Arc::clone(&provider.fetcher),
                },
            ],
            last_hit_at: None,
            finish_delay: Duration::from_millis(750),
        });
        let mut state = MeshState {
            hosts: Vec::new(),
            autodiscover: false,
            own: own_hostname(),
            allow: Mutex::new(NameAllow {
                by_host: BTreeMap::new(),
                refreshed: Instant::now(),
                retry_soon: false,
            }),
            usable: Mutex::new(BTreeSet::new()),
            probing: Mutex::new(BTreeSet::new()),
            peer_backoff: Mutex::new(BTreeMap::new()),
            http2_pool: Arc::new(Mutex::new(Http2Pool::default())),
            routes: Arc::new(Mutex::new(MeshRoutes::default())),
            substituter_connections: Arc::new(Semaphore::new(2)),
            peer_fetches: Arc::new(Semaphore::new(2)),
            blocking_peer_io: Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            peer_fills: Arc::new(Semaphore::new(MAX_PEER_FILLS)),
            mdns_decoders: Arc::new(Semaphore::new(MAX_CONCURRENT_MDNS_DECODERS)),
            mdns_catalog: Arc::new(MdnsCatalog::new(
                Arc::new(Mutex::new(BTreeSet::new())),
                None,
                "127.0.0.1:9740".parse().unwrap(),
                false,
            )),
            peer_providers: vec![
                Arc::new(DelayedTestPeerProvider {
                    delay: Duration::from_millis(750),
                }),
                provider,
                mismatched_provider,
            ],
            external_discoveries: Arc::new(Mutex::new(BTreeMap::new())),
            fetch: FetchMode::Http,
            stall: Duration::from_secs(1),
            connect_timeout: PEER_CONNECT_TIMEOUT,
            max_nar_bytes: 1024 * 1024,
            max_encoded_nar_bytes: 1024 * 1024,
            max_decoder_memory_bytes: 1024 * 1024,
            local_storage: None,
            fill_gate: Arc::new(FillGate::default()),
            metrics: Arc::new(crate::cache::metrics::Metrics::default()),
            index: None,
        };

        let started = Instant::now();
        let retry = lookup_external_provider(
            &state,
            &retry_provider,
            &store,
            Some(identity),
            tokio::time::Instant::now() + Duration::from_secs(1),
            false,
        )
        .await;
        assert!(matches!(retry, PeerLookupResult::Hit { .. }));
        assert!(started.elapsed() < Duration::from_millis(500));

        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_narinfo(
            &mut server,
            &state,
            &format!("/{}.narinfo", store.as_str()),
            true,
        )
        .await
        .expect("serve provider narinfo");
        drop(server);
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read narinfo");
        let (headers, normalized) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        let route = std::str::from_utf8(normalized)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("URL: nar/"))
            .expect("opaque NAR route");

        let wrong_identity =
            NarIdentity::new(NarHash::from_digest([0xa5; 32]), (body.len() as u64).into());
        let wrong_path = format!("/nar/{}", nar_route_id(&store, wrong_identity));
        let (mut wrong_client, mut wrong_server) = loopback_stream_pair().await;
        substituter_nar(&mut wrong_server, &state, &wrong_path, true)
            .await
            .expect("mismatched route is a clean miss");
        drop(wrong_server);
        let mut wrong_response = Vec::new();
        wrong_client
            .read_to_end(&mut wrong_response)
            .await
            .expect("read mismatched route response");
        assert!(wrong_response.starts_with(b"HTTP/1.1 404"));

        state.peer_providers.reverse();
        locked(&state.routes).remove(&format!("/nar/{route}"));
        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_nar(&mut server, &state, &format!("/nar/{route}"), true)
            .await
            .expect("serve provider NAR");
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.expect("read NAR");
        let (headers, served) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(served, body);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mixed_mesh_and_peerix_lookup_uses_shared_candidate_coordinator() {
        use crate::cache::narinfo::NarInfoMetadata;

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let body = b"peerix wins after mesh miss";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(body).into()),
            (body.len() as u64).into(),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-mixed", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let mut state = scripted_state(
            vec![host("mesh=192.168.1.23")],
            FetchMode::Script(Arc::new(|_, _| Ok(ScriptReply::Miss))),
            Arc::new(Semaphore::new(1)),
            1024 * 1024,
        );
        state.peer_providers.push(Arc::new(TestPeerProvider {
            narinfo,
            fetcher: Arc::new(TestPeerFetcher(body.to_vec())),
        }));

        let found = lookup_peer_narinfo(
            &state,
            &store,
            &format!("/{}.narinfo", store.as_str()),
            Some(identity),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .expect("a peerix candidate should satisfy a lookup with a mesh peer configured");
        assert!(
            String::from_utf8(found)
                .unwrap()
                .contains(&format!("URL: nar/{}", nar_route_id(&store, identity)))
        );
    }

    #[test]
    fn mdns_resolver_filters_listener_addresses_from_dns_results() {
        let resolver = MdnsResolver {
            addresses: vec!["192.0.2.10:8080".parse().unwrap()],
            listener: "192.0.2.20:8080".parse().unwrap(),
            allow_loopback_for_test: false,
        };
        let mut resolved = resolver.empty();
        resolved.push("[::ffff:192.0.2.20]:8080".parse().unwrap());
        std::assert_matches!(
            resolver.permitted_addresses(&resolved),
            Err(UreqError::HostNotFound)
        );

        let peer = "192.0.2.20:8081".parse().unwrap();
        resolved.push(peer);
        let addresses = resolver.permitted_addresses(&resolved).unwrap();
        assert!(addresses.iter().copied().eq([peer]));
    }

    #[test]
    fn mdns_catalog_excludes_current_self_identity_and_bounds_backoff() {
        let self_names = Arc::new(Mutex::new(BTreeSet::from([
            "NARJAR._HTTP._TCP.LOCAL.".to_owned()
        ])));
        let catalog = MdnsCatalog::new(
            Arc::clone(&self_names),
            Some("https://cache.example".to_owned()),
            "127.0.0.1:9740".parse().unwrap(),
            false,
        );
        let make_cache = |fullname: &str, origin: &str, address: SocketAddr| MdnsCache {
            fullname: fullname.to_owned(),
            cache: crate::discovery::advertisement::AdvertisedCache {
                origin: origin.parse().expect("cache origin"),
                setup: crate::discovery::advertisement::SetupPage::NotAdvertised,
                addresses: vec![address],
            },
            allow_loopback_for_test: true,
        };
        let now = Instant::now();
        locked(&catalog.caches).insert(
            "narjar._http._tcp.local.".to_owned(),
            make_cache(
                "narjar._http._tcp.local.",
                "http://127.0.0.1:9740",
                "127.0.0.1:9743".parse().unwrap(),
            ),
        );
        locked(&catalog.caches).insert(
            "same-url._http._tcp.local.".to_owned(),
            make_cache(
                "same-url._http._tcp.local.",
                "https://CACHE.example",
                "127.0.0.1:9741".parse().unwrap(),
            ),
        );
        locked(&catalog.caches).insert(
            "other._http._tcp.local.".to_owned(),
            make_cache(
                "other._http._tcp.local.",
                "http://cache.other",
                "127.0.0.1:9742".parse().unwrap(),
            ),
        );
        assert_eq!(catalog.candidates(now).len(), 1);
        self_names
            .lock()
            .expect("self names")
            .insert("other._http._tcp.local.".to_owned());
        assert!(catalog.candidates(now).is_empty());

        locked(&catalog.caches).insert(
            "long-lived._http._tcp.local.".to_owned(),
            make_cache(
                "long-lived._http._tcp.local.",
                "http://cache.long-lived",
                "100.64.0.4:9742".parse().unwrap(),
            ),
        );
        assert_eq!(catalog.candidates(now + NAR_ROUTE_TTL * 2).len(), 1);

        for index in 0..(MAX_MDNS_CACHES * 2) {
            catalog.back_off(&format!("cache-{index}"), now);
        }
        assert!(locked(&catalog.backoff).len() <= MAX_MDNS_CACHES);
    }

    #[test]
    fn nar_routes_expire_and_lru_evict_within_the_configured_bound() {
        let now = Instant::now();
        let route = || {
            let identity = NarIdentity::new(NarHash::from_digest([7; 32]), 1.into());
            MeshNarRoute {
                provider: NarProvider::Mesh(host("peer=100.64.0.2")),
                upstream_url: "/nar/peer.nar".to_owned(),
                identity,
                representation: NarRepresentation::Raw(identity),
                external_fallbacks: Vec::new(),
            }
        };
        let mut routes = MeshRoutes::default();
        routes.insert("/nar/first".to_owned(), route(), now);
        assert!(
            routes
                .get("/nar/first", now + NAR_ROUTE_TTL - Duration::from_secs(1))
                .is_some()
        );
        assert!(routes.get("/nar/first", now + NAR_ROUTE_TTL).is_none());

        for index in 0..MAX_NAR_ROUTES {
            routes.insert(format!("/nar/{index}"), route(), now);
        }
        assert!(routes.get("/nar/0", now).is_some());
        routes.insert("/nar/new".to_owned(), route(), now);
        assert_eq!(routes.entries.len(), MAX_NAR_ROUTES);
        assert!(routes.get("/nar/0", now).is_some());
        assert!(routes.get("/nar/1", now).is_none());
    }

    #[test]
    fn nar_route_identity_is_stable_and_binds_the_store_and_nar() {
        let store_hash = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let identity = NarIdentity::new(NarHash::from_digest([7; 32]), NarSize::new(123));
        let path = format!("/nar/{}", nar_route_id(&store_hash, identity));
        assert_eq!(parse_nar_route(&path), Some((store_hash, identity)));
        assert_eq!(
            path,
            format!("/nar/{}", nar_route_id(&store_hash, identity))
        );
        assert_ne!(
            nar_route_id(&store_hash, identity),
            nar_route_id(
                &store_hash,
                NarIdentity::new(NarHash::from_digest([8; 32]), NarSize::new(123))
            )
        );
        assert!(parse_nar_route("/nar/narjar-0000000000000000.nar").is_none());
    }

    #[test]
    fn peer_backoff_jitter_is_randomized_and_bounded() {
        let base = Duration::from_secs(60);
        let first = jittered_peer_backoff("mesh-peer-a", base);
        assert!(first >= Duration::from_secs(30));
        assert!(first <= base);

        let mdns = jittered_peer_backoff("cache._http._tcp.local.", base);
        assert!(mdns >= Duration::from_secs(30));
        assert!(mdns <= base);
    }

    #[test]
    fn mesh_nar_request_path_accepts_only_safe_relative_nar_urls() {
        assert_eq!(
            nar_request_path(b"URL: nar/store-hash.nar\n"),
            Some("/nar/store-hash.nar".to_owned())
        );
        for url in [
            b"URL: /nar/store-hash.nar\n".as_slice(),
            b"URL: nar/../private.nar\n",
            b"URL: nar/%2e%2e/private.nar\n",
            b"URL: nar/store-hash.nar?query\n",
            b"URL: nar\\private.nar\n",
        ] {
            assert_eq!(nar_request_path(url), None);
        }
    }

    #[test]
    fn peer_attempt_deadline_reserves_time_for_remaining_providers() {
        let now = tokio::time::Instant::now();
        let deadline = now + Duration::from_secs(9);
        let (first, first_is_share) = peer_attempt_deadline(deadline, 3, Duration::from_secs(9));
        assert!(first.duration_since(now) < Duration::from_secs(4));
        assert!(first_is_share);

        let (full_budget, full_budget_is_share) =
            peer_attempt_deadline(deadline, 1, Duration::from_secs(9));
        assert_eq!(full_budget, deadline);
        assert!(!full_budget_is_share);

        // A final provider can be clamped to the overall deadline while
        // receiving only the remainder of the original lookup budget.
        let shortened_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let (shortened, shortened_is_share) =
            peer_attempt_deadline(shortened_deadline, 1, Duration::from_secs(9));
        assert_eq!(shortened, shortened_deadline);
        assert!(shortened_is_share);

        let short_budget = Duration::from_millis(200);
        let short_deadline = tokio::time::Instant::now() + short_budget;
        let (_, short_first_is_share) = peer_attempt_deadline(short_deadline, 2, short_budget);
        assert!(short_first_is_share);
        let partial_short_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let (_, partial_short_is_share) =
            peer_attempt_deadline(partial_short_deadline, 1, short_budget);
        assert!(partial_short_is_share);

        let crowded_deadline = now + Duration::from_secs(2);
        let (first_mesh_share, first_mesh_is_share) =
            peer_attempt_deadline(crowded_deadline, 40, Duration::from_secs(2));
        assert!(
            first_mesh_share.duration_since(now)
                >= MIN_PEER_ATTEMPT_WINDOW - Duration::from_millis(10)
        );
        assert!(first_mesh_share < crowded_deadline);
        assert!(first_mesh_is_share);
    }

    #[test]
    fn peer_scheduling_deadlines_do_not_back_off_mesh_or_mdns_sources() {
        let now = tokio::time::Instant::now();
        let total_deadline = now + Duration::from_secs(2);
        let (_attempt_deadline, attempt_is_share) =
            peer_attempt_deadline(total_deadline, 2, Duration::from_secs(2));
        assert!(!should_back_off_mesh_attempt(
            &MeshFetchError::Deadline,
            attempt_is_share,
        ));
        assert!(!should_back_off_mdns_attempt(
            &MdnsFetchError::Deadline,
            attempt_is_share,
        ));
        assert!(!should_back_off_mdns_attempt(
            &MdnsFetchError::LocalCapacity,
            attempt_is_share,
        ));
        assert!(should_back_off_mdns_attempt(
            &MdnsFetchError::Deadline,
            false,
        ));
        assert!(should_back_off_mdns_attempt(
            &MdnsFetchError::Peer,
            attempt_is_share,
        ));
        std::assert_matches!(
            peer_provider_error_outcome(true),
            crate::cache::metrics::PeerSubstituterOutcome::Miss
        );
        std::assert_matches!(
            peer_provider_error_outcome(false),
            crate::cache::metrics::PeerSubstituterOutcome::Failure
        );
        assert!(matches!(
            mdns_ureq_error(UreqError::Timeout(ureq::Timeout::Global)),
            MdnsFetchError::Deadline
        ));
        assert!(matches!(
            mdns_ureq_error(UreqError::ConnectionFailed),
            MdnsFetchError::Peer
        ));
    }

    #[test]
    fn mesh_dial_timeout_and_peer_refusal_keep_distinct_classification() {
        std::assert_matches!(
            mesh_dial_error(io::Error::from(io::ErrorKind::TimedOut), "peer"),
            MeshFetchError::Deadline
        );
        std::assert_matches!(
            mesh_dial_error(io::Error::from(io::ErrorKind::ConnectionRefused), "peer"),
            MeshFetchError::Peer(_)
        );
    }

    #[test]
    fn mesh_attempt_share_expiry_does_not_back_off_the_peer() {
        let now = tokio::time::Instant::now();
        let total_deadline = now + Duration::from_secs(2);
        let (_, attempt_is_share) =
            peer_attempt_deadline(total_deadline, 2, Duration::from_secs(2));
        assert!(!should_back_off_mesh_attempt(
            &MeshFetchError::Deadline,
            attempt_is_share,
        ));
        assert!(should_back_off_mesh_attempt(
            &MeshFetchError::Deadline,
            false,
        ));
        assert!(!should_back_off_mesh_attempt(
            &MeshFetchError::LocalCapacity,
            attempt_is_share,
        ));
        assert!(should_back_off_mesh_attempt(
            &MeshFetchError::Peer("connection refused".to_owned()),
            attempt_is_share,
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_blocking_capacity_does_not_back_off_or_evict_mesh_route() {
        let peer = host("peer=100.64.0.2");
        let state = scripted_state(
            vec![peer.clone()],
            FetchMode::Http,
            Arc::new(Semaphore::new(0)),
            1024,
        );
        let identity = NarIdentity::new(NarHash::from_digest([7; 32]), NarSize::new(32));
        let path = format!(
            "/nar/{}",
            nar_route_id(
                &StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap(),
                identity
            )
        );
        locked(&state.routes).insert(
            path.clone(),
            MeshNarRoute {
                provider: NarProvider::Mesh(peer.clone()),
                upstream_url: "/nar/archive.nar".to_owned(),
                identity,
                representation: NarRepresentation::Raw(identity),
                external_fallbacks: Vec::new(),
            },
            Instant::now(),
        );

        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_nar(&mut server, &state, &path, true)
            .await
            .expect("return a miss while local I/O capacity is full");
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();

        assert!(response.starts_with(b"HTTP/1.1 404"));
        assert!(locked(&state.routes).get(&path, Instant::now()).is_some());
        assert!(!locked(&state.peer_backoff).contains_key(peer.name()));
    }

    #[tokio::test]
    async fn oversized_mesh_narinfo_does_not_back_off_healthy_peer() {
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let identity = NarIdentity::new(NarHash::from_digest([8; 32]), NarSize::new(101));
        let narinfo = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let narinfo_path = format!("/{}.narinfo", store.as_str());
        let script_body = narinfo.clone();
        let script: HostScript = Arc::new(move |_, path| {
            Ok(ScriptReply::Body(if path == "/nix-cache-info" {
                b"StoreDir: /nix/store\n".to_vec()
            } else {
                script_body.clone()
            }))
        });
        let peer = host("peer=100.64.0.2");
        let state = scripted_state(
            vec![peer.clone()],
            FetchMode::Script(script),
            Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            100,
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);

        let result = lookup_peer_narinfo(&state, &store, &narinfo_path, None, deadline).await;

        assert!(result.is_none());
        assert!(locked(&state.peer_backoff).is_empty());
        assert!(locked(&state.usable).contains(peer.name()));
    }

    #[tokio::test]
    async fn head_recovers_evicted_mesh_route_without_fetching_nar() {
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let nar_bytes = b"the advertised NAR bytes";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(nar_bytes).into()),
            NarSize::new(nar_bytes.len() as u64),
        );
        let narinfo = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let path = format!("/nar/{}", nar_route_id(&store, identity));
        let narinfo_path = format!("/{}.narinfo", store.as_str());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let script_calls = Arc::clone(&calls);
        let script_narinfo = narinfo.clone();
        let script: HostScript = Arc::new(move |_, request_path| {
            locked(&script_calls).push(request_path.to_owned());
            match request_path {
                "/nix-cache-info" => Ok(ScriptReply::Body(b"StoreDir: /nix/store\n".to_vec())),
                path if path == narinfo_path => Ok(ScriptReply::Body(script_narinfo.clone())),
                _ => Ok(ScriptReply::Miss),
            }
        });
        let state = scripted_state(
            vec![host("peer=100.64.0.2")],
            FetchMode::Script(script),
            Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            1024,
        );

        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_nar(&mut server, &state, &path, false)
            .await
            .expect("recover route for HEAD");
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();

        assert!(response.starts_with(b"HTTP/1.1 200"));
        assert!(response.ends_with(b"\r\n\r\n"));
        assert_eq!(
            *locked(&calls),
            vec![
                "/nix-cache-info".to_owned(),
                format!("/{}.narinfo", store.as_str())
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_read_through_only_advertises_verified_durable_nars() {
        use crate::cache::{
            narinfo::{NarInfoMetadata, TrustedPublicKeys},
            storage::{CacheCreation, Directory, NarUploadPolicy, SupportedStorageBackend},
        };
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};
        use narjar::nar_encode::{Encoder, Event};

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let mut encoder = Encoder::new(Vec::new()).unwrap();
        encoder.push(Event::BeginDirectory).unwrap();
        encoder.push(Event::EndDirectory).unwrap();
        let (raw, summary) = encoder.finish().unwrap();
        let identity = NarIdentity::new(
            NarHash::from_digest(summary.raw_sha256),
            summary.raw_size.into(),
        );
        let key = SigningKey::from_bytes(&[4; 32]);
        let keys = Arc::new(
            TrustedPublicKeys::parse(&format!(
                "peer:{}",
                BASE64.encode(key.verifying_key().as_bytes())
            ))
            .unwrap(),
        );
        let mut metadata = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-test", store.as_str()),
            None,
            None,
            identity,
            vec![],
            vec![],
        )
        .unwrap();
        let unsigned = metadata
            .serialize(NarRepresentation::Raw(identity))
            .unwrap();
        let signature = key.sign(metadata.claims().fingerprint().as_bytes());
        metadata.add_signature(format!("peer:{}", BASE64.encode(&signature.to_bytes())));
        let signed = metadata
            .serialize(NarRepresentation::Raw(identity))
            .unwrap();
        let mut corrupt = raw.clone();
        corrupt[0] ^= 1;

        let root = tempfile::tempdir().unwrap();
        let dir = Directory::open(root.path()).unwrap();
        let mut storage = CacheCreation::prepare(&dir, SupportedStorageBackend::FLAT)
            .and_then(CacheCreation::create_or_complete)
            .unwrap();
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(5187600).unwrap(), 0)
            .unwrap();
        let mut state = scripted_state(
            vec![host("peer=100.64.0.2")],
            FetchMode::Http,
            Arc::new(Semaphore::new(4)),
            1024,
        );
        state.local_storage = Some(LocalCache {
            storage: Arc::new(storage),
            fill: Some(PeerFill {
                keys: Arc::clone(&keys),
                policy: NarUploadPolicy::new(1024, 0),
                encoding: WireEncoding::Raw,
            }),
        });
        let (client, server) = loopback_stream_pair().await;
        let peer_body = raw.clone();
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let mut replies = [unsigned, signed.clone(), corrupt, signed, peer_body].into_iter();
            while let Some(Ok((request, mut respond))) = connection.accept().await {
                let body = replies.next().expect("unexpected peer request");
                assert_eq!(
                    request.uri().path().ends_with(".narinfo"),
                    body.starts_with(b"StorePath:")
                );
                send_bytes(
                    &mut respond,
                    http::StatusCode::OK,
                    "application/octet-stream",
                    &body,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            }
        });
        let (sender, driver) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(driver);
        locked(&state.http2_pool).insert("peer".into(), sender);
        locked(&state.usable).insert("peer".into());
        let query = format!("/{}.narinfo", store.as_str());
        let path = format!("/nar/{}", nar_route_id(&store, identity));
        // An unsigned claim cannot trigger a download. Corrupt bytes must not create a route.
        for expected in [404, 404, 200] {
            let (mut client, mut server) = loopback_stream_pair().await;
            substituter_narinfo(&mut server, &state, &query, true)
                .await
                .unwrap();
            let (status, _, body) = read_http1_response(&mut client).await;
            assert_eq!(status, expected);
            let local = &state.local_storage.as_ref().unwrap().storage;
            assert_eq!(local.open_narinfo(&store).unwrap().is_some(), status == 200);
            assert_eq!(
                locked(&state.routes).get(&path, Instant::now()).is_some(),
                status == 200
            );
            if status == 200 {
                assert!(String::from_utf8(body).unwrap().contains(&path[1..]));
                keys.validate(&store, local.read_peer_narinfo(&store).unwrap().unwrap())
                    .unwrap();
            }
        }

        drop(state);
        driver.abort();
        peer.abort();
        // Reopen the cache without any peer or route table, as after a restart.
        let storage = Storage::open(&dir, SupportedStorageBackend::FLAT).unwrap();
        assert!(matches!(
            storage.advertisement_evidence(store).unwrap(),
            crate::cache::storage::AdvertisementEvidence::Recorded
        ));
        let mut restarted =
            scripted_state(vec![], FetchMode::Http, Arc::new(Semaphore::new(0)), 1024);
        restarted.local_storage = Some(LocalCache {
            storage: Arc::new(storage),
            fill: None,
        });
        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_nar(&mut server, &restarted, &path, true)
            .await
            .unwrap();
        let (status, _, bytes) = read_http1_response(&mut client).await;
        assert_eq!(status, 200);
        assert_eq!(bytes, raw);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_read_through_uses_dedicated_fill_budget_and_waits_for_capacity() {
        use crate::cache::{
            narinfo::{NarInfoMetadata, TrustedPublicKeys},
            storage::{CacheCreation, Directory, NarUploadPolicy, SupportedStorageBackend},
        };
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};
        use narjar::nar_encode::{Encoder, Event};

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let mut encoder = Encoder::new(Vec::new()).unwrap();
        encoder.push(Event::BeginDirectory).unwrap();
        encoder.push(Event::EndDirectory).unwrap();
        let (raw, summary) = encoder.finish().unwrap();
        let identity = NarIdentity::new(
            NarHash::from_digest(summary.raw_sha256),
            summary.raw_size.into(),
        );
        let key = SigningKey::from_bytes(&[7; 32]);
        let keys = Arc::new(
            TrustedPublicKeys::parse(&format!(
                "peer:{}",
                BASE64.encode(key.verifying_key().as_bytes())
            ))
            .unwrap(),
        );
        let mut metadata = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-fill-budget", store.as_str()),
            None,
            None,
            identity,
            vec![],
            vec![],
        )
        .unwrap();
        let signature = key.sign(metadata.claims().fingerprint().as_bytes());
        metadata.add_signature(format!("peer:{}", BASE64.encode(&signature.to_bytes())));
        let signed = metadata
            .serialize(NarRepresentation::Raw(identity))
            .unwrap();

        let root = tempfile::tempdir().unwrap();
        let dir = Directory::open(root.path()).unwrap();
        let mut storage = CacheCreation::prepare(&dir, SupportedStorageBackend::FLAT)
            .and_then(CacheCreation::create_or_complete)
            .unwrap();
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(5187600).unwrap(), 0)
            .unwrap();
        let fill = PeerFill {
            keys: Arc::clone(&keys),
            policy: NarUploadPolicy::new(1024, 0),
            encoding: WireEncoding::Raw,
        };
        let storage = Arc::new(storage);
        // Exhaust blocking_peer_io completely to prove fills never contend with it.
        let mut state = scripted_state(
            vec![host("peer=100.64.0.2")],
            FetchMode::Http,
            Arc::new(Semaphore::new(0)),
            1024,
        );
        state.peer_fills = Arc::new(Semaphore::new(1));
        state.local_storage = Some(LocalCache {
            storage: Arc::clone(&storage),
            fill: Some(PeerFill {
                keys: Arc::clone(&keys),
                policy: NarUploadPolicy::new(1024, 0),
                encoding: WireEncoding::Raw,
            }),
        });
        let (client, server) = loopback_stream_pair().await;
        let peer_body = raw.clone();
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let mut replies = [peer_body].into_iter();
            while let Some(Ok((_, mut respond))) = connection.accept().await {
                let body = replies.next().expect("unexpected peer request");
                send_bytes(
                    &mut respond,
                    http::StatusCode::OK,
                    "application/octet-stream",
                    &body,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            }
        });
        let (sender, driver) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(driver);
        locked(&state.http2_pool).insert("peer".into(), sender);
        locked(&state.usable).insert("peer".into());
        let state = Arc::new(state);
        let route = MeshNarRoute {
            provider: NarProvider::Mesh(host("peer=100.64.0.2")),
            upstream_url: "/nar/peer-fill-budget.nar".to_owned(),
            identity,
            representation: NarRepresentation::Raw(identity),
            external_fallbacks: Vec::new(),
        };

        // Saturated peer_fills returns QueueTimeout when the deadline expires,
        // without touching blocking_peer_io.
        let held = Arc::clone(&state.peer_fills).acquire_owned().await.unwrap();
        let timed_out = fill
            .publish(
                &state,
                &storage,
                &store,
                &signed,
                &route,
                tokio::time::Instant::now() + Duration::from_millis(50),
                state.fill_gate.try_lock(store).unwrap(),
            )
            .await;
        std::assert_matches!(timed_out, Err(FillError::QueueTimeout));

        // Releasing the permit lets a queued fill succeed even though
        // blocking_peer_io still has 0 available permits.
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(held);
        });
        let queued = fill
            .publish(
                &state,
                &storage,
                &store,
                &signed,
                &route,
                tokio::time::Instant::now() + Duration::from_secs(2),
                state.fill_gate.try_lock(store).unwrap(),
            )
            .await;
        release.await.unwrap();
        assert!(queued.is_ok(), "queued fill failed: {queued:?}");
        assert_eq!(state.blocking_peer_io.available_permits(), 0);
        assert!(storage.open_narinfo(&store).unwrap().is_some());

        driver.abort();
        peer.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_read_through_retains_a_validated_external_peer_payload() {
        use crate::cache::{
            narinfo::{NarInfoMetadata, TrustedPublicKeys},
            storage::{CacheCreation, Directory, NarUploadPolicy, SupportedStorageBackend},
        };
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};
        use narjar::nar_encode::{Encoder, Event};

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let mut encoder = Encoder::new(Vec::new()).unwrap();
        encoder.push(Event::BeginDirectory).unwrap();
        encoder.push(Event::EndDirectory).unwrap();
        let (raw, summary) = encoder.finish().unwrap();
        let identity = NarIdentity::new(
            NarHash::from_digest(summary.raw_sha256),
            summary.raw_size.into(),
        );
        let key = SigningKey::from_bytes(&[43; 32]);
        let keys = Arc::new(
            TrustedPublicKeys::parse(&format!(
                "peer:{}",
                BASE64.encode(key.verifying_key().as_bytes())
            ))
            .unwrap(),
        );
        let mut metadata = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-peerix", store.as_str()),
            None,
            None,
            identity,
            vec![],
            vec![],
        )
        .unwrap();
        let signature = key.sign(metadata.claims().fingerprint().as_bytes());
        metadata.add_signature(format!("peer:{}", BASE64.encode(&signature.to_bytes())));
        let signed = metadata
            .serialize(NarRepresentation::Raw(identity))
            .unwrap();

        let root = tempfile::tempdir().unwrap();
        let dir = Directory::open(root.path()).unwrap();
        let mut storage = CacheCreation::prepare(&dir, SupportedStorageBackend::FLAT)
            .and_then(CacheCreation::create_or_complete)
            .unwrap();
        storage
            .configure_advertisement_leases(std::num::NonZeroU64::new(5187600).unwrap(), 0)
            .unwrap();
        let storage = Arc::new(storage);
        let fill = PeerFill {
            keys: Arc::clone(&keys),
            policy: NarUploadPolicy::new(1024, 0),
            encoding: WireEncoding::Raw,
        };
        let state = Arc::new(scripted_state(
            Vec::new(),
            FetchMode::Http,
            Arc::new(Semaphore::new(1)),
            1024,
        ));
        let route = MeshNarRoute {
            provider: NarProvider::External(Arc::new(TestPeerFetcher(raw.clone()))),
            upstream_url: String::new(),
            identity,
            representation: NarRepresentation::Raw(identity),
            external_fallbacks: Vec::new(),
        };

        fill.publish(
            &state,
            &storage,
            &store,
            &signed,
            &route,
            tokio::time::Instant::now() + Duration::from_secs(2),
            state.fill_gate.try_lock(store).unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(storage.read_peer_narinfo(&store).unwrap(), Some(signed));
        let stored = storage
            .open_nar_range(NarFileName::raw(identity.hash()), 0..identity.size().get())
            .unwrap()
            .unwrap();
        assert_eq!(stored.identity(), identity);
    }

    #[test]
    fn substituter_client_disconnect_filter_suppresses_only_disconnect_errors() {
        for benign in [
            "Broken pipe (os error 32)",
            "broken pipe",
            "Connection reset by peer (os error 104)",
            "Connection aborted (os error 103)",
            "loopback client closed",
        ] {
            assert!(
                is_substituter_client_disconnect(benign),
                "expected disconnect match for {benign:?}"
            );
        }
        for real in [
            "loopback response write stalled",
            "mesh send stalled",
            "NAR digest mismatch",
            "peer lookup deadline is out of range",
        ] {
            assert!(
                !is_substituter_client_disconnect(real),
                "unexpected disconnect match for {real:?}"
            );
        }
    }

    #[tokio::test]
    async fn expired_mesh_connect_does_not_start_blocking_name_resolution() {
        let host = host("peer=cache.example:9722");
        let blocking_peer_io = Arc::new(Semaphore::new(1));
        let deadline = tokio::time::Instant::now();

        assert!(
            connect_host(&host, deadline, PEER_CONNECT_TIMEOUT, &blocking_peer_io)
                .await
                .is_err()
        );
        assert_eq!(blocking_peer_io.available_permits(), 1);
    }

    #[test]
    fn only_peer_failures_invalidate_reusable_routes() {
        assert!(should_invalidate_peer_route(&PeerTransferFailure::Peer(
            "upstream read failed".to_owned()
        )));
        assert!(!should_invalidate_peer_route(
            &PeerTransferFailure::Downstream("client disconnected".to_owned())
        ));
    }

    #[test]
    fn peer_lookup_misses_share_source_and_failure_mapping() {
        use crate::cache::metrics::{PeerSubstituterOutcome, PeerSubstituterSource};

        assert!(matches!(
            PeerLookupResult::miss(PeerSubstituterSource::Mesh, false),
            PeerLookupResult::MeshMiss { failed: false }
        ));
        assert!(matches!(
            PeerLookupResult::miss(PeerSubstituterSource::Mesh, true),
            PeerLookupResult::MeshMiss { failed: true }
        ));
        assert!(matches!(
            PeerLookupResult::miss(PeerSubstituterSource::Mdns, false),
            PeerLookupResult::MdnsMiss { failed: false }
        ));
        assert!(matches!(
            PeerLookupResult::miss(PeerSubstituterSource::Mdns, true),
            PeerLookupResult::MdnsMiss { failed: true }
        ));
        assert!(matches!(
            PeerLookupResult::miss(PeerSubstituterSource::Peerix, false),
            PeerLookupResult::ExternalMiss {
                source: PeerSubstituterSource::Peerix,
                outcome: PeerSubstituterOutcome::Miss,
            }
        ));
        assert!(matches!(
            PeerLookupResult::miss(PeerSubstituterSource::Peerix, true),
            PeerLookupResult::ExternalMiss {
                source: PeerSubstituterSource::Peerix,
                outcome: PeerSubstituterOutcome::Failure,
            }
        ));
    }

    // The transfer writes headers first and holds this small NAR until
    // verifier.finish; fail that second downstream write like a client close.
    #[derive(Default)]
    struct FailOnTailWrite {
        writes: usize,
    }

    impl AsyncWrite for FailOnTailWrite {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            this.writes += 1;
            if this.writes == 2 {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "loopback client disconnected at tail",
                )))
            } else {
                std::task::Poll::Ready(Ok(bytes.len()))
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mdns_tail_disconnect_preserves_route_and_releases_transfer_permits() {
        use crate::{
            cache::nar_compression::encode_and_measure_nar,
            discovery::advertisement::{AdvertisedCache, SetupPage},
        };
        use narjar::object::CompressionCodec;

        let raw = b"small NAR held until verified-tail commit";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(raw).into()),
            (raw.len() as u64).into(),
        );
        let mut encoded = Vec::new();
        let encoded_identity =
            encode_and_measure_nar(CompressionCodec::Zstd, &mut encoded, |out| {
                out.write_all(raw)
            })
            .expect("compress provider NAR");
        let representation = NarRepresentation::compressed(encoded_identity, identity);

        let provider = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mDNS provider");
        let provider_addr = provider.local_addr().expect("provider address");
        let provider_body = encoded;
        let provider_task = tokio::spawn(async move {
            let (mut stream, _) = provider.accept().await.expect("accept mDNS request");
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request
                .array_windows::<4>()
                .any(|window| window == b"\r\n\r\n")
            {
                let count = stream.read(&mut buffer).await.expect("read request");
                assert_ne!(count, 0, "request headers should complete");
                request.extend_from_slice(&buffer[..count]);
            }
            let request = String::from_utf8(request)
                .expect("request headers")
                .to_ascii_lowercase();
            assert!(request.contains("accept-encoding: identity"));
            let header = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                provider_body.len()
            );
            stream
                .write_all(header.as_bytes())
                .await
                .expect("write provider headers");
            stream
                .write_all(&provider_body)
                .await
                .expect("write provider NAR");
        });

        let fullname = "cache._http._tcp.local.".to_owned();
        let origin = format!("http://cache.local:{}", provider_addr.port());
        let cache = MdnsCache {
            fullname: fullname.clone(),
            cache: AdvertisedCache {
                origin: origin.parse().expect("cache origin"),
                setup: SetupPage::NotAdvertised,
                addresses: vec![provider_addr],
            },
            allow_loopback_for_test: true,
        };
        let catalog = Arc::new(MdnsCatalog::new(
            Arc::new(Mutex::new(BTreeSet::new())),
            None,
            "127.0.0.1:9740".parse().unwrap(),
            false,
        ));
        let route_path = "/nar/mdns-tail-disconnect".to_owned();
        let url = format!("{origin}/nar/tail-disconnect");
        let routes = Mutex::new(MeshRoutes::default());
        locked(&routes).insert(
            route_path.clone(),
            MeshNarRoute {
                provider: NarProvider::Mdns(cache.clone()),
                upstream_url: url.clone(),
                identity,
                representation,
                external_fallbacks: Vec::new(),
            },
            Instant::now(),
        );

        let blocking_fetches = Arc::new(Semaphore::new(1));
        let decoders = Arc::new(Semaphore::new(1));
        let peer_fetches = Arc::new(Semaphore::new(1));
        let fetch_permit = Arc::clone(&peer_fetches)
            .acquire_owned()
            .await
            .expect("initial fetch permit");
        let transfer = MdnsNarTransfer {
            cache,
            url,
            representation,
            identity,
            catalog: Arc::clone(&catalog),
            routes: &routes,
            route_path: route_path.clone(),
            max_nar_bytes: 1024,
            max_encoded_nar_bytes: 1024 * 1024,
            max_decoder_memory_bytes: 64 * 1024 * 1024,
            blocking_fetches: Arc::clone(&blocking_fetches),
            decoders: Arc::clone(&decoders),
            peer_fetches: Arc::clone(&peer_fetches),
            fetch_permit,
            timeout: Duration::from_secs(2),
        };

        let mut downstream = FailOnTailWrite::default();
        let result = transfer.stream(&mut downstream, false).await;
        assert!(matches!(&result, Err(PeerTransferFailure::Downstream(_))));
        if let Err(error) = &result {
            assert!(!invalidate_mdns_transfer_error(
                &catalog,
                &routes,
                &fullname,
                &route_path,
                error,
                Instant::now(),
            ));
        }
        assert!(locked(&routes).get(&route_path, Instant::now()).is_some());
        assert!(!locked(&catalog.backoff).contains_key(&fullname));
        assert_eq!(blocking_fetches.available_permits(), 1);
        assert_eq!(decoders.available_permits(), 1);
        assert_eq!(peer_fetches.available_permits(), 1);
        provider_task
            .await
            .expect("mDNS provider task should complete");
    }

    #[test]
    fn mesh_listen_alone_does_not_bind_the_loopback_substituter() {
        let settings = settings_from_cli(&[], Some("127.0.0.1:0"), false, Duration::from_secs(1))
            .expect("mesh listener settings")
            .expect("listener enables mesh service");
        let mesh = StoreMesh::start(&settings, None).expect("mesh listener");
        assert!(mesh.substituter_addr().is_none());
        assert!(mesh.listen_addr().is_some());
    }

    #[test]
    fn mdns_source_binds_the_unified_substituter_without_a_mesh_host() {
        let mut settings = settings_from_cli(&[], None, true, Duration::from_secs(1))
            .expect("mDNS settings")
            .expect("mDNS enables peer service");
        settings.substituter = "127.0.0.1:0".parse().expect("ephemeral loopback");
        let mesh = StoreMesh::start(&settings, None).expect("peer substituter");
        assert_eq!(
            mesh.substituter_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(mesh.listen_addr().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn public_local_storage_serves_raw_nars_without_peer_fetch_capacity() {
        use crate::cache::{
            narinfo::{NarInfoClaims, NarInfoMetadata},
            storage::{CacheCreation, Directory, SupportedStorageBackend},
        };
        use narjar::{
            nar_encode::{Encoder, Event},
            object::{CompressionCodec, NarRepresentation},
        };

        let root = tempfile::tempdir().expect("cache directory");
        let directory = Directory::open(root.path()).expect("open cache directory");
        let storage = CacheCreation::prepare(&directory, SupportedStorageBackend::FLAT)
            .and_then(CacheCreation::create_or_complete)
            .expect("initialize storage");

        let mut encoder = Encoder::new(Vec::new()).expect("NAR encoder");
        encoder
            .push(Event::BeginFile {
                executable: false,
                size: 5,
            })
            .expect("begin NAR file");
        encoder
            .push(Event::FileChunk(b"hello"))
            .expect("NAR file content");
        encoder.push(Event::EndFile).expect("end NAR file");
        let (raw, summary) = encoder.finish().expect("finish NAR");
        let identity = NarIdentity::new(
            NarHash::from_digest(summary.raw_sha256),
            summary.raw_size.into(),
        );
        storage
            .publish_nar(
                NarFileName::raw(identity.hash()),
                std::io::Cursor::new(&raw),
                raw.len() as u64,
                crate::cache::storage::NarUploadPolicy::with_limits(
                    raw.len() as u64,
                    raw.len() as u64,
                    1024 * 1024,
                    0,
                ),
            )
            .expect("publish canonical NAR");

        storage
            .enable_access_tracking()
            .expect("enable access tracking");
        let sidecar_entries = |name: &str| {
            let path = root.path().join(name);
            if !path.exists() {
                return Vec::new();
            }
            let mut entries = std::fs::read_dir(path)
                .expect("read sidecar directory")
                .map(|entry| entry.expect("sidecar entry").file_name())
                .collect::<Vec<_>>();
            entries.sort();
            entries
        };
        let advertisements_before = sidecar_entries(".narjar-advertisements");
        let access_before = sidecar_entries(".narjar-access");
        let storage = Arc::new(storage);

        let self_names = Arc::new(Mutex::new(BTreeSet::new()));
        let state = MeshState {
            hosts: Vec::new(),
            autodiscover: false,
            own: own_hostname(),
            allow: Mutex::new(NameAllow {
                by_host: BTreeMap::new(),
                refreshed: Instant::now(),
                retry_soon: false,
            }),
            usable: Mutex::new(BTreeSet::new()),
            probing: Mutex::new(BTreeSet::new()),
            peer_backoff: Mutex::new(BTreeMap::new()),
            http2_pool: Arc::new(Mutex::new(Http2Pool::default())),
            routes: Arc::new(Mutex::new(MeshRoutes::default())),
            substituter_connections: Arc::new(Semaphore::new(1)),
            peer_fetches: Arc::new(Semaphore::new(0)),
            blocking_peer_io: Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            peer_fills: Arc::new(Semaphore::new(MAX_PEER_FILLS)),
            mdns_decoders: Arc::new(Semaphore::new(MAX_CONCURRENT_MDNS_DECODERS)),
            mdns_catalog: Arc::new(MdnsCatalog::new(
                self_names,
                None,
                "127.0.0.1:9740".parse().unwrap(),
                false,
            )),
            peer_providers: Vec::new(),
            external_discoveries: Arc::new(Mutex::new(BTreeMap::new())),
            fetch: FetchMode::Http,
            stall: Duration::from_secs(2),
            connect_timeout: PEER_CONNECT_TIMEOUT,
            max_nar_bytes: 1024 * 1024,
            max_encoded_nar_bytes: 1024 * 1024,
            max_decoder_memory_bytes: 1024 * 1024,
            local_storage: Some(LocalCache {
                storage: Arc::clone(&storage),
                fill: None,
            }),
            fill_gate: Arc::new(FillGate::default()),
            metrics: Arc::new(crate::cache::metrics::Metrics::default()),
            index: None,
        };

        for (index, codec) in [CompressionCodec::Xz, CompressionCodec::Zstd]
            .into_iter()
            .enumerate()
        {
            let store = StoreHash::parse(if index == 0 {
                "0123456789abcdfghijklmnpqrsvwxyz"
            } else {
                "1123456789abcdfghijklmnpqrsvwxyz"
            })
            .expect("store hash");
            let mut encoded = Vec::new();
            let encoded_identity = crate::cache::nar_compression::encode_and_measure_nar(
                codec,
                &mut encoded,
                |writer| writer.write_all(&raw),
            )
            .expect("encode compressed egress representation");
            assert_eq!(encoded.len() as u64, encoded_identity.size().get());
            let metadata = NarInfoMetadata::from_store_metadata(
                format!("/nix/store/{}-package", store.as_str()),
                None,
                None,
                identity,
                Vec::new(),
                vec!["cache.example:AAAA".to_owned()],
            )
            .expect("narinfo metadata");
            let narinfo = metadata
                .serialize(NarRepresentation::compressed(encoded_identity, identity))
                .expect("serialize compressed narinfo");
            let claims = NarInfoClaims::parse_external_logical_claims(&store, &narinfo)
                .expect("parse narinfo claims");
            storage
                .publish_narinfo_with_claims(&claims, narinfo)
                .expect("publish narinfo");

            let (mut client, mut server) = loopback_stream_pair().await;
            substituter_narinfo(
                &mut server,
                &state,
                &format!("/{}.narinfo", store.as_str()),
                true,
            )
            .await
            .expect("serve local narinfo");
            drop(server);
            let mut info_response = Vec::new();
            client
                .read_to_end(&mut info_response)
                .await
                .expect("read local narinfo");
            let (info_headers, normalized) = split_http_response(&info_response);
            assert!(info_headers.starts_with(b"HTTP/1.1 200"));
            let normalized = std::str::from_utf8(normalized).unwrap();
            assert!(normalized.contains("Compression: none"));
            let nar_path = normalized
                .lines()
                .find_map(|line| line.strip_prefix("URL: nar/"))
                .expect("normalized route");
            assert!(nar_path.starts_with("narjar-"));

            let (mut client, mut server) = loopback_stream_pair().await;
            substituter_nar(&mut server, &state, &format!("/nar/{nar_path}"), true)
                .await
                .expect("serve local NAR");
            drop(server);
            let mut nar_response = Vec::new();
            client
                .read_to_end(&mut nar_response)
                .await
                .expect("read local NAR");
            let (nar_headers, served_raw) = split_http_response(&nar_response);
            assert!(nar_headers.starts_with(b"HTTP/1.1 200"));
            assert!(
                std::str::from_utf8(nar_headers)
                    .unwrap()
                    .contains(&format!("content-length: {}", raw.len()))
            );
            assert_eq!(served_raw, raw);
        }
        assert_eq!(
            sidecar_entries(".narjar-advertisements"),
            advertisements_before,
            "peer substitution must not write advertisement lease files"
        );
        assert_eq!(
            sidecar_entries(".narjar-access"),
            access_before,
            "peer substitution must not write access hints"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mdns_http_provider_serves_a_verified_narinfo_and_nar() {
        exercise_mdns_provider(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_read_through_stores_compressed_mdns_downloads_as_verified_raw_nars() {
        exercise_mdns_provider(true).await;
    }

    async fn exercise_mdns_provider(read_through: bool) {
        use crate::cache::{
            narinfo::TrustedPublicKeys,
            storage::{CacheCreation, Directory, NarUploadPolicy, SupportedStorageBackend},
        };
        use crate::{
            cache::narinfo::NarInfoMetadata,
            discovery::advertisement::{AdvertisedCache, CacheOrigin, SetupPage},
        };
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};
        use narjar::nar_encode::{Encoder, Event};
        use narjar::object::CompressionCodec;

        let mut encoder = Encoder::new(Vec::new()).expect("NAR encoder");
        encoder
            .push(Event::BeginFile {
                executable: false,
                size: 5,
            })
            .expect("begin NAR file");
        encoder
            .push(Event::FileChunk(b"hello"))
            .expect("NAR file content");
        encoder.push(Event::EndFile).expect("end NAR file");
        let (raw, summary) = encoder.finish().expect("finish NAR");
        let identity = NarIdentity::new(
            NarHash::from_digest(summary.raw_sha256),
            summary.raw_size.into(),
        );
        let mut encoded = Vec::new();
        let encoded_identity = crate::cache::nar_compression::encode_and_measure_nar(
            CompressionCodec::Zstd,
            &mut encoded,
            |writer| writer.write_all(&raw),
        )
        .expect("compress NAR");
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").expect("store hash");
        let mut metadata = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            vec!["cache.example:AAAA".to_owned()],
        )
        .expect("narinfo metadata");
        let key = SigningKey::from_bytes(&[7; 32]);
        if read_through {
            let signature = key.sign(metadata.claims().fingerprint().as_bytes());
            metadata.replace_signatures(vec![format!(
                "peer:{}",
                BASE64.encode(&signature.to_bytes())
            )]);
        }
        let narinfo = metadata
            .serialize(NarRepresentation::compressed(encoded_identity, identity))
            .expect("serialize narinfo");
        let mismatched_store =
            StoreHash::parse("1123456789abcdfghijklmnpqrsvwxyz").expect("mismatched store hash");
        let mismatched_identity =
            NarIdentity::new(identity.hash(), (identity.size().get() - 1).into());
        let mismatched_narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", mismatched_store.as_str()),
            None,
            None,
            mismatched_identity,
            Vec::new(),
            Vec::new(),
        )
        .expect("mismatched narinfo metadata")
        .serialize(NarRepresentation::compressed(
            encoded_identity,
            mismatched_identity,
        ))
        .expect("mismatched narinfo");

        let provider = TcpListener::bind("127.0.0.1:0").await.expect("provider");
        let provider_addr = provider.local_addr().expect("provider address");
        let origin: CacheOrigin = format!("http://cache.local:{}", provider_addr.port())
            .parse()
            .expect("cache origin");
        let catalog = Arc::new(MdnsCatalog::new(
            Arc::new(Mutex::new(BTreeSet::new())),
            None,
            "127.0.0.1:9740".parse().unwrap(),
            false,
        ));
        locked(&catalog.caches).insert(
            "cache._http._tcp.local.".to_owned(),
            MdnsCache {
                fullname: "cache._http._tcp.local.".to_owned(),
                cache: AdvertisedCache {
                    origin,
                    setup: SetupPage::NotAdvertised,
                    addresses: vec![provider_addr],
                },
                allow_loopback_for_test: true,
            },
        );

        let provider_encoded = encoded.clone();
        let provider_task = tokio::spawn(async move {
            for (index, body) in [
                narinfo,
                provider_encoded.clone(),
                mismatched_narinfo,
                provider_encoded,
            ]
            .into_iter()
            .take(if read_through { 2 } else { 4 })
            .enumerate()
            {
                let (mut stream, _) = provider.accept().await.expect("accept provider request");
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                while !request
                    .array_windows::<4>()
                    .any(|window| window == b"\r\n\r\n")
                {
                    let count = stream.read(&mut buffer).await.expect("read request");
                    assert_ne!(count, 0, "request headers must complete");
                    request.extend_from_slice(&buffer[..count]);
                }
                let header = if matches!(index, 1 | 3) {
                    "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    )
                };
                stream
                    .write_all(header.as_bytes())
                    .await
                    .expect("write headers");
                stream.write_all(&body).await.expect("write body");
            }
        });

        let mut state = MeshState {
            hosts: Vec::new(),
            autodiscover: false,
            own: own_hostname(),
            allow: Mutex::new(NameAllow {
                by_host: BTreeMap::new(),
                refreshed: Instant::now(),
                retry_soon: false,
            }),
            usable: Mutex::new(BTreeSet::new()),
            probing: Mutex::new(BTreeSet::new()),
            peer_backoff: Mutex::new(BTreeMap::new()),
            http2_pool: Arc::new(Mutex::new(Http2Pool::default())),
            routes: Arc::new(Mutex::new(MeshRoutes::default())),
            substituter_connections: Arc::new(Semaphore::new(2)),
            peer_fetches: Arc::new(Semaphore::new(2)),
            blocking_peer_io: Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            peer_fills: Arc::new(Semaphore::new(MAX_PEER_FILLS)),
            mdns_decoders: Arc::new(Semaphore::new(MAX_CONCURRENT_MDNS_DECODERS)),
            mdns_catalog: catalog,
            peer_providers: Vec::new(),
            external_discoveries: Arc::new(Mutex::new(BTreeMap::new())),
            fetch: FetchMode::Http,
            stall: Duration::from_secs(2),
            connect_timeout: PEER_CONNECT_TIMEOUT,
            max_nar_bytes: 1024 * 1024,
            max_encoded_nar_bytes: 1024 * 1024,
            max_decoder_memory_bytes: 64 * 1024 * 1024,
            local_storage: None,
            fill_gate: Arc::new(FillGate::default()),
            metrics: Arc::new(crate::cache::metrics::Metrics::default()),
            index: None,
        };

        let root = tempfile::tempdir().unwrap();
        if read_through {
            let directory = Directory::open(root.path()).unwrap();
            let storage = CacheCreation::prepare(&directory, SupportedStorageBackend::FLAT)
                .and_then(CacheCreation::create_or_complete)
                .unwrap();
            let keys = TrustedPublicKeys::parse(&format!(
                "peer:{}",
                BASE64.encode(key.verifying_key().as_bytes())
            ))
            .unwrap();
            state.local_storage = Some(LocalCache {
                storage: Arc::new(storage),
                fill: Some(PeerFill {
                    keys: Arc::new(keys),
                    policy: NarUploadPolicy::new(1024 * 1024, 0),
                    encoding: WireEncoding::Raw,
                }),
            });
        }
        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_narinfo(
            &mut server,
            &state,
            &format!("/{}.narinfo", store.as_str()),
            true,
        )
        .await
        .expect("serve mDNS narinfo");
        drop(server);
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read narinfo");
        let (headers, normalized) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        let route = std::str::from_utf8(normalized)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("URL: nar/"))
            .expect("opaque route");

        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_nar(&mut server, &state, &format!("/nar/{route}"), true)
            .await
            .expect("serve mDNS NAR");
        drop(server);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.expect("read NAR");
        let (headers, served) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert_eq!(served, raw);
        if read_through {
            provider_task.await.unwrap();
            let cache = state.local_storage.as_ref().unwrap();
            let bytes = cache.narinfo(&store).unwrap().unwrap();
            let (_, representation, _) =
                NarInfoClaims::parse_external_transport(&store, &bytes).unwrap();
            assert_eq!(representation, NarRepresentation::Raw(identity));
            return;
        }

        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_narinfo(
            &mut server,
            &state,
            &format!("/{}.narinfo", mismatched_store.as_str()),
            true,
        )
        .await
        .expect("serve compressed narinfo with wrong logical size");
        drop(server);
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read narinfo");
        let (_, normalized) = split_http_response(&response);
        let route = std::str::from_utf8(normalized)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("URL: nar/"))
            .expect("opaque route");

        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_nar(&mut server, &state, &format!("/nar/{route}"), true)
            .await
            .expect("serve mismatched NAR");
        drop(server);
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read short NAR");
        let (headers, served) = split_http_response(&response);
        assert!(headers.starts_with(b"HTTP/1.1 200"));
        assert!(std::str::from_utf8(headers).unwrap().contains(&format!(
            "content-length: {}",
            mismatched_identity.size().get()
        )));
        assert!(served.len() < mismatched_identity.size().get() as usize);
        provider_task.await.expect("provider task");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mdns_authentication_failures_and_stalls_back_off_the_provider() {
        for status in [Some(401), Some(403), None] {
            let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
            let provider = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let provider_addr = provider.local_addr().unwrap();
            let origin: crate::discovery::advertisement::CacheOrigin =
                format!("http://cache.local:{}", provider_addr.port())
                    .parse()
                    .unwrap();
            let fullname = "peer._http._tcp.local.".to_owned();
            let catalog = Arc::new(MdnsCatalog::new(
                Arc::new(Mutex::new(BTreeSet::new())),
                None,
                "127.0.0.1:9740".parse().unwrap(),
                false,
            ));
            locked(&catalog.caches).insert(
                fullname.clone(),
                MdnsCache {
                    fullname: fullname.clone(),
                    cache: crate::discovery::advertisement::AdvertisedCache {
                        origin,
                        setup: crate::discovery::advertisement::SetupPage::NotAdvertised,
                        addresses: vec![provider_addr],
                    },
                    allow_loopback_for_test: true,
                },
            );
            let provider_task = tokio::spawn(async move {
                let (mut stream, _) = provider.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 1024];
                while !request
                    .array_windows::<4>()
                    .any(|window| window == b"\r\n\r\n")
                {
                    let count = stream.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&buffer[..count]);
                }
                let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
                assert!(request.contains("accept-encoding: identity"));
                assert!(!request.contains("authorization:"));
                let Some(status) = status else {
                    tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                        .await
                        .expect("timed-out request closes the connection")
                        .unwrap();
                    return;
                };
                let reason = if status == 401 {
                    "Unauthorized"
                } else {
                    "Forbidden"
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            });
            let state = MeshState {
                hosts: Vec::new(),
                autodiscover: false,
                own: own_hostname(),
                allow: Mutex::new(NameAllow {
                    by_host: BTreeMap::new(),
                    refreshed: Instant::now(),
                    retry_soon: false,
                }),
                usable: Mutex::new(BTreeSet::new()),
                probing: Mutex::new(BTreeSet::new()),
                peer_backoff: Mutex::new(BTreeMap::new()),
                http2_pool: Arc::new(Mutex::new(Http2Pool::default())),
                routes: Arc::new(Mutex::new(MeshRoutes::default())),
                substituter_connections: Arc::new(Semaphore::new(1)),
                peer_fetches: Arc::new(Semaphore::new(1)),
                blocking_peer_io: Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
                peer_fills: Arc::new(Semaphore::new(MAX_PEER_FILLS)),
                mdns_decoders: Arc::new(Semaphore::new(MAX_CONCURRENT_MDNS_DECODERS)),
                mdns_catalog: Arc::clone(&catalog),
                peer_providers: Vec::new(),
                external_discoveries: Arc::new(Mutex::new(BTreeMap::new())),
                fetch: FetchMode::Http,
                stall: Duration::from_secs(2),
                connect_timeout: PEER_CONNECT_TIMEOUT,
                max_nar_bytes: 1024 * 1024,
                max_encoded_nar_bytes: 1024 * 1024,
                max_decoder_memory_bytes: 1024 * 1024,
                local_storage: None,
                fill_gate: Arc::new(FillGate::default()),
                metrics: Arc::new(crate::cache::metrics::Metrics::default()),
                index: None,
            };
            let (mut client, mut server) = loopback_stream_pair().await;
            substituter_narinfo(
                &mut server,
                &state,
                &format!("/{}.narinfo", store.as_str()),
                true,
            )
            .await
            .unwrap();
            drop(server);
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert!(
                split_http_response(&response)
                    .0
                    .starts_with(b"HTTP/1.1 404")
            );
            let key = fullname.to_ascii_lowercase();
            assert!(
                locked(&catalog.backoff)
                    .get(&key)
                    .is_some_and(|until| { *until > Instant::now() })
            );
            assert!(catalog.candidates(Instant::now()).is_empty());
            tokio::time::timeout(Duration::from_secs(5), provider_task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    async fn loopback_stream_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("listener address");
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (server, _) = accepted.expect("accept connection");
        (client.expect("connect client"), server)
    }

    fn split_http_response(response: &[u8]) -> (&[u8], &[u8]) {
        let separator = b"\r\n\r\n";
        let split = response
            .windows(separator.len())
            .position(|window| window == separator)
            .expect("HTTP response separator");
        (&response[..split], &response[split + separator.len()..])
    }

    #[test]
    fn tailscale_ranges_are_the_cgnat_and_mesh_prefixes() {
        assert!(is_tailscale(Ipv4Addr::new(100, 64, 0, 1).into()));
        assert!(is_tailscale(Ipv4Addr::new(100, 127, 255, 255).into()));
        assert!(!is_tailscale(Ipv4Addr::new(100, 128, 0, 1).into()));
        assert!(!is_tailscale(Ipv4Addr::new(100, 63, 255, 255).into()));
        assert!(!is_tailscale(Ipv4Addr::new(203, 0, 113, 5).into()));
        assert!(!is_tailscale(Ipv4Addr::LOCALHOST.into()));
        assert!(is_tailscale(
            "fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(!is_tailscale(
            "fd7a:115c:a1e1::1".parse::<Ipv6Addr>().unwrap().into()
        ));
    }

    #[test]
    fn a_resolved_address_outside_private_lan_and_tailscale_ranges_is_not_dialed() {
        let outside: SocketAddr = "203.0.113.5:9722".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:9722".parse().unwrap();
        let mut dials = 0;
        let error = dial_resolved(&[outside, loopback], |_| {
            dials += 1;
            Ok(())
        })
        .expect_err("outside");
        assert_eq!(dials, 0);
        assert_eq!(error, OUTSIDE_MESH_RANGES);

        let tailscale: SocketAddr = "100.64.0.2:9722".parse().unwrap();
        let lan: SocketAddr = "192.168.1.9:9722".parse().unwrap();
        assert_eq!(dial_resolved(&[outside, tailscale], Ok).unwrap(), tailscale);
        assert_eq!(dial_resolved(&[outside, tailscale, lan], Ok).unwrap(), lan);
        assert!(is_lan_private(Ipv4Addr::new(10, 0, 0, 5).into()));
        assert!(is_lan_private(Ipv4Addr::new(172, 16, 0, 5).into()));
        assert!(is_lan_private(Ipv4Addr::new(192, 168, 1, 5).into()));
        assert!(!is_lan_private(Ipv4Addr::new(169, 254, 1, 5).into()));
        assert!(is_lan_private(
            "fd12:3456::1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(!is_lan_private(
            "fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(is_lan_private(
            "fe80::1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(is_mesh_addr(Ipv4Addr::new(192, 168, 1, 9).into()));
        assert!(is_mesh_addr(Ipv4Addr::new(100, 64, 0, 2).into()));
        assert!(!is_mesh_addr(Ipv4Addr::new(203, 0, 113, 5).into()));
        assert!(!is_mesh_addr(Ipv4Addr::LOCALHOST.into()));
    }

    #[test]
    fn source_allowed_accepts_mapped_private_lan_and_tailscale_addresses() {
        let hosts = vec![
            host("other=100.64.0.2"),
            host("lan=192.168.1.5"),
            host("public=203.0.113.5"),
            host("named=machine.tail.ts.net"),
        ];
        assert!(source_allowed(Ipv4Addr::new(100, 64, 0, 2).into(), &hosts));
        assert!(source_allowed(Ipv4Addr::new(192, 168, 1, 5).into(), &hosts));
        assert!(source_allowed(
            "::ffff:192.168.1.5".parse::<Ipv6Addr>().unwrap().into(),
            &hosts
        ));
        assert!(!source_allowed(
            Ipv4Addr::new(192, 168, 1, 6).into(),
            &hosts
        ));
        assert!(!source_allowed(Ipv4Addr::new(100, 64, 0, 3).into(), &hosts));
        assert!(!source_allowed(
            Ipv4Addr::new(203, 0, 113, 5).into(),
            &hosts
        ));
        assert!(!source_allowed(Ipv4Addr::LOCALHOST.into(), &hosts));
    }

    #[test]
    fn mesh_shaped_narinfo_has_one_relative_nar_url() {
        assert!(mesh_shaped(
            b"URL: nar/abc.nar\nCompression: none\nSig: cache.example:AAAA\n"
        ));
        assert!(mesh_shaped(
            b"URL: nar/abc.nar\nCompression: none\nFileHash: sha256:abc\nFileSize: 4\nNarHash: sha256:abc\nNarSize: 4\n"
        ));
        assert!(!mesh_shaped(b"URL: nar/abc.nar\nSig: cache.example:AAAA\n"));
        assert!(!mesh_shaped(b"URL: nar/abc.nar.xz\nCompression: xz\n"));
        assert!(!mesh_shaped(
            b"URL: nar/abc.nar\nCompression: none\nCompression: none\n"
        ));
        assert!(!mesh_shaped(
            b"URL: nar/abc.nar\nCompression: none\nFileHash: sha256:abc\nFileSize: 4\nNarHash: sha256:other\nNarSize: 4\n"
        ));
        assert!(!mesh_shaped(
            b"URL: nar/abc.nar\nCompression: none\nFileHash: sha256:abc\n"
        ));
        assert!(!mesh_shaped(
            b"URL: nar/abc.nar?peer=a\nCompression: none\n"
        ));
        assert!(!mesh_shaped(
            b"URL: https://cache.example/nar/abc.nar\nCompression: none\n"
        ));
        assert!(!mesh_shaped(
            b"URL: nar/one.nar\nURL: nar/two.nar\nCompression: none\n"
        ));
        assert!(!mesh_shaped(b"Sig: cache.example:AAAA\n"));
    }

    #[test]
    fn a_name_keeps_its_last_addresses_until_a_new_answer() {
        let hosts = vec![host("named=machine.tail.ts.net")];
        let previous = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let moved = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 3));
        let public = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        assert!(apply_resolution(None, Err("dns".into())).is_none());
        assert!(!client_allowed(previous, &hosts, &[], false));

        let first = apply_resolution(None, Ok(vec![previous])).expect("first");
        assert!(client_allowed(previous, &hosts, &first, false));
        assert!(!client_allowed(moved, &hosts, &first, false));
        assert!(!client_allowed(public, &hosts, &[public], false));
        assert!(client_allowed(moved, &hosts, &[], true));
        assert!(!client_allowed(public, &hosts, &[], true));

        let next = apply_resolution(Some(&first), Ok(vec![moved])).expect("moved");
        assert!(!client_allowed(previous, &hosts, &next, false));
        assert!(client_allowed(moved, &hosts, &next, false));

        let kept = apply_resolution(Some(&next), Err("dns".into())).expect("kept");
        assert_eq!(kept, vec![moved]);
        assert!(client_allowed(moved, &hosts, &kept, false));
        assert!(!client_allowed(previous, &hosts, &kept, false));
    }

    #[test]
    fn an_unresolved_name_is_retried_before_a_resolved_one() {
        let now = Instant::now();
        let unresolved = NameAllow {
            by_host: BTreeMap::new(),
            refreshed: now,
            retry_soon: true,
        };
        assert!(!allow_due(&unresolved));
        let retry = NameAllow {
            by_host: BTreeMap::new(),
            refreshed: now.checked_sub(ALLOW_RETRY).expect("clock"),
            retry_soon: true,
        };
        assert!(allow_due(&retry));
        let fresh = NameAllow {
            by_host: BTreeMap::new(),
            refreshed: now.checked_sub(ALLOW_RETRY).expect("clock"),
            retry_soon: false,
        };
        assert!(!allow_due(&fresh));
        let stale = NameAllow {
            by_host: BTreeMap::new(),
            refreshed: now.checked_sub(ALLOW_REFRESH).expect("clock"),
            retry_soon: false,
        };
        assert!(allow_due(&stale));
    }

    #[test]
    fn the_local_hostname_is_nonempty() {
        assert!(!own_hostname().is_empty());
    }

    #[test]
    fn a_fake_host_returns_narinfo_and_nar_to_the_substituter() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&calls);
        let store_hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let raw = b"nar-bytes".to_vec();
        let hash = NarHash::from_digest(Sha256::digest(&raw).into());
        let narinfo = format!(
            "StorePath: /nix/store/{store_hash}-package\n\
             URL: nar/{store_hash}.nar\n\
             Compression: xz\n\
             FileHash: sha256:{}\n\
             FileSize: 3\n\
             NarHash: sha256:{hash}\n\
             NarSize: {}\n\
             References:\n\
             Deriver: \n\
             CA:\n\
             Sig: cache.example:AAAA\n",
            "11111111111111111111111111111111",
            raw.len()
        )
        .into_bytes();
        let store = StoreHash::parse(store_hash).expect("store hash");
        let claims = NarInfoClaims::parse_external_logical_claims(&store, &narinfo)
            .expect("logical claims with an empty optional deriver");
        let valid_deriver = format!("{}-dependency.drv", store.as_str());
        let valid_deriver_info = String::from_utf8(narinfo.clone())
            .expect("narinfo utf-8")
            .replace("Deriver: \n", &format!("Deriver: {valid_deriver}\n"))
            .replace("CA:\n", "CA: fixed:sha256:0123456789abcdef\n");
        let normalized_with_deriver = normalize_mesh_narinfo(
            valid_deriver_info.as_bytes(),
            &claims,
            &nar_route_id(&store, claims.identity()),
        )
        .expect("normalize valid deriver");
        let normalized_with_optional_fields = String::from_utf8(normalized_with_deriver).unwrap();
        assert!(normalized_with_optional_fields.contains(&format!("Deriver: {valid_deriver}\n")));
        assert!(normalized_with_optional_fields.contains("CA: fixed:sha256:0123456789abcdef\n"));
        let no_space_signature = String::from_utf8(narinfo.clone())
            .expect("narinfo utf-8")
            .replace("Sig: cache.example:AAAA", "Sig:cache.example:AAAA");
        let normalized_signature = normalize_mesh_narinfo(
            no_space_signature.as_bytes(),
            &claims,
            &nar_route_id(&store, claims.identity()),
        )
        .expect("normalize signature field");
        assert!(
            String::from_utf8(normalized_signature)
                .expect("normalized narinfo")
                .contains("Sig: cache.example:AAAA\n")
        );
        let upstream_nar = raw.clone();
        let raw_nar_path = format!("/nar/{store_hash}.nar");
        let script = Arc::new(move |host: &MeshHost, path: &str| {
            recorded
                .lock()
                .expect("calls")
                .push((host.name().to_owned(), path.to_owned()));
            if path == "/nix-cache-info" {
                return Ok(ScriptReply::Body(MESH_LISTENER_CACHE_INFO.to_vec()));
            }
            if host.name() == "miss" {
                return Ok(ScriptReply::Miss);
            }
            if path.ends_with(".narinfo") {
                return Ok(ScriptReply::Body(narinfo.clone()));
            }
            if path == raw_nar_path && host.name() == "hit" {
                return Ok(ScriptReply::Body(upstream_nar.clone()));
            }
            Err(format!("unexpected {} {path}", host.name()))
        });
        let mut settings = settings_from_cli(
            &["miss=100.64.0.9".to_owned(), "hit=100.64.0.8".to_owned()],
            None,
            false,
            Duration::from_secs(2),
        )
        .expect("settings")
        .expect("on");
        settings.substituter = "127.0.0.1:0".parse().unwrap();
        let mesh = StoreMesh::start_scripted(settings, script).expect("mesh");
        let line = substituter_line(mesh.substituter_addr().expect("substituter"));
        assert!(line.starts_with("narjar: peer substituter http://127.0.0.1:"));
        assert!(!line.contains("trusted"));
        let info = http1(
            &mesh,
            "GET /nix-cache-info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(info.starts_with("HTTP/1.1 200"));
        assert!(info.contains("WantMassQuery: 0"));
        assert!(info.contains("Priority: 35"));
        let head_info = http1(
            &mesh,
            "HEAD /nix-cache-info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(head_info.starts_with("HTTP/1.1 200"));
        assert!(head_info.contains(&format!("content-length: {}", SUBSTITUTER_CACHE_INFO.len())));
        assert!(head_info.ends_with("\r\n\r\n"));
        let head_invalid_target = http1(
            &mesh,
            "HEAD /nix-cache-info?x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(head_invalid_target.starts_with("HTTP/1.1 400"));
        assert!(head_invalid_target.ends_with("\r\n\r\n"));
        let get_invalid_target = http1(
            &mesh,
            "GET /nix-cache-info?x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(get_invalid_target.starts_with("HTTP/1.1 400"));
        assert!(get_invalid_target.ends_with("mesh substituter path is invalid"));
        let head_info_route = http1(
            &mesh,
            &format!(
                "HEAD /{store_hash}.narinfo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(head_info_route.starts_with("HTTP/1.1 200"));
        assert!(head_info_route.ends_with("\r\n\r\n"));
        let expected_identity = NarIdentity::new(hash, (raw.len() as u64).into());
        let stable_route = nar_route_id(&StoreHash::parse(store_hash).unwrap(), expected_identity);
        let head_registered_nar = http1(
            &mesh,
            &format!(
                "HEAD /nar/{stable_route} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(head_registered_nar.starts_with("HTTP/1.1 200"));
        let body = http1(
            &mesh,
            &format!(
                "GET /{store_hash}.narinfo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(body.starts_with("HTTP/1.1 200"));
        assert!(body.contains("Sig: cache.example:AAAA"));
        assert!(body.contains("URL: nar/"));
        assert!(body.contains("Compression: none"));
        assert!(body.contains(&format!("FileHash: sha256:{hash}")));
        assert!(body.contains(&format!("FileSize: {}", raw.len())));
        assert!(body.contains("References: \n"));
        assert!(!body.contains("Deriver:"));
        assert!(!body.contains("CA:"));
        assert!(!body.contains(&format!("{store_hash}.nar")));
        let route = body
            .lines()
            .find_map(|line| line.strip_prefix("URL: nar/"))
            .expect("opaque URL")
            .to_owned();
        let route_path = format!("/nar/{route}");
        let head = http1(
            &mesh,
            &format!("HEAD {route_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        );
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.contains(&format!("content-length: {}", raw.len())));
        assert!(head.ends_with("\r\n\r\n"));
        let nar = http1(
            &mesh,
            &format!("GET {route_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        );
        assert!(nar.starts_with("HTTP/1.1 200"));
        assert!(nar.contains("content-length: 9"));
        assert!(nar.ends_with("nar-bytes"));
        let post = http1(
            &mesh,
            &format!("POST {route_path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"),
        );
        assert!(post.starts_with("HTTP/1.1 405"));
        assert!(post.contains("allow: GET, HEAD"));
        let log = http1(
            &mesh,
            "GET /log/abc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(log.starts_with("HTTP/1.1 404"));
        let seen = calls.lock().expect("calls");
        assert!(
            seen.iter()
                .any(|(name, path)| name == "hit" && path == &format!("/nar/{store_hash}.nar"))
        );
        assert!(
            !seen
                .iter()
                .any(|(name, path)| name == "miss" && path.starts_with("/nar/"))
        );
        drop(mesh);
    }

    fn http1(mesh: &StoreMesh, request: &str) -> String {
        let mut stream =
            std::net::TcpStream::connect(mesh.substituter_addr().expect("substituter"))
                .expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        std::io::Write::write_all(&mut stream, request.as_bytes()).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        String::from_utf8(response).expect("utf-8")
    }

    #[test]
    fn a_configured_peer_fetches_a_shareable_path() {
        let (root, index, hash, narinfo) = offered_hello();
        let bad = StoreHash::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        index.insert_offered_for_test(
            bad,
            b"URL: https://cache.example/nar/abc.nar\nSig: cache.example:AAAA\n".to_vec(),
        );
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .thread_name("narjar-mesh-test")
            .build()
            .unwrap();
        runtime.block_on(exchange_share(
            &index,
            &hash,
            &narinfo,
            Duration::from_secs(3),
        ));
        drop(root);
    }

    #[test]
    fn a_wide_narinfo_arrives_and_a_compressed_one_is_a_miss() {
        let (root, index, _hash, _narinfo) = offered_hello();
        let wide_hash = StoreHash::parse("cccccccccccccccccccccccccccccccc").unwrap();
        let mut wide = b"URL: nar/wide.nar\nCompression: none\n".to_vec();
        wide.resize(wide.len() + 70_000, b'x');
        wide.push(b'\n');
        assert!(wide.len() > 65_535);
        index.insert_offered_for_test(wide_hash, wide.clone());
        let compressed = StoreHash::parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        index.insert_offered_for_test(
            compressed,
            b"URL: nar/abc.nar.xz\nCompression: xz\n".to_vec(),
        );
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .thread_name("narjar-mesh-test")
            .build()
            .unwrap();
        let stall = Duration::from_secs(3);
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shared = Arc::clone(&index);
            let (_shutdown, rx) = watch::channel(false);
            tokio::spawn(async move {
                for _ in 0..2 {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let shared = Arc::clone(&shared);
                    let rx = rx.clone();
                    tokio::spawn(async move {
                        serve_connection(stream, Some(shared), stall, rx).await;
                    });
                }
            });
            let (status, body) = read_exchange(
                TcpStream::connect(addr).await.unwrap(),
                &format!("/{}.narinfo", wide_hash.as_str()),
                stall,
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(body, wide);
            let (status, body) = read_exchange(
                TcpStream::connect(addr).await.unwrap(),
                &format!("/{}.narinfo", compressed.as_str()),
                stall,
            )
            .await;
            assert_eq!(status, 404);
            assert!(body.is_empty());
        });
        drop(root);
    }

    #[test]
    fn a_small_receive_window_still_returns_the_narinfo() {
        let (root, index, _hash, _narinfo) = offered_hello();
        let wide_hash = StoreHash::parse("cccccccccccccccccccccccccccccccc").unwrap();
        let mut wide = b"URL: nar/wide.nar\nCompression: none\n".to_vec();
        wide.resize(wide.len() + 70_000, b'x');
        wide.push(b'\n');
        assert!(wide.len() > 65_535);
        index.insert_offered_for_test(wide_hash, wide.clone());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .thread_name("narjar-mesh-test")
            .build()
            .unwrap();
        let stall = Duration::from_secs(3);
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shared = Arc::clone(&index);
            let (_shutdown, rx) = watch::channel(false);
            tokio::spawn(async move {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                serve_connection(stream, Some(shared), stall, rx).await;
            });
            let (status, body) = read_exchange_window(
                TcpStream::connect(addr).await.unwrap(),
                &format!("/{}.narinfo", wide_hash.as_str()),
                stall,
                1024,
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(body, wide);
        });
        drop(root);
    }

    async fn exchange_share(
        index: &Arc<ShareIndex>,
        hash: &StoreHash,
        narinfo: &[u8],
        stall: Duration,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::clone(index);
        let (shutdown, rx) = watch::channel(false);
        tokio::spawn(async move {
            for _ in 0..6 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let shared = Arc::clone(&shared);
                let rx = rx.clone();
                tokio::spawn(async move {
                    serve_connection(stream, Some(shared), stall, rx).await;
                });
            }
        });
        let (status, info) = read_exchange(
            TcpStream::connect(addr).await.unwrap(),
            "/nix-cache-info",
            stall,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(info, MESH_LISTENER_CACHE_INFO);
        let (status, info) = read_exchange(
            TcpStream::connect(addr).await.unwrap(),
            &format!("/{}.narinfo", hash.as_str()),
            stall,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(info, narinfo);
        let text = String::from_utf8(info).unwrap();
        assert!(text.contains("URL: nar/"));
        assert!(!text.contains('?'));
        assert!(text.contains("Sig: cache.example:AAAA"));
        let url = text
            .lines()
            .find_map(|line| line.strip_prefix("URL:"))
            .unwrap()
            .trim();
        let (status, nar) = read_exchange(
            TcpStream::connect(addr).await.unwrap(),
            &format!("/{url}"),
            stall,
        )
        .await;
        assert_eq!(status, 200);
        let mut direct = Vec::new();
        index.write_nar(hash, &mut direct).unwrap();
        assert_eq!(nar, direct);
        let (status, _) = read_exchange(
            TcpStream::connect(addr).await.unwrap(),
            "/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.narinfo",
            stall,
        )
        .await;
        assert_eq!(status, 404);
        let (status, _) = read_exchange(
            TcpStream::connect(addr).await.unwrap(),
            "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
            stall,
        )
        .await;
        assert_eq!(status, 404);
        let (status, _) =
            read_exchange(TcpStream::connect(addr).await.unwrap(), "/log/abc", stall).await;
        assert_eq!(status, 404);
        drop(shutdown);
    }

    async fn read_exchange(stream: TcpStream, path: &str, stall: Duration) -> (u16, Vec<u8>) {
        let deadline = tokio::time::Instant::now() + stall;
        let mut opened = http2_exchange(stream, path, deadline)
            .await
            .expect("exchange");
        let body = read_limited(&mut opened, 1024 * 1024, deadline)
            .await
            .expect("body");
        (opened.status, body)
    }

    async fn read_exchange_window(
        stream: TcpStream,
        path: &str,
        stall: Duration,
        window: u32,
    ) -> (u16, Vec<u8>) {
        let deadline = tokio::time::Instant::now() + stall;
        let (client, connection) = h2::client::Builder::new()
            .initial_window_size(window)
            .initial_connection_window_size(window)
            .handshake::<_, bytes::Bytes>(stream)
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.expect("ready");
        let request = http::Request::builder()
            .method(http::Method::GET)
            .version(http::Version::HTTP_2)
            .uri(mesh_uri(path).expect("uri"))
            .body(())
            .expect("request");
        let (response, _send) = client.send_request(request, true).expect("send");
        let response = response.await.expect("response");
        let (parts, mut body) = response.into_parts();
        let flow = body.flow_control().clone();
        let mut opened = H2Response {
            status: parts.status.as_u16(),
            content_length: None,
            body,
            flow,
            _active: None,
        };
        let body = read_limited(&mut opened, 1024 * 1024, deadline)
            .await
            .expect("body");
        (opened.status, body)
    }

    fn offered_hello() -> (tempfile::TempDir, Arc<ShareIndex>, StoreHash, Vec<u8>) {
        let root = tempfile::tempdir().unwrap();
        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let basename = format!("{hash}-package");
        std::fs::write(root.path().join(&basename), b"hello").unwrap();
        let (digest, nar_size) = crate::push::hash_store_nar(&root.path().join(&basename)).unwrap();
        let identity = narjar::object::NarIdentity::new(
            narjar::object::NarHash::from_digest(digest),
            narjar::object::NarSize::new(nar_size),
        );
        let metadata = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{basename}"),
            None,
            None,
            identity,
            Vec::new(),
            vec!["cache.example:AAAA".to_owned()],
        )
        .unwrap();
        let narinfo = metadata
            .serialize(narjar::object::NarRepresentation::Raw(identity))
            .unwrap();
        let index = Arc::new(ShareIndex::new(crate::peer_share::PeerShareSettings {
            store_root: root.path().to_path_buf(),
            upstream: "https://cache.nixos.org".parse().unwrap(),
            publish_all: false,
            signing_key: None,
            state_dir: None,
            refresh_interval: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(1),
        }));
        let parsed = StoreHash::parse(hash).unwrap();
        index.insert_offered_for_test(parsed, narinfo.clone());
        (root, index, parsed, narinfo)
    }

    #[test]
    fn a_client_outside_the_host_map_is_refused() {
        let mut settings = settings_from_cli(
            &["other=100.64.0.2".to_owned()],
            Some("127.0.0.1:0"),
            false,
            Duration::from_secs(2),
        )
        .unwrap()
        .unwrap();
        settings.substituter = "127.0.0.1:0".parse().unwrap();
        let mesh = StoreMesh::start(&settings, None).expect("mesh");
        let addr = mesh.listen_addr().expect("listen");
        let mut client = std::net::TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0_u8; 8];
        let read = client.read(&mut buf).expect("eof");
        assert_eq!(read, 0);
        drop(mesh);
    }

    #[test]
    fn mesh_listener_coalesces_small_nar_writes_without_too_many_data_frames() {
        let root = tempfile::tempdir().unwrap();
        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let basename = format!("{hash}-small-files");
        let dir = root.path().join(&basename);
        std::fs::create_dir(&dir).unwrap();
        for index in 0..600 {
            std::fs::write(dir.join(format!("file-{index:04}")), b"hello").unwrap();
        }
        let (digest, nar_size) = crate::push::hash_store_nar(&dir).unwrap();
        let identity = narjar::object::NarIdentity::new(
            narjar::object::NarHash::from_digest(digest),
            narjar::object::NarSize::new(nar_size),
        );
        let metadata = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{basename}"),
            None,
            None,
            identity,
            Vec::new(),
            vec!["cache.example:AAAA".to_owned()],
        )
        .unwrap();
        let narinfo = metadata
            .serialize(narjar::object::NarRepresentation::Raw(identity))
            .unwrap();
        let index = Arc::new(ShareIndex::new(crate::peer_share::PeerShareSettings {
            store_root: root.path().to_path_buf(),
            upstream: "https://cache.nixos.org".parse().unwrap(),
            publish_all: false,
            signing_key: None,
            state_dir: None,
            refresh_interval: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(1),
        }));
        let parsed = StoreHash::parse(hash).unwrap();
        index.insert_offered_for_test(parsed, narinfo.clone());
        let text = std::str::from_utf8(&narinfo).unwrap();
        let url = text
            .lines()
            .find_map(|line| line.strip_prefix("URL:"))
            .unwrap()
            .trim()
            .to_owned();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let stall = Duration::from_secs(2);
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shared = Arc::clone(&index);
            let (_shutdown, rx) = watch::channel(false);
            tokio::spawn(async move {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                serve_connection(stream, Some(shared), stall, rx).await;
            });
            let deadline = tokio::time::Instant::now() + stall;
            let mut opened = http2_exchange(
                TcpStream::connect(addr).await.unwrap(),
                &format!("/{url}"),
                deadline,
            )
            .await
            .expect("exchange");
            assert_eq!(opened.status, 200);
            tokio::time::sleep(Duration::from_millis(50)).await;
            let nar = read_limited(&mut opened, 1024 * 1024, deadline)
                .await
                .expect("body");
            let mut direct = Vec::new();
            index.write_nar(&parsed, &mut direct).unwrap();
            assert_eq!(nar, direct);
        });
        drop(root);
    }

    #[test]
    fn mesh_listener_resolves_unindexed_store_path_on_demand_and_streams_nar() {
        let root = tempfile::tempdir().unwrap();
        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let basename = format!("{hash}-package");
        std::fs::write(root.path().join(&basename), b"hello").unwrap();
        let (digest, nar_size) = crate::push::hash_store_nar(&root.path().join(&basename)).unwrap();
        let identity = narjar::object::NarIdentity::new(
            narjar::object::NarHash::from_digest(digest),
            narjar::object::NarSize::new(nar_size),
        );
        let narinfo = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{basename}"),
            None,
            None,
            identity,
            Vec::new(),
            vec!["cache.example:AAAA".to_owned()],
        )
        .unwrap()
        .serialize(narjar::object::NarRepresentation::Raw(identity))
        .unwrap();
        let response_body = narinfo.clone();
        let upstream_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_server = std::thread::spawn(move || {
            let (mut stream, _) = upstream_listener.accept().unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&response_body).unwrap();
        });

        let index = Arc::new(ShareIndex::new(crate::peer_share::PeerShareSettings {
            store_root: root.path().to_path_buf(),
            upstream: format!("http://{upstream_addr}").parse().unwrap(),
            publish_all: false,
            signing_key: None,
            state_dir: None,
            refresh_interval: Duration::from_secs(3600),
            request_timeout: Duration::from_secs(5),
        }));
        let parsed = StoreHash::parse(hash).unwrap();
        assert!(index.narinfo(&parsed).is_none());

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let stall = Duration::from_secs(5);
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let shared = Arc::clone(&index);
            let (_shutdown, rx) = watch::channel(false);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let conn_index = Arc::clone(&shared);
                    let conn_rx = rx.clone();
                    tokio::spawn(serve_connection(stream, Some(conn_index), stall, conn_rx));
                }
            });
            let (status, got_narinfo) = read_exchange(
                TcpStream::connect(addr).await.unwrap(),
                &format!("/{hash}.narinfo"),
                stall,
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(got_narinfo, narinfo);

            let text = std::str::from_utf8(&got_narinfo).unwrap();
            let url = text
                .lines()
                .find_map(|line| line.strip_prefix("URL:"))
                .unwrap()
                .trim();
            let (nar_status, got_nar) = read_exchange(
                TcpStream::connect(addr).await.unwrap(),
                &format!("/{url}"),
                stall,
            )
            .await;
            assert_eq!(nar_status, 200);
            let mut direct = Vec::new();
            index.write_nar(&parsed, &mut direct).unwrap();
            assert_eq!(got_nar, direct);
        });
        upstream_server.join().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lookup_prefers_usable_mesh_peers_over_unverified_peers() {
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let nar_bytes = b"usable peer bytes";
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(nar_bytes).into()),
            NarSize::new(nar_bytes.len() as u64),
        );
        let narinfo = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-package", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let narinfo_path = format!("/{}.narinfo", store.as_str());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let script_calls = Arc::clone(&calls);
        let script_narinfo = narinfo.clone();
        let script: HostScript = Arc::new(move |host, path| {
            locked(&script_calls).push((host.name().to_owned(), path.to_owned()));
            if host.name() == "healthy" && path == narinfo_path {
                Ok(ScriptReply::Body(script_narinfo.clone()))
            } else {
                Ok(ScriptReply::Pending)
            }
        });
        let state = scripted_state(
            vec![host("aaa-offline=100.64.0.2"), host("healthy=100.64.0.3")],
            FetchMode::Script(script),
            Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            1024,
        );
        locked(&state.usable).insert("healthy".to_owned());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let query_path = format!("/{}.narinfo", store.as_str());

        let result = lookup_peer_narinfo(&state, &store, &query_path, None, deadline).await;

        assert!(result.is_some());
        assert_eq!(*locked(&calls), vec![("healthy".to_owned(), query_path)]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_unverified_mesh_peer_backs_off_under_share_budget_and_coalesces_probes() {
        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let query_path = format!("/{}.narinfo", store.as_str());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let script_calls = Arc::clone(&calls);
        let script: HostScript = Arc::new(move |host, path| {
            locked(&script_calls).push((host.name().to_owned(), path.to_owned()));
            if host.name() == "stalled" {
                Ok(ScriptReply::Pending)
            } else if path == "/nix-cache-info" {
                Ok(ScriptReply::Body(b"StoreDir: /nix/store\n".to_vec()))
            } else {
                Ok(ScriptReply::Miss)
            }
        });
        let mut state = scripted_state(
            vec![host("stalled=100.64.0.2"), host("healthy=100.64.0.3")],
            FetchMode::Script(script),
            Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            1024,
        );
        state.stall = Duration::from_secs(6);
        state.connect_timeout = Duration::from_millis(50);
        let state = Arc::new(state);
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);

        let first = {
            let state = Arc::clone(&state);
            let query_path = query_path.clone();
            tokio::spawn(async move {
                lookup_peer_narinfo(&state, &store, &query_path, None, deadline).await
            })
        };
        let second = {
            let state = Arc::clone(&state);
            let query_path = query_path.clone();
            tokio::spawn(async move {
                lookup_peer_narinfo(&state, &store, &query_path, None, deadline).await
            })
        };
        let (first_result, second_result) = tokio::join!(first, second);
        assert!(first_result.unwrap().is_none());
        assert!(second_result.unwrap().is_none());
        assert!(started.elapsed() < Duration::from_secs(1));

        let stalled_probes = locked(&calls)
            .iter()
            .filter(|(host, path)| host == "stalled" && path == "/nix-cache-info")
            .count();
        assert_eq!(stalled_probes, 1);
        assert!(locked(&state.peer_backoff).contains_key("stalled"));
        assert!(locked(&state.probing).is_empty());
        assert!(locked(&state.usable).contains("healthy"));
    }

    #[test]
    fn bounded_connect_timeout_classifies_capped_dial_and_mdns_connect_timeouts_as_peer_failures() {
        assert_eq!(
            bounded_connect_timeout(Duration::from_secs(15), PEER_CONNECT_TIMEOUT),
            (PEER_CONNECT_TIMEOUT, true)
        );
        assert_eq!(
            bounded_connect_timeout(Duration::from_secs(1), PEER_CONNECT_TIMEOUT),
            (Duration::from_secs(1), false)
        );
        std::assert_matches!(
            mesh_dial_error_with_cap(io::Error::from(io::ErrorKind::TimedOut), "peer", true),
            MeshFetchError::Peer(_)
        );
        std::assert_matches!(
            mesh_dial_error_with_cap(io::Error::from(io::ErrorKind::TimedOut), "peer", false),
            MeshFetchError::Deadline
        );
        assert!(matches!(
            mdns_ureq_error_with_cap(UreqError::Timeout(ureq::Timeout::Connect), true),
            MdnsFetchError::Peer
        ));
        assert!(matches!(
            mdns_ureq_error_with_cap(UreqError::Timeout(ureq::Timeout::Connect), false),
            MdnsFetchError::Deadline
        ));
        assert!(matches!(
            mdns_ureq_error_with_cap(UreqError::Timeout(ureq::Timeout::Global), true),
            MdnsFetchError::Deadline
        ));
        assert!(!should_back_off_mesh_attempt(
            &MeshFetchError::ProbeInProgress,
            false
        ));
        assert!(!should_back_off_mesh_attempt(
            &MeshFetchError::BackedOff,
            false
        ));
    }

    #[tokio::test]
    async fn http2_pool_reuses_one_connection_and_reconnects_after_peer_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (close_tx, close_rx) = watch::channel(false);
        let server_accepts = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_index = server_accepts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut conn_close = close_rx.clone();
                tokio::spawn(async move {
                    let Ok(mut connection) = h2::server::handshake(stream).await else {
                        return;
                    };
                    loop {
                        tokio::select! {
                            changed = conn_close.changed(), if conn_index == 0 => {
                                if changed.is_err() || *conn_close.borrow() {
                                    break;
                                }
                            }
                            accepted = connection.accept() => {
                                let Some(Ok((_req, mut respond))) = accepted else {
                                    break;
                                };
                                let _ = send_bytes(
                                    &mut respond,
                                    http::StatusCode::OK,
                                    "text/x-nix-cache-info",
                                    MESH_LISTENER_CACHE_INFO,
                                    Duration::from_secs(2),
                                )
                                .await;
                            }
                        }
                    }
                });
            }
        });

        let pool = Arc::new(Mutex::new(Http2Pool::default()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        for _ in 0..4 {
            let mut resp =
                http2_open_with(&pool, "peer-a", "/nix-cache-info", deadline, || async {
                    TcpStream::connect(addr)
                        .await
                        .map_err(|error| MeshFetchError::Peer(error.to_string()))
                })
                .await
                .expect("pooled response");
            assert_eq!(resp.status, 200);
            let body = read_limited(&mut resp, 4096, deadline).await.expect("body");
            assert_eq!(body, MESH_LISTENER_CACHE_INFO);
        }
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Concurrent requests multiplex over the same pooled connection.
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let pool = Arc::clone(&pool);
            tasks.push(tokio::spawn(async move {
                let mut resp =
                    http2_open_with(&pool, "peer-a", "/nix-cache-info", deadline, || async {
                        TcpStream::connect(addr)
                            .await
                            .map_err(|error| MeshFetchError::Peer(error.to_string()))
                    })
                    .await
                    .expect("multiplexed response");
                assert_eq!(resp.status, 200);
                read_limited(&mut resp, 4096, deadline).await.expect("body")
            }));
        }
        for task in tasks {
            assert_eq!(task.await.expect("join"), MESH_LISTENER_CACHE_INFO);
        }
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Closing the first peer connection evicts it and the next request reconnects cleanly.
        let _ = close_tx.send(true);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut resp = http2_open_with(&pool, "peer-a", "/nix-cache-info", deadline, || async {
            TcpStream::connect(addr)
                .await
                .map_err(|error| MeshFetchError::Peer(error.to_string()))
        })
        .await
        .expect("reconnected response");
        assert_eq!(resp.status, 200);
        let body = read_limited(&mut resp, 4096, deadline).await.expect("body");
        assert_eq!(body, MESH_LISTENER_CACHE_INFO);
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn http2_pool_expands_for_concurrent_nar_requests_and_tracks_active_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = watch::channel(false);
        let server_accepts = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                server_accepts.fetch_add(1, Ordering::SeqCst);
                let conn_release = release_rx.clone();
                tokio::spawn(async move {
                    let Ok(mut connection) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        let hold = request.uri().path().starts_with("/nar/hold-");
                        let mut wait_release = conn_release.clone();
                        tokio::spawn(async move {
                            if !hold {
                                let _ = send_bytes(
                                    &mut respond,
                                    http::StatusCode::OK,
                                    "application/x-nix-nar",
                                    b"ok",
                                    Duration::from_secs(2),
                                )
                                .await;
                                return;
                            }
                            let response = http::Response::builder()
                                .status(http::StatusCode::OK)
                                .header(http::header::CONTENT_TYPE, "application/x-nix-nar")
                                .body(())
                                .expect("response");
                            let Ok(mut send_stream) = respond.send_response(response, false) else {
                                return;
                            };
                            while !*wait_release.borrow() {
                                if wait_release.changed().await.is_err() {
                                    return;
                                }
                            }
                            let _ = send_stream.send_data(Bytes::from_static(b"done"), true);
                        });
                    }
                });
            }
        });

        let pool = Arc::new(Mutex::new(Http2Pool::default()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let active_counts = |pool: &Arc<Mutex<Http2Pool>>, host: &str| -> Vec<usize> {
            let mut counts: Vec<usize> = locked(pool)
                .hosts
                .get(host)
                .map(|entry| {
                    entry
                        .conns
                        .iter()
                        .map(|conn| conn.active.load(Ordering::Acquire))
                        .collect()
                })
                .unwrap_or_default();
            counts.sort_unstable();
            counts
        };

        // Sequential NAR requests reuse a single connection and return active count to 0.
        for path in ["/nar/seq-1", "/nar/seq-2"] {
            let mut resp = http2_open_with(&pool, "peer-nar", path, deadline, || async {
                TcpStream::connect(addr)
                    .await
                    .map_err(|error| MeshFetchError::Peer(error.to_string()))
            })
            .await
            .expect("sequential nar response");
            assert_eq!(resp.status, 200);
            assert_eq!(active_counts(&pool, "peer-nar"), vec![1]);
            let body = read_limited(&mut resp, 4096, deadline).await.expect("body");
            assert_eq!(body, b"ok");
            drop(resp);
            assert_eq!(active_counts(&pool, "peer-nar"), vec![0]);
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // Overlapping NAR requests open a second connection up to MAX_H2_CONNS_PER_HOST
        // and balance across both connections by fewest active streams.
        let resp1 = http2_open_with(&pool, "peer-nar", "/nar/hold-1", deadline, || async {
            TcpStream::connect(addr)
                .await
                .map_err(|error| MeshFetchError::Peer(error.to_string()))
        })
        .await
        .expect("hold-1");
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(active_counts(&pool, "peer-nar"), vec![1]);

        let resp2 = http2_open_with(&pool, "peer-nar", "/nar/hold-2", deadline, || async {
            TcpStream::connect(addr)
                .await
                .map_err(|error| MeshFetchError::Peer(error.to_string()))
        })
        .await
        .expect("hold-2");
        assert_eq!(accepts.load(Ordering::SeqCst), MAX_H2_CONNS_PER_HOST);
        assert_eq!(active_counts(&pool, "peer-nar"), vec![1, 1]);

        let resp3 = http2_open_with(&pool, "peer-nar", "/nar/hold-3", deadline, || async {
            TcpStream::connect(addr)
                .await
                .map_err(|error| MeshFetchError::Peer(error.to_string()))
        })
        .await
        .expect("hold-3");
        let resp4 = http2_open_with(&pool, "peer-nar", "/nar/hold-4", deadline, || async {
            TcpStream::connect(addr)
                .await
                .map_err(|error| MeshFetchError::Peer(error.to_string()))
        })
        .await
        .expect("hold-4");
        assert_eq!(accepts.load(Ordering::SeqCst), MAX_H2_CONNS_PER_HOST);
        assert_eq!(active_counts(&pool, "peer-nar"), vec![2, 2]);

        // Dropping responses decrements active counts immediately without leaking.
        drop(resp3);
        drop(resp1);
        let mid = active_counts(&pool, "peer-nar");
        assert_eq!(mid.len(), MAX_H2_CONNS_PER_HOST);
        assert_eq!(mid.iter().sum::<usize>(), 2);
        drop(resp2);
        drop(resp4);
        assert_eq!(active_counts(&pool, "peer-nar"), vec![0, 0]);

        // Failed connect cleans up reservation without leaving an empty host entry behind.
        let err = http2_open_with(&pool, "peer-err", "/nar/fail", deadline, || async {
            Err(MeshFetchError::Peer("connect failed".to_owned()))
        })
        .await;
        assert!(err.is_err());
        assert!(!locked(&pool).hosts.contains_key("peer-err"));

        let _ = release_tx.send(true);
        server.abort();
    }

    async fn read_http1_response(stream: &mut TcpStream) -> (u16, String, Vec<u8>) {
        let mut raw = Vec::new();
        let mut buf = [0_u8; 4096];
        let header_end = loop {
            if let Some(pos) = raw.array_windows::<4>().position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut buf).await.expect("read header");
            assert!(n > 0, "unexpected EOF before headers");
            raw.extend_from_slice(&buf[..n]);
        };
        let header_text = String::from_utf8(raw[..header_end].to_vec()).expect("utf8 headers");
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().expect("status line");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse::<u16>()
            .expect("status u16");
        let mut content_length = 0usize;
        let mut connection = String::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().expect("content-length");
                } else if k.eq_ignore_ascii_case("connection") {
                    connection = v.trim().to_ascii_lowercase();
                }
            }
        }
        let mut body = raw[header_end..].to_vec();
        while body.len() < content_length {
            let need = (content_length - body.len()).min(buf.len());
            let n = stream.read(&mut buf[..need]).await.expect("read body");
            assert!(n > 0, "unexpected EOF before body end");
            body.extend_from_slice(&buf[..n]);
        }
        (status, connection, body)
    }

    #[tokio::test]
    async fn substituter_reuses_loopback_connection_across_cache_info_narinfo_and_nar() {
        let store = StoreHash::parse("11111111111111111111111111111111").unwrap();
        let nar = b"kept-alive-nar-payload".to_vec();
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&nar).into()),
            NarSize::new(nar.len() as u64),
        );
        let narinfo = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-hello", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .expect("narinfo metadata")
        .serialize(NarRepresentation::Raw(identity))
        .expect("narinfo");
        let nar_path = format!("/nar/{}.nar", identity.hash());
        let info_path = format!("/{}.narinfo", store.as_str());
        let expected_nar = nar.clone();
        let expected_info = narinfo.clone();
        let peer = host("peer=192.168.1.9:9722");
        let state = Arc::new(scripted_state(
            vec![peer],
            FetchMode::Script(Arc::new(move |_host, path| {
                if path == "/nix-cache-info" {
                    Ok(ScriptReply::Body(MESH_LISTENER_CACHE_INFO.to_vec()))
                } else if path == info_path {
                    Ok(ScriptReply::Body(expected_info.clone()))
                } else if path == nar_path {
                    Ok(ScriptReply::Body(expected_nar.clone()))
                } else {
                    Ok(ScriptReply::Miss)
                }
            })),
            Arc::new(Semaphore::new(4)),
            1024 * 1024,
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(serve_substituter(listener, Arc::clone(&state), shutdown_rx));

        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(b"GET /nix-cache-info HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write 1");
        let (status, conn, body) = read_http1_response(&mut client).await;
        assert_eq!(status, 200);
        assert_eq!(conn, "keep-alive");
        assert_eq!(body, SUBSTITUTER_CACHE_INFO);

        let missing_req =
            "GET /22222222222222222222222222222222.narinfo HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        client
            .write_all(missing_req.as_bytes())
            .await
            .expect("write 2");
        let (status, conn, body) = read_http1_response(&mut client).await;
        assert_eq!(status, 404);
        assert_eq!(conn, "keep-alive");
        assert!(body.is_empty());

        let hit_req = format!(
            "GET /{}.narinfo HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            store.as_str()
        );
        client.write_all(hit_req.as_bytes()).await.expect("write 3");
        let (status, conn, body) = read_http1_response(&mut client).await;
        assert_eq!(status, 200);
        assert_eq!(conn, "keep-alive");
        let text = String::from_utf8(body).expect("utf8 narinfo");
        let nar_url = text
            .lines()
            .find_map(|line| line.strip_prefix("URL: "))
            .expect("URL line");

        let nar_req =
            format!("GET /{nar_url} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        client.write_all(nar_req.as_bytes()).await.expect("write 4");
        let (status, conn, body) = read_http1_response(&mut client).await;
        assert_eq!(status, 200);
        assert_eq!(conn, "close");
        assert_eq!(body, nar);

        let mut eof = [0_u8; 1];
        assert_eq!(client.read(&mut eof).await.expect("eof"), 0);
        let _ = shutdown_tx.send(true);
        let _ = server.await;
    }

    #[tokio::test]
    async fn parallel_peer_lookup_returns_faster_peer_without_waiting_on_slow_peer() {
        let store = StoreHash::parse("33333333333333333333333333333333").unwrap();
        let nar = b"fast-peer-nar".to_vec();
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&nar).into()),
            NarSize::new(nar.len() as u64),
        );
        let narinfo = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-fast", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .expect("narinfo metadata")
        .serialize(NarRepresentation::Raw(identity))
        .expect("narinfo");
        let slow = host("slow=192.168.1.9");
        let fast = host("fast=192.168.1.10");
        let state = scripted_state(
            vec![slow.clone(), fast.clone()],
            FetchMode::Script(Arc::new(move |host, path| {
                if host.name() == "slow" {
                    Ok(ScriptReply::Pending)
                } else if path.ends_with(".narinfo") {
                    Ok(ScriptReply::Body(narinfo.clone()))
                } else {
                    Ok(ScriptReply::Miss)
                }
            })),
            Arc::new(Semaphore::new(4)),
            1024 * 1024,
        );
        locked(&state.usable).insert(slow.name().to_owned());
        locked(&state.usable).insert(fast.name().to_owned());

        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let query = format!("/{}.narinfo", store.as_str());
        let hit = lookup_peer_narinfo(&state, &store, &query, None, deadline).await;
        assert!(hit.is_some());
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn corrupt_small_mesh_nar_retries_before_headers_without_mixing_bytes() {
        use crate::cache::narinfo::NarInfoMetadata;

        let store = StoreHash::parse("0123456789abcdfghijklmnpqrsvwxyz").unwrap();
        let healthy = b"healthy alternate mesh NAR".to_vec();
        let corrupt = vec![0; healthy.len()];
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&healthy).into()),
            NarSize::new(healthy.len() as u64),
        );
        let narinfo = NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-failover", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .serialize(NarRepresentation::Raw(identity))
        .unwrap();
        let state = scripted_state(
            vec![host("bad=127.0.0.1:9722"), host("healthy=127.0.0.1:9723")],
            FetchMode::Http,
            Arc::new(Semaphore::new(4)),
            1024 * 1024,
        );
        locked(&state.usable).extend(["bad".to_owned(), "healthy".to_owned()]);

        for (name, body, delay) in [
            ("bad", corrupt, Duration::ZERO),
            ("healthy", healthy.clone(), Duration::from_millis(100)),
        ] {
            let (client_stream, server_stream) = loopback_stream_pair().await;
            let (sender, driver) = h2::client::handshake(client_stream).await.unwrap();
            tokio::spawn(driver);
            locked(&state.http2_pool).insert(name.to_owned(), sender);
            let narinfo = narinfo.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(server_stream).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let path = request.uri().path();
                    if path.ends_with(".narinfo") {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let _ = send_bytes(
                            &mut respond,
                            http::StatusCode::OK,
                            "text/x-nix-narinfo",
                            &narinfo,
                            Duration::from_secs(2),
                        )
                        .await;
                    } else {
                        let _ = send_bytes(
                            &mut respond,
                            http::StatusCode::OK,
                            "application/x-nix-nar",
                            &body,
                            Duration::from_secs(2),
                        )
                        .await;
                    }
                }
            });
        }

        let path = format!("/nar/{}", nar_route_id(&store, identity));
        let (mut client, mut server) = loopback_stream_pair().await;
        substituter_nar(&mut server, &state, &path, true)
            .await
            .expect("serve failover route");
        drop(server);
        let (status, _, received) = read_http1_response(&mut client).await;
        assert_eq!(status, 200);
        assert_eq!(received, healthy);
    }

    #[tokio::test]
    async fn burst_peer_lookups_exceeding_default_nix_connections_do_not_drop_early() {
        const { assert!(MAX_PEER_FETCHES >= 64) };
        let store = StoreHash::parse("44444444444444444444444444444444").unwrap();
        let nar = b"burst-nar".to_vec();
        let identity = NarIdentity::new(
            NarHash::from_digest(Sha256::digest(&nar).into()),
            NarSize::new(nar.len() as u64),
        );
        let narinfo = crate::cache::narinfo::NarInfoMetadata::from_store_metadata(
            format!("/nix/store/{}-burst", store.as_str()),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .expect("narinfo metadata")
        .serialize(NarRepresentation::Raw(identity))
        .expect("narinfo");
        let peer = host("peer=192.168.1.9");
        let mut state = scripted_state(
            vec![peer.clone()],
            FetchMode::Script(Arc::new(move |_host, path| {
                if path == "/nix-cache-info" {
                    Ok(ScriptReply::Body(MESH_LISTENER_CACHE_INFO.to_vec()))
                } else if path.ends_with(".narinfo") {
                    Ok(ScriptReply::Body(narinfo.clone()))
                } else {
                    Ok(ScriptReply::Miss)
                }
            })),
            Arc::new(Semaphore::new(MAX_BLOCKING_PEER_IO)),
            1024 * 1024,
        );
        state.substituter_connections = Arc::new(Semaphore::new(MAX_SUBSTITUTER_CONNECTIONS));
        state.peer_fetches = Arc::new(Semaphore::new(MAX_PEER_FETCHES));
        locked(&state.usable).insert(peer.name().to_owned());
        let state = Arc::new(state);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(serve_substituter(listener, Arc::clone(&state), shutdown_rx));

        let req = format!(
            "GET /{}.narinfo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            store.as_str()
        );
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let req = req.clone();
            tasks.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(addr).await.expect("connect");
                stream.write_all(req.as_bytes()).await.expect("write");
                let (status, _, _) = read_http1_response(&mut stream).await;
                status
            }));
        }
        for task in tasks {
            assert_eq!(task.await.expect("join"), 200);
        }
        let _ = shutdown_tx.send(true);
        let _ = server.await;
    }

    #[test]
    fn chan_writer_coalesces_tiny_writes_and_flushes_tail() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let collector = thread::spawn(move || {
            let mut frames = Vec::new();
            while let Some(frame) = rx.blocking_recv() {
                frames.push(frame);
            }
            frames
        });

        let payload_len = NAR_CHUNK * 3 + 521;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let mut writer = ChanWriter::new(tx);
        assert_eq!(writer.write(b"").expect("empty write"), 0);
        for piece in payload.chunks(137) {
            assert_eq!(writer.write(piece).expect("write fragment"), piece.len());
        }
        writer.flush().expect("flush tail");

        // Exercise mid-slab flush followed by additional tiny writes.
        let tail_len = NAR_CHUNK + 99;
        let tail_payload: Vec<u8> = (0..tail_len).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
        for piece in tail_payload.chunks(113) {
            assert_eq!(
                writer.write(piece).expect("write second fragment"),
                piece.len()
            );
        }
        writer.flush().expect("flush second tail");
        drop(writer);

        let frames = collector.join().expect("collector");
        let lengths: Vec<usize> = frames.iter().map(Bytes::len).collect();
        assert_eq!(
            lengths,
            vec![NAR_CHUNK, NAR_CHUNK, NAR_CHUNK, 521, NAR_CHUNK, 99]
        );
        let mut reassembled = Vec::with_capacity(payload_len + tail_len);
        for frame in &frames {
            reassembled.extend_from_slice(frame);
        }
        assert_eq!(&reassembled[..payload_len], payload.as_slice());
        assert_eq!(&reassembled[payload_len..], tail_payload.as_slice());
    }

    #[test]
    fn chan_writer_splits_large_writes_across_slab_boundary() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let collector = thread::spawn(move || {
            let mut frames = Vec::new();
            while let Some(frame) = rx.blocking_recv() {
                frames.push(frame);
            }
            frames
        });

        let first_len = NAR_SLAB_BYTES + NAR_CHUNK * 3 + 777;
        let first: Vec<u8> = (0..first_len)
            .map(|i| ((i * 37 + 11) & 0xff) as u8)
            .collect();
        let prefix_len = 333;
        let second_len = NAR_SLAB_BYTES + NAR_CHUNK * 2 + 111;
        let second: Vec<u8> = (0..prefix_len + second_len)
            .map(|i| ((i * 43 + 19) & 0xff) as u8)
            .collect();

        let mut writer = ChanWriter::new(tx);
        assert_eq!(writer.write(&first).expect("first large write"), first_len);
        assert!(writer.buffer.capacity() <= NAR_SLAB_BYTES);
        writer.flush().expect("flush first tail");

        assert_eq!(
            writer.write(&second[..prefix_len]).expect("prefix write"),
            prefix_len
        );
        assert_eq!(
            writer
                .write(&second[prefix_len..])
                .expect("second large write"),
            second_len
        );
        assert!(writer.buffer.capacity() <= NAR_SLAB_BYTES);
        writer.flush().expect("flush second tail");
        drop(writer);

        let frames = collector.join().expect("collector");
        let mut expected_lengths = vec![NAR_CHUNK; first_len / NAR_CHUNK];
        expected_lengths.push(first_len % NAR_CHUNK);
        expected_lengths.extend(vec![NAR_CHUNK; second.len() / NAR_CHUNK]);
        expected_lengths.push(second.len() % NAR_CHUNK);
        let actual_lengths: Vec<usize> = frames.iter().map(Bytes::len).collect();
        assert_eq!(actual_lengths, expected_lengths);

        let mut reassembled = Vec::with_capacity(first.len() + second.len());
        for frame in &frames {
            reassembled.extend_from_slice(frame);
        }
        assert_eq!(&reassembled[..first.len()], first.as_slice());
        assert_eq!(&reassembled[first.len()..], second.as_slice());
    }

    #[test]
    fn chan_writer_reports_broken_pipe_when_receiver_closed() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        drop(rx);
        let mut writer = ChanWriter::new(tx);

        let error = writer
            .write(&vec![0xab; NAR_CHUNK])
            .expect_err("large write should fail when receiver is closed");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(writer.buffer.is_empty());

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        drop(rx);
        let mut writer = ChanWriter::new(tx);
        assert_eq!(writer.write(b"tail").expect("buffer small write"), 4);
        let error = writer
            .flush()
            .expect_err("flush should fail when receiver is closed");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(writer.buffer.is_empty());

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        drop(rx);
        let mut writer = ChanWriter::new(tx);
        assert_eq!(
            writer
                .write(&vec![1; NAR_CHUNK - 10])
                .expect("buffer partial chunk"),
            NAR_CHUNK - 10
        );
        let error = writer
            .write(&[2; 10])
            .expect_err("completing chunk should fail when receiver is closed");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(writer.buffer.is_empty());
    }
}
