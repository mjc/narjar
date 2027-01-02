//! Peerix tracker routes on the `narjar serve` listener.
//!
//! The routes exist only when the server enables the tracker. Learned rows come
//! from upstream GETs. Local announcements stay here and are not posted back.

use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io::{Cursor, Read},
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    cache::{
        http_server::{Request, Response, ResponseHeader, StatusCode, static_header},
        storage::StoreHash,
    },
    http_client::{get_retrying_stale_reset, idle_agent_allowing_status},
    http_url::HttpUrl,
};

pub(crate) const PEER_TTL: Duration = Duration::from_secs(120);
pub(crate) const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
pub(crate) const DEFAULT_UPSTREAM: &str = "https://sophronesis.dev/peerix";

const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HASHES: usize = 200_000;
const MAX_TOTAL_PACKAGES: usize = 250_000;
const MAX_TRACKED_ROWS: usize = 10_000;
const MAX_TOKEN_LEN: usize = 256;
const MAX_RELAY_URL_LEN: usize = 512;
const MAX_DIRECT_ADDR_LEN: usize = 256;
const MAX_DIRECT_ADDRS: usize = 32;
const UPSTREAM_BODY_LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct TrackerSettings {
    pub(crate) upstream: HttpUrl,
    pub(crate) timeout: Duration,
}

pub(crate) struct Tracker {
    state: Mutex<State>,
    upstream: HttpUrl,
    find_url_prefix: String,
    agent: ureq::Agent,
}

#[derive(Default)]
struct State {
    local_peers: HashMap<String, PeerRow>,
    learned_peers: HashMap<String, PeerRow>,
    local_packages: HashMap<String, HashSet<StoreHash>>,
    local_providers: HashMap<StoreHash, HashSet<String>>,
    pending_packages: HashMap<String, SystemTime>,
    total_packages: usize,
    learned_providers: HashMap<String, Vec<ProviderRow>>,
    local_iroh: HashMap<String, IrohRow>,
    learned_iroh: HashMap<String, IrohRow>,
    cached_peers: Option<CachedJson>,
    cached_iroh: Option<CachedJson>,
}

struct CachedJson {
    body: Arc<str>,
    built_at: SystemTime,
    expires_at: Option<SystemTime>,
}

impl CachedJson {
    fn is_valid(&self, now: SystemTime) -> bool {
        now >= self.built_at && self.expires_at.is_none_or(|t| now < t)
    }
}

struct SharedBody(Arc<str>);

impl AsRef<[u8]> for SharedBody {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl State {
    fn insert_provider(&mut self, hash: StoreHash, peer_id: &str) {
        let providers = self.local_providers.entry(hash).or_default();
        if !providers.contains(peer_id) {
            providers.insert(peer_id.to_owned());
        }
    }

    fn remove_provider(&mut self, hash: StoreHash, peer_id: &str) {
        if let Entry::Occupied(mut entry) = self.local_providers.entry(hash) {
            entry.get_mut().remove(peer_id);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }

    fn remove_peer_packages(&mut self, peer_id: &str) {
        if let Some(removed) = self.local_packages.remove(peer_id) {
            self.total_packages = self.total_packages.saturating_sub(removed.len());
            for hash in removed {
                self.remove_provider(hash, peer_id);
            }
        }
    }

    fn prune_expired_local_peers(&mut self, now: SystemTime) {
        let expired_pending: Vec<_> = self
            .pending_packages
            .iter()
            .filter(|(_, seen)| !is_fresh(**seen, now))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_pending {
            self.pending_packages.remove(&id);
            self.remove_peer_packages(&id);
        }
        let expired: Vec<String> = self
            .local_peers
            .iter()
            .filter(|(_, row)| !is_fresh(row.last_seen, now))
            .map(|(peer_id, _)| peer_id.clone())
            .collect();
        if !expired.is_empty() {
            self.cached_peers = None;
        }
        for peer_id in expired {
            self.local_peers.remove(&peer_id);
            self.remove_peer_packages(&peer_id);
        }
    }

    fn replace_packages(
        &mut self,
        peer_id: String,
        hashes: Vec<StoreHash>,
        max_hashes: usize,
        max_total: usize,
    ) -> Result<(), (StatusCode, &'static str)> {
        let next: HashSet<StoreHash> = hashes.into_iter().collect();
        if next.len() > max_hashes {
            return Err((StatusCode::BAD_REQUEST, "too many hashes"));
        }
        if next.is_empty() {
            self.remove_peer_packages(&peer_id);
            return Ok(());
        }
        let existing_len = self.local_packages.get(&peer_id).map(HashSet::len);
        if existing_len.is_none() && self.local_packages.len() >= MAX_TRACKED_ROWS {
            return Err((StatusCode::BAD_REQUEST, "tracker is full"));
        }
        let existing_len = existing_len.unwrap_or(0);
        let projected_total = self
            .total_packages
            .saturating_sub(existing_len)
            .saturating_add(next.len());
        if projected_total > max_total {
            return Err((StatusCode::BAD_REQUEST, "tracker is full"));
        }
        if let Some(old) = self.local_packages.remove(&peer_id) {
            for hash in old.difference(&next) {
                self.remove_provider(*hash, &peer_id);
            }
            for hash in next.difference(&old) {
                self.insert_provider(*hash, &peer_id);
            }
        } else {
            for hash in &next {
                self.insert_provider(*hash, &peer_id);
            }
        }
        self.total_packages = projected_total;
        self.local_packages.insert(peer_id, next);
        Ok(())
    }

    fn apply_delta(
        &mut self,
        peer_id: String,
        added: Vec<StoreHash>,
        removed: Vec<StoreHash>,
        max_hashes: usize,
        max_total: usize,
    ) -> Result<(), (StatusCode, &'static str)> {
        let removing: HashSet<StoreHash> = removed.into_iter().collect();
        let adding: HashSet<StoreHash> = added.into_iter().collect();
        let existing = self.local_packages.get(&peer_id);
        let existing_len = existing.map_or(0, HashSet::len);
        let removed_hits = existing
            .map(|set| removing.iter().filter(|hash| set.contains(*hash)).count())
            .unwrap_or(0);
        let kept_len = existing_len.saturating_sub(removed_hits);
        let added_new = adding
            .iter()
            .filter(|hash| {
                removing.contains(*hash) || !existing.is_some_and(|set| set.contains(*hash))
            })
            .count();
        let next_len = kept_len.saturating_add(added_new);
        if next_len > max_hashes {
            return Err((StatusCode::BAD_REQUEST, "tracker is full"));
        }
        if next_len == 0 {
            self.remove_peer_packages(&peer_id);
            return Ok(());
        }
        if existing.is_none() && self.local_packages.len() >= MAX_TRACKED_ROWS {
            return Err((StatusCode::BAD_REQUEST, "tracker is full"));
        }
        let projected_total = self
            .total_packages
            .saturating_sub(existing_len)
            .saturating_add(next_len);
        if projected_total > max_total {
            return Err((StatusCode::BAD_REQUEST, "tracker is full"));
        }
        let mut packages = self.local_packages.remove(&peer_id).unwrap_or_default();
        for hash in removing {
            if !adding.contains(&hash) && packages.remove(&hash) {
                self.remove_provider(hash, &peer_id);
            }
        }
        for hash in adding {
            if packages.insert(hash) {
                self.insert_provider(hash, &peer_id);
            }
        }
        self.local_packages.insert(peer_id, packages);
        self.total_packages = projected_total;
        Ok(())
    }
}

#[derive(Clone)]
struct PeerRow {
    addr: String,
    port: u16,
    last_seen: SystemTime,
    libp2p_peer_id: Option<String>,
}

#[derive(Clone)]
struct ProviderRow {
    peer_id: String,
    row: PeerRow,
}

#[derive(Clone)]
struct IrohRow {
    peer_id: String,
    relay_url: Option<String>,
    direct_addrs: Vec<String>,
    addr: String,
    last_seen: SystemTime,
}

enum Action {
    Announce,
    IrohAnnounce,
    Peers,
    IrohPeers,
    Batch,
    Delta,
    Find(String),
    Method(&'static str),
    Query,
    Missing,
}

enum Outcome {
    Json(StatusCode, Value),
    JsonString(StatusCode, String),
    SharedJson(StatusCode, Arc<str>),
    Method(&'static str),
}

impl Tracker {
    pub(crate) fn new(settings: TrackerSettings) -> Self {
        let agent = idle_agent_allowing_status(settings.timeout);
        let find_url_prefix = settings
            .upstream
            .endpoint(&["find", ""])
            .as_str()
            .to_owned();
        Self {
            state: Mutex::new(State::default()),
            upstream: settings.upstream,
            find_url_prefix,
            agent,
        }
    }

    pub(crate) fn refresh(&self) -> Result<(), String> {
        let peers_url = self.upstream.endpoint(&["peers"]);
        let iroh_url = self.upstream.endpoint(&["iroh", "peers"]);
        self.refresh_with(
            |url| fetch_get_with_agent(&self.agent, url),
            SystemTime::now(),
            peers_url.as_str(),
            iroh_url.as_str(),
        )
    }

    fn refresh_with(
        &self,
        mut get: impl FnMut(&str) -> Result<Vec<u8>, String>,
        now: SystemTime,
        peers_url: &str,
        iroh_url: &str,
    ) -> Result<(), String> {
        let peers = get(peers_url);
        let iroh = get(iroh_url);
        let mut errors = Vec::new();
        let mut state = self.lock();
        state.prune_expired_local_peers(now);
        match peers {
            Ok(bytes) => match parse_peer_list(&bytes, now) {
                Ok(rows) => {
                    state.learned_peers = rows;
                    state.cached_peers = None;
                }
                Err(error) => errors.push(error),
            },
            Err(error) => errors.push(error),
        }
        match iroh {
            Ok(bytes) => match parse_iroh_list(&bytes, now) {
                Ok(rows) => {
                    state.learned_iroh = rows;
                    state.cached_iroh = None;
                }
                Err(error) => errors.push(error),
            },
            Err(error) => errors.push(error),
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn find_document(&self, hash: &str, now: SystemTime) -> String {
        let parsed_hash = StoreHash::parse(hash).ok();
        let fast_url;
        let fallback_url;
        let url = if parsed_hash.is_some() {
            let mut buf = String::with_capacity(self.find_url_prefix.len() + hash.len());
            buf.push_str(&self.find_url_prefix);
            buf.push_str(hash);
            fast_url = buf;
            fast_url.as_str()
        } else {
            fallback_url = self.upstream.endpoint(&["find", hash]);
            fallback_url.as_str()
        };
        let learned = fetch_get_with_agent(&self.agent, url)
            .ok()
            .and_then(|bytes| parse_providers(&bytes, now).ok());
        let mut state = self.lock();
        if let Some(providers) = learned {
            store_learned_providers_locked(&mut state, hash, providers);
        }
        build_providers_json(&state, hash, parsed_hash, now)
    }

    #[cfg(test)]
    fn store_learned_providers(&self, hash: &str, bytes: &[u8], now: SystemTime) {
        let Ok(providers) = parse_providers(bytes, now) else {
            return;
        };
        let mut state = self.lock();
        store_learned_providers_locked(&mut state, hash, providers);
    }

    pub(crate) fn respond(&self, mut request: Request) -> Option<std::net::TcpStream> {
        let action = classify(request.http_method(), request.url());
        let outcome = match action {
            Action::Announce => self.post_json(&mut request, |tracker, request, body| {
                tracker.announce(request, &body, SystemTime::now())
            }),
            Action::IrohAnnounce => self.post_json(&mut request, |tracker, request, body| {
                tracker.announce_iroh(request, &body, SystemTime::now())
            }),
            Action::Batch => self.post_json(&mut request, |tracker, _, body| {
                tracker.batch(&body, SystemTime::now())
            }),
            Action::Delta => self.post_json(&mut request, |tracker, _, body| {
                tracker.delta(&body, SystemTime::now())
            }),
            Action::Peers => {
                Outcome::SharedJson(StatusCode::OK, self.peers_json(SystemTime::now()))
            }
            Action::IrohPeers => {
                Outcome::SharedJson(StatusCode::OK, self.iroh_json(SystemTime::now()))
            }
            Action::Find(hash) => {
                if StoreHash::parse(&hash).is_err() {
                    Outcome::Json(StatusCode::BAD_REQUEST, error_json("invalid store hash"))
                } else {
                    Outcome::JsonString(
                        StatusCode::OK,
                        self.find_document(&hash, SystemTime::now()),
                    )
                }
            }
            Action::Method(allow) => Outcome::Method(allow),
            Action::Query => Outcome::Json(
                StatusCode::BAD_REQUEST,
                error_json("query string is not allowed"),
            ),
            Action::Missing => Outcome::Json(StatusCode::NOT_FOUND, error_json("not found")),
        };
        finish(request, outcome)
    }

    fn post_json(
        &self,
        request: &mut Request,
        handle: impl FnOnce(&Self, &Request, Value) -> Result<Value, (StatusCode, &'static str)>,
    ) -> Outcome {
        match read_json(request) {
            Ok(body) => match handle(self, request, body) {
                Ok(body) => Outcome::Json(StatusCode::OK, body),
                Err((status, message)) => Outcome::Json(status, error_json(message)),
            },
            Err((status, message)) => Outcome::Json(status, error_json(message)),
        }
    }

    fn announce(
        &self,
        request: &Request,
        body: &Value,
        now: SystemTime,
    ) -> Result<Value, (StatusCode, &'static str)> {
        let peer_id = required_token(body.get("peer_id"))
            .ok_or((StatusCode::BAD_REQUEST, "peer_id and port required"))?;
        let port = body
            .get("port")
            .and_then(parse_port)
            .ok_or((StatusCode::BAD_REQUEST, "peer_id and port required"))?;
        let addr =
            client_addr(request).ok_or((StatusCode::BAD_REQUEST, "peer_id and port required"))?;
        let packages = optional_hash_list(body.get("packages"))?;
        let libp2p = optional_token(body.get("libp2p_peer_id"));
        self.record_announce(peer_id, addr, port, packages, libp2p, now)?;
        Ok(json!({"status": "ok"}))
    }

    fn record_announce(
        &self,
        peer_id: String,
        addr: String,
        port: u16,
        packages: Option<Vec<StoreHash>>,
        libp2p_peer_id: Option<String>,
        now: SystemTime,
    ) -> Result<(), (StatusCode, &'static str)> {
        let mut state = self.lock();
        state.prune_expired_local_peers(now);
        if !state.local_peers.contains_key(&peer_id) && state.local_peers.len() >= MAX_TRACKED_ROWS
        {
            return Err((StatusCode::BAD_REQUEST, "tracker is full"));
        }
        if let Some(hashes) = packages.filter(|hashes| !hashes.is_empty()) {
            state.replace_packages(peer_id.clone(), hashes, MAX_HASHES, MAX_TOTAL_PACKAGES)?;
        }
        state.pending_packages.remove(&peer_id);
        state.local_peers.insert(
            peer_id,
            PeerRow {
                addr,
                port,
                last_seen: now,
                libp2p_peer_id,
            },
        );
        state.cached_peers = None;
        Ok(())
    }

    fn announce_iroh(
        &self,
        request: &Request,
        body: &Value,
        now: SystemTime,
    ) -> Result<Value, (StatusCode, &'static str)> {
        let node_id = required_token(body.get("node_id"))
            .ok_or((StatusCode::BAD_REQUEST, "node_id and peer_id required"))?;
        let peer_id = required_token(body.get("peer_id"))
            .ok_or((StatusCode::BAD_REQUEST, "node_id and peer_id required"))?;
        let relay_url = parse_relay(body.get("relay_url"))?;
        let direct_addrs = parse_direct_addrs(body.get("direct_addrs"))?;
        let addr = client_addr(request)
            .ok_or((StatusCode::BAD_REQUEST, "node_id and peer_id required"))?;
        let mut state = self.lock();
        if !state.local_iroh.contains_key(&node_id) && state.local_iroh.len() >= MAX_TRACKED_ROWS {
            return Err((StatusCode::BAD_REQUEST, "tracker is full"));
        }
        state.local_iroh.insert(
            node_id,
            IrohRow {
                peer_id,
                relay_url,
                direct_addrs,
                addr,
                last_seen: now,
            },
        );
        state.cached_iroh = None;
        Ok(json!({"status": "ok"}))
    }

    fn batch(&self, body: &Value, now: SystemTime) -> Result<Value, (StatusCode, &'static str)> {
        self.batch_with_limits(body, now, MAX_HASHES, MAX_TOTAL_PACKAGES)
    }

    fn batch_with_limits(
        &self,
        body: &Value,
        now: SystemTime,
        max_hashes: usize,
        max_total: usize,
    ) -> Result<Value, (StatusCode, &'static str)> {
        let peer_id = required_token(body.get("peer_id"))
            .ok_or((StatusCode::BAD_REQUEST, "peer_id required"))?;
        let hashes = match body.get("hashes") {
            None | Some(Value::Null) => Vec::new(),
            Some(value) => parse_hash_list(value)?,
        };
        let count = hashes.len();
        let mut state = self.lock();
        state.prune_expired_local_peers(now);
        state.replace_packages(peer_id.clone(), hashes, max_hashes, max_total)?;
        if !state.local_peers.contains_key(&peer_id) && state.local_packages.contains_key(&peer_id)
        {
            state.pending_packages.insert(peer_id, now);
        } else {
            state.pending_packages.remove(&peer_id);
        }
        Ok(json!({"status": "ok", "count": count}))
    }

    fn delta(&self, body: &Value, now: SystemTime) -> Result<Value, (StatusCode, &'static str)> {
        self.delta_with_limits(body, now, MAX_HASHES, MAX_TOTAL_PACKAGES)
    }

    fn delta_with_limits(
        &self,
        body: &Value,
        now: SystemTime,
        max_hashes: usize,
        max_total: usize,
    ) -> Result<Value, (StatusCode, &'static str)> {
        let peer_id = required_token(body.get("peer_id"))
            .ok_or((StatusCode::BAD_REQUEST, "peer_id required"))?;
        let added = match body.get("added") {
            None | Some(Value::Null) => Vec::new(),
            Some(value) => parse_hash_list(value)?,
        };
        let removed = match body.get("removed") {
            None | Some(Value::Null) => Vec::new(),
            Some(value) => parse_hash_list(value)?,
        };
        let added_count = added.len();
        let removed_count = removed.len();
        let mut state = self.lock();
        state.prune_expired_local_peers(now);
        state.apply_delta(peer_id.clone(), added, removed, max_hashes, max_total)?;
        if !state.local_peers.contains_key(&peer_id) && state.local_packages.contains_key(&peer_id)
        {
            state.pending_packages.insert(peer_id, now);
        } else {
            state.pending_packages.remove(&peer_id);
        }
        Ok(json!({
            "status": "ok",
            "added": added_count,
            "removed": removed_count,
        }))
    }

    fn peers_json(&self, now: SystemTime) -> Arc<str> {
        let mut state = self.lock();
        if let Some(cached) = &state.cached_peers
            && cached.is_valid(now)
        {
            return Arc::clone(&cached.body);
        }
        let (body, expires_at) = build_peers_json(&state, now);
        state.cached_peers = Some(CachedJson {
            body: Arc::clone(&body),
            built_at: now,
            expires_at,
        });
        body
    }

    fn iroh_json(&self, now: SystemTime) -> Arc<str> {
        let mut state = self.lock();
        if let Some(cached) = &state.cached_iroh
            && cached.is_valid(now)
        {
            return Arc::clone(&cached.body);
        }
        let (body, expires_at) = build_iroh_json(&state, now);
        state.cached_iroh = Some(CachedJson {
            body: Arc::clone(&body),
            built_at: now,
            expires_at,
        });
        body
    }

    #[cfg(test)]
    fn providers_json(&self, hash: &str, now: SystemTime) -> String {
        let state = self.lock();
        build_providers_json(&state, hash, StoreHash::parse(hash).ok(), now)
    }

    #[cfg(test)]
    fn peers_document(&self, now: SystemTime) -> Value {
        serde_json::from_str(&self.peers_json(now)).unwrap()
    }

    #[cfg(test)]
    fn iroh_document(&self, now: SystemTime) -> Value {
        serde_json::from_str(&self.iroh_json(now)).unwrap()
    }

    #[cfg(test)]
    fn providers_document(&self, hash: &str, now: SystemTime) -> Value {
        serde_json::from_str(&self.providers_json(hash, now)).unwrap()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

pub(crate) fn is_mount(url: &str) -> bool {
    match url.strip_prefix("/peerix") {
        Some(rest) => {
            rest.is_empty()
                || rest.starts_with('/')
                || rest.starts_with('?')
                || rest.starts_with('#')
        }
        None => false,
    }
}

fn classify(method: &str, url: &str) -> Action {
    if url.contains('?') || url.contains('#') {
        return Action::Query;
    }
    let Some(rest) = url.strip_prefix("/peerix") else {
        return Action::Missing;
    };
    if let Some(hash) = rest.strip_prefix("/find/") {
        if hash.is_empty() || hash.contains('/') {
            return Action::Missing;
        }
        if method == "GET" {
            return Action::Find(hash.to_owned());
        }
        return Action::Method("GET");
    }
    match (method, rest) {
        ("POST", "/announce") => Action::Announce,
        ("POST", "/iroh/announce") => Action::IrohAnnounce,
        ("GET", "/peers") => Action::Peers,
        ("GET", "/iroh/peers") => Action::IrohPeers,
        ("POST", "/packages/batch") => Action::Batch,
        ("POST", "/packages/delta") => Action::Delta,
        (_, "/announce" | "/iroh/announce" | "/packages/batch" | "/packages/delta") => {
            Action::Method("POST")
        }
        (_, "/peers" | "/iroh/peers") => Action::Method("GET"),
        _ => Action::Missing,
    }
}

fn finish(request: Request, outcome: Outcome) -> Option<std::net::TcpStream> {
    match outcome {
        Outcome::Json(status, body) => {
            send_response(request, json_response(status, body.to_string()))
        }
        Outcome::JsonString(status, body) => send_response(request, json_response(status, body)),
        Outcome::SharedJson(status, body) => {
            let len = body.len();
            let response = Response::new(status, Cursor::new(SharedBody(body)), len)
                .with_header(json_header("Content-Type", "application/json"))
                .with_header(json_header("Cache-Control", "no-store"));
            send_response(request, response)
        }
        Outcome::Method(allow) => {
            let response = json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                error_json("method not allowed").to_string(),
            )
            .with_header(json_header("Allow", allow));
            send_response(request, response)
        }
    }
}

fn json_response(status: StatusCode, body: String) -> Response<Cursor<Vec<u8>>> {
    Response::from_string(body)
        .with_status_code(status)
        .with_header(json_header("Content-Type", "application/json"))
        .with_header(json_header("Cache-Control", "no-store"))
}

fn send_response<R: Read>(request: Request, response: Response<R>) -> Option<std::net::TcpStream> {
    match request.respond(response) {
        Ok(transfer) => transfer.connection,
        Err(_) => None,
    }
}

fn json_header(name: &'static str, value: &'static str) -> ResponseHeader {
    static_header(name, value).expect("tracker response header is static")
}

fn error_json(message: &str) -> Value {
    json!({"error": message})
}

fn read_json(request: &mut Request) -> Result<Value, (StatusCode, &'static str)> {
    let Some(length) = request.body_length() else {
        return Err((StatusCode::LENGTH_REQUIRED, "content length required"));
    };
    if length > MAX_BODY_BYTES {
        request.close_after_response();
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "request body is too large"));
    }
    let mut bytes = vec![0; length];
    let read = request
        .as_reader()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid json"))?
        .read_exact(&mut bytes);
    if read.is_err() {
        return Err((StatusCode::BAD_REQUEST, "invalid json"));
    }
    serde_json::from_slice(&bytes).map_err(|_| (StatusCode::BAD_REQUEST, "invalid json"))
}

pub(crate) fn fetch_get(url: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let agent = idle_agent_allowing_status(timeout);
    fetch_get_with_agent(&agent, url)
}

fn fetch_get_with_agent(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, String> {
    let mut response =
        get_retrying_stale_reset(|| agent.get(url).call()).map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .with_config()
        .limit(UPSTREAM_BODY_LIMIT)
        .read_to_vec()
        .map_err(|error| error.to_string())?;
    if status == 200 {
        Ok(body)
    } else {
        Err(format!("HTTP {status}"))
    }
}

fn store_learned_providers_locked(state: &mut State, hash: &str, providers: Vec<ProviderRow>) {
    let known = state.learned_providers.contains_key(hash);
    if known || state.learned_providers.len() < MAX_TRACKED_ROWS {
        state.learned_providers.insert(hash.to_owned(), providers);
    }
}

fn build_providers_json(
    state: &State,
    hash: &str,
    parsed_hash: Option<StoreHash>,
    now: SystemTime,
) -> String {
    let mut providers: HashMap<&str, ProviderEntry<'_>> = HashMap::new();
    if let Some(learned) = state.learned_providers.get(hash) {
        providers.reserve(learned.len());
        for provider in learned {
            let entry = if let Some(local) = state.local_peers.get(&provider.peer_id)
                && is_fresh(local.last_seen, now)
            {
                ProviderEntry {
                    addr: local.addr.as_str(),
                    last_seen: unix_seconds(local.last_seen),
                    libp2p_peer_id: local
                        .libp2p_peer_id
                        .as_deref()
                        .or(provider.row.libp2p_peer_id.as_deref()),
                    peer_id: provider.peer_id.as_str(),
                    port: local.port,
                }
            } else if is_fresh(provider.row.last_seen, now) {
                ProviderEntry {
                    addr: provider.row.addr.as_str(),
                    last_seen: unix_seconds(provider.row.last_seen),
                    libp2p_peer_id: provider.row.libp2p_peer_id.as_deref(),
                    peer_id: provider.peer_id.as_str(),
                    port: provider.row.port,
                }
            } else {
                continue;
            };
            providers.insert(provider.peer_id.as_str(), entry);
        }
    }
    if let Some(parsed_hash) = parsed_hash
        && let Some(peer_ids) = state.local_providers.get(&parsed_hash)
    {
        providers.reserve(peer_ids.len());
        for peer_id in peer_ids {
            let Some(row) = state.local_peers.get(peer_id) else {
                continue;
            };
            if !is_fresh(row.last_seen, now) {
                continue;
            }
            providers.insert(
                peer_id.as_str(),
                ProviderEntry {
                    addr: row.addr.as_str(),
                    last_seen: unix_seconds(row.last_seen),
                    libp2p_peer_id: row.libp2p_peer_id.as_deref(),
                    peer_id: peer_id.as_str(),
                    port: row.port,
                },
            );
        }
    }
    let mut providers: Vec<ProviderEntry<'_>> = providers.into_values().collect();
    providers.sort_unstable_by_key(|entry| entry.peer_id);
    serde_json::to_string(&ProvidersResponse { hash, providers })
        .expect("providers response serializes to JSON")
}

fn parse_peer_list(bytes: &[u8], now: SystemTime) -> Result<HashMap<String, PeerRow>, String> {
    let peers = json_array(bytes, "peers")?;
    if peers.len() > MAX_TRACKED_ROWS {
        return Err("too many peers".to_owned());
    }
    let mut rows = HashMap::new();
    for peer in peers {
        if let Some((peer_id, row)) = learned_peer(&peer, now) {
            rows.insert(peer_id, row);
        }
    }
    Ok(rows)
}

fn parse_iroh_list(bytes: &[u8], now: SystemTime) -> Result<HashMap<String, IrohRow>, String> {
    let peers = json_array(bytes, "peers")?;
    if peers.len() > MAX_TRACKED_ROWS {
        return Err("too many peers".to_owned());
    }
    let mut rows = HashMap::new();
    for peer in peers {
        if let Some((node_id, row)) = learned_iroh(&peer, now) {
            rows.insert(node_id, row);
        }
    }
    Ok(rows)
}

fn parse_providers(bytes: &[u8], now: SystemTime) -> Result<Vec<ProviderRow>, String> {
    let providers = json_array(bytes, "providers")?;
    if providers.len() > MAX_TRACKED_ROWS {
        return Err("too many providers".to_owned());
    }
    let mut rows = Vec::new();
    for provider in providers {
        if let Some(row) = learned_provider(&provider, now) {
            rows.push(row);
        }
    }
    Ok(rows)
}

fn json_array(bytes: &[u8], field: &str) -> Result<Vec<Value>, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    value
        .get(field)
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| format!("{field} list missing"))
}

fn learned_peer(value: &Value, now: SystemTime) -> Option<(String, PeerRow)> {
    let peer_id = required_token(value.get("peer_id"))?;
    let addr = required_token(value.get("addr"))?;
    let port = value.get("port").and_then(parse_port)?;
    Some((
        peer_id,
        PeerRow {
            addr,
            port,
            last_seen: parse_last_seen(value.get("last_seen"), now),
            libp2p_peer_id: optional_token(value.get("libp2p_peer_id")),
        },
    ))
}

fn learned_provider(value: &Value, now: SystemTime) -> Option<ProviderRow> {
    let (peer_id, row) = learned_peer(value, now)?;
    Some(ProviderRow { peer_id, row })
}

fn learned_iroh(value: &Value, now: SystemTime) -> Option<(String, IrohRow)> {
    let node_id = required_token(value.get("node_id"))?;
    let peer_id = required_token(value.get("peer_id"))?;
    let addr = required_token(value.get("addr"))?;
    let direct_addrs = learned_direct_addrs(value.get("direct_addrs"));
    Some((
        node_id,
        IrohRow {
            peer_id,
            relay_url: optional_token(value.get("relay_url")),
            direct_addrs,
            addr,
            last_seen: parse_last_seen(value.get("last_seen"), now),
        },
    ))
}

fn learned_direct_addrs(value: Option<&Value>) -> Vec<String> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| item.as_str())
        .filter(|addr| valid_token(addr, MAX_DIRECT_ADDR_LEN))
        .take(MAX_DIRECT_ADDRS)
        .map(str::to_owned)
        .collect()
}

fn optional_hash_list(
    value: Option<&Value>,
) -> Result<Option<Vec<StoreHash>>, (StatusCode, &'static str)> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_hash_list(value).map(Some),
    }
}

fn parse_hash_list(value: &Value) -> Result<Vec<StoreHash>, (StatusCode, &'static str)> {
    let Some(list) = value.as_array() else {
        return Err((StatusCode::BAD_REQUEST, "hashes must be a list"));
    };
    if list.len() > MAX_HASHES {
        return Err((StatusCode::BAD_REQUEST, "too many hashes"));
    }
    let mut hashes = Vec::with_capacity(list.len());
    for item in list {
        let Some(text) = item.as_str() else {
            return Err((StatusCode::BAD_REQUEST, "invalid store hash"));
        };
        let hash =
            StoreHash::parse(text).map_err(|_| (StatusCode::BAD_REQUEST, "invalid store hash"))?;
        hashes.push(hash);
    }
    Ok(hashes)
}

fn parse_direct_addrs(value: Option<&Value>) -> Result<Vec<String>, (StatusCode, &'static str)> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) if items.len() > MAX_DIRECT_ADDRS => {
            Err((StatusCode::BAD_REQUEST, "too many direct addresses"))
        }
        Some(Value::Array(items)) => {
            let mut addrs = Vec::with_capacity(items.len());
            for item in items {
                let Some(text) = item
                    .as_str()
                    .filter(|text| valid_token(text, MAX_DIRECT_ADDR_LEN))
                else {
                    return Err((StatusCode::BAD_REQUEST, "invalid direct address"));
                };
                addrs.push(text.to_owned());
            }
            Ok(addrs)
        }
        Some(_) => Err((StatusCode::BAD_REQUEST, "direct_addrs must be a list")),
    }
}

fn parse_relay(value: Option<&Value>) -> Result<Option<String>, (StatusCode, &'static str)> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::String(text)) if valid_token(text, MAX_RELAY_URL_LEN) => Ok(Some(text.clone())),
        Some(_) => Err((StatusCode::BAD_REQUEST, "invalid relay_url")),
    }
}

fn required_token(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?;
    valid_token(text, MAX_TOKEN_LEN).then(|| text.to_owned())
}

fn optional_token(value: Option<&Value>) -> Option<String> {
    required_token(value)
}

fn valid_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| !byte.is_ascii_whitespace() && !byte.is_ascii_control())
}

fn parse_port(value: &Value) -> Option<u16> {
    let port = value.as_u64()?;
    u16::try_from(port).ok()
}

fn parse_last_seen(value: Option<&Value>, now: SystemTime) -> SystemTime {
    value
        .and_then(Value::as_f64)
        .and_then(system_time_from_unix)
        .unwrap_or(now)
}

fn system_time_from_unix(seconds: f64) -> Option<SystemTime> {
    if !seconds.is_finite() {
        return None;
    }
    if seconds >= 0.0 {
        let duration = Duration::try_from_secs_f64(seconds).ok()?;
        UNIX_EPOCH.checked_add(duration)
    } else {
        let duration = Duration::try_from_secs_f64(-seconds).ok()?;
        UNIX_EPOCH.checked_sub(duration)
    }
}

fn unix_seconds(time: SystemTime) -> f64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs_f64(),
        Err(error) => -error.duration().as_secs_f64(),
    }
}

fn is_fresh(last_seen: SystemTime, now: SystemTime) -> bool {
    match now.duration_since(last_seen) {
        Ok(age) => age <= PEER_TTL,
        Err(_) => true,
    }
}

fn client_addr(request: &Request) -> Option<String> {
    header_ip(request, "X-Real-IP")
        .or_else(|| forwarded_for(request))
        .or_else(|| {
            request
                .peer_ip()
                .filter(|addr| addr.parse::<IpAddr>().is_ok())
        })
}

fn header_ip(request: &Request, name: &str) -> Option<String> {
    request.headers().iter().find_map(|header| {
        header
            .field
            .equiv(name)
            .then(|| parse_ip_token(header.value.as_str()))
            .flatten()
    })
}

fn forwarded_for(request: &Request) -> Option<String> {
    request.headers().iter().find_map(|header| {
        if !header.field.equiv("X-Forwarded-For") {
            return None;
        }
        header
            .value
            .as_str()
            .split(',')
            .next()
            .and_then(parse_ip_token)
    })
}

fn parse_ip_token(value: &str) -> Option<String> {
    let addr = value.trim().parse::<IpAddr>().ok()?;
    Some(addr.to_string())
}

#[derive(Serialize)]
struct PeerEntry<'a> {
    addr: &'a str,
    last_seen: f64,
    peer_id: &'a str,
    port: u16,
}

#[derive(Serialize)]
struct PeersResponse<'a> {
    peers: Vec<PeerEntry<'a>>,
}

#[derive(Serialize)]
struct ProviderEntry<'a> {
    addr: &'a str,
    last_seen: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    libp2p_peer_id: Option<&'a str>,
    peer_id: &'a str,
    port: u16,
}

#[derive(Serialize)]
struct ProvidersResponse<'a> {
    hash: &'a str,
    providers: Vec<ProviderEntry<'a>>,
}

#[derive(Serialize)]
struct IrohEntry<'a> {
    addr: &'a str,
    direct_addrs: &'a [String],
    last_seen: f64,
    node_id: &'a str,
    peer_id: &'a str,
    relay_url: Option<&'a str>,
}

#[derive(Serialize)]
struct IrohResponse<'a> {
    count: usize,
    peers: Vec<IrohEntry<'a>>,
}

fn earliest_expiry(
    current: Option<SystemTime>,
    candidate: Option<SystemTime>,
) -> Option<SystemTime> {
    match (current, candidate) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn build_peers_json(state: &State, now: SystemTime) -> (Arc<str>, Option<SystemTime>) {
    let mut rows: Vec<(&str, &PeerRow)> =
        Vec::with_capacity(state.local_peers.len() + state.learned_peers.len());
    let mut expires_at = None;
    for (peer_id, row) in &state.local_peers {
        if !is_fresh(row.last_seen, now) {
            continue;
        }
        expires_at = earliest_expiry(expires_at, row.last_seen.checked_add(PEER_TTL));
        rows.push((peer_id.as_str(), row));
    }
    for (peer_id, row) in &state.learned_peers {
        if state
            .local_peers
            .get(peer_id)
            .is_some_and(|local| is_fresh(local.last_seen, now))
            || !is_fresh(row.last_seen, now)
        {
            continue;
        }
        expires_at = earliest_expiry(expires_at, row.last_seen.checked_add(PEER_TTL));
        rows.push((peer_id.as_str(), row));
    }
    rows.sort_unstable_by_key(|(peer_id, _)| *peer_id);
    let peers = rows
        .into_iter()
        .map(|(peer_id, row)| PeerEntry {
            addr: row.addr.as_str(),
            last_seen: unix_seconds(row.last_seen),
            peer_id,
            port: row.port,
        })
        .collect();
    let json =
        serde_json::to_string(&PeersResponse { peers }).expect("peers response serializes to JSON");
    (Arc::from(json), expires_at)
}

fn build_iroh_json(state: &State, now: SystemTime) -> (Arc<str>, Option<SystemTime>) {
    let has_learned = !state.learned_iroh.is_empty();
    let mut rows: Vec<(&str, &IrohRow)> =
        Vec::with_capacity(state.local_iroh.len() + state.learned_iroh.len());
    let mut local_peers = if has_learned {
        HashSet::with_capacity(state.local_iroh.len())
    } else {
        HashSet::new()
    };
    let mut expires_at = None;
    for (node_id, row) in &state.local_iroh {
        if !is_fresh(row.last_seen, now) {
            continue;
        }
        if has_learned {
            local_peers.insert(row.peer_id.as_str());
        }
        expires_at = earliest_expiry(expires_at, row.last_seen.checked_add(PEER_TTL));
        rows.push((node_id.as_str(), row));
    }
    for (node_id, row) in &state.learned_iroh {
        if state
            .local_iroh
            .get(node_id)
            .is_some_and(|local| is_fresh(local.last_seen, now))
            || local_peers.contains(row.peer_id.as_str())
            || !is_fresh(row.last_seen, now)
        {
            continue;
        }
        expires_at = earliest_expiry(expires_at, row.last_seen.checked_add(PEER_TTL));
        rows.push((node_id.as_str(), row));
    }
    rows.sort_unstable_by_key(|(node_id, _)| *node_id);
    let peers: Vec<IrohEntry<'_>> = rows
        .into_iter()
        .map(|(node_id, row)| IrohEntry {
            addr: row.addr.as_str(),
            direct_addrs: &row.direct_addrs,
            last_seen: unix_seconds(row.last_seen),
            node_id,
            peer_id: row.peer_id.as_str(),
            relay_url: row.relay_url.as_deref(),
        })
        .collect();
    let count = peers.len();
    let json = serde_json::to_string(&IrohResponse { count, peers })
        .expect("iroh response serializes to JSON");
    (Arc::from(json), expires_at)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use serde_json::{Value, json};

    use super::{
        MAX_HASHES, MAX_TRACKED_ROWS, PEER_TTL, Tracker, TrackerSettings, is_fresh, unix_seconds,
    };
    use crate::http_url::HttpUrl;

    const HASH: &str = "0123456789abcdfghijklmnpqrsvwxyz";
    const OTHER: &str = "11111111111111111111111111111111";

    fn tracker(upstream: &str) -> Tracker {
        Tracker::new(TrackerSettings {
            upstream: upstream.parse().expect("tracker upstream"),
            timeout: Duration::from_secs(2),
        })
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn exchange(tracker: &Tracker, raw: &str) -> (u16, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        client.write_all(raw.as_bytes()).unwrap();
        let request = crate::cache::http_server::Request::read(server).unwrap();
        assert!(tracker.respond(request).is_none());
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, body.to_owned())
    }

    fn post(path: &str, headers: &str, body: &str) -> String {
        format!(
            "POST {path} HTTP/1.0\r\nHost: localhost\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    fn json_body(body: &str) -> Value {
        serde_json::from_str(body).unwrap()
    }

    #[test]
    fn learned_rows_follow_upstream_last_seen_and_local_announce_replaces_them() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let seen = at(1_700_000_000);
        let peers_url = tracker.upstream.endpoint(&["peers"]);
        let iroh_url = tracker.upstream.endpoint(&["iroh", "peers"]);
        let peers = serde_json::to_vec(&json!({
            "peers": [{
                "peer_id": "same",
                "addr": "198.51.100.8",
                "port": 9,
                "last_seen": unix_seconds(seen),
                "libp2p_peer_id": "12D3KooWlearned",
            }]
        }))
        .unwrap();
        let iroh = serde_json::to_vec(&json!({
            "peers": [{
                "node_id": "node-old",
                "peer_id": "same",
                "relay_url": "https://relay.example/old",
                "direct_addrs": ["198.51.100.8:9"],
                "addr": "198.51.100.8",
                "last_seen": unix_seconds(seen),
            }, {
                "node_id": "node-other",
                "peer_id": "other",
                "addr": "198.51.100.9",
                "last_seen": unix_seconds(seen),
            }]
        }))
        .unwrap();
        tracker
            .refresh_with(
                |url| {
                    if url == iroh_url.as_str() {
                        Ok(iroh.clone())
                    } else if url == peers_url.as_str() {
                        Ok(peers.clone())
                    } else {
                        Err(format!("unexpected {url}"))
                    }
                },
                seen,
                peers_url.as_str(),
                iroh_url.as_str(),
            )
            .unwrap();
        let find_url = tracker.upstream.endpoint(&["find", HASH]);
        let providers = serde_json::to_vec(&json!({
            "hash": HASH,
            "providers": [{
                "peer_id": "same",
                "addr": "198.51.100.8",
                "port": 9,
                "last_seen": unix_seconds(seen),
                "libp2p_peer_id": "12D3KooWlearned",
            }]
        }))
        .unwrap();
        tracker.store_learned_providers(HASH, &providers, seen);
        assert!(find_url.as_str().ends_with(&format!("/find/{HASH}")));

        let listed = tracker.peers_document(seen);
        assert_eq!(listed["peers"][0]["addr"], "198.51.100.8");
        let found = tracker.providers_document(HASH, seen);
        assert_eq!(found["providers"][0]["addr"], "198.51.100.8");
        assert_eq!(found["providers"][0]["libp2p_peer_id"], "12D3KooWlearned");
        let iroh_list = tracker.iroh_document(seen);
        assert_eq!(iroh_list["count"], 2);

        tracker
            .record_announce(
                "same".to_owned(),
                "203.0.113.8".to_owned(),
                5102,
                None,
                Some("12D3KooWlocal".to_owned()),
                seen + Duration::from_secs(60),
            )
            .unwrap();
        tracker
            .announce_iroh(
                &exchange_request(&post(
                    "/peerix/iroh/announce",
                    "X-Real-IP: 203.0.113.8\r\nContent-Type: application/json\r\n",
                    &json!({"node_id":"node-new","peer_id":"same","relay_url":"https://relay.example/new","direct_addrs":["203.0.113.8:5102"]}).to_string(),
                )),
                &json!({"node_id":"node-new","peer_id":"same","relay_url":"https://relay.example/new","direct_addrs":["203.0.113.8:5102"]}),
                seen + Duration::from_secs(60),
            )
            .unwrap();

        let replaced = tracker.peers_document(seen + Duration::from_secs(60));
        assert_eq!(replaced["peers"][0]["peer_id"], "same");
        assert_eq!(replaced["peers"][0]["addr"], "203.0.113.8");
        assert_eq!(replaced["peers"][0]["port"], 5102);
        let found = tracker.providers_document(HASH, seen + Duration::from_secs(60));
        assert_eq!(found["providers"][0]["addr"], "203.0.113.8");
        assert_eq!(found["providers"][0]["port"], 5102);
        assert_eq!(found["providers"][0]["libp2p_peer_id"], "12D3KooWlocal");
        let iroh_list = tracker.iroh_document(seen + Duration::from_secs(60));
        let node_ids: Vec<_> = iroh_list["peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|peer| peer["node_id"].as_str().unwrap())
            .collect();
        assert_eq!(node_ids, vec!["node-new", "node-other"]);
        assert_eq!(iroh_list["peers"][0]["addr"], "203.0.113.8");

        tracker
            .refresh_with(
                |_| Err("upstream down".to_owned()),
                seen + Duration::from_secs(60),
                peers_url.as_str(),
                iroh_url.as_str(),
            )
            .unwrap_err();
        assert_eq!(
            tracker.peers_document(seen + Duration::from_secs(120))["peers"][0]["addr"],
            "203.0.113.8"
        );
        assert!(
            tracker.providers_document(HASH, seen + Duration::from_secs(120))["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|provider| provider["peer_id"] == "same")
        );
        assert!(is_fresh(seen, seen + PEER_TTL));
        assert!(!is_fresh(seen, seen + Duration::from_secs(121)));
        let expired = seen + Duration::from_secs(121);
        let peers = tracker.peers_document(expired);
        assert_eq!(peers["peers"].as_array().unwrap().len(), 1);
        assert_eq!(peers["peers"][0]["addr"], "203.0.113.8");
        assert!(
            tracker.providers_document(HASH, expired)["providers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|provider| provider["addr"] == "203.0.113.8")
        );
        let iroh_list = tracker.iroh_document(expired);
        assert_eq!(iroh_list["count"], 1);
        assert_eq!(iroh_list["peers"][0]["node_id"], "node-new");
        let behind = tracker.iroh_document(seen - Duration::from_secs(10));
        assert!(
            behind["peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|peer| peer["node_id"] == "node-other")
        );
    }

    fn exchange_request(raw: &str) -> crate::cache::http_server::Request {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        client.write_all(raw.as_bytes()).unwrap();
        crate::cache::http_server::Request::read(server).unwrap()
    }

    #[test]
    fn unreachable_upstream_keeps_local_rows_and_drops_learned_rows_after_120_seconds() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let seen = at(1_700_000_000);
        let peers_url = "http://127.0.0.1:9/peerix/peers";
        let iroh_url = "http://127.0.0.1:9/peerix/iroh/peers";
        let peers = serde_json::to_vec(&json!({
            "peers": [{
                "peer_id": "learned",
                "addr": "198.51.100.20",
                "port": 9,
                "last_seen": unix_seconds(seen),
            }]
        }))
        .unwrap();
        let iroh = serde_json::to_vec(&json!({
            "peers": [{
                "node_id": "node-learned",
                "peer_id": "learned-iroh",
                "addr": "198.51.100.21",
                "direct_addrs": [],
                "last_seen": unix_seconds(seen),
            }]
        }))
        .unwrap();
        tracker
            .refresh_with(
                |url| {
                    if url.ends_with("/iroh/peers") {
                        Ok(iroh.clone())
                    } else {
                        assert!(url.ends_with("/peers"));
                        Ok(peers.clone())
                    }
                },
                seen,
                peers_url,
                iroh_url,
            )
            .unwrap();
        let providers = serde_json::to_vec(&json!({
            "providers": [{
                "peer_id": "learned",
                "addr": "198.51.100.20",
                "port": 9,
                "last_seen": unix_seconds(seen),
            }]
        }))
        .unwrap();
        tracker.store_learned_providers(HASH, &providers, seen);
        tracker
            .record_announce(
                "local".to_owned(),
                "203.0.113.10".to_owned(),
                1,
                Some(vec![super::StoreHash::parse(HASH).unwrap()]),
                None,
                seen + Duration::from_secs(60),
            )
            .unwrap();
        tracker
            .refresh_with(
                |_| Err("down".to_owned()),
                seen + Duration::from_secs(60),
                peers_url,
                iroh_url,
            )
            .unwrap_err();

        let within = seen + Duration::from_secs(120);
        assert_eq!(
            tracker.peers_document(within)["peers"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(tracker.iroh_document(within)["count"], 1);
        assert_eq!(
            tracker.providers_document(HASH, within)["providers"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let expired = seen + Duration::from_secs(121);
        let peers = tracker.peers_document(expired);
        assert_eq!(peers["peers"].as_array().unwrap().len(), 1);
        assert_eq!(peers["peers"][0]["peer_id"], "local");
        assert_eq!(tracker.iroh_document(expired)["count"], 0);
        let providers = tracker.providers_document(HASH, expired);
        assert_eq!(providers["providers"].as_array().unwrap().len(), 1);
        assert_eq!(providers["providers"][0]["peer_id"], "local");
        assert_eq!(providers["providers"][0]["addr"], "203.0.113.10");

        let behind = seen - Duration::from_secs(5);
        tracker
            .refresh_with(|_| Err("down".to_owned()), behind, peers_url, iroh_url)
            .unwrap_err();
        assert!(
            tracker.peers_document(behind)["peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|peer| peer["peer_id"] == "learned")
        );
    }

    #[test]
    fn unannounced_package_entries_expire() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let now = SystemTime::now();
        tracker
            .batch(&json!({"peer_id":"orphan", "hashes":[HASH]}), now)
            .unwrap();
        let mut state = tracker.lock();
        state.prune_expired_local_peers(now + PEER_TTL + Duration::from_secs(1));
        assert_eq!(state.total_packages, 0);
        assert!(!state.local_packages.contains_key("orphan"));
    }

    #[test]
    fn batch_and_delta_replace_the_local_hash_set_after_announce() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let (status, _) = exchange(
            &tracker,
            &post(
                "/peerix/packages/batch",
                "Content-Type: application/json\r\n",
                &json!({"peer_id":"peer","hashes":[HASH]}).to_string(),
            ),
        );
        assert_eq!(status, 200);
        assert!(
            tracker.providers_document(HASH, SystemTime::now())["providers"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let (status, body) = exchange(
            &tracker,
            &post(
                "/peerix/announce",
                "Content-Type: application/json\r\n",
                &json!({"peer_id":"peer","port":5102}).to_string(),
            ),
        );
        assert_eq!(status, 200);
        assert_eq!(json_body(&body)["status"], "ok");
        assert_eq!(
            tracker.providers_document(HASH, SystemTime::now())["providers"][0]["peer_id"],
            "peer"
        );

        let (status, body) = exchange(
            &tracker,
            &post(
                "/peerix/packages/delta",
                "Content-Type: application/json\r\n",
                &json!({"peer_id":"peer","added":[OTHER],"removed":[HASH]}).to_string(),
            ),
        );
        assert_eq!(status, 200);
        assert_eq!(json_body(&body)["added"], 1);
        assert_eq!(json_body(&body)["removed"], 1);
        assert!(
            tracker.providers_document(HASH, SystemTime::now())["providers"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            tracker.providers_document(OTHER, SystemTime::now())["providers"][0]["peer_id"],
            "peer"
        );

        let (status, _) = exchange(
            &tracker,
            &post(
                "/peerix/announce",
                "Content-Type: application/json\r\n",
                &json!({"peer_id":"peer","port":5102,"packages":[]}).to_string(),
            ),
        );
        assert_eq!(status, 200);
        assert_eq!(
            tracker.providers_document(OTHER, SystemTime::now())["providers"][0]["peer_id"],
            "peer"
        );

        let (status, _) = exchange(
            &tracker,
            &post(
                "/peerix/packages/batch",
                "Content-Type: application/json\r\n",
                &json!({"peer_id":"peer","hashes":["not-a-hash", HASH]}).to_string(),
            ),
        );
        assert_eq!(status, 400);
        assert_eq!(
            tracker.providers_document(OTHER, SystemTime::now())["providers"][0]["peer_id"],
            "peer"
        );

        let (status, body) = exchange(
            &tracker,
            &post(
                "/peerix/packages/batch",
                "Content-Type: application/json\r\n",
                &json!({"peer_id":"peer","hashes":[]}).to_string(),
            ),
        );
        assert_eq!(status, 200);
        assert_eq!(json_body(&body)["count"], 0);
        assert!(
            tracker.providers_document(OTHER, SystemTime::now())["providers"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn hash_list_rejects_one_past_the_cap_without_a_partial_update() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        tracker
            .record_announce(
                "peer".to_owned(),
                "203.0.113.4".to_owned(),
                1,
                Some(vec![super::StoreHash::parse(HASH).unwrap()]),
                None,
                SystemTime::now(),
            )
            .unwrap();
        let mut hashes = vec![Value::from(HASH); MAX_HASHES];
        hashes.push(Value::from(OTHER));
        let error = tracker
            .batch(
                &json!({"peer_id":"peer","hashes":hashes}),
                SystemTime::now(),
            )
            .unwrap_err();
        assert_eq!(error.1, "too many hashes");
        assert_eq!(
            tracker.providers_document(HASH, SystemTime::now())["providers"][0]["peer_id"],
            "peer"
        );
        assert!(
            tracker.providers_document(OTHER, SystemTime::now())["providers"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn direct_announce_records_the_peerix_client_address() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let body = json!({"peer_id":"peer","port":5102}).to_string();
        let (status, _) = exchange(
            &tracker,
            &post(
                "/peerix/announce",
                "X-Real-IP: 192.0.2.8\r\nX-Forwarded-For: 203.0.113.4, 10.0.0.1\r\nContent-Type: application/json\r\n",
                &body,
            ),
        );
        assert_eq!(status, 200);
        assert_eq!(
            tracker.peers_document(SystemTime::now())["peers"][0]["addr"],
            "192.0.2.8"
        );

        let (status, _) = exchange(
            &tracker,
            &post(
                "/peerix/announce",
                "X-Forwarded-For:  203.0.113.4, 10.0.0.1\r\nContent-Type: application/json\r\n",
                &body,
            ),
        );
        assert_eq!(status, 200);
        assert_eq!(
            tracker.peers_document(SystemTime::now())["peers"][0]["addr"],
            "203.0.113.4"
        );

        let (status, _) = exchange(
            &tracker,
            &post(
                "/peerix/announce",
                "Content-Type: application/json\r\n",
                &body,
            ),
        );
        assert_eq!(status, 200);
        assert_eq!(
            tracker.peers_document(SystemTime::now())["peers"][0]["addr"],
            "127.0.0.1"
        );
    }

    #[test]
    fn tracker_routes_reject_the_wrong_method_query_and_unknown_path() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let (status, body) = exchange(
            &tracker,
            "GET /peerix/announce HTTP/1.0\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(status, 405);
        assert_eq!(json_body(&body)["error"], "method not allowed");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        client
            .write_all(
                b"POST /peerix/peers HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            )
            .unwrap();
        let request = crate::cache::http_server::Request::read(server).unwrap();
        assert!(tracker.respond(request).is_none());
        let mut raw = String::new();
        client.read_to_string(&mut raw).unwrap();
        assert!(raw.contains("Allow: GET"));

        let (status, _) = exchange(
            &tracker,
            "POST /peerix/peers?x=1 HTTP/1.0\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert_eq!(status, 400);
        let (status, _) = exchange(
            &tracker,
            "GET /peerix/missing HTTP/1.0\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(status, 404);
        let (status, _) = exchange(
            &tracker,
            "DELETE /peerix/iroh/peer/node HTTP/1.0\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(status, 404);
        assert!(!is_mount_path("/peer"));
        assert!(is_mount_path("/peerix"));
        assert!(is_mount_path("/peerix/peers"));
        assert!(is_mount_path("/peerix?x=1"));
    }

    fn is_mount_path(url: &str) -> bool {
        super::is_mount(url)
    }

    #[test]
    fn upstream_stand_in_is_only_read_and_supplies_find_and_iroh_peers() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let recorded = Arc::clone(&calls);
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                answer(stream, &recorded);
            }
        });
        let tracker = tracker(&format!("http://{address}/peerix"));
        tracker.refresh().unwrap();
        let (status, body) = exchange(
            &tracker,
            &format!("GET /peerix/find/{HASH} HTTP/1.0\r\nHost: localhost\r\n\r\n"),
        );
        assert_eq!(status, 200);
        let found = json_body(&body);
        assert_eq!(found["providers"][0]["peer_id"], "learned");
        assert_eq!(found["providers"][0]["addr"], "198.51.100.20");
        let (status, body) = exchange(
            &tracker,
            "GET /peerix/iroh/peers HTTP/1.0\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(status, 200);
        let iroh = json_body(&body);
        assert_eq!(iroh["count"], 1);
        assert_eq!(iroh["peers"][0]["node_id"], "node-learned");
        server.join().unwrap();
        let calls = calls.lock().unwrap();
        assert!(calls.iter().all(|call: &String| call.starts_with("GET ")));
        assert!(calls.iter().any(|call| call.contains("/peerix/peers")));
        assert!(calls.iter().any(|call| call.contains("/peerix/iroh/peers")));
        assert!(
            calls
                .iter()
                .any(|call| call.contains(&format!("/peerix/find/{HASH}")))
        );
        assert!(calls.iter().all(|call| !call.starts_with("POST ")));
    }

    fn answer(mut stream: TcpStream, calls: &Mutex<Vec<String>>) {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    bytes.extend_from_slice(&chunk[..count]);
                    if bytes
                        .array_windows::<4>()
                        .any(|window| window == b"\r\n\r\n")
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&bytes);
        let line = text.lines().next().unwrap_or("").to_owned();
        calls.lock().unwrap().push(line.clone());
        let path = line.split_whitespace().nth(1).unwrap_or("");
        let seen = unix_seconds(SystemTime::now());
        let body = if path.contains("/iroh/peers") {
            json!({
                "peers": [{
                    "node_id": "node-learned",
                    "peer_id": "learned-iroh",
                    "relay_url": "https://relay.example",
                    "direct_addrs": ["198.51.100.21:9"],
                    "addr": "198.51.100.21",
                    "last_seen": seen,
                }],
                "count": 1
            })
            .to_string()
        } else if path.contains("/find/") {
            json!({
                "hash": HASH,
                "providers": [{
                    "peer_id": "learned",
                    "addr": "198.51.100.20",
                    "port": 9,
                    "last_seen": seen,
                }]
            })
            .to_string()
        } else if path.contains("/peers") {
            json!({
                "peers": [{
                    "peer_id": "learned",
                    "addr": "198.51.100.20",
                    "port": 9,
                    "last_seen": seen,
                }]
            })
            .to_string()
        } else {
            json!({"error":"unexpected"}).to_string()
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
    }

    #[test]
    fn garbage_upstream_keeps_the_previous_learned_rows() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let seen = at(1_700_000_000);
        let peers = serde_json::to_vec(&json!({
            "peers": [{
                "peer_id": "learned",
                "addr": "198.51.100.20",
                "port": 9,
                "last_seen": unix_seconds(seen),
            }]
        }))
        .unwrap();
        tracker
            .refresh_with(|_| Ok(br"not-json".to_vec()), seen, "peers", "iroh")
            .unwrap_err();
        assert!(
            tracker.peers_document(seen)["peers"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        tracker
            .refresh_with(
                |url| {
                    if url == "peers" {
                        Ok(peers.clone())
                    } else {
                        Ok(br#"{"peers":[]}"#.to_vec())
                    }
                },
                seen,
                "peers",
                "iroh",
            )
            .unwrap();
        assert_eq!(
            tracker.peers_document(seen)["peers"][0]["peer_id"],
            "learned"
        );
        tracker
            .refresh_with(
                |url| {
                    if url == "peers" {
                        Ok(br"not-json".to_vec())
                    } else {
                        Ok(br#"{"nope":true}"#.to_vec())
                    }
                },
                seen,
                "peers",
                "iroh",
            )
            .unwrap_err();
        assert_eq!(
            tracker.peers_document(seen)["peers"][0]["peer_id"],
            "learned"
        );
        tracker
            .refresh_with(|_| Ok(br#"{"peers":[]}"#.to_vec()), seen, "peers", "iroh")
            .unwrap();
        assert!(
            tracker.peers_document(seen)["peers"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            tracker.iroh_document(seen)["peers"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn tracked_row_cap_rejects_a_new_peer_id() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        for index in 0..MAX_TRACKED_ROWS {
            tracker
                .record_announce(
                    format!("peer-{index}"),
                    "203.0.113.4".to_owned(),
                    1,
                    None,
                    None,
                    SystemTime::now(),
                )
                .unwrap();
        }
        let error = tracker
            .record_announce(
                "overflow".to_owned(),
                "203.0.113.4".to_owned(),
                1,
                None,
                None,
                SystemTime::now(),
            )
            .unwrap_err();
        assert_eq!(error.1, "tracker is full");
        tracker
            .record_announce(
                "peer-0".to_owned(),
                "203.0.113.9".to_owned(),
                2,
                None,
                None,
                SystemTime::now(),
            )
            .unwrap();
        assert_eq!(
            tracker.peers_document(SystemTime::now())["peers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|peer| peer["peer_id"] == "peer-0")
                .unwrap()["addr"],
            "203.0.113.9"
        );
    }

    #[test]
    fn settings_keep_the_configured_upstream() {
        let upstream: HttpUrl = "https://example.test/peerix".parse().unwrap();
        let settings = TrackerSettings {
            upstream: upstream.clone(),
            timeout: Duration::from_secs(3),
        };
        assert_eq!(settings.upstream.as_str(), "https://example.test/peerix");
        assert_eq!(settings.timeout, Duration::from_secs(3));
    }

    #[test]
    fn delta_enforces_per_peer_cap_and_allows_idempotent_updates() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let now = SystemTime::now();
        let h1 = "00000000000000000000000000000001";
        let h2 = "00000000000000000000000000000002";
        let h3 = "00000000000000000000000000000003";

        tracker
            .delta_with_limits(&json!({"peer_id":"p1","added":[h1, h2]}), now, 2, 10)
            .unwrap();
        let err = tracker
            .delta_with_limits(&json!({"peer_id":"p1","added":[h3]}), now, 2, 10)
            .unwrap_err();
        assert_eq!(err.1, "tracker is full");
        // Idempotent re-add of existing hash still succeeds.
        tracker
            .delta_with_limits(&json!({"peer_id":"p1","added":[h1]}), now, 2, 10)
            .unwrap();
        // Simultaneous remove + add stays within cap.
        tracker
            .delta_with_limits(
                &json!({"peer_id":"p1","removed":[h1],"added":[h3]}),
                now,
                2,
                10,
            )
            .unwrap();
        let state = tracker.lock();
        assert_eq!(state.total_packages, 2);
        let set = state.local_packages.get("p1").unwrap();
        assert!(!set.contains(&super::StoreHash::parse(h1).unwrap()));
        assert!(set.contains(&super::StoreHash::parse(h2).unwrap()));
        assert!(set.contains(&super::StoreHash::parse(h3).unwrap()));
    }

    #[test]
    fn package_caps_enforce_aggregate_limit_and_reclaim_on_expiry() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let h1 = "00000000000000000000000000000001";
        let h2 = "00000000000000000000000000000002";
        let h3 = "00000000000000000000000000000003";

        tracker
            .record_announce(
                "p1".to_owned(),
                "203.0.113.1".to_owned(),
                1,
                None,
                None,
                now,
            )
            .unwrap();
        tracker
            .batch_with_limits(&json!({"peer_id":"p1","hashes":[h1, h2]}), now, 10, 3)
            .unwrap();
        tracker
            .delta_with_limits(&json!({"peer_id":"p2","added":[h3]}), now, 10, 3)
            .unwrap();
        let err = tracker
            .delta_with_limits(&json!({"peer_id":"p2","added":[h1]}), now, 10, 3)
            .unwrap_err();
        assert_eq!(err.1, "tracker is full");

        // Both p1 and the unannounced p2 expire, so a new p2 delta can fit.
        let later = now + PEER_TTL + Duration::from_secs(1);
        tracker
            .delta_with_limits(&json!({"peer_id":"p2","added":[h1, h2]}), later, 10, 3)
            .unwrap();
        let state = tracker.lock();
        assert!(!state.local_peers.contains_key("p1"));
        assert!(!state.local_packages.contains_key("p1"));
        assert_eq!(state.total_packages, 2);
        assert!(!state.local_packages["p2"].contains(&super::StoreHash::parse(h3).unwrap()));
    }

    #[test]
    fn cached_peers_and_iroh_match_fresh_serialization_byte_for_byte() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let seen = at(1_700_000_000);
        let peers_upstream = serde_json::to_vec(&json!({
            "peers": [
                {
                    "peer_id": "zeta",
                    "addr": "198.51.100.3",
                    "port": 5003,
                    "last_seen": unix_seconds(seen),
                },
                {
                    "peer_id": "alpha",
                    "addr": "198.51.100.1",
                    "port": 5001,
                    "last_seen": unix_seconds(seen),
                },
                {
                    "peer_id": "expired-shadow",
                    "addr": "198.51.100.4",
                    "port": 5004,
                    "last_seen": unix_seconds(seen),
                },
            ]
        }))
        .unwrap();
        let iroh_upstream = serde_json::to_vec(&json!({
            "peers": [
                {
                    "node_id": "node-b",
                    "peer_id": "zeta",
                    "addr": "198.51.100.3",
                    "direct_addrs": [],
                    "last_seen": unix_seconds(seen),
                },
                {
                    "node_id": "node-shadowed",
                    "peer_id": "alpha",
                    "relay_url": "https://relay.example/old",
                    "direct_addrs": ["198.51.100.1:5001"],
                    "addr": "198.51.100.1",
                    "last_seen": unix_seconds(seen),
                },
            ]
        }))
        .unwrap();
        tracker
            .refresh_with(
                |url| {
                    if url == "iroh" {
                        Ok(iroh_upstream.clone())
                    } else {
                        Ok(peers_upstream.clone())
                    }
                },
                seen,
                "peers",
                "iroh",
            )
            .unwrap();
        tracker
            .record_announce(
                "alpha".to_owned(),
                "203.0.113.1".to_owned(),
                6001,
                Some(vec![super::StoreHash::parse(HASH).unwrap()]),
                Some("12D3KooWlocal".to_owned()),
                seen,
            )
            .unwrap();
        // Insert an expired local peer directly so learned row with the same ID stays visible.
        tracker.lock().local_peers.insert(
            "expired-shadow".to_owned(),
            super::PeerRow {
                addr: "203.0.113.4".to_owned(),
                port: 6004,
                last_seen: seen - PEER_TTL - Duration::from_secs(1),
                libp2p_peer_id: None,
            },
        );
        tracker
            .announce_iroh(
                &exchange_request(&post(
                    "/peerix/iroh/announce",
                    "X-Real-IP: 203.0.113.1\r\nContent-Type: application/json\r\n",
                    &json!({
                        "node_id": "node-a",
                        "peer_id": "alpha",
                        "relay_url": "https://relay.example/new",
                        "direct_addrs": ["203.0.113.1:6001"],
                    })
                    .to_string(),
                )),
                &json!({
                    "node_id": "node-a",
                    "peer_id": "alpha",
                    "relay_url": "https://relay.example/new",
                    "direct_addrs": ["203.0.113.1:6001"],
                }),
                seen,
            )
            .unwrap();

        let expected_peers = json!({
            "peers": [
                {
                    "addr": "203.0.113.1",
                    "last_seen": unix_seconds(seen),
                    "peer_id": "alpha",
                    "port": 6001,
                },
                {
                    "addr": "198.51.100.4",
                    "last_seen": unix_seconds(seen),
                    "peer_id": "expired-shadow",
                    "port": 5004,
                },
                {
                    "addr": "198.51.100.3",
                    "last_seen": unix_seconds(seen),
                    "peer_id": "zeta",
                    "port": 5003,
                },
            ]
        })
        .to_string();
        let expected_iroh = json!({
            "count": 2,
            "peers": [
                {
                    "addr": "203.0.113.1",
                    "direct_addrs": ["203.0.113.1:6001"],
                    "last_seen": unix_seconds(seen),
                    "node_id": "node-a",
                    "peer_id": "alpha",
                    "relay_url": "https://relay.example/new",
                },
                {
                    "addr": "198.51.100.3",
                    "direct_addrs": [],
                    "last_seen": unix_seconds(seen),
                    "node_id": "node-b",
                    "peer_id": "zeta",
                    "relay_url": Value::Null,
                },
            ]
        })
        .to_string();
        let expected_providers = json!({
            "hash": HASH,
            "providers": [
                {
                    "addr": "203.0.113.1",
                    "last_seen": unix_seconds(seen),
                    "libp2p_peer_id": "12D3KooWlocal",
                    "peer_id": "alpha",
                    "port": 6001,
                }
            ]
        })
        .to_string();

        let peers_first = tracker.peers_json(seen);
        let peers_second = tracker.peers_json(seen);
        assert!(Arc::ptr_eq(&peers_first, &peers_second));
        assert_eq!(&*peers_first, expected_peers);
        let fresh_peers = super::build_peers_json(&tracker.lock(), seen).0;
        assert_eq!(&*peers_first, &*fresh_peers);

        let iroh_first = tracker.iroh_json(seen);
        let iroh_second = tracker.iroh_json(seen);
        assert!(Arc::ptr_eq(&iroh_first, &iroh_second));
        assert_eq!(&*iroh_first, expected_iroh);
        let fresh_iroh = super::build_iroh_json(&tracker.lock(), seen).0;
        assert_eq!(&*iroh_first, &*fresh_iroh);

        assert_eq!(tracker.providers_json(HASH, seen), expected_providers);
    }

    #[test]
    fn announce_and_refresh_invalidate_cached_documents() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let seen = at(1_700_000_000);

        let peers_empty = tracker.peers_json(seen);
        let iroh_empty = tracker.iroh_json(seen);
        assert!(Arc::ptr_eq(&peers_empty, &tracker.peers_json(seen)));
        assert!(Arc::ptr_eq(&iroh_empty, &tracker.iroh_json(seen)));

        tracker
            .record_announce(
                "local-1".to_owned(),
                "203.0.113.1".to_owned(),
                5001,
                None,
                None,
                seen,
            )
            .unwrap();
        assert!(tracker.lock().cached_peers.is_none());
        assert!(tracker.lock().cached_iroh.is_some());
        let peers_after_announce = tracker.peers_json(seen);
        assert!(!Arc::ptr_eq(&peers_empty, &peers_after_announce));
        assert_eq!(
            json_body(&peers_after_announce)["peers"][0]["peer_id"],
            "local-1"
        );
        assert!(Arc::ptr_eq(&iroh_empty, &tracker.iroh_json(seen)));

        let iroh_body = json!({"node_id":"node-1","peer_id":"local-1","direct_addrs":[]});
        tracker
            .announce_iroh(
                &exchange_request(&post(
                    "/peerix/iroh/announce",
                    "X-Real-IP: 203.0.113.1\r\nContent-Type: application/json\r\n",
                    &iroh_body.to_string(),
                )),
                &iroh_body,
                seen,
            )
            .unwrap();
        assert!(tracker.lock().cached_iroh.is_none());
        assert!(tracker.lock().cached_peers.is_some());
        let iroh_after_announce = tracker.iroh_json(seen);
        assert!(!Arc::ptr_eq(&iroh_empty, &iroh_after_announce));
        assert_eq!(json_body(&iroh_after_announce)["count"], 1);

        let peers_upstream = serde_json::to_vec(&json!({
            "peers": [{
                "peer_id": "learned-1",
                "addr": "198.51.100.1",
                "port": 9,
                "last_seen": unix_seconds(seen),
            }]
        }))
        .unwrap();
        let iroh_upstream = serde_json::to_vec(&json!({
            "peers": [{
                "node_id": "node-learned",
                "peer_id": "learned-2",
                "addr": "198.51.100.2",
                "direct_addrs": [],
                "last_seen": unix_seconds(seen),
            }]
        }))
        .unwrap();
        tracker
            .refresh_with(
                |url| {
                    if url == "iroh" {
                        Ok(iroh_upstream.clone())
                    } else {
                        Ok(peers_upstream.clone())
                    }
                },
                seen,
                "peers",
                "iroh",
            )
            .unwrap();
        assert!(tracker.lock().cached_peers.is_none());
        assert!(tracker.lock().cached_iroh.is_none());
        let refreshed_peers = tracker.peers_json(seen);
        let refreshed_iroh = tracker.iroh_json(seen);
        assert_eq!(
            json_body(&refreshed_peers)["peers"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(json_body(&refreshed_iroh)["count"], 2);

        // Pruning expired local peers invalidates cached_peers.
        tracker
            .lock()
            .prune_expired_local_peers(seen + PEER_TTL + Duration::from_secs(1));
        assert!(tracker.lock().cached_peers.is_none());
    }

    #[test]
    fn cached_documents_expire_at_earliest_peer_ttl() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let t0 = at(1_700_000_000);
        let t1 = t0 + Duration::from_secs(60);

        tracker
            .record_announce(
                "early".to_owned(),
                "203.0.113.1".to_owned(),
                5001,
                None,
                None,
                t0,
            )
            .unwrap();
        tracker
            .record_announce(
                "late".to_owned(),
                "203.0.113.2".to_owned(),
                5002,
                None,
                None,
                t1,
            )
            .unwrap();
        let early_iroh = json!({"node_id":"node-early","peer_id":"early","direct_addrs":[]});
        let late_iroh = json!({"node_id":"node-late","peer_id":"late","direct_addrs":[]});
        tracker
            .announce_iroh(
                &exchange_request(&post(
                    "/peerix/iroh/announce",
                    "X-Real-IP: 203.0.113.1\r\nContent-Type: application/json\r\n",
                    &early_iroh.to_string(),
                )),
                &early_iroh,
                t0,
            )
            .unwrap();
        tracker
            .announce_iroh(
                &exchange_request(&post(
                    "/peerix/iroh/announce",
                    "X-Real-IP: 203.0.113.2\r\nContent-Type: application/json\r\n",
                    &late_iroh.to_string(),
                )),
                &late_iroh,
                t1,
            )
            .unwrap();

        let peers_t1 = tracker.peers_json(t1);
        let iroh_t1 = tracker.iroh_json(t1);
        assert_eq!(
            tracker.lock().cached_peers.as_ref().unwrap().expires_at,
            Some(t0 + PEER_TTL)
        );
        assert_eq!(
            tracker.lock().cached_iroh.as_ref().unwrap().expires_at,
            Some(t0 + PEER_TTL)
        );

        let before_expiry = t0 + PEER_TTL - Duration::from_secs(1);
        assert!(Arc::ptr_eq(&peers_t1, &tracker.peers_json(before_expiry)));
        assert!(Arc::ptr_eq(&iroh_t1, &tracker.iroh_json(before_expiry)));

        let after_expiry = t0 + PEER_TTL + Duration::from_secs(1);
        let peers_after = tracker.peers_json(after_expiry);
        let iroh_after = tracker.iroh_json(after_expiry);
        assert!(!Arc::ptr_eq(&peers_t1, &peers_after));
        assert!(!Arc::ptr_eq(&iroh_t1, &iroh_after));

        let peers_val = json_body(&peers_after);
        assert_eq!(peers_val["peers"].as_array().unwrap().len(), 1);
        assert_eq!(peers_val["peers"][0]["peer_id"], "late");
        assert_eq!(
            tracker.lock().cached_peers.as_ref().unwrap().expires_at,
            Some(t1 + PEER_TTL)
        );

        let iroh_val = json_body(&iroh_after);
        assert_eq!(iroh_val["count"], 1);
        assert_eq!(iroh_val["peers"][0]["node_id"], "node-late");
        assert_eq!(
            tracker.lock().cached_iroh.as_ref().unwrap().expires_at,
            Some(t1 + PEER_TTL)
        );
    }

    fn read_http_head(stream: &mut TcpStream) -> Option<String> {
        let mut bytes = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => return None,
                Ok(count) => {
                    bytes.extend_from_slice(&chunk[..count]);
                    if bytes
                        .array_windows::<4>()
                        .any(|window| window == b"\r\n\r\n")
                    {
                        let text = String::from_utf8_lossy(&bytes);
                        return Some(text.lines().next().unwrap_or("").to_owned());
                    }
                }
                Err(_) => return None,
            }
        }
    }

    #[test]
    fn find_document_reuses_keep_alive_connection_and_retries_stale_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_by_server = Arc::clone(&accepted);
        let server = thread::spawn(move || {
            let seen = unix_seconds(at(1_700_000_000));
            let providers_body = |peer_id: &str| {
                json!({
                    "hash": HASH,
                    "providers": [{
                        "peer_id": peer_id,
                        "addr": "198.51.100.30",
                        "port": 5102,
                        "last_seen": seen,
                    }]
                })
                .to_string()
            };

            let (mut conn1, _) = listener.accept().unwrap();
            accepted_by_server.fetch_add(1, Ordering::SeqCst);
            conn1
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            for peer_id in ["first", "second"] {
                let line = read_http_head(&mut conn1).expect("keep-alive request");
                assert!(line.starts_with(&format!("GET /peerix/find/{HASH} ")));
                let body = providers_body(peer_id);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                conn1.write_all(response.as_bytes()).unwrap();
            }
            // Drop the pooled socket cleanly after receiving the third request so
            // get_retrying_stale_reset exercises a single transparent retry.
            let line = read_http_head(&mut conn1).expect("third request on pooled socket");
            assert!(line.starts_with(&format!("GET /peerix/find/{HASH} ")));
            drop(conn1);

            let (mut conn2, _) = listener.accept().unwrap();
            accepted_by_server.fetch_add(1, Ordering::SeqCst);
            conn2
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let line = read_http_head(&mut conn2).expect("retried request");
            assert!(line.starts_with(&format!("GET /peerix/find/{HASH} ")));
            let body = providers_body("third");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            conn2.write_all(response.as_bytes()).unwrap();
        });

        let now = at(1_700_000_000);
        let tracker = tracker(&format!("http://{address}/peerix"));

        let first = json_body(&tracker.find_document(HASH, now));
        assert_eq!(first["providers"][0]["peer_id"], "first");
        let second = json_body(&tracker.find_document(HASH, now));
        assert_eq!(second["providers"][0]["peer_id"], "second");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "two consecutive find_document calls should reuse one keep-alive connection"
        );

        let third = json_body(&tracker.find_document(HASH, now));
        assert_eq!(third["providers"][0]["peer_id"], "third");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "stale keep-alive EOF should retry once on a new connection"
        );
        server.join().unwrap();
    }

    fn assert_provider_index_consistent(state: &super::State) {
        let mut expected: std::collections::HashMap<
            super::StoreHash,
            std::collections::HashSet<String>,
        > = std::collections::HashMap::new();
        let mut total = 0;
        for (peer_id, hashes) in &state.local_packages {
            assert!(
                !hashes.is_empty(),
                "local_packages leaked empty set for {peer_id}"
            );
            total += hashes.len();
            for hash in hashes {
                expected.entry(*hash).or_default().insert(peer_id.clone());
            }
        }
        assert_eq!(state.total_packages, total);
        assert_eq!(state.local_providers, expected);
        assert!(
            state
                .local_providers
                .values()
                .all(|peers| !peers.is_empty()),
            "local_providers leaked empty bucket"
        );
    }

    fn provider_ids(doc: &Value) -> Vec<&str> {
        doc["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["peer_id"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn local_providers_index_stays_consistent_across_mutations_and_expiry() {
        let tracker = tracker("http://127.0.0.1:9/peerix");
        let t0 = at(1_700_000_000);
        let t1 = t0 + Duration::from_secs(60);
        let h1 = "00000000000000000000000000000001";
        let h2 = "00000000000000000000000000000002";
        let h3 = "00000000000000000000000000000003";
        let h4 = "00000000000000000000000000000004";
        let sh1 = super::StoreHash::parse(h1).unwrap();
        let sh2 = super::StoreHash::parse(h2).unwrap();
        let sh3 = super::StoreHash::parse(h3).unwrap();
        let sh4 = super::StoreHash::parse(h4).unwrap();

        // Announce with packages and verify reverse index + sorted provider lookup.
        tracker
            .record_announce(
                "p2".to_owned(),
                "203.0.113.2".to_owned(),
                5002,
                Some(vec![sh2, sh3]),
                Some("12D3KooWp2".to_owned()),
                t0,
            )
            .unwrap();
        tracker
            .record_announce(
                "p1".to_owned(),
                "203.0.113.1".to_owned(),
                5001,
                Some(vec![sh1, sh2]),
                None,
                t0,
            )
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        assert_eq!(
            provider_ids(&tracker.providers_document(h2, t0)),
            vec!["p1", "p2"]
        );

        // Re-announce with None keeps existing packages; replacing drops removed hash from index.
        tracker
            .record_announce(
                "p1".to_owned(),
                "203.0.113.1".to_owned(),
                5001,
                None,
                None,
                t0,
            )
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        tracker
            .record_announce(
                "p1".to_owned(),
                "203.0.113.1".to_owned(),
                5001,
                Some(vec![sh1, sh3]),
                None,
                t0,
            )
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        assert_eq!(
            provider_ids(&tracker.providers_document(h2, t0)),
            vec!["p2"]
        );
        assert_eq!(
            provider_ids(&tracker.providers_document(h3, t0)),
            vec!["p1", "p2"]
        );

        // Batch replacement drops old hashes and removes empty buckets.
        tracker
            .batch(&json!({"peer_id": "p1", "hashes": [h2]}), t0)
            .unwrap();
        {
            let state = tracker.lock();
            assert_provider_index_consistent(&state);
            assert!(!state.local_providers.contains_key(&sh1));
        }

        // Pending (unannounced) peer is indexed but hidden from providers_document.
        tracker
            .batch(&json!({"peer_id": "orphan", "hashes": [h1, h4]}), t0)
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        assert!(provider_ids(&tracker.providers_document(h1, t0)).is_empty());

        // Rejected over-cap batch updates must not mutate local_providers.
        let err = tracker
            .batch_with_limits(&json!({"peer_id": "p1", "hashes": [h1, h2, h3]}), t0, 2, 10)
            .unwrap_err();
        assert_eq!(err.1, "too many hashes");
        assert_provider_index_consistent(&tracker.lock());
        assert_eq!(
            provider_ids(&tracker.providers_document(h2, t0)),
            vec!["p1", "p2"]
        );
        let err = tracker
            .batch_with_limits(&json!({"peer_id": "p1", "hashes": [h1, h2, h3]}), t0, 10, 5)
            .unwrap_err();
        assert_eq!(err.1, "tracker is full");
        assert_provider_index_consistent(&tracker.lock());
        assert_eq!(
            provider_ids(&tracker.providers_document(h2, t0)),
            vec!["p1", "p2"]
        );

        // Empty batch removes peer completely.
        tracker
            .batch(&json!({"peer_id": "p1", "hashes": []}), t0)
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        assert_eq!(
            provider_ids(&tracker.providers_document(h2, t0)),
            vec!["p2"]
        );

        // Delta add, idempotent re-add, overlapping add+remove, remove nonexistent.
        tracker
            .delta(&json!({"peer_id": "p2", "added": [h1]}), t0)
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        tracker
            .delta(&json!({"peer_id": "p2", "added": [h1]}), t0)
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        tracker
            .delta(
                &json!({"peer_id": "p2", "added": [h1, h3], "removed": [h1]}),
                t0,
            )
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());
        assert_eq!(
            provider_ids(&tracker.providers_document(h1, t0)),
            vec!["p2"]
        );

        // Rejected over-cap delta (per-peer and aggregate) must not mutate local_providers.
        let err = tracker
            .delta_with_limits(
                &json!({"peer_id": "p2", "added": [h4], "removed": [h1]}),
                t0,
                2,
                10,
            )
            .unwrap_err();
        assert_eq!(err.1, "tracker is full");
        assert_provider_index_consistent(&tracker.lock());
        let err = tracker
            .delta_with_limits(&json!({"peer_id": "p2", "added": [h4]}), t0, 10, 5)
            .unwrap_err();
        assert_eq!(err.1, "tracker is full");
        assert_provider_index_consistent(&tracker.lock());
        assert_eq!(
            provider_ids(&tracker.providers_document(h1, t0)),
            vec!["p2"]
        );
        assert!(provider_ids(&tracker.providers_document(h4, t0)).is_empty());

        // Removing a hash shared with orphan leaves orphan in the bucket; removing nonexistent is a no-op.
        tracker
            .delta(&json!({"peer_id": "p2", "removed": [h1, h4]}), t0)
            .unwrap();
        {
            let state = tracker.lock();
            assert_provider_index_consistent(&state);
            assert_eq!(state.local_providers[&sh1].len(), 1);
            assert!(state.local_providers[&sh1].contains("orphan"));
        }

        // Removing remaining hashes drops peer and cleans up empty buckets.
        tracker
            .delta(&json!({"peer_id": "p2", "removed": [h2, h3]}), t0)
            .unwrap();
        {
            let state = tracker.lock();
            assert_provider_index_consistent(&state);
            assert!(!state.local_packages.contains_key("p2"));
            assert!(!state.local_providers.contains_key(&sh2));
            assert!(!state.local_providers.contains_key(&sh3));
        }

        // TTL expiry cleans up both expired_pending (orphan) and expired local_peers (p1).
        tracker
            .record_announce(
                "p1".to_owned(),
                "203.0.113.1".to_owned(),
                5001,
                Some(vec![sh1, sh2]),
                None,
                t0,
            )
            .unwrap();
        tracker
            .record_announce(
                "p2".to_owned(),
                "203.0.113.2".to_owned(),
                5002,
                Some(vec![sh2, sh3]),
                None,
                t1,
            )
            .unwrap();
        assert_provider_index_consistent(&tracker.lock());

        let after_t0 = t0 + PEER_TTL + Duration::from_secs(1);
        tracker.lock().prune_expired_local_peers(after_t0);
        {
            let state = tracker.lock();
            assert_provider_index_consistent(&state);
            assert!(!state.local_packages.contains_key("orphan"));
            assert!(!state.local_packages.contains_key("p1"));
            assert!(!state.local_providers.contains_key(&sh1));
            assert!(!state.local_providers.contains_key(&sh4));
            assert_eq!(state.local_providers[&sh2].len(), 1);
            assert!(state.local_providers[&sh2].contains("p2"));
        }
        assert!(provider_ids(&tracker.providers_document(h1, after_t0)).is_empty());
        assert_eq!(
            provider_ids(&tracker.providers_document(h2, after_t0)),
            vec!["p2"]
        );

        // Freshness filtering still hides stale local rows prior to pruning.
        let after_t1 = t1 + PEER_TTL + Duration::from_secs(1);
        assert!(provider_ids(&tracker.providers_document(h2, after_t1)).is_empty());

        tracker.lock().prune_expired_local_peers(after_t1);
        {
            let state = tracker.lock();
            assert_provider_index_consistent(&state);
            assert!(state.local_packages.is_empty());
            assert!(state.local_providers.is_empty());
            assert_eq!(state.total_packages, 0);
        }
    }
}
