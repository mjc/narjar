use std::{
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use clap::Args;
use clap::ValueEnum;
use narjar::object::WireEncoding;

use crate::cache::{
    narinfo::TrustedPublicKeys,
    storage::{StorageBackend, SupportedStorageBackend, UnsupportedStorageBackend},
};
#[cfg(unix)]
use crate::native_store::NativeStoreSettings;
use crate::{http_url::HttpUrl, read_through::EdgeSettings};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NativeStoreOptions<'a> {
    pub(crate) store_dir: Option<&'a std::path::Path>,
    pub(crate) state_dir: Option<&'a std::path::Path>,
    pub(crate) roots_dir: Option<&'a std::path::Path>,
    pub(crate) min_lease_seconds: Option<NonZeroU64>,
    pub(crate) signing_key_file: Option<&'a std::path::Path>,
}

#[derive(Debug)]
pub(crate) struct ServeConfig {
    pub(crate) hosting: crate::discovery::hosting::HostingConfig,
    pub(crate) track_access: bool,
    pub(crate) data_dir: PathBuf,
    pub(crate) listen: SocketAddr,
    pub(crate) workers: NonZeroUsize,
    pub(crate) max_in_flight: NonZeroUsize,
    pub(crate) max_nar_bytes: NonZeroU64,
    pub(crate) max_encoded_nar_bytes: NonZeroU64,
    pub(crate) max_decoder_memory_bytes: NonZeroU64,
    pub(crate) min_free_bytes: u64,
    pub(crate) shutdown_grace_seconds: NonZeroU64,
    pub(crate) io_timeout_seconds: NonZeroU64,
    pub(crate) request_timeout_seconds: NonZeroU64,
    pub(crate) source: ServeSource,
    pub(crate) stats_inventory_interval_seconds: Option<NonZeroU64>,
    pub(crate) stats_filesystem_sample: Option<PathBuf>,
    #[cfg(unix)]
    pub(crate) peer_share: Option<crate::peer_share::PeerShareSettings>,
    pub(crate) peerix_tracker: Option<crate::peerix_tracker::TrackerSettings>,
    #[cfg(unix)]
    pub(crate) peerix_endpoint: Option<crate::peerix_endpoint::EndpointSettings>,
    #[cfg(unix)]
    pub(crate) peerix_discovery: Option<crate::peerix_discovery::Settings>,
    #[cfg(unix)]
    pub(crate) store_mesh: Option<crate::store_mesh::MeshSettings>,
    #[cfg(unix)]
    pub(crate) peer_read_through: bool,
}

/// Prepared source selection; native-store output is inherently flat/raw.
#[derive(Debug)]
pub(crate) enum ServeSource {
    FlatCache {
        storage_backend: SupportedStorageBackend,
        egress_compression: WireEncoding,
    },
    #[cfg(unix)]
    NativeStore(NativeStoreSettings),
    ReadThrough {
        storage_backend: SupportedStorageBackend,
        settings: EdgeSettings,
    },
}

impl ServeConfig {
    pub(crate) const fn storage_backend(&self) -> SupportedStorageBackend {
        self.source.storage_backend()
    }

    pub(crate) const fn egress_compression(&self) -> WireEncoding {
        self.source.egress_compression()
    }
}

impl ServeSource {
    fn minimum_advertisement_lease(&self) -> Option<u64> {
        match self {
            Self::FlatCache { .. } => None,
            Self::ReadThrough { settings, .. } => Some(settings.lease_seconds.get()),
            #[cfg(unix)]
            Self::NativeStore(settings) => Some(settings.minimum_advertisement_lease()),
        }
    }
    pub(crate) fn prepare_edge_storage(
        storage_backend: StorageBackend,
        egress_compression: WireEncoding,
        native: NativeStoreOptions<'_>,
    ) -> Result<SupportedStorageBackend, SourcePreparationError> {
        let cache = Self::prepare(
            ServeSourceChoice::FlatCache,
            storage_backend,
            egress_compression,
            native,
        )?;
        Ok(cache.storage_backend())
    }

    pub(crate) fn prepare(
        choice: ServeSourceChoice,
        storage_backend: StorageBackend,
        egress_compression: WireEncoding,
        native: NativeStoreOptions<'_>,
    ) -> Result<Self, SourcePreparationError> {
        match (choice, native) {
            #[cfg(windows)]
            (ServeSourceChoice::NativeStore, _) => Err(SourcePreparationError::NativeUnavailable),
            (
                ServeSourceChoice::FlatCache,
                NativeStoreOptions {
                    store_dir: None,
                    state_dir: None,
                    roots_dir: None,
                    min_lease_seconds: None,
                    signing_key_file: None,
                },
            ) => Ok(Self::FlatCache {
                storage_backend: SupportedStorageBackend::try_from(storage_backend)
                    .map_err(SourcePreparationError::UnsupportedBackend)?,
                egress_compression,
            }),
            (ServeSourceChoice::FlatCache, _) => Err(SourcePreparationError::NativeOptionsForCache),
            #[cfg(unix)]
            (
                ServeSourceChoice::NativeStore,
                NativeStoreOptions {
                    store_dir: Some(store_dir),
                    state_dir: Some(state_dir),
                    roots_dir: Some(roots_dir),
                    min_lease_seconds: Some(min_lease_seconds),
                    signing_key_file,
                },
            ) => match (egress_compression, storage_backend) {
                (WireEncoding::Raw, StorageBackend::Flat)
                    if store_dir != std::path::Path::new("/nix/store") =>
                {
                    Err(SourcePreparationError::NativeStoreDirectory)
                }
                (WireEncoding::Raw, StorageBackend::Flat) => Ok(Self::NativeStore(
                    NativeStoreSettings::new(
                        store_dir.to_owned(),
                        state_dir.to_owned(),
                        roots_dir.to_owned(),
                        min_lease_seconds,
                    )
                    .with_signing_key_file(signing_key_file),
                )),
                (WireEncoding::Raw, StorageBackend::Chunked) => {
                    Err(SourcePreparationError::NativeChunkedBackend)
                }
                (WireEncoding::Compressed(_), _) => {
                    Err(SourcePreparationError::NativeCompressedOutput)
                }
            },
            #[cfg(unix)]
            (ServeSourceChoice::NativeStore, _) => {
                Err(SourcePreparationError::MissingNativeOptions)
            }
            (ServeSourceChoice::ReadThrough, _) => Err(SourcePreparationError::MissingEdgeUpstream),
        }
    }

    pub(crate) const fn storage_backend(&self) -> SupportedStorageBackend {
        match self {
            Self::FlatCache {
                storage_backend, ..
            } => *storage_backend,
            Self::ReadThrough {
                storage_backend, ..
            } => *storage_backend,
            #[cfg(unix)]
            Self::NativeStore(_) => SupportedStorageBackend::FLAT,
        }
    }

    pub(crate) const fn egress_compression(&self) -> WireEncoding {
        match self {
            Self::FlatCache {
                egress_compression, ..
            } => *egress_compression,
            #[cfg(unix)]
            Self::NativeStore(_) => WireEncoding::Raw,
            Self::ReadThrough { settings, .. } => settings.egress_compression,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum SourcePreparationError {
    #[cfg(windows)]
    #[error(
        "native Nix store serving is not supported on Windows; choose --serve-source flat-cache"
    )]
    NativeUnavailable,
    #[error("read-through source requires --edge-upstream")]
    MissingEdgeUpstream,
    #[error("edge upstream options require --serve-source read-through")]
    EdgeOptionsForOtherSource,
    #[error("read-through source requires at least two HTTP workers and connection admissions")]
    EdgeRequestCapacityTooSmall,
    #[error("native-store HTTP serving requires --native-store-dir /nix/store")]
    NativeStoreDirectory,
    #[error("native-store options require --serve-source native-store")]
    NativeOptionsForCache,
    #[error(
        "native-store source requires --native-store-dir, --native-state-dir, --native-roots-dir, and --native-min-lease-seconds"
    )]
    MissingNativeOptions,
    #[error("native-store source requires uncompressed output (--egress-compression none)")]
    NativeCompressedOutput,
    #[error(
        "native-store source requires the flat storage backend during initial raw output support"
    )]
    NativeChunkedBackend,
    #[error("{0}")]
    UnsupportedBackend(#[source] UnsupportedStorageBackend),
}

impl SourcePreparationError {
    pub(crate) const fn doctor_detail(self) -> &'static str {
        match self {
            #[cfg(windows)]
            Self::NativeUnavailable => "native Nix store serving is unavailable on Windows",
            Self::MissingEdgeUpstream => "required edge upstream is missing",
            Self::EdgeOptionsForOtherSource => "edge options require read-through selection",
            Self::EdgeRequestCapacityTooSmall => {
                "read-through source requires two workers and connection admissions"
            }
            Self::NativeStoreDirectory => {
                "native serving requires the standard /nix/store directory"
            }
            Self::NativeOptionsForCache => "native source options require native-store selection",
            Self::MissingNativeOptions => "required native source options are missing",
            Self::NativeCompressedOutput | Self::NativeChunkedBackend => {
                "native source requires raw output and flat storage"
            }
            Self::UnsupportedBackend(_) => "storage backend is unsupported on this platform",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum ServeSourceChoice {
    #[default]
    FlatCache,
    NativeStore,
    ReadThrough,
}

impl ServeSourceChoice {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::FlatCache => "flat-cache",
            Self::NativeStore => "native-store",
            Self::ReadThrough => "read-through",
        }
    }
}

#[derive(Args)]
pub(crate) struct ServeArgs {
    #[command(flatten)]
    hosting: crate::discovery::hosting::HostingArgs,
    /// Record coalesced read-use hints for last-use GC ordering.
    #[arg(long, env = "NARJAR_TRACK_ACCESS")]
    track_access: bool,
    #[arg(long, env = "NARJAR_DATA_DIR", value_parser = non_empty_path)]
    data_dir: PathBuf,
    #[arg(long, env = "NARJAR_LISTEN", default_value = "127.0.0.1:5000")]
    listen: SocketAddr,
    #[arg(long, env = "NARJAR_WORKERS", default_value_t = NonZeroUsize::new(8).unwrap())]
    workers: NonZeroUsize,
    #[arg(long, env = "NARJAR_MAX_IN_FLIGHT", default_value_t = NonZeroUsize::new(64).unwrap())]
    max_in_flight: NonZeroUsize,
    #[arg(long, env = "NARJAR_MAX_NAR_BYTES", default_value_t = NonZeroU64::new(17_179_869_184).unwrap())]
    max_nar_bytes: NonZeroU64,
    #[arg(long, env = "NARJAR_MAX_ENCODED_NAR_BYTES", default_value_t = NonZeroU64::new(17_179_869_184).unwrap())]
    max_encoded_nar_bytes: NonZeroU64,
    #[arg(long, env = "NARJAR_MAX_DECODER_MEMORY_BYTES", default_value_t = NonZeroU64::new(134_217_728).unwrap())]
    max_decoder_memory_bytes: NonZeroU64,
    #[arg(long, env = "NARJAR_MIN_FREE_BYTES", default_value_t = 1_073_741_824)]
    min_free_bytes: u64,
    #[arg(
        long,
        env = "NARJAR_SHUTDOWN_GRACE_SECONDS",
        default_value_t = NonZeroU64::new(30).unwrap()
    )]
    shutdown_grace_seconds: NonZeroU64,
    #[arg(
        long,
        env = "NARJAR_IO_TIMEOUT_SECONDS",
        default_value_t = NonZeroU64::new(30).unwrap()
    )]
    io_timeout_seconds: NonZeroU64,
    /// Maximum total duration of one request, including time spent making progress.
    #[arg(
        long,
        env = "NARJAR_REQUEST_TIMEOUT_SECONDS",
        default_value_t = NonZeroU64::new(3600).unwrap()
    )]
    request_timeout_seconds: NonZeroU64,
    #[arg(long, env = "NARJAR_EGRESS_COMPRESSION", default_value = "none")]
    egress_compression: WireEncoding,
    #[arg(long, env = "NARJAR_STORAGE_BACKEND", default_value = "flat")]
    storage_backend: StorageBackend,
    #[arg(
        long = "serve-source",
        env = "NARJAR_SERVE_SOURCE",
        default_value = "flat-cache"
    )]
    source: ServeSourceChoice,
    /// Upstream cache URL. Download and verify each NAR before returning its narinfo.
    #[arg(
        long = "edge-upstream",
        env = "NARJAR_EDGE_UPSTREAM",
        value_delimiter = ','
    )]
    edge_upstream: Vec<HttpUrl>,
    /// Public key scoped to an upstream URL, in URL#NAME:BASE64 form. Repeat for each key.
    #[arg(long = "edge-upstream-key", env = "NARJAR_EDGE_UPSTREAM_KEY")]
    edge_upstream_key: Vec<String>,
    /// Accept authenticated local Nix push uploads in addition to upstream read-through.
    #[arg(long, env = "NARJAR_EDGE_WRITABLE", requires = "edge_upstream")]
    edge_writable: bool,
    /// Seconds GC must retain a NAR after returning its narinfo. Default: 60 days plus one hour.
    #[arg(
        long,
        env = "NARJAR_EDGE_LEASE_SECONDS",
        default_value = "5187600",
        requires = "edge_upstream"
    )]
    edge_lease_seconds: NonZeroU64,
    /// Maximum number of simultaneous downloads from the upstream cache.
    #[arg(
        long,
        env = "NARJAR_EDGE_MAX_FILLS",
        default_value = "4",
        requires = "edge_upstream"
    )]
    edge_max_fills: NonZeroUsize,
    /// Timeout in seconds for connecting, idle network I/O or waiting for another request's download.
    #[arg(
        long,
        env = "NARJAR_EDGE_TIMEOUT_SECONDS",
        default_value = "30",
        requires = "edge_upstream"
    )]
    edge_timeout_seconds: NonZeroU64,
    /// Total upstream download timeout in seconds, including time spent making progress.
    #[arg(
        long,
        env = "NARJAR_EDGE_FILL_TIMEOUT_SECONDS",
        default_value = "3600",
        requires = "edge_upstream"
    )]
    edge_fill_timeout_seconds: NonZeroU64,
    /// Seconds to cache upstream misses and failures, capped at 60.
    #[arg(
        long,
        env = "NARJAR_EDGE_NEGATIVE_TTL_SECONDS",
        default_value = "1",
        requires = "edge_upstream"
    )]
    edge_negative_ttl_seconds: NonZeroU64,
    #[arg(long, env = "NARJAR_NATIVE_STORE_DIR", value_parser = non_empty_path)]
    native_store_dir: Option<PathBuf>,
    #[arg(long, env = "NARJAR_NATIVE_STATE_DIR", value_parser = non_empty_path)]
    native_state_dir: Option<PathBuf>,
    #[arg(long, env = "NARJAR_NATIVE_ROOTS_DIR", value_parser = non_empty_path)]
    native_roots_dir: Option<PathBuf>,
    #[arg(long, env = "NARJAR_NATIVE_MIN_LEASE_SECONDS")]
    native_min_lease_seconds: Option<NonZeroU64>,
    /// Nix secret key used to sign native paths without a reusable trusted signature.
    #[arg(long, env = "NARJAR_NATIVE_SIGNING_KEY_FILE", value_parser = non_empty_path)]
    native_signing_key_file: Option<PathBuf>,
    /// Nix store whose paths may be offered to peers. Unset leaves peer sharing off.
    #[arg(long, env = "NARJAR_PEER_SHARE_STORE", value_parser = non_empty_path)]
    peer_share_store: Option<PathBuf>,
    /// Upstream cache whose narinfo must match a path before it is offered.
    #[arg(long, env = "NARJAR_PEER_SHARE_UPSTREAM")]
    peer_share_upstream: Option<HttpUrl>,
    /// Offer every path in the peer share store. Paths the upstream does not have are signed.
    #[arg(long, env = "NARJAR_PEER_SHARE_PUBLISH_ALL")]
    peer_share_publish_all: bool,
    /// Nix secret key for paths offered with --peer-share-publish-all.
    #[arg(long, env = "NARJAR_PEER_SHARE_SIGNING_KEY_FILE", value_parser = non_empty_path)]
    peer_share_signing_key_file: Option<PathBuf>,
    /// Nix state directory containing db/db.sqlite. Used for references when publish-all is set.
    #[arg(long, env = "NARJAR_PEER_SHARE_STATE_DIR", value_parser = non_empty_path)]
    peer_share_state_dir: Option<PathBuf>,
    /// Seconds between peer share index refreshes.
    #[arg(long, env = "NARJAR_PEER_SHARE_REFRESH_SECONDS")]
    peer_share_refresh_seconds: Option<NonZeroU64>,
    /// Serve peerix announce, peer list, package, and find routes on this listener.
    #[arg(long, env = "NARJAR_PEERIX_TRACKER")]
    peerix_tracker: bool,
    /// Upstream tracker to read for peer lists and find results.
    #[arg(
        long,
        env = "NARJAR_PEERIX_TRACKER_UPSTREAM",
        requires = "peerix_tracker"
    )]
    peerix_tracker_upstream: Option<HttpUrl>,
    /// Discover peerix peers through trackers and provide them to the loopback substituter.
    #[arg(long, env = "NARJAR_PEERIX_DISCOVERY")]
    peerix_discovery: bool,
    /// Peerix tracker URL; when omitted, use Narjar's public tracker.
    #[arg(
        long = "peerix-tracker-url",
        env = "NARJAR_PEERIX_TRACKER_URL",
        requires = "peerix_discovery"
    )]
    peerix_tracker_url: Vec<HttpUrl>,
    /// Do not use the default peerix tracker when no tracker URL is supplied.
    #[arg(long, env = "NARJAR_PEERIX_NO_TRACKER")]
    peerix_no_tracker: bool,
    /// Use peerix UDP LAN discovery on port 12304.
    #[arg(long, env = "NARJAR_PEERIX_LAN")]
    peerix_lan: bool,
    /// Explicit peerix Iroh endpoint id. May be used without tracker discovery.
    #[arg(long = "peerix-endpoint-id", env = "NARJAR_PEERIX_ENDPOINT_ID")]
    peerix_endpoint_id: Vec<String>,
    /// Speak the peerix narinfo and NAR protocols on an Iroh endpoint.
    #[arg(long, env = "NARJAR_PEERIX_ENDPOINT")]
    peerix_endpoint: bool,
    /// Directory for the endpoint secret. Unset uses peerix/ inside the data directory.
    #[arg(
        long,
        env = "NARJAR_PEERIX_ENDPOINT_STATE_DIR",
        value_parser = non_empty_path,
        requires = "peerix_endpoint"
    )]
    peerix_endpoint_state_dir: Option<PathBuf>,
    /// Seconds a stalled peerix stream may sit before it is aborted.
    #[arg(
        long,
        env = "NARJAR_PEERIX_ENDPOINT_STALL_SECONDS",
        requires = "peerix_endpoint"
    )]
    peerix_endpoint_stall_seconds: Option<NonZeroU64>,
    /// Fetch store paths from this nix-store-mesh host. NAME is the other machine's hostname.
    #[arg(long = "store-mesh-host", value_name = "NAME=TARGET")]
    store_mesh_host: Vec<String>,
    /// Allow this nix-store-mesh peer to connect without querying it for substitutions.
    #[arg(long = "store-mesh-allow", value_name = "NAME=TARGET")]
    store_mesh_allow: Vec<String>,
    /// Discover store-mesh peers with mDNS and allow private-LAN/Tailscale inbound peers.
    #[arg(
        long = "store-mesh-autodiscover",
        env = "NARJAR_STORE_MESH_AUTODISCOVER"
    )]
    store_mesh_autodiscover: bool,
    /// Publish shareable paths to nix-store-mesh peers on this address.
    #[arg(
        long = "store-mesh-listen",
        value_name = "ADDR",
        env = "NARJAR_STORE_MESH_LISTEN"
    )]
    store_mesh_listen: Option<String>,
    /// Browse LAN cache advertisements and use them as peer substituters.
    #[arg(long, env = "NARJAR_PEER_SUBSTITUTER_MDNS")]
    peer_substituter_mdns: bool,
    /// Store verified peer NARs in the dedicated public cache before advertising them.
    #[arg(long, env = "NARJAR_PEER_SUBSTITUTER_READ_THROUGH")]
    peer_substituter_read_through: bool,
    #[arg(
        long,
        env = "NARJAR_STATS_INVENTORY_INTERVAL_SECONDS",
        num_args = 0..=1,
        default_missing_value = "900"
    )]
    stats_inventory_interval_seconds: Option<NonZeroU64>,
    #[arg(long, env = "NARJAR_STATS_FILESYSTEM_SAMPLE", value_parser = non_empty_path)]
    stats_filesystem_sample: Option<PathBuf>,
}

impl ServeArgs {
    fn native_options(&self) -> NativeStoreOptions<'_> {
        NativeStoreOptions {
            store_dir: self.native_store_dir.as_deref(),
            state_dir: self.native_state_dir.as_deref(),
            roots_dir: self.native_roots_dir.as_deref(),
            min_lease_seconds: self.native_min_lease_seconds,
            signing_key_file: self.native_signing_key_file.as_deref(),
        }
    }

    fn prepare_source(&self) -> Result<ServeSource, String> {
        if self.source == ServeSourceChoice::ReadThrough {
            if self.edge_upstream.is_empty() {
                return Err(SourcePreparationError::MissingEdgeUpstream.to_string());
            }
            return self.prepare_edge_source();
        }
        if !self.edge_upstream.is_empty()
            || !self.edge_upstream_key.is_empty()
            || self.edge_writable
        {
            return Err(SourcePreparationError::EdgeOptionsForOtherSource.to_string());
        }
        ServeSource::prepare(
            self.source,
            self.storage_backend,
            self.egress_compression,
            self.native_options(),
        )
        .map_err(|error| error.to_string())
    }

    fn prepare_edge_source(&self) -> Result<ServeSource, String> {
        if self.workers.get() < 2 || self.max_in_flight.get() < 2 {
            return Err(SourcePreparationError::EdgeRequestCapacityTooSmall.to_string());
        }
        if self.edge_upstream.len() > crate::read_through::MAX_EDGE_UPSTREAMS {
            return Err(format!(
                "read-through supports at most {} upstreams",
                crate::read_through::MAX_EDGE_UPSTREAMS
            ));
        }
        let mut unique_upstreams = self
            .edge_upstream
            .iter()
            .map(HttpUrl::as_str)
            .collect::<Vec<_>>();
        unique_upstreams.sort();
        unique_upstreams.dedup();
        if unique_upstreams.len() != self.edge_upstream.len() {
            return Err("read-through upstream URLs must be unique".into());
        }
        let storage_backend = ServeSource::prepare_edge_storage(
            self.storage_backend,
            self.egress_compression,
            self.native_options(),
        )
        .map_err(|error| error.to_string())?;
        let mut keys_by_url = vec![Vec::new(); self.edge_upstream.len()];
        for value in &self.edge_upstream_key {
            let (url, key) = value
                .split_once('#')
                .ok_or_else(|| "edge upstream keys must use URL#NAME:BASE64".to_owned())?;
            let url = url
                .parse::<HttpUrl>()
                .map_err(|error| format!("invalid edge upstream URL in key: {error}"))?;
            let index = self
                .edge_upstream
                .iter()
                .position(|configured| configured == &url)
                .ok_or_else(|| {
                    format!("edge upstream key is scoped to unconfigured upstream {url}")
                })?;
            keys_by_url[index].push(key.to_owned());
        }
        if self.edge_upstream.len() > 1 && keys_by_url.iter().any(Vec::is_empty) {
            return Err("multi-upstream read-through requires at least one --edge-upstream-key per upstream".into());
        }
        if self.edge_upstream.len() == 1 && keys_by_url[0].is_empty() {
            keys_by_url[0] = self.edge_upstream_key.clone();
        }
        let mut upstreams = Vec::with_capacity(self.edge_upstream.len());
        for (url, values) in self.edge_upstream.iter().cloned().zip(keys_by_url) {
            let keys = if values.is_empty() {
                TrustedPublicKeys::default()
            } else {
                TrustedPublicKeys::parse(&values.join(" "))
                    .map_err(|error| format!("invalid trusted edge key for {url}: {error}"))?
            };
            upstreams.push(crate::read_through::EdgeUpstream {
                url,
                keys: Arc::new(keys),
            });
        }
        Ok(ServeSource::ReadThrough {
            storage_backend,
            settings: EdgeSettings {
                upstreams,
                allow_scoped_redirects: self.edge_upstream.len() == 1,
                writable_push: self.edge_writable,
                egress_compression: self.egress_compression,
                lease_seconds: self.edge_lease_seconds,
                max_fills: self.edge_max_fills,
                request_workers: self.workers,
                max_in_flight: self.max_in_flight,
                timeout: std::time::Duration::from_secs(self.edge_timeout_seconds.get()),
                fill_timeout: std::time::Duration::from_secs(self.edge_fill_timeout_seconds.get()),
                negative_ttl: std::time::Duration::from_secs(self.edge_negative_ttl_seconds.get()),
            },
        })
    }
}

impl TryFrom<ServeArgs> for ServeConfig {
    type Error = String;

    fn try_from(args: ServeArgs) -> Result<Self, Self::Error> {
        for (option, seconds) in [
            (
                "--request-timeout-seconds",
                args.request_timeout_seconds.get(),
            ),
            ("--io-timeout-seconds", args.io_timeout_seconds.get()),
            (
                "--shutdown-grace-seconds",
                args.shutdown_grace_seconds.get(),
            ),
        ] {
            if Instant::now()
                .checked_add(Duration::from_secs(seconds))
                .is_none()
            {
                return Err(format!(
                    "{option} exceeds the platform's supported duration"
                ));
            }
        }
        let io_timeout = Duration::from_secs(args.io_timeout_seconds.get());
        let source = args.prepare_source().map_err(|error| error.to_string())?;
        if args.peer_share_store.is_none()
            && (args.peer_share_publish_all
                || args.peer_share_upstream.is_some()
                || args.peer_share_signing_key_file.is_some()
                || args.peer_share_state_dir.is_some()
                || args.peer_share_refresh_seconds.is_some())
        {
            return Err("peer share options require --peer-share-store".to_owned());
        }
        #[cfg(not(unix))]
        if args.peer_share_store.is_some() {
            return Err("peer sharing requires a unix host".to_owned());
        }
        #[cfg(not(unix))]
        if args.peerix_endpoint {
            return Err("peerix endpoint requires a unix host".to_owned());
        }
        #[cfg(not(unix))]
        if !args.store_mesh_host.is_empty()
            || !args.store_mesh_allow.is_empty()
            || args.store_mesh_autodiscover
            || args.store_mesh_listen.is_some()
            || args.peer_substituter_mdns
            || args.peerix_discovery
            || args.peerix_lan
            || !args.peerix_endpoint_id.is_empty()
            || args.peer_substituter_read_through
        {
            return Err("the peer substituter requires a unix host".to_owned());
        }
        #[cfg(unix)]
        let peer_share = peer_share_settings(&args, io_timeout)?;
        let peerix_tracker = peerix_tracker_settings(&args, io_timeout);
        #[cfg(unix)]
        let peerix_endpoint = peerix_endpoint_settings(&args, io_timeout);
        #[cfg(unix)]
        let peerix_discovery = peerix_discovery_settings(&args, io_timeout);
        #[cfg(unix)]
        let store_mesh = store_mesh_settings(&args, io_timeout)?;
        #[cfg(unix)]
        if args.peer_substituter_read_through {
            if !matches!(source, ServeSource::FlatCache { .. }) {
                return Err("peer read-through requires a separate flat-cache source".to_owned());
            }
            if args.store_mesh_host.is_empty()
                && !args.peer_substituter_mdns
                && !args.store_mesh_autodiscover
                && !args.peerix_discovery
                && !args.peerix_lan
                && args.peerix_endpoint_id.is_empty()
            {
                return Err("peer read-through requires a mesh host or peer discovery".to_owned());
            }
        }
        if args.peerix_no_tracker && !args.peerix_tracker_url.is_empty() {
            return Err(
                "--peerix-no-tracker cannot be combined with --peerix-tracker-url".to_owned(),
            );
        }
        Ok(Self {
            hosting: args.hosting.prepare(source.minimum_advertisement_lease())?,
            track_access: args.track_access,
            data_dir: args.data_dir,
            listen: args.listen,
            workers: args.workers,
            max_in_flight: args.max_in_flight,
            max_nar_bytes: args.max_nar_bytes,
            max_encoded_nar_bytes: args.max_encoded_nar_bytes,
            max_decoder_memory_bytes: args.max_decoder_memory_bytes,
            min_free_bytes: args.min_free_bytes,
            shutdown_grace_seconds: args.shutdown_grace_seconds,
            io_timeout_seconds: args.io_timeout_seconds,
            request_timeout_seconds: args.request_timeout_seconds,
            source,
            stats_inventory_interval_seconds: args.stats_inventory_interval_seconds,
            stats_filesystem_sample: args.stats_filesystem_sample,
            #[cfg(unix)]
            peer_share,
            peerix_tracker,
            #[cfg(unix)]
            peerix_endpoint,
            #[cfg(unix)]
            peerix_discovery,
            #[cfg(unix)]
            store_mesh,
            #[cfg(unix)]
            peer_read_through: args.peer_substituter_read_through,
        })
    }
}

#[cfg(unix)]
fn store_mesh_settings(
    args: &ServeArgs,
    io_timeout: Duration,
) -> Result<Option<crate::store_mesh::MeshSettings>, String> {
    crate::store_mesh::settings_from_cli_with_providers(
        &args.store_mesh_host,
        &args.store_mesh_allow,
        args.store_mesh_listen.as_deref(),
        (args.peer_substituter_mdns, args.store_mesh_autodiscover),
        io_timeout,
        crate::store_mesh::MeshResourceLimits {
            max_nar_bytes: args.max_nar_bytes.get(),
            max_encoded_nar_bytes: args.max_encoded_nar_bytes.get(),
            max_decoder_memory_bytes: args.max_decoder_memory_bytes.get(),
        },
        args.peerix_discovery || args.peerix_lan || !args.peerix_endpoint_id.is_empty(),
    )
}

#[cfg(unix)]
fn peerix_endpoint_settings(
    args: &ServeArgs,
    io_timeout: Duration,
) -> Option<crate::peerix_endpoint::EndpointSettings> {
    if !args.peerix_endpoint {
        return None;
    }
    let state_dir = args
        .peerix_endpoint_state_dir
        .clone()
        .unwrap_or_else(|| args.data_dir.join("peerix"));
    let stall_timeout = args
        .peerix_endpoint_stall_seconds
        .map(|seconds| Duration::from_secs(seconds.get()))
        .unwrap_or(io_timeout);
    Some(crate::peerix_endpoint::EndpointSettings {
        state_dir,
        stall_timeout,
        lan_discovery: args.peerix_lan,
    })
}

fn peerix_tracker_settings(
    args: &ServeArgs,
    io_timeout: Duration,
) -> Option<crate::peerix_tracker::TrackerSettings> {
    if !args.peerix_tracker {
        return None;
    }
    let upstream = match args.peerix_tracker_upstream.clone() {
        Some(upstream) => upstream,
        None => crate::peerix_tracker::DEFAULT_UPSTREAM
            .parse()
            .expect("default peerix tracker URL"),
    };
    Some(crate::peerix_tracker::TrackerSettings {
        upstream,
        timeout: io_timeout,
    })
}

#[cfg(unix)]
fn peerix_discovery_settings(
    args: &ServeArgs,
    io_timeout: Duration,
) -> Option<crate::peerix_discovery::Settings> {
    if !args.peerix_discovery && !args.peerix_lan && args.peerix_endpoint_id.is_empty() {
        return None;
    }
    let trackers = if !args.peerix_tracker_url.is_empty() {
        args.peerix_tracker_url.clone()
    } else if args.peerix_no_tracker || !args.peerix_discovery {
        Vec::new()
    } else {
        vec![
            crate::discovery::DEFAULT_PEERIX_TRACKER
                .parse()
                .expect("default peerix tracker URL"),
        ]
    };
    Some(crate::peerix_discovery::Settings {
        trackers,
        endpoint_ids: args.peerix_endpoint_id.clone(),
        timeout: io_timeout,
        lan: args.peerix_lan,
    })
}

#[cfg(unix)]
fn peer_share_settings(
    args: &ServeArgs,
    io_timeout: Duration,
) -> Result<Option<crate::peer_share::PeerShareSettings>, String> {
    let Some(store_root) = args.peer_share_store.clone() else {
        return Ok(None);
    };
    let signing_key = args
        .peer_share_signing_key_file
        .as_deref()
        .map(crate::narinfo_signing::NixSigningKey::read)
        .transpose()?;
    let upstream = args.peer_share_upstream.clone().unwrap_or_else(|| {
        "https://cache.nixos.org"
            .parse()
            .expect("default upstream URL")
    });
    Ok(Some(crate::peer_share::PeerShareSettings {
        store_root,
        upstream,
        publish_all: args.peer_share_publish_all,
        signing_key,
        state_dir: args.peer_share_state_dir.clone(),
        refresh_interval: std::time::Duration::from_secs(
            args.peer_share_refresh_seconds
                .map(NonZeroU64::get)
                .unwrap_or(crate::peer_share::DEFAULT_REFRESH_INTERVAL.as_secs()),
        ),
        request_timeout: io_timeout,
    }))
}

fn non_empty_path(value: &str) -> Result<PathBuf, String> {
    (!value.is_empty())
        .then(|| PathBuf::from(value))
        .ok_or_else(|| "must not be empty".to_owned())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    mod unix;
    use clap::{Args as _, Command, FromArgMatches};
    use data_encoding::BASE64;
    use ed25519_dalek::SigningKey;
    use std::num::NonZeroU64;
    use std::path::Path;

    use crate::cache::storage::{StorageBackend, SupportedStorageBackend};
    use narjar::object::{CompressionCodec, WireEncoding};

    use super::{ServeArgs, ServeConfig, ServeSource, ServeSourceChoice, SourcePreparationError};
    use crate::config::NativeStoreOptions;

    #[cfg(unix)]
    fn native_options() -> NativeStoreOptions<'static> {
        NativeStoreOptions {
            store_dir: Some(Path::new("/nix/store")),
            state_dir: Some(Path::new("/nix/var/nix")),
            roots_dir: Some(Path::new("/var/lib/narjar-roots")),
            min_lease_seconds: NonZeroU64::new(60),
            signing_key_file: None,
        }
    }

    #[test]
    fn prepared_cache_retains_the_selected_backend_and_output() {
        for backend in [
            StorageBackend::Flat,
            #[cfg(target_os = "linux")]
            StorageBackend::Chunked,
        ] {
            for encoding in [
                WireEncoding::Raw,
                WireEncoding::Compressed(CompressionCodec::Xz),
                WireEncoding::Compressed(CompressionCodec::Zstd),
            ] {
                let source = ServeSource::prepare(
                    ServeSourceChoice::FlatCache,
                    backend,
                    encoding,
                    NativeStoreOptions::default(),
                )
                .unwrap();
                assert_eq!(source.storage_backend().backend(), backend);
                assert_eq!(source.egress_compression(), encoding);
            }
        }
    }

    #[test]
    fn inventory_interval_flag_defaults_to_fifteen_minutes_and_remains_optional() {
        let command = ServeArgs::augment_args(Command::new("serve"));
        let default_matches = command
            .clone()
            .try_get_matches_from(["serve", "--data-dir", "/cache"])
            .expect("serve arguments should parse without enabling inventory");
        let default_args = ServeArgs::from_arg_matches(&default_matches)
            .expect("serve arguments should deserialize");
        assert_eq!(default_args.stats_inventory_interval_seconds, None);

        let enabled_matches = command
            .clone()
            .try_get_matches_from([
                "serve",
                "--data-dir",
                "/cache",
                "--stats-inventory-interval-seconds",
            ])
            .expect("bare inventory flag should select the default interval");
        let enabled_args = ServeArgs::from_arg_matches(&enabled_matches)
            .expect("serve arguments should deserialize");
        assert_eq!(
            enabled_args.stats_inventory_interval_seconds,
            NonZeroU64::new(900)
        );

        let custom_matches = command
            .try_get_matches_from([
                "serve",
                "--data-dir",
                "/cache",
                "--stats-inventory-interval-seconds",
                "30",
            ])
            .expect("an explicit inventory interval should override the default");
        let custom_args = ServeArgs::from_arg_matches(&custom_matches)
            .expect("serve arguments should deserialize");
        assert_eq!(
            custom_args.stats_inventory_interval_seconds,
            NonZeroU64::new(30)
        );
    }

    #[test]
    fn encoded_size_and_decoder_memory_limits_are_independently_configurable() {
        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from([
                "serve",
                "--data-dir",
                "/cache",
                "--max-nar-bytes",
                "100",
                "--max-encoded-nar-bytes",
                "200",
                "--max-decoder-memory-bytes",
                "300",
            ])
            .expect("each upload resource limit has its own option");
        let args =
            ServeArgs::from_arg_matches(&matches).expect("serve arguments should deserialize");

        assert_eq!(args.max_nar_bytes.get(), 100);
        assert_eq!(args.max_encoded_nar_bytes.get(), 200);
        assert_eq!(args.max_decoder_memory_bytes.get(), 300);
    }

    #[test]
    fn serve_defaults_to_the_existing_flat_cache_source() {
        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from(["serve", "--data-dir", "/cache"])
            .expect("flat-cache arguments should parse");
        let args = ServeArgs::from_arg_matches(&matches).expect("serve arguments should parse");
        let config = ServeConfig::try_from(args).expect("flat-cache config should validate");

        std::assert_matches!(config.source, ServeSource::FlatCache { .. });
        assert_eq!(config.storage_backend(), SupportedStorageBackend::FLAT);
        assert_eq!(config.egress_compression(), WireEncoding::Raw);
        assert!(config.peerix_tracker.is_none());
    }

    #[test]
    fn peerix_tracker_defaults_to_sophronesis_until_an_upstream_is_set() {
        let config = parse_serve_config(&["--peerix-tracker"]).unwrap();
        let settings = config.peerix_tracker.expect("tracker");
        assert_eq!(settings.upstream.as_str(), "https://sophronesis.dev/peerix");
        let config = parse_serve_config(&[
            "--peerix-tracker",
            "--peerix-tracker-upstream",
            "http://127.0.0.1:9/peerix",
        ])
        .unwrap();
        assert_eq!(
            config.peerix_tracker.unwrap().upstream.as_str(),
            "http://127.0.0.1:9/peerix"
        );
    }

    #[test]
    fn peerix_tracker_upstream_requires_the_tracker_flag() {
        let error = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from([
                "serve",
                "--data-dir",
                "/cache",
                "--peerix-tracker-upstream",
                "https://sophronesis.dev/peerix",
            ])
            .expect_err("upstream without the tracker flag");
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    fn parse_serve_config(extra: &[&str]) -> Result<ServeConfig, String> {
        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from(
                ["serve", "--data-dir", "/cache"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
            .expect("serve syntax should parse before source validation");
        ServeConfig::try_from(ServeArgs::from_arg_matches(&matches).unwrap())
    }

    #[test]
    fn explicit_edge_tunings_require_an_upstream_even_when_they_equal_defaults() {
        for (flag, value) in [
            ("--edge-lease-seconds", "5187600"),
            ("--edge-max-fills", "4"),
            ("--edge-timeout-seconds", "30"),
            ("--edge-fill-timeout-seconds", "3600"),
            ("--edge-negative-ttl-seconds", "1"),
        ] {
            let error = ServeArgs::augment_args(Command::new("serve"))
                .try_get_matches_from(["serve", "--data-dir", "/cache", flag, value])
                .expect_err("explicit edge settings must not be silently ignored");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
            assert!(error.to_string().contains("--edge-upstream"));
        }
    }

    #[test]
    fn request_timeout_must_fit_the_platform_instant_range() {
        for option in [
            "--request-timeout-seconds",
            "--io-timeout-seconds",
            "--shutdown-grace-seconds",
        ] {
            let error = parse_serve_config(&[option, "18446744073709551615"])
                .expect_err("unrepresentable timeout must fail during configuration");
            assert!(error.contains(option), "{error}");
            assert!(error.contains("supported duration"), "{error}");
        }
    }

    #[test]
    fn edge_configuration_requires_a_fixed_upstream_and_preserves_safe_defaults() {
        assert_eq!(
            parse_serve_config(&["--serve-source", "read-through"]).unwrap_err(),
            SourcePreparationError::MissingEdgeUpstream.to_string()
        );
        let config = parse_serve_config(&[
            "--serve-source",
            "read-through",
            "--edge-upstream",
            "https://cache.example/base",
        ])
        .unwrap();
        assert_eq!(config.egress_compression(), WireEncoding::Raw);
        let ServeSource::ReadThrough { settings, .. } = config.source else {
            panic!("edge source required")
        };
        assert_eq!(
            settings.upstreams[0].url.as_str(),
            "https://cache.example/base"
        );
        assert!(settings.allow_scoped_redirects);
        assert_eq!(settings.lease_seconds.get(), 2 * 2_592_000 + 3600);
        assert_eq!(settings.max_fills.get(), 4);
        assert_eq!(settings.request_workers.get(), 8);
        assert_eq!(settings.fill_timeout, std::time::Duration::from_secs(3600));
        assert_eq!(settings.negative_ttl, std::time::Duration::from_secs(1));
    }

    #[test]
    fn multi_upstream_cli_requires_a_key_for_every_upstream_and_disables_redirects() {
        let public_key = BASE64.encode(SigningKey::from_bytes(&[3; 32]).verifying_key().as_bytes());
        let first_key = format!("https://one.example/cache#one:{public_key}");
        let second_key = format!("https://two.example/cache#two:{public_key}");
        let missing = parse_serve_config(&[
            "--serve-source",
            "read-through",
            "--edge-upstream",
            "https://one.example/cache",
            "--edge-upstream",
            "https://two.example/cache",
            "--edge-upstream-key",
            first_key.as_str(),
        ])
        .unwrap_err();
        assert!(
            missing.contains("at least one --edge-upstream-key per upstream"),
            "{missing}"
        );

        let config = parse_serve_config(&[
            "--serve-source",
            "read-through",
            "--edge-upstream",
            "https://one.example/cache",
            "--edge-upstream",
            "https://two.example/cache",
            "--edge-upstream-key",
            first_key.as_str(),
            "--edge-upstream-key",
            second_key.as_str(),
            "--edge-writable",
        ])
        .unwrap();
        let ServeSource::ReadThrough { settings, .. } = config.source else {
            panic!("edge source required")
        };
        assert_eq!(settings.upstreams.len(), 2);
        assert!(!settings.allow_scoped_redirects);
        assert!(settings.writable_push);
    }

    #[test]
    fn edge_source_accepts_compressed_output_and_rejects_options_for_other_sources() {
        assert_eq!(
            parse_serve_config(&["--edge-upstream", "https://cache.example"]).unwrap_err(),
            SourcePreparationError::EdgeOptionsForOtherSource.to_string()
        );
        let config = parse_serve_config(&[
            "--serve-source",
            "read-through",
            "--edge-upstream",
            "https://cache.example",
            "--egress-compression",
            "zstd",
        ])
        .expect("read-through may opt into a compressed served representation");
        assert_eq!(
            config.egress_compression(),
            WireEncoding::Compressed(crate::cache::object::CompressionCodec::Zstd)
        );
        assert_eq!(
            parse_serve_config(&[
                "--serve-source",
                "read-through",
                "--edge-upstream",
                "https://cache.example",
                "--native-store-dir",
                "/nix/store"
            ])
            .unwrap_err(),
            SourcePreparationError::NativeOptionsForCache.to_string()
        );
    }

    #[test]
    fn edge_source_reserves_a_worker_for_non_fill_requests() {
        for limit in ["--workers", "--max-in-flight"] {
            assert_eq!(
                parse_serve_config(&[
                    "--serve-source",
                    "read-through",
                    "--edge-upstream",
                    "https://cache.example",
                    limit,
                    "1"
                ])
                .unwrap_err(),
                SourcePreparationError::EdgeRequestCapacityTooSmall.to_string()
            );
        }
    }

    #[test]
    fn flat_cache_rejects_native_store_options() {
        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from([
                "serve",
                "--data-dir",
                "/cache",
                "--native-store-dir",
                "/nix/store",
            ])
            .expect("CLI should parse source options before validating their combination");
        let args = ServeArgs::from_arg_matches(&matches).expect("serve arguments should parse");

        assert_eq!(
            ServeConfig::try_from(args).expect_err("mixed source options should be rejected"),
            "native-store options require --serve-source native-store"
        );
    }
}

#[cfg(test)]
mod error_contract_tests {
    use super::*;

    #[test]
    fn a1_error_messages_and_leaf_sources() {
        let cases: &[(&dyn std::error::Error, &str)] = &[
            (
                &SourcePreparationError::NativeOptionsForCache,
                "native-store options require --serve-source native-store",
            ),
            (
                &SourcePreparationError::MissingNativeOptions,
                "native-store source requires --native-store-dir, --native-state-dir, --native-roots-dir, and --native-min-lease-seconds",
            ),
            (
                &SourcePreparationError::NativeCompressedOutput,
                "native-store source requires uncompressed output (--egress-compression none)",
            ),
            (
                &SourcePreparationError::NativeChunkedBackend,
                "native-store source requires the flat storage backend during initial raw output support",
            ),
        ];
        for (error, message) in cases {
            assert_eq!(error.to_string(), *message);
            assert!(error.source().is_none(), "{message}");
        }
    }

    #[test]
    fn a1_source_preparation_keeps_backend_source_and_doctor_detail() {
        use std::error::Error as _;
        let error = SourcePreparationError::UnsupportedBackend(UnsupportedStorageBackend::MacOS);
        assert_eq!(
            error.to_string(),
            "chunked storage is not supported on macOS; choose flat"
        );
        assert!(error.source().unwrap().is::<UnsupportedStorageBackend>());
        assert!(error.source().unwrap().source().is_none());
        for (error, detail) in [
            (
                SourcePreparationError::NativeOptionsForCache,
                "native source options require native-store selection",
            ),
            (
                SourcePreparationError::MissingNativeOptions,
                "required native source options are missing",
            ),
            (
                SourcePreparationError::NativeCompressedOutput,
                "native source requires raw output and flat storage",
            ),
            (
                SourcePreparationError::NativeChunkedBackend,
                "native source requires raw output and flat storage",
            ),
            (error, "storage backend is unsupported on this platform"),
        ] {
            assert_eq!(error.doctor_detail(), detail);
        }
    }
}
