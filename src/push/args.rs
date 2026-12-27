use std::{
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
};

use clap::Args;
use narjar::object::WireEncoding;

use crate::http_url::HttpUrl;

#[derive(Debug, Args)]
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "Windows parses push options but rejects the unsupported local Nix source before execution"
    )
)]
pub(crate) struct Push {
    /// Destination binary cache store URI.
    #[arg(
        long,
        required_unless_present_any = ["enqueue", "queue_status", "retry_queued", "reconcile_links", "reconcile_dirs", "reconcile_request_dirs"]
    )]
    pub(super) to: Option<HttpUrl>,

    /// Maximum number of native HTTP upload workers.
    #[arg(long, default_value_t = NonZeroUsize::new(1).unwrap())]
    pub(super) jobs: NonZeroUsize,

    /// Compression used for the uploaded NAR payload; the cache independently selects its served representation.
    #[arg(long, default_value = "none")]
    pub(super) compression: WireEncoding,

    /// Timeout for native HTTP DNS/connect and inactive network I/O, in seconds.
    #[arg(long, env = "NARJAR_PUSH_TIMEOUT_SECONDS", default_value_t = NonZeroU64::new(30).unwrap())]
    pub(super) timeout_seconds: NonZeroU64,

    /// Maximum wait for the destination to return PUT response headers, in seconds.
    #[arg(long, env = "NARJAR_PUSH_RESPONSE_TIMEOUT_SECONDS", default_value_t = NonZeroU64::new(600).unwrap())]
    pub(super) response_timeout_seconds: NonZeroU64,

    /// Netrc file used for HTTP authentication.
    #[arg(long)]
    pub(super) netrc_file: Option<PathBuf>,

    /// Permit sending netrc credentials over plain HTTP.
    #[arg(long)]
    pub(super) insecure_http: bool,

    /// Secret key file used to sign the local store paths before copying.
    #[arg(long)]
    pub(super) signing_key_file: Option<PathBuf>,

    /// Re-check and re-upload paths already present at the destination.
    #[arg(long)]
    pub(super) refresh: bool,

    /// Keep publishing when a destination already has different immutable metadata.
    #[arg(long)]
    pub(super) ignore_conflicts: bool,

    /// Trusted binary cache consulted before generating an upload. Repeat in lookup order.
    #[arg(long = "trusted-upstream", value_name = "URL")]
    pub(super) trusted_upstreams: Vec<HttpUrl>,

    /// Nix public key trusted for one upstream: UPSTREAM#NAME:BASE64. Repeat for key rotation.
    #[arg(long = "trusted-upstream-key", value_name = "UPSTREAM#NAME:BASE64")]
    pub(super) trusted_upstream_keys: Vec<String>,

    /// Nix public key trusted to verify destination narinfo metadata: NAME:BASE64.
    #[arg(long = "destination-key", value_name = "NAME:BASE64")]
    pub(super) destination_keys: Vec<String>,

    /// Verify NAR fetchability via HEAD (or Range GET fallback) before accepting destination presence.
    #[arg(long)]
    pub(super) verify_nar: bool,

    /// GC roots directory for queued background uploads (contains pending/, claimed/, active/).
    #[arg(long, value_name = "DIR")]
    pub(super) queue_roots_dir: Option<PathBuf>,

    /// Durable metadata and lock directory for queued background uploads.
    #[arg(long, value_name = "DIR")]
    pub(super) queue_state_dir: Option<PathBuf>,

    /// Optional read-only endpoint used to verify destination narinfo and NAR fetchability.
    #[arg(long, value_name = "URL")]
    pub(super) verify_url: Option<HttpUrl>,

    /// Optional direct LAN endpoint used for uploads only when transport, netrc, and reachability pass.
    #[arg(long, value_name = "URL")]
    pub(super) lan_url: Option<HttpUrl>,

    /// Enqueue concrete store paths (positional args or OUT_PATHS env) without uploading.
    #[arg(long)]
    pub(super) enqueue: bool,

    /// Drop-in directory for unprivileged callers to submit validated store-path requests.
    #[arg(long, value_name = "DIR")]
    pub(super) enqueue_request_dir: Option<PathBuf>,

    /// Source label recorded with enqueued items (e.g. post-build-hook, system, home, devshell).
    #[arg(long, default_value = "manual")]
    pub(super) source: String,

    /// Optional non-blocking command executed after enqueueing new paths (e.g. systemctl/launchctl kickstart).
    #[arg(long, value_name = "CMD")]
    pub(super) signal_cmd: Option<String>,

    /// Symlink path whose validated store target (and Home Manager manifest refs) should be queued.
    #[arg(long = "reconcile-link", value_name = "PATH")]
    pub(super) reconcile_links: Vec<PathBuf>,

    /// Directory containing symlinks whose validated store targets should be queued (missing dirs are skipped).
    #[arg(long = "reconcile-dir", value_name = "DIR")]
    pub(super) reconcile_dirs: Vec<PathBuf>,

    /// Directory containing regular user request files listing validated store paths (symlinks rejected).
    #[arg(long = "reconcile-request-dir", value_name = "DIR")]
    pub(super) reconcile_request_dirs: Vec<PathBuf>,

    /// Drain pending/claimed queued uploads with atomic claims, isolation splitting, and coverage verification.
    #[arg(long)]
    pub(super) drain: bool,

    /// Print JSON status for the queued publisher state.
    #[arg(long)]
    pub(super) queue_status: bool,

    /// Clear retry backoff on queued items (all pending items unless narrowed by positional basenames).
    #[arg(long)]
    pub(super) retry_queued: bool,

    /// Also clear conflict holds when running --retry-queued.
    #[arg(long)]
    pub(super) retry_conflicts: bool,

    /// Also clear permanent-failure holds when running --retry-queued.
    #[arg(long)]
    pub(super) retry_permanent: bool,

    /// Exit with status 1 instead of 75 when --drain leaves retries, conflicts, or permanent holds.
    #[arg(long)]
    pub(super) strict_exit: bool,

    /// Maximum queued items claimed per drain batch.
    #[arg(long, default_value_t = NonZeroUsize::new(128).unwrap())]
    pub(super) batch_size: NonZeroUsize,

    /// Base exponential backoff delay in seconds after a transient drain failure.
    #[arg(long, default_value_t = 60)]
    pub(super) base_backoff_secs: u64,

    /// Maximum exponential backoff delay in seconds.
    #[arg(long, default_value_t = 21_600)]
    pub(super) max_backoff_secs: u64,

    /// Low free-space warning threshold in bytes for queue state reporting.
    #[arg(long, default_value_t = 1_073_741_824)]
    pub(super) min_free_bytes: u64,

    /// Nix store prefix used to validate queued store paths.
    #[arg(long, default_value = "/nix/store")]
    pub(super) store_dir: PathBuf,

    /// Concrete local store paths whose closures should be pushed.
    #[arg(
        value_name = "STORE_PATH",
        required_unless_present_any = ["enqueue", "drain", "queue_status", "retry_queued", "reconcile_links", "reconcile_dirs", "reconcile_request_dirs"],
        num_args = 0..
    )]
    pub(super) paths: Vec<String>,
}
