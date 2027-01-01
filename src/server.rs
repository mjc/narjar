use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};

use crate::cache::{
    auth::Authorizer,
    http_server::{Method, Request, StatusCode, write_status, write_status_with_io},
    narinfo::TrustedPublicKeys,
    object::WireEncoding,
    storage::{
        CachePolicies, Directory, NarUploadPolicy, RecoveryStatus, StagingReservation, Storage,
        StorageError,
    },
};

use crate::cache::metrics::{ConnectionOutcome, Metrics, PopulationScanFailure, WorkerKind};
use crate::{
    config::{ServeConfig, ServeSource},
    discovery::page::SetupDocument,
    error::Error,
    http::{PublicationRequest, ReadContext, ReadSource, prepare_publication, respond},
};

mod idle;
use crate::host::{self, notify_service_ready};

const MAX_REQUESTS_PER_CONNECTION: usize = 100;
const RECOVERY_PROGRESS_ENTRY_INTERVAL: usize = 1_000;
const RECOVERY_PROGRESS_TIME_INTERVAL: Duration = Duration::from_secs(10);
const METRICS_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const POPULATION_SAMPLE_INITIAL_DELAY: Duration = Duration::from_secs(60);
const PEER_STARTUP_CLEANUP_GRACE: Duration = Duration::from_secs(2);
const ACCEPT_LISTENER_TOKEN: mio::Token = mio::Token(0);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const SHUTDOWN_JOIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AcceptWait {
    Continue,
    PollReadable,
}

struct Admissions {
    limit: usize,
    in_flight: AtomicUsize,
    metrics: Arc<Metrics>,
}

impl Admissions {
    fn new(limit: usize, metrics: Arc<Metrics>) -> Self {
        Self {
            limit,
            in_flight: AtomicUsize::new(0),
            metrics,
        }
    }

    fn try_acquire(self: &Arc<Self>) -> Option<Admission> {
        self.in_flight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |in_flight| {
                (in_flight < self.limit).then_some(in_flight + 1)
            })
            .ok()?;
        self.metrics.connection_admitted();
        Some(Admission {
            admissions: Arc::clone(self),
            metrics: Arc::clone(&self.metrics),
        })
    }
}

struct Admission {
    admissions: Arc<Admissions>,
    metrics: Arc<Metrics>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        let in_flight = self.admissions.in_flight.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(in_flight > 0);
        self.metrics.connection_released();
    }
}

struct AcceptedRequest<S = TcpStream> {
    stream: S,
    _admission: Admission,
    _connection: Arc<ActiveConnection>,
    requests_served: usize,
}

struct ActiveConnection {
    shutdown_stream: TcpStream,
    cancelled: Arc<AtomicBool>,
}

#[derive(Default)]
struct ActiveConnections(Mutex<Vec<std::sync::Weak<ActiveConnection>>>);

impl ActiveConnections {
    fn register(&self, stream: &TcpStream) -> io::Result<Arc<ActiveConnection>> {
        let connection = Arc::new(ActiveConnection {
            shutdown_stream: stream.try_clone()?,
            cancelled: Arc::new(AtomicBool::new(false)),
        });
        let mut connections = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        connections.retain(|connection| connection.strong_count() != 0);
        connections.push(Arc::downgrade(&connection));
        Ok(connection)
    }

    fn cancel_all(&self) {
        let mut connections = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        connections.retain(|connection| {
            if let Some(connection) = connection.upgrade() {
                connection.cancelled.store(true, Ordering::Release);
                let _ = connection
                    .shutdown_stream
                    .shutdown(std::net::Shutdown::Both);
                true
            } else {
                false
            }
        });
    }
}

struct QueuedPublication {
    request: PublicationRequest,
    _admission: Admission,
    _connection: Arc<ActiveConnection>,
    _staging: StagingReservation,
    queued_at: Instant,
}

enum PublicationQueueState {
    Open(Sender<QueuedPublication>),
    Draining,
}

struct PublicationQueue {
    state: Mutex<PublicationQueueState>,
    metrics: Arc<Metrics>,
}

impl PublicationQueue {
    fn new(sender: Sender<QueuedPublication>, metrics: Arc<Metrics>) -> Self {
        Self {
            state: Mutex::new(PublicationQueueState::Open(sender)),
            metrics,
        }
    }

    fn begin_draining(&self) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = PublicationQueueState::Draining;
    }

    fn enqueue(&self, publication: QueuedPublication) {
        let rejected = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*state {
                PublicationQueueState::Draining => {
                    Some((publication, StatusCode::SERVICE_UNAVAILABLE))
                }
                PublicationQueueState::Open(sender) => {
                    self.metrics.publication_enqueued();
                    match sender.try_send(publication) {
                        Ok(()) => None,
                        Err(
                            TrySendError::Full(publication)
                            | TrySendError::Disconnected(publication),
                        ) => {
                            self.metrics.publication_enqueue_failed();
                            Some((publication, StatusCode::TOO_MANY_REQUESTS))
                        }
                    }
                }
            }
        };
        if let Some((publication, status)) = rejected {
            publication.request.reject(&self.metrics, status);
        }
    }
}

#[derive(Clone)]
struct RequestWorkerContext {
    setup: Option<Arc<SetupDocument>>,
    storage: Arc<Storage>,
    source: Arc<ReadSource>,
    authorizer: Arc<Authorizer>,
    metrics: Arc<Metrics>,
    publications: Arc<PublicationQueue>,
    stopping: Arc<AtomicBool>,
    min_free_bytes: u64,
    max_encoded_nar_bytes: u64,
    io_timeout: Duration,
    request_timeout: Duration,
    idle: Arc<idle::IdleConnections>,
    tracker: Option<Arc<crate::peerix_tracker::Tracker>>,
}

#[derive(Clone)]
struct PublicationWorkerContext {
    storage: Arc<Storage>,
    trusted_keys: Arc<TrustedPublicKeys>,
    metrics: Arc<Metrics>,
    upload_policy: NarUploadPolicy,
    egress_compression: WireEncoding,
}

fn spawn_publication_workers(
    workers: usize,
    receiver: Receiver<QueuedPublication>,
    context: PublicationWorkerContext,
) -> Result<Vec<thread::JoinHandle<()>>, Error> {
    (0..workers)
        .map(|index| {
            let receiver = receiver.clone();
            let context = context.clone();
            thread::Builder::new()
                .name(format!("narjar-publication-{index}"))
                .spawn(move || run_publication_worker(receiver, context))
                .map_err(|error| {
                    Error::runtime(format!("cannot start publication worker: {error}"))
                })
        })
        .collect()
}

fn run_publication_worker(
    receiver: Receiver<QueuedPublication>,
    context: PublicationWorkerContext,
) {
    receiver
        .iter()
        .for_each(|publication| respond_to_queued_publication(publication, &context));
}

fn respond_to_queued_publication(
    publication: QueuedPublication,
    context: &PublicationWorkerContext,
) {
    let QueuedPublication {
        mut request,
        _admission,
        _connection,
        _staging,
        queued_at,
    } = publication;
    context.metrics.publication_dequeued(queued_at);
    let _activity = context.metrics.worker(WorkerKind::Publication);
    if let Err(error) = request.acknowledge_body() {
        if let Some(outcome) = Metrics::socket_read_failure(error.kind()) {
            context.metrics.record_connection_outcome(outcome);
        }
        return;
    }
    request.respond(
        &context.storage,
        &context.trusted_keys,
        context.upload_policy,
        context.egress_compression,
        &context.metrics,
        _staging,
    );
}

fn spawn_request_workers(
    workers: usize,
    receiver: Receiver<AcceptedRequest>,
    context: RequestWorkerContext,
) -> Vec<thread::JoinHandle<()>> {
    (0..workers)
        .map(|_| {
            let receiver = receiver.clone();
            let context = context.clone();
            thread::spawn(move || run_request_worker(receiver, context))
        })
        .collect()
}

fn run_request_worker(receiver: Receiver<AcceptedRequest>, context: RequestWorkerContext) {
    receiver.iter().for_each(|accepted| {
        let _activity = context.metrics.worker(WorkerKind::Request);
        context.metrics.connection_dequeued();
        let AcceptedRequest {
            stream,
            _admission,
            _connection,
            requests_served,
        } = accepted;
        let mut admission = Some(_admission);
        let close_after_response = requests_served.saturating_add(1) >= MAX_REQUESTS_PER_CONNECTION;
        if let Some(stream) = process_next_request(
            stream,
            &mut admission,
            Arc::clone(&_connection),
            close_after_response,
            &context,
        ) {
            let requests_served = requests_served.saturating_add(1);
            if !close_after_response {
                context.idle.park(AcceptedRequest {
                    stream,
                    _admission: admission.expect("read response retains its connection admission"),
                    _connection,
                    requests_served,
                });
            }
        }
    });
}

fn process_next_request(
    stream: TcpStream,
    admission: &mut Option<Admission>,
    connection: Arc<ActiveConnection>,
    close_after_response: bool,
    context: &RequestWorkerContext,
) -> Option<TcpStream> {
    if context.stopping.load(Ordering::Acquire) {
        return None;
    }
    let request_io = match crate::cache::http_server::RequestIo::new(
        context.io_timeout,
        context.request_timeout,
        Arc::clone(&connection.cancelled),
    ) {
        Ok(request_io) => request_io,
        Err(_) => {
            context
                .metrics
                .record_connection_outcome(ConnectionOutcome::TimedOut);
            return None;
        }
    };
    let failure_io = request_io.clone();
    match Request::read_with_io(stream, request_io) {
        Ok(_) if context.stopping.load(Ordering::Acquire) => None,
        Ok(mut request) => {
            if close_after_response {
                request.close_after_response();
            }
            if let Some(tracker) = &context.tracker
                && crate::peerix_tracker::is_mount(request.url())
            {
                return tracker.respond(request);
            }
            match request.method() {
                Method::Put
                    if matches!(&*context.source, ReadSource::FlatCache)
                        || matches!(&*context.source, ReadSource::ReadThrough(source) if source.writable_push()) =>
                {
                    queue_publication(request, admission, connection, context);
                    None
                }
                Method::Get | Method::Head | Method::Other | Method::Put => respond(
                    request,
                    ReadContext {
                        setup: context.setup.as_deref().map(SetupDocument::bytes),
                        storage: &context.storage,
                        source: &context.source,
                    },
                    &context.authorizer,
                    &context.metrics,
                    context.min_free_bytes,
                ),
            }
        }
        Err((mut stream, error)) => {
            let error = failure_io.ensure_active().err().unwrap_or(error);
            report_request_read_failure(&mut stream, error, &context.metrics, &failure_io);
            None
        }
    }
}

fn queue_publication(
    request: Request,
    admission: &mut Option<Admission>,
    connection: Arc<ActiveConnection>,
    context: &RequestWorkerContext,
) {
    let Some(request) = prepare_publication(
        request,
        &context.storage,
        &context.authorizer,
        &context.metrics,
        context.max_encoded_nar_bytes,
    ) else {
        return;
    };
    let staging = context
        .storage
        .reserve_staging(request.staging_bytes(), context.min_free_bytes);
    let staging = match staging {
        Ok(staging) => staging,
        Err(error) => {
            request.reject(&context.metrics, staging_reservation_status(&error));
            return;
        }
    };
    let publication = QueuedPublication {
        request,
        _admission: admission
            .take()
            .expect("connection admission remains until publication is queued"),
        _connection: connection,
        _staging: staging,
        queued_at: Instant::now(),
    };
    context.publications.enqueue(publication);
}

fn report_request_read_failure(
    stream: &mut TcpStream,
    error: io::Error,
    metrics: &Metrics,
    request_io: &crate::cache::http_server::RequestIo,
) {
    let outcome = request_read_failure_outcome(error.kind());
    metrics.record_connection_outcome(outcome);
    match outcome {
        ConnectionOutcome::MalformedRequest | ConnectionOutcome::TimedOut => {
            let _ = write_status_with_io(stream, StatusCode::BAD_REQUEST, Some(request_io));
        }
        ConnectionOutcome::Admitted
        | ConnectionOutcome::AdmissionRejected
        | ConnectionOutcome::RequestQueueFull
        | ConnectionOutcome::Disconnected => {}
    }
}

fn try_dispatch(
    sender: &Sender<AcceptedRequest>,
    metrics: &Metrics,
    admission: Admission,
    stream: TcpStream,
    connection: Arc<ActiveConnection>,
) -> Option<TcpStream> {
    let accepted = AcceptedRequest {
        stream,
        _admission: admission,
        _connection: connection,
        requests_served: 0,
    };

    metrics.connection_queued();
    match sender.try_send(accepted) {
        Ok(()) => None,
        Err(TrySendError::Full(accepted) | TrySendError::Disconnected(accepted)) => {
            metrics.connection_dequeued();
            metrics.record_connection_outcome(ConnectionOutcome::RequestQueueFull);
            Some(accepted.stream)
        }
    }
}

fn configure_accepted_socket(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))
}

fn request_read_failure_outcome(kind: io::ErrorKind) -> ConnectionOutcome {
    Metrics::socket_read_failure(kind).unwrap_or(ConnectionOutcome::MalformedRequest)
}

fn staging_reservation_status(error: &StorageError) -> StatusCode {
    match error {
        StorageError::InsufficientSpace | StorageError::InsufficientInodes => {
            StatusCode::INSUFFICIENT_STORAGE
        }
        StorageError::Io(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

struct ServerResources {
    storage: Arc<Storage>,
    source: Arc<ReadSource>,
    authorizer: Arc<Authorizer>,
    trusted_keys: Arc<TrustedPublicKeys>,
}

#[cfg(unix)]
fn check_peer_cache_path(
    data: &std::path::Path,
    shared: Option<&std::path::Path>,
) -> Result<(), Error> {
    let canonical = |path: &std::path::Path| {
        path.canonicalize()
            .map_err(|error| Error::runtime(format!("cannot resolve {}: {error}", path.display())))
    };
    let cache = canonical(data)?;
    let shared = shared.map(canonical).transpose()?;
    let nix = std::path::Path::new("/nix/store");
    let resolved_nix = nix
        .try_exists()
        .map_err(|e| Error::runtime(e.to_string()))?
        .then(|| canonical(nix))
        .transpose()?;
    for store in [Some(nix), resolved_nix.as_deref(), shared.as_deref()]
        .into_iter()
        .flatten()
    {
        if cache.starts_with(store) || store.starts_with(&cache) {
            return Err(Error::usage(
                "peer read-through requires a data directory separate from the Nix store",
            ));
        }
    }
    Ok(())
}

fn initialize_server_resources(config: &ServeConfig) -> Result<ServerResources, Error> {
    #[cfg(unix)]
    if config.peer_read_through {
        check_peer_cache_path(
            &config.data_dir,
            config.peer_share.as_ref().map(|p| p.store_root.as_path()),
        )?;
    }
    let root_directory =
        Directory::open(&config.data_dir).map_err(|error| Error::runtime(error.to_string()))?;
    let mut storage =
        Storage::open(&root_directory, config.storage_backend()).map_err(|error| {
            Error::runtime(format!(
                "data directory is not initialized at {}: {error}",
                config.data_dir.display()
            ))
        })?;
    let (authorizer, trusted_keys) = CachePolicies::load(&root_directory)
        .map_err(|error| {
            Error::runtime(format!("cannot load initialized cache policies: {error}"))
        })?
        .into_parts();
    let trusted_keys = Arc::new(trusted_keys);
    #[cfg(unix)]
    if config.peer_read_through {
        if authorizer.read_visibility() != crate::cache::auth::ReadVisibility::Public
            || trusted_keys.is_empty()
        {
            return Err(Error::usage(
                "peer read-through requires public reads and trusted public keys",
            ));
        }
        storage
            .configure_advertisement_leases(
                std::num::NonZeroU64::new(crate::store_mesh::NAR_ROUTE_TTL.as_secs()).unwrap(),
                config.min_free_bytes,
            )
            .map_err(|error| {
                Error::runtime(format!("cannot configure peer cache retention: {error}"))
            })?;
    }
    let source = match &config.source {
        ServeSource::FlatCache { .. } => ReadSource::FlatCache,
        #[cfg(unix)]
        ServeSource::NativeStore(settings) => {
            let source = settings
                .validate(&config.data_dir, &trusted_keys)
                .map_err(|error| Error::runtime(error.to_string()))?;
            ReadSource::NativeStore(Box::new(
                crate::native_store::serving::NativeStoreSource::new(
                    source,
                    Arc::clone(&trusted_keys),
                ),
            ))
        }
        ServeSource::ReadThrough { settings, .. } => {
            let source = crate::read_through::ReadThroughSource::new(
                settings.clone(),
                Arc::clone(&trusted_keys),
                NarUploadPolicy::with_limits(
                    config.max_encoded_nar_bytes.get(),
                    config.max_nar_bytes.get(),
                    config.max_decoder_memory_bytes.get(),
                    config.min_free_bytes,
                ),
            )
            .map_err(|error| Error::usage(error.to_string()))?;
            storage
                .configure_advertisement_leases(settings.lease_seconds, config.min_free_bytes)
                .map_err(|error| {
                    Error::runtime(format!("cannot configure advertisement retention: {error}"))
                })?;
            ReadSource::ReadThrough(Box::new(source))
        }
    };
    let recovery_required = storage
        .recovery_required_for()
        .map_err(|error| Error::runtime(format!("cannot inspect cache recovery state: {error}")))?;
    if let (true, ReadSource::ReadThrough(source)) = (recovery_required, &source) {
        source
            .repair_recovery_blockers(&storage)
            .map_err(|failure| {
                Error::runtime(format!(
                    "cannot repair read-through payloads before recovery: {failure:?}"
                ))
            })?;
    }
    recover_server_storage(&storage, &trusted_keys)?;
    Ok(ServerResources {
        storage: Arc::new(storage),
        source: Arc::new(source),
        authorizer: Arc::new(authorizer),
        trusted_keys,
    })
}

fn recover_server_storage(
    storage: &Storage,
    trusted_keys: &TrustedPublicKeys,
) -> Result<(), Error> {
    let started = Instant::now();
    let mut last_progress = Instant::now();
    if storage
        .recovery_required_for()
        .map_err(|error| Error::runtime(format!("cannot inspect cache recovery state: {error}")))?
    {
        eprintln!("narjar: recovery required; checking published narinfo references");
    }
    let status = storage
        .recover_if_required(trusted_keys, |checked| {
            if checked.get() % RECOVERY_PROGRESS_ENTRY_INTERVAL == 0
                || last_progress.elapsed() >= RECOVERY_PROGRESS_TIME_INTERVAL
            {
                eprintln!(
                    "narjar: recovery checked {checked} narinfo entries in {:.1}s",
                    started.elapsed().as_secs_f64()
                );
                last_progress = Instant::now();
            }
        })
        .map_err(|error| Error::runtime(format!("cannot recover cache before serving: {error}")))?;
    if let RecoveryStatus::Completed(checked) = status {
        eprintln!(
            "narjar: recovery checked {checked} narinfo entries and completed in {:.1}s",
            started.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

fn spawn_metrics_sampler(
    config: &ServeConfig,
    metrics: Arc<Metrics>,
    storage: Arc<Storage>,
    source: Arc<ReadSource>,
    stopping: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    let filesystem_sample = config
        .stats_filesystem_sample
        .as_ref()
        .map(|path| (path.clone(), config.data_dir.clone()));
    let maintenance_root = config.data_dir.clone();
    let min_free_bytes = config.min_free_bytes;
    metrics.sample_storage_capacity(&storage, min_free_bytes);
    thread::Builder::new()
        .name("narjar-metrics-sampler".to_owned())
        .spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                metrics.sample_periodic();
                source.maintain();
                metrics.sample_storage_capacity(&storage, min_free_bytes);
                metrics.sample_maintenance_sidecar(&maintenance_root);
                if let Some((path, root)) = &filesystem_sample {
                    metrics.sample_filesystem_sidecar(path, root);
                }
                thread::park_timeout(METRICS_SAMPLE_INTERVAL);
            }
        })
}

struct AcceptLoopContext {
    sender: Sender<AcceptedRequest>,
    admissions: Arc<Admissions>,
    metrics: Arc<Metrics>,
    stopping: Arc<AtomicBool>,
    publications: Arc<PublicationQueue>,
    active_connections: Arc<ActiveConnections>,
    io_timeout: Duration,
}

fn run_accept_loop(listener: TcpListener, context: AcceptLoopContext) -> Result<(), Error> {
    let mut poll = mio::Poll::new()
        .map_err(|error| Error::runtime(format!("cannot create accept poller: {error}")))?;
    let mut events = mio::Events::with_capacity(8);
    let mut listener = mio::net::TcpListener::from_std(listener);
    poll.registry()
        .register(
            &mut listener,
            ACCEPT_LISTENER_TOKEN,
            mio::Interest::READABLE,
        )
        .map_err(|error| Error::runtime(format!("cannot register accept listener: {error}")))?;
    run_accept_loop_with(
        context,
        || listener.accept().map(|(stream, _)| stream.into()),
        || match poll.poll(&mut events, Some(ACCEPT_POLL_INTERVAL)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
            Err(error) => Err(error),
        },
    )
}

fn run_accept_loop_with(
    context: AcceptLoopContext,
    mut accept: impl FnMut() -> io::Result<TcpStream>,
    mut wait_for_connection: impl FnMut() -> io::Result<()>,
) -> Result<(), Error> {
    while !context.stopping.load(Ordering::Acquire) {
        match accept() {
            Ok(stream) => {
                if context.stopping.load(Ordering::Acquire) {
                    drop(stream);
                    break;
                }
                configure_accepted_socket(&stream, context.io_timeout).map_err(|error| {
                    Error::runtime(format!("cannot configure socket timeouts: {error}"))
                })?;
                let admission = match context.admissions.try_acquire() {
                    Some(admission) => admission,
                    None => {
                        context
                            .metrics
                            .record_connection_outcome(ConnectionOutcome::AdmissionRejected);
                        let mut stream = stream;
                        let _ = write_status(&mut stream, StatusCode::TOO_MANY_REQUESTS);
                        continue;
                    }
                };
                let connection = match context.active_connections.register(&stream) {
                    Ok(connection) => connection,
                    Err(_) => {
                        context
                            .metrics
                            .record_connection_outcome(ConnectionOutcome::Disconnected);
                        drop(admission);
                        drop(stream);
                        continue;
                    }
                };
                if let Some(mut stream) = try_dispatch(
                    &context.sender,
                    &context.metrics,
                    admission,
                    stream,
                    connection,
                ) {
                    let _ = write_status(&mut stream, StatusCode::TOO_MANY_REQUESTS);
                }
            }
            Err(error) => {
                if continue_after_accept_error(error)? == AcceptWait::PollReadable
                    && !context.stopping.load(Ordering::Acquire)
                {
                    wait_for_connection().map_err(|wait_error| {
                        Error::runtime(format!("cannot wait for connections: {wait_error}"))
                    })?;
                }
            }
        }
    }
    context.publications.begin_draining();
    Ok(())
}

fn continue_after_accept_error(error: io::Error) -> Result<AcceptWait, Error> {
    match host::accept_error_kind(&error) {
        io::ErrorKind::WouldBlock => Ok(AcceptWait::PollReadable),
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => Ok(AcceptWait::Continue),
        _ => Err(Error::runtime(format!("cannot accept connection: {error}"))),
    }
}

pub(crate) fn serve(config: ServeConfig) -> Result<(), Error> {
    #[cfg(unix)]
    if let Some(settings) = &config.peer_share {
        crate::peer_share::ensure_store_readable(&settings.store_root).map_err(Error::runtime)?;
    }
    let stopping = Arc::new(AtomicBool::new(false));
    // Register first so this guard outlives every server resource during shutdown.
    let shutdown = host::install_shutdown(Arc::clone(&stopping))
        .map_err(|error| Error::runtime(format!("cannot install shutdown handler: {error}")))?;
    let ServerResources {
        storage,
        source,
        authorizer,
        trusted_keys,
    } = initialize_server_resources(&config)?;
    let setup = config
        .hosting
        .setup_document(&trusted_keys, authorizer.read_visibility())?
        .map(Arc::new);
    let publication_workers = match source.as_ref() {
        ReadSource::FlatCache => config.workers.get(),
        #[cfg(unix)]
        ReadSource::NativeStore(_) => 0,
        ReadSource::ReadThrough(source) if source.writable_push() => config.workers.get(),
        ReadSource::ReadThrough(_) => 0,
    };
    if config.track_access {
        storage
            .enable_access_tracking()
            .map_err(|error| Error::runtime(format!("cannot enable access tracking: {error}")))?;
    }
    let metrics = Arc::new(Metrics::new(config.egress_compression()));

    let listener = TcpListener::bind(config.listen)
        .map_err(|error| Error::runtime(format!("cannot listen on {}: {error}", config.listen)))?;
    let listener_address = listener
        .local_addr()
        .map_err(|error| Error::runtime(format!("cannot inspect listener: {error}")))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| Error::runtime(format!("cannot configure listener: {error}")))?;
    let metrics_sampler = spawn_metrics_sampler(
        &config,
        Arc::clone(&metrics),
        Arc::clone(&storage),
        Arc::clone(&source),
        Arc::clone(&stopping),
    )
    .map_err(|error| Error::runtime(format!("cannot start metrics sampler: {error}")))?;
    let population_sampler = config
        .stats_inventory_interval_seconds
        .map(|interval| {
            spawn_population_sampler(
                Arc::clone(&storage),
                Arc::clone(&metrics),
                Arc::clone(&stopping),
                Duration::from_secs(interval.get()),
            )
        })
        .transpose()
        .map_err(|error| Error::runtime(format!("cannot start population sampler: {error}")))?;
    #[cfg(unix)]
    let mut peer_services = PeerServiceSupervisor::new(Arc::clone(&stopping));
    #[cfg(unix)]
    peer_services.start_share(&config)?;
    #[cfg(unix)]
    let share_index = peer_services.share_index();
    #[cfg(unix)]
    peer_services.start_endpoint(&config)?;
    #[cfg(unix)]
    let peerix_provider = config
        .peerix_discovery
        .clone()
        .map(|settings| {
            let endpoint = peer_services
                .peerix_endpoint()
                .ok_or_else(|| Error::runtime("peerix discovery endpoint was not started"))?;
            crate::peerix_discovery::Provider::new(
                endpoint,
                settings,
                share_index.clone(),
                listener_address.port(),
            )
            .map(|provider| Arc::new(provider) as Arc<dyn crate::store_mesh::PeerProvider>)
            .map_err(Error::runtime)
        })
        .transpose()?;
    let upload_policy = NarUploadPolicy::with_limits(
        config.max_encoded_nar_bytes.get(),
        config.max_nar_bytes.get(),
        config.max_decoder_memory_bytes.get(),
        config.min_free_bytes,
    );
    let self_mdns_names = Arc::new(Mutex::new(
        config.hosting.initial_mdns_fullname().into_iter().collect(),
    ));
    #[cfg(unix)]
    let local_peer_storage = match (authorizer.read_visibility(), source.as_ref()) {
        (
            crate::cache::auth::ReadVisibility::Public,
            ReadSource::FlatCache | ReadSource::ReadThrough(_),
        ) => Some(crate::store_mesh::LocalCache {
            storage: Arc::clone(&storage),
            fill: config
                .peer_read_through
                .then(|| crate::store_mesh::PeerFill {
                    keys: Arc::clone(&trusted_keys),
                    policy: upload_policy,
                    encoding: config.egress_compression(),
                }),
        }),
        (_, ReadSource::NativeStore(_)) => None,
        (crate::cache::auth::ReadVisibility::Private, _) => None,
    };
    #[cfg(unix)]
    peer_services.start_store_mesh(
        &config,
        listener_address,
        self_mdns_names.clone(),
        local_peer_storage,
        Arc::clone(&metrics),
        peerix_provider.into_iter().collect(),
    )?;
    #[cfg(unix)]
    peer_services.start_tracker(&config)?;
    #[cfg(not(unix))]
    let peerix_refresh = start_peerix_refresh(&config, Arc::clone(&stopping))?;
    let control = match crate::control::ControlService::start(
        &config.data_dir,
        Arc::clone(&storage),
        Arc::clone(&trusted_keys),
        Arc::clone(&metrics),
        Arc::clone(&stopping),
    ) {
        Ok(control) => Some(control),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            eprintln!("narjar: online GC unavailable: {error}");
            None
        }
        Err(error) => {
            return Err(Error::runtime(format!(
                "cannot start maintenance control: {error}"
            )));
        }
    };

    println!(
        "listening http://{} workers={} max_in_flight={} max_nar_bytes={} max_encoded_nar_bytes={} max_decoder_memory_bytes={} max_concurrent_decoders={} min_free_bytes={} shutdown_grace_seconds={} io_timeout_seconds={} request_timeout_seconds={}",
        listener_address,
        config.workers,
        config.max_in_flight,
        config.max_nar_bytes,
        config.max_encoded_nar_bytes,
        config.max_decoder_memory_bytes,
        publication_workers,
        config.min_free_bytes,
        config.shutdown_grace_seconds,
        config.io_timeout_seconds,
        config.request_timeout_seconds
    );
    io::stdout()
        .flush()
        .map_err(|error| Error::runtime(format!("cannot report listener: {error}")))?;

    let min_free_bytes = config.min_free_bytes;
    let egress_compression = config.egress_compression();
    let max_encoded_nar_bytes = config.max_encoded_nar_bytes.get();
    let max_in_flight = config.max_in_flight.get();
    metrics.configure_pressure_limits(
        max_in_flight as u64,
        enum_map::enum_map! {
            WorkerKind::Request => config.workers.get() as u64,
            WorkerKind::Publication => publication_workers as u64,
        },
    );
    let admissions = Arc::new(Admissions::new(max_in_flight, Arc::clone(&metrics)));
    let active_connections = Arc::new(ActiveConnections::default());
    let (sender, receiver) = bounded::<AcceptedRequest>(max_in_flight);
    let (publication_sender, publication_receiver) = bounded::<QueuedPublication>(max_in_flight);
    let publications = Arc::new(PublicationQueue::new(
        publication_sender,
        Arc::clone(&metrics),
    ));
    let publication_handles = spawn_publication_workers(
        publication_workers,
        publication_receiver.clone(),
        PublicationWorkerContext {
            storage: Arc::clone(&storage),
            trusted_keys: Arc::clone(&trusted_keys),
            metrics: Arc::clone(&metrics),
            upload_policy,
            egress_compression,
        },
    )?;
    drop(publication_receiver);
    let (idle, idle_handle) = idle::IdleConnections::start(
        sender.clone(),
        Arc::clone(&metrics),
        Arc::clone(&stopping),
        max_in_flight,
        Duration::from_secs(config.io_timeout_seconds.get()),
    )
    .map_err(|error| Error::runtime(format!("cannot start idle connection monitor: {error}")))?;
    let request_context = RequestWorkerContext {
        setup,
        storage: Arc::clone(&storage),
        source: Arc::clone(&source),
        authorizer: Arc::clone(&authorizer),
        metrics: Arc::clone(&metrics),
        publications: Arc::clone(&publications),
        stopping: Arc::clone(&stopping),
        min_free_bytes,
        max_encoded_nar_bytes,
        io_timeout: Duration::from_secs(config.io_timeout_seconds.get()),
        request_timeout: Duration::from_secs(config.request_timeout_seconds.get()),
        idle,
        tracker: {
            #[cfg(unix)]
            {
                peer_services.tracker()
            }
            #[cfg(not(unix))]
            {
                peerix_refresh
                    .as_ref()
                    .map(|refresh| Arc::clone(&refresh.tracker))
            }
        },
    };
    let handles = spawn_request_workers(config.workers.get(), receiver.clone(), request_context);
    drop(receiver);

    let advertisement = config
        .hosting
        .advertise(listener_address, self_mdns_names)?;

    notify_service_ready(std::env::var_os("NOTIFY_SOCKET").as_deref())
        .map_err(|error| Error::runtime(format!("cannot report service readiness: {error}")))?;

    let accept_result = run_accept_loop(
        listener,
        AcceptLoopContext {
            sender,
            admissions,
            metrics: Arc::clone(&metrics),
            stopping: Arc::clone(&stopping),
            publications,
            active_connections: Arc::clone(&active_connections),
            io_timeout: Duration::from_secs(config.io_timeout_seconds.get()),
        },
    );
    let shutdown_started_at = Instant::now();
    if accept_result.is_err() {
        active_connections.cancel_all();
    }
    let Some(deadline) =
        shutdown_started_at.checked_add(Duration::from_secs(config.shutdown_grace_seconds.get()))
    else {
        active_connections.cancel_all();
        #[cfg(unix)]
        peer_services.begin_shutdown(shutdown_started_at);
        #[cfg(not(unix))]
        if let Some(refresh) = &peerix_refresh {
            refresh.handle.thread().unpark();
        }
        return Err(Error::runtime(
            "shutdown grace period exceeds the platform's supported duration",
        ));
    };
    #[cfg(unix)]
    peer_services.begin_shutdown(deadline);
    accept_result?;
    drop(advertisement);
    idle_handle
        .join()
        .map_err(|_| Error::runtime("idle connection monitor panicked"))?
        .map_err(|error| Error::runtime(format!("idle connection monitor failed: {error}")))?;
    metrics_sampler.thread().unpark();
    if let Some(sampler) = &population_sampler {
        sampler.thread().unpark();
    }
    #[cfg(not(unix))]
    if let Some(refresh) = &peerix_refresh {
        refresh.handle.thread().unpark();
    }
    if let Some(control) = control
        && let Err(error) = control.finish(deadline)
    {
        active_connections.cancel_all();
        return Err(Error::runtime(format!(
            "maintenance shutdown failed: {error}"
        )));
    }
    while handles.iter().any(|handle| !handle.is_finished()) {
        if Instant::now() >= deadline {
            active_connections.cancel_all();
            return Err(Error::runtime("shutdown grace period expired"));
        }
        thread::sleep(SHUTDOWN_JOIN_POLL_INTERVAL);
    }
    for handle in handles {
        handle
            .join()
            .map_err(|_| Error::runtime("request worker panicked"))?;
    }
    while publication_handles
        .iter()
        .any(|handle| !handle.is_finished())
    {
        if Instant::now() >= deadline {
            active_connections.cancel_all();
            return Err(Error::runtime("shutdown grace period expired"));
        }
        thread::sleep(SHUTDOWN_JOIN_POLL_INTERVAL);
    }
    for handle in publication_handles {
        handle
            .join()
            .map_err(|_| Error::runtime("publication worker panicked"))?;
    }
    metrics_sampler
        .join()
        .map_err(|_| Error::runtime("metrics sampler panicked"))?;
    if let Some(sampler) = population_sampler {
        sampler
            .join()
            .map_err(|_| Error::runtime("population sampler panicked"))?;
    }
    #[cfg(unix)]
    if let Err(error) = peer_services.finish(deadline) {
        active_connections.cancel_all();
        return Err(error);
    }
    #[cfg(not(unix))]
    if let Some(refresh) = &peerix_refresh {
        while !refresh.handle.is_finished() {
            if Instant::now() >= deadline {
                active_connections.cancel_all();
                return Err(Error::runtime("shutdown grace period expired"));
            }
            thread::sleep(SHUTDOWN_JOIN_POLL_INTERVAL);
        }
    }
    #[cfg(not(unix))]
    if let Some(refresh) = peerix_refresh {
        refresh
            .handle
            .join()
            .map_err(|_| Error::runtime("peerix tracker refresh panicked"))?;
    }

    drop(source);
    drop(storage);
    shutdown.complete();
    Ok(())
}

#[cfg(unix)]
fn start_peer_share(
    config: &ServeConfig,
    stopping: Arc<AtomicBool>,
) -> Result<Option<crate::peer_share::PeerShareService>, Error> {
    let Some(settings) = config.peer_share.clone() else {
        return Ok(None);
    };
    crate::peer_share::PeerShareService::start(settings, stopping)
        .map(Some)
        .map_err(Error::runtime)
}

#[cfg(unix)]
fn start_peerix_endpoint(
    config: &ServeConfig,
    share: Option<Arc<crate::peer_share::ShareIndex>>,
) -> Result<Option<Arc<crate::peerix_endpoint::PeerEndpoint>>, Error> {
    let settings = config.peerix_endpoint.clone().or_else(|| {
        config
            .peerix_discovery
            .as_ref()
            .map(|discovery| crate::peerix_endpoint::EndpointSettings {
                state_dir: config.data_dir.join("peerix"),
                stall_timeout: discovery.timeout,
                lan_discovery: discovery.lan,
            })
    });
    let Some(settings) = settings else {
        return Ok(None);
    };
    let lan_only = config.peerix_endpoint.is_none()
        && config.peerix_discovery.as_ref().is_some_and(|discovery| {
            discovery.lan && discovery.trackers.is_empty() && discovery.endpoint_ids.is_empty()
        });
    let started = if lan_only {
        crate::peerix_endpoint::PeerEndpoint::start_local(&settings, share)
    } else {
        crate::peerix_endpoint::PeerEndpoint::start(&settings, share)
    };
    started.map(Arc::new).map(Some).map_err(Error::runtime)
}

#[cfg(unix)]
fn start_store_mesh(
    config: &ServeConfig,
    share: Option<Arc<crate::peer_share::ShareIndex>>,
    listener: SocketAddr,
    self_names: crate::discovery::hosting::SelfMdnsNames,
    local_storage: Option<crate::store_mesh::LocalCache>,
    metrics: Arc<crate::cache::metrics::Metrics>,
    peer_providers: Vec<Arc<dyn crate::store_mesh::PeerProvider>>,
) -> Result<Option<crate::store_mesh::StoreMesh>, Error> {
    let Some(settings) = config.store_mesh.clone() else {
        return Ok(None);
    };
    crate::store_mesh::StoreMesh::start_with_mdns_identity(
        &settings,
        share,
        crate::store_mesh::StoreMeshServices {
            listener,
            public_origin: config.hosting.public_origin(),
            self_names,
            local_storage,
            metrics,
            peer_providers,
        },
    )
    .map(Some)
    .map_err(Error::runtime)
}

struct PeerixRefresh {
    tracker: Arc<crate::peerix_tracker::Tracker>,
    handle: thread::JoinHandle<()>,
}

#[cfg(unix)]
struct PeerServiceSupervisor {
    stopping: Arc<AtomicBool>,
    shutdown_deadline: Option<Instant>,
    share: Option<crate::peer_share::PeerShareService>,
    share_index: Option<Arc<crate::peer_share::ShareIndex>>,
    endpoint: Option<Arc<crate::peerix_endpoint::PeerEndpoint>>,
    mesh: Option<crate::store_mesh::StoreMesh>,
    tracker: Option<PeerixRefresh>,
}

#[cfg(unix)]
impl PeerServiceSupervisor {
    fn new(stopping: Arc<AtomicBool>) -> Self {
        Self {
            stopping,
            shutdown_deadline: None,
            share: None,
            share_index: None,
            endpoint: None,
            mesh: None,
            tracker: None,
        }
    }

    fn start_share(&mut self, config: &ServeConfig) -> Result<(), Error> {
        let Some(service) = start_peer_share(config, Arc::clone(&self.stopping))? else {
            return Ok(());
        };
        self.share_index = Some(service.index());
        register_peer_service(&mut self.share, "share", service)
    }

    fn share_index(&self) -> Option<Arc<crate::peer_share::ShareIndex>> {
        self.share_index.as_ref().map(Arc::clone)
    }

    fn start_endpoint(&mut self, config: &ServeConfig) -> Result<(), Error> {
        let Some(endpoint) = start_peerix_endpoint(config, self.share_index())? else {
            return Ok(());
        };
        register_peer_service(&mut self.endpoint, "peerix endpoint", endpoint)
    }

    fn peerix_endpoint(&self) -> Option<Arc<crate::peerix_endpoint::PeerEndpoint>> {
        self.endpoint.as_ref().map(Arc::clone)
    }

    fn start_store_mesh(
        &mut self,
        config: &ServeConfig,
        listener: SocketAddr,
        self_names: crate::discovery::hosting::SelfMdnsNames,
        local_storage: Option<crate::store_mesh::LocalCache>,
        metrics: Arc<crate::cache::metrics::Metrics>,
        peer_providers: Vec<Arc<dyn crate::store_mesh::PeerProvider>>,
    ) -> Result<(), Error> {
        let Some(mesh) = start_store_mesh(
            config,
            self.share_index(),
            listener,
            self_names,
            local_storage,
            metrics,
            peer_providers,
        )?
        else {
            return Ok(());
        };
        register_peer_service(&mut self.mesh, "store mesh", mesh)
    }

    fn start_tracker(&mut self, config: &ServeConfig) -> Result<(), Error> {
        let Some(tracker) = start_peerix_refresh(config, Arc::clone(&self.stopping))? else {
            return Ok(());
        };
        register_peer_service(&mut self.tracker, "peerix tracker", tracker)
    }

    fn tracker(&self) -> Option<Arc<crate::peerix_tracker::Tracker>> {
        self.tracker
            .as_ref()
            .map(|refresh| Arc::clone(&refresh.tracker))
    }

    fn unpark(&self) {
        if let Some(share) = &self.share {
            share.unpark();
        }
        if let Some(tracker) = &self.tracker {
            tracker.handle.thread().unpark();
        }
    }

    fn request_shutdown(&self) {
        self.stopping.store(true, Ordering::Release);
        self.unpark();
    }

    fn begin_shutdown(&mut self, deadline: Instant) -> Instant {
        let deadline = *self.shutdown_deadline.get_or_insert(deadline);
        self.request_shutdown();
        deadline
    }

    fn teardown_runtimes_until(&mut self, deadline: Instant) -> Result<(), Error> {
        let endpoint = self.endpoint.take();
        let mesh = self.mesh.take();
        if endpoint.is_none() && mesh.is_none() {
            return Ok(());
        }
        run_peer_teardown_until(deadline, move || {
            drop(mesh);
            if let Some(endpoint) = endpoint {
                endpoint.shutdown_until(deadline)?;
            }
            Ok(())
        })
    }

    fn finish(mut self, deadline: Instant) -> Result<(), Error> {
        let deadline = self.begin_shutdown(deadline);
        if let Some(share) = self.share.take() {
            share.join_until(deadline).map_err(Error::runtime)?;
        }

        self.teardown_runtimes_until(deadline)?;

        if let Some(tracker) = self.tracker.take() {
            join_peerix_refresh_until(tracker, deadline)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for PeerServiceSupervisor {
    fn drop(&mut self) {
        // Errors during startup or shutdown still cancel the services already
        // registered here. The deadline keeps error cleanup bounded, and the
        // join helpers retain unfinished workers in cleanup threads.
        let deadline = self.shutdown_deadline.unwrap_or_else(|| {
            Instant::now()
                .checked_add(PEER_STARTUP_CLEANUP_GRACE)
                .unwrap_or_else(Instant::now)
        });
        self.begin_shutdown(deadline);
        if let Some(share) = self.share.take()
            && let Err(error) = share.join_until(deadline)
        {
            eprintln!("narjar: peer share cleanup did not finish: {error}");
        }
        if let Err(error) = self.teardown_runtimes_until(deadline) {
            eprintln!("narjar: peer runtime teardown did not finish: {error}");
        }
        if let Some(tracker) = self.tracker.take()
            && let Err(error) = join_peerix_refresh_until(tracker, deadline)
        {
            eprintln!("narjar: peerix tracker cleanup did not finish: {error}");
        }
    }
}

#[cfg(unix)]
fn register_peer_service<T>(slot: &mut Option<T>, name: &str, service: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::runtime(format!(
            "peer {name} service was registered more than once"
        )));
    }
    *slot = Some(service);
    Ok(())
}

#[cfg(unix)]
fn wait_for_peer_service(
    deadline: Instant,
    mut is_finished: impl FnMut() -> bool,
) -> Result<(), Error> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::runtime("shutdown grace period expired"));
        }
        if is_finished() {
            return if Instant::now() < deadline {
                Ok(())
            } else {
                Err(Error::runtime("shutdown grace period expired"))
            };
        }
        thread::sleep(remaining.min(SHUTDOWN_JOIN_POLL_INTERVAL));
    }
}

#[cfg(unix)]
fn join_peerix_refresh_until(refresh: PeerixRefresh, deadline: Instant) -> Result<(), Error> {
    let (joined, result) = std::sync::mpsc::sync_channel(1);
    let joiner = thread::Builder::new()
        .name("narjar-peerix-tracker-join".to_owned())
        .spawn(move || {
            let PeerixRefresh { tracker, handle } = refresh;
            let result = handle.join().map_err(|_| "peerix tracker refresh panicked");
            drop(tracker);
            let _ = joined.send(result);
        })
        .map_err(|error| Error::runtime(format!("cannot start peerix tracker cleanup: {error}")))?;
    wait_for_peer_service(deadline, || joiner.is_finished())?;
    joiner
        .join()
        .map_err(|_| Error::runtime("peerix tracker cleanup worker panicked"))?;
    result
        .recv()
        .map_err(|_| Error::runtime("peerix tracker cleanup worker exited without a result"))?
        .map_err(Error::runtime)
}

#[cfg(unix)]
fn run_peer_teardown_until(
    deadline: Instant,
    teardown: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Result<(), Error> {
    let (finished, result) = std::sync::mpsc::sync_channel(1);
    let handle = thread::Builder::new()
        .name("narjar-peer-runtime-teardown".to_owned())
        .spawn(move || {
            let _ = finished.send(teardown());
        })
        .map_err(|error| Error::runtime(format!("cannot start peer runtime teardown: {error}")))?;
    wait_for_peer_service(deadline, || handle.is_finished())?;
    handle
        .join()
        .map_err(|_| Error::runtime("peer runtime teardown panicked"))?;
    result
        .recv()
        .map_err(|_| Error::runtime("peer runtime teardown exited without a result"))?
        .map_err(Error::runtime)
}

fn start_peerix_refresh(
    config: &ServeConfig,
    stopping: Arc<AtomicBool>,
) -> Result<Option<PeerixRefresh>, Error> {
    let Some(settings) = config.peerix_tracker.clone() else {
        return Ok(None);
    };
    let tracker = Arc::new(crate::peerix_tracker::Tracker::new(settings));
    let refresh = Arc::clone(&tracker);
    let handle = thread::Builder::new()
        .name("narjar-peerix-tracker".to_owned())
        .spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                if let Err(error) = refresh.refresh() {
                    eprintln!("narjar: peerix tracker refresh failed: {error}");
                }
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                thread::park_timeout(crate::peerix_tracker::REFRESH_INTERVAL);
            }
        })
        .map_err(|error| Error::runtime(format!("cannot start peerix tracker refresh: {error}")))?;
    Ok(Some(PeerixRefresh { tracker, handle }))
}

fn spawn_population_sampler(
    storage: Arc<Storage>,
    metrics: Arc<Metrics>,
    stopping: Arc<AtomicBool>,
    interval: Duration,
) -> io::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("narjar-population-sampler".to_owned())
        .spawn(move || {
            thread::park_timeout(POPULATION_SAMPLE_INITIAL_DELAY);
            while !stopping.load(Ordering::Acquire) {
                let started = Instant::now();
                let started_at_unix_seconds = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let result = storage
                    .population_counts(&stopping)
                    .map_err(|_| PopulationScanFailure);
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                metrics.record_population_scan(
                    storage.backend(),
                    result,
                    started_at_unix_seconds,
                    started.elapsed().as_secs_f64(),
                );
                thread::park_timeout(interval);
            }
        })
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Read, Write},
        net::{TcpListener, TcpStream},
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{Arc, atomic::AtomicBool},
        thread,
        time::{Duration, Instant},
    };

    use crate::cache::{http_server::Request, metrics::Metrics};

    use super::{
        ActiveConnections, Admissions, configure_accepted_socket, request_read_failure_outcome,
    };
    use crate::cache::metrics::ConnectionOutcome;

    #[cfg(unix)]
    #[test]
    fn peer_share_does_not_start_without_a_store_root() {
        use std::sync::atomic::AtomicBool;

        use clap::{Args as _, Command, FromArgMatches};

        use crate::config::{ServeArgs, ServeConfig};

        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from(["serve", "--data-dir", "/cache"])
            .expect("serve arguments should parse");
        let config = ServeConfig::try_from(
            ServeArgs::from_arg_matches(&matches).expect("serve arguments should deserialize"),
        )
        .expect("flat-cache config should validate");
        let started = super::start_peer_share(&config, Arc::new(AtomicBool::new(true)))
            .expect("absent peer share starts nothing");
        assert!(started.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn peer_service_supervisor_drop_cancels_partial_startup() {
        use clap::{Args as _, Command, FromArgMatches};

        use crate::config::{ServeArgs, ServeConfig};

        let root = tempfile::tempdir().expect("temporary root");
        let data_dir = root.path().join("cache");
        let store_dir = root.path().join("store");
        let invalid_endpoint_state = root.path().join("not-a-directory");
        std::fs::create_dir_all(&store_dir).expect("store directory");
        std::fs::write(&invalid_endpoint_state, b"file").expect("endpoint path blocker");

        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from([
                "serve",
                "--data-dir",
                data_dir.to_str().expect("utf-8 data directory"),
                "--peer-share-store",
                store_dir.to_str().expect("utf-8 store directory"),
                "--peerix-endpoint",
                "--peerix-endpoint-state-dir",
                invalid_endpoint_state
                    .to_str()
                    .expect("utf-8 endpoint state path"),
            ])
            .expect("serve arguments should parse");
        let config = ServeConfig::try_from(
            ServeArgs::from_arg_matches(&matches).expect("serve arguments should deserialize"),
        )
        .expect("peer service config should validate");

        let stopping = Arc::new(AtomicBool::new(false));
        let mut supervisor = super::PeerServiceSupervisor::new(Arc::clone(&stopping));
        supervisor.start_share(&config).expect("share should start");
        let first_index = supervisor.share_index().expect("shared index");
        let second_index = supervisor.share_index().expect("same shared index");
        assert!(Arc::ptr_eq(&first_index, &second_index));

        let endpoint_error = supervisor
            .start_endpoint(&config)
            .expect_err("endpoint state path is not a directory");
        assert!(endpoint_error.to_string().contains("state directory"));
        drop(supervisor);
        assert!(
            stopping.load(std::sync::atomic::Ordering::Acquire),
            "dropping a partially initialized supervisor must request cancellation"
        );
    }

    #[cfg(unix)]
    #[test]
    fn peer_service_supervisor_finish_joins_share_workers() {
        use clap::{Args as _, Command, FromArgMatches};

        use crate::config::{ServeArgs, ServeConfig};

        let root = tempfile::tempdir().expect("temporary root");
        let data_dir = root.path().join("cache");
        let store_dir = root.path().join("store");
        std::fs::create_dir_all(&store_dir).expect("store directory");
        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from([
                "serve",
                "--data-dir",
                data_dir.to_str().expect("utf-8 data directory"),
                "--peer-share-store",
                store_dir.to_str().expect("utf-8 store directory"),
            ])
            .expect("serve arguments should parse");
        let config = ServeConfig::try_from(
            ServeArgs::from_arg_matches(&matches).expect("serve arguments should deserialize"),
        )
        .expect("peer service config should validate");

        let stopping = Arc::new(AtomicBool::new(false));
        let mut supervisor = super::PeerServiceSupervisor::new(Arc::clone(&stopping));
        supervisor.start_share(&config).expect("share should start");
        supervisor
            .finish(Instant::now() + Duration::from_secs(3))
            .expect("peer share workers should stop and join");
        assert!(stopping.load(std::sync::atomic::Ordering::Acquire));
    }

    #[cfg(unix)]
    #[test]
    fn peer_service_supervisor_finish_joins_endpoint_runtime() {
        let root = tempfile::tempdir().expect("temporary root");
        let endpoint = crate::peerix_endpoint::PeerEndpoint::start_local(
            &crate::peerix_endpoint::EndpointSettings {
                state_dir: root.path().join("endpoint"),
                stall_timeout: Duration::from_secs(1),
                lan_discovery: false,
            },
            None,
        )
        .expect("local peerix endpoint");

        let stopping = Arc::new(AtomicBool::new(false));
        let mut supervisor = super::PeerServiceSupervisor::new(Arc::clone(&stopping));
        supervisor.endpoint = Some(Arc::new(endpoint));
        supervisor
            .finish(Instant::now() + Duration::from_secs(3))
            .expect("endpoint should close and its runtime should join");
        assert!(stopping.load(std::sync::atomic::Ordering::Acquire));
    }

    #[cfg(unix)]
    #[test]
    fn peer_service_supervisor_drop_keeps_the_original_shutdown_deadline() {
        let stopping = Arc::new(AtomicBool::new(false));
        let (entered, wait_for_entry) = std::sync::mpsc::channel();
        let (release, wait_for_release) = std::sync::mpsc::channel();
        let (exited, wait_for_exit) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            entered.send(()).unwrap();
            wait_for_release.recv().unwrap();
            exited.send(()).unwrap();
        });
        wait_for_entry
            .recv_timeout(Duration::from_secs(1))
            .expect("tracker worker entered its blocking wait");

        let mut supervisor = super::PeerServiceSupervisor::new(Arc::clone(&stopping));
        supervisor.tracker = Some(super::PeerixRefresh {
            tracker: Arc::new(crate::peerix_tracker::Tracker::new(
                crate::peerix_tracker::TrackerSettings {
                    upstream: "http://127.0.0.1:1".parse().unwrap(),
                    timeout: Duration::from_secs(1),
                },
            )),
            handle,
        });
        let original_deadline = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("past deadline");
        supervisor.begin_shutdown(original_deadline);

        let (start_release, wait_for_release_start) = std::sync::mpsc::channel();
        let release_worker = thread::spawn(move || {
            wait_for_release_start.recv().unwrap();
            thread::sleep(Duration::from_secs(1));
            release.send(()).unwrap();
        });
        let drop_started = Instant::now();
        start_release.send(()).unwrap();
        drop(supervisor);
        assert!(
            drop_started.elapsed() < Duration::from_millis(750),
            "Drop must use the already-expired shutdown deadline"
        );
        assert!(wait_for_exit.try_recv().is_err());
        release_worker.join().expect("release helper should finish");
        wait_for_exit
            .recv_timeout(Duration::from_secs(1))
            .expect("cleanup worker should join after the blocked service exits");
    }

    #[cfg(unix)]
    #[test]
    fn peer_service_registration_rejects_duplicate_owners() {
        let mut slot = None;
        super::register_peer_service(&mut slot, "test", 1).unwrap();
        assert!(super::register_peer_service(&mut slot, "test", 2).is_err());
        assert_eq!(slot, Some(1));
    }

    #[cfg(unix)]
    #[test]
    fn tracker_cleanup_joins_a_blocked_worker_after_cancellation() {
        let stopping = Arc::new(AtomicBool::new(false));
        let worker_stopping = Arc::clone(&stopping);
        let (entered, wait_for_entry) = std::sync::mpsc::channel();
        let (exited, wait_for_exit) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            entered.send(()).unwrap();
            while !worker_stopping.load(std::sync::atomic::Ordering::Acquire) {
                thread::park();
            }
            exited.send(()).unwrap();
        });
        wait_for_entry
            .recv_timeout(Duration::from_secs(1))
            .expect("tracker worker entered its blocking wait");

        let refresh = super::PeerixRefresh {
            tracker: Arc::new(crate::peerix_tracker::Tracker::new(
                crate::peerix_tracker::TrackerSettings {
                    upstream: "http://127.0.0.1:1".parse().unwrap(),
                    timeout: Duration::from_secs(1),
                },
            )),
            handle,
        };
        stopping.store(true, std::sync::atomic::Ordering::Release);
        refresh.handle.thread().unpark();
        super::join_peerix_refresh_until(refresh, Instant::now() + Duration::from_secs(2))
            .expect("blocked tracker worker should wake and join");
        wait_for_exit
            .recv_timeout(Duration::from_secs(1))
            .expect("tracker worker terminated before cleanup returned");
    }

    #[cfg(unix)]
    #[test]
    fn peer_runtime_teardown_returns_at_its_deadline_while_cleanup_finishes() {
        let (started, wait_for_start) = std::sync::mpsc::channel();
        let (release, wait_for_release) = std::sync::mpsc::sync_channel(1);
        let (finished, wait_for_finish) = std::sync::mpsc::channel();
        let deadline = Instant::now() + Duration::from_millis(75);
        let error = super::run_peer_teardown_until(deadline, move || {
            started.send(()).unwrap();
            wait_for_release.recv().unwrap();
            finished.send(()).unwrap();
            Ok(())
        })
        .expect_err("stalled teardown must respect the grace deadline");
        assert!(error.to_string().contains("shutdown grace period expired"));
        wait_for_start
            .recv_timeout(Duration::from_secs(1))
            .expect("teardown worker started");
        release.send(()).unwrap();
        wait_for_finish
            .recv_timeout(Duration::from_secs(1))
            .expect("teardown worker completed after release");
    }

    #[cfg(unix)]
    #[test]
    fn peerix_endpoint_stays_off_without_the_flag_and_leaves_mdns_advertise_unset() {
        use clap::{Args as _, Command, FromArgMatches};

        use crate::config::{ServeArgs, ServeConfig};

        let state = tempfile::tempdir().expect("state");
        let data_dir = state.path().to_str().expect("utf-8 path");
        let off = serve_config(&[
            "serve",
            "--data-dir",
            data_dir,
            "--public-url",
            "http://10.0.0.8:5000",
        ]);
        assert!(off.peerix_endpoint.is_none());
        assert!(format!("{:?}", off.hosting).contains("advertisement: None"));
        let started = super::start_peerix_endpoint(&off, None).expect("endpoint stays off");
        assert!(started.is_none());
        assert!(!state.path().join("peerix").exists());

        let on = serve_config(&[
            "serve",
            "--data-dir",
            data_dir,
            "--public-url",
            "http://10.0.0.8:5000",
            "--advertise",
            "--peerix-endpoint",
        ]);
        assert!(on.peerix_endpoint.is_some());
        assert!(format!("{:?}", on.hosting).contains("advertisement: Some"));

        let mesh_off = serve_config(&["serve", "--data-dir", data_dir]);
        assert!(mesh_off.store_mesh.is_none());
        let started = super::start_store_mesh(
            &mesh_off,
            None,
            "127.0.0.1:8080".parse().unwrap(),
            Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new())),
            None,
            Arc::new(crate::cache::metrics::Metrics::default()),
            Vec::new(),
        )
        .expect("mesh stays off");
        assert!(started.is_none());

        let mesh_on = serve_config(&[
            "serve",
            "--data-dir",
            data_dir,
            "--public-url",
            "http://10.0.0.8:5000",
            "--store-mesh-host",
            "other=100.64.0.2",
        ]);
        assert!(mesh_on.store_mesh.is_some());
        assert!(format!("{:?}", mesh_on.hosting).contains("advertisement: None"));

        let mdns_on = serve_config(&["serve", "--data-dir", data_dir, "--peer-substituter-mdns"]);
        assert!(mdns_on.store_mesh.as_ref().is_some_and(|mesh| {
            mesh.mdns_enabled && mesh.hosts.is_empty() && mesh.listen.is_none()
        }));

        fn serve_config(args: &[&str]) -> ServeConfig {
            let matches = ServeArgs::augment_args(Command::new("serve"))
                .try_get_matches_from(args)
                .expect("serve arguments should parse");
            ServeConfig::try_from(
                ServeArgs::from_arg_matches(&matches).expect("serve arguments should deserialize"),
            )
            .expect("flat-cache config should validate")
        }
    }

    #[test]
    fn peerix_tracker_stays_off_without_the_flag_and_does_not_dial_when_stopping() {
        use std::sync::atomic::AtomicBool;

        use clap::{Args as _, Command, FromArgMatches};

        use crate::config::{ServeArgs, ServeConfig};

        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from(["serve", "--data-dir", "/cache"])
            .expect("serve arguments should parse");
        let config = ServeConfig::try_from(
            ServeArgs::from_arg_matches(&matches).expect("serve arguments should deserialize"),
        )
        .expect("flat-cache config should validate");
        let started = super::start_peerix_refresh(&config, Arc::new(AtomicBool::new(true)))
            .expect("absent tracker starts nothing");
        assert!(started.is_none());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let upstream = format!("http://{address}/peerix");
        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from([
                "serve",
                "--data-dir",
                "/cache",
                "--io-timeout-seconds",
                "1",
                "--peerix-tracker",
                "--peerix-tracker-upstream",
                upstream.as_str(),
            ])
            .expect("tracker arguments should parse");
        let config = ServeConfig::try_from(
            ServeArgs::from_arg_matches(&matches).expect("tracker arguments should deserialize"),
        )
        .expect("tracker config should validate");
        let started = super::start_peerix_refresh(&config, Arc::new(AtomicBool::new(true)))
            .expect("stopping tracker can start");
        started
            .expect("refresh thread")
            .handle
            .join()
            .expect("refresh thread");
        assert!(listener.accept().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn peer_cache_rejects_overlapping_store_paths_including_aliases() {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join("store");
        let cache = root.path().join("cache");
        std::fs::create_dir_all(store.join("nested")).unwrap();
        std::fs::create_dir(&cache).unwrap();
        std::os::unix::fs::symlink(&store, root.path().join("alias")).unwrap();
        for path in [
            store.clone(),
            root.path().join("alias/nested"),
            root.path().to_owned(),
        ] {
            assert!(super::check_peer_cache_path(&path, Some(&store)).is_err());
        }
        super::check_peer_cache_path(&cache, Some(&store)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn peer_read_through_requires_trust_and_public_reads_before_installing_leases() {
        use crate::cache::storage::SupportedStorageBackend;
        use crate::config::{ServeArgs, ServeConfig};
        use clap::{Args, Command, FromArgMatches};
        use data_encoding::BASE64;
        use ed25519_dalek::SigningKey;
        let key = SigningKey::from_bytes(&[5; 32]);
        for (private, trusted) in [(true, true), (false, false), (false, true)] {
            let root = tempfile::tempdir().unwrap();
            let data = root.path().join("cache");
            crate::operator::initialize_cache(
                data.clone(),
                0,
                private,
                SupportedStorageBackend::FLAT,
            )
            .unwrap();
            if trusted {
                std::fs::write(
                    data.join("trusted-public-keys"),
                    format!("peer:{}\n", BASE64.encode(key.verifying_key().as_bytes())),
                )
                .unwrap();
            }
            let matches = ServeArgs::augment_args(Command::new("serve"))
                .try_get_matches_from([
                    "serve",
                    "--data-dir",
                    data.to_str().unwrap(),
                    "--peer-substituter-mdns",
                    "--peer-substituter-read-through",
                    "--min-free-bytes",
                    "0",
                ])
                .unwrap();
            let config =
                ServeConfig::try_from(ServeArgs::from_arg_matches(&matches).unwrap()).unwrap();
            let accepted = !private && trusted;
            let resources = super::initialize_server_resources(&config);
            assert_eq!(resources.is_ok(), accepted, "{:?}", resources.err());
            assert_eq!(data.join(".narjar-advertisements").exists(), accepted);
        }
    }

    #[test]
    fn read_through_startup_repairs_missing_advertised_output_before_recovery() {
        use clap::{Args, Command, FromArgMatches};
        use data_encoding::BASE64;
        use ed25519_dalek::{Signer, SigningKey};
        use narjar::nar_encode::{Encoder, Event};

        use crate::{
            cache::{
                narinfo::{NarInfoMetadata, TrustedPublicKeys},
                object::{
                    CompressionCodec, NarFileName, NarIdentity, NarRepresentation, NarSize,
                    WireEncoding,
                },
                storage::{Directory, Storage, SupportedStorageBackend},
            },
            config::{ServeArgs, ServeConfig},
        };

        let temporary = tempfile::tempdir().unwrap();
        let data_dir = temporary.path().join("cache");
        crate::operator::initialize_cache(
            data_dir.clone(),
            0,
            false,
            SupportedStorageBackend::FLAT,
        )
        .unwrap();

        let signer = SigningKey::from_bytes(&[19; 32]);
        let encoded_key = format!(
            "fixture:{}\n",
            BASE64.encode(signer.verifying_key().as_bytes())
        );
        std::fs::write(data_dir.join("trusted-public-keys"), encoded_key).unwrap();
        let trusted = TrustedPublicKeys::parse(&format!(
            "fixture:{}",
            BASE64.encode(signer.verifying_key().as_bytes())
        ))
        .unwrap();

        let mut nar = Encoder::new(Vec::new()).unwrap();
        nar.push(Event::BeginDirectory).unwrap();
        nar.push(Event::Entry(b"payload")).unwrap();
        nar.push(Event::BeginFile {
            executable: false,
            size: 4,
        })
        .unwrap();
        nar.push(Event::FileChunk(b"data")).unwrap();
        nar.push(Event::EndFile).unwrap();
        nar.push(Event::EndDirectory).unwrap();
        let (nar_bytes, summary) = nar.finish().unwrap();
        let identity = NarIdentity::new(
            crate::cache::object::NarHash::from_digest(summary.raw_sha256),
            NarSize::new(summary.raw_size),
        );
        let store =
            crate::cache::storage::StoreHash::parse("00000000000000000000000000000000").unwrap();
        let mut metadata = NarInfoMetadata::from_store_metadata(
            "/nix/store/00000000000000000000000000000000-startup-repair".to_owned(),
            None,
            None,
            identity,
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let signature = signer.sign(metadata.claims().fingerprint().as_bytes());
        metadata.add_signature(format!("fixture:{}", BASE64.encode(&signature.to_bytes())));
        let source_metadata = metadata
            .serialize(NarRepresentation::Raw(identity))
            .unwrap();

        let root = Directory::open(&data_dir).unwrap();
        let storage = Storage::open(&root, SupportedStorageBackend::FLAT).unwrap();
        let policy = crate::cache::storage::NarUploadPolicy::new(1024 * 1024, 0);
        storage
            .publish_nar(
                NarFileName::raw(identity.hash()),
                nar_bytes.as_slice(),
                nar_bytes.len() as u64,
                policy,
            )
            .unwrap();
        let validated = trusted.validate(&store, source_metadata).unwrap();
        let bound = storage
            .bind_narinfo(
                validated,
                WireEncoding::Compressed(CompressionCodec::Zstd),
                policy,
            )
            .unwrap();
        let output = bound.output();
        bound.publish().unwrap();
        let output_name = match output {
            NarRepresentation::Compressed(compressed) => compressed.encoded().file_name(),
            NarRepresentation::Raw(_) => panic!("the test publishes compressed output"),
        };
        std::fs::remove_file(data_dir.join("nar").join(output_name.to_string())).unwrap();
        drop(storage);

        let recovery_marker = std::fs::File::create(data_dir.join(".narjar-recovery")).unwrap();
        crate::cache::filesystem::set_file_privacy(
            &recovery_marker,
            crate::cache::filesystem::FilePrivacy::Private,
        )
        .unwrap();
        recovery_marker.sync_all().unwrap();
        let arguments = [
            "serve",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--serve-source",
            "read-through",
            "--edge-upstream",
            "http://127.0.0.1:1",
            "--min-free-bytes",
            "0",
        ];
        let matches = ServeArgs::augment_args(Command::new("serve"))
            .try_get_matches_from(arguments)
            .unwrap();
        let config = ServeConfig::try_from(ServeArgs::from_arg_matches(&matches).unwrap()).unwrap();

        let resources = super::initialize_server_resources(&config).unwrap();
        assert!(!resources.storage.recovery_required_for().unwrap());
        assert!(resources.storage.open_nar(output_name).unwrap().is_some());
        let published = resources
            .storage
            .read_advertised_narinfo(&store)
            .unwrap()
            .unwrap();
        let published = trusted
            .verify_external_narinfo_for_transfer(&store, published.bytes)
            .unwrap()
            .into_publication();
        assert_eq!(published.payload(), output);
    }

    #[test]
    fn standalone_serving_needs_no_notification_socket() {
        super::notify_service_ready(None).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn notification_requires_an_absolute_or_abstract_address() {
        for address in ["", "relative.sock"] {
            assert_eq!(
                super::notify_service_ready(Some(address.as_ref()))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_can_receive_readiness_on_its_abstract_socket() {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixDatagram},
        };
        let directory = tempfile::tempdir().unwrap();
        let name = directory.path().as_os_str().as_encoded_bytes();
        let receiver =
            UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name).unwrap()).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let socket = std::ffi::OsString::from(format!("@{}", directory.path().display()));
        super::notify_service_ready(Some(&socket)).unwrap();
        let mut message = [0; 32];
        let size = receiver.recv(&mut message).unwrap();
        assert_eq!(&message[..size], b"READY=1");
    }

    #[test]
    fn aborted_pending_connections_do_not_stop_accepting_requests() {
        assert_accepts_after_connection_error(io::ErrorKind::ConnectionAborted.into());
    }

    #[cfg(unix)]
    #[test]
    fn permanent_listener_errors_are_not_retried() {
        use rustix::io::Errno;
        for errno in [
            Errno::BADF,
            Errno::INVAL,
            Errno::NOTSOCK,
            Errno::MFILE,
            Errno::NFILE,
        ] {
            let error = super::continue_after_accept_error(errno.into())
                .expect_err("invalid listeners and exhausted descriptors must not spin");
            assert!(
                error
                    .to_string()
                    .contains(&errno.raw_os_error().to_string())
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_pending_network_errors_do_not_stop_accepting_requests() {
        use rustix::io::Errno;
        for errno in [
            Errno::NETDOWN,
            Errno::PROTO,
            Errno::NOPROTOOPT,
            Errno::HOSTDOWN,
            Errno::NONET,
            Errno::HOSTUNREACH,
            Errno::OPNOTSUPP,
            Errno::NETUNREACH,
        ] {
            assert_accepts_after_connection_error(errno.into());
        }
    }

    fn assert_accepts_after_connection_error(error: io::Error) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let metrics = Arc::new(Metrics::default());
        let admissions = Arc::new(Admissions::new(1, Arc::clone(&metrics)));
        let (sender, receiver) = crossbeam_channel::bounded(1);
        let (publication_sender, _publication_receiver) = crossbeam_channel::bounded(1);
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let context = super::AcceptLoopContext {
            sender,
            admissions,
            metrics: Arc::clone(&metrics),
            stopping: Arc::clone(&stopping),
            publications: Arc::new(super::PublicationQueue::new(publication_sender, metrics)),
            active_connections: Arc::new(super::ActiveConnections::default()),
            io_timeout: Duration::from_secs(1),
        };
        let mut pending = [Err(error), Ok(stream)].into_iter();
        super::run_accept_loop_with(
            context,
            || {
                pending.next().unwrap_or_else(|| {
                    stopping.store(true, std::sync::atomic::Ordering::Release);
                    Err(io::ErrorKind::Interrupted.into())
                })
            },
            || Ok(()),
        )
        .expect("a failed pending connection must not stop the listener");
        let accepted = receiver
            .try_recv()
            .expect("the next connection reaches a worker");
        assert!(accepted.stream.nodelay().unwrap());
    }

    #[test]
    fn shutdown_closes_active_sockets_to_cancel_blocked_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let active = ActiveConnections::default();
        let connection = active.register(&server).unwrap();
        let reader = thread::spawn(move || {
            let mut byte = [0; 1];
            server.read(&mut byte)
        });

        let started = Instant::now();
        active.cancel_all();
        let result = reader.join().unwrap();
        assert!(
            !matches!(result, Err(ref error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
            "shutdown must interrupt the blocked socket read"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(connection);
    }

    #[test]
    fn unavailable_publication_queue_rejects_without_continue_and_releases_admission() {
        use crate::cache::{
            auth::Authorizer,
            storage::{CacheCreation, Directory, SupportedStorageBackend},
            token_file::TokenFile,
        };
        use sha2::{Digest, Sha256};
        use std::io::Read;

        let directory = tempfile::tempdir().unwrap();
        let root = Directory::open(directory.path()).unwrap();
        let storage = CacheCreation::prepare(&root, SupportedStorageBackend::FLAT)
            .unwrap()
            .create_or_complete()
            .unwrap();
        let mut tokens = TokenFile::default();
        tokens
            .insert("test", Sha256::digest(b"test").into())
            .unwrap();
        tokens
            .store(&directory.path().join("auth/write.tokens"))
            .unwrap();
        let metrics = Arc::new(Metrics::default());
        let admissions = Arc::new(Admissions::new(1, Arc::clone(&metrics)));
        let (publication_sender, receiver) = crossbeam_channel::bounded(0);
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (ready, _ready_receiver) = crossbeam_channel::bounded(1);
        let (idle, idle_handle) = super::idle::IdleConnections::start(
            ready,
            Arc::clone(&metrics),
            Arc::clone(&stopping),
            1,
            Duration::from_secs(1),
        )
        .unwrap();
        let context = super::RequestWorkerContext {
            setup: None,
            storage: Arc::new(storage),
            source: Arc::new(super::ReadSource::FlatCache),
            authorizer: Arc::new(Authorizer::load(&root).unwrap()),
            metrics: Arc::clone(&metrics),
            publications: Arc::new(super::PublicationQueue::new(
                publication_sender,
                Arc::clone(&metrics),
            )),
            stopping: Arc::clone(&stopping),
            min_free_bytes: 0,
            max_encoded_nar_bytes: 1024,
            io_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(30),
            idle,
            tracker: None,
        };
        let mut receiver = Some(receiver);
        enum Rejection {
            Full,
            Disconnected,
            Draining,
        }
        for rejection in [
            Rejection::Full,
            Rejection::Disconnected,
            Rejection::Draining,
        ] {
            let status = match rejection {
                Rejection::Full => "429 Too Many Requests",
                Rejection::Disconnected => {
                    drop(receiver.take());
                    "429 Too Many Requests"
                }
                Rejection::Draining => {
                    context.publications.begin_draining();
                    "503 Service Unavailable"
                }
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            client.write_all(
                b"PUT /nar/0000000000000000000000000000000000000000000000000000.nar HTTP/1.1\r\nContent-Length: 4\r\nAuthorization: Basic OnRlc3Q=\r\nExpect: 100-continue\r\n\r\n",
            ).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let connection = Arc::new(super::ActiveConnection {
                shutdown_stream: stream.try_clone().unwrap(),
                cancelled: Arc::new(AtomicBool::new(false)),
            });
            let request = Request::read(stream).unwrap();
            let mut admission = admissions.try_acquire();
            super::queue_publication(request, &mut admission, connection, &context);
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}\r\n")),
                "{response}"
            );
            assert!(!response.contains("100 Continue"), "{response}");
            assert!(
                admissions.try_acquire().is_some(),
                "rejected request released admission"
            );
        }
        stopping.store(true, std::sync::atomic::Ordering::Release);
        idle_handle.join().unwrap().unwrap();
    }

    #[test]
    fn draining_publication_gate_releases_its_sender_without_dropping_request_contexts() {
        let (sender, receiver) = crossbeam_channel::bounded(1);
        let queue = Arc::new(super::PublicationQueue::new(
            sender,
            Arc::new(Metrics::default()),
        ));
        let request_context_reference = Arc::clone(&queue);
        assert!(matches!(
            receiver.try_recv(),
            Err(crossbeam_channel::TryRecvError::Empty)
        ));
        queue.begin_draining();
        assert!(matches!(
            receiver.try_recv(),
            Err(crossbeam_channel::TryRecvError::Disconnected)
        ));
        request_context_reference.begin_draining();
    }

    #[test]
    fn request_read_failures_keep_disconnect_timeout_and_malformed_distinct() {
        std::assert_matches!(
            request_read_failure_outcome(io::ErrorKind::UnexpectedEof),
            ConnectionOutcome::Disconnected
        );
        std::assert_matches!(
            request_read_failure_outcome(io::ErrorKind::TimedOut),
            ConnectionOutcome::TimedOut
        );
        std::assert_matches!(
            request_read_failure_outcome(io::ErrorKind::ConnectionAborted),
            ConnectionOutcome::Disconnected
        );
        std::assert_matches!(
            request_read_failure_outcome(io::ErrorKind::InvalidData),
            ConnectionOutcome::MalformedRequest
        );
    }

    #[test]
    fn admission_limit_counts_live_guards() {
        let admissions = Arc::new(Admissions::new(2, Arc::new(Metrics::default())));
        let first = admissions.try_acquire().expect("first admission");
        let second = admissions.try_acquire().expect("second admission");

        assert!(admissions.try_acquire().is_none());

        drop(first);
        assert!(admissions.try_acquire().is_some());
        drop(second);
    }

    #[test]
    fn admission_is_released_during_unwind() {
        let admissions = Arc::new(Admissions::new(1, Arc::new(Metrics::default())));

        let result = catch_unwind(AssertUnwindSafe({
            let admissions = Arc::clone(&admissions);
            move || {
                let _admission = admissions.try_acquire().expect("admission");
                panic!("handler panicked");
            }
        }));

        assert!(result.is_err());
        assert!(admissions.try_acquire().is_some());
    }

    #[test]
    fn accepted_socket_sends_http_headers_and_body_without_nagle_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let _client = TcpStream::connect(listener.local_addr().expect("listener address"))
            .expect("connect test listener");
        let (stream, _) = listener.accept().expect("accept test request");

        configure_accepted_socket(&stream, Duration::from_secs(1))
            .expect("configure accepted socket");

        assert!(stream.nodelay().expect("read TCP_NODELAY"));
    }

    #[test]
    fn socket_read_times_out_when_request_headers_stop_progressing() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let client = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\n")
                .expect("write partial request");
            thread::sleep(Duration::from_millis(200));
        });

        let (stream, _) = listener.accept().expect("accept test request");
        configure_accepted_socket(&stream, Duration::from_millis(50))
            .expect("configure socket timeouts");
        let error = match Request::read(stream) {
            Ok(_) => panic!("incomplete headers should hit the read deadline"),
            Err((_, error)) => error,
        };

        std::assert_matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        );
        client.join().expect("client should finish");
    }

    #[test]
    fn idle_listener_accepts_new_connections_without_polling_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        listener.set_nonblocking(true).expect("set nonblocking");

        let metrics = Arc::new(Metrics::default());
        let admissions = Arc::new(Admissions::new(16, Arc::clone(&metrics)));
        let (sender, receiver) = crossbeam_channel::bounded(16);
        let (publication_sender, _publication_receiver) = crossbeam_channel::bounded(1);
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let context = super::AcceptLoopContext {
            sender,
            admissions,
            metrics: Arc::clone(&metrics),
            stopping: Arc::clone(&stopping),
            publications: Arc::new(super::PublicationQueue::new(publication_sender, metrics)),
            active_connections: Arc::new(super::ActiveConnections::default()),
            io_timeout: Duration::from_secs(1),
        };
        let accept_thread = thread::spawn(move || super::run_accept_loop(listener, context));

        let warmup = TcpStream::connect(address).expect("connect warmup");
        drop(
            receiver
                .recv_timeout(Duration::from_secs(2))
                .expect("warmup connection should be accepted"),
        );
        drop(warmup);

        let mut accept_wait = Duration::ZERO;
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(2));
            let started = std::time::Instant::now();
            let client = TcpStream::connect(address).expect("connect client");
            let accepted = receiver
                .recv_timeout(Duration::from_secs(2))
                .expect("connection should be accepted");
            accept_wait += started.elapsed();
            drop(accepted);
            drop(client);
        }

        stopping.store(true, std::sync::atomic::Ordering::Release);
        accept_thread
            .join()
            .expect("accept loop should join")
            .expect("accept loop should exit cleanly");

        assert!(
            accept_wait < Duration::from_millis(100),
            "sequential connects across an idle listener waited {accept_wait:?}"
        );
    }
}
