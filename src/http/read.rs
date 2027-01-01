use std::{
    io::{self, Read},
    net::TcpStream,
    time::{Instant, SystemTime},
};

use crate::cache::{
    auth::{AcceptedAccess, Authorizer, Permission, ReadVisibility},
    http_server::{Method, Request, Response, ResponseHeader as Header, StatusCode, static_header},
    metrics::{
        CacheLookupOutcome, CacheObject, Metrics, NarRangeOutcome, RequestGuard, RequestMethod,
        RequestRoute, render_prometheus,
    },
    object::NarFileName,
    storage::{FetchFailureKind, FetchTarget, NarReadBody, Storage, StorageReadiness, StoreHash},
};

use super::write::unauthorized;
#[cfg(unix)]
use crate::native_store::serving::{NativeReadError, NativeStoreSource};
use crate::read_through::{EdgeMiss, ReadThroughSource};

pub(crate) enum ReadSource {
    FlatCache,
    #[cfg(unix)]
    NativeStore(Box<NativeStoreSource>),
    ReadThrough(Box<ReadThroughSource>),
}

#[derive(Clone, Copy)]
pub(crate) struct ReadContext<'a> {
    pub(crate) setup: Option<&'a [u8]>,
    pub(crate) storage: &'a Storage,
    pub(crate) source: &'a ReadSource,
}

impl ReadSource {
    pub(crate) fn maintain(&self) {
        match self {
            Self::FlatCache => {}
            #[cfg(unix)]
            Self::NativeStore(source) => source.maintain(),
            Self::ReadThrough(source) => source.maintain(),
        }
    }

    fn allowed_methods(&self) -> &'static str {
        match self {
            Self::FlatCache => "GET, HEAD, PUT",
            #[cfg(unix)]
            Self::NativeStore(_) => "GET, HEAD",
            Self::ReadThrough(source) if source.writable_push() => "GET, HEAD, PUT",
            Self::ReadThrough(_) => "GET, HEAD",
        }
    }
}

impl ReadContext<'_> {
    fn readiness(self, min_free_bytes: u64) -> StorageReadiness {
        match self.source {
            ReadSource::FlatCache | ReadSource::ReadThrough(_) => self
                .storage
                .is_ready(min_free_bytes)
                .unwrap_or(StorageReadiness::ProbeFailed),
            #[cfg(unix)]
            ReadSource::NativeStore(source) => source
                .readiness(min_free_bytes)
                .unwrap_or(StorageReadiness::ProbeFailed),
        }
    }
}

const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

pub(super) fn header(name: &'static str, value: &'static str) -> Header {
    static_header(name, value).expect("static response header is valid")
}

pub(super) fn send_response<R: Read>(
    guard: &RequestGuard<'_>,
    request: Request,
    response: Response<R>,
) -> Option<TcpStream> {
    let status = response.status();
    let transfer_started = Instant::now();
    match request.respond(response) {
        Ok(transfer) => {
            guard.record_completed_response(
                status,
                transfer.body_bytes,
                transfer_started.elapsed(),
            );
            transfer.connection
        }
        Err(transfer) => {
            guard.record_failed_response(status, transfer, transfer_started.elapsed());
            None
        }
    }
}

pub(super) fn not_found(guard: &RequestGuard<'_>, request: Request) -> Option<TcpStream> {
    send_response(guard, request, Response::empty(StatusCode::NOT_FOUND))
}

pub(super) fn internal_error(guard: &RequestGuard<'_>, request: Request) -> Option<TcpStream> {
    send_response(
        guard,
        request,
        Response::empty(StatusCode::INTERNAL_SERVER_ERROR),
    )
}

fn nar_response<R>(
    status: StatusCode,
    content_length: usize,
    visibility: ReadVisibility,
    body: R,
) -> Response<R> {
    cache_policy(
        Response::new(status, body, content_length)
            .with_header(header("Content-Type", "application/x-nix-nar")),
        visibility,
        IMMUTABLE_CACHE_CONTROL,
    )
    .with_header(header("Accept-Ranges", "bytes"))
}

fn cache_policy<R>(
    response: Response<R>,
    visibility: ReadVisibility,
    public_control: &'static str,
) -> Response<R> {
    match visibility {
        ReadVisibility::Private => response
            .with_header(header("Cache-Control", "private, no-store"))
            .with_header(header("Vary", "Authorization")),
        ReadVisibility::Public => response.with_header(header("Cache-Control", public_control)),
    }
}

pub(super) fn prevent_operator_and_auth_response_caching<R>(response: Response<R>) -> Response<R> {
    response
        .with_header(header("Cache-Control", "no-store"))
        .with_header(header("Vary", "Authorization"))
}

fn send_file_response(
    guard: &RequestGuard<'_>,
    request: Request,
    response: Response<io::Empty>,
    file: std::fs::File,
    offset: u64,
    length: u64,
) -> Option<TcpStream> {
    let status = response.status();
    let transfer_started = Instant::now();
    match request.respond_file(response, file, offset, length) {
        Ok(transfer) => {
            guard.record_completed_response(
                status,
                transfer.body_bytes,
                transfer_started.elapsed(),
            );
            transfer.connection
        }
        Err(transfer) => {
            guard.record_failed_response(status, transfer, transfer_started.elapsed());
            None
        }
    }
}

fn respond_narinfo(
    request: Request,
    storage: &Storage,
    store: &StoreHash,
    authorizer: &Authorizer,
    guard: &RequestGuard<'_>,
    visibility: ReadVisibility,
    public_control: &'static str,
) -> Option<TcpStream> {
    let lookup_started = Instant::now();
    let advertisement = match load_published_narinfo(storage, store) {
        Ok(advertisement) => advertisement,
        Err(NarInfoReadFailure::Missing) => {
            record_narinfo_lookup(guard, CacheLookupOutcome::Miss, lookup_started);
            note_recent_fetch_failure(
                storage,
                authorizer,
                &request,
                FetchFailureKind::MissingNarinfo,
                FetchTarget::NarInfo(store),
            );
            return not_found(guard, request);
        }
        Err(NarInfoReadFailure::InvalidOrUnreadable) => {
            record_narinfo_lookup(guard, CacheLookupOutcome::Failure, lookup_started);
            note_recent_fetch_failure(
                storage,
                authorizer,
                &request,
                FetchFailureKind::FailedNarinfo,
                FetchTarget::NarInfo(store),
            );
            return internal_error(guard, request);
        }
    };
    record_narinfo_lookup(guard, CacheLookupOutcome::Hit, lookup_started);
    send_advertised_narinfo(
        request,
        advertisement,
        guard,
        visibility,
        public_control,
        [],
    )
}

fn send_advertised_narinfo(
    request: Request,
    advertisement: crate::cache::storage::AdvertisedNarInfo<'_>,
    guard: &RequestGuard<'_>,
    visibility: ReadVisibility,
    public_control: &'static str,
    extra_headers: impl IntoIterator<Item = Header>,
) -> Option<TcpStream> {
    let crate::cache::storage::AdvertisedNarInfo { bytes, _activity } = advertisement;
    let response = cache_policy(
        Response::from_data(bytes).with_header(header("Content-Type", "text/x-nix-narinfo")),
        visibility,
        public_control,
    );
    let response = extra_headers
        .into_iter()
        .fold(response, Response::with_header);
    send_response(guard, request, response)
}

fn respond_edge_narinfo(
    request: Request,
    storage: &Storage,
    source: &ReadThroughSource,
    store: &StoreHash,
    authorizer: &Authorizer,
    guard: &RequestGuard<'_>,
    visibility: ReadVisibility,
) -> Option<TcpStream> {
    let lookup_started = Instant::now();
    match source.advertise(storage, store) {
        Ok((advertisement, hit)) => {
            record_narinfo_lookup(guard, CacheLookupOutcome::Hit, lookup_started);
            send_advertised_narinfo(
                request,
                advertisement,
                guard,
                visibility,
                "no-store",
                [header("Narjar-Cache-Status", hit.label())],
            )
        }
        Err(miss) => {
            record_narinfo_lookup(guard, CacheLookupOutcome::Miss, lookup_started);
            note_recent_fetch_failure(
                storage,
                authorizer,
                &request,
                FetchFailureKind::MissingNarinfo,
                FetchTarget::NarInfo(store),
            );
            send_response(
                guard,
                request,
                cache_policy(
                    Response::empty(StatusCode::NOT_FOUND),
                    visibility,
                    "no-store",
                )
                .with_header(edge_miss_status_header(miss)),
            )
        }
    }
}

fn edge_miss_status_header(miss: EdgeMiss) -> Header {
    Header::owned(
        "Narjar-Cache-Status",
        format!("{}; reason={}", miss.label(), miss.reason().label()),
    )
    .expect("edge status contains only fixed tokens")
}

#[derive(Clone, Copy)]
enum NarInfoReadFailure {
    Missing,
    InvalidOrUnreadable,
}

fn load_published_narinfo<'storage>(
    storage: &'storage Storage,
    store: &StoreHash,
) -> Result<crate::cache::storage::AdvertisedNarInfo<'storage>, NarInfoReadFailure> {
    let narinfo = storage
        .read_advertised_narinfo(store)
        .map_err(|_| NarInfoReadFailure::InvalidOrUnreadable)?
        .ok_or(NarInfoReadFailure::Missing)?;
    Ok(narinfo)
}

fn record_narinfo_lookup(
    guard: &RequestGuard<'_>,
    outcome: CacheLookupOutcome,
    lookup_started: Instant,
) {
    guard.record_cache_lookup(CacheObject::NarInfo, outcome, lookup_started.elapsed());
}

#[cfg(unix)]
fn note_native_fetch_failure(
    storage: &Storage,
    authorizer: &Authorizer,
    request: &Request,
    outcome: CacheLookupOutcome,
    target: FetchTarget<'_>,
) {
    let kind = match (outcome, &target) {
        (CacheLookupOutcome::Hit, _) => return,
        (CacheLookupOutcome::Miss, FetchTarget::NarInfo(_)) => FetchFailureKind::MissingNarinfo,
        (CacheLookupOutcome::Failure, FetchTarget::NarInfo(_)) => FetchFailureKind::FailedNarinfo,
        (CacheLookupOutcome::Miss, FetchTarget::Nar(_)) => FetchFailureKind::MissingNar,
        (CacheLookupOutcome::Failure, FetchTarget::Nar(_)) => FetchFailureKind::FailedNar,
    };
    note_recent_fetch_failure(storage, authorizer, request, kind, target);
}

fn note_recent_fetch_failure(
    storage: &Storage,
    authorizer: &Authorizer,
    request: &Request,
    kind: FetchFailureKind,
    target: FetchTarget<'_>,
) {
    let reader = match authorizer.authenticate(request, Permission::Read) {
        Some(AcceptedAccess::Token(label)) => Some(label),
        Some(AcceptedAccess::Unlabeled) | None => None,
    };
    if let Err(error) =
        storage.record_recent_fetch_failure(kind, target, reader.as_deref(), SystemTime::now())
    {
        eprintln!("narjar: {error}");
    }
}

#[cfg(unix)]
fn native_read_failure(
    request: Request,
    guard: &RequestGuard<'_>,
    error: NativeReadError,
) -> Option<TcpStream> {
    match error {
        NativeReadError::Missing | NativeReadError::Signature => not_found(guard, request),
        NativeReadError::Metadata(_) | NativeReadError::Lease(_) | NativeReadError::Delivery(_) => {
            eprintln!("narjar: {error}");
            send_response(
                guard,
                request,
                Response::empty(StatusCode::SERVICE_UNAVAILABLE),
            )
        }
    }
}

#[cfg(unix)]
fn native_lookup_outcome(error: &NativeReadError) -> CacheLookupOutcome {
    match error {
        NativeReadError::Missing | NativeReadError::Signature => CacheLookupOutcome::Miss,
        NativeReadError::Metadata(_) | NativeReadError::Lease(_) | NativeReadError::Delivery(_) => {
            CacheLookupOutcome::Failure
        }
    }
}

#[cfg(unix)]
fn respond_native_narinfo(
    request: Request,
    storage: &Storage,
    source: &NativeStoreSource,
    store: StoreHash,
    authorizer: &Authorizer,
    guard: &RequestGuard<'_>,
    visibility: ReadVisibility,
) -> Option<TcpStream> {
    let started = Instant::now();
    match source.advertise(store) {
        Ok(advertisement) => {
            record_narinfo_lookup(guard, CacheLookupOutcome::Hit, started);
            let response = cache_policy(
                Response::from_data(advertisement.bytes)
                    .with_header(header("Content-Type", "text/x-nix-narinfo")),
                visibility,
                "public, max-age=0, must-revalidate",
            );
            send_response(guard, request, response)
        }
        Err(error) => {
            let outcome = native_lookup_outcome(&error);
            record_narinfo_lookup(guard, outcome, started);
            note_native_fetch_failure(
                storage,
                authorizer,
                &request,
                outcome,
                FetchTarget::NarInfo(&store),
            );
            native_read_failure(request, guard, error)
        }
    }
}

#[cfg(unix)]
fn respond_native_nar(
    request: Request,
    storage: &Storage,
    source: &NativeStoreSource,
    name: NarFileName,
    authorizer: &Authorizer,
    guard: &RequestGuard<'_>,
    visibility: ReadVisibility,
) -> Option<TcpStream> {
    let started = Instant::now();
    let opened = name
        .raw_hash()
        .ok_or(NativeReadError::Missing)
        .and_then(|hash| source.resolve_nar(hash));
    let object = match opened {
        Ok(object) => object,
        Err(error) => {
            let outcome = native_lookup_outcome(&error);
            record_nar_lookup(guard, outcome, started);
            note_native_fetch_failure(
                storage,
                authorizer,
                &request,
                outcome,
                FetchTarget::Nar(name),
            );
            return native_read_failure(request, guard, error);
        }
    };
    let length = object.identity().size().get();
    let requested = requested_range(&request, length);
    guard.record_nar_range_request(requested.metric_outcome());
    let range = match requested {
        RequestedRange::Full => NarResponseRange::Full { length },
        RequestedRange::Partial { start, end } => NarResponseRange::Partial {
            start,
            end,
            nar_length: length,
        },
        RequestedRange::Unsatisfiable => {
            return respond_unsatisfiable_nar_range(request, length, guard, started);
        }
        RequestedRange::Invalid => return respond_invalid_nar_range(request, guard, started),
    };
    let content_length = match usize::try_from(range.content_length()) {
        Ok(length) => length,
        Err(_) => return internal_error(guard, request),
    };
    match request.method() {
        Method::Head => {
            record_nar_lookup(guard, CacheLookupOutcome::Hit, started);
            send_response(
                guard,
                request,
                nar_range_response(range, content_length, visibility, io::empty()),
            )
        }
        Method::Get | Method::Put | Method::Other => {
            let reader = source.open_delivery(object).and_then(|delivery| {
                delivery
                    .into_range_reader(range.byte_range())
                    .map_err(Into::into)
            });
            match reader {
                Ok(reader) => {
                    record_nar_lookup(guard, CacheLookupOutcome::Hit, started);
                    send_response(
                        guard,
                        request,
                        nar_range_response(
                            range,
                            content_length,
                            visibility,
                            source.observe_delivery_reader(reader),
                        ),
                    )
                }
                Err(error) => {
                    record_nar_lookup(guard, CacheLookupOutcome::Failure, started);
                    note_recent_fetch_failure(
                        storage,
                        authorizer,
                        &request,
                        FetchFailureKind::FailedNar,
                        FetchTarget::Nar(name),
                    );
                    native_read_failure(request, guard, error)
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestedRange {
    Full,
    Partial { start: u64, end: u64 },
    Unsatisfiable,
    Invalid,
}

impl RequestedRange {
    const fn metric_outcome(self) -> NarRangeOutcome {
        match self {
            Self::Full => NarRangeOutcome::Full,
            Self::Partial { .. } => NarRangeOutcome::Partial,
            Self::Unsatisfiable => NarRangeOutcome::Unsatisfiable,
            Self::Invalid => NarRangeOutcome::Invalid,
        }
    }
}

fn requested_range(request: &Request, length: u64) -> RequestedRange {
    match request.method() {
        Method::Get => {}
        Method::Head | Method::Put | Method::Other => return RequestedRange::Full,
    }
    let mut headers = request
        .headers()
        .iter()
        .filter(|header| header.field.equiv("Range"));
    let Some(header) = headers.next() else {
        return RequestedRange::Full;
    };
    if headers.next().is_some() {
        return RequestedRange::Invalid;
    }

    parse_range_value(header.value.as_str(), length)
}

fn parse_range_value(value: &str, length: u64) -> RequestedRange {
    let Some(specification) = value.strip_prefix("bytes=") else {
        return RequestedRange::Invalid;
    };
    if specification.contains(',') {
        return RequestedRange::Invalid;
    }
    let Some((start, end)) = specification.split_once('-') else {
        return RequestedRange::Invalid;
    };

    if start.is_empty() {
        parse_suffix_range(end, length)
    } else {
        parse_starting_range(start, end, length)
    }
}

fn parse_suffix_range(suffix: &str, length: u64) -> RequestedRange {
    let Ok(suffix_length) = suffix.parse::<u64>() else {
        return RequestedRange::Invalid;
    };
    if suffix_length == 0 || length == 0 {
        return RequestedRange::Unsatisfiable;
    }
    RequestedRange::Partial {
        start: length.saturating_sub(suffix_length),
        end: length - 1,
    }
}

fn parse_starting_range(start: &str, end: &str, length: u64) -> RequestedRange {
    let Ok(start) = start.parse::<u64>() else {
        return RequestedRange::Invalid;
    };
    if start >= length {
        return RequestedRange::Unsatisfiable;
    }
    parse_range_end(start, end, length)
}

fn parse_range_end(start: u64, end: &str, length: u64) -> RequestedRange {
    let end = if end.is_empty() {
        length - 1
    } else {
        let Ok(end) = end.parse::<u64>() else {
            return RequestedRange::Invalid;
        };
        if start > end {
            return RequestedRange::Unsatisfiable;
        }
        end.min(length - 1)
    };
    RequestedRange::Partial { start, end }
}

fn respond_nar(
    request: Request,
    storage: &Storage,
    name: NarFileName,
    authorizer: &Authorizer,
    guard: &RequestGuard<'_>,
    visibility: ReadVisibility,
) -> Option<TcpStream> {
    let lookup_started = Instant::now();
    let length = match storage.nar_size(name) {
        Ok(Some(length)) => length,
        Ok(None) => {
            record_nar_lookup(guard, CacheLookupOutcome::Miss, lookup_started);
            note_recent_fetch_failure(
                storage,
                authorizer,
                &request,
                FetchFailureKind::MissingNar,
                FetchTarget::Nar(name),
            );
            return not_found(guard, request);
        }
        Err(_) => {
            record_nar_lookup(guard, CacheLookupOutcome::Failure, lookup_started);
            note_recent_fetch_failure(
                storage,
                authorizer,
                &request,
                FetchFailureKind::FailedNar,
                FetchTarget::Nar(name),
            );
            return internal_error(guard, request);
        }
    };

    let range = requested_range(&request, length);
    guard.record_nar_range_request(range.metric_outcome());
    match range {
        RequestedRange::Full => respond_nar_bytes(
            request,
            storage,
            name,
            authorizer,
            NarResponseRange::Full { length },
            NarResponseContext {
                guard,
                visibility,
                lookup_started,
            },
        ),
        RequestedRange::Partial { start, end } => respond_nar_bytes(
            request,
            storage,
            name,
            authorizer,
            NarResponseRange::Partial {
                start,
                end,
                nar_length: length,
            },
            NarResponseContext {
                guard,
                visibility,
                lookup_started,
            },
        ),
        RequestedRange::Unsatisfiable => {
            respond_unsatisfiable_nar_range(request, length, guard, lookup_started)
        }
        RequestedRange::Invalid => respond_invalid_nar_range(request, guard, lookup_started),
    }
}

#[derive(Clone, Copy)]
enum NarResponseRange {
    Full {
        length: u64,
    },
    Partial {
        start: u64,
        end: u64,
        nar_length: u64,
    },
}

impl NarResponseRange {
    fn byte_range(self) -> std::ops::Range<u64> {
        match self {
            Self::Full { length } => 0..length,
            Self::Partial { start, end, .. } => start..end + 1,
        }
    }

    fn content_length(self) -> u64 {
        match self {
            Self::Full { length } => length,
            Self::Partial { start, end, .. } => end - start + 1,
        }
    }
}

#[derive(Clone, Copy)]
struct NarResponseContext<'guard, 'metrics> {
    guard: &'guard RequestGuard<'metrics>,
    visibility: ReadVisibility,
    lookup_started: Instant,
}

fn respond_nar_bytes(
    request: Request,
    storage: &Storage,
    name: NarFileName,
    authorizer: &Authorizer,
    response_range: NarResponseRange,
    context: NarResponseContext<'_, '_>,
) -> Option<TcpStream> {
    let NarResponseContext {
        guard,
        visibility,
        lookup_started,
    } = context;
    let range = response_range.byte_range();
    let range_length = response_range.content_length();
    let Ok(content_length) = usize::try_from(range_length) else {
        record_nar_lookup(guard, CacheLookupOutcome::Failure, lookup_started);
        note_recent_fetch_failure(
            storage,
            authorizer,
            &request,
            FetchFailureKind::FailedNar,
            FetchTarget::Nar(name),
        );
        return internal_error(guard, request);
    };
    let opened = storage.open_nar_range(name, range.clone());
    record_nar_open_outcome(guard, &opened, lookup_started);
    let opened = match opened {
        Ok(Some(opened)) => opened,
        Ok(None) => {
            note_recent_fetch_failure(
                storage,
                authorizer,
                &request,
                FetchFailureKind::FailedNar,
                FetchTarget::Nar(name),
            );
            return not_found(guard, request);
        }
        Err(_) => {
            note_recent_fetch_failure(
                storage,
                authorizer,
                &request,
                FetchFailureKind::FailedNar,
                FetchTarget::Nar(name),
            );
            return internal_error(guard, request);
        }
    };
    opened.record_served_access(storage, name);
    match opened.body {
        NarReadBody::File(file) => {
            let response =
                nar_range_response(response_range, content_length, visibility, io::empty());
            send_file_response(guard, request, response, file, range.start, range_length)
        }
        NarReadBody::ProtectedFile { file, _activity } => {
            let response =
                nar_range_response(response_range, content_length, visibility, io::empty());
            send_file_response(guard, request, response, file, range.start, range_length)
        }
        NarReadBody::Chunked { reader, _activity } => {
            let response = nar_range_response(response_range, content_length, visibility, reader);
            send_response(guard, request, response)
        }
    }
}

fn nar_range_response<R>(
    response_range: NarResponseRange,
    content_length: usize,
    visibility: ReadVisibility,
    body: R,
) -> Response<R> {
    match response_range {
        NarResponseRange::Full { .. } => {
            nar_response(StatusCode::OK, content_length, visibility, body)
        }
        NarResponseRange::Partial {
            start,
            end,
            nar_length,
        } => nar_response(
            StatusCode::PARTIAL_CONTENT,
            content_length,
            visibility,
            body,
        )
        .with_header(
            Header::owned("Content-Range", format!("bytes {start}-{end}/{nar_length}"))
                .expect("range response header is valid"),
        ),
    }
}

fn respond_unsatisfiable_nar_range(
    request: Request,
    nar_length: u64,
    guard: &RequestGuard<'_>,
    lookup_started: Instant,
) -> Option<TcpStream> {
    record_nar_lookup(guard, CacheLookupOutcome::Hit, lookup_started);
    let response = Response::empty(StatusCode::RANGE_NOT_SATISFIABLE).with_header(
        Header::owned("Content-Range", format!("bytes */{nar_length}"))
            .expect("range response header is valid"),
    );
    send_response(guard, request, response)
}

fn respond_invalid_nar_range(
    request: Request,
    guard: &RequestGuard<'_>,
    lookup_started: Instant,
) -> Option<TcpStream> {
    record_nar_lookup(guard, CacheLookupOutcome::Hit, lookup_started);
    send_response(guard, request, Response::empty(StatusCode::BAD_REQUEST))
}

fn record_nar_open_outcome<T, E>(
    guard: &RequestGuard<'_>,
    opened: &Result<Option<T>, E>,
    lookup_started: Instant,
) {
    let outcome = match opened {
        Ok(Some(_)) => CacheLookupOutcome::Hit,
        Ok(None) | Err(_) => CacheLookupOutcome::Failure,
    };
    record_nar_lookup(guard, outcome, lookup_started);
}

fn record_nar_lookup(
    guard: &RequestGuard<'_>,
    outcome: CacheLookupOutcome,
    lookup_started: Instant,
) {
    guard.record_cache_lookup(CacheObject::Nar, outcome, lookup_started.elapsed());
}

#[derive(Debug)]
pub(super) enum CacheRoute {
    CacheInfo,
    Nar(NarFileName),
    NarInfo(StoreHash),
}

#[derive(Debug)]
pub(super) enum RouteMatch {
    Found(CacheRoute),
    InvalidNarPath,
    Invalid,
    Missing,
}

impl CacheRoute {
    pub(super) fn classify(url: &str) -> RouteMatch {
        normalize_main_alias(url).map_or_else(|route| route, Self::classify_normalized)
    }

    fn classify_normalized(url: &str) -> RouteMatch {
        if url.starts_with("//") || url.contains(['\\', '?', '#']) {
            return invalid_cache_route(url);
        }
        if url == "/nix-cache-info" {
            return RouteMatch::Found(Self::CacheInfo);
        }

        if let Some(path) = url.strip_prefix("/nar/") {
            return match NarFileName::parse(path) {
                Ok(name) => RouteMatch::Found(Self::Nar(name)),
                Err(_) => RouteMatch::InvalidNarPath,
            };
        }
        if url == "/nar" || url.starts_with("/nix-cache-info/") {
            return RouteMatch::Invalid;
        }

        if let Some(hash) = url
            .strip_prefix('/')
            .and_then(|path| path.strip_suffix(".narinfo"))
        {
            return match StoreHash::parse(hash) {
                Ok(store) => RouteMatch::Found(Self::NarInfo(store)),
                Err(_) => RouteMatch::Invalid,
            };
        }

        RouteMatch::Missing
    }
}

#[derive(Clone, Copy)]
enum OperatorRoute {
    Health,
    Protected(ProtectedOperatorRoute),
}

#[derive(Clone, Copy)]
enum ProtectedOperatorRoute {
    Readiness,
    Metrics,
}

enum ReadRoute {
    Setup,
    Operator(OperatorRoute),
    Cache(RouteMatch),
}

impl ReadRoute {
    fn classify(url: &str) -> Self {
        if url == "/" {
            return Self::Setup;
        }
        let url = match normalize_main_alias(url) {
            Ok(url) => url,
            Err(route) => return Self::Cache(route),
        };
        match url {
            "/healthz" => Self::Operator(OperatorRoute::Health),
            "/readyz" => {
                Self::Operator(OperatorRoute::Protected(ProtectedOperatorRoute::Readiness))
            }
            "/metrics" => Self::Operator(OperatorRoute::Protected(ProtectedOperatorRoute::Metrics)),
            _ => Self::Cache(CacheRoute::classify_normalized(url)),
        }
    }

    fn metrics_route(&self) -> RequestRoute {
        match self {
            Self::Setup => RequestRoute::Other,
            Self::Operator(OperatorRoute::Health) => RequestRoute::Health,
            Self::Operator(OperatorRoute::Protected(ProtectedOperatorRoute::Readiness)) => {
                RequestRoute::Ready
            }
            Self::Operator(OperatorRoute::Protected(ProtectedOperatorRoute::Metrics)) => {
                RequestRoute::Metrics
            }
            Self::Cache(RouteMatch::Found(CacheRoute::CacheInfo)) => RequestRoute::CacheInfo,
            Self::Cache(RouteMatch::Found(CacheRoute::Nar(_))) => RequestRoute::Nar,
            Self::Cache(RouteMatch::Found(CacheRoute::NarInfo(_))) => RequestRoute::NarInfo,
            Self::Cache(RouteMatch::InvalidNarPath | RouteMatch::Invalid) => RequestRoute::Invalid,
            Self::Cache(RouteMatch::Missing) => RequestRoute::Missing,
        }
    }
}

fn normalize_main_alias(url: &str) -> Result<&str, RouteMatch> {
    match url.strip_prefix("/main") {
        Some("") => Err(RouteMatch::Invalid),
        Some(path) if path.starts_with('/') => Ok(path),
        Some(_) => Err(RouteMatch::Missing),
        None => Ok(url),
    }
}

fn invalid_cache_route(url: &str) -> RouteMatch {
    if url.starts_with("/nar/") {
        RouteMatch::InvalidNarPath
    } else {
        RouteMatch::Invalid
    }
}

fn method_not_allowed(
    guard: &RequestGuard<'_>,
    request: Request,
    allow: &'static str,
) -> Option<TcpStream> {
    let response =
        Response::empty(StatusCode::METHOD_NOT_ALLOWED).with_header(header("Allow", allow));
    send_response(guard, request, response)
}

pub(super) fn has_header(request: &Request, name: &'static str) -> bool {
    request
        .headers()
        .iter()
        .any(|header| header.field.equiv(name))
}

pub(super) fn request_route(url: &str) -> RequestRoute {
    ReadRoute::classify(url).metrics_route()
}

fn invalid_route_status(method: Method, route: &RouteMatch) -> StatusCode {
    match (route, method) {
        (RouteMatch::InvalidNarPath, Method::Get | Method::Head) => StatusCode::NOT_FOUND,
        _ => StatusCode::BAD_REQUEST,
    }
}

pub fn respond(
    request: Request,
    context: ReadContext<'_>,
    authorizer: &Authorizer,
    metrics: &Metrics,
    min_free_bytes: u64,
) -> Option<TcpStream> {
    let route = ReadRoute::classify(request.url());
    let guard = metrics.request(RequestMethod::from(request.method()), route.metrics_route());
    match route {
        ReadRoute::Setup => respond_setup(request, context.setup, &guard),
        ReadRoute::Operator(operator) => respond_operator_route(
            operator,
            request,
            context,
            authorizer,
            metrics,
            min_free_bytes,
            &guard,
        ),
        ReadRoute::Cache(route) => {
            respond_cache_route(route, request, context, authorizer, metrics, &guard)
        }
    }
}

fn respond_setup(
    request: Request,
    page: Option<&[u8]>,
    guard: &RequestGuard<'_>,
) -> Option<TcpStream> {
    match (page, request.method()) {
        (None, _) => not_found(guard, request),
        (Some(page), Method::Get | Method::Head) => send_response(
            guard,
            request,
            Response::new(StatusCode::OK, std::io::Cursor::new(page), page.len())
                .with_header(header("Content-Type", "text/html; charset=utf-8"))
                .with_header(header("Cache-Control", "no-store"))
                .with_header(header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                )),
        ),
        (Some(_), Method::Put | Method::Other) => method_not_allowed(guard, request, "GET, HEAD"),
    }
}

fn respond_operator_route(
    operator: OperatorRoute,
    request: Request,
    context: ReadContext<'_>,
    authorizer: &Authorizer,
    metrics: &Metrics,
    min_free_bytes: u64,
    guard: &RequestGuard<'_>,
) -> Option<TcpStream> {
    match operator {
        OperatorRoute::Health => respond_health_request(request, guard),
        OperatorRoute::Protected(operator) => respond_protected_operator(
            operator,
            request,
            context,
            authorizer,
            metrics,
            min_free_bytes,
            guard,
        ),
    }
}

fn respond_health_request(request: Request, guard: &RequestGuard<'_>) -> Option<TcpStream> {
    match request.method() {
        Method::Get | Method::Head => send_response(
            guard,
            request,
            prevent_operator_and_auth_response_caching(
                Response::from_string("ok\n")
                    .with_status_code(StatusCode::OK)
                    .with_header(header("Content-Type", "text/plain; charset=utf-8")),
            ),
        ),
        _ => method_not_allowed(guard, request, "GET, HEAD"),
    }
}

fn respond_protected_operator(
    operator: ProtectedOperatorRoute,
    request: Request,
    context: ReadContext<'_>,
    authorizer: &Authorizer,
    metrics: &Metrics,
    min_free_bytes: u64,
    guard: &RequestGuard<'_>,
) -> Option<TcpStream> {
    match request.method() {
        Method::Get | Method::Head => {}
        _ => return method_not_allowed(guard, request, "GET, HEAD"),
    }
    if !authorizer.allows(&request, Permission::Read) {
        metrics.auth_failure(false);
        return unauthorized(guard, request);
    }
    match operator {
        ProtectedOperatorRoute::Readiness => {
            respond_readiness(request, context.readiness(min_free_bytes), guard)
        }
        ProtectedOperatorRoute::Metrics => respond_metrics(request, context, metrics, guard),
    }
}

fn respond_readiness(
    request: Request,
    readiness: StorageReadiness,
    guard: &RequestGuard<'_>,
) -> Option<TcpStream> {
    let (status, body) = readiness_response(readiness);
    send_response(
        guard,
        request,
        prevent_operator_and_auth_response_caching(
            Response::from_string(body)
                .with_status_code(status)
                .with_header(header("Content-Type", "text/plain; charset=utf-8")),
        ),
    )
}

fn readiness_response(readiness: StorageReadiness) -> (StatusCode, &'static str) {
    match readiness {
        StorageReadiness::Ready => (StatusCode::OK, "ready\n"),
        StorageReadiness::LowSpace => (StatusCode::SERVICE_UNAVAILABLE, "insufficient_space\n"),
        StorageReadiness::NoInodes => (StatusCode::SERVICE_UNAVAILABLE, "no_inodes\n"),
        StorageReadiness::ReadOnly => (StatusCode::SERVICE_UNAVAILABLE, "read_only\n"),
        StorageReadiness::ProbeFailed => (StatusCode::SERVICE_UNAVAILABLE, "probe_failed\n"),
    }
}

fn respond_metrics(
    request: Request,
    context: ReadContext<'_>,
    metrics: &Metrics,
    guard: &RequestGuard<'_>,
) -> Option<TcpStream> {
    let storage = context.storage;
    let temporary_objects = storage.temporary_objects();
    metrics.set_temp_objects(temporary_objects);
    let mut snapshot = metrics.snapshot();
    snapshot.storage_activity = storage.activity_snapshot();
    let mut output = render_prometheus(&snapshot);
    match context.source {
        ReadSource::FlatCache => output.push_str(
            "# TYPE narjar_source_info gauge\nnarjar_source_info{source=\"flat-cache\"} 1\n",
        ),
        #[cfg(unix)]
        ReadSource::NativeStore(source) => {
            output.push_str(
                "# TYPE narjar_source_info gauge\nnarjar_source_info{source=\"native-store\"} 1\n",
            );
            source.append_metrics(&mut output);
        }
        ReadSource::ReadThrough(source) => {
            output.push_str(
                "# TYPE narjar_source_info gauge\nnarjar_source_info{source=\"read-through\"} 1\n",
            );
            source.append_metrics(&mut output);
        }
    }
    let response = prevent_operator_and_auth_response_caching(
        Response::from_string(output)
            .with_status_code(StatusCode::OK)
            .with_header(header(
                "Content-Type",
                "text/plain; version=0.0.4; charset=utf-8",
            )),
    );
    send_response(guard, request, response)
}

fn respond_cache_route(
    route: RouteMatch,
    request: Request,
    context: ReadContext<'_>,
    authorizer: &Authorizer,
    metrics: &Metrics,
    guard: &RequestGuard<'_>,
) -> Option<TcpStream> {
    if !authorizer.allows(&request, Permission::Read) {
        metrics.auth_failure(false);
        return unauthorized(guard, request);
    }
    match route {
        RouteMatch::InvalidNarPath | RouteMatch::Invalid => {
            let status = invalid_route_status(request.method(), &route);
            send_response(guard, request, Response::empty(status))
        }
        RouteMatch::Missing => not_found(guard, request),
        RouteMatch::Found(route) => {
            match request.method() {
                Method::Get | Method::Head => {}
                _ => return method_not_allowed(guard, request, context.source.allowed_methods()),
            }
            let visibility = authorizer.read_visibility();
            match route {
                CacheRoute::CacheInfo => {
                    let cache_info = match context.storage.cache_info() {
                        Ok(cache_info) => cache_info,
                        Err(_) => return internal_error(guard, request),
                    };
                    let response = cache_policy(
                        Response::from_data(cache_info)
                            .with_header(header("Content-Type", "text/x-nix-cache-info")),
                        visibility,
                        "public, max-age=3600",
                    );
                    send_response(guard, request, response)
                }
                CacheRoute::Nar(name) => match context.source {
                    ReadSource::FlatCache | ReadSource::ReadThrough(_) => respond_nar(
                        request,
                        context.storage,
                        name,
                        authorizer,
                        guard,
                        visibility,
                    ),
                    #[cfg(unix)]
                    ReadSource::NativeStore(source) => respond_native_nar(
                        request,
                        context.storage,
                        source,
                        name,
                        authorizer,
                        guard,
                        visibility,
                    ),
                },
                CacheRoute::NarInfo(store) => match context.source {
                    ReadSource::FlatCache => respond_narinfo(
                        request,
                        context.storage,
                        &store,
                        authorizer,
                        guard,
                        visibility,
                        IMMUTABLE_CACHE_CONTROL,
                    ),
                    #[cfg(unix)]
                    ReadSource::NativeStore(source) => respond_native_narinfo(
                        request,
                        context.storage,
                        source,
                        store,
                        authorizer,
                        guard,
                        visibility,
                    ),
                    ReadSource::ReadThrough(source) => respond_edge_narinfo(
                        request,
                        context.storage,
                        source,
                        &store,
                        authorizer,
                        guard,
                        visibility,
                    ),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        time::Instant,
    };

    use super::{
        CacheRoute, RequestedRange, RouteMatch, invalid_route_status, parse_range_value,
        readiness_response, record_nar_open_outcome, request_route, respond_nar,
    };
    use crate::cache::{
        auth::{Authorizer, ReadVisibility},
        http_server::{Method, StatusCode},
        metrics::{Metrics, RequestMethod, RequestRoute as MetricsRoute},
        nar_compression::encode_and_measure_nar,
        object::{CompressionCodec, NarFileName, WireEncoding},
        storage::{CacheCreation, Directory, StorageReadiness, SupportedStorageBackend},
    };

    fn compressed_fixture() -> (
        tempfile::TempDir,
        crate::cache::storage::Storage,
        NarFileName,
        Vec<u8>,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let storage = CacheCreation::prepare(
            &Directory::open(directory.path()).unwrap(),
            SupportedStorageBackend::FLAT,
        )
        .unwrap()
        .create_or_complete()
        .unwrap();
        let raw = b"an exact compressed NAR response with enough bytes for range tests";
        let mut compressed = Vec::new();
        let encoded = encode_and_measure_nar(CompressionCodec::Zstd, &mut compressed, |writer| {
            writer.write_all(raw)
        })
        .unwrap();
        std::fs::write(
            directory
                .path()
                .join("nar")
                .join(encoded.file_name().to_string()),
            &compressed,
        )
        .unwrap();
        (directory, storage, encoded.file_name(), compressed)
    }

    fn public_authorizer(path: &std::path::Path) -> Authorizer {
        let auth = path.join("auth");
        if !auth.exists() {
            crate::cache::test_support::private_directory(&auth).unwrap();
        }
        Authorizer::load(&Directory::open(path).unwrap()).unwrap()
    }

    fn request_compressed_nar(
        storage: &crate::cache::storage::Storage,
        authorizer: &Authorizer,
        name: NarFileName,
        method: &str,
        range: Option<&str>,
    ) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut headers = format!("{method} /nar/{name} HTTP/1.1\r\nHost: cache\r\n");
        if let Some(range) = range {
            headers.push_str(&format!("Range: {range}\r\n"));
        }
        headers.push_str("Connection: close\r\n\r\n");
        client.write_all(headers.as_bytes()).unwrap();
        let request = crate::cache::http_server::Request::read(server).unwrap();
        let metrics = Metrics::default();
        let guard = metrics.request(RequestMethod::Get, MetricsRoute::Nar);
        drop(respond_nar(
            request,
            storage,
            name,
            authorizer,
            &guard,
            ReadVisibility::Public,
        ));
        drop(guard);
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        response
    }

    fn response_parts(response: &[u8]) -> (&str, &[u8]) {
        let boundary = response
            .array_windows::<4>()
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let headers = std::str::from_utf8(&response[..boundary]).unwrap();
        (headers, &response[boundary + 4..])
    }

    #[test]
    fn nar_open_failure_after_size_lookup_is_not_counted_as_a_hit() {
        let metrics = Metrics::default();
        let guard = metrics.request(RequestMethod::Get, MetricsRoute::Nar);
        let missing_after_size: Result<Option<()>, std::io::Error> = Ok(None);

        record_nar_open_outcome(&guard, &missing_after_size, Instant::now());
        drop(guard);

        let lookup = metrics.snapshot().cache.nar_get;
        assert_eq!(lookup.hits, 0);
        assert_eq!(lookup.failures, 1);
        assert_eq!(lookup.hit_ratio, None);
    }

    #[test]
    fn compressed_nar_get_head_and_range_serve_the_published_bytes() {
        let (directory, storage, name, expected) = compressed_fixture();
        let authorizer = public_authorizer(directory.path());

        let get_response = request_compressed_nar(&storage, &authorizer, name, "GET", None);
        let (get_headers, get_body) = response_parts(&get_response);
        assert!(get_headers.starts_with("HTTP/1.1 200"), "{get_headers}");
        assert!(get_headers.contains(&format!("Content-Length: {}", expected.len())));
        assert!(!get_headers.contains("Content-Encoding:"), "{get_headers}");
        assert_eq!(get_body, expected);

        let head_response = request_compressed_nar(&storage, &authorizer, name, "HEAD", None);
        let (head_headers, head_body) = response_parts(&head_response);
        assert!(head_headers.starts_with("HTTP/1.1 200"));
        assert!(head_headers.contains(&format!("Content-Length: {}", expected.len())));
        assert!(
            !head_headers.contains("Content-Encoding:"),
            "{head_headers}"
        );
        assert!(head_body.is_empty());

        let range_response =
            request_compressed_nar(&storage, &authorizer, name, "GET", Some("bytes=3-11"));
        let (range_headers, range_body) = response_parts(&range_response);
        assert!(range_headers.starts_with("HTTP/1.1 206"));
        assert!(range_headers.contains(&format!("Content-Range: bytes 3-11/{}", expected.len())));
        assert!(
            !range_headers.contains("Content-Encoding:"),
            "{range_headers}"
        );
        assert_eq!(range_body, &expected[3..12]);
    }

    #[test]
    fn byte_range_forms_have_explicit_valid_invalid_and_unsatisfiable_results() {
        let cases = [
            ("bytes=2-5", RequestedRange::Partial { start: 2, end: 5 }),
            ("bytes=2-", RequestedRange::Partial { start: 2, end: 9 }),
            ("bytes=-3", RequestedRange::Partial { start: 7, end: 9 }),
            ("bytes=-0", RequestedRange::Unsatisfiable),
            ("bytes=10-", RequestedRange::Unsatisfiable),
            ("bytes=5-2", RequestedRange::Unsatisfiable),
            ("items=2-5", RequestedRange::Invalid),
            ("bytes=2-5,7-8", RequestedRange::Invalid),
            ("bytes=two-five", RequestedRange::Invalid),
        ];

        for (header_value, expected) in cases {
            assert_eq!(
                parse_range_value(header_value, 10),
                expected,
                "{header_value}"
            );
        }
        assert_eq!(
            parse_range_value("bytes=-3", 0),
            RequestedRange::Unsatisfiable
        );
    }

    #[test]
    fn peerix_paths_are_ordinary_cache_misses() {
        std::assert_matches!(CacheRoute::classify("/peerix/peers"), RouteMatch::Missing);
        std::assert_matches!(
            CacheRoute::classify("/peerix/find/0123456789abcdfghijklmnpqrsvwxyz"),
            RouteMatch::Missing
        );
    }

    #[test]
    fn malformed_nar_reads_are_cache_misses() {
        assert_eq!(
            invalid_route_status(Method::Get, &RouteMatch::InvalidNarPath),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            invalid_route_status(Method::Put, &RouteMatch::InvalidNarPath),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn legacy_main_prefix_maps_to_cache_routes() {
        std::assert_matches!(
            CacheRoute::classify("/main/nix-cache-info"),
            RouteMatch::Found(CacheRoute::CacheInfo)
        );
        std::assert_matches!(
            CacheRoute::classify("/main/00000000000000000000000000000000.narinfo"),
            RouteMatch::Found(CacheRoute::NarInfo(_))
        );
        std::assert_matches!(
            CacheRoute::classify(
                "/main/nar/0000000000000000000000000000000000000000000000000000.nar"
            ),
            RouteMatch::Found(CacheRoute::Nar(name)) if name.encoding() == WireEncoding::Raw
        );
    }

    #[test]
    fn encoded_nar_routes_preserve_the_requested_encoding() {
        std::assert_matches!(
            CacheRoute::classify("/nar/0000000000000000000000000000000000000000000000000000.nar.xz"),
            RouteMatch::Found(CacheRoute::Nar(name))
                if name.encoding() == WireEncoding::Compressed(CompressionCodec::Xz)
        );
        std::assert_matches!(
            CacheRoute::classify(
                "/nar/0000000000000000000000000000000000000000000000000000.nar.zst"
            ),
            RouteMatch::Found(CacheRoute::Nar(name))
                if name.encoding() == WireEncoding::Compressed(CompressionCodec::Zstd)
        );
    }

    #[test]
    fn request_metrics_use_validated_routes_and_bound_unknown_paths() {
        let nar = "/nar/0000000000000000000000000000000000000000000000000000.nar";
        let narinfo = "/00000000000000000000000000000000.narinfo";

        std::assert_matches!(request_route("/metrics"), MetricsRoute::Metrics);
        std::assert_matches!(request_route("/main/metrics"), MetricsRoute::Metrics);
        std::assert_matches!(request_route(nar), MetricsRoute::Nar);
        std::assert_matches!(
            request_route("/main/nar/0000000000000000000000000000000000000000000000000000.nar"),
            MetricsRoute::Nar
        );
        std::assert_matches!(request_route(narinfo), MetricsRoute::NarInfo);
        std::assert_matches!(request_route("/nar/not-a-hash.nar"), MetricsRoute::Invalid);
        std::assert_matches!(request_route("/stats"), MetricsRoute::Missing);
        std::assert_matches!(request_route("/unrecognized"), MetricsRoute::Missing);
    }
    #[test]
    fn readiness_responses_preserve_each_bounded_failure_reason() {
        let responses = [
            (StorageReadiness::Ready, StatusCode::OK, "ready\n"),
            (
                StorageReadiness::LowSpace,
                StatusCode::SERVICE_UNAVAILABLE,
                "insufficient_space\n",
            ),
            (
                StorageReadiness::NoInodes,
                StatusCode::SERVICE_UNAVAILABLE,
                "no_inodes\n",
            ),
            (
                StorageReadiness::ReadOnly,
                StatusCode::SERVICE_UNAVAILABLE,
                "read_only\n",
            ),
            (
                StorageReadiness::ProbeFailed,
                StatusCode::SERVICE_UNAVAILABLE,
                "probe_failed\n",
            ),
        ];

        for (readiness, expected_status, expected_body) in responses {
            assert_eq!(
                readiness_response(readiness),
                (expected_status, expected_body),
                "{readiness:?}"
            );
        }
    }

    fn cache_response(
        storage: &crate::cache::storage::Storage,
        authorizer: &Authorizer,
        request_target: &str,
        authorization: Option<&str>,
    ) -> (u16, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut headers = format!("{request_target} HTTP/1.1\r\nHost: cache\r\n");
        if let Some(authorization) = authorization {
            headers.push_str(&format!("Authorization: {authorization}\r\n"));
        }
        headers.push_str("Connection: close\r\n\r\n");
        client.write_all(headers.as_bytes()).unwrap();
        let request = crate::cache::http_server::Request::read(server).unwrap();
        let metrics = Metrics::default();
        drop(super::respond(
            request,
            super::ReadContext {
                setup: None,
                storage,
                source: &super::ReadSource::FlatCache,
            },
            authorizer,
            &metrics,
            0,
        ));
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        let status = std::str::from_utf8(&response)
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, response)
    }

    #[test]
    fn recent_publication_failures_are_logged_without_metric_labels() {
        use std::time::{Duration, SystemTime};

        use data_encoding::BASE64;
        use sha2::{Digest, Sha256};

        use crate::cache::narinfo::NarInfoClaims;
        use crate::cache::object::{NarHash, NarIdentity, NarSize};
        use crate::cache::storage::{StoreHash, read_recent_fetch_failures};
        use crate::cache::token_file::TokenFile;

        const STORE_HASH: &str = "00000000000000000000000000000000";
        const NAR_ID: &str = "0000000000000000000000000000000000000000000000000000";
        const OTHER_HASH: &str = "11111111111111111111111111111111";

        let directory = tempfile::tempdir().unwrap();
        crate::cache::test_support::private_directory(directory.path()).unwrap();
        let storage = CacheCreation::prepare(
            &Directory::open(directory.path()).unwrap(),
            SupportedStorageBackend::FLAT,
        )
        .unwrap()
        .create_or_complete()
        .unwrap();
        let mut tokens = TokenFile::default();
        tokens
            .insert("reader-token", Sha256::digest(b"reader-secret").into())
            .unwrap();
        tokens
            .store(&directory.path().join("auth/read.tokens"))
            .unwrap();
        let path = format!("/nix/store/{STORE_HASH}-sample");
        let claims = NarInfoClaims::new(
            path.clone(),
            Vec::new(),
            NarIdentity::new(NarHash::parse(NAR_ID).unwrap(), NarSize::new(11)),
        )
        .unwrap();
        let narinfo = format!(
            "StorePath: {path}\nURL: nar/{NAR_ID}.nar\nCompression: none\nFileHash: sha256:{NAR_ID}\nFileSize: 11\nNarHash: sha256:{NAR_ID}\nNarSize: 11\nReferences: \n"
        );
        storage
            .publish_narinfo_for(&claims, narinfo.clone().into_bytes(), Some("writer-token"))
            .unwrap();
        let store = StoreHash::parse(STORE_HASH).unwrap();
        let published_at = SystemTime::now() - Duration::from_secs(2 * 24 * 60 * 60);
        storage
            .remember_publication(&store, &path, None, None, published_at)
            .unwrap();
        let authorizer = Authorizer::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let authorization = format!("Basic {}", BASE64.encode(b"reader-token:reader-secret"));
        let lines = || read_recent_fetch_failures(directory.path(), SystemTime::now()).unwrap();
        let labeled = |line: &str, kind: &str| {
            assert!(line.contains(&format!("\t{kind}\t")), "{line}");
            assert!(line.contains("reader-token"), "{line}");
            assert!(line.contains("writer-token"), "{line}");
            assert!(line.contains(&path), "{line}");
        };

        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /{STORE_HASH}.narinfo"),
            Some(&authorization),
        );
        assert_eq!(status, 200);
        assert!(lines().is_empty());

        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /{OTHER_HASH}.narinfo"),
            Some(&authorization),
        );
        assert_eq!(status, 404);
        assert!(lines().is_empty());

        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /nar/{NAR_ID}.nar"),
            Some(&authorization),
        );
        assert_eq!(status, 404);
        let logged = lines();
        assert_eq!(logged.len(), 1);
        labeled(&logged[0], "nar-miss");

        std::fs::create_dir(directory.path().join("nar").join(format!("{NAR_ID}.nar"))).unwrap();
        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /nar/{NAR_ID}.nar"),
            Some(&authorization),
        );
        assert_eq!(status, 500);
        let logged = lines();
        assert_eq!(logged.len(), 2);
        labeled(
            logged
                .iter()
                .find(|line| line.contains("\tnar-failure\t"))
                .expect("nar failure"),
            "nar-failure",
        );

        storage.delete_narinfo(&store).unwrap();
        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /{STORE_HASH}.narinfo"),
            Some(&authorization),
        );
        assert_eq!(status, 404);
        let logged = lines();
        assert_eq!(logged.len(), 3);
        labeled(
            logged
                .iter()
                .find(|line| line.contains("\tnarinfo-miss\t"))
                .expect("narinfo miss"),
            "narinfo-miss",
        );

        let narinfo_path = directory.path().join(format!("{STORE_HASH}.narinfo"));
        std::fs::create_dir(&narinfo_path).unwrap();
        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /{STORE_HASH}.narinfo"),
            Some(&authorization),
        );
        assert_eq!(status, 500);
        let logged = lines();
        assert_eq!(logged.len(), 4);
        labeled(
            logged
                .iter()
                .find(|line| line.contains("\tnarinfo-failure\t"))
                .expect("narinfo failure"),
            "narinfo-failure",
        );

        let (status, metrics) =
            cache_response(&storage, &authorizer, "GET /metrics", Some(&authorization));
        assert_eq!(status, 200);
        let metrics = String::from_utf8(metrics).unwrap();
        assert!(!metrics.contains(STORE_HASH), "{metrics}");
        assert!(!metrics.contains("reader-token"), "{metrics}");
        assert!(!metrics.contains("writer-token"), "{metrics}");

        storage
            .remember_publication(
                &store,
                &path,
                None,
                None,
                SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60),
            )
            .unwrap();
        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /{STORE_HASH}.narinfo"),
            Some(&authorization),
        );
        assert_eq!(status, 500);
        assert_eq!(lines().len(), 4);

        std::fs::remove_dir(&narinfo_path).unwrap();
        std::fs::remove_file(directory.path().join("auth/read.tokens")).unwrap();
        storage
            .publish_narinfo_for(&claims, narinfo.into_bytes(), Some("writer-token"))
            .unwrap();
        storage
            .remember_publication(
                &store,
                &path,
                None,
                None,
                SystemTime::now() - Duration::from_secs(2 * 24 * 60 * 60),
            )
            .unwrap();
        storage.delete_narinfo(&store).unwrap();
        let authorizer = Authorizer::load(&Directory::open(directory.path()).unwrap()).unwrap();
        let (status, _) = cache_response(
            &storage,
            &authorizer,
            &format!("GET /{STORE_HASH}.narinfo"),
            None,
        );
        assert_eq!(status, 404);
        let logged = lines();
        assert_eq!(logged.len(), 5);
        let anonymous = &logged[0];
        assert!(anonymous.contains("\tnarinfo-miss\t"), "{anonymous}");
        assert!(
            anonymous.contains(&format!("\t\t{STORE_HASH}\t")),
            "{anonymous}"
        );
        assert!(anonymous.contains("writer-token"), "{anonymous}");
        assert!(!anonymous.contains("reader-token"), "{anonymous}");
    }
}
