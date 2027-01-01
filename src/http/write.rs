use std::{
    io::{self, Read},
    net::TcpStream,
    time::Instant,
};

use crate::cache::{
    auth::{AcceptedAccess, Authorizer, Permission},
    http_server::{
        BodyReader, BodyReaderError, Request, RequestExpectation, RequestIo, Response, StatusCode,
    },
    metrics::{ConnectionOutcome, Metrics, RequestGuard, RequestMethod, ValidationClass},
    narinfo::{MAX_NARINFO_BYTES, TrustedPublicKeys},
    object::{NarFileName, WireEncoding},
    storage::{
        CapacityErrorKind, NarUploadPolicy, PublicationControl, PublishOutcome, StagingReservation,
        Storage, StorageError, StoreHash, capacity_error_kind,
    },
};

use super::read::{
    CacheRoute, RouteMatch, has_header, header, not_found,
    prevent_operator_and_auth_response_caching, request_route, send_response,
};

struct UploadRequest {
    request: Request,
    length: usize,
}

struct CountedUploadReader<'a> {
    body: BodyReader<'a>,
    metrics: &'a Metrics,
    expected_bytes: u64,
    received_bytes: u64,
    failure_observation: SocketFailureObservation,
}

const MAX_EARLY_REJECTION_DRAIN_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy)]
enum SocketFailureObservation {
    NotObserved,
    Observed,
}

impl CountedUploadReader<'_> {
    fn body_complete(&self) -> bool {
        self.received_bytes == self.expected_bytes
    }

    fn record_socket_failure(&mut self, outcome: ConnectionOutcome) {
        match self.failure_observation {
            SocketFailureObservation::NotObserved => {
                self.metrics.record_connection_outcome(outcome);
                self.failure_observation = SocketFailureObservation::Observed;
            }
            SocketFailureObservation::Observed => {}
        }
    }
}

impl Read for CountedUploadReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let bytes_read = match self.body.read(buffer) {
            Ok(bytes_read) => bytes_read,
            Err(error) => {
                if let Some(outcome) = Metrics::socket_read_failure(error.kind()) {
                    self.record_socket_failure(outcome);
                }
                return Err(error);
            }
        };
        self.metrics.received_upload_body_bytes(bytes_read);
        self.received_bytes = self.received_bytes.saturating_add(bytes_read as u64);
        if bytes_read == 0 && self.received_bytes < self.expected_bytes {
            self.record_socket_failure(ConnectionOutcome::Disconnected);
        }
        Ok(bytes_read)
    }
}

pub struct PublicationRequest {
    upload: UploadRequest,
    route: CacheRoute,
    staging_bytes: u64,
    writer: String,
}

impl PublicationRequest {
    pub fn acknowledge_body(&mut self) -> io::Result<()> {
        self.upload.request.acknowledge_body()
    }

    pub fn reject(self, metrics: &Metrics, status: StatusCode) {
        let guard = metrics.request(RequestMethod::Put, request_route(self.upload.request.url()));
        let _ = self.upload.respond(&guard, status);
    }

    pub const fn staging_bytes(&self) -> u64 {
        self.staging_bytes
    }

    pub fn respond(
        self,
        storage: &Storage,
        trusted: &TrustedPublicKeys,
        policy: NarUploadPolicy,
        egress_compression: WireEncoding,
        metrics: &Metrics,
        staging: StagingReservation,
    ) {
        let guard = metrics.request(RequestMethod::Put, request_route(self.upload.request.url()));
        let Self {
            upload,
            route,
            staging_bytes: _,
            writer,
        } = self;
        let _ = match route {
            CacheRoute::Nar(name) => respond_nar_put(
                upload,
                NarPutContext {
                    storage,
                    name,
                    policy,
                    metrics,
                    guard: &guard,
                    staging,
                },
            ),
            CacheRoute::NarInfo(store) => {
                let result = respond_narinfo_put(
                    upload,
                    NarInfoPutContext {
                        storage,
                        store: &store,
                        trusted,
                        egress_compression,
                        policy,
                        metrics,
                        guard: &guard,
                        writer: &writer,
                    },
                );
                drop(staging);
                result
            }
            CacheRoute::CacheInfo => {
                drop(staging);
                respond_cache_info_put(upload, storage, metrics, &guard)
            }
        };
    }
}

pub fn prepare_publication(
    mut request: Request,
    storage: &Storage,
    authorizer: &Authorizer,
    metrics: &Metrics,
    max_encoded_nar_bytes: u64,
) -> Option<PublicationRequest> {
    request.close_after_response();
    let writer = match authorizer.authenticate(&request, Permission::Write) {
        Some(AcceptedAccess::Token(label)) => label,
        Some(AcceptedAccess::Unlabeled) | None => {
            metrics.auth_failure(true);
            let guard = metrics.request(RequestMethod::Put, request_route(request.url()));
            let _ = unauthorized(&guard, request);
            return None;
        }
    };

    let route = match CacheRoute::classify(request.url()) {
        RouteMatch::Found(route) => route,
        RouteMatch::InvalidNarPath | RouteMatch::Invalid => {
            let guard = metrics.request(RequestMethod::Put, request_route(request.url()));
            let _ = send_response(&guard, request, Response::empty(StatusCode::BAD_REQUEST));
            return None;
        }
        RouteMatch::Missing => {
            let guard = metrics.request(RequestMethod::Put, request_route(request.url()));
            let _ = not_found(&guard, request);
            return None;
        }
    };

    let upload = UploadRequest::accept(request, metrics)?;
    let staging_bytes = match declared_upload_staging_bytes(
        upload.length(),
        &route,
        storage,
        max_encoded_nar_bytes,
    ) {
        Ok(bytes) => bytes,
        Err(status) => {
            metrics.validation_failure(ValidationClass::Body);
            let guard = metrics.request(RequestMethod::Put, request_route(upload.request.url()));
            let _ = upload.respond(&guard, status);
            return None;
        }
    };
    Some(PublicationRequest {
        upload,
        route,
        staging_bytes,
        writer,
    })
}

fn declared_upload_staging_bytes(
    length: usize,
    route: &CacheRoute,
    storage: &Storage,
    max_encoded_nar_bytes: u64,
) -> Result<u64, StatusCode> {
    let length = u64::try_from(length).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    match route {
        CacheRoute::Nar(_) => require_upload_size_within_limit(length, max_encoded_nar_bytes),
        CacheRoute::NarInfo(_) => require_upload_size_within_limit(length, MAX_NARINFO_BYTES),
        CacheRoute::CacheInfo => {
            let expected = storage
                .cache_info()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            if length == expected.len() as u64 {
                Ok(0)
            } else {
                Err(StatusCode::CONFLICT)
            }
        }
    }
}

fn require_upload_size_within_limit(length: u64, limit: u64) -> Result<u64, StatusCode> {
    if length <= limit {
        Ok(length)
    } else {
        Err(StatusCode::PAYLOAD_TOO_LARGE)
    }
}

impl UploadRequest {
    fn ensure_active(&self) -> io::Result<()> {
        self.request.ensure_active()
    }

    fn accept(request: Request, metrics: &Metrics) -> Option<Self> {
        match Self::validate_headers_and_length(&request) {
            Ok(length) => Some(Self { request, length }),
            Err(status) => {
                metrics.validation_failure(ValidationClass::Body);
                let guard = metrics.request(RequestMethod::Put, request_route(request.url()));
                let _ = send_response(&guard, request, Response::empty(status));
                None
            }
        }
    }

    fn validate_headers_and_length(request: &Request) -> Result<usize, StatusCode> {
        match request.expectation() {
            RequestExpectation::None | RequestExpectation::Continue => {}
            RequestExpectation::Unsupported => return Err(StatusCode::EXPECTATION_FAILED),
        }
        if has_header(request, "Transfer-Encoding") {
            return Err(StatusCode::BAD_REQUEST);
        }
        if has_header(request, "Content-Encoding") {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        request.body_length().ok_or(StatusCode::LENGTH_REQUIRED)
    }

    const fn length(&self) -> usize {
        self.length
    }

    fn reader<'a>(
        &'a mut self,
        metrics: &'a Metrics,
    ) -> Result<CountedUploadReader<'a>, BodyReaderError> {
        Ok(CountedUploadReader {
            body: self.request.as_reader()?,
            metrics,
            expected_bytes: self.length as u64,
            received_bytes: 0,
            failure_observation: SocketFailureObservation::NotObserved,
        })
    }

    fn read_body(&mut self, max_bytes: usize, metrics: &Metrics) -> Result<Vec<u8>, StatusCode> {
        if self.length > max_bytes {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let length = self.length;
        let mut bytes = Vec::with_capacity(length);
        let read = self
            .reader(metrics)
            .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?
            .take(length as u64 + 1)
            .read_to_end(&mut bytes);
        if read.is_err() || bytes.len() != length {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        Ok(bytes)
    }

    fn respond(self, guard: &RequestGuard<'_>, status: StatusCode) -> Option<TcpStream> {
        send_response(
            guard,
            self.request,
            Response::empty(status).with_header(header("Narjar-Cache-Source", "local-push")),
        )
    }
}

fn capacity_status(error: &io::Error) -> Option<StatusCode> {
    match capacity_error_kind(error) {
        CapacityErrorKind::NoSpace | CapacityErrorKind::Quota => {
            Some(StatusCode::INSUFFICIENT_STORAGE)
        }
        CapacityErrorKind::ReadOnly => Some(StatusCode::SERVICE_UNAVAILABLE),
        CapacityErrorKind::Inodes | CapacityErrorKind::Other => None,
    }
}

fn record_capacity_error(metrics: &Metrics, error: &StorageError) {
    let kind = match error {
        StorageError::InsufficientSpace => CapacityErrorKind::NoSpace,
        StorageError::InsufficientInodes => CapacityErrorKind::Inodes,
        StorageError::Io(error) => capacity_error_kind(error),
        _ => CapacityErrorKind::Other,
    };
    metrics.capacity_failure(kind);
}

fn should_record_publication_result(result: &Result<PublishOutcome, StorageError>) -> bool {
    match result {
        Ok(_) => true,
        Err(StorageError::Aborted(_)) => false,
        Err(StorageError::Io(error)) => !RequestIo::is_control_error(error),
        Err(_) => true,
    }
}

fn respond_cache_info_put(
    mut upload: UploadRequest,
    storage: &Storage,
    metrics: &Metrics,
    guard: &RequestGuard<'_>,
) -> Option<TcpStream> {
    let cache_info = match storage.cache_info() {
        Ok(cache_info) => cache_info,
        Err(_) => return upload.respond(guard, StatusCode::INTERNAL_SERVER_ERROR),
    };
    let _upload = metrics.upload(upload.length() as u64);
    if upload.length() != cache_info.len() {
        metrics.validation_failure(ValidationClass::Body);
        return upload.respond(guard, StatusCode::CONFLICT);
    }
    let bytes = match upload.read_body(cache_info.len(), metrics) {
        Ok(bytes) => bytes,
        Err(status) => {
            if upload.ensure_active().is_err() {
                guard.record_aborted_response();
                return None;
            }
            metrics.validation_failure(ValidationClass::Body);
            return upload.respond(guard, status);
        }
    };
    if bytes != cache_info {
        metrics.validation_failure(ValidationClass::Body);
        return upload.respond(guard, StatusCode::CONFLICT);
    }

    if upload.ensure_active().is_err() {
        guard.record_aborted_response();
        return None;
    }

    let request_io = upload.request.request_io();
    let control = request_io.as_ref().map_or_else(
        PublicationControl::unbounded,
        RequestIo::publication_control,
    );
    let started = Instant::now();
    let result = storage.publish_cache_info_controlled(bytes.as_slice(), &control);
    let request_active = upload.ensure_active().is_ok();
    if should_record_publication_result(&result) {
        metrics.publication(started.elapsed());
        metrics.record_publication_result(&result);
    }
    if should_record_publication_result(&result)
        && let Err(error) = &result
    {
        record_capacity_error(metrics, error);
    }
    if !request_active {
        guard.record_aborted_response();
        return None;
    }
    let status = match result {
        Ok(PublishOutcome::Created) => StatusCode::CREATED,
        Ok(PublishOutcome::Identical) => StatusCode::OK,
        Err(StorageError::Conflict) => StatusCode::CONFLICT,
        Err(StorageError::Io(error)) => {
            capacity_status(&error).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    upload.respond(guard, status)
}

struct NarPutContext<'storage, 'request> {
    storage: &'storage Storage,
    name: NarFileName,
    policy: NarUploadPolicy,
    metrics: &'storage Metrics,
    guard: &'request RequestGuard<'storage>,
    staging: StagingReservation,
}

fn respond_nar_put(mut upload: UploadRequest, context: NarPutContext<'_, '_>) -> Option<TcpStream> {
    let NarPutContext {
        storage,
        name,
        policy,
        metrics,
        guard,
        staging,
    } = context;
    let length = upload.length();
    let _upload = metrics.upload(length as u64);
    let request_io = upload.request.request_io();
    let control = request_io.as_ref().map_or_else(
        PublicationControl::unbounded,
        RequestIo::publication_control,
    );
    let started = Instant::now();
    let mut reader = match upload.reader(metrics) {
        Ok(reader) => reader,
        Err(_) => {
            metrics.validation_failure(ValidationClass::Nar);
            guard.record_aborted_response();
            return None;
        }
    };
    let result = storage.publish_nar_with_staging_controlled(
        name,
        &mut reader,
        length as u64,
        policy,
        staging,
        &control,
    );
    let upload_body_complete = reader.body_complete();
    let incomplete_upload_status = if upload_body_complete {
        None
    } else {
        response_after_incomplete_upload(&result, &mut reader)
    };
    drop(reader);
    let request_active = upload.ensure_active().is_ok();
    if should_record_publication_result(&result) {
        metrics.publication(started.elapsed());
        metrics.record_publication_result(&result);
    }
    if should_record_publication_result(&result)
        && let Err(error) = &result
    {
        record_capacity_error(metrics, error);
    }
    if !request_active {
        guard.record_aborted_response();
        return None;
    }
    if !upload_body_complete {
        metrics.validation_failure(ValidationClass::Nar);
    }
    if !upload_body_complete {
        if let Some(status) = incomplete_upload_status {
            drop(upload.respond(guard, status));
        } else {
            guard.record_aborted_response();
        }
        return None;
    }
    let status = match result {
        Ok(PublishOutcome::Created) => StatusCode::CREATED,
        Ok(PublishOutcome::Identical) => StatusCode::OK,
        Err(StorageError::Conflict) => StatusCode::CONFLICT,
        Err(StorageError::UploadTooLarge) => StatusCode::PAYLOAD_TOO_LARGE,
        Err(StorageError::DecodedSizeLimitExceeded | StorageError::DecoderMemoryLimitExceeded) => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        Err(StorageError::InsufficientSpace | StorageError::InsufficientInodes) => {
            StatusCode::INSUFFICIENT_STORAGE
        }
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::InvalidData => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        Err(StorageError::Io(error)) => {
            capacity_status(&error).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    upload.respond(guard, status)
}

fn response_after_incomplete_upload(
    result: &Result<PublishOutcome, StorageError>,
    reader: &mut CountedUploadReader<'_>,
) -> Option<StatusCode> {
    match result {
        Err(StorageError::UploadTooLarge)
            if reader.expected_bytes <= MAX_EARLY_REJECTION_DRAIN_BYTES =>
        {
            drain_rejected_upload_body(reader)
                .ok()
                .map(|()| StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(StorageError::DecodedSizeLimitExceeded | StorageError::DecoderMemoryLimitExceeded) => {
            drain_rejected_upload_body(reader)
                .ok()
                .map(|()| StatusCode::UNPROCESSABLE_ENTITY)
        }
        _ => None,
    }
}

fn drain_rejected_upload_body(reader: &mut CountedUploadReader<'_>) -> io::Result<()> {
    io::copy(reader, &mut io::sink()).map(|_| ())
}

struct NarInfoPutContext<'storage, 'request> {
    storage: &'storage Storage,
    store: &'storage StoreHash,
    trusted: &'storage TrustedPublicKeys,
    egress_compression: WireEncoding,
    policy: NarUploadPolicy,
    metrics: &'storage Metrics,
    guard: &'request RequestGuard<'storage>,
    writer: &'request str,
}

fn respond_narinfo_put(
    mut upload: UploadRequest,
    context: NarInfoPutContext<'_, '_>,
) -> Option<TcpStream> {
    let NarInfoPutContext {
        storage,
        store,
        trusted,
        egress_compression,
        policy,
        metrics,
        guard,
        writer,
    } = context;
    let _upload = metrics.upload(upload.length() as u64);
    let bytes = match upload.read_body(MAX_NARINFO_BYTES as usize, metrics) {
        Ok(bytes) => bytes,
        Err(status) => {
            if upload.ensure_active().is_err() {
                guard.record_aborted_response();
                return None;
            }
            metrics.validation_failure(ValidationClass::Body);
            return upload.respond(guard, status);
        }
    };
    let validated = match trusted.validate(store, bytes) {
        Ok(validated) => validated,
        Err(_) => {
            metrics.validation_failure(ValidationClass::NarInfo);
            return upload.respond(guard, StatusCode::UNPROCESSABLE_ENTITY);
        }
    };
    let started = Instant::now();
    let request_io = upload.request.request_io();
    let control = request_io.as_ref().map_or_else(
        PublicationControl::unbounded,
        RequestIo::publication_control,
    );
    let result =
        match storage.bind_narinfo_controlled(validated, egress_compression, policy, &control) {
            Ok(bound) => {
                let bound = bound.attributed_to(writer);
                bound.publish_controlled(&control)
            }
            Err(error) => Err(error),
        };
    let request_active = upload.ensure_active().is_ok();
    if should_record_publication_result(&result) {
        metrics.publication(started.elapsed());
        metrics.record_publication_result(&result);
    }
    if should_record_publication_result(&result)
        && let Err(error) = &result
    {
        record_capacity_error(metrics, error);
    }
    if !request_active {
        guard.record_aborted_response();
        return None;
    }
    let status = match result {
        Ok(PublishOutcome::Created) => StatusCode::CREATED,
        Ok(PublishOutcome::Identical) => StatusCode::OK,
        Err(StorageError::Conflict) => StatusCode::CONFLICT,
        Err(StorageError::MissingNar | StorageError::NarMismatch) => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        Err(StorageError::InsufficientSpace | StorageError::InsufficientInodes) => {
            StatusCode::INSUFFICIENT_STORAGE
        }
        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::InvalidData => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        Err(StorageError::Io(error)) => {
            capacity_status(&error).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    upload.respond(guard, status)
}

pub(super) fn unauthorized(guard: &RequestGuard<'_>, request: Request) -> Option<TcpStream> {
    let challenge = header("WWW-Authenticate", "Basic realm=\"narjar\"");
    send_response(
        guard,
        request,
        prevent_operator_and_auth_response_caching(
            Response::empty(StatusCode::UNAUTHORIZED).with_header(challenge),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    #[test]
    fn capacity_status_accepts_portable_io_errors_without_raw_os_codes() {
        for (kind, expected) in [
            (
                io::ErrorKind::StorageFull,
                Some(StatusCode::INSUFFICIENT_STORAGE),
            ),
            (
                io::ErrorKind::QuotaExceeded,
                Some(StatusCode::INSUFFICIENT_STORAGE),
            ),
            (
                io::ErrorKind::ReadOnlyFilesystem,
                Some(StatusCode::SERVICE_UNAVAILABLE),
            ),
            (io::ErrorKind::PermissionDenied, None),
            (io::ErrorKind::Other, None),
        ] {
            let error = io::Error::from(kind);
            assert_eq!(error.raw_os_error(), None);
            assert_eq!(capacity_status(&error), expected, "{kind:?}");
        }
    }

    #[test]
    fn publication_metrics_exclude_only_request_control_failures() {
        let cancelled = Arc::new(AtomicBool::new(true));
        let request_io = RequestIo::new(Duration::from_secs(1), Duration::from_secs(1), cancelled)
            .expect("one-second deadline should be representable");
        let cancelled_error = request_io
            .ensure_active()
            .expect_err("the request is cancelled");
        assert!(!should_record_publication_result(&Err(StorageError::Io(
            cancelled_error
        ))));
        assert!(!should_record_publication_result(&Err(
            StorageError::Aborted(crate::cache::storage::PublicationAbortReason::Cancelled)
        )));
        assert!(should_record_publication_result(&Err(StorageError::Io(
            io::Error::from(io::ErrorKind::TimedOut),
        ))));
        assert!(should_record_publication_result(&Err(
            StorageError::Conflict
        )));
    }
}
