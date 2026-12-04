use std::{
    fs::File,
    io::{self, Read, Write},
    net::TcpStream,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(test)]
pub(crate) use super::response::FORCE_PORTABLE_FILE_COPY;
pub(super) use super::response::Response;
#[cfg(test)]
pub(super) use super::response::StatusCode;
use super::response::{CompletedTransfer, ConnectionDisposition, TransferFailure, invalid_data};
use crate::cache::storage::{PublicationAbortReason, PublicationControl};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;

#[cfg(test)]
struct BodyReadBoundary {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

#[derive(Clone)]
pub(crate) struct RequestIo {
    deadline: Instant,
    io_timeout: Duration,
    cancelled: Arc<AtomicBool>,
    #[cfg(test)]
    body_read_boundary: Option<Arc<BodyReadBoundary>>,
}

impl RequestIo {
    pub(crate) fn new(
        io_timeout: Duration,
        request_timeout: Duration,
        cancelled: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let deadline = Instant::now().checked_add(request_timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "request timeout exceeds the platform's supported duration",
            )
        })?;
        Ok(Self {
            deadline,
            io_timeout,
            cancelled,
            #[cfg(test)]
            body_read_boundary: None,
        })
    }

    #[cfg(test)]
    fn set_body_read_boundary(&mut self, boundary: Arc<BodyReadBoundary>) {
        self.body_read_boundary = Some(boundary);
    }

    pub(crate) fn configure_read(&self, stream: &TcpStream) -> io::Result<bool> {
        self.configure_timeout(stream, true)
    }

    pub(crate) fn configure_write(&self, stream: &TcpStream) -> io::Result<()> {
        self.configure_timeout(stream, false).map(|_| ())
    }

    pub(crate) fn write_all(&self, stream: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
        let mut written = 0;
        while written < bytes.len() {
            self.configure_write(stream)?;
            match stream.write(&bytes[written..]) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(crate) fn ensure_active(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(PublicationAbortReason::Cancelled.into_io_error());
        }
        if Instant::now() >= self.deadline {
            return Err(PublicationAbortReason::DeadlineExpired.into_io_error());
        }
        Ok(())
    }

    pub(crate) fn publication_control(&self) -> PublicationControl {
        PublicationControl::bounded(self.deadline, Arc::clone(&self.cancelled))
    }

    pub(crate) fn is_control_error(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|source| source.is::<PublicationAbortReason>())
    }

    fn read_error(&self, error: io::Error, deadline_was_clamped: bool) -> Result<io::Error, ()> {
        if let Err(control_error) = self.ensure_active() {
            return Ok(control_error);
        }
        if deadline_was_clamped
            && matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            )
        {
            return Err(());
        }
        Ok(error)
    }

    fn configure_timeout(&self, stream: &TcpStream, read: bool) -> io::Result<bool> {
        self.ensure_active()?;
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                PublicationAbortReason::DeadlineExpired,
            ));
        }
        let timeout = self.io_timeout.min(remaining);
        if read {
            stream.set_read_timeout(Some(timeout))?;
        } else {
            stream.set_write_timeout(Some(timeout))?;
        }
        Ok(remaining <= self.io_timeout)
    }
}

#[inline]
fn find_header_delimiter(scanned: &[u8]) -> Option<usize> {
    memchr::memmem::find(scanned, b"\r\n\r\n")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Get,
    Head,
    Put,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestExpectation {
    None,
    Continue,
    Unsupported,
}

#[derive(Clone, Debug)]
struct HeaderRange {
    name: Range<usize>,
    value: Range<usize>,
}

impl HeaderRange {
    fn empty() -> Self {
        Self {
            name: 0..0,
            value: 0..0,
        }
    }

    fn from_httparse(buffer: &[u8], header: &httparse::Header<'_>) -> io::Result<Self> {
        let name = buffer
            .subslice_range(header.name.as_bytes())
            .ok_or_else(|| invalid_data("request header name is outside the request"))?;
        let value = buffer
            .subslice_range(header.value)
            .ok_or_else(|| invalid_data("request header value is outside the request"))?;
        std::str::from_utf8(header.value)
            .map_err(|_| invalid_data("request header is not UTF-8"))?;
        Ok(Self {
            name: name.into(),
            value: value.into(),
        })
    }

    fn name<'a>(&self, buffer: &'a [u8]) -> &'a str {
        let name = buffer
            .get(self.name.clone())
            .expect("validated header range");
        std::str::from_utf8(name).expect("validated header name")
    }

    fn value<'a>(&self, buffer: &'a [u8]) -> &'a str {
        let value = buffer
            .get(self.value.clone())
            .expect("validated header range");
        std::str::from_utf8(value).expect("validated header value")
    }
}

#[derive(Clone, Debug)]
struct HeaderRanges {
    ranges: [HeaderRange; MAX_HEADERS],
    len: usize,
}

impl HeaderRanges {
    fn from_httparse(buffer: &[u8], headers: &[httparse::Header<'_>]) -> io::Result<Self> {
        if headers.len() > MAX_HEADERS {
            return Err(invalid_data("too many request headers"));
        }
        let mut ranges = Self {
            ranges: std::array::from_fn(|_| HeaderRange::empty()),
            len: 0,
        };
        for (range, header) in ranges.ranges.iter_mut().zip(headers) {
            *range = HeaderRange::from_httparse(buffer, header)?;
        }
        ranges.len = headers.len();
        Ok(ranges)
    }

    fn iter(&self) -> impl Iterator<Item = &HeaderRange> {
        self.ranges.iter().take(self.len)
    }
}

#[derive(Clone, Debug)]
struct RequestTargetRange(Range<usize>);

impl RequestTargetRange {
    fn from_subslice(buffer: &[u8], target: &[u8]) -> Option<Self> {
        buffer
            .subslice_range(target)
            .map(|range| Self(range.into()))
    }

    fn as_range(&self) -> Range<usize> {
        self.0.clone()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HeaderField<'a>(&'a str);

impl HeaderField<'_> {
    pub fn equiv(&self, name: &str) -> bool {
        self.0.eq_ignore_ascii_case(name)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HeaderValue<'a>(&'a str);

impl HeaderValue<'_> {
    pub fn as_str(&self) -> &str {
        self.0
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RequestHeader<'a> {
    pub field: HeaderField<'a>,
    pub value: HeaderValue<'a>,
}

pub struct Headers<'a> {
    request: &'a Request,
}

impl<'a> Headers<'a> {
    pub fn iter(self) -> impl Iterator<Item = RequestHeader<'a>> {
        self.request.headers.iter().map(|header| RequestHeader {
            field: HeaderField(header.name(&self.request.buffer)),
            value: HeaderValue(header.value(&self.request.buffer)),
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct HeaderBoundary {
    end: usize,
    received: usize,
}

impl HeaderBoundary {
    fn detected(end: usize, received: usize) -> Self {
        Self { end, received }
    }

    fn end(self) -> usize {
        self.end
    }

    fn body_prefix(self) -> Range<usize> {
        self.end..self.received
    }
}

struct BufferedHead {
    stream: TcpStream,
    io: Option<RequestIo>,
    buffer: [u8; MAX_HEADER_BYTES],
    received: usize,
    boundary: HeaderBoundary,
}

struct ParsedHead {
    http_method: String,
    method: Method,
    url: RequestTargetRange,
    headers: HeaderRanges,
    body_length: Option<usize>,
    connection: ConnectionDisposition,
    expectation: RequestExpectation,
}

pub struct Request {
    stream: TcpStream,
    io: Option<RequestIo>,
    buffer: [u8; MAX_HEADER_BYTES],
    body_prefix: Range<usize>,
    http_method: String,
    method: Method,
    url: RequestTargetRange,
    headers: HeaderRanges,
    body_length: Option<usize>,
    body_state: BodyState,
    connection: ConnectionDisposition,
    expectation: RequestExpectation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BodyState {
    Unread,
    Reading,
    Complete,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestBodyDisposition {
    FullyConsumed,
    StillOutstanding,
}

impl BufferedHead {
    fn read(mut stream: TcpStream, io: Option<RequestIo>) -> Result<Self, (TcpStream, io::Error)> {
        let mut buffer = [0; MAX_HEADER_BYTES];
        let mut received = 0;
        let mut scanned_until: usize = 0;

        loop {
            let search_start = scanned_until.saturating_sub(3);
            let scanned = buffer
                .get(search_start..received)
                .expect("scanner bounds are within the header buffer");
            if let Some(offset) = find_header_delimiter(scanned) {
                let boundary = HeaderBoundary::detected(search_start + offset + 4, received);
                return Ok(Self {
                    stream,
                    io,
                    buffer,
                    received,
                    boundary,
                });
            }
            scanned_until = received;
            if received == buffer.len() {
                let error = io
                    .as_ref()
                    .and_then(|io| io.ensure_active().err())
                    .unwrap_or_else(|| invalid_data("request headers exceed 16 KiB"));
                return Err((stream, error));
            }
            let unread = buffer
                .get_mut(received..)
                .expect("received bytes fit the header buffer");
            let deadline_was_clamped = match io.as_ref() {
                Some(control) => match control.configure_read(&stream) {
                    Ok(clamped) => clamped,
                    Err(error) => return Err((stream, error)),
                },
                None => false,
            };
            let read = match stream.read(unread) {
                Ok(0) if received == 0 => {
                    if let Some(error) = io.as_ref().and_then(|io| io.ensure_active().err()) {
                        return Err((stream, error));
                    }
                    return Err((stream, io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                Ok(0) => {
                    if let Some(error) = io.as_ref().and_then(|io| io.ensure_active().err()) {
                        return Err((stream, error));
                    }
                    return Err((stream, invalid_data("request ended early")));
                }
                Ok(read) => read,
                Err(error) => {
                    let error = match &io {
                        Some(control) => match control.read_error(error, deadline_was_clamped) {
                            Ok(error) => error,
                            Err(()) => continue,
                        },
                        None => error,
                    };
                    return Err((stream, error));
                }
            };
            received += read;
        }
    }

    fn bytes(&self) -> &[u8] {
        self.buffer
            .get(..self.received)
            .expect("received bytes fit the header buffer")
    }

    fn into_request(self) -> Result<Request, (TcpStream, io::Error)> {
        if let Some(error) = self.io.as_ref().and_then(|io| io.ensure_active().err()) {
            return Err((self.stream, error));
        }
        let parsed = match ParsedHead::parse(&self) {
            Ok(parsed) => parsed,
            Err(error) => return Err((self.stream, error)),
        };
        Ok(Request {
            stream: self.stream,
            io: self.io,
            buffer: self.buffer,
            body_prefix: self.boundary.body_prefix(),
            http_method: parsed.http_method,
            method: parsed.method,
            url: parsed.url,
            headers: parsed.headers,
            body_length: parsed.body_length,
            body_state: match parsed.body_length {
                Some(_) => BodyState::Unread,
                None => BodyState::Complete,
            },
            connection: parsed.connection,
            expectation: parsed.expectation,
        })
    }
}

impl ParsedHead {
    fn parse(buffered: &BufferedHead) -> io::Result<Self> {
        let mut parsed_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Request::new(&mut parsed_headers);
        let parsed_end = match parsed.parse(buffered.bytes()) {
            Ok(httparse::Status::Complete(end)) => end,
            Ok(httparse::Status::Partial) => return Err(invalid_data("incomplete HTTP request")),
            Err(_) => return Err(invalid_data("malformed HTTP request")),
        };
        if parsed_end != buffered.boundary.end() {
            return Err(invalid_data("HTTP parser disagrees with header boundary"));
        }

        let (method, target, version) = match (parsed.method, parsed.path, parsed.version) {
            (Some(method), Some(target), Some(version)) => (method, target, version),
            _ => return Err(invalid_data("incomplete HTTP request")),
        };
        let url = RequestTargetRange::from_subslice(buffered.bytes(), target.as_bytes())
            .ok_or_else(|| invalid_data("request target is outside the request"))?;
        let headers = HeaderRanges::from_httparse(buffered.bytes(), parsed.headers)?;
        let body_length = request_content_length(buffered.bytes(), &headers)?;
        let connection = request_connection_disposition(version, buffered.bytes(), &headers);
        let expectation = request_expectation(version, buffered.bytes(), &headers);

        Ok(Self {
            http_method: method.to_owned(),
            method: Method::from_http(method),
            url,
            headers,
            body_length,
            connection,
            expectation,
        })
    }
}

fn request_expectation(version: u8, buffer: &[u8], headers: &HeaderRanges) -> RequestExpectation {
    if version == 0 {
        return RequestExpectation::None;
    }
    headers
        .iter()
        .filter(|header| header.name(buffer).eq_ignore_ascii_case("Expect"))
        .flat_map(|header| header.value(buffer).split(','))
        .fold(RequestExpectation::None, |expectation, value| {
            match (
                expectation,
                value.trim().eq_ignore_ascii_case("100-continue"),
            ) {
                (RequestExpectation::Unsupported, _) | (_, false) => {
                    RequestExpectation::Unsupported
                }
                (RequestExpectation::None | RequestExpectation::Continue, true) => {
                    RequestExpectation::Continue
                }
            }
        })
}

impl Method {
    fn from_http(method: &str) -> Self {
        match method {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "PUT" => Self::Put,
            _ => Self::Other,
        }
    }
}

fn request_content_length(buffer: &[u8], headers: &HeaderRanges) -> io::Result<Option<usize>> {
    reject_unsupported_transfer_encoding(buffer, headers)?;
    headers
        .iter()
        .filter(|header| header.name(buffer).eq_ignore_ascii_case("Content-Length"))
        .try_fold(None, |found, header| {
            let length = header
                .value(buffer)
                .parse()
                .map_err(|_| invalid_data("invalid Content-Length"))?;
            match found {
                Some(_) => Err(invalid_data("duplicate Content-Length")),
                None => Ok(Some(length)),
            }
        })
}

fn reject_unsupported_transfer_encoding(buffer: &[u8], headers: &HeaderRanges) -> io::Result<()> {
    match headers.iter().find(|header| {
        header
            .name(buffer)
            .eq_ignore_ascii_case("Transfer-Encoding")
    }) {
        Some(_) => Err(invalid_data("Transfer-Encoding is not supported")),
        None => Ok(()),
    }
}

fn request_connection_disposition(
    version: u8,
    buffer: &[u8],
    headers: &HeaderRanges,
) -> ConnectionDisposition {
    let has_close_directive = headers.iter().any(|header| {
        header.name(buffer).eq_ignore_ascii_case("Connection")
            && header
                .value(buffer)
                .split(',')
                .any(|value| value.trim().eq_ignore_ascii_case("close"))
    });
    match (version, has_close_directive) {
        (1, false) => ConnectionDisposition::KeepAlive,
        _ => ConnectionDisposition::Close,
    }
}

impl Request {
    #[cfg(test)]
    pub fn read(stream: TcpStream) -> Result<Self, (TcpStream, io::Error)> {
        BufferedHead::read(stream, None)?.into_request()
    }

    pub(crate) fn read_with_io(
        stream: TcpStream,
        io: RequestIo,
    ) -> Result<Self, (TcpStream, io::Error)> {
        BufferedHead::read(stream, Some(io))?.into_request()
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn http_method(&self) -> &str {
        &self.http_method
    }

    pub fn peer_ip(&self) -> Option<String> {
        self.stream
            .peer_addr()
            .ok()
            .map(|addr| addr.ip().to_string())
    }

    pub fn url(&self) -> &str {
        let target = self
            .buffer
            .get(self.url.as_range())
            .expect("validated request target range");
        std::str::from_utf8(target).expect("validated request target")
    }

    pub fn headers(&self) -> Headers<'_> {
        Headers { request: self }
    }

    pub fn body_length(&self) -> Option<usize> {
        self.body_length
    }

    pub fn expectation(&self) -> RequestExpectation {
        self.expectation
    }

    pub(crate) fn ensure_active(&self) -> io::Result<()> {
        self.io.as_ref().map_or(Ok(()), RequestIo::ensure_active)
    }

    pub(crate) fn request_io(&self) -> Option<RequestIo> {
        self.io.clone()
    }

    /// Acknowledge an admitted upload before its client transmits the body.
    pub fn acknowledge_body(&mut self) -> io::Result<()> {
        self.ensure_active()?;
        match std::mem::replace(&mut self.expectation, RequestExpectation::None) {
            RequestExpectation::None => Ok(()),
            RequestExpectation::Continue => {
                if self
                    .body_length
                    .is_some_and(|length| length > self.body_prefix.len())
                {
                    if let Some(io) = &self.io {
                        io.write_all(&mut self.stream, b"HTTP/1.1 100 Continue\r\n\r\n")?;
                    } else {
                        self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                    }
                }
                Ok(())
            }
            RequestExpectation::Unsupported => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported request expectation",
            )),
        }
    }

    pub fn as_reader(&mut self) -> Result<BodyReader<'_>, BodyReaderError> {
        if self.body_state != BodyState::Unread {
            return Err(BodyReaderError::AlreadyConsumed);
        }
        self.body_state = BodyState::Reading;
        let remaining = self.body_length.unwrap_or(0);
        if remaining == 0 {
            self.body_state = BodyState::Complete;
        }
        Ok(BodyReader {
            stream: &mut self.stream,
            io: self.io.as_ref(),
            prefix: self
                .buffer
                .get(self.body_prefix.clone())
                .expect("validated body prefix range"),
            prefix_offset: 0,
            remaining,
            state: &mut self.body_state,
        })
    }

    #[cfg(test)]
    pub fn body_complete(&self) -> bool {
        self.body_state == BodyState::Complete
    }

    pub fn close_after_response(&mut self) {
        self.connection = ConnectionDisposition::Close;
    }

    pub fn respond<R: Read>(
        self,
        response: Response<R>,
    ) -> Result<CompletedTransfer, TransferFailure> {
        let head = self.method == Method::Head;
        let connection = self.response_connection_disposition();
        let mut stream = self.stream;
        if let Some(io) = &self.io {
            io.configure_write(&stream)
                .map_err(TransferFailure::before_body)?;
        }
        let body_bytes =
            response.write_to_with_io(&mut stream, head, connection, self.io.as_ref())?;
        Ok(CompletedTransfer {
            connection: match connection {
                ConnectionDisposition::KeepAlive => Some(stream),
                ConnectionDisposition::Close => None,
            },
            body_bytes,
        })
    }

    pub fn respond_file(
        self,
        response: Response<io::Empty>,
        mut file: File,
        offset: u64,
        length: u64,
    ) -> Result<CompletedTransfer, TransferFailure> {
        let head = self.method == Method::Head;
        let connection = self.response_connection_disposition();
        let mut stream = self.stream;
        if let Some(io) = &self.io {
            io.configure_write(&stream)
                .map_err(TransferFailure::before_body)?;
        }
        response
            .write_headers_with_io(&mut stream, connection, self.io.as_ref())
            .map_err(TransferFailure::before_body)?;
        let body_bytes = if head {
            0
        } else {
            super::response::copy_file_to_stream_with_io(
                &mut file,
                &mut stream,
                offset,
                length,
                self.io.as_ref(),
            )?
        };
        Ok(CompletedTransfer {
            connection: match connection {
                ConnectionDisposition::KeepAlive => Some(stream),
                ConnectionDisposition::Close => None,
            },
            body_bytes,
        })
    }

    fn response_connection_disposition(&self) -> ConnectionDisposition {
        let buffered_bytes_after_body = self
            .body_prefix
            .end
            .saturating_sub(self.body_prefix.start)
            .saturating_sub(self.body_length.unwrap_or(0));
        match (
            self.connection,
            self.request_body_disposition(),
            buffered_bytes_after_body,
        ) {
            (ConnectionDisposition::KeepAlive, RequestBodyDisposition::FullyConsumed, 0) => {
                ConnectionDisposition::KeepAlive
            }
            _ => ConnectionDisposition::Close,
        }
    }

    fn request_body_disposition(&self) -> RequestBodyDisposition {
        match (self.body_length, self.body_state) {
            (Some(0), BodyState::Unread) | (_, BodyState::Complete) => {
                RequestBodyDisposition::FullyConsumed
            }
            _ => RequestBodyDisposition::StillOutstanding,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BodyReaderError {
    #[error("request body was already consumed")]
    AlreadyConsumed,
}

pub struct BodyReader<'a> {
    stream: &'a mut TcpStream,
    io: Option<&'a RequestIo>,
    prefix: &'a [u8],
    prefix_offset: usize,
    remaining: usize,
    state: &'a mut BodyState,
}

impl Drop for BodyReader<'_> {
    fn drop(&mut self) {
        if *self.state == BodyState::Reading {
            *self.state = BodyState::Failed;
        }
    }
}

impl Read for BodyReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(io) = self.io
            && let Err(error) = io.ensure_active()
        {
            *self.state = BodyState::Failed;
            return Err(error);
        }
        if self.remaining == 0 {
            return Ok(0);
        }
        let available = self.prefix.len().saturating_sub(self.prefix_offset);
        if available != 0 {
            let count = available.min(output.len()).min(self.remaining);
            output[..count]
                .copy_from_slice(&self.prefix[self.prefix_offset..self.prefix_offset + count]);
            self.prefix_offset += count;
            self.remaining -= count;
            if self.remaining == 0 {
                *self.state = BodyState::Complete;
            }
            return Ok(count);
        }
        let output_length = output.len().min(self.remaining);
        let count = loop {
            let deadline_was_clamped = match self.io {
                Some(control) => match control.configure_read(self.stream) {
                    Ok(clamped) => clamped,
                    Err(error) => {
                        *self.state = BodyState::Failed;
                        return Err(error);
                    }
                },
                None => false,
            };
            #[cfg(test)]
            if let Some(boundary) = self.io.and_then(|io| io.body_read_boundary.as_ref()) {
                let _ = boundary.entered.send(());
                let _ = boundary
                    .release
                    .lock()
                    .expect("body read boundary lock")
                    .recv_timeout(Duration::from_secs(5));
            }
            match self.stream.read(&mut output[..output_length]) {
                Ok(count) => break count,
                Err(error) => {
                    let error = match self.io {
                        Some(control) => match control.read_error(error, deadline_was_clamped) {
                            Ok(error) => error,
                            Err(()) => continue,
                        },
                        None => error,
                    };
                    *self.state = BodyState::Failed;
                    return Err(error);
                }
            }
        };
        if count == 0 {
            *self.state = BodyState::Failed;
            if let Some(io) = self.io
                && let Err(error) = io.ensure_active()
            {
                return Err(error);
            }
        }
        self.remaining -= count;
        if self.remaining == 0 {
            *self.state = BodyState::Complete;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{self, Read, Write},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::Duration,
    };

    use super::{
        BufferedHead, FORCE_PORTABLE_FILE_COPY, HeaderBoundary, MAX_HEADER_BYTES, Method,
        ParsedHead, Request, RequestIo, Response, StatusCode, find_header_delimiter,
    };

    #[test]
    fn early_socket_timeout_retries_only_when_the_request_deadline_was_clamped() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let request_limited = RequestIo::new(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Arc::clone(&cancelled),
        )
        .unwrap();
        let io_limited = RequestIo::new(
            Duration::from_millis(100),
            Duration::from_secs(2),
            cancelled,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let request_timeout_was_clamped = request_limited.configure_read(&stream).unwrap();
        let io_timeout_was_clamped = io_limited.configure_read(&stream).unwrap();
        assert!(request_timeout_was_clamped);
        assert!(!io_timeout_was_clamped);
        assert!(matches!(
            io_limited.read_error(
                io::Error::from(io::ErrorKind::WouldBlock),
                io_timeout_was_clamped,
            ),
            Ok(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        assert!(
            request_limited
                .read_error(
                    io::Error::from(io::ErrorKind::WouldBlock),
                    request_timeout_was_clamped,
                )
                .is_err()
        );
        drop(client);
    }

    #[test]
    fn continue_is_sent_once_for_a_partially_prefetched_body() {
        let (request, client) = request_with_prefetched_bytes(
            b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\nb",
        );
        let mut request = request.expect("parse partially buffered upload");
        assert_eq!(request.body_prefix.len(), 1);
        request.acknowledge_body().unwrap();
        request.acknowledge_body().unwrap();
        drop(request);
        assert_eq!(client.join().unwrap(), b"HTTP/1.1 100 Continue\r\n\r\n");
    }

    #[test]
    fn complete_or_empty_prefetched_bodies_do_not_need_continue() {
        for bytes in [
            &b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\nbody"[..],
            &b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n"[..],
        ] {
            let (request, client) = request_with_prefetched_bytes(bytes);
            let mut request = request.unwrap();
            request.acknowledge_body().unwrap();
            drop(request);
            assert!(client.join().unwrap().is_empty());
        }
    }

    #[test]
    fn expectation_tokens_are_complete_case_insensitive_and_http_version_specific() {
        for (version, expectation, expected) in [
            ("1.1", "", super::RequestExpectation::None),
            (
                "1.1",
                "Expect: 100-Continue\r\n",
                super::RequestExpectation::Continue,
            ),
            (
                "1.1",
                "Expect: 100-continue, 100-continue\r\n",
                super::RequestExpectation::Continue,
            ),
            (
                "1.1",
                "Expect: 100-continue\r\nExpect: unknown\r\n",
                super::RequestExpectation::Unsupported,
            ),
            (
                "1.1",
                "Expect: unknown, 100-continue\r\n",
                super::RequestExpectation::Unsupported,
            ),
            (
                "1.1",
                "Expect: \r\n",
                super::RequestExpectation::Unsupported,
            ),
            (
                "1.0",
                "Expect: unknown\r\n",
                super::RequestExpectation::None,
            ),
        ] {
            let head = format!(
                "PUT /nar/example.nar HTTP/{version}\r\nContent-Length: 1\r\n{expectation}\r\n"
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client.write_all(head.as_bytes()).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let request = Request::read(stream).unwrap();
            assert_eq!(request.expectation(), expected, "{head}");
        }
    }

    #[test]
    fn parses_headers_without_allocating_header_storage() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 4\r\nX-Test: yes\r\n\r\nbody")
                .expect("write request");
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let mut request = Request::read(stream).expect("parse request");
        assert_eq!(request.method(), Method::Put);
        assert_eq!(request.url(), "/nar/example.nar");
        assert_eq!(request.body_length(), Some(4));
        assert!(
            request
                .headers()
                .iter()
                .any(|header| header.field.equiv("X-Test"))
        );
        let mut body = Vec::new();
        std::io::Read::read_to_end(
            &mut request.as_reader().expect("body is available"),
            &mut body,
        )
        .expect("read body");
        assert_eq!(body, b"body");
        assert!(matches!(
            request.as_reader(),
            Err(super::BodyReaderError::AlreadyConsumed)
        ));
        sender.join().expect("sender should finish");
    }

    #[test]
    fn dropping_a_partial_body_reader_marks_the_body_failed() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody")
                .expect("write request");
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let mut request = Request::read(stream).expect("parse request");
        let mut reader = request.as_reader().expect("body is available");
        let mut byte = [0; 1];
        reader.read_exact(&mut byte).expect("read body prefix");
        drop(reader);

        assert_eq!(byte, [b'b']);
        assert!(!request.body_complete());
        assert!(matches!(
            request.as_reader(),
            Err(super::BodyReaderError::AlreadyConsumed)
        ));
        sender.join().expect("sender should finish");
    }

    #[test]
    fn an_explicit_empty_body_is_readable_once_and_complete() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                .expect("write request");
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let mut request = Request::read(stream).expect("parse request");
        assert!(!request.body_complete());
        let mut body = Vec::new();
        request
            .as_reader()
            .expect("explicit empty body is readable")
            .read_to_end(&mut body)
            .expect("read empty body");

        assert!(body.is_empty());
        assert!(request.body_complete());
        assert!(matches!(
            request.as_reader(),
            Err(super::BodyReaderError::AlreadyConsumed)
        ));
        sender.join().expect("sender should finish");
    }

    #[test]
    fn parses_a_request_fragmented_at_every_byte() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            for byte in b"GET /nar/example.nar HTTP/1.1\r\nConnection: close\r\n\r\n" {
                stream
                    .write_all(std::slice::from_ref(byte))
                    .expect("write request byte");
            }
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let request = Request::read(stream).expect("parse fragmented request");

        assert_eq!(request.method(), Method::Get);
        assert_eq!(request.url(), "/nar/example.nar");
        assert!(request.body_complete());
        sender.join().expect("sender should finish");
    }

    #[test]
    fn an_absolute_deadline_stops_a_body_that_keeps_making_progress() {
        use std::{
            sync::{Arc, atomic::AtomicBool},
            time::Duration,
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 8\r\n\r\n")
                .expect("write request headers");
            for _ in 0..8 {
                thread::sleep(Duration::from_millis(60));
                if stream.write_all(b"x").is_err() {
                    break;
                }
            }
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let request_io = super::RequestIo::new(
            Duration::from_secs(1),
            Duration::from_millis(220),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("request timeout is representable");
        let mut request = Request::read_with_io(stream, request_io).expect("read request headers");
        let error = request
            .as_reader()
            .expect("body is available")
            .read_to_end(&mut Vec::new())
            .expect_err("slow-drip body must exceed its absolute request deadline");

        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(
            RequestIo::is_control_error(&error),
            "absolute deadline should remain identifiable after an early socket timeout"
        );
        sender.join().expect("slow sender should finish");
    }

    #[test]
    fn cancelled_body_read_is_returned_as_an_error() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap())
            .expect("connect test client");
        client
            .write_all(b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 4\r\n\r\n")
            .expect("write request headers");
        let (stream, _) = listener.accept().expect("accept test request");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set fallback read timeout");
        let (entered, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release) = std::sync::mpsc::channel();
        let boundary = Arc::new(super::BodyReadBoundary {
            entered,
            release: std::sync::Mutex::new(release),
        });
        let mut request_io = super::RequestIo::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Arc::clone(&cancelled),
        )
        .expect("request timeout is representable");
        request_io.set_body_read_boundary(Arc::clone(&boundary));
        let mut request = Request::read_with_io(stream, request_io).expect("read request headers");
        let reader = thread::spawn(move || {
            request
                .as_reader()
                .expect("body is available")
                .read_exact(&mut [0; 4])
        });

        // Hold the reader after its active-state check and socket setup. Shut down
        // the socket before releasing it into TcpStream::read to exercise EOF after
        // cancellation without relying on a scheduling delay.
        let reached_read_boundary = entered_receiver
            .recv_timeout(Duration::from_secs(1))
            .is_ok();
        cancelled.store(true, Ordering::Release);
        client
            .shutdown(std::net::Shutdown::Both)
            .expect("shut down client socket");
        let _ = release_sender.send(());
        let error = reader
            .join()
            .expect("body reader should exit after socket shutdown")
            .expect_err("cancelled body read must not look like a clean EOF");

        assert!(reached_read_boundary, "body reader reached socket read");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn a_cancelled_prefetched_body_is_rejected_before_reading() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Duration,
        };

        let cancelled = Arc::new(AtomicBool::new(false));
        let request_io = super::RequestIo::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Arc::clone(&cancelled),
        )
        .expect("request timeout is representable");
        let (request, sender) = request_with_prefetched_bytes_and_io(
            b"PUT /nix-cache-info HTTP/1.1\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\ndata",
            Some(request_io),
        );
        let mut request = request.expect("read request");
        assert_eq!(request.body_prefix.len(), 4, "body should be prefetched");
        cancelled.store(true, Ordering::Release);

        let error = request
            .acknowledge_body()
            .expect_err("cancelled request must not be acknowledged");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        drop(request);
        sender.join().expect("sender should finish");
    }

    #[test]
    fn cancellation_after_header_read_precedes_malformed_request_classification() {
        use std::{
            net::TcpListener,
            sync::{Arc, atomic::AtomicBool},
            time::Duration,
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let _client =
            std::net::TcpStream::connect(listener.local_addr().unwrap()).expect("connect client");
        let (stream, _) = listener.accept().expect("accept connection");
        let mut buffer = [0; super::MAX_HEADER_BYTES];
        let bytes = b"malformed\r\n\r\n";
        buffer[..bytes.len()].copy_from_slice(bytes);
        let io = super::RequestIo::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(true)),
        )
        .expect("request timeout is representable");
        let buffered = super::BufferedHead {
            stream,
            io: Some(io),
            buffer,
            received: bytes.len(),
            boundary: super::HeaderBoundary::detected(bytes.len(), bytes.len()),
        };

        let error = match buffered.into_request() {
            Err((_, error)) => error,
            Ok(_) => panic!("cancellation should take precedence over parse classification"),
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn an_expired_prefetched_body_is_not_acknowledged() {
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap())
            .expect("connect test client");
        client
            .write_all(b"PUT /nix-cache-info HTTP/1.1\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\ndata")
            .expect("write complete request");
        let (stream, _) = listener.accept().expect("accept test request");
        let mut request = Request::read_with_io(
            stream,
            super::RequestIo::new(
                Duration::from_secs(1),
                Duration::from_millis(20),
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            )
            .expect("request timeout is representable"),
        )
        .expect("read request");
        std::thread::sleep(Duration::from_millis(40));

        let error = request
            .acknowledge_body()
            .expect_err("expired request must not be acknowledged");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn an_absolute_deadline_bounds_response_writes() {
        use std::{
            io::repeat,
            sync::{Arc, atomic::AtomicBool},
            time::Duration,
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap())
            .expect("connect test client");
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nConnection: close\r\n\r\n")
            .expect("write request");
        let (stream, _) = listener.accept().expect("accept test request");
        let io = super::RequestIo::new(
            Duration::from_secs(2),
            Duration::from_millis(200),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("request timeout is representable");
        let request = Request::read_with_io(stream, io).expect("read request");
        let started = std::time::Instant::now();
        let failure = request
            .respond(Response::new(
                StatusCode::OK,
                repeat(0).take(64 * 1024 * 1024),
                64 * 1024 * 1024,
            ))
            .expect_err("a non-reading client must not hold a response past its deadline");

        assert!(matches!(
            failure.error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn parser_requires_the_scanner_header_boundary() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            std::net::TcpStream::connect(address).expect("connect test listener")
        });
        let (stream, _) = listener.accept().expect("accept test connection");
        let bytes = b"GET /healthz HTTP/1.1\r\n\r\n";
        let mut buffer = [0; MAX_HEADER_BYTES];
        buffer[..bytes.len()].copy_from_slice(bytes);
        let buffered = BufferedHead {
            stream,
            io: None,
            buffer,
            received: bytes.len(),
            boundary: HeaderBoundary::detected(bytes.len() - 1, bytes.len()),
        };

        let error = match ParsedHead::parse(&buffered) {
            Ok(_) => panic!("mismatched boundary should be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        drop(buffered);
        sender.join().expect("sender should finish");
    }

    #[test]
    fn closes_after_response_when_a_second_request_was_read_ahead() {
        let (request, sender) = request_with_prefetched_bytes(
            b"GET /first HTTP/1.1\r\n\r\nGET /second HTTP/1.1\r\n\r\n",
        );
        let transfer = request
            .expect("parse the first request")
            .respond(Response::empty(StatusCode::OK))
            .expect("write first response");

        assert!(transfer.connection.is_none());
        assert!(
            sender
                .join()
                .expect("read first response")
                .windows(b"Connection: close\r\n".len())
                .any(|window| window == b"Connection: close\r\n")
        );
    }

    #[test]
    fn closes_after_response_when_a_declared_body_was_not_consumed() {
        let (request, sender) = request_with_prefetched_bytes(
            b"PUT /nar/example.nar HTTP/1.1\r\nContent-Length: 4\r\n\r\n",
        );
        let transfer = request
            .expect("parse the upload request")
            .respond(Response::empty(StatusCode::BAD_REQUEST))
            .expect("write rejection");

        assert!(transfer.connection.is_none());
        assert!(
            sender
                .join()
                .expect("read rejection")
                .windows(b"Connection: close\r\n".len())
                .any(|window| window == b"Connection: close\r\n")
        );
    }

    #[test]
    fn delayed_request_shaped_body_cannot_become_the_next_request() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            let delayed_body = b"GET /must-not-be-parsed HTTP/1.1\r\n\r\n";
            write!(
                stream,
                "PUT /nar/example.nar HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                delayed_body.len()
            )
            .expect("write upload headers without its body");
            let mut response = Vec::new();
            let _ = stream.read_to_end(&mut response);
            let _ = stream.write_all(delayed_body);
            response
        });
        let (stream, _) = listener.accept().expect("accept test upload");
        let request = Request::read(stream).expect("parse upload headers");
        let transfer = request
            .respond(Response::empty(StatusCode::BAD_REQUEST))
            .expect("reject incomplete upload");

        assert!(transfer.connection.is_none());
        let response = sender.join().expect("read rejection");
        assert!(
            response
                .windows(b"Connection: close\r\n".len())
                .any(|window| window == b"Connection: close\r\n")
        );
    }

    #[test]
    fn rejects_unsupported_transfer_encoding() {
        let (request, sender) = request_with_prefetched_bytes(
            b"PUT /nar/example.nar HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        );

        let error = match request {
            Ok(_) => panic!("chunked request bodies are unsupported"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        sender.join().expect("sender receives request close");
    }

    fn request_with_prefetched_bytes(
        bytes: &'static [u8],
    ) -> (io::Result<Request>, thread::JoinHandle<Vec<u8>>) {
        request_with_prefetched_bytes_and_io(bytes, None)
    }

    fn request_with_prefetched_bytes_and_io(
        bytes: &'static [u8],
        io: Option<RequestIo>,
    ) -> (io::Result<Request>, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(bytes)
                .expect("write pipelined request bytes");
            let mut response = Vec::new();
            let _ = stream.read_to_end(&mut response);
            response
        });
        let (mut stream, _) = listener.accept().expect("accept test request");
        let mut received = vec![0; bytes.len()];
        stream
            .read_exact(&mut received)
            .expect("receive request bytes into parser buffer");
        let mut buffer = [0; MAX_HEADER_BYTES];
        buffer[..received.len()].copy_from_slice(&received);
        let end = find_header_delimiter(bytes).expect("request header delimiter") + 4;
        let buffered = BufferedHead {
            stream,
            io,
            buffer,
            received: bytes.len(),
            boundary: HeaderBoundary::detected(end, bytes.len()),
        };
        (buffered.into_request().map_err(|(_, error)| error), sender)
    }

    #[test]
    fn file_response_streams_an_exact_range() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let path = directory.path().join("nar");
        fs::write(&path, b"0123456789").expect("write NAR fixture");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"GET /nar/example.nar HTTP/1.1\r\nConnection: close\r\n\r\n")
                .expect("write request");
            let mut response = Vec::new();
            stream.read_to_end(&mut response).expect("read response");
            response
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let request = Request::read(stream).expect("parse request");
        let file = fs::File::open(path).expect("open NAR fixture");
        let transfer = request
            .respond_file(
                Response::new(StatusCode::PARTIAL_CONTENT, std::io::empty(), 4),
                file,
                2,
                4,
            )
            .expect("write file response");
        assert_eq!(transfer.body_bytes, 4);
        let response = sender.join().expect("sender should finish");
        assert_eq!(
            response,
            b"HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\nConnection: close\r\n\r\n2345"
        );
    }

    #[test]
    fn completed_file_response_keeps_an_idle_http11_connection_reusable() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let path = directory.path().join("nar");
        fs::write(&path, b"nar").expect("write NAR fixture");
        let (request, sender) =
            request_with_prefetched_bytes(b"GET /nar/example.nar HTTP/1.1\r\n\r\n");
        let transfer = request
            .expect("parse request")
            .respond_file(
                Response::new(StatusCode::OK, std::io::empty(), 3),
                fs::File::open(path).expect("open NAR fixture"),
                0,
                3,
            )
            .expect("write file response");

        assert!(transfer.connection.is_some());
        drop(transfer);
        let response = sender.join().expect("read file response");
        assert!(
            response
                .windows(b"Connection: keep-alive\r\n".len())
                .any(|window| window == b"Connection: keep-alive\r\n")
        );
    }

    #[test]
    fn short_file_response_retains_bytes_written_before_eof() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let path = directory.path().join("short-nar");
        fs::write(&path, b"partial").expect("write short NAR fixture");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"GET /nar/example.nar HTTP/1.1\r\nConnection: close\r\n\r\n")
                .expect("write request");
            let mut response = Vec::new();
            stream.read_to_end(&mut response).expect("read response");
            response
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let request = Request::read(stream).expect("parse request");
        let failure = request
            .respond_file(
                Response::new(StatusCode::PARTIAL_CONTENT, std::io::empty(), 11),
                fs::File::open(path).expect("open short NAR fixture"),
                0,
                11,
            )
            .expect_err("short file should fail the declared transfer");
        assert_eq!(failure.body_bytes, 7);
        assert_eq!(failure.error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(
            sender
                .join()
                .expect("sender should finish")
                .ends_with(b"\r\n\r\npartial")
        );
    }

    #[test]
    fn file_response_forces_the_portable_fallback() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let path = directory.path().join("nar");
        fs::write(&path, b"0123456789").expect("write NAR fixture");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let sender = thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).expect("connect test listener");
            stream
                .write_all(b"GET /nar/example.nar HTTP/1.1\r\nConnection: close\r\n\r\n")
                .expect("write request");
            let mut response = Vec::new();
            stream.read_to_end(&mut response).expect("read response");
            response
        });
        let (stream, _) = listener.accept().expect("accept test request");
        let request = Request::read(stream).expect("parse request");
        FORCE_PORTABLE_FILE_COPY.with(|force| force.set(true));
        request
            .respond_file(
                Response::new(StatusCode::PARTIAL_CONTENT, std::io::empty(), 4),
                fs::File::open(path).expect("open NAR fixture"),
                2,
                4,
            )
            .expect("write file response");
        FORCE_PORTABLE_FILE_COPY.with(|force| force.set(false));
        assert!(
            sender
                .join()
                .expect("sender should finish")
                .ends_with(b"\r\n\r\n2345")
        );
    }
}

#[cfg(test)]
mod error_contract_tests {
    use super::*;

    #[test]
    fn a1_error_messages_and_leaf_sources() {
        let cases: &[(&dyn std::error::Error, &str)] = &[(
            &BodyReaderError::AlreadyConsumed,
            "request body was already consumed",
        )];
        for (error, message) in cases {
            assert_eq!(error.to_string(), *message);
            assert!(error.source().is_none(), "{message}");
        }
    }
}
