use std::{
    io::{self, Read},
    ops::Range,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ureq::{Agent, AsSendBody, RequestBuilder, http::StatusCode};

use super::PushError;
use crate::http_url::HttpUrl;

const MAX_REDIRECTS: usize = 10;
const MAX_RETRY_AFTER_WAIT: Duration = Duration::from_secs(60);
const RETRY_AFTER_JITTER: Duration = Duration::from_millis(250);
const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_EXPONENTIAL_RETRY_DELAY: Duration = Duration::from_millis(6400);
const STATUS_RETRIES: usize = 2;
const GATEWAY_RETRIES: usize = 7;
const TRANSPORT_RETRIES: usize = 2;
const MAX_IGNORED_RESPONSE_BODY_BYTES: u64 = 64 * 1024;

type Response = ureq::http::Response<ureq::Body>;

#[derive(Clone, Copy)]
pub(crate) enum LookupPurpose {
    Destination,
    UpstreamProbe,
}

#[derive(Clone, Copy)]
enum RequestKind {
    Get(LookupPurpose),
    Head,
    Put,
}

struct RetryState {
    status: Range<usize>,
    gateway: Range<usize>,
    transport: Range<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RetryDecision {
    delay: Option<Duration>,
    retry_after_at: Option<u64>,
}

impl RetryState {
    fn new(kind: RequestKind) -> Self {
        let (status, gateway, transport) = match kind {
            RequestKind::Get(LookupPurpose::Destination) | RequestKind::Head => {
                (STATUS_RETRIES, GATEWAY_RETRIES, TRANSPORT_RETRIES)
            }
            RequestKind::Get(LookupPurpose::UpstreamProbe) => (0, 0, 0),
            RequestKind::Put => (STATUS_RETRIES, STATUS_RETRIES, 0),
        };
        Self {
            status: 0..status,
            gateway: 0..gateway,
            transport: 0..transport,
        }
    }

    fn delay_for(&mut self, result: &Result<Response, PushError>) -> RetryDecision {
        let Ok(response) = result else {
            return RetryDecision {
                delay: self
                    .transport
                    .next()
                    .map(|attempt| retry_delay(attempt, None)),
                retry_after_at: None,
            };
        };

        let Some(class) = retry_class(response.status()) else {
            return RetryDecision {
                delay: None,
                retry_after_at: None,
            };
        };
        let retry_after = response_header(response, "Retry-After")
            .map(|value| retry_after_delay_at(value, SystemTime::now()))
            .unwrap_or(RetryAfter::Invalid);
        let retry_after_at = retry_after.deadline_at();
        let retry_after_minimum = match retry_after {
            RetryAfter::Delay { delay, .. } => Some(delay),
            RetryAfter::BeyondClientWait { .. } => {
                return RetryDecision {
                    delay: None,
                    retry_after_at,
                };
            }
            RetryAfter::Invalid => None,
        };
        let attempt = match class {
            RetryClass::Status => self.status.next(),
            RetryClass::Gateway => self.gateway.next(),
        };
        RetryDecision {
            delay: attempt.map(|attempt| retry_delay(attempt, retry_after_minimum)),
            retry_after_at,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetryClass {
    Status,
    Gateway,
}

fn retry_class(status: StatusCode) -> Option<RetryClass> {
    match status {
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE => Some(RetryClass::Gateway),
        StatusCode::REQUEST_TIMEOUT
        | StatusCode::TOO_MANY_REQUESTS
        | StatusCode::INTERNAL_SERVER_ERROR
        | StatusCode::GATEWAY_TIMEOUT => Some(RetryClass::Status),
        _ => None,
    }
}

fn is_retryable_status(status: StatusCode) -> bool {
    retry_class(status).is_some()
}

#[derive(Debug)]
pub(super) enum GetResponse {
    Found(Vec<u8>),
    Missing,
    UnexpectedStatus(StatusCode),
}

impl RequestKind {
    fn redirect_target(
        self,
        url: &HttpUrl,
        response: &Response,
        redirects: usize,
    ) -> Result<Option<HttpUrl>, PushError> {
        match (self, response.status()) {
            (_, StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT)
            | (
                Self::Get(_) | Self::Head,
                StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER,
            ) => resolve_response_redirect(self, url, response, redirects).map(Some),
            (Self::Get(_) | Self::Head | Self::Put, _) => Ok(None),
        }
    }

    fn method(self) -> ureq::http::Method {
        match self {
            Self::Get(_) => ureq::http::Method::GET,
            Self::Head => ureq::http::Method::HEAD,
            Self::Put => ureq::http::Method::PUT,
        }
    }

    fn restart_after_delay(self, original: &HttpUrl, current: &mut HttpUrl, delay: Duration) {
        match self {
            Self::Get(_) | Self::Head => current.clone_from(original),
            Self::Put => {}
        }
        thread::sleep(delay);
    }

    fn discard_redirect_body(self, url: &HttpUrl, response: Response) -> Result<(), PushError> {
        match self {
            Self::Get(_) | Self::Head => Ok(()),
            Self::Put => finish_upload_response(url, response).map(|_| ()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetryAfter {
    Delay { delay: Duration, deadline_at: u64 },
    BeyondClientWait { deadline_at: u64 },
    Invalid,
}

impl RetryAfter {
    fn deadline_at(self) -> Option<u64> {
        match self {
            Self::Delay { deadline_at, .. } | Self::BeyondClientWait { deadline_at } => {
                Some(deadline_at)
            }
            Self::Invalid => None,
        }
    }
}

#[cfg(test)]
pub(super) fn retry_after_delay(value: &str) -> Option<Duration> {
    match retry_after_delay_at(value, SystemTime::now()) {
        RetryAfter::Delay { delay, .. } => Some(delay),
        RetryAfter::BeyondClientWait { .. } => Some(MAX_RETRY_AFTER_WAIT),
        RetryAfter::Invalid => None,
    }
}

fn retry_after_delay_at(value: &str, now: SystemTime) -> RetryAfter {
    let value = value.trim();
    let delay = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        match value.parse::<u64>() {
            Ok(seconds) => Duration::from_secs(seconds),
            Err(_) => {
                return RetryAfter::BeyondClientWait {
                    deadline_at: u64::MAX,
                };
            }
        }
    } else if let Some(retry_at) = parse_http_date(value, now) {
        retry_at.duration_since(now).unwrap_or_default()
    } else {
        return RetryAfter::Invalid;
    };

    let deadline_at = retry_after_deadline_at(now, delay);
    if delay > MAX_RETRY_AFTER_WAIT {
        RetryAfter::BeyondClientWait { deadline_at }
    } else {
        RetryAfter::Delay { delay, deadline_at }
    }
}

fn retry_after_deadline_at(now: SystemTime, delay: Duration) -> u64 {
    let deadline = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(delay);
    deadline
        .as_secs()
        .saturating_add(u64::from(deadline.subsec_nanos() != 0))
}

fn retry_delay(retry: usize, retry_after: Option<Duration>) -> Duration {
    let retry_index = u32::try_from(retry).unwrap_or(u32::MAX);
    let exponential = crate::retry::exponential_delay(
        retry_index,
        INITIAL_RETRY_DELAY,
        MAX_EXPONENTIAL_RETRY_DELAY,
    );
    match retry_after {
        Some(minimum) => crate::retry::randomized_delay_after(
            minimum,
            minimum
                .saturating_add(RETRY_AFTER_JITTER)
                .min(MAX_RETRY_AFTER_WAIT),
        ),
        None => crate::retry::randomized_delay(exponential),
    }
}

fn parse_http_date(value: &str, now: SystemTime) -> Option<SystemTime> {
    if let Some((weekday, rest)) = value.split_once(", ") {
        parse_weekday(weekday)?;
        let fields = rest.split_whitespace().collect::<Vec<_>>();
        if weekday.len() == 3 {
            let [day, month, year, time, zone] = fields.as_slice() else {
                return None;
            };
            if *zone != "GMT" {
                return None;
            }
            let (hour, minute, second) = parse_http_time(time)?;
            return http_timestamp(
                parse_fixed_year(year)?,
                parse_month(month)?,
                parse_digits(day, 2, 2)?,
                hour,
                minute,
                second,
            );
        }

        let [date, time, zone] = fields.as_slice() else {
            return None;
        };
        if *zone != "GMT" {
            return None;
        }
        let mut date_fields = date.split('-');
        let day = parse_digits(date_fields.next()?, 2, 2)?;
        let month = parse_month(date_fields.next()?)?;
        let short_year = parse_digits(date_fields.next()?, 2, 2)?;
        if date_fields.next().is_some() {
            return None;
        }
        let current_year = year_at(now)?;
        let mut year = current_year / 100 * 100 + short_year;
        if year > current_year.saturating_add(50) {
            year = year.saturating_sub(100);
        }
        let (hour, minute, second) = parse_http_time(time)?;
        return http_timestamp(year, month, day, hour, minute, second);
    }

    let fields = value.split_whitespace().collect::<Vec<_>>();
    let [weekday, month, day, time, year] = fields.as_slice() else {
        return None;
    };
    parse_weekday(weekday)?;
    let (hour, minute, second) = parse_http_time(time)?;
    http_timestamp(
        parse_fixed_year(year)?,
        parse_month(month)?,
        parse_digits(day, 1, 2)?,
        hour,
        minute,
        second,
    )
}

fn parse_weekday(value: &str) -> Option<()> {
    match value {
        "Sun" | "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" => Some(()),
        "Sunday" | "Monday" | "Tuesday" | "Wednesday" | "Thursday" | "Friday" | "Saturday" => {
            Some(())
        }
        _ => None,
    }
}

fn parse_month(value: &str) -> Option<u32> {
    match value {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_digits(value: &str, minimum_width: usize, maximum_width: usize) -> Option<u32> {
    if !(minimum_width..=maximum_width).contains(&value.len())
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

fn parse_fixed_year(value: &str) -> Option<u32> {
    let year = parse_digits(value, 4, 4)?;
    (1601..=9999).contains(&year).then_some(year)
}

fn parse_http_time(value: &str) -> Option<(u32, u32, u32)> {
    let mut fields = value.split(':');
    let hour = parse_digits(fields.next()?, 2, 2)?;
    let minute = parse_digits(fields.next()?, 2, 2)?;
    let second = parse_digits(fields.next()?, 2, 2)?;
    if fields.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some((hour, minute, second))
}

fn http_timestamp(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<SystemTime> {
    if !(1601..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour * 3600 + minute * 60 + second))?;
    let duration = Duration::from_secs(seconds.unsigned_abs());
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(duration)
    } else {
        UNIX_EPOCH.checked_sub(duration)
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - (if month <= 2 { 1 } else { 0 });
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let shifted_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn year_at(time: SystemTime) -> Option<u32> {
    let days = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs() / 86_400).ok()?,
        Err(error) => -i64::try_from(error.duration().as_secs() / 86_400).ok()?,
    };
    let shifted_days = days.checked_add(719_468)?;
    let era = shifted_days.div_euclid(146_097);
    let day_of_era = shifted_days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    u32::try_from(year + (if month <= 2 { 1 } else { 0 })).ok()
}

fn response_header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response.headers().get(name)?.to_str().ok()
}

fn read_bounded_success_body(
    response: Response,
    request_url: &HttpUrl,
    max_body_bytes: u64,
) -> Result<Vec<u8>, PushError> {
    let mut body = response.into_body().into_reader();
    let mut bytes = Vec::new();
    (&mut body)
        .take(max_body_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("reading GET {request_url} response failed: {error}"))?;
    if bytes.len() as u64 > max_body_bytes {
        return Err(format!("GET {request_url} response exceeded {max_body_bytes} bytes").into());
    }
    Ok(bytes)
}

fn finish_upload_response(url: &HttpUrl, response: Response) -> Result<StatusCode, PushError> {
    let status = response.status();
    let body = response.into_body().into_reader();
    io::copy(
        &mut body.take(MAX_IGNORED_RESPONSE_BODY_BYTES),
        &mut io::sink(),
    )
    .map_err(|error| format!("reading PUT {url} response failed: {error}"))?;
    Ok(status)
}

#[cfg(test)]
pub(super) fn request_status(
    agent: &Agent,
    url: &HttpUrl,
    authorization: Option<&str>,
) -> Result<u16, PushError> {
    get_bounded(
        agent,
        url,
        authorization,
        MAX_IGNORED_RESPONSE_BODY_BYTES,
        LookupPurpose::Destination,
    )
    .map(|response| match response {
        GetResponse::Found(_) => StatusCode::OK.as_u16(),
        GetResponse::Missing => StatusCode::NOT_FOUND.as_u16(),
        GetResponse::UnexpectedStatus(status) => status.as_u16(),
    })
}

pub(crate) fn head_or_range_status(
    agent: &Agent,
    url: &HttpUrl,
    authorization: Option<&str>,
) -> Result<StatusCode, PushError> {
    let (request_url, response, retry_after_at) =
        send_with_retries(RequestKind::Head, url, |request_url| {
            crate::http_client::get_retrying_stale_reset(|| {
                configure_request(agent.head(request_url.as_str()), authorization, None).call()
            })
            .map_err(|error| format!("HEAD {request_url} failed: {error}").into())
        })?;
    let status = response.status();
    if is_retryable_status(status)
        && let Some(deadline_at) = retry_after_at
    {
        return Err(PushError::with_retry_after_at(
            format!("HEAD {request_url} returned HTTP {status}"),
            deadline_at,
        ));
    }
    if status != StatusCode::METHOD_NOT_ALLOWED && status != StatusCode::NOT_IMPLEMENTED {
        return Ok(status);
    }
    drop(response);
    let (request_url, response, retry_after_at) = send_with_retries(
        RequestKind::Get(LookupPurpose::Destination),
        url,
        |request_url| {
            crate::http_client::get_retrying_stale_reset(|| {
                configure_request(agent.get(request_url.as_str()), authorization, None)
                    .header("Range", "bytes=0-0")
                    .call()
            })
            .map_err(|error| format!("GET {request_url} (Range) failed: {error}").into())
        },
    )?;
    let status = response.status();
    if is_retryable_status(status)
        && let Some(deadline_at) = retry_after_at
    {
        return Err(PushError::with_retry_after_at(
            format!("GET {request_url} (Range) returned HTTP {status}"),
            deadline_at,
        ));
    }
    Ok(status)
}

pub(crate) fn get_bounded(
    agent: &Agent,
    url: &HttpUrl,
    authorization: Option<&str>,
    max_body_bytes: u64,
    purpose: LookupPurpose,
) -> Result<GetResponse, PushError> {
    let (request_url, response, retry_after_at) =
        send_with_retries(RequestKind::Get(purpose), url, |request_url| {
            crate::http_client::get_retrying_stale_reset(|| {
                configure_request(agent.get(request_url.as_str()), authorization, None).call()
            })
            .map_err(|error| format!("GET {request_url} failed: {error}").into())
        })?;
    let status = response.status();
    if matches!(purpose, LookupPurpose::Destination)
        && is_retryable_status(status)
        && let Some(deadline_at) = retry_after_at
    {
        return Err(PushError::with_retry_after_at(
            format!("GET {request_url} returned HTTP {status}"),
            deadline_at,
        ));
    }
    match status {
        StatusCode::OK => read_bounded_success_body(response, &request_url, max_body_bytes)
            .map(GetResponse::Found),
        StatusCode::NOT_FOUND => Ok(GetResponse::Missing),
        status => Ok(GetResponse::UnexpectedStatus(status)),
    }
}

fn send_with_retries(
    kind: RequestKind,
    original_url: &HttpUrl,
    mut send: impl FnMut(&HttpUrl) -> Result<Response, PushError>,
) -> Result<(HttpUrl, Response, Option<u64>), PushError> {
    let mut request_url = original_url.clone();
    let mut redirects = 0;
    let mut retries = RetryState::new(kind);
    loop {
        let response = send(&request_url);
        let decision = retries.delay_for(&response);
        match decision.delay {
            Some(delay) => {
                drop(response);
                redirects = 0;
                kind.restart_after_delay(original_url, &mut request_url, delay);
            }
            None => {
                let response = response?;
                match kind.redirect_target(&request_url, &response, redirects)? {
                    Some(next_url) => {
                        kind.discard_redirect_body(&request_url, response)?;
                        request_url = next_url;
                        redirects += 1;
                    }
                    None => return Ok((request_url, response, decision.retry_after_at)),
                }
            }
        }
    }
}

fn resolve_response_redirect(
    kind: RequestKind,
    request_url: &HttpUrl,
    response: &Response,
    redirects: usize,
) -> Result<HttpUrl, PushError> {
    let method = kind.method();
    if redirects == MAX_REDIRECTS {
        return Err(format!("{method} {request_url} followed too many redirects").into());
    }
    let location = response_header(response, "Location").ok_or_else(|| {
        format!("{method} {request_url} redirect response had no Location header")
    })?;
    Ok(request_url.resolve_trusted_redirect(location)?)
}

fn configure_request<State>(
    request: RequestBuilder<State>,
    authorization: Option<&str>,
    response_timeout: Option<Duration>,
) -> RequestBuilder<State> {
    let mut config = request
        .config()
        .max_redirects(0)
        .http_status_as_error(false);
    if let Some(timeout) = response_timeout {
        config = config.timeout_recv_response(Some(timeout));
    }
    let request = config.build();
    match authorization {
        Some(authorization) => request.header("Authorization", format!("Basic {authorization}")),
        None => request,
    }
}

#[cfg(test)]
pub(super) fn put<Body: AsSendBody>(
    agent: &Agent,
    url: &HttpUrl,
    content_length: u64,
    content_type: &str,
    authorization: Option<&str>,
    response_timeout: Duration,
    open: impl FnMut() -> Result<Body, PushError>,
) -> Result<StatusCode, PushError> {
    put_with_retry_after(
        agent,
        url,
        content_length,
        content_type,
        authorization,
        response_timeout,
        open,
    )
    .map(|response| response.status)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TransferStatus {
    pub(super) status: StatusCode,
    pub(super) retry_after_at: Option<u64>,
}

pub(super) fn put_with_retry_after<Body: AsSendBody>(
    agent: &Agent,
    url: &HttpUrl,
    content_length: u64,
    content_type: &str,
    authorization: Option<&str>,
    response_timeout: Duration,
    mut open: impl FnMut() -> Result<Body, PushError>,
) -> Result<TransferStatus, PushError> {
    let (url, response, retry_after_at) = send_with_retries(RequestKind::Put, url, |upload_url| {
        let body = open()?;
        configure_request(
            agent.put(upload_url.as_str()),
            authorization,
            Some(response_timeout),
        )
        .header("Content-Type", content_type)
        .header("Content-Length", content_length.to_string())
        .send(body)
        .map_err(|error| PushError::new(format!("PUT {upload_url} failed: {error}")))
    })?;
    let status = finish_upload_response(&url, response).map_err(|error| match retry_after_at {
        Some(deadline_at) => PushError::with_retry_after_at(error.to_string(), deadline_at),
        None => error,
    })?;
    Ok(TransferStatus {
        status,
        retry_after_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESTINATION_GET: RequestKind = RequestKind::Get(LookupPurpose::Destination);

    #[test]
    fn retry_after_accepts_delta_seconds_and_all_http_date_forms() {
        let now = UNIX_EPOCH + Duration::from_secs(1_445_412_470);
        for value in [
            "10",
            "Wed, 21 Oct 2015 07:28:00 GMT",
            "Wednesday, 21-Oct-15 07:28:00 GMT",
            "Wed Oct 21 07:28:00 2015",
        ] {
            assert_eq!(
                retry_after_delay_at(value, now),
                RetryAfter::Delay {
                    delay: Duration::from_secs(10),
                    deadline_at: 1_445_412_480,
                },
                "{value}"
            );
        }
        assert_eq!(
            retry_after_delay_at("Wed, 21 Oct 2015 07:27:49 GMT", now),
            RetryAfter::Delay {
                delay: Duration::ZERO,
                deadline_at: 1_445_412_470,
            }
        );
        assert_eq!(
            retry_after_delay_at("60", now),
            RetryAfter::Delay {
                delay: MAX_RETRY_AFTER_WAIT,
                deadline_at: 1_445_412_530,
            }
        );
        assert_eq!(retry_after_delay_at("not a date", now), RetryAfter::Invalid);
    }

    #[test]
    fn retry_after_rfc850_year_uses_the_fifty_year_interpretation_rule() {
        let now = UNIX_EPOCH + Duration::from_secs(1_798_761_600);
        assert_eq!(
            retry_after_delay_at("Sunday, 06-Nov-94 08:49:37 GMT", now),
            RetryAfter::Delay {
                delay: Duration::ZERO,
                deadline_at: 1_798_761_600,
            }
        );
    }

    #[test]
    fn retry_after_beyond_the_client_wait_budget_stops_the_current_retry_loop() {
        let now = UNIX_EPOCH + Duration::from_secs(1_445_412_470);
        assert_eq!(
            retry_after_delay_at("61", now),
            RetryAfter::BeyondClientWait {
                deadline_at: 1_445_412_531,
            }
        );
        assert_eq!(
            retry_after_delay_at("Wed, 21 Oct 2015 07:29:01 GMT", now),
            RetryAfter::BeyondClientWait {
                deadline_at: 1_445_412_541,
            }
        );

        let mut retries = RetryState::new(DESTINATION_GET);
        let mut response_with_long_wait = response(503, "");
        response_with_long_wait
            .headers_mut()
            .insert("Retry-After", ureq::http::HeaderValue::from_static("61"));
        let decision = retries.delay_for(&Ok(response_with_long_wait));
        assert_eq!(decision.delay, None);
        assert!(decision.retry_after_at.is_some());
        assert_eq!(
            retry_delay(0, Some(MAX_RETRY_AFTER_WAIT)),
            MAX_RETRY_AFTER_WAIT
        );

        let url: HttpUrl = "http://cache.example/start".parse().unwrap();
        let request_started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut requests = 0;
        let (_, result, retry_after_at) = send_with_retries(DESTINATION_GET, &url, |_| {
            requests += 1;
            let mut retryable_response = response(503, "");
            retryable_response
                .headers_mut()
                .insert("Retry-After", ureq::http::HeaderValue::from_static("61"));
            Ok(retryable_response)
        })
        .unwrap();
        assert_eq!(requests, 1);
        assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(retry_after_at.unwrap() >= request_started_at.saturating_add(61));
    }

    #[test]
    fn retry_after_deadlines_saturate_instead_of_wrapping() {
        let now = UNIX_EPOCH + Duration::from_secs(1_445_412_470);
        assert_eq!(
            retry_after_delay_at("18446744073709551616", now),
            RetryAfter::BeyondClientWait {
                deadline_at: u64::MAX,
            }
        );
        assert_eq!(
            retry_after_deadline_at(now, Duration::from_secs(u64::MAX)),
            u64::MAX
        );
    }

    #[test]
    fn optional_upstream_probes_never_retry_service_or_transport_failures() {
        let url: HttpUrl = "http://cache.example/probe".parse().unwrap();
        let kind = RequestKind::Get(LookupPurpose::UpstreamProbe);
        for status in [408, 429, 500, 502, 503, 504] {
            let mut requests = 0;
            let (_, result, _) = send_with_retries(kind, &url, |_| {
                requests += 1;
                Ok(response(status, ""))
            })
            .unwrap();
            assert_eq!(requests, 1);
            assert_eq!(result.status().as_u16(), status);
        }
        let mut requests = 0;
        let error = send_with_retries(kind, &url, |_| {
            requests += 1;
            Err(PushError::new("upstream offline"))
        })
        .unwrap_err();
        assert_eq!(requests, 1);
        assert!(error.contains("upstream offline"));

        let mut retries = RetryState::new(kind);
        let delayed = ureq::http::Response::builder()
            .status(503)
            .header("Retry-After", "60")
            .body(ureq::Body::builder().data(Vec::new()))
            .unwrap();
        assert_eq!(
            retries.delay_for(&Ok(delayed)).delay,
            None,
            "an optional probe must not wait for Retry-After"
        );
    }

    #[test]
    fn put_open_and_transport_failures_are_not_retried() {
        let url: HttpUrl = "http://cache.example/nar".parse().unwrap();
        let mut opens = 0;
        let error = put(
            &Agent::new_with_defaults(),
            &url,
            3,
            "application/x-nix-nar",
            None,
            Duration::from_secs(1),
            || {
                opens += 1;
                Err::<&[u8], _>(PushError::new("local upload source disappeared"))
            },
        )
        .unwrap_err();

        assert_eq!(opens, 1);
        assert!(error.contains("local upload source disappeared"));

        let mut requests = 0;
        let error = send_with_retries(RequestKind::Put, &url, |_| {
            requests += 1;
            Err(PushError::new("response was lost after upload"))
        })
        .unwrap_err();
        assert_eq!(requests, 1);
        assert!(error.contains("response was lost after upload"));
    }

    #[test]
    fn put_response_headers_use_a_separate_total_budget() {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
            thread,
            time::Instant,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(body, b"nar");
            thread::sleep(Duration::from_millis(250));
            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        });

        let agent = crate::http_client::idle_agent(Duration::from_millis(100));
        let started = Instant::now();
        let status = put(
            &agent,
            &format!("http://{address}/nar").parse().unwrap(),
            3,
            "application/x-nix-nar",
            None,
            Duration::from_secs(1),
            || Ok(b"nar".as_slice()),
        )
        .expect("response arriving after idle timeout should succeed");

        server.join().unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert!(started.elapsed() >= Duration::from_millis(200));
    }

    #[test]
    fn put_response_header_budget_expires_without_retrying_the_upload() {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();
            thread::sleep(Duration::from_millis(250));
            let _ = reader.get_mut().write_all(
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            listener.set_nonblocking(true).unwrap();
            match listener.accept() {
                Ok(_) => panic!("an expired full-body PUT must not be retried"),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("retry probe failed: {error}"),
            }
        });

        let agent = crate::http_client::idle_agent(Duration::from_secs(1));
        let opens = std::sync::atomic::AtomicUsize::new(0);
        let error = put(
            &agent,
            &format!("http://{address}/nar").parse().unwrap(),
            3,
            "application/x-nix-nar",
            None,
            Duration::from_millis(100),
            || {
                opens.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(b"nar".as_slice())
            },
        )
        .expect_err("a response beyond the configured response budget should fail");

        server.join().unwrap();
        assert_eq!(opens.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(error.contains("receive response"), "{error}");
    }

    #[test]
    fn exhausted_gateway_retries_do_not_borrow_the_status_budget() {
        for (kind, attempts) in [(DESTINATION_GET, 7), (RequestKind::Put, 2)] {
            let mut retries = RetryState::new(kind);
            for _ in 0..attempts {
                assert!(retries.delay_for(&Ok(response(502, ""))).delay.is_some());
            }
            assert_eq!(
                retries.delay_for(&Ok(response(503, ""))).delay,
                None,
                "502 and 503 share one budget; exhaustion must not fall through to another class"
            );
            assert!(retries.delay_for(&Ok(response(429, ""))).delay.is_some());
        }
    }

    #[test]
    fn retries_only_transient_http_failures() {
        for status in [408, 429, 500, 502, 503, 504] {
            assert!(
                RetryState::new(DESTINATION_GET)
                    .delay_for(&Ok(response(status, "")))
                    .delay
                    .is_some()
            );
        }
        for status in [200, 201, 301, 307, 400, 401, 404, 409, 413, 422] {
            assert!(
                RetryState::new(DESTINATION_GET)
                    .delay_for(&Ok(response(status, "")))
                    .delay
                    .is_none()
            );
        }
    }

    fn response(status: u16, location: &str) -> Response {
        ureq::http::Response::builder()
            .status(status)
            .header("Location", location)
            .header("Retry-After", "0")
            .body(ureq::Body::builder().data(Vec::new()))
            .unwrap()
    }

    #[test]
    fn get_retries_restart_the_lookup_and_put_retries_keep_the_upload_target() {
        let original: HttpUrl = "http://cache.example/start".parse().unwrap();
        for (kind, last_path) in [(DESTINATION_GET, "start"), (RequestKind::Put, "payload")] {
            let mut script = [
                ("start", response(307, "/payload")),
                ("payload", response(503, "")),
                (last_path, response(200, "")),
            ]
            .into_iter();
            let (final_url, final_response, _) = send_with_retries(kind, &original, |url| {
                let (path, response) = script
                    .next()
                    .expect("no additional requests should be made");
                assert_eq!(url.as_str(), format!("http://cache.example/{path}"));
                Ok(response)
            })
            .unwrap();
            assert_eq!(script.count(), 0);
            assert_eq!(
                final_url.as_str(),
                format!("http://cache.example/{last_path}")
            );
            assert_eq!(final_response.status(), StatusCode::OK);
        }
    }

    #[test]
    fn redirect_policy_never_changes_an_upload_into_a_get() {
        let original: HttpUrl = "http://cache.example/start".parse().unwrap();
        for status in [301, 302, 303, 307, 308] {
            for (kind, follows) in [(DESTINATION_GET, true), (RequestKind::Put, status >= 307)] {
                let mut requests = 0;
                let (_, result, _) = send_with_retries(kind, &original, |url| {
                    requests += 1;
                    Ok(match requests {
                        1 => response(status, "/payload"),
                        2 => {
                            assert_eq!(url.as_str(), "http://cache.example/payload");
                            response(200, "")
                        }
                        _ => panic!("unexpected additional redirect"),
                    })
                })
                .unwrap();
                assert_eq!(requests, if follows { 2 } else { 1 });
                assert_eq!(result.status().as_u16(), if follows { 200 } else { status });
            }
        }
    }

    #[test]
    fn both_methods_bound_redirects_and_reject_untrusted_targets_before_sending() {
        let original: HttpUrl = "https://cache.example/start".parse().unwrap();
        for kind in [DESTINATION_GET, RequestKind::Put] {
            let mut requests = 0;
            let error = send_with_retries(kind, &original, |_| {
                requests += 1;
                Ok(response(307, "/cycle"))
            })
            .unwrap_err();
            assert_eq!(requests, MAX_REDIRECTS + 1);
            assert!(error.contains("too many redirects"));

            for target in [
                "https://other.example/secret",
                "http://cache.example/secret",
            ] {
                let mut requests = 0;
                assert!(
                    send_with_retries(kind, &original, |_| {
                        requests += 1;
                        Ok(response(307, target))
                    })
                    .is_err()
                );
                assert_eq!(
                    requests, 1,
                    "credentials must never reach an untrusted target"
                );
            }
        }
    }

    #[test]
    fn persistent_gateway_failure_stops_at_each_methods_own_budget() {
        let url: HttpUrl = "http://cache.example/start".parse().unwrap();
        for (kind, expected_requests) in [(DESTINATION_GET, 8), (RequestKind::Put, 3)] {
            let mut requests = 0;
            let (_, result, _) = send_with_retries(kind, &url, |_| {
                requests += 1;
                Ok(response(502, ""))
            })
            .unwrap();
            assert_eq!(requests, expected_requests);
            assert_eq!(result.status(), StatusCode::BAD_GATEWAY);
        }
    }

    #[test]
    fn upstream_probe_retries_once_when_reused_connection_resets_before_headers() {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            first
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut first);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .unwrap();

            let mut next_request_byte = [0; 1];
            reader.get_mut().read_exact(&mut next_request_byte).unwrap();
            drop(first);

            let (mut second, _) = listener.accept().unwrap();
            second
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut second);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok!")
                .unwrap();
        });

        let agent = crate::http_client::idle_agent(Duration::from_secs(5));
        let warmup: HttpUrl = format!("http://{address}/warmup.narinfo").parse().unwrap();
        let present: HttpUrl = format!("http://{address}/present.narinfo").parse().unwrap();

        std::assert_matches!(
            get_bounded(&agent, &warmup, None, 1024, LookupPurpose::UpstreamProbe,).unwrap(),
            GetResponse::Missing
        );

        let response = get_bounded(&agent, &present, None, 1024, LookupPurpose::UpstreamProbe)
            .expect("a stale pooled keep-alive close should retry once on a fresh connection");
        server.join().unwrap();
        std::assert_matches!(response, GetResponse::Found(body) if body == b"ok!");

        let reset_twice_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let reset_twice_addr = reset_twice_listener.local_addr().unwrap();
        let reset_twice_server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = reset_twice_listener.accept().unwrap();
                let mut byte = [0; 1];
                let _ = stream.read(&mut byte);
                drop(stream);
            }
        });
        let fresh_agent = crate::http_client::idle_agent(Duration::from_secs(5));
        let failing: HttpUrl = format!("http://{reset_twice_addr}/failing.narinfo")
            .parse()
            .unwrap();
        assert!(
            get_bounded(
                &fresh_agent,
                &failing,
                None,
                1024,
                LookupPurpose::UpstreamProbe,
            )
            .is_err()
        );
        reset_twice_server.join().unwrap();
    }
}
