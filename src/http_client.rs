use std::{
    io,
    time::{Duration, Instant},
};

use ureq::{
    Agent, ProxyProtocol, Timeout,
    config::Config,
    unversioned::{
        resolver::DefaultResolver,
        transport::{
            Buffers, ConnectProxyConnector, ConnectionDetails, Connector, NextTimeout,
            RustlsConnector, TcpConnector, Transport, time::Duration as TransportDuration,
        },
    },
};

pub(crate) fn idle_agent(timeout: Duration) -> Agent {
    idle_agent_with(timeout, true)
}

/// Like [`idle_agent`], but a 404 or other HTTP status stays on the response.
pub(crate) fn idle_agent_allowing_status(timeout: Duration) -> Agent {
    idle_agent_with(timeout, false)
}

fn is_stale_connection_reset(error: &ureq::Error) -> bool {
    matches!(
        error,
        ureq::Error::Io(io_error)
            if matches!(
                io_error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::UnexpectedEof
            )
    )
}

/// Issue one idempotent request and retry once if a pooled socket reset cleanly before headers.
pub(crate) fn get_retrying_stale_reset(
    mut call: impl FnMut() -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    match call() {
        Ok(response) => Ok(response),
        Err(error) if is_stale_connection_reset(&error) => call(),
        Err(error) => Err(error),
    }
}

pub(crate) fn idle_agent_with_resolver(
    timeout: Duration,
    resolver: impl ureq::unversioned::resolver::Resolver,
) -> Agent {
    let config = Agent::config_builder()
        .proxy(None)
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .build();
    Agent::with_parts(config, idle_connector(timeout), resolver)
}

fn idle_agent_with(timeout: Duration, http_status_as_error: bool) -> Agent {
    Agent::with_parts(
        agent_config(timeout, http_status_as_error),
        idle_connector(timeout),
        DefaultResolver::default(),
    )
}

fn idle_connector(timeout: Duration) -> impl Connector {
    ().chain(UnsupportedSocksProxyGuard)
        .chain(ConnectProxyConnector::default())
        .chain(TcpConnector::default())
        .chain(IdleConnector { timeout })
        .chain(RustlsConnector::default())
}

#[cfg(test)]
fn connection_config(timeout: Duration) -> Config {
    agent_config(timeout, true)
}

fn agent_config(timeout: Duration, http_status_as_error: bool) -> Config {
    Agent::config_builder()
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .http_status_as_error(http_status_as_error)
        .build()
}

#[derive(Debug)]
struct UnsupportedSocksProxyGuard;

impl<In: Transport> Connector<In> for UnsupportedSocksProxyGuard {
    type Out = In;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if chained.is_none()
            && let Some(proxy) = details.config.proxy()
        {
            match proxy.protocol() {
                ProxyProtocol::Socks4
                | ProxyProtocol::Socks4A
                | ProxyProtocol::Socks5
                | ProxyProtocol::Socks5h
                    if !proxy.is_from_env() =>
                {
                    panic!("Enable the ureq socks-proxy feature to use a configured SOCKS proxy")
                }
                ProxyProtocol::Http | ProxyProtocol::Https => {}
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
        Ok(chained)
    }
}

#[derive(Debug)]
struct IdleConnector {
    timeout: Duration,
}

impl<In: Transport> Connector<In> for IdleConnector {
    type Out = IdleTransport<In>;

    fn connect(
        &self,
        _: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| IdleTransport {
            inner,
            timeout: self.timeout,
            response_deadline: None,
        }))
    }
}

#[derive(Debug)]
struct IdleTransport<In> {
    inner: In,
    timeout: Duration,
    response_deadline: Option<Instant>,
}

impl<In: Transport> Transport for IdleTransport<In> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let timeout = self.response_timeout(timeout)?;
        let result = self.inner.transmit_output(
            amount,
            idle_timeout(timeout, self.timeout, Timeout::SendBody),
        );
        if result.is_ok() && self.response_deadline_expired(timeout.reason) {
            return Err(ureq::Error::Timeout(Timeout::RecvResponse));
        }
        result
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = self.response_timeout(timeout)?;
        let result = self
            .inner
            .await_input(idle_timeout(timeout, self.timeout, Timeout::RecvBody));
        if result.is_ok() && self.response_deadline_expired(timeout.reason) {
            return Err(ureq::Error::Timeout(Timeout::RecvResponse));
        }
        result
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

impl<In> IdleTransport<In> {
    fn response_deadline_expired(&self, reason: Timeout) -> bool {
        reason == Timeout::RecvResponse
            && self
                .response_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn response_timeout(&mut self, supplied: NextTimeout) -> Result<NextTimeout, ureq::Error> {
        if supplied.reason != Timeout::RecvResponse {
            self.response_deadline = None;
            return Ok(supplied);
        }

        let TransportDuration::Exact(after) = supplied.after else {
            return Ok(supplied);
        };
        let deadline = match self.response_deadline {
            Some(deadline) => deadline,
            None => {
                let Some(deadline) = Instant::now().checked_add(after) else {
                    return Err(ureq::Error::Timeout(Timeout::RecvResponse));
                };
                self.response_deadline = Some(deadline);
                deadline
            }
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ureq::Error::Timeout(Timeout::RecvResponse));
        }

        Ok(NextTimeout {
            after: remaining.min(after).into(),
            reason: Timeout::RecvResponse,
            per_read: supplied.per_read,
            per_write: supplied.per_write,
        })
    }
}

fn idle_timeout(supplied: NextTimeout, idle: Duration, reason: Timeout) -> NextTimeout {
    match supplied.after {
        TransportDuration::Exact(_) if supplied.reason == Timeout::RecvResponse => supplied,
        TransportDuration::Exact(after) if after <= idle => supplied,
        TransportDuration::Exact(_) | TransportDuration::NotHappening => NextTimeout {
            after: idle.into(),
            reason,
            per_read: supplied.per_read,
            per_write: supplied.per_write,
        },
    }
}

#[cfg(test)]
#[path = "push/timeout/tests.rs"]
pub(crate) mod tests;
