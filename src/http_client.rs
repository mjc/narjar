use std::time::Duration;

use ureq::{
    Agent, Timeout,
    config::Config,
    unversioned::{
        resolver::DefaultResolver,
        transport::{
            Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
            time::Duration as TransportDuration,
        },
    },
};

pub(crate) fn idle_agent(timeout: Duration) -> Agent {
    idle_agent_with(timeout, true, None)
}

pub(crate) fn idle_agent_with_response_timeout(
    timeout: Duration,
    response_timeout: Duration,
) -> Agent {
    idle_agent_with(timeout, true, Some(response_timeout))
}

/// Like [`idle_agent`], but a 404 or other HTTP status stays on the response.
pub(crate) fn idle_agent_allowing_status(timeout: Duration) -> Agent {
    idle_agent_with(timeout, false, None)
}

fn idle_agent_with(
    timeout: Duration,
    http_status_as_error: bool,
    response_timeout: Option<Duration>,
) -> Agent {
    Agent::with_parts(
        agent_config(timeout, http_status_as_error, response_timeout),
        DefaultConnector::default().chain(IdleConnector {
            timeout,
            response_timeout,
        }),
        DefaultResolver::default(),
    )
}

#[cfg(test)]
fn connection_config(timeout: Duration) -> Config {
    agent_config(timeout, true, None)
}

fn agent_config(
    timeout: Duration,
    http_status_as_error: bool,
    response_timeout: Option<Duration>,
) -> Config {
    let mut config = Agent::config_builder()
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .http_status_as_error(http_status_as_error);
    if let Some(response_timeout) = response_timeout {
        config = config.timeout_recv_response(Some(response_timeout));
    }
    config.build()
}

#[derive(Debug)]
struct IdleConnector {
    timeout: Duration,
    response_timeout: Option<Duration>,
}

impl Connector<Box<dyn Transport>> for IdleConnector {
    type Out = IdleTransport;

    fn connect(
        &self,
        _: &ConnectionDetails<'_>,
        chained: Option<Box<dyn Transport>>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| IdleTransport {
            inner,
            timeout: self.timeout,
            response_timeout: self.response_timeout,
        }))
    }
}

#[derive(Debug)]
struct IdleTransport {
    inner: Box<dyn Transport>,
    timeout: Duration,
    response_timeout: Option<Duration>,
}

impl Transport for IdleTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.inner.transmit_output(
            amount,
            idle_timeout(
                timeout,
                self.timeout,
                Timeout::SendBody,
                self.response_timeout,
            ),
        )
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.inner.await_input(idle_timeout(
            timeout,
            self.timeout,
            Timeout::RecvBody,
            self.response_timeout,
        ))
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

fn idle_timeout(
    supplied: NextTimeout,
    idle: Duration,
    reason: Timeout,
    response_timeout: Option<Duration>,
) -> NextTimeout {
    match supplied.after {
        TransportDuration::Exact(_)
            if response_timeout.is_some() && supplied.reason == Timeout::RecvResponse =>
        {
            supplied
        }
        TransportDuration::Exact(after) if after <= idle => supplied,
        TransportDuration::Exact(_) | TransportDuration::NotHappening => NextTimeout {
            after: idle.into(),
            reason,
        },
    }
}

#[cfg(test)]
#[path = "push/timeout/tests.rs"]
pub(crate) mod tests;
