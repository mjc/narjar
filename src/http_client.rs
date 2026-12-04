use std::time::{Duration, Instant};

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
    idle_agent_with(timeout, true)
}

/// Like [`idle_agent`], but a 404 or other HTTP status stays on the response.
pub(crate) fn idle_agent_allowing_status(timeout: Duration) -> Agent {
    idle_agent_with(timeout, false)
}

fn idle_agent_with(timeout: Duration, http_status_as_error: bool) -> Agent {
    Agent::with_parts(
        agent_config(timeout, http_status_as_error),
        DefaultConnector::default().chain(IdleConnector { timeout }),
        DefaultResolver::default(),
    )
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
struct IdleConnector {
    timeout: Duration,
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
            response_deadline: None,
        }))
    }
}

#[derive(Debug)]
struct IdleTransport {
    inner: Box<dyn Transport>,
    timeout: Duration,
    response_deadline: Option<Instant>,
}

impl Transport for IdleTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        if timeout.reason != Timeout::RecvResponse {
            self.response_deadline = None;
        }
        self.inner.transmit_output(
            amount,
            idle_timeout(timeout, self.timeout, Timeout::SendBody),
        )
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = self.response_timeout(timeout)?;
        let result = self
            .inner
            .await_input(idle_timeout(timeout, self.timeout, Timeout::RecvBody));
        if timeout.reason == Timeout::RecvResponse
            && self
                .response_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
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

impl IdleTransport {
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
        },
    }
}

#[cfg(test)]
#[path = "push/timeout/tests.rs"]
pub(crate) mod tests;
