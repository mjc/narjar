use std::{marker::PhantomData, time::Duration};

use ureq::{
    Agent, Timeout,
    config::Config,
    unversioned::{
        resolver::DefaultResolver,
        transport::{
            Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, RustlsConnector,
            TcpConnector, Transport, time::Duration as TransportDuration,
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

pub(crate) fn idle_agent_with_resolver(
    timeout: Duration,
    resolver: impl ureq::unversioned::resolver::Resolver,
) -> Agent {
    let connector = BoxingConnector(
        ().chain(TcpConnector::default())
            .chain(GenericIdleConnector::new(timeout))
            .chain(RustlsConnector::default()),
    );
    let config = Agent::config_builder()
        .proxy(None)
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .build();
    Agent::with_parts(config, connector, resolver)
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
        }))
    }
}

#[derive(Debug)]
struct GenericIdleConnector<In> {
    timeout: Duration,
    input: PhantomData<fn(In)>,
}

impl<In> GenericIdleConnector<In> {
    fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            input: PhantomData,
        }
    }
}

impl<In: Transport> Connector<In> for GenericIdleConnector<In> {
    type Out = GenericIdleTransport<In>;

    fn connect(
        &self,
        _: &ConnectionDetails<'_>,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| GenericIdleTransport {
            inner,
            timeout: self.timeout,
        }))
    }
}

#[derive(Debug)]
struct GenericIdleTransport<In> {
    inner: In,
    timeout: Duration,
}

impl<In: Transport> Transport for GenericIdleTransport<In> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.inner.transmit_output(
            amount,
            idle_timeout(timeout, self.timeout, Timeout::SendBody),
        )
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.inner
            .await_input(idle_timeout(timeout, self.timeout, Timeout::RecvBody))
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

#[derive(Debug)]
struct BoxingConnector<C>(C);

impl<C> Connector<()> for BoxingConnector<C>
where
    C: Connector<(), Out: Transport>,
{
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        self.0
            .connect(details, chained)
            .map(|transport| transport.map(|transport| Box::new(transport) as Box<dyn Transport>))
    }
}

#[derive(Debug)]
struct IdleTransport {
    inner: Box<dyn Transport>,
    timeout: Duration,
}

impl Transport for IdleTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.inner.transmit_output(
            amount,
            idle_timeout(timeout, self.timeout, Timeout::SendBody),
        )
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.inner
            .await_input(idle_timeout(timeout, self.timeout, Timeout::RecvBody))
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

fn idle_timeout(supplied: NextTimeout, idle: Duration, reason: Timeout) -> NextTimeout {
    match supplied.after {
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
