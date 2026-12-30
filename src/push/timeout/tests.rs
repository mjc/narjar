use std::{
    collections::VecDeque,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Instant,
};

use ureq::{
    http::{StatusCode, Uri},
    unversioned::{
        resolver::{ResolvedSocketAddrs, Resolver},
        transport::LazyBuffers,
    },
};

use super::*;

const IDLE: Duration = Duration::from_secs(1);
const NO_DEADLINE: NextTimeout = NextTimeout {
    after: TransportDuration::NotHappening,
    reason: Timeout::Global,
    per_read: None,
    per_write: None,
};

#[test]
fn response_header_deadline_is_not_clamped_to_the_idle_io_timeout() {
    let response = NextTimeout {
        after: Duration::from_secs(600).into(),
        reason: Timeout::RecvResponse,
        per_read: None,
        per_write: None,
    };
    let body = NextTimeout {
        after: Duration::from_secs(600).into(),
        reason: Timeout::RecvBody,
        per_read: None,
        per_write: None,
    };

    assert_eq!(idle_timeout(response, IDLE, Timeout::RecvBody), response);
    assert_eq!(
        idle_timeout(body, IDLE, Timeout::RecvBody),
        NextTimeout {
            after: IDLE.into(),
            reason: Timeout::RecvBody,
            per_read: None,
            per_write: None,
        }
    );
}

#[derive(Debug, PartialEq)]
enum IoCall {
    Send(Vec<u8>, NextTimeout),
    Receive(NextTimeout),
}

#[derive(Debug)]
struct RecordedTransport {
    buffers: LazyBuffers,
    response: &'static [u8],
    calls: Arc<Mutex<Vec<IoCall>>>,
    tls: bool,
    open: bool,
    stall_send: bool,
    send_delay: Duration,
    receive_delay: Duration,
}

impl RecordedTransport {
    fn new(response: &'static [u8], calls: Arc<Mutex<Vec<IoCall>>>) -> Self {
        Self {
            buffers: LazyBuffers::new(1024, 1024),
            response,
            calls,
            tls: true,
            open: false,
            stall_send: false,
            send_delay: Duration::ZERO,
            receive_delay: Duration::ZERO,
        }
    }
}

impl Transport for RecordedTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.calls.lock().unwrap().push(IoCall::Send(
            self.buffers.output()[..amount].to_vec(),
            timeout,
        ));
        thread::sleep(self.send_delay);
        if self.stall_send {
            assert!(!timeout.after.is_not_happening());
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.calls.lock().unwrap().push(IoCall::Receive(timeout));
        thread::sleep(self.receive_delay);
        if self.response.is_empty() {
            assert!(!timeout.after.is_not_happening());
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let input = self.buffers.input_append_buf();
        let count = input.len().min(self.response.len()).min(1);
        input[..count].copy_from_slice(&self.response[..count]);
        self.response = &self.response[count..];
        self.buffers.input_appended(count);
        Ok(true)
    }

    fn is_open(&mut self) -> bool {
        self.open
    }

    fn is_tls(&self) -> bool {
        self.tls
    }
}

#[test]
fn tls_reads_share_one_absolute_response_header_deadline() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut inner = RecordedTransport::new(b"response", Arc::clone(&calls));
    inner.receive_delay = Duration::from_millis(20);
    let mut transport = IdleTransport {
        inner: Box::new(inner),
        timeout: IDLE,
        response_deadline: None,
    };
    let supplied = NextTimeout {
        after: Duration::from_millis(300).into(),
        reason: Timeout::RecvResponse,
        per_read: None,
        per_write: None,
    };

    transport.await_input(supplied).expect("first TLS read");
    transport.await_input(supplied).expect("second TLS read");

    let calls = calls.lock().unwrap();
    let [IoCall::Receive(first), IoCall::Receive(second)] = calls.as_slice() else {
        panic!("expected two reads from one TLS operation, got {calls:?}");
    };
    assert_eq!(first.reason, Timeout::RecvResponse);
    assert_eq!(second.reason, Timeout::RecvResponse);
    assert!(
        second.after < first.after,
        "each TLS socket read must consume the same response deadline: {first:?} then {second:?}"
    );
}

#[test]
fn tls_reads_fail_after_the_response_header_deadline() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut transport = IdleTransport {
        inner: Box::new(RecordedTransport::new(b"response", Arc::clone(&calls))),
        timeout: IDLE,
        response_deadline: Some(
            Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("one second ago is representable"),
        ),
    };
    let supplied = NextTimeout {
        after: Duration::from_millis(20).into(),
        reason: Timeout::RecvResponse,
        per_read: None,
        per_write: None,
    };

    std::assert_matches!(
        transport.await_input(supplied),
        Err(ureq::Error::Timeout(Timeout::RecvResponse))
    );
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn tls_reads_that_finish_after_the_response_header_deadline_return_timeout() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut inner = RecordedTransport::new(b"response", Arc::clone(&calls));
    inner.receive_delay = Duration::from_millis(20);
    let mut transport = IdleTransport {
        inner: Box::new(inner),
        timeout: IDLE,
        response_deadline: None,
    };
    let supplied = NextTimeout {
        after: Duration::from_millis(5).into(),
        reason: Timeout::RecvResponse,
        per_read: None,
        per_write: None,
    };

    std::assert_matches!(
        transport.await_input(supplied),
        Err(ureq::Error::Timeout(Timeout::RecvResponse))
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn tls_writes_that_finish_after_the_response_header_deadline_return_timeout() {
    let mut inner = RecordedTransport::new(b"", Arc::default());
    inner.send_delay = Duration::from_millis(20);
    let mut transport = IdleTransport {
        inner: Box::new(inner),
        timeout: IDLE,
        response_deadline: None,
    };
    let buffer = transport.buffers();
    buffer.output()[..3].copy_from_slice(b"tls");
    let timeout = NextTimeout {
        after: Duration::from_millis(5).into(),
        reason: Timeout::RecvResponse,
        per_read: None,
        per_write: None,
    };

    std::assert_matches!(
        transport.transmit_output(3, timeout),
        Err(ureq::Error::Timeout(Timeout::RecvResponse))
    );
}

#[test]
fn https_put_response_deadline_bounds_fragmented_tls_records() {
    use rustls::{ServerConfig, ServerConnection, pki_types::PrivateKeyDer};

    const IO_TIMEOUT: Duration = Duration::from_secs(2);
    const RESPONSE_TIMEOUT: Duration = Duration::from_millis(200);
    const FRAGMENT_DELAY: Duration = Duration::from_millis(75);

    let certificate = ureq::tls::Certificate::from_pem(include_bytes!(
        "../../../tests/fixtures/tls/localhost-cert.pem"
    ))
    .expect("parse test TLS certificate");
    let private_key = ureq::tls::PrivateKey::from_pem(include_bytes!(
        "../../../tests/fixtures/tls/localhost-key.pem"
    ))
    .expect("parse test TLS private key");
    let server_config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("configure default TLS protocol versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der().to_vec().into()],
        PrivateKeyDer::Pkcs8(private_key.der().to_vec().into()),
    )
    .expect("build test TLS server config");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS deadline listener");
    let address = listener
        .local_addr()
        .expect("inspect TLS deadline listener");
    let server = thread::spawn(move || {
        let socket = accept(&listener);
        socket
            .set_read_timeout(Some(IO_TIMEOUT))
            .expect("set TLS server read timeout");
        socket
            .set_write_timeout(Some(IO_TIMEOUT))
            .expect("set TLS server write timeout");
        socket
            .set_nodelay(true)
            .expect("disable Nagle for TLS record fragments");

        let connection =
            ServerConnection::new(Arc::new(server_config)).expect("create TLS server connection");
        let mut tls = rustls::StreamOwned::new(connection, socket);
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let count = tls.read(&mut buffer).expect("read TLS HTTP request");
            assert_ne!(count, 0, "client closed before completing TLS HTTP request");
            request.extend_from_slice(&buffer[..count]);
            let Some(header_end) = request
                .array_windows::<4>()
                .position(|window| window == b"\r\n\r\n")
            else {
                continue;
            };
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().expect("valid content length"))
                })
                .unwrap_or(0);
            if request.len() >= header_end + 4 + content_length {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&request).starts_with("PUT /upload "));

        tls.conn
            .writer()
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("queue TLS HTTP response");
        let mut ciphertext = Vec::new();
        tls.conn
            .write_tls(&mut ciphertext)
            .expect("encode TLS HTTP response");
        assert!(ciphertext.len() > 5, "response must span a TLS record");
        for fragment in ciphertext.chunks(1).take(10) {
            if tls.sock.write_all(fragment).is_err() {
                break;
            }
            thread::sleep(FRAGMENT_DELAY);
        }
    });

    let tls_config = ureq::tls::TlsConfig::builder()
        .disable_verification(true)
        .build();
    let config = Agent::config_builder()
        .timeout_resolve(Some(IO_TIMEOUT))
        .timeout_connect(Some(IO_TIMEOUT))
        .proxy(None)
        .tls_config(tls_config)
        .build();
    let agent = Agent::with_parts(
        config,
        idle_connector(IO_TIMEOUT),
        DefaultResolver::default(),
    );
    let result = agent
        .put(format!("https://{address}/upload"))
        .config()
        .timeout_recv_response(Some(RESPONSE_TIMEOUT))
        .build()
        .send("nar");
    server.join().expect("TLS response server should exit");

    std::assert_matches!(
        result,
        Err(ureq::Error::Timeout(Timeout::RecvResponse)),
        "a TLS record trickled past the response deadline should time out: {result:?}"
    );
}

#[test]
fn connection_deadlines_do_not_limit_transfer_phases() {
    let agent = idle_agent(IDLE);
    let timeouts = agent.config().timeouts();
    assert_eq!(timeouts.resolve, Some(IDLE));
    assert_eq!(timeouts.connect, Some(IDLE));
    assert_eq!(timeouts.global, None);
    assert_eq!(timeouts.per_call, None);
    assert_eq!(timeouts.send_body, None);
    assert_eq!(timeouts.recv_body, None);
}

#[test]
fn every_io_gets_a_fresh_idle_budget_without_relaxing_stricter_deadlines() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut transport = IdleTransport {
        inner: Box::new(RecordedTransport::new(b"abcdef", calls.clone())),
        timeout: IDLE,
        response_deadline: None,
    };
    let supplied = [
        NO_DEADLINE,
        NextTimeout {
            after: Duration::from_secs(10).into(),
            reason: Timeout::PerCall,
            per_read: None,
            per_write: None,
        },
        NextTimeout {
            after: Duration::from_millis(10).into(),
            reason: Timeout::Global,
            per_read: None,
            per_write: None,
        },
        NextTimeout {
            after: Duration::ZERO.into(),
            reason: Timeout::Connect,
            per_read: None,
            per_write: None,
        },
        NextTimeout {
            after: IDLE.into(),
            reason: Timeout::Await100,
            per_read: None,
            per_write: None,
        },
        NO_DEADLINE,
    ];
    for timeout in supplied {
        transport.buffers().output()[..3].copy_from_slice(b"nar");
        transport.transmit_output(3, timeout).unwrap();
        transport.await_input(timeout).unwrap();
    }
    let calls = calls.lock().unwrap();
    let (pairs, remainder) = calls.as_chunks::<2>();
    assert!(remainder.is_empty());
    for (index, pair) in pairs.iter().enumerate() {
        let (send, receive) = match index {
            0 | 1 | 5 => (
                NextTimeout {
                    after: IDLE.into(),
                    reason: Timeout::SendBody,
                    per_read: None,
                    per_write: None,
                },
                NextTimeout {
                    after: IDLE.into(),
                    reason: Timeout::RecvBody,
                    per_read: None,
                    per_write: None,
                },
            ),
            2..=4 => (supplied[index], supplied[index]),
            _ => unreachable!(),
        };
        assert_eq!(
            pair,
            &[
                IoCall::Send(b"nar".to_vec(), send),
                IoCall::Receive(receive)
            ]
        );
    }
    assert_eq!(transport.buffers().input(), b"abcdef");
}

#[test]
fn transport_keeps_tls_and_pool_liveness_flags() {
    for tls in [false, true] {
        for open in [false, true] {
            let mut inner = RecordedTransport::new(b"", Arc::default());
            inner.tls = tls;
            inner.open = open;
            let mut transport = IdleTransport {
                inner: Box::new(inner),
                timeout: IDLE,
                response_deadline: None,
            };
            assert_eq!(transport.is_tls(), tls);
            assert_eq!(transport.is_open(), open);
        }
    }
}

#[test]
fn stalled_writes_and_reads_propagate_timeout_errors() {
    let mut inner = RecordedTransport::new(b"", Arc::default());
    inner.stall_send = true;
    let mut transport = IdleTransport {
        inner: Box::new(inner),
        timeout: IDLE,
        response_deadline: None,
    };
    std::assert_matches!(
        transport.transmit_output(0, NO_DEADLINE),
        Err(ureq::Error::Timeout(Timeout::SendBody))
    );
    std::assert_matches!(
        transport.await_input(NO_DEADLINE),
        Err(ureq::Error::Timeout(Timeout::RecvBody))
    );
}

#[derive(Debug)]
struct ScriptedConnector {
    responses: Arc<Mutex<VecDeque<&'static [u8]>>>,
    calls: Arc<Mutex<Vec<IoCall>>>,
}

impl Connector for ScriptedConnector {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        _: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        assert_eq!(details.timeout.reason, Timeout::Connect);
        assert!(details.timeout.after <= IDLE.into());
        assert_eq!(details.config.timeouts().resolve, Some(IDLE));
        let response = self.responses.lock().unwrap().pop_front().unwrap();
        Ok(Some(Box::new(RecordedTransport::new(
            response,
            self.calls.clone(),
        ))))
    }
}

#[derive(Debug)]
struct FixedResolver;

impl Resolver for FixedResolver {
    fn resolve(
        &self,
        _: &Uri,
        _: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        assert_eq!(timeout.reason, Timeout::Resolve);
        assert!(timeout.after <= IDLE.into());
        let mut addresses = self.empty();
        addresses.push("127.0.0.1:1".parse().unwrap());
        Ok(addresses)
    }
}

pub(crate) fn assert_redirect_retry_and_new_connections_keep_idle_timeouts(
    put: impl FnOnce(&Agent) -> StatusCode,
) {
    let responses = Arc::new(Mutex::new(VecDeque::from([
        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
    ])));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let agent = Agent::with_parts(
        connection_config(IDLE),
        ScriptedConnector {
            responses: responses.clone(),
            calls: calls.clone(),
        }
        .chain(IdleConnector { timeout: IDLE }),
        FixedResolver,
    );
    let status = put(&agent);
    assert_eq!(status, StatusCode::CREATED);
    assert!(responses.lock().unwrap().is_empty());
    let calls = calls.lock().unwrap();
    assert!(calls.iter().any(|call| matches!(call, IoCall::Send(_, _))));
    assert!(calls.iter().any(|call| matches!(call, IoCall::Receive(_))));
    for call in calls.iter() {
        match call {
            IoCall::Send(_, timeout) => assert_eq!(timeout.after, IDLE.into()),
            IoCall::Receive(timeout) if timeout.reason == Timeout::RecvResponse => {
                assert!(timeout.after <= Duration::from_secs(30).into());
                assert!(timeout.after > IDLE.into());
            }
            IoCall::Receive(timeout) => assert_eq!(timeout.after, IDLE.into()),
        }
    }
}

fn accept(listener: &TcpListener) -> TcpStream {
    let stream = crate::cache::test_support::accept_before_deadline(
        listener,
        Instant::now() + Duration::from_secs(30),
    );
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
}

fn read_headers(reader: &mut impl BufRead) {
    for line in reader.lines() {
        if line.unwrap().is_empty() {
            return;
        }
    }
    panic!("request ended before its headers");
}

struct DelayedSource {
    remaining: usize,
}

impl Read for DelayedSource {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || output.is_empty() {
            return Ok(0);
        }
        // Deliberate source pacing, not synchronization between test threads.
        thread::sleep(IDLE / 2);
        output[0] = b'n';
        self.remaining -= 1;
        Ok(1)
    }
}

#[test]
fn progressing_upload_outlives_the_configured_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/nar", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let mut reader = BufReader::new(accept(&listener));
        read_headers(&mut reader);
        let mut body = [0; 4];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"nnnn");
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let started = Instant::now();
    let response = idle_agent(IDLE)
        .put(&url)
        .config()
        .proxy(None)
        .build()
        .header("Content-Length", "4")
        .send(ureq::SendBody::from_owned_reader(DelayedSource {
            remaining: 4,
        }));
    server.join().unwrap();
    assert_eq!(response.unwrap().status(), StatusCode::CREATED);
    assert!(started.elapsed() > IDLE);
}

#[test]
fn stalled_response_headers_and_body_time_out_on_loopback() {
    for prefix in [
        b"".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n".as_slice(),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/nar", listener.local_addr().unwrap());
        let (release, wait) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut reader = BufReader::new(accept(&listener));
            read_headers(&mut reader);
            reader.get_mut().write_all(prefix).unwrap();
            // Also bounds a broken implementation that forgets the idle timeout.
            let _ = wait.recv_timeout(Duration::from_secs(30));
        });
        let result = idle_agent(IDLE)
            .get(&url)
            .config()
            .proxy(None)
            .build()
            .call()
            .and_then(|mut response| response.body_mut().read_to_vec());
        let _ = release.send(());
        server.join().unwrap();
        std::assert_matches!(result, Err(ureq::Error::Timeout(_)), "{result:?}");
    }
}
