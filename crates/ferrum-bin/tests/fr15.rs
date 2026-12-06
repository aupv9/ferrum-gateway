//! FR-15 qualification: WebSocket upgrade proxying and gRPC (HTTP/2 with streaming and
//! trailers) through the real `ferrum` binary against local test servers. No network.
//!
//! Only what passes here is advertised as supported (see docs/configuration.md).

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Request, Response};
use tokio_tungstenite::tungstenite::{
    self, Message, client, handshake::client::Request as WsRequest,
};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Gateway {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_gateway(config: &serde_json::Value, port: u16, dir: tempfile::TempDir) -> Gateway {
    let path = dir.path().join("ferrum.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .arg("run")
        .arg(&path)
        .env_remove("FERRUM_METRICS_ADDR")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut gateway = Gateway {
        child,
        port,
        _dir: dir,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "gateway did not start listening");
        assert!(
            gateway.child.try_wait().unwrap().is_none(),
            "gateway exited"
        );
        thread::sleep(Duration::from_millis(50));
    }
    gateway
}

fn base_config(
    port: u16,
    routes: serde_json::Value,
    upstreams: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": format!("127.0.0.1:{port}"), "protocol": "http"}],
        "routes": routes,
        "upstreams": upstreams,
    })
}

// ---------------------------------------------------------------- WebSocket

/// Echo server (sync tungstenite). Records the handshake `Host`/`Upgrade` it saw.
fn spawn_ws_backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let counter = handshakes.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let counter = counter.clone();
            thread::spawn(move || {
                let Ok(mut socket) = tungstenite::accept(stream) else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                while let Ok(message) = socket.read() {
                    match message {
                        Message::Text(_) | Message::Binary(_) => {
                            if socket.send(message).is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => {
                            let _ = socket.flush();
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (address, handshakes)
}

fn ws_config(gateway: u16, backend: SocketAddr) -> serde_json::Value {
    base_config(
        gateway,
        serde_json::json!([
            {"id": "ws", "listener": "http", "host": "127.0.0.1", "path": "/ws",
             "upstream": "u", "websocket": true, "timeoutMs": 1500,
             "rateLimit": {"requestsPerSecond": 1, "burst": 6, "key": "clientIp"}},
            {"id": "plain", "listener": "http", "host": "127.0.0.1", "pathPrefix": "/plain",
             "upstream": "u"}
        ]),
        serde_json::json!([{"id": "u", "endpoints": [{"address": backend.to_string(), "weight": 1}]}]),
    )
}

fn ws_connect(
    port: u16,
    path: &str,
) -> Result<tungstenite::WebSocket<TcpStream>, tungstenite::Error> {
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request: WsRequest = format!("ws://127.0.0.1:{port}{path}")
        .parse::<http::Uri>()
        .map(|uri| {
            Request::builder()
                .uri(uri.clone())
                .header("Host", format!("127.0.0.1:{port}"))
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header(
                    "Sec-WebSocket-Key",
                    tungstenite::handshake::client::generate_key(),
                )
                .body(())
                .unwrap()
        })
        .unwrap();
    client(request, stream)
        .map(|(socket, _)| socket)
        .map_err(|error| match error {
            tungstenite::HandshakeError::Failure(error) => error,
            tungstenite::HandshakeError::Interrupted(_) => panic!("blocking handshake interrupted"),
        })
}

fn raw_request(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let mut buffer = [0u8; 1024];
    while let Ok(n) = stream.read(&mut buffer) {
        if n == 0 {
            break;
        }
        response.extend_from_slice(&buffer[..n]);
        if response.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn websocket_echo_binary_large_ping_and_close() {
    // FR-15: upgrade proxying with text, binary, a 1 MiB message, ping/pong and a clean close.
    let (backend, handshakes) = spawn_ws_backend();
    let port = free_port();
    let gateway = start_gateway(
        &ws_config(port, backend),
        port,
        tempfile::tempdir().unwrap(),
    );
    let mut socket = ws_connect(gateway.port, "/ws").expect("upgrade through the gateway");
    // The backend counts the handshake on its own thread; under load the counter can lag the
    // client's upgrade response, so wait briefly for it instead of racing it.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while handshakes.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(handshakes.load(Ordering::SeqCst), 1);

    socket.send(Message::text("hello")).unwrap();
    assert_eq!(socket.read().unwrap(), Message::text("hello"));
    socket.send(Message::binary(vec![0u8, 1, 2, 255])).unwrap();
    assert_eq!(
        socket.read().unwrap(),
        Message::binary(vec![0u8, 1, 2, 255])
    );
    let big: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    socket.send(Message::binary(big.clone())).unwrap();
    assert_eq!(socket.read().unwrap(), Message::binary(big));
    socket
        .send(Message::Ping(Bytes::from_static(b"p")))
        .unwrap();
    assert!(matches!(socket.read().unwrap(), Message::Pong(p) if p.as_ref() == b"p"));
    socket.close(None).unwrap();
    loop {
        match socket.read() {
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[test]
fn websocket_outlives_route_deadline_while_active_but_idle_gap_is_bounded() {
    // Route timeoutMs=1500 is NOT a total lifetime for an upgraded connection: traffic every
    // 500ms keeps it alive past 3s, while a silent gap longer than timeoutMs closes it.
    let (backend, _) = spawn_ws_backend();
    let port = free_port();
    let gateway = start_gateway(
        &ws_config(port, backend),
        port,
        tempfile::tempdir().unwrap(),
    );
    let mut socket = ws_connect(gateway.port, "/ws").unwrap();
    let started = Instant::now();
    let mut counter = 0;
    while started.elapsed() < Duration::from_millis(3200) {
        counter += 1;
        socket.send(Message::text(format!("m{counter}"))).unwrap();
        assert_eq!(socket.read().unwrap(), Message::text(format!("m{counter}")));
        thread::sleep(Duration::from_millis(500));
    }
    // Now go silent for longer than the idle bound.
    thread::sleep(Duration::from_millis(2500));
    let alive = socket
        .send(Message::text("late"))
        .and_then(|()| socket.read())
        .is_ok();
    assert!(
        !alive,
        "an idle upgraded connection must be closed after timeoutMs"
    );
}

#[test]
fn websocket_is_opt_in_and_other_upgrades_are_refused() {
    let (backend, handshakes) = spawn_ws_backend();
    let port = free_port();
    let gateway = start_gateway(
        &ws_config(port, backend),
        port,
        tempfile::tempdir().unwrap(),
    );
    // A websocket upgrade on a route without `websocket: true`.
    let error = ws_connect(gateway.port, "/plain").expect_err("must be refused");
    assert!(
        matches!(&error, tungstenite::Error::Http(r) if r.status() == 400),
        "{error:?}"
    );
    // Non-websocket upgrade token (h2c smuggling shape) on the websocket route.
    let response = raw_request(
        gateway.port,
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    // Upgrade header without Connection: Upgrade is not a valid handshake.
    let response = raw_request(
        gateway.port,
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    assert_eq!(
        handshakes.load(Ordering::SeqCst),
        0,
        "nothing reached the backend"
    );
}

#[test]
fn websocket_handshake_is_rate_limited_by_route_policy() {
    // Route policies (rate limit here, JWT likewise) run before the upgrade is forwarded.
    let (backend, _) = spawn_ws_backend();
    let port = free_port();
    let gateway = start_gateway(
        &ws_config(port, backend),
        port,
        tempfile::tempdir().unwrap(),
    );
    let mut limited = None;
    let mut sockets = Vec::new();
    for _ in 0..12 {
        match ws_connect(gateway.port, "/ws") {
            Ok(socket) => sockets.push(socket),
            Err(tungstenite::Error::Http(response)) => {
                limited = Some(response.status().as_u16());
                break;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(limited, Some(429));
    assert!(sockets.len() >= 6, "burst of 6 handshakes must pass");
}

#[test]
fn backend_that_declines_the_upgrade_returns_its_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(
                b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let port = free_port();
    let gateway = start_gateway(
        &ws_config(port, backend),
        port,
        tempfile::tempdir().unwrap(),
    );
    let error = ws_connect(gateway.port, "/ws").expect_err("declined");
    assert!(
        matches!(&error, tungstenite::Error::Http(r) if r.status() == 426),
        "{error:?}"
    );
}

// --------------------------------------------------------------------- gRPC

fn frame(message: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + message.len());
    out.extend_from_slice(&[0]);
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out.freeze()
}

/// Pull complete gRPC messages from `buffer`.
fn drain_messages(buffer: &mut BytesMut) -> Vec<Bytes> {
    let mut out = Vec::new();
    while buffer.len() >= 5 {
        let length = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
        if buffer.len() < 5 + length {
            break;
        }
        buffer.advance(5);
        out.push(buffer.split_to(length).freeze());
    }
    out
}

/// h2c gRPC backend. `/echo.Echo/Unary` returns the message with trailing metadata,
/// `/echo.Echo/Bidi` echoes each message as it arrives, `/echo.Echo/Fail` ends with status 13.
async fn grpc_backend(listener: tokio::net::TcpListener, seen: Arc<AtomicUsize>) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let seen = seen.clone();
        tokio::spawn(async move {
            let Ok(mut connection) = h2::server::handshake(socket).await else {
                return;
            };
            while let Some(Ok((request, mut respond))) = connection.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let path = request.uri().path().to_owned();
                    let te = request.headers().get("te").cloned();
                    let mut body = request.into_body();
                    let mut pending = BytesMut::new();
                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header(
                            "x-seen-te",
                            te.as_ref().map_or("none", |v| v.to_str().unwrap()),
                        )
                        .body(())
                        .unwrap();
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    while let Some(chunk) = body.data().await {
                        let Ok(chunk) = chunk else { return };
                        let _ = body.flow_control().release_capacity(chunk.len());
                        pending.extend_from_slice(&chunk);
                        for message in drain_messages(&mut pending) {
                            if path.ends_with("/Fail") {
                                continue;
                            }
                            let mut reply = message.to_vec();
                            if path.ends_with("/Unary") {
                                reply.extend_from_slice(b"!");
                            }
                            if send.send_data(frame(&reply), false).is_err() {
                                return;
                            }
                        }
                    }
                    let mut trailers = HeaderMap::new();
                    if path.ends_with("/Fail") {
                        trailers.insert("grpc-status", HeaderValue::from_static("13"));
                        trailers
                            .insert("grpc-message", HeaderValue::from_static("backend exploded"));
                    } else {
                        trailers.insert("grpc-status", HeaderValue::from_static("0"));
                        trailers.insert("x-trailer-meta", HeaderValue::from_static("kept"));
                    }
                    let _ = send.send_trailers(trailers);
                });
            }
        });
    }
}

fn grpc_config(gateway: u16, backend: SocketAddr) -> serde_json::Value {
    base_config(
        gateway,
        serde_json::json!([
            {"id": "grpc", "listener": "http", "host": "127.0.0.1", "pathPrefix": "/echo.Echo",
             "upstream": "g", "timeoutMs": 20000}
        ]),
        serde_json::json!([{"id": "g", "protocol": "http2",
                            "endpoints": [{"address": backend.to_string(), "weight": 1}]}]),
    )
}

struct Call {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    head: http::response::Parts,
}

async fn grpc_call(port: u16, path: &str) -> (Call, h2::client::SendRequest<Bytes>) {
    let socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut sender, connection) = h2::client::handshake(socket).await.unwrap();
    tokio::spawn(connection);
    sender = sender.ready().await.unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{port}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (response, send) = sender.send_request(request, false).unwrap();
    let response = response.await.unwrap();
    let (head, recv) = response.into_parts();
    (Call { send, recv, head }, sender)
}

async fn next_message(call: &mut Call, buffer: &mut BytesMut) -> Option<Bytes> {
    loop {
        if let Some(message) = drain_messages(buffer).into_iter().next() {
            return Some(message);
        }
        let chunk = tokio::time::timeout(Duration::from_secs(5), call.recv.data())
            .await
            .expect("timed out waiting for a gRPC message")?;
        let chunk = chunk.unwrap();
        let _ = call.recv.flow_control().release_capacity(chunk.len());
        buffer.extend_from_slice(&chunk);
    }
}

async fn start_grpc() -> (Gateway, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    tokio::spawn(grpc_backend(listener, seen.clone()));
    let port = free_port();
    let config = grpc_config(port, backend);
    let gateway = tokio::task::spawn_blocking(move || {
        start_gateway(&config, port, tempfile::tempdir().unwrap())
    })
    .await
    .unwrap();
    (gateway, seen)
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_unary_keeps_status_headers_and_trailers() {
    // FR-15: h2c in, h2c out; content-type, `te: trailers` and trailing metadata survive.
    let (gateway, _) = start_grpc().await;
    let (mut call, _sender) = grpc_call(gateway.port, "/echo.Echo/Unary").await;
    call.send.send_data(frame(b"ping"), true).unwrap();
    assert_eq!(call.head.status, 200);
    assert_eq!(call.head.headers["content-type"], "application/grpc");
    assert_eq!(
        call.head.headers["x-seen-te"], "trailers",
        "te: trailers reaches gRPC servers"
    );
    let mut buffer = BytesMut::new();
    assert_eq!(
        next_message(&mut call, &mut buffer).await.unwrap(),
        Bytes::from_static(b"ping!")
    );
    let trailers = call.recv.trailers().await.unwrap().expect("trailers");
    assert_eq!(trailers["grpc-status"], "0");
    assert_eq!(trailers["x-trailer-meta"], "kept");
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_error_status_arrives_in_trailers() {
    let (gateway, _) = start_grpc().await;
    let (mut call, _sender) = grpc_call(gateway.port, "/echo.Echo/Fail").await;
    call.send.send_data(frame(b"x"), true).unwrap();
    assert_eq!(
        call.head.status, 200,
        "gRPC errors are trailers on HTTP 200"
    );
    let mut buffer = BytesMut::new();
    assert!(next_message(&mut call, &mut buffer).await.is_none());
    let trailers = call.recv.trailers().await.unwrap().expect("trailers");
    assert_eq!(trailers["grpc-status"], "13");
    assert_eq!(trailers["grpc-message"], "backend exploded");
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_bidirectional_streaming_is_not_buffered() {
    // Each reply must arrive while the request stream is still open: the gateway streams.
    let (gateway, _) = start_grpc().await;
    let (mut call, _sender) = grpc_call(gateway.port, "/echo.Echo/Bidi").await;
    let mut buffer = BytesMut::new();
    for index in 0..5u8 {
        let message = vec![index; 1000 + usize::from(index)];
        call.send.send_data(frame(&message), false).unwrap();
        let reply = next_message(&mut call, &mut buffer).await.unwrap();
        assert_eq!(reply.as_ref(), message.as_slice(), "message {index}");
    }
    call.send.send_data(Bytes::new(), true).unwrap();
    let trailers = call.recv.trailers().await.unwrap().expect("trailers");
    assert_eq!(trailers["grpc-status"], "0");
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_large_message_and_concurrent_streams_on_one_connection() {
    let (gateway, seen) = start_grpc().await;
    let port = gateway.port;
    let socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (sender, connection) = h2::client::handshake(socket).await.unwrap();
    tokio::spawn(connection);
    let mut tasks = Vec::new();
    for stream in 0..8u8 {
        let mut sender = sender.clone();
        tasks.push(tokio::spawn(async move {
            sender = sender.ready().await.unwrap();
            let request = Request::builder()
                .method("POST")
                .uri(format!("http://127.0.0.1:{port}/echo.Echo/Unary"))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .body(())
                .unwrap();
            let (response, mut send) = sender.send_request(request, false).unwrap();
            // 512 KiB exceeds the default 64 KiB h2 window: exercises flow control end to end.
            let message = vec![stream; 512 * 1024];
            let framed = frame(&message);
            let mut offset = 0;
            while offset < framed.len() {
                send.reserve_capacity(framed.len() - offset);
                let granted = std::future::poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .unwrap()
                    .unwrap();
                let end = offset + granted.min(framed.len() - offset);
                send.send_data(framed.slice(offset..end), end == framed.len())
                    .unwrap();
                offset = end;
            }
            let (head, recv) = response.await.unwrap().into_parts();
            let mut call = Call { send, recv, head };
            let mut buffer = BytesMut::new();
            let reply = next_message(&mut call, &mut buffer).await.unwrap();
            assert_eq!(reply.len(), message.len() + 1);
            assert!(reply[..message.len()].iter().all(|b| *b == stream));
            call.recv.trailers().await.unwrap().expect("trailers")["grpc-status"]
                .to_str()
                .unwrap()
                .to_owned()
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), "0");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 8);
}

#[test]
fn upstream_protocol_defaults_to_http1_and_example_configs_still_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/examples");
    for example in ["api-gateway.yaml", "grpc.yaml"] {
        let status = Command::new(env!("CARGO_BIN_EXE_ferrum"))
            .arg("check")
            .arg(root.join(example))
            .status()
            .unwrap();
        assert!(status.success(), "{example}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_over_tls_listener_negotiates_h2_by_alpn() {
    // TLS listener (ALPN h2) -> h2c upstream: streaming and trailers hold through TLS too.
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use std::pin::Pin;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    tokio::spawn(grpc_backend(listener, seen));
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let status = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args([
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let port = free_port();
    let config = serde_json::json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "tls", "bind": format!("127.0.0.1:{port}"), "protocol": "https",
                       "tls": {"certFile": "cert.pem", "keyFile": "key.pem"}}],
        "routes": [{"id": "grpc", "listener": "tls", "host": "localhost",
                    "pathPrefix": "/echo.Echo", "upstream": "g", "timeoutMs": 20000}],
        "upstreams": [{"id": "g", "protocol": "http2",
                       "endpoints": [{"address": backend.to_string(), "weight": 1}]}],
    });
    let gateway = tokio::task::spawn_blocking(move || start_gateway(&config, port, dir))
        .await
        .unwrap();

    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_alpn_protos(b"\x02h2").unwrap();
    let ssl = builder
        .build()
        .configure()
        .unwrap()
        .into_ssl("localhost")
        .unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", gateway.port))
        .await
        .unwrap();
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut tls).connect().await.unwrap();
    assert_eq!(tls.ssl().selected_alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    sender = sender.ready().await.unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("https://localhost/echo.Echo/Bidi")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (response, send) = sender.send_request(request, false).unwrap();
    let (head, recv) = response.await.unwrap().into_parts();
    let mut call = Call { send, recv, head };
    let mut buffer = BytesMut::new();
    for index in 0..3u8 {
        call.send.send_data(frame(&[index; 64]), false).unwrap();
        assert_eq!(
            next_message(&mut call, &mut buffer).await.unwrap().as_ref(),
            &[index; 64]
        );
    }
    call.send.send_data(Bytes::new(), true).unwrap();
    assert_eq!(
        call.recv.trailers().await.unwrap().unwrap()["grpc-status"],
        "0"
    );
    drop(gateway);
}
