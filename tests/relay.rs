//! Integration tests for ws-relay.
//!
//! Test 1 (allowed): echo server ← relay ← WS client. Send b"ping", get b"ping".
//! Test 2 (blocked): non-allowlisted target → WS is closed, TCP is never dialed.
//! Test 3–5: Origin allowlist — disallowed rejected at handshake; allowed OK; empty = allow all.
//! Test 6: Wrong token → WS close 4401, sentinel TCP never dialed.
//! Test 7: Correct token → echo round-trip (4-field CONNECT form).
//! Test 8: Per-IP rate limit — 3rd rapid connection from same peer → WS close 4429, no dial.
//! (Existing test 1 covers token=None → 3-field CONNECT back-compat.)

use futures_util::{SinkExt, StreamExt};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{connect_async, tungstenite::Message};

// Pull in the library functions we need to test.
use ws_relay::{parse_allowlist, run, CommunityEdition, InspectConfig, RelayConfig, RelayEdition};

// ---------------------------------------------------------------------------
// Helper: tiny TCP echo server (returns its bound port)
// ---------------------------------------------------------------------------
async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        // Accept one connection and echo all bytes back.
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.unwrap();
        }
    });
    port
}

// ---------------------------------------------------------------------------
// Helper: build a RelayConfig with only the allowlist set
// ---------------------------------------------------------------------------
fn make_config(allow: HashSet<(String, u16)>) -> Arc<RelayConfig> {
    Arc::new(RelayConfig {
        allow,
        origins: vec![],
        token: None,
        max_conns_per_ip: 1000,
        max_total_conns: 10000,
        trust_proxy: false,
    })
}

// ---------------------------------------------------------------------------
// Helper: start the relay in-process, returns the relay's WS port
// ---------------------------------------------------------------------------
async fn spawn_relay(allow: HashSet<(String, u16)>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = make_config(allow);
    let edition: Arc<dyn RelayEdition> = Arc::new(CommunityEdition::new((*config).clone()));
    tokio::spawn(async move {
        run(listener, edition).await;
    });
    port
}

// ---------------------------------------------------------------------------
// Test 1: allowed target → echo round-trip
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_allowed_echo_round_trip() {
    let echo_port = spawn_echo_server().await;

    let mut allow = HashSet::new();
    allow.insert(("127.0.0.1".to_string(), echo_port));

    let relay_port = spawn_relay(allow).await;

    // Give the relay a moment to start listening.
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let url = format!("ws://127.0.0.1:{relay_port}");
    let (mut ws, _) = connect_async(&url).await.expect("WS connect failed");

    // Send CONNECT command.
    ws.send(Message::Text(format!("CONNECT 127.0.0.1 {echo_port}")))
        .await
        .unwrap();

    // Send a binary payload.
    ws.send(Message::Binary(b"ping".as_slice().into()))
        .await
        .unwrap();

    // Expect the echo back.
    let reply = ws.next().await.expect("no reply").expect("WS error");
    match reply {
        Message::Binary(data) => assert_eq!(data.as_slice(), b"ping"),
        other => panic!("expected Binary, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Test 2: disallowed target → WS closed, TCP never dialed
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_disallowed_closes_ws_without_dialing() {
    // A listener that records connection attempts. We do NOT want it to be hit.
    let sentinel = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sentinel_port = sentinel.local_addr().unwrap().port();

    // Track connections to sentinel.
    let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        // If anyone connects, fire the channel.
        let _ = sentinel.accept().await;
        let _ = hit_tx.send(()).await;
    });

    // The allowlist does NOT include sentinel_port.
    let allow: HashSet<(String, u16)> = HashSet::new(); // empty → everything blocked

    let relay_port = spawn_relay(allow).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let url = format!("ws://127.0.0.1:{relay_port}");
    let (mut ws, _) = connect_async(&url).await.expect("WS connect");

    ws.send(Message::Text(format!("CONNECT 127.0.0.1 {sentinel_port}")))
        .await
        .unwrap();

    // The relay must close the WS.  Consume frames until Close or error.
    let mut closed = false;
    while let Some(msg) = ws.next().await {
        match msg {
            Ok(Message::Close(_)) => {
                closed = true;
                break;
            }
            Err(_) => {
                closed = true;
                break;
            }
            _ => {}
        }
    }
    assert!(closed, "relay did not close the WS for a disallowed target");

    // Give the relay a moment to (not) dial.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // The sentinel must NOT have received any connection.
    assert!(
        hit_rx.try_recv().is_err(),
        "relay dialed the disallowed target!"
    );
}

// ---------------------------------------------------------------------------
// Unit test: parse_allowlist
// ---------------------------------------------------------------------------
#[test]
fn test_parse_allowlist_default() {
    let set = parse_allowlist("imap.ukr.net:993,127.0.0.1:9993");
    assert!(set.contains(&("imap.ukr.net".to_string(), 993)));
    assert!(set.contains(&("127.0.0.1".to_string(), 9993)));
    assert_eq!(set.len(), 2);
}

// ---------------------------------------------------------------------------
// Helper: start a relay with a full config (incl. origins)
// ---------------------------------------------------------------------------
async fn spawn_relay_with_config(config: Arc<RelayConfig>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let edition: Arc<dyn RelayEdition> = Arc::new(CommunityEdition::new((*config).clone()));
    tokio::spawn(async move {
        run(listener, edition).await;
    });
    port
}

// ---------------------------------------------------------------------------
// Helper: connect to a relay port with an explicit Origin header.
// Returns Ok(...) on successful handshake, Err on rejection.
// ---------------------------------------------------------------------------
async fn connect_with_origin(
    relay_port: u16,
    origin: &str,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        tokio_tungstenite::tungstenite::http::Response<Option<Vec<u8>>>,
    ),
    tokio_tungstenite::tungstenite::Error,
> {
    let url = format!("ws://127.0.0.1:{relay_port}");
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        "origin",
        tokio_tungstenite::tungstenite::http::header::HeaderValue::from_str(origin).unwrap(),
    );
    connect_async(request).await
}

// ---------------------------------------------------------------------------
// Test 3: disallowed Origin → handshake rejected (connect returns Err)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_origin_disallowed_rejected_at_handshake() {
    let config = Arc::new(RelayConfig {
        allow: HashSet::new(),
        origins: vec!["http://good.example".to_string()],
        token: None,
        max_conns_per_ip: 1000,
        max_total_conns: 10000,
        trust_proxy: false,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let result = connect_with_origin(relay_port, "http://evil.example").await;
    assert!(
        result.is_err(),
        "expected handshake rejection for disallowed Origin, got Ok"
    );
}

// ---------------------------------------------------------------------------
// Test 4: allowed Origin → handshake succeeds
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_origin_allowed_connects() {
    let config = Arc::new(RelayConfig {
        allow: HashSet::new(),
        origins: vec!["http://good.example".to_string()],
        token: None,
        max_conns_per_ip: 1000,
        max_total_conns: 10000,
        trust_proxy: false,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let result = connect_with_origin(relay_port, "http://good.example").await;
    assert!(
        result.is_ok(),
        "expected handshake success for allowed Origin, got Err: {:?}",
        result.err()
    );
}

// ---------------------------------------------------------------------------
// Test 5: empty origins list → any Origin is allowed (dev-friendly default)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_origin_empty_allows_any() {
    let config = Arc::new(RelayConfig {
        allow: HashSet::new(),
        origins: vec![], // empty → pass all
        token: None,
        max_conns_per_ip: 1000,
        max_total_conns: 10000,
        trust_proxy: false,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let result = connect_with_origin(relay_port, "http://random.origin.example").await;
    assert!(
        result.is_ok(),
        "expected handshake success with empty origins list, got Err: {:?}",
        result.err()
    );
}

// ---------------------------------------------------------------------------
// Test 6: wrong token → WS closed (4401), sentinel TCP never dialed
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_token_wrong_closes_without_dialing() {
    // A sentinel TCP listener the relay must never dial.
    let sentinel = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sentinel_port = sentinel.local_addr().unwrap().port();

    let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        let _ = sentinel.accept().await;
        let _ = hit_tx.send(()).await;
    });

    // Sentinel IS in the allowlist — only the wrong token must stop the dial.
    let mut allow = HashSet::new();
    allow.insert(("127.0.0.1".to_string(), sentinel_port));
    let config = Arc::new(RelayConfig {
        allow,
        origins: vec![],
        token: Some("s3cret".to_string()),
        max_conns_per_ip: 1000,
        max_total_conns: 10000,
        trust_proxy: false,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let url = format!("ws://127.0.0.1:{relay_port}");
    let (mut ws, _) = connect_async(&url).await.expect("WS connect");

    // Send 4-field CONNECT with the WRONG token.
    ws.send(Message::Text(format!(
        "CONNECT wrong 127.0.0.1 {sentinel_port}"
    )))
    .await
    .unwrap();

    // Expect the relay to close the WS.
    let mut got_close = false;
    let mut close_code: Option<u16> = None;
    while let Some(msg) = ws.next().await {
        match msg {
            Ok(Message::Close(Some(frame))) => {
                close_code = Some(u16::from(frame.code));
                got_close = true;
                break;
            }
            Ok(Message::Close(None)) | Err(_) => {
                got_close = true;
                break;
            }
            _ => {}
        }
    }
    assert!(got_close, "relay did not close the WS for a wrong token");
    assert_eq!(
        close_code,
        Some(4401),
        "expected close code 4401, got {close_code:?}"
    );

    // Give the relay a moment to (not) dial.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // The sentinel must NOT have received any connection.
    assert!(
        hit_rx.try_recv().is_err(),
        "relay dialed the sentinel despite a wrong token!"
    );
}

// ---------------------------------------------------------------------------
// Test 8: per-IP rate limit — 3rd connection from same IP → close 4429, no dial
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_rate_limit_per_ip_close_without_dialing() {
    // A sentinel TCP server that the relay must NEVER dial for the rate-limited connection.
    let sentinel = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sentinel_port = sentinel.local_addr().unwrap().port();
    let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        let _ = sentinel.accept().await;
        let _ = hit_tx.send(()).await;
    });

    // Relay with a tight per-IP limit of 2; sentinel IS in the allowlist.
    let mut allow = HashSet::new();
    allow.insert(("127.0.0.1".to_string(), sentinel_port));
    let config = Arc::new(RelayConfig {
        allow,
        origins: vec![],
        token: None,
        max_conns_per_ip: 2,
        max_total_conns: 10000,
        trust_proxy: false,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let url = format!("ws://127.0.0.1:{relay_port}");

    // Connection 1 — consumes rate-limit slot 1/2.
    let (_ws1, _) = connect_async(&url).await.expect("ws1 connect failed");
    // Give the relay handler enough time to register the rate-limit check
    // before we make the next connection.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Connection 2 — consumes rate-limit slot 2/2.
    let (_ws2, _) = connect_async(&url).await.expect("ws2 connect failed");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Connection 3 — should be denied (3 > 2) with WS close code 4429.
    // The WS handshake itself still succeeds; the relay sends close after.
    let (mut ws3, _) = connect_async(&url).await.expect("ws3 WS handshake failed");

    let mut got_close = false;
    let mut close_code: Option<u16> = None;
    while let Some(msg) = ws3.next().await {
        match msg {
            Ok(Message::Close(Some(frame))) => {
                close_code = Some(u16::from(frame.code));
                got_close = true;
                break;
            }
            Ok(Message::Close(None)) | Err(_) => {
                got_close = true;
                break;
            }
            _ => {}
        }
    }
    assert!(
        got_close,
        "relay did not close the 3rd (rate-limited) connection"
    );
    assert_eq!(
        close_code,
        Some(4429),
        "expected close code 4429, got {close_code:?}"
    );

    // Give the relay time to (not) dial the sentinel.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Sentinel must NOT have been dialed — rate limit fires before the CONNECT
    // frame is read or the dial is attempted.
    assert!(
        hit_rx.try_recv().is_err(),
        "relay dialed the sentinel for the rate-limited connection!"
    );
}

// ---------------------------------------------------------------------------
// Test 7: correct token → echo round-trip (4-field CONNECT form)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn test_token_correct_echo_round_trip() {
    let echo_port = spawn_echo_server().await;

    let mut allow = HashSet::new();
    allow.insert(("127.0.0.1".to_string(), echo_port));
    let config = Arc::new(RelayConfig {
        allow,
        origins: vec![],
        token: Some("s3cret".to_string()),
        max_conns_per_ip: 1000,
        max_total_conns: 10000,
        trust_proxy: false,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let url = format!("ws://127.0.0.1:{relay_port}");
    let (mut ws, _) = connect_async(&url).await.expect("WS connect");

    // Send 4-field CONNECT with the CORRECT token.
    ws.send(Message::Text(format!(
        "CONNECT s3cret 127.0.0.1 {echo_port}"
    )))
    .await
    .unwrap();

    // Send a binary payload and expect it echoed back.
    ws.send(Message::Binary(b"ping".as_slice().into()))
        .await
        .unwrap();

    let reply = ws.next().await.expect("no reply").expect("WS error");
    match reply {
        Message::Binary(data) => assert_eq!(data.as_slice(), b"ping"),
        other => panic!("expected Binary, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Trust-proxy (X-Forwarded-For) rate-limit tests
//
// The relay keys the per-IP rate limiter on the derived client IP. Behind a
// trusted proxy the TCP peer is always the proxy, so with trust_proxy=true the
// key must come from the leftmost X-Forwarded-For entry; with trust_proxy=false
// the XFF header is ignored and the key is the TCP peer.
//
// We probe purely via close codes with an empty allowlist:
//   * a connection that PASSES the rate limiter reads our CONNECT frame and,
//     finding the target not allowlisted, closes with 4403.
//   * a RATE-LIMITED connection closes with 4429 before the frame is read.
// So 4403 == "distinct bucket / under limit", 4429 == "shared/exhausted bucket".
// ---------------------------------------------------------------------------

/// Connect with an explicit `X-Forwarded-For` header.
async fn connect_with_xff(
    relay_port: u16,
    xff: &str,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        tokio_tungstenite::tungstenite::http::Response<Option<Vec<u8>>>,
    ),
    tokio_tungstenite::tungstenite::Error,
> {
    let url = format!("ws://127.0.0.1:{relay_port}");
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        "x-forwarded-for",
        tokio_tungstenite::tungstenite::http::header::HeaderValue::from_str(xff).unwrap(),
    );
    connect_async(request).await
}

/// Drain frames until a Close and return its code (None if closed without one).
async fn read_close_code<S>(ws: &mut S) -> Option<u16>
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    while let Some(msg) = ws.next().await {
        match msg {
            Ok(Message::Close(Some(frame))) => return Some(u16::from(frame.code)),
            Ok(Message::Close(None)) | Err(_) => return None,
            _ => {}
        }
    }
    None
}

/// Open a WS carrying `xff`, send a CONNECT to a bogus (non-allowlisted) target,
/// and return the relay's close code: 4403 if it passed the rate limiter,
/// 4429 if it was rate-limited before the frame was read.
async fn xff_probe_close_code(relay_port: u16, xff: &str) -> Option<u16> {
    let (mut ws, _) = connect_with_xff(relay_port, xff)
        .await
        .expect("WS handshake");
    // Non-allowlisted target: a request that passes the rate limiter is closed
    // with 4403; a rate-limited one never reads this frame (closed 4429 first).
    let _ = ws
        .send(Message::Text("CONNECT 127.0.0.1 65000".to_string()))
        .await;
    read_close_code(&mut ws).await
}

// Test 9: trust_proxy=true → distinct XFF IPs get independent buckets.
#[tokio::test]
async fn test_trust_proxy_distinct_xff_independent_buckets() {
    let config = Arc::new(RelayConfig {
        allow: HashSet::new(), // empty → passing-RL requests close 4403
        origins: vec![],
        token: None,
        max_conns_per_ip: 1, // one connection per client IP per window
        max_total_conns: 10000,
        trust_proxy: true,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    // IP A: first (and only) request for its bucket → passes RL → 4403.
    let a1 = xff_probe_close_code(relay_port, "1.1.1.1").await;
    assert_eq!(a1, Some(4403), "A1 should pass the rate limit, got {a1:?}");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // IP B: independent bucket → also passes RL → 4403 (would be 4429 if shared,
    // since the TCP peer is identical for both — proving XFF keys the limiter).
    let b1 = xff_probe_close_code(relay_port, "2.2.2.2").await;
    assert_eq!(
        b1,
        Some(4403),
        "B1 should have an independent bucket, got {b1:?}"
    );
}

// Test 10: trust_proxy=true → a single XFF IP is rate-limited after N.
#[tokio::test]
async fn test_trust_proxy_same_xff_rate_limited_after_n() {
    let config = Arc::new(RelayConfig {
        allow: HashSet::new(),
        origins: vec![],
        token: None,
        max_conns_per_ip: 2, // allow 2, deny the 3rd
        max_total_conns: 10000,
        trust_proxy: true,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let c1 = xff_probe_close_code(relay_port, "3.3.3.3").await;
    assert_eq!(c1, Some(4403), "1st should pass, got {c1:?}");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let c2 = xff_probe_close_code(relay_port, "3.3.3.3").await;
    assert_eq!(c2, Some(4403), "2nd (== max) should pass, got {c2:?}");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let c3 = xff_probe_close_code(relay_port, "3.3.3.3").await;
    assert_eq!(
        c3,
        Some(4429),
        "3rd (> max) should be rate-limited, got {c3:?}"
    );
}

// Test 11: trust_proxy=false → XFF ignored, limiter keys on the TCP peer.
#[tokio::test]
async fn test_trust_proxy_false_ignores_xff_keys_on_peer() {
    let config = Arc::new(RelayConfig {
        allow: HashSet::new(),
        origins: vec![],
        token: None,
        max_conns_per_ip: 1, // one connection per PEER per window
        max_total_conns: 10000,
        trust_proxy: false,
    });
    let relay_port = spawn_relay_with_config(config).await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    // First request from the (single) 127.0.0.1 peer passes → 4403.
    let p1 = xff_probe_close_code(relay_port, "9.9.9.9").await;
    assert_eq!(p1, Some(4403), "1st peer request should pass, got {p1:?}");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Second request carries a DIFFERENT XFF IP but the same peer. Since XFF is
    // ignored (trust_proxy=false), it is still the same bucket → rate-limited.
    let p2 = xff_probe_close_code(relay_port, "8.8.8.8").await;
    assert_eq!(
        p2,
        Some(4429),
        "2nd request (different XFF, same peer) should be rate-limited, got {p2:?}"
    );
}

// ---------------------------------------------------------------------------
// Opening-handshake inspection (opt-in TLS detection)
// ---------------------------------------------------------------------------

// A relay whose CommunityEdition has inspection enabled.
async fn spawn_relay_with_inspection(config: Arc<RelayConfig>, inspect: InspectConfig) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let edition: Arc<dyn RelayEdition> =
        Arc::new(CommunityEdition::new((*config).clone()).with_inspection(inspect));
    tokio::spawn(async move {
        run(listener, edition).await;
    });
    port
}

// A minimal, structurally valid ClientHello (detection-level).
fn sample_client_hello() -> Vec<u8> {
    // A minimal but structurally complete ClientHello (client_version +
    // zeroed random + empty session_id/cipher_suites/compression_methods, no
    // extensions) — the T2 body walk requires a well-formed message, not just
    // a record/handshake header.
    let mut msg = Vec::new();
    msg.extend_from_slice(&[0x03, 0x03]); // client_version
    msg.extend_from_slice(&[0u8; 32]); // random
    msg.push(0x00); // session_id length
    msg.extend_from_slice(&[0x00, 0x00]); // cipher_suites length
    msg.push(0x00); // compression_methods length

    let mut hs = vec![0x01]; // ClientHello
    let l = msg.len();
    hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
    hs.extend_from_slice(&msg);

    let mut rec = vec![0x16, 0x03, 0x03];
    let hl = hs.len();
    rec.extend_from_slice(&[(hl >> 8) as u8, hl as u8]);
    rec.extend_from_slice(&hs);
    rec
}

// Upstream that accepts one connection and reports how many bytes it received
// before EOF (0 = dialed but nothing forwarded).
async fn spawn_counting_server() -> (u16, tokio::sync::oneshot::Receiver<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::oneshot::channel::<usize>();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut total = 0usize;
        let mut buf = vec![0u8; 4096];
        loop {
            match tokio::time::timeout(
                std::time::Duration::from_millis(300),
                stream.read(&mut buf),
            )
            .await
            {
                Ok(Ok(0)) | Err(_) => break, // EOF or timeout
                Ok(Ok(n)) => total += n,
                Ok(Err(_)) => break,
            }
        }
        let _ = tx.send(total);
    });
    (port, rx)
}

// Test 12: require_tls + valid ClientHello → forwarded, echoed back.
#[tokio::test]
async fn test_require_tls_allows_clienthello_round_trip() {
    let echo_port = spawn_echo_server().await;
    let mut allow = HashSet::new();
    allow.insert(("127.0.0.1".to_string(), echo_port));
    let relay_port = spawn_relay_with_inspection(
        make_config(allow),
        InspectConfig {
            require_tls: true,
            ..Default::default()
        },
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let url = format!("ws://127.0.0.1:{relay_port}");
    let (mut ws, _) = connect_async(&url).await.expect("WS connect");
    ws.send(Message::Text(format!("CONNECT 127.0.0.1 {echo_port}")))
        .await
        .unwrap();
    let hello = sample_client_hello();
    ws.send(Message::Binary(hello.clone().into())).await.unwrap();

    let reply = ws.next().await.expect("no reply").expect("WS error");
    match reply {
        Message::Binary(data) => assert_eq!(data.as_slice(), hello.as_slice()),
        other => panic!("expected Binary echo, got {other:?}"),
    }
}

// Test 13: require_tls + plaintext first frame → close 4403, upstream got 0 bytes.
#[tokio::test]
async fn test_require_tls_rejects_plaintext_no_bytes_upstream() {
    let (up_port, up_rx) = spawn_counting_server().await;
    let mut allow = HashSet::new();
    allow.insert(("127.0.0.1".to_string(), up_port));
    let relay_port = spawn_relay_with_inspection(
        make_config(allow),
        InspectConfig {
            require_tls: true,
            ..Default::default()
        },
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let url = format!("ws://127.0.0.1:{relay_port}");
    let (mut ws, _) = connect_async(&url).await.expect("WS connect");
    ws.send(Message::Text(format!("CONNECT 127.0.0.1 {up_port}")))
        .await
        .unwrap();
    ws.send(Message::Binary(b"EHLO evil\r\n".as_slice().into()))
        .await
        .unwrap();

    let mut code: Option<u16> = None;
    while let Some(msg) = ws.next().await {
        match msg {
            Ok(Message::Close(Some(frame))) => {
                code = Some(u16::from(frame.code));
                break;
            }
            Ok(Message::Close(None)) | Err(_) => break,
            _ => {}
        }
    }
    assert_eq!(code, Some(4403), "expected 4403 for plaintext, got {code:?}");
    let received = up_rx.await.expect("counting server dropped");
    assert_eq!(received, 0, "upstream must receive zero bytes on reject");
}
