//! ws-relay: generic, wasmail-agnostic WebSocket ↔ TCP zero-trust relay.
//!
//! The relay is deliberately "dumb": it sees only opaque bytes and
//! never logs frame contents.  TLS termination is out of scope for Plan 1.

pub mod edition;
mod handshake;
pub mod ratelimit;

pub use edition::{
    AdmitGuard, Authed, CommunityEdition, ConnectRequest, Dest, HandshakeCtx, InspectConfig,
    OpenVerdict, Principal, Reject, RelayEdition, UsageEvent, UsagePhase,
};

use futures_util::{SinkExt, StreamExt};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::{accept_hdr_async_with_config, tungstenite::Message};

/// Fixed window for the per-IP rate limiter (not user-configurable today).
/// `pub(crate)` so edition implementations (e.g. `CommunityEdition`) can
/// build their own `Limiter` with the same window as the core accept loop.
pub(crate) const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Hard cap on bytes buffered while inspecting the opening handshake. Larger
/// than any legitimate ClientHello; exceeding it is treated as non-TLS.
const OPENING_CAP: usize = 8 * 1024;

/// Runtime configuration for the relay.
///
/// Every gate is enforced: Origin allowlist (handshake), per-IP rate limit,
/// in-band token (first `CONNECT` frame), and destination allowlist.
#[derive(Clone)]
pub struct RelayConfig {
    /// Allowlisted `(host, port)` destinations the relay may dial.
    /// Empty = deny-all (no destination is dialable until configured).
    pub allow: HashSet<(String, u16)>,
    /// Permitted WebSocket `Origin` headers (empty = any, dev-friendly default).
    pub origins: Vec<String>,
    /// Optional token required as the first field of the `CONNECT` frame
    /// (`CONNECT <token> <host> <port>`). Sent in-band, never as a header.
    pub token: Option<String>,
    /// Maximum new connections from a single client IP per rate-limit window.
    pub max_conns_per_ip: u32,
    /// Maximum concurrent connections across all clients.
    pub max_total_conns: usize,
    /// When true, trust the rightmost `X-Forwarded-For` entry (the one the
    /// single trusted reverse proxy appended) as the real client IP for rate
    /// limiting; falls back to the
    /// TCP peer address if XFF is absent or malformed. Only enable when the
    /// relay is network-isolated behind that proxy — otherwise XFF is spoofable.
    /// When false, the rate limiter keys on the TCP peer address (correct for
    /// direct exposure).
    pub trust_proxy: bool,
}

/// Parse a comma-separated `host:port` allowlist string.
pub fn parse_allowlist(s: &str) -> HashSet<(String, u16)> {
    s.split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            let (host, port_str) = entry.rsplit_once(':')?;
            let port: u16 = port_str.parse().ok()?;
            Some((host.to_string(), port))
        })
        .collect()
}

// ── RAII guard: decrements the total-connection counter on drop ──────────────

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

// ────────────────────────────────────────────────────────────────────────────

/// Accept loop that runs forever (no shutdown signal).
pub async fn run(listener: TcpListener, edition: Arc<dyn RelayEdition>) {
    run_until(listener, edition, std::future::pending(), Duration::ZERO).await
}

/// Accept loop with graceful shutdown. When `shutdown` resolves the listener
/// is closed (no new connections), live tunnels get up to `drain` to finish
/// on their own, and whatever is still open after that is aborted. Returns
/// once nothing is left running.
pub async fn run_until<F>(
    listener: TcpListener,
    edition: Arc<dyn RelayEdition>,
    shutdown: F,
    drain: Duration,
) where
    F: std::future::Future<Output = ()>,
{
    let total_conns = Arc::new(AtomicUsize::new(0));
    // Owning the connection tasks (rather than detaching them) is what lets
    // shutdown wait for them and, past the deadline, abort them on drop.
    let mut tasks = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            () = &mut shutdown => break,
            // Reap finished connections so the set doesn't grow unbounded.
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok((tcp_stream, _peer)) => {
                    tasks.spawn(handle_connection(
                        tcp_stream,
                        edition.clone(),
                        total_conns.clone(),
                    ));
                }
                // accept() errors are usually transient (EMFILE/ENFILE under
                // load, ECONNABORTED). Back off briefly instead of tearing the
                // whole relay down.
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed; retrying");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }

    drop(listener);
    tracing::info!(live = tasks.len(), drain_secs = drain.as_secs(), "shutting down: draining tunnels");
    let drained = tokio::time::timeout(drain, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tracing::warn!(remaining = tasks.len(), "drain deadline reached; closing remaining tunnels");
    }
    // Dropping `tasks` aborts anything still running.
}

/// Best-effort `TCP_NODELAY`. IMAP/SMTP are interactive, small-command
/// protocols tunnelled in small WS frames, so Nagle's algorithm (coalescing
/// tiny writes, interacting badly with delayed-ACK) can add tens of
/// milliseconds per round trip. Disabling it is a pure latency win for a relay
/// that already forwards promptly, and costs nothing. Failure is non-fatal.
fn set_nodelay_best_effort(stream: &TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        tracing::debug!(error = %e, "set_nodelay failed (non-fatal)");
    }
}

/// Handle a single incoming WebSocket connection.
// The Origin-check closure below returns `Err(ErrorResponse)`; that type is
// `http::Response<Option<String>>`, fixed by tokio-tungstenite's
// `accept_hdr_async` callback signature, so it can't be boxed to satisfy
// `clippy::result_large_err` — silence the lint here.
#[allow(clippy::result_large_err)]
async fn handle_connection(
    stream: TcpStream,
    edition: Arc<dyn RelayEdition>,
    total_conns: Arc<AtomicUsize>,
) {
    // ── Derive peer IP before the stream is consumed by the WS handshake. ───
    let peer_ip: IpAddr = match stream.peer_addr() {
        Ok(addr) => addr.ip(),
        Err(_) => return,
    };

    // Latency: disable Nagle on the client-facing socket.
    set_nodelay_best_effort(&stream);

    // ── Enforce max total concurrent connections (pre-handshake, core). ──────
    // We reserve a slot first; if we are over the cap we release it and drop
    // the raw TCP connection (no WS handshake yet, so no WS close frame).
    let prev = total_conns.fetch_add(1, Ordering::AcqRel);
    if prev >= edition.max_total_conns() {
        total_conns.fetch_sub(1, Ordering::AcqRel);
        tracing::warn!(client_ip = %peer_ip, "max total connections exceeded, dropping");
        return;
    }
    // Guard decrements the counter when this function exits (any path).
    let _conn_guard = ConnGuard(Arc::clone(&total_conns));

    // ── WebSocket handshake (includes Origin check + XFF capture). ───────────
    // When trust_proxy is set, capture the client IP the trusted proxy recorded
    // in X-Forwarded-For during the handshake callback (we can read request
    // headers there) into a shared cell for the rate-limit key below. The
    // origin allowlist is edition-owned; clone it into the closure since the
    // closure can't borrow `edition` across the subsequent await.
    let origins = edition.origins().to_vec();
    let trust_proxy = edition.trust_proxy();
    let xff_ip: Arc<std::sync::Mutex<Option<IpAddr>>> = Arc::new(std::sync::Mutex::new(None));
    let xff_ip_cb = Arc::clone(&xff_ip);
    let origin_seen: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let origin_seen_cb = Arc::clone(&origin_seen);
    // Bound every WS message to 1 MiB. This mainly bounds the transient
    // `opening` buffer built up during handshake inspection (default is 64
    // MiB, which a single oversized frame could balloon to before our own
    // `OPENING_CAP` check ever runs) — but it applies to the whole
    // connection. That's safe for the tunnel: a WS message here carries at
    // most one TLS record, which is protocol-capped at ~16 KiB, so 1 MiB is
    // ~64x headroom and can never truncate legitimate tunneled traffic.
    let ws_config = WebSocketConfig {
        max_message_size: Some(1024 * 1024),
        ..Default::default()
    };
    let ws_stream = match accept_hdr_async_with_config(
        stream,
        |req: &Request, resp: Response| {
            if trust_proxy {
                if let Some(ip) = req
                    .headers()
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_xff_client)
                {
                    *xff_ip_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some(ip);
                }
            }
            let origin_header = req
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            *origin_seen_cb.lock().unwrap_or_else(|e| e.into_inner()) = origin_header.clone();
            if origins.is_empty() {
                return Ok(resp); // dev default: allow any origin
            }
            let allowed = origin_header
                .as_deref()
                .map(|o| origins.iter().any(|a| a == o))
                .unwrap_or(false);
            if allowed {
                Ok(resp)
            } else {
                let e: ErrorResponse = http::Response::builder()
                    .status(403)
                    .body(Some("origin not allowed".to_string()))
                    .expect("static 403 response is always valid");
                Err(e)
            }
        },
        Some(ws_config),
    )
    .await
    {
        Ok(ws) => ws,
        Err(_) => return,
    };
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    // ── Derive the rate-limit/auth key. Behind a trusted proxy the TCP peer is
    // the proxy itself, so key on the proxy-supplied client IP (falling back to
    // the peer if XFF was absent/malformed); on direct exposure key on the peer.
    let client_ip: IpAddr = if trust_proxy {
        xff_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };

    let hs = HandshakeCtx {
        peer_ip,
        origin: origin_seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
        client_ip,
    };

    // ── Admission (edition-owned: Community = per-IP rate limit). ────────────
    // The guard is held for the whole connection: a future Pro edition may
    // release a reservation on its Drop.
    let _admit_guard = match edition.admit(&hs).await {
        Ok(g) => g,
        Err(rej) => {
            close(&mut ws_tx, rej).await;
            return;
        }
    };

    // ── Step 1: read the CONNECT frame (bounded: a silent client must not
    // hold a connection slot indefinitely). The same deadline also covers the
    // opening-handshake inspection below. ─────────────────────────────────────
    let handshake_deadline = tokio::time::Instant::now() + edition.connect_timeout();
    let first = match tokio::time::timeout_at(handshake_deadline, ws_rx.next()).await {
        Ok(Some(Ok(msg))) => msg,
        Ok(_) => return,
        Err(_) => {
            tracing::info!(client_ip = %client_ip, "no CONNECT frame before deadline");
            close(&mut ws_tx, timeout_reject("connect timeout")).await;
            return;
        }
    };

    let connect_line = match first {
        Message::Text(t) => t.to_string(),
        _ => return,
    };
    let connect_req = ConnectRequest { raw: connect_line };

    // ── Step 1a: authenticate (edition-owned: token gate / close-code choice). ─
    let authed = match edition.authenticate(&hs, &connect_req).await {
        Ok(a) => a,
        Err(rej) => {
            close(&mut ws_tx, rej).await;
            return;
        }
    };

    // ── Step 2: destination policy (edition-owned: allowlist). ────────────────
    let dest = match edition
        .authorize_dest(&authed.principal, &authed.host, authed.port)
        .await
    {
        Ok(d) => d,
        Err(rej) => {
            close(&mut ws_tx, rej).await;
            return;
        }
    };

    // ── Structured logging: connection accepted (destination now known). ──────
    let dest_str = format!("{}:{}", dest.host, dest.port);
    let start = std::time::Instant::now();
    tracing::info!(client_ip = %client_ip, dest = %dest_str, "connection accepted");

    // ── Step 3: dial TCP ────────────────────────────────────────────────────
    let tcp = match TcpStream::connect((dest.host.as_str(), dest.port)).await {
        Ok(t) => t,
        Err(e) => {
            // Log the specific cause server-side (metadata only), but send the
            // client a GENERIC reason — the raw dial error can leak internal
            // DNS/network detail about the upstream.
            tracing::info!(client_ip = %client_ip, dest = %dest_str, error = %e, "upstream dial failed");
            let _ = ws_tx
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::from(1011u16),
                    reason: "upstream connect failed".into(),
                })))
                .await;
            return;
        }
    };

    // Latency: disable Nagle on the upstream socket too — this is the WAN hop
    // that matters most for interactive IMAP/SMTP round-trips.
    set_nodelay_best_effort(&tcp);
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();

    // ── Step 3.5: opening-handshake inspection (opt-in) ───────────────────────
    // When the edition wants it, verify the first client→server bytes before
    // forwarding ANY of them upstream. Implicit TLS is client-first, so we read
    // only the WS client here; the upstream stays silent until it gets the
    // ClientHello. Nothing is written to `tcp_tx` until an `Allow` verdict — a
    // rejected connection dialed the upstream but sent it zero bytes.
    let mut bytes_up: u64 = 0; // WS client → upstream TCP (incl. buffered opening)
    if edition.inspects_open() {
        let mut opening: Vec<u8> = Vec::new();
        loop {
            let next = match tokio::time::timeout_at(handshake_deadline, ws_rx.next()).await {
                Ok(n) => n,
                Err(_) => {
                    close(&mut ws_tx, timeout_reject("handshake timeout")).await;
                    return;
                }
            };
            match next {
                Some(Ok(Message::Binary(data))) => {
                    bytes_up += data.len() as u64;
                    opening.extend_from_slice(&data);
                }
                // Client hung up mid-handshake: drop the upstream, no reject frame.
                Some(Ok(Message::Close(_))) | None => return,
                Some(Ok(_)) => continue, // ignore text/ping/pong during opening
                Some(Err(_)) => return,
            }
            match edition.inspect_open(&dest, &opening) {
                OpenVerdict::Allow => {
                    if tcp_tx.write_all(&opening).await.is_err() {
                        return;
                    }
                    break;
                }
                OpenVerdict::NeedMore => {
                    if opening.len() > OPENING_CAP {
                        let _ = ws_tx
                            .send(Message::Close(Some(CloseFrame {
                                code: CloseCode::from(4403u16),
                                reason: "handshake too large".into(),
                            })))
                            .await;
                        return;
                    }
                }
                OpenVerdict::Reject(r) => {
                    let _ = ws_tx
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::from(r.close_code),
                            reason: r.reason.into(),
                        })))
                        .await;
                    return;
                }
            }
        }
    }

    // Usage: connection is open and dialed. Community no-ops this.
    edition.record_usage(
        &authed.principal,
        UsageEvent {
            phase: UsagePhase::Open,
            client_ip,
            dest: dest_str.clone(),
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
        },
    );

    // ── Step 4: pump both directions in ONE select loop (with byte
    // accounting). A single task owns all four halves (WS client ↔ upstream
    // TCP), so there is no intermediate channel or spawned task: TCP→WS applies
    // natural backpressure to the source instead of buffering ahead of a slow
    // client. Never log frame contents. Both awaited select branches
    // (`AsyncReadExt::read` and the tungstenite stream's `next`) are
    // cancellation-safe, so the branch the loop doesn't pick loses no data.
    let mut bytes_down: u64 = 0; // upstream TCP → WS client
    let mut buf = vec![0u8; 65536];
    // Idle reaper: reset on data in either direction; firing closes the tunnel
    // so an abandoned (or deliberately parked) connection frees its slots.
    let idle = edition.idle_timeout();
    let idle_timer = tokio::time::sleep(idle);
    tokio::pin!(idle_timer);
    loop {
        tokio::select! {
            () = &mut idle_timer => {
                tracing::info!(client_ip = %client_ip, dest = %dest_str, "tunnel idle timeout");
                close(&mut ws_tx, timeout_reject("idle timeout")).await;
                break;
            }
            // WS client → upstream TCP
            frame = ws_rx.next() => {
                match frame {
                    Some(Ok(Message::Binary(data))) => {
                        bytes_up += data.len() as u64;
                        idle_timer.as_mut().reset(tokio::time::Instant::now() + idle);
                        if tcp_tx.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {} // ignore text/ping/pong
                    Some(Err(_)) => break,
                }
            }
            // upstream TCP → WS client
            read = tcp_rx.read(&mut buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        bytes_down += n as u64;
                        idle_timer.as_mut().reset(tokio::time::Instant::now() + idle);
                        if ws_tx.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    let duration_ms = start.elapsed().as_millis() as u64;
    edition.record_usage(
        &authed.principal,
        UsageEvent {
            phase: UsagePhase::Close,
            client_ip,
            dest: dest_str,
            bytes_up,
            bytes_down,
            duration_ms,
        },
    );
}

/// Send a `Reject`'s close code/reason to the client as a WebSocket close
/// frame, best-effort (the client may already be gone).
async fn close<S>(ws_tx: &mut S, rej: Reject)
where
    S: futures_util::Sink<Message> + Unpin,
{
    let _ = ws_tx
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::from(rej.close_code),
            reason: rej.reason.into(),
        })))
        .await;
}

/// Close code for both the pre-CONNECT deadline and the tunnel idle timeout
/// (mirrors HTTP 408 Request Timeout in the 4xxx application range).
fn timeout_reject(reason: &str) -> Reject {
    Reject {
        close_code: 4408,
        reason: reason.into(),
    }
}

/// Extract the client IP from an `X-Forwarded-For` header value.
///
/// The relay trusts exactly one reverse proxy hop. That proxy appends the
/// peer address it observed, so the RIGHTMOST entry is the real client; every
/// entry to its left came from the client and is forgeable (using the leftmost
/// let a client pick its own rate-limit key). Accept it only if it parses as
/// an `IpAddr`.
fn parse_xff_client(header: &str) -> Option<IpAddr> {
    header.rsplit(',').next()?.trim().parse().ok()
}

/// Parse `CONNECT <host> <port>` (3-field, back-compat / no-token form).
fn parse_connect(s: &str) -> Option<(String, u16)> {
    let rest = s.strip_prefix("CONNECT ")?;
    let mut parts = rest.splitn(2, ' ');
    let host = parts.next()?.trim().to_string();
    let port: u16 = parts.next()?.trim().parse().ok()?;
    Some((host, port))
}

/// Parse `CONNECT <token> <host> <port>` (4-field, token-authenticated form).
///
/// Returns `(token, host, port)`.  The token is opaque bytes — never logged.
fn parse_connect_with_token(s: &str) -> Option<(String, String, u16)> {
    let rest = s.strip_prefix("CONNECT ")?;
    let mut parts = rest.splitn(3, ' ');
    let token = parts.next()?.trim().to_string();
    let host = parts.next()?.trim().to_string();
    let port: u16 = parts.next()?.trim().parse().ok()?;
    Some((token, host, port))
}

/// Constant-time token comparison to prevent timing side-channels.
///
/// An equal-length guard runs first (different lengths reveal nothing
/// about the token value), then `subtle::ConstantTimeEq` on the bytes.
fn token_matches(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(test)]
mod net_tests {
    use super::*;

    /// A trusted proxy APPENDS the peer it saw, so the rightmost entry is the
    /// only one the client cannot forge; anything to its left is client input.
    #[test]
    fn xff_uses_rightmost_entry_appended_by_the_trusted_proxy() {
        let real: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(parse_xff_client("1.2.3.4, 203.0.113.9"), Some(real));
        assert_eq!(parse_xff_client("203.0.113.9"), Some(real));
        assert_eq!(parse_xff_client(" 10.0.0.1 ,203.0.113.9 "), Some(real));
        assert_eq!(parse_xff_client("203.0.113.9, not-an-ip"), None);
        assert_eq!(parse_xff_client(""), None);
    }

    /// The best-effort helper actually flips `TCP_NODELAY` on a live socket.
    #[tokio::test]
    async fn set_nodelay_best_effort_enables_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let _server = accept.await.unwrap();
        set_nodelay_best_effort(&client);
        assert!(client.nodelay().unwrap());
    }
}
