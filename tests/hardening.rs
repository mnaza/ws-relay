//! Production-hardening tests: pre-CONNECT and idle timeouts, per-IP
//! concurrent-connection cap, and a deny reason that does not echo the
//! requested destination.

use futures_util::{SinkExt, StreamExt};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use ws_relay::{run, CommunityEdition, RelayConfig, RelayEdition};

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

fn config(allow: HashSet<(String, u16)>) -> RelayConfig {
    RelayConfig {
        allow,
        origins: vec![],
        token: None,
        max_conns_per_ip: 1000,
        max_total_conns: 10000,
        trust_proxy: false,
    }
}

async fn spawn(edition: CommunityEdition) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let edition: Arc<dyn RelayEdition> = Arc::new(edition);
    tokio::spawn(run(listener, edition));
    format!("ws://127.0.0.1:{port}")
}

/// Echo server that serves any number of connections.
async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn allow_local(port: u16) -> HashSet<(String, u16)> {
    let mut a = HashSet::new();
    a.insert(("127.0.0.1".to_string(), port));
    a
}

/// Wait (bounded) for the relay to end the connection. Returns the close
/// frame's (code, reason) if one was sent, `Some((0, ""))` for a bare close,
/// and `None` if the connection is still open after `within`.
async fn closed_within(ws: &mut Ws, within: Duration) -> Option<(u16, String)> {
    let fut = async {
        while let Some(msg) = ws.next().await {
            match msg {
                Ok(Message::Close(Some(f))) => return (u16::from(f.code), f.reason.to_string()),
                Ok(Message::Close(None)) | Err(_) => return (0, String::new()),
                _ => {}
            }
        }
        (0, String::new())
    };
    tokio::time::timeout(within, fut).await.ok()
}

async fn echo_once(ws: &mut Ws, payload: &[u8]) {
    ws.send(Message::Binary(payload.to_vec())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("echo timed out")
        .expect("stream ended")
        .expect("ws error");
    assert_eq!(got, Message::Binary(payload.to_vec()));
}

#[tokio::test]
async fn silent_client_is_closed_after_connect_timeout() {
    let ed = CommunityEdition::new(config(HashSet::new()))
        .with_timeouts(Duration::from_millis(200), Duration::from_secs(60));
    let url = spawn(ed).await;
    let (mut ws, _) = connect_async(&url).await.unwrap();
    // Never send CONNECT: the slot must not be held forever.
    let closed = closed_within(&mut ws, Duration::from_secs(3)).await;
    let (code, reason) = closed.expect("relay kept a silent pre-CONNECT client open");
    assert_eq!(code, 4408, "reason: {reason}");
}

#[tokio::test]
async fn idle_tunnel_is_closed_but_activity_keeps_it_open() {
    let echo = spawn_echo().await;
    let ed = CommunityEdition::new(config(allow_local(echo)))
        .with_timeouts(Duration::from_secs(5), Duration::from_millis(400));
    let url = spawn(ed).await;
    let (mut ws, _) = connect_async(&url).await.unwrap();
    ws.send(Message::Text(format!("CONNECT 127.0.0.1 {echo}"))).await.unwrap();

    // Traffic every 150 ms for ~900 ms (> idle timeout) keeps it alive.
    for i in 0..6u8 {
        echo_once(&mut ws, &[i; 8]).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    // Then silence: the relay must reap it.
    let closed = closed_within(&mut ws, Duration::from_secs(3)).await;
    let (code, reason) = closed.expect("relay kept an idle tunnel open");
    assert_eq!(code, 4408, "reason: {reason}");
}

#[tokio::test]
async fn concurrent_connections_per_ip_are_capped_and_released() {
    let echo = spawn_echo().await;
    let ed = CommunityEdition::new(config(allow_local(echo))).with_max_concurrent_per_ip(2);
    let url = spawn(ed).await;

    let mut open = Vec::new();
    for _ in 0..2 {
        let (mut ws, _) = connect_async(&url).await.unwrap();
        ws.send(Message::Text(format!("CONNECT 127.0.0.1 {echo}"))).await.unwrap();
        echo_once(&mut ws, b"hi").await;
        open.push(ws);
    }

    // Third concurrent connection from the same IP is refused.
    let (mut third, _) = connect_async(&url).await.unwrap();
    let closed = closed_within(&mut third, Duration::from_secs(2)).await;
    let (code, reason) = closed.expect("3rd concurrent connection was admitted");
    assert_eq!(code, 4429);
    assert!(reason.contains("concurrent"), "reason: {reason}");

    // Releasing one slot lets a new connection in.
    let mut first = open.remove(0);
    first.close(None).await.unwrap();
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (mut again, _) = connect_async(&url).await.unwrap();
    again.send(Message::Text(format!("CONNECT 127.0.0.1 {echo}"))).await.unwrap();
    echo_once(&mut again, b"back").await;
}

#[tokio::test]
async fn disallowed_destination_reason_does_not_echo_target() {
    let ed = CommunityEdition::new(config(HashSet::new()));
    let url = spawn(ed).await;
    let (mut ws, _) = connect_async(&url).await.unwrap();
    ws.send(Message::Text("CONNECT internal.example 6379".into())).await.unwrap();
    let (code, reason) = closed_within(&mut ws, Duration::from_secs(2))
        .await
        .expect("not closed");
    assert_eq!(code, 4403);
    assert!(!reason.contains("internal.example"), "reason leaks target: {reason}");
    assert!(!reason.contains("6379"), "reason leaks port: {reason}");
}

#[tokio::test]
async fn shutdown_stops_accepting_and_drains_live_tunnels() {
    let echo = spawn_echo().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let edition: Arc<dyn RelayEdition> = Arc::new(CommunityEdition::new(config(allow_local(echo))));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(ws_relay::run_until(
        listener,
        edition,
        async {
            let _ = stop_rx.await;
        },
        Duration::from_secs(5),
    ));
    let url = format!("ws://{addr}");
    let (mut ws, _) = connect_async(&url).await.unwrap();
    ws.send(Message::Text(format!("CONNECT 127.0.0.1 {echo}"))).await.unwrap();
    echo_once(&mut ws, b"before").await;

    stop_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // No new connections once shutdown has begun...
    assert!(connect_async(&url).await.is_err(), "still accepting after shutdown");
    // ...but the live tunnel keeps working while draining...
    echo_once(&mut ws, b"during drain").await;
    assert!(!server.is_finished(), "returned before live tunnel ended");
    // ...and run_until returns once it ends.
    ws.close(None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("run_until did not return after drain")
        .unwrap();
}

#[tokio::test]
async fn shutdown_gives_up_on_stuck_tunnels_after_drain_deadline() {
    let echo = spawn_echo().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let edition: Arc<dyn RelayEdition> = Arc::new(CommunityEdition::new(config(allow_local(echo))));
    let server = tokio::spawn(ws_relay::run_until(
        listener,
        edition,
        tokio::time::sleep(Duration::from_millis(300)),
        Duration::from_millis(300),
    ));
    let (mut ws, _) = connect_async(&format!("ws://{addr}")).await.unwrap();
    ws.send(Message::Text(format!("CONNECT 127.0.0.1 {echo}"))).await.unwrap();
    echo_once(&mut ws, b"held").await;
    // The tunnel is never closed; run_until must still return after the drain deadline.
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("run_until ignored its drain deadline")
        .unwrap();
}
