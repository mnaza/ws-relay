//! ws-relay binary entry point.
//!
//! Environment variables:
//!   RELAY_BIND              — listen address (default: 127.0.0.1:8081)
//!   RELAY_ALLOW             — comma-separated host:port allowlist
//!                             (default: empty = deny-until-configured; MUST be set)
//!   RELAY_ORIGINS           — comma-separated allowed Origin headers
//!                             (default: empty = any, dev-friendly)
//!   RELAY_TOKEN             — optional shared secret, sent in-band as the first
//!                             CONNECT-frame field: `CONNECT <token> <host>
//!                             <port>` (constant-time checked; NOT an HTTP
//!                             header). Default: unset = no token check.
//!   RELAY_MAX_CONNS_PER_IP  — per client IP: max connections held open at
//!                             once AND max new connections per 60 s window
//!                             (default: 20)
//!   RELAY_CONNECT_TIMEOUT_SECS — seconds a client has, after the WebSocket
//!                             handshake, to send CONNECT (+ opening bytes when
//!                             inspecting) (default: 10)
//!   RELAY_IDLE_TIMEOUT_SECS — close a tunnel after this many seconds with no
//!                             data either way (default: 1800; keep it above
//!                             the 29-minute IMAP IDLE re-issue interval)
//!   RELAY_MAX_CONNS         — max total concurrent connections
//!                             (default: 500)
//!   RELAY_TRUST_PROXY       — trust the rightmost X-Forwarded-For entry (the
//!                             one a single trusted reverse proxy appends) as
//!                             the client IP for rate limiting (default: false). Only enable when the
//!                             relay is network-isolated behind that proxy.
//!   RELAY_DRAIN_SECS        — on SIGTERM/SIGINT, stop accepting and give live
//!                             tunnels this long to finish (default: 8, inside
//!                             Docker's default 10 s stop grace period)
//!   RELAY_REQUIRE_TLS       — require the first tunneled bytes to be a TLS
//!                             ClientHello (default: false = off, no
//!                             inspection).
//!   RELAY_REQUIRE_SNI_MATCH — require the ClientHello SNI to equal the
//!                             CONNECT host (case-insensitive, trailing-dot-
//!                             normalized) (default: false = off).
//!   RELAY_CLIENT_JA4        — comma-separated allowlist of client JA4
//!                             fingerprints (raw/unhashed JA4r; default:
//!                             empty = off).
//!   RELAY_JA4_ENFORCE       — when RELAY_CLIENT_JA4 is set: false = observe
//!                             (log mismatch, allow), true = enforce (reject
//!                             mismatch) (default: false = observe).

use std::sync::Arc;
use tokio::net::TcpListener;
use ws_relay::{parse_allowlist, CommunityEdition, RelayConfig, RelayEdition};

#[tokio::main]
async fn main() {
    // `ws-relay --health [addr]`: a dependency-free container healthcheck — TCP
    // connect to the relay (default RELAY_BIND) and exit 0 if reachable, 1 if
    // not. Lets the image drop the `netcat` dependency.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("--health") {
        let addr = args
            .next()
            .or_else(|| std::env::var("RELAY_BIND").ok())
            .unwrap_or_else(|| "127.0.0.1:8081".to_string());
        // A local loopback connect — treat 0.0.0.0 as 127.0.0.1.
        let addr = addr.replace("0.0.0.0", "127.0.0.1");
        std::process::exit(match tokio::net::TcpStream::connect(&addr).await {
            Ok(_) => 0,
            Err(_) => 1,
        });
    }

    // Initialise structured logging.  Set RUST_LOG=info (or =debug) to see output.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let allow_str = std::env::var("RELAY_ALLOW").unwrap_or_default();
    let allow = parse_allowlist(&allow_str);

    let origins: Vec<String> = std::env::var("RELAY_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let token: Option<String> = std::env::var("RELAY_TOKEN").ok().filter(|s| !s.is_empty());

    let max_conns_per_ip: u32 = std::env::var("RELAY_MAX_CONNS_PER_IP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);

    let secs = |name: &str, default: u64| -> std::time::Duration {
        let v = std::env::var(name)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(default);
        std::time::Duration::from_secs(v)
    };
    let connect_timeout = secs("RELAY_CONNECT_TIMEOUT_SECS", 10);
    let idle_timeout = secs("RELAY_IDLE_TIMEOUT_SECS", 30 * 60);
    let drain = secs("RELAY_DRAIN_SECS", 8);

    let max_total_conns: usize = std::env::var("RELAY_MAX_CONNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500);

    let trust_proxy: bool = std::env::var("RELAY_TRUST_PROXY")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let require_tls: bool = std::env::var("RELAY_REQUIRE_TLS")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let require_sni_match: bool = std::env::var("RELAY_REQUIRE_SNI_MATCH")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let client_ja4: Vec<String> = std::env::var("RELAY_CLIENT_JA4")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let ja4_enforce: bool = std::env::var("RELAY_JA4_ENFORCE")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let inspect = ws_relay::InspectConfig {
        require_tls,
        require_sni_match,
        client_ja4,
        ja4_enforce,
    };

    let config = Arc::new(RelayConfig {
        allow,
        origins,
        token,
        max_conns_per_ip,
        max_total_conns,
        trust_proxy,
    });

    let bind = std::env::var("RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:8081".to_string());
    let listener = TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| panic!("bind {bind}: {e}"));

    eprintln!(
        "ws-relay listening on {} | allowlist: {} entries | origins: {} | token: {} | trust_proxy: {}",
        listener.local_addr().unwrap(),
        config.allow.len(),
        if config.origins.is_empty() { "any".to_string() } else { config.origins.join(",") },
        if config.token.is_some() { "set" } else { "unset" },
        config.trust_proxy,
    );

    if config.origins.is_empty() {
        eprintln!(
            "ws-relay WARNING: RELAY_ORIGINS is empty — the WebSocket Origin check is \
             DISABLED (any page may open the relay). Set RELAY_ORIGINS in production."
        );
    }

    if config.token.is_none() {
        eprintln!(
            "ws-relay WARNING: RELAY_TOKEN is unset — any client that passes the Origin \
             check may use the relay. Set RELAY_TOKEN in production."
        );
    }
    eprintln!(
        "ws-relay: connect_timeout={}s idle_timeout={}s",
        connect_timeout.as_secs(),
        idle_timeout.as_secs()
    );

    let ja4_pins = inspect.client_ja4.len();
    let edition: Arc<dyn RelayEdition> = Arc::new(
        CommunityEdition::new((*config).clone())
            .with_inspection(inspect)
            .with_timeouts(connect_timeout, idle_timeout),
    );
    eprintln!("ws-relay edition: {}", edition.edition_name());
    eprintln!(
        "ws-relay: require_tls={require_tls} require_sni_match={require_sni_match} \
         ja4_pins={ja4_pins} ja4_enforce={ja4_enforce}"
    );
    eprintln!(
        "ws-relay: a hosted/Pro edition (multi-tenant auth, quotas, usage billing) exists — \
         see the README's Editions section."
    );
    ws_relay::run_until(listener, edition, shutdown_signal(), drain).await;
    eprintln!("ws-relay: stopped");
}

/// Resolves on SIGTERM (`docker stop`) or SIGINT (Ctrl-C).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    eprintln!("ws-relay: shutdown signal received, draining");
}
