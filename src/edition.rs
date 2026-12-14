//! Open-core seam: the `RelayEdition` trait separates today's Community
//! behavior (free-standing, config-driven) from a future Pro edition (e.g. a
//! hosted service with per-tenant auth, quotas, and usage billing) behind one
//! set of hooks the core `run`/`handle_connection` accept loop calls through.
//!
//! `CommunityEdition` (below) reimplements today's behavior — static config,
//! no external calls — against this trait. The core `run`/`handle_connection`
//! accept loop is driven entirely through a `RelayEdition` (the binary's
//! `main.rs` wires `CommunityEdition` into it), so a hosted/Pro edition can
//! be substituted without touching core relay logic.

use crate::ratelimit::{ConcurrencyLimiter, Limiter};
use crate::{
    parse_connect, parse_connect_with_token, token_matches, RelayConfig, RATE_LIMIT_WINDOW,
};
use std::net::IpAddr;
use std::time::Duration;

/// How long a client may take, after the WebSocket handshake, to send its
/// `CONNECT` frame and (when inspection is on) its opening bytes.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a tunnel may carry no data in either direction before the relay
/// closes it. Must exceed the IMAP IDLE re-issue interval (RFC 2177: clients
/// re-IDLE at most every 29 minutes), or quiet push sessions would be cut.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Verdict over the client bytes accumulated at connection open.
pub enum OpenVerdict {
    /// Release the buffered bytes to the upstream and start the pump.
    Allow,
    /// Keep reading — more bytes are needed to decide.
    NeedMore,
    /// Close both sides with this rejection.
    Reject(Reject),
}

/// Opt-in handshake-inspection settings for `CommunityEdition`. All off by
/// default; kept out of `RelayConfig` so existing constructors are unchanged.
#[derive(Clone, Default)]
pub struct InspectConfig {
    /// Require the opening bytes to be a TLS ClientHello (`RELAY_REQUIRE_TLS`).
    pub require_tls: bool,
    /// Require the ClientHello SNI to equal the CONNECT host
    /// (`RELAY_REQUIRE_SNI_MATCH`). Implies ClientHello detection.
    pub require_sni_match: bool,
    /// Allowlist of client JA4 fingerprints (`RELAY_CLIENT_JA4`; empty = off).
    pub client_ja4: Vec<String>,
    /// When a JA4 list is set: false = observe (log mismatch, allow),
    /// true = enforce (reject mismatch) (`RELAY_JA4_ENFORCE`).
    pub ja4_enforce: bool,
}

impl InspectConfig {
    /// Is any check enabled? Drives `inspects_open()`.
    pub fn any(&self) -> bool {
        self.require_tls || self.require_sni_match || !self.client_ja4.is_empty()
    }
}

/// Everything known about an incoming connection at WebSocket-handshake time,
/// before any CONNECT frame has been read.
pub struct HandshakeCtx {
    /// The raw TCP peer address's IP (may be a trusted proxy, not the real
    /// client — see `client_ip`).
    pub peer_ip: IpAddr,
    /// The WebSocket `Origin` header, if present.
    pub origin: Option<String>,
    /// The IP to use for rate limiting / auth decisions: `peer_ip`, unless a
    /// trusted reverse proxy's `X-Forwarded-For` was resolved instead.
    pub client_ip: IpAddr,
}

/// The raw text of the first (`CONNECT`) WebSocket frame, unparsed.
///
/// Parsing is deliberately deferred to `RelayEdition::authenticate`: whether a
/// malformed frame closes with 4401 (unauthorized) or 4403 (forbidden)
/// depends on whether a token is configured, which is edition/config
/// knowledge, not core plumbing.
pub struct ConnectRequest {
    pub raw: String,
}

/// An authenticated caller identity. Community has one implicit principal;
/// Pro may have many (one per tenant/token).
#[derive(Clone, Debug)]
pub struct Principal {
    pub id: String,
}

/// Result of successfully authenticating a `CONNECT` frame: who, plus the
/// destination they asked for (still subject to `authorize_dest`).
#[derive(Debug)]
pub struct Authed {
    pub principal: Principal,
    pub host: String,
    pub port: u16,
}

/// A destination approved for dialing, after policy has been applied.
#[derive(Debug)]
pub struct Dest {
    pub host: String,
    pub port: u16,
}

/// A denial, carrying the WebSocket close code and reason to send the client.
#[derive(Debug)]
pub struct Reject {
    pub close_code: u16,
    pub reason: String,
}

/// Which point in a connection's lifecycle a `UsageEvent` reports.
pub enum UsagePhase {
    /// The connection was just admitted and authenticated.
    Open,
    /// A periodic progress report while the connection is pumping data.
    Tick,
    /// The connection has ended; the event carries final totals.
    Close,
}

/// A usage/metering data point for a connection, reported at `phase`.
pub struct UsageEvent {
    pub phase: UsagePhase,
    /// The rate-limit/auth client IP derived at handshake time (peer or XFF).
    pub client_ip: IpAddr,
    /// The `host:port` the connection was authorized to dial.
    pub dest: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: u64,
}

/// RAII admission slot returned by `admit`. Dropping it releases whatever
/// resource reservation the edition made (e.g. a concurrency-cap slot).
/// Community's is a no-op unit; Pro may hold a real reservation/handle.
pub struct AdmitGuard(pub Option<Box<dyn std::any::Any + Send>>);

// Manual `Debug`: the inner `Box<dyn Any + Send>` has no `Debug` impl to
// derive from, so this only reports whether a reservation is held.
impl std::fmt::Debug for AdmitGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AdmitGuard")
            .field(&self.0.is_some())
            .finish()
    }
}

/// The seam between the core accept loop and edition-specific policy.
///
/// Community implements this as today's behavior (static config, no
/// external calls). Pro may implement it as a hosted service (per-tenant
/// auth, dynamic quotas, usage billing) without the core loop changing.
#[async_trait::async_trait]
pub trait RelayEdition: Send + Sync {
    /// Human-readable edition name, for logging/diagnostics.
    fn edition_name(&self) -> &'static str;

    /// Global concurrent-connection cap. The core resource guard reads this
    /// (and only this) to enforce the total-connections limit.
    fn max_total_conns(&self) -> usize;

    /// Allowed WebSocket `Origin` header values for the handshake gate.
    /// Empty means any origin is allowed (today's dev-friendly default).
    fn origins(&self) -> &[String];

    /// When true, trust the rightmost `X-Forwarded-For` entry (appended by the
    /// single trusted reverse proxy) as the real client IP; falls back to the TCP peer address
    /// otherwise. Only enable when the relay is network-isolated behind that
    /// proxy — otherwise XFF is spoofable.
    fn trust_proxy(&self) -> bool;

    /// Deadline for the client to send its `CONNECT` frame (and, when
    /// inspecting, its opening bytes) after the WebSocket handshake.
    fn connect_timeout(&self) -> Duration {
        DEFAULT_CONNECT_TIMEOUT
    }

    /// Close a tunnel after this long with no data in either direction.
    fn idle_timeout(&self) -> Duration {
        DEFAULT_IDLE_TIMEOUT
    }

    /// Reserve capacity for a new connection before the WebSocket handshake
    /// completes. Returning `Err` aborts the connection immediately (no WS
    /// close frame yet, since the handshake hasn't happened).
    async fn admit(&self, hs: &HandshakeCtx) -> Result<AdmitGuard, Reject>;

    /// Parse and authenticate the first (`CONNECT`) frame. Owns the
    /// config-aware choice of close code on malformed/invalid input (4401 vs
    /// 4403), since that depends on whether a token is configured.
    async fn authenticate(&self, hs: &HandshakeCtx, req: &ConnectRequest)
        -> Result<Authed, Reject>;

    /// Apply destination policy (e.g. an allowlist) to the parsed
    /// `host`/`port` from `authenticate`, producing the `Dest` to dial.
    async fn authorize_dest(
        &self,
        principal: &Principal,
        host: &str,
        port: u16,
    ) -> Result<Dest, Reject>;

    /// Report a usage/metering data point for `principal`'s connection.
    /// Community may no-op or log; Pro may forward to a billing pipeline.
    fn record_usage(&self, principal: &Principal, ev: UsageEvent);

    /// Does this edition need to inspect the opening client bytes? `false`
    /// (default) means the pump splices immediately, exactly as before.
    fn inspects_open(&self) -> bool {
        false
    }

    /// Verdict over the client bytes accumulated so far at connection open.
    /// Default allows everything (no inspection).
    fn inspect_open(&self, _dest: &Dest, _opening: &[u8]) -> OpenVerdict {
        OpenVerdict::Allow
    }
}

/// The OSS default edition: today's free-standing, config-driven relay
/// behavior (Origin allowlist, per-IP rate limit, in-band token, destination
/// allowlist, single close-log), reimplemented against `RelayEdition`.
///
/// Every hook here reproduces an existing gate byte-for-byte (same close
/// codes, same reasons) — this is a behavior-preserving refactor, not a
/// change to Community's semantics.
pub struct CommunityEdition {
    config: RelayConfig,
    limiter: Limiter,
    concurrency: ConcurrencyLimiter,
    inspect: InspectConfig,
    connect_timeout: Duration,
    idle_timeout: Duration,
}

impl CommunityEdition {
    pub fn new(config: RelayConfig) -> Self {
        let limiter = Limiter::new(config.max_conns_per_ip, RATE_LIMIT_WINDOW);
        let concurrency = ConcurrencyLimiter::new(config.max_conns_per_ip as usize);
        Self {
            config,
            limiter,
            concurrency,
            inspect: InspectConfig::default(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }

    /// Override the pre-CONNECT/handshake deadline and the tunnel idle
    /// timeout (defaults: `DEFAULT_CONNECT_TIMEOUT`, `DEFAULT_IDLE_TIMEOUT`).
    pub fn with_timeouts(mut self, connect: Duration, idle: Duration) -> Self {
        self.connect_timeout = connect;
        self.idle_timeout = idle;
        self
    }

    /// Override the per-IP concurrent-connection cap (default:
    /// `max_conns_per_ip`, which the binary has always documented as the
    /// concurrent limit).
    pub fn with_max_concurrent_per_ip(mut self, max: usize) -> Self {
        self.concurrency = ConcurrencyLimiter::new(max);
        self
    }

    /// Opt into handshake inspection (OSS binary uses this; unset = off).
    pub fn with_inspection(mut self, inspect: InspectConfig) -> Self {
        self.inspect = inspect;
        self
    }
}

#[async_trait::async_trait]
impl RelayEdition for CommunityEdition {
    fn edition_name(&self) -> &'static str {
        "community"
    }

    fn max_total_conns(&self) -> usize {
        self.config.max_total_conns
    }

    fn origins(&self) -> &[String] {
        &self.config.origins
    }

    fn trust_proxy(&self) -> bool {
        self.config.trust_proxy
    }

    fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Two per-IP checks: a concurrency slot (held by the returned guard for
    /// the connection's lifetime) and the one-shot rate limiter. The slot is
    /// taken first so a refused connection never spends a rate token.
    async fn admit(&self, hs: &HandshakeCtx) -> Result<AdmitGuard, Reject> {
        let Some(slot) = self.concurrency.try_acquire(hs.client_ip) else {
            tracing::warn!(client_ip = %hs.client_ip, "per-IP concurrent connection limit reached");
            return Err(Reject {
                close_code: 4429,
                reason: "too many concurrent connections".into(),
            });
        };
        if self.limiter.check(hs.client_ip) {
            Ok(AdmitGuard(Some(Box::new(slot))))
        } else {
            // Operator diagnostic — mirrors the core `max_total_conns` warn so
            // both admission limits log symmetrically (pre-seam this lived
            // inline in `handle_connection`).
            tracing::warn!(client_ip = %hs.client_ip, "per-IP rate limit exceeded");
            Err(Reject {
                close_code: 4429,
                reason: "rate limit exceeded".into(),
            })
        }
    }

    async fn authenticate(
        &self,
        _hs: &HandshakeCtx,
        req: &ConnectRequest,
    ) -> Result<Authed, Reject> {
        if let Some(expected) = &self.config.token {
            match parse_connect_with_token(&req.raw) {
                Some((tok, host, port)) if token_matches(&tok, expected) => Ok(Authed {
                    principal: Principal {
                        id: "anonymous".into(),
                    },
                    host,
                    port,
                }),
                _ => Err(Reject {
                    close_code: 4401,
                    reason: "unauthorized".into(),
                }),
            }
        } else {
            match parse_connect(&req.raw) {
                Some((host, port)) => Ok(Authed {
                    principal: Principal {
                        id: "anonymous".into(),
                    },
                    host,
                    port,
                }),
                None => Err(Reject {
                    close_code: 4403,
                    reason: "bad CONNECT syntax".into(),
                }),
            }
        }
    }

    async fn authorize_dest(
        &self,
        _principal: &Principal,
        host: &str,
        port: u16,
    ) -> Result<Dest, Reject> {
        if self.config.allow.contains(&(host.to_string(), port)) {
            Ok(Dest {
                host: host.into(),
                port,
            })
        } else {
            // Log the target server-side; never echo it to the client (that
            // would let a caller enumerate the allowlist).
            tracing::info!(%host, port, "destination not in allowlist");
            Err(Reject {
                close_code: 4403,
                reason: "destination not allowed".into(),
            })
        }
    }

    fn inspects_open(&self) -> bool {
        self.inspect.any()
    }

    fn inspect_open(&self, dest: &Dest, opening: &[u8]) -> OpenVerdict {
        use crate::handshake::{parse_client_hello, HelloParse};
        match parse_client_hello(opening) {
            HelloParse::Incomplete => OpenVerdict::NeedMore,
            HelloParse::NotTls => OpenVerdict::Reject(Reject {
                close_code: 4403,
                reason: "non-TLS payload".into(),
            }),
            HelloParse::Malformed => OpenVerdict::Reject(Reject {
                close_code: 4403,
                reason: "malformed TLS handshake".into(),
            }),
            HelloParse::Ok(hello) => {
                if self.inspect.require_sni_match {
                    let host_ok = hello
                        .sni
                        .as_deref()
                        .map(|s| sni_eq(s, &dest.host))
                        .unwrap_or(false);
                    if !host_ok {
                        return OpenVerdict::Reject(Reject {
                            close_code: 4403,
                            reason: "SNI mismatch".into(),
                        });
                    }
                }
                if !self.inspect.client_ja4.is_empty() {
                    let fp = hello.ja4r();
                    if !self.inspect.client_ja4.iter().any(|p| p == &fp) {
                        if self.inspect.ja4_enforce {
                            return OpenVerdict::Reject(Reject {
                                close_code: 4403,
                                reason: "client fingerprint not allowed".into(),
                            });
                        }
                        tracing::warn!(ja4 = %fp, "JA4 fingerprint not in allowlist (observe)");
                    }
                }
                OpenVerdict::Allow
            }
        }
    }

    /// Preserve today's single close-log; Open/Tick are no-ops.
    fn record_usage(&self, _principal: &Principal, ev: UsageEvent) {
        if let UsagePhase::Close = ev.phase {
            tracing::info!(
                client_ip = %ev.client_ip,
                dest = %ev.dest,
                bytes_up = ev.bytes_up,
                bytes_down = ev.bytes_down,
                duration_ms = ev.duration_ms,
                "connection closed"
            );
        }
    }
}

/// Case-insensitive, trailing-dot-normalized hostname equality.
fn sni_eq(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(token: Option<&str>, allow: &[(&str, u16)]) -> RelayConfig {
        RelayConfig {
            allow: allow.iter().map(|(h, p)| (h.to_string(), *p)).collect(),
            origins: vec![],
            token: token.map(str::to_string),
            max_conns_per_ip: 100,
            max_total_conns: 100,
            trust_proxy: false,
        }
    }

    fn hs() -> HandshakeCtx {
        let ip = "127.0.0.1".parse().unwrap();
        HandshakeCtx {
            peer_ip: ip,
            origin: None,
            client_ip: ip,
        }
    }

    #[tokio::test]
    async fn community_authenticate_no_token_ok() {
        let e = CommunityEdition::new(cfg(None, &[("imap.x", 993)]));
        let a = e
            .authenticate(
                &hs(),
                &ConnectRequest {
                    raw: "CONNECT imap.x 993".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!((a.host.as_str(), a.port), ("imap.x", 993));
        assert_eq!(a.principal.id, "anonymous");
    }

    #[tokio::test]
    async fn community_authenticate_bad_syntax_4403() {
        let e = CommunityEdition::new(cfg(None, &[]));
        let r = e
            .authenticate(
                &hs(),
                &ConnectRequest {
                    raw: "GARBAGE".into(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(r.close_code, 4403);
    }

    #[tokio::test]
    async fn community_authenticate_wrong_token_4401() {
        let e = CommunityEdition::new(cfg(Some("secret"), &[("imap.x", 993)]));
        let r = e
            .authenticate(
                &hs(),
                &ConnectRequest {
                    raw: "CONNECT nope imap.x 993".into(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(r.close_code, 4401);
    }

    #[tokio::test]
    async fn community_authorize_dest_allowlist() {
        let e = CommunityEdition::new(cfg(None, &[("imap.x", 993)]));
        let p = Principal {
            id: "anonymous".into(),
        };
        assert!(e.authorize_dest(&p, "imap.x", 993).await.is_ok());
        assert_eq!(
            e.authorize_dest(&p, "evil.x", 25)
                .await
                .unwrap_err()
                .close_code,
            4403
        );
    }

    #[tokio::test]
    async fn community_admit_rate_limits() {
        let e = CommunityEdition::new(RelayConfig {
            max_conns_per_ip: 1,
            ..cfg(None, &[])
        });
        assert!(e.admit(&hs()).await.is_ok());
        assert_eq!(e.admit(&hs()).await.unwrap_err().close_code, 4429);
    }

    #[test]
    fn inspects_open_off_by_default() {
        let e = CommunityEdition::new(cfg(None, &[]));
        assert!(!e.inspects_open());
    }

    #[test]
    fn require_tls_allows_clienthello_rejects_plaintext() {
        use crate::handshake::build_client_hello;
        let e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            require_tls: true,
            ..Default::default()
        });
        assert!(e.inspects_open());
        let dest = Dest {
            host: "mail.x".into(),
            port: 993,
        };
        let hello = build_client_hello(0x0303, &[0x1301], None, &[], &[], &[], &[]);
        assert!(matches!(e.inspect_open(&dest, &hello), OpenVerdict::Allow));
        assert!(matches!(
            e.inspect_open(&dest, b"EHLO evil\r\n"),
            OpenVerdict::Reject(_)
        ));
    }

    #[test]
    fn sni_match_accepts_equal_rejects_different() {
        use crate::handshake::build_client_hello;
        let e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            require_sni_match: true,
            ..Default::default()
        });
        let dest = Dest {
            host: "mail.example".into(),
            port: 993,
        };
        let good = build_client_hello(0x0303, &[0x1301], Some("mail.example"), &[], &[], &[], &[]);
        let bad = build_client_hello(0x0303, &[0x1301], Some("evil.example"), &[], &[], &[], &[]);
        assert!(matches!(e.inspect_open(&dest, &good), OpenVerdict::Allow));
        assert!(matches!(e.inspect_open(&dest, &bad), OpenVerdict::Reject(_)));
    }

    #[test]
    fn sni_match_is_case_and_dot_insensitive() {
        use crate::handshake::build_client_hello;
        let e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            require_sni_match: true,
            ..Default::default()
        });
        let dest = Dest {
            host: "Mail.Example".into(),
            port: 993,
        };
        let hello = build_client_hello(0x0303, &[0x1301], Some("mail.example."), &[], &[], &[], &[]);
        assert!(matches!(e.inspect_open(&dest, &hello), OpenVerdict::Allow));
    }

    fn wasmail_hello() -> Vec<u8> {
        crate::handshake::build_client_hello(
            0x0303, &[0x1301, 0x1302], Some("mail.x"), &["h2"],
            &[0x0403, 0x0804], &[0x0304], &[],
        )
    }

    #[test]
    fn ja4_enforce_rejects_unknown_allows_known() {
        let known = "t13d0204h2_1301,1302_000d,002b_0403,0804".to_string();
        let dest = Dest { host: "mail.x".into(), port: 993 };

        let allow_e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            client_ja4: vec![known.clone()],
            ja4_enforce: true,
            ..Default::default()
        });
        assert!(matches!(allow_e.inspect_open(&dest, &wasmail_hello()), OpenVerdict::Allow));

        let deny_e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            client_ja4: vec!["t13d0000_..._..._".to_string()],
            ja4_enforce: true,
            ..Default::default()
        });
        assert!(matches!(deny_e.inspect_open(&dest, &wasmail_hello()), OpenVerdict::Reject(_)));
    }

    #[test]
    fn ja4_observe_allows_unknown() {
        let dest = Dest { host: "mail.x".into(), port: 993 };
        let e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            client_ja4: vec!["nonmatching".to_string()],
            ja4_enforce: false, // observe
            ..Default::default()
        });
        assert!(matches!(e.inspect_open(&dest, &wasmail_hello()), OpenVerdict::Allow));
    }

    #[test]
    fn require_tls_needs_more_on_partial() {
        let e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            require_tls: true,
            ..Default::default()
        });
        let dest = Dest {
            host: "mail.x".into(),
            port: 993,
        };
        // Record header only, promising a longer body.
        let partial = [0x16, 0x03, 0x03, 0x00, 0x40, 0x01];
        assert!(matches!(
            e.inspect_open(&dest, &partial),
            OpenVerdict::NeedMore
        ));
    }
}
