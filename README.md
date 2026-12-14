# ws-relay

> Extracted from the [wasmail](https://github.com/mnaza/wasmail) monorepo as a
> standalone open-source crate (clean copy; git history not carried over).

A generic, wasmail-agnostic **browser ↔ TCP zero-trust relay** over WebSocket.

The relay is deliberately "dumb": it forwards opaque bytes and never inspects or
logs frame contents.  It is designed to be lifted into its own crate/repo when
the time comes.

## How it works

1. The browser opens a WebSocket connection to `ws-relay`.
2. The `Origin` header is checked at the handshake against `RELAY_ORIGINS`
   (empty = allow any). A disallowed Origin is rejected with HTTP 403.
3. A per-IP connection rate limit is enforced. Over the limit → WS close 4429,
   TCP is **never** dialled.
4. The first text frame carries the token **in-band**:
   - `CONNECT <token> <host> <port>` when `RELAY_TOKEN` is set. A missing/wrong
     token → WS close 4401 (no dial).
   - `CONNECT <host> <port>` when no token is configured (back-compat form).
5. `ws-relay` checks `(host, port)` against `RELAY_ALLOW`. Denied → WS close
   4403, TCP is **never** dialled.
6. Allowed → dial TCP, then pipe binary WS frames ↔ raw TCP bytes bidirectionally.

All four gates (Origin, rate limit, token, destination allowlist) are enforced.
The token is sent in the CONNECT frame, **not** in an `Authorization` header.

## Configuration (env vars)

| Variable              | Default                          | Description                                  |
|-----------------------|----------------------------------|----------------------------------------------|
| `RELAY_BIND`          | `127.0.0.1:8081`                 | WebSocket listen address                     |
| `RELAY_ALLOW`         | *(empty = deny-all)*             | Comma-separated `host:port` allowlist; empty rejects every CONNECT |
| `RELAY_ORIGINS`       | *(empty = any)*                  | Comma-separated allowed `Origin` headers     |
| `RELAY_TOKEN`         | *(unset = no check)*             | Token required as the first field of `CONNECT` (in-band) |
| `RELAY_MAX_CONNS_PER_IP` | `20`                          | Per client IP: max connections open at once **and** max new connections per 60 s window |
| `RELAY_CONNECT_TIMEOUT_SECS` | `10`                      | Time allowed after the WS handshake to send `CONNECT` (and the opening bytes when inspection is on); close code `4408` |
| `RELAY_IDLE_TIMEOUT_SECS` | `1800`                       | Close a tunnel after this long with no data either way (`4408`). Keep above the 29-min IMAP IDLE re-issue interval |
| `RELAY_MAX_CONNS`     | `500`                            | Max total concurrent connections             |
| `RELAY_DRAIN_SECS`    | `8`                              | On SIGTERM/SIGINT: stop accepting, let live tunnels finish for up to this long, then exit |
| `RELAY_TRUST_PROXY`   | `false`                          | Key the rate/concurrency limits on the **rightmost** `X-Forwarded-For` entry — the one a single trusted reverse proxy appends (Caddy, nginx `$proxy_add_x_forwarded_for`). **Only enable when the relay is network-isolated behind that proxy** — otherwise XFF is spoofable. |

## Library API

```rust
pub struct RelayConfig {
    pub allow:              HashSet<(String, u16)>,
    pub origins:            Vec<String>,
    pub token:              Option<String>,
    pub max_conns_per_ip:   u32,
    pub max_total_conns:    usize,
    pub trust_proxy:        bool,
}

pub fn parse_allowlist(s: &str) -> HashSet<(String, u16)>;

/// `RelayEdition` is the open-core seam: `run` drives the accept loop
/// entirely through this trait, so a different edition can be substituted
/// without touching the core relay logic. See "Editions" below.
pub trait RelayEdition: Send + Sync { fn edition_name(&self) -> &'static str; /* ...handshake/auth/dest/usage hooks... */ }
pub struct CommunityEdition { /* ... */ }
impl CommunityEdition {
    pub fn new(config: RelayConfig) -> Self;
}

pub async fn run(listener: TcpListener, edition: Arc<dyn RelayEdition>);
```

## Editions

`ws-relay` is built around a `RelayEdition` seam: the core accept loop
(`run`/`handle_connection`) never hard-codes auth, destination policy, or
usage tracking — it calls through a small set of trait hooks. This keeps the
open-source relay fully self-contained while letting a hosted edition reuse
the same core.

- **Community** (this repo, open-source, self-host) — the default and fully
  functional edition for self-hosting. Provides:
  - a single shared token (`RELAY_TOKEN`), checked in-band on the CONNECT frame;
  - a static destination allowlist (`RELAY_ALLOW`);
  - an in-memory, per-IP connection rate limit;
  - usage/connection events logged via `tracing`.

- **Pro / Hosted** (private, not in this repo) — a hosted multi-tenant
  service built by *composing* this crate through the `RelayEdition` trait
  (the OSS relay is a component of Pro, not a fork). It overrides the seam's
  policy hooks to provide, per tenant:
  - **authentication** (`authenticate`) — signed per-tenant tokens in place of
    a single shared token;
  - **destination policy + SSRF hardening** (`authorize_dest`) —
    mail-ports-only, private/reserved-IP blocking, and resolved-IP pinning in
    place of a static allowlist;
  - **shared-store rate limiting** (`authorize_dest`) — per-tenant connection
    limits enforced across the whole fleet, beyond a single process's in-memory
    limiter;
  - **usage metering** (`record_usage`) — per-connection usage records for
    downstream aggregation and billing.

  All four are implemented; the OSS relay is unchanged by them.

## Running

```sh
RELAY_ALLOW="mail.example.com:993" cargo run -p ws-relay
```

## Testing

```sh
cargo test -p ws-relay
```
