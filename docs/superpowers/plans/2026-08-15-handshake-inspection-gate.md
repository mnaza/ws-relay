# Handshake-Inspection Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in, zero-trust handshake-inspection gate to the OSS
`ws-relay` core: peek the opening client bytes, confirm a TLS ClientHello,
optionally bind SNI to the CONNECT host, optionally pin the client's JA4
fingerprint — all from the cleartext handshake, never touching payload.

**Architecture:** Two new `RelayEdition` hooks with default impls
(`inspects_open`/`inspect_open` + `OpenVerdict`). The core pump gains an opening
phase that buffers the first client→server bytes (bounded by `OPENING_CAP`) and
drives the verdict; a new `handshake.rs` module parses the ClientHello;
`CommunityEdition` runs the checks from a new `InspectConfig` (held via a
`with_inspection` builder — `RelayConfig` and `CommunityEdition::new` are
untouched, so `ws-relay-pro` compiles unchanged).

**Tech Stack:** Rust, tokio, tokio-tungstenite. No new dependencies.

## Global Constraints

- OSS `ws-relay` only; **no change to `ws-relay-pro`** this slice (guaranteed by
  default trait methods + unchanged `RelayConfig`/`CommunityEdition::new`).
- **No new runtime dependencies** — hand-rolled ClientHello parser and raw
  `JA4_r` (unhashed); no TLS/hashing crate.
- **Behavior-preserving when off:** when `inspects_open()` is `false` (the
  default, and every path that does not call `with_inspection`), the pump is
  byte-for-byte unchanged and the existing 11 relay integration tests + the
  edition unit tests stay green.
- **Zero-trust:** inspection reads only the ClientHello preamble; on any reject
  **zero bytes** have been written to the upstream; the opening buffer is
  bounded by `OPENING_CAP = 8 * 1024`; never log tunneled payload.
- All rejects are WS close **`4403`** with distinct reasons: `"non-TLS
  payload"`, `"malformed TLS handshake"`, `"handshake too large"`, `"SNI
  mismatch"`, `"client fingerprint not allowed"`.
- Commit trailer on every commit: `Claude-Session: https://claude.ai/code/session_01PDNBnmKeJFNNkYQEutj473`
- Commits only — **no push**, no git remote operations.

## File Structure

- **Create `src/handshake.rs`** — pure, I/O-free TLS ClientHello parsing.
  `HelloParse`, `ClientHello`, `parse_client_hello`; grows across tasks (SNI in
  T2, JA4 fields + `ja4r()` in T3). Holds the shared `#[cfg(test)]` fixture
  builder `build_client_hello`.
- **Modify `src/edition.rs`** — `OpenVerdict` enum; two new trait hooks with
  default impls; `InspectConfig` struct; `CommunityEdition.inspect` field +
  `with_inspection` builder + the two hook impls (detection T1, SNI T2, JA4 T3).
- **Modify `src/lib.rs`** — `mod handshake;`; export `OpenVerdict`,
  `InspectConfig`; `OPENING_CAP` const; the opening-inspection phase in
  `handle_connection` (T1 only).
- **Modify `src/main.rs`** — env parsing into `InspectConfig` +
  `.with_inspection(..)` (T1: `RELAY_REQUIRE_TLS`; T2: `RELAY_REQUIRE_SNI_MATCH`;
  T3: `RELAY_CLIENT_JA4`, `RELAY_JA4_ENFORCE`) + banner line.
- **Modify `tests/relay.rs`** — T1 integration: `with_inspection` spawn helper,
  a byte-counting upstream, allow-path echo + reject-path (plaintext) tests.

---

## Task 1: Opening-inspection plumbing + TLS detection

Adds the seam hooks, the core opening phase, the ClientHello **detection**
parser, `InspectConfig`/`with_inspection`, `RELAY_REQUIRE_TLS`, and end-to-end
integration coverage. After this task the relay can require that the first
tunneled bytes are a TLS ClientHello.

**Files:**
- Create: `src/handshake.rs`
- Modify: `src/edition.rs` (add `OpenVerdict`, trait hooks, `InspectConfig`,
  `CommunityEdition` field/builder/impls)
- Modify: `src/lib.rs` (`mod handshake;`, exports, `OPENING_CAP`, opening phase
  in `handle_connection`)
- Modify: `src/main.rs` (`RELAY_REQUIRE_TLS` env + `with_inspection`)
- Test: `src/handshake.rs` unit tests, `src/edition.rs` unit tests,
  `tests/relay.rs` integration tests

**Interfaces:**
- Consumes: existing `Reject { close_code: u16, reason: String }`,
  `Dest { host: String, port: u16 }`, `RelayEdition`, `CommunityEdition`,
  `RelayConfig` (all in `src/edition.rs`).
- Produces (later tasks rely on these exact names/types):
  - `pub enum HelloParse { Ok(ClientHello), Incomplete, NotTls, Malformed }`
  - `pub struct ClientHello { /* T1: no public fields; T2 adds sni; T3 adds JA4 fields */ }`
  - `pub fn parse_client_hello(buf: &[u8]) -> HelloParse`
  - `pub enum OpenVerdict { Allow, NeedMore, Reject(Reject) }`
  - `RelayEdition::inspects_open(&self) -> bool` (default `false`)
  - `RelayEdition::inspect_open(&self, dest: &Dest, opening: &[u8]) -> OpenVerdict` (default `Allow`)
  - `pub struct InspectConfig { pub require_tls: bool, pub require_sni_match: bool, pub client_ja4: Vec<String>, pub ja4_enforce: bool }` with `pub fn any(&self) -> bool`
  - `CommunityEdition::with_inspection(self, inspect: InspectConfig) -> Self`
  - `#[cfg(test)] pub(crate) fn build_client_hello(...)` fixture builder (signature below)

- [ ] **Step 1: Create `src/handshake.rs` with the detection parser and a failing test**

Create `src/handshake.rs`:

```rust
//! Minimal, dependency-free TLS ClientHello parsing for the handshake gate.
//!
//! Reads only the cleartext handshake preamble (record header + ClientHello).
//! Never decrypts and never inspects tunneled payload. Every length read is
//! bounds-checked: malformed input yields `Malformed`/`Incomplete`, never a
//! panic.

/// Outcome of parsing accumulated opening bytes as a TLS ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub enum HelloParse {
    /// A complete, well-formed ClientHello.
    Ok(ClientHello),
    /// Framing is valid so far but more bytes are needed for a full record.
    Incomplete,
    /// The leading bytes are not a TLS handshake record — not TLS at all.
    NotTls,
    /// Looked like TLS but the framing is broken (or not a ClientHello).
    Malformed,
}

/// Parsed ClientHello. Fields are added in later tasks (SNI, JA4 inputs).
#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello {}

/// Parse `buf` (accumulated client→server bytes) as a single-record TLS
/// ClientHello. Detection only: validates record + handshake framing.
pub fn parse_client_hello(buf: &[u8]) -> HelloParse {
    // Record type: 0x16 = handshake. A different first byte is never TLS.
    match buf.first() {
        None => return HelloParse::Incomplete,
        Some(&0x16) => {}
        Some(_) => return HelloParse::NotTls,
    }
    if buf.len() < 5 {
        return HelloParse::Incomplete;
    }
    // Record version major must be 0x03 (SSL3/TLS1.x record layer).
    if buf[1] != 0x03 {
        return HelloParse::NotTls;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if rec_len < 4 {
        return HelloParse::Malformed; // too small to hold a handshake header
    }
    if buf.len() < 5 + rec_len {
        return HelloParse::Incomplete;
    }
    let body = &buf[5..5 + rec_len];
    // Handshake message type: 0x01 = ClientHello.
    if body[0] != 0x01 {
        return HelloParse::Malformed; // TLS handshake, but not a ClientHello
    }
    let hs_len = u32::from_be_bytes([0, body[1], body[2], body[3]]) as usize;
    if body.len() < 4 + hs_len {
        return HelloParse::Malformed; // handshake claims more than the record holds
    }
    HelloParse::Ok(ClientHello {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_a_clienthello() {
        // record: 0x16, ver 0x0303, len 6; body: hs 0x01, hs_len 2, 2 bytes.
        let hello = [0x16, 0x03, 0x03, 0x00, 0x06, 0x01, 0x00, 0x00, 0x02, 0xAA, 0xBB];
        assert_eq!(parse_client_hello(&hello), HelloParse::Ok(ClientHello {}));
    }

    #[test]
    fn plaintext_is_not_tls() {
        assert_eq!(parse_client_hello(b"EHLO evil\r\n"), HelloParse::NotTls);
    }

    #[test]
    fn truncated_record_is_incomplete() {
        // Declares a 6-byte record body but only 2 bytes present.
        let partial = [0x16, 0x03, 0x03, 0x00, 0x06, 0x01];
        assert_eq!(parse_client_hello(&partial), HelloParse::Incomplete);
    }

    #[test]
    fn empty_is_incomplete() {
        assert_eq!(parse_client_hello(&[]), HelloParse::Incomplete);
    }

    #[test]
    fn tls_but_not_clienthello_is_malformed() {
        // Handshake record whose message type is 0x02 (ServerHello), not 0x01.
        let sh = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(parse_client_hello(&sh), HelloParse::Malformed);
    }
}
```

- [ ] **Step 2: Run the parser tests to verify they pass**

Run: `cargo test -p ws-relay --lib handshake`
Expected: all 5 `handshake::tests` pass. (This module is self-contained, so the
tests pass immediately — they lock the detection contract the rest of the task
builds on.)

- [ ] **Step 3: Wire `handshake` into the crate and add the shared fixture builder**

In `src/lib.rs`, add the module declaration next to `pub mod edition;`:

```rust
mod handshake;
```

Append the shared test-fixture builder to `src/handshake.rs`'s `tests` scope so
edition and integration tests can build ClientHellos. Place it as a
`pub(crate)` item guarded by `#[cfg(test)]` (outside the inner `mod tests`):

```rust
/// Test-only ClientHello builder shared across tasks. `sni` adds a server_name
/// extension (T2); `ciphers`/`exts`/`sig_algs`/`alpn`/`supported_versions` feed
/// JA4 (T3). All extensions are appended in the given order.
#[cfg(test)]
pub(crate) fn build_client_hello(
    legacy_version: u16,
    ciphers: &[u16],
    sni: Option<&str>,
    alpn: &[&str],
    sig_algs: &[u16],
    supported_versions: &[u16],
    extra_ext_types: &[u16],
) -> Vec<u8> {
    fn be16(v: u16) -> [u8; 2] { v.to_be_bytes() }

    // --- extensions block ---
    let mut exts: Vec<u8> = Vec::new();
    let mut push_ext = |exts: &mut Vec<u8>, ty: u16, data: &[u8]| {
        exts.extend_from_slice(&be16(ty));
        exts.extend_from_slice(&be16(data.len() as u16));
        exts.extend_from_slice(data);
    };
    if let Some(name) = sni {
        // server_name_list: entry = type(0) + len(2) + host.
        let mut list = Vec::new();
        list.push(0u8);
        list.extend_from_slice(&be16(name.len() as u16));
        list.extend_from_slice(name.as_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(&be16(list.len() as u16));
        data.extend_from_slice(&list);
        push_ext(&mut exts, 0x0000, &data);
    }
    if !sig_algs.is_empty() {
        let mut list = Vec::new();
        for s in sig_algs { list.extend_from_slice(&be16(*s)); }
        let mut data = Vec::new();
        data.extend_from_slice(&be16(list.len() as u16));
        data.extend_from_slice(&list);
        push_ext(&mut exts, 0x000d, &data);
    }
    if !supported_versions.is_empty() {
        let mut list = Vec::new();
        for v in supported_versions { list.extend_from_slice(&be16(*v)); }
        let mut data = Vec::new();
        data.push(list.len() as u8); // 1-byte list length
        data.extend_from_slice(&list);
        push_ext(&mut exts, 0x002b, &data);
    }
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for p in alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut data = Vec::new();
        data.extend_from_slice(&be16(list.len() as u16));
        data.extend_from_slice(&list);
        push_ext(&mut exts, 0x0010, &data);
    }
    for ty in extra_ext_types {
        push_ext(&mut exts, *ty, &[]);
    }

    // --- ClientHello body ---
    let mut body = Vec::new();
    body.extend_from_slice(&be16(legacy_version));
    body.extend_from_slice(&[0u8; 32]); // random
    body.push(0u8); // session_id length 0
    body.extend_from_slice(&be16((ciphers.len() * 2) as u16));
    for c in ciphers { body.extend_from_slice(&be16(*c)); }
    body.push(1u8); // compression methods length
    body.push(0u8); // null compression
    body.extend_from_slice(&be16(exts.len() as u16));
    body.extend_from_slice(&exts);

    // --- handshake header ---
    let mut hs = Vec::new();
    hs.push(0x01u8); // ClientHello
    let l = body.len();
    hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
    hs.extend_from_slice(&body);

    // --- record header ---
    let mut rec = Vec::new();
    rec.push(0x16u8);
    rec.extend_from_slice(&[0x03, 0x03]);
    rec.extend_from_slice(&be16(hs.len() as u16));
    rec.extend_from_slice(&hs);
    rec
}
```

- [ ] **Step 4: Add `OpenVerdict`, `InspectConfig`, and the seam hooks to `src/edition.rs`**

Add the enum and config near the top of `src/edition.rs` (after the existing
`use` block):

```rust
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
```

Add the two hooks to the `RelayEdition` trait **with default impls** (so
`ProEdition` in `ws-relay-pro` compiles unchanged):

```rust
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
```

- [ ] **Step 5: Give `CommunityEdition` the inspect field, builder, and detection impl (write failing tests first)**

Add to `CommunityEdition`'s definition and `new`, plus the builder and hook
impls. Change the struct to:

```rust
pub struct CommunityEdition {
    config: RelayConfig,
    limiter: Limiter,
    inspect: InspectConfig,
}
```

In `impl CommunityEdition`, set the field in `new` and add the builder:

```rust
    pub fn new(config: RelayConfig) -> Self {
        let limiter = Limiter::new(config.max_conns_per_ip, RATE_LIMIT_WINDOW);
        Self { config, limiter, inspect: InspectConfig::default() }
    }

    /// Opt into handshake inspection (OSS binary uses this; unset = off).
    pub fn with_inspection(mut self, inspect: InspectConfig) -> Self {
        self.inspect = inspect;
        self
    }
```

In `impl RelayEdition for CommunityEdition`, override the two hooks (detection
only this task):

```rust
    fn inspects_open(&self) -> bool {
        self.inspect.any()
    }

    fn inspect_open(&self, _dest: &Dest, opening: &[u8]) -> OpenVerdict {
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
            // Detection passed. SNI (T2) and JA4 (T3) checks slot in here.
            HelloParse::Ok(_hello) => OpenVerdict::Allow,
        }
    }
```

Add unit tests to `src/edition.rs`'s `tests` module (extend the existing one):

```rust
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
        let dest = Dest { host: "mail.x".into(), port: 993 };
        let hello = build_client_hello(0x0303, &[0x1301], None, &[], &[], &[], &[]);
        assert!(matches!(e.inspect_open(&dest, &hello), OpenVerdict::Allow));
        assert!(matches!(
            e.inspect_open(&dest, b"EHLO evil\r\n"),
            OpenVerdict::Reject(_)
        ));
    }

    #[test]
    fn require_tls_needs_more_on_partial() {
        let e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            require_tls: true,
            ..Default::default()
        });
        let dest = Dest { host: "mail.x".into(), port: 993 };
        // Record header only, promising a longer body.
        let partial = [0x16, 0x03, 0x03, 0x00, 0x40, 0x01];
        assert!(matches!(e.inspect_open(&dest, &partial), OpenVerdict::NeedMore));
    }
```

- [ ] **Step 6: Run edition tests to verify they fail, then pass**

Run: `cargo test -p ws-relay --lib edition`
Expected: after Steps 4–5 they compile and pass; the three new tests exercise
default-off, allow/reject, and NeedMore. If they fail to compile before Step 5's
impls exist, that is the expected RED. Fix by completing Step 5.

- [ ] **Step 7: Export the new public types from `src/lib.rs`**

Extend the `pub use edition::{...}` list to add `InspectConfig` and
`OpenVerdict`:

```rust
pub use edition::{
    AdmitGuard, Authed, CommunityEdition, ConnectRequest, Dest, HandshakeCtx, InspectConfig,
    OpenVerdict, Principal, Reject, RelayEdition, UsageEvent, UsagePhase,
};
```

Add the cap constant near `RATE_LIMIT_WINDOW`:

```rust
/// Hard cap on bytes buffered while inspecting the opening handshake. Larger
/// than any legitimate ClientHello; exceeding it is treated as non-TLS.
const OPENING_CAP: usize = 8 * 1024;
```

- [ ] **Step 8: Insert the opening-inspection phase in `handle_connection`**

In `src/lib.rs`, immediately after `let (mut tcp_rx, mut tcp_tx) =
tcp.into_split();` and **before** the `edition.record_usage(... Open ...)` call,
insert the opening phase. Also **remove** the `let mut bytes_up: u64 = 0;` line
from the pump section (it moves here so buffered bytes are counted):

```rust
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
            match ws_rx.next().await {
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
```

Then in the pump section, delete the now-duplicate declaration so only these
remain:

```rust
    let mut bytes_down: u64 = 0; // upstream TCP → WS client
    let mut buf = vec![0u8; 65536];
```

- [ ] **Step 9: Verify the crate builds and existing tests are unaffected**

Run: `cargo test -p ws-relay`
Expected: compiles; all existing integration + unit tests pass (they never call
`with_inspection`, so `inspects_open()` is `false` and the pump is unchanged).

- [ ] **Step 10: Add integration tests for the opening phase in `tests/relay.rs`**

Add an inspection-aware spawn helper, a byte-counting upstream, and two tests.
Add to the imports at the top: `use ws_relay::{... InspectConfig ...};` (extend
the existing `use ws_relay::{...}` line).

```rust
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
    // record 0x16, ver 0x0303, len 6; body: hs 0x01, hs_len 2, 2 payload bytes.
    vec![0x16, 0x03, 0x03, 0x00, 0x06, 0x01, 0x00, 0x00, 0x02, 0xAA, 0xBB]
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
        InspectConfig { require_tls: true, ..Default::default() },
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
        InspectConfig { require_tls: true, ..Default::default() },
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
            Ok(Message::Close(Some(frame))) => { code = Some(u16::from(frame.code)); break; }
            Ok(Message::Close(None)) | Err(_) => break,
            _ => {}
        }
    }
    assert_eq!(code, Some(4403), "expected 4403 for plaintext, got {code:?}");
    let received = up_rx.await.expect("counting server dropped");
    assert_eq!(received, 0, "upstream must receive zero bytes on reject");
}
```

- [ ] **Step 11: Run the full test suite**

Run: `cargo test -p ws-relay`
Expected: all tests pass, including the two new integration tests (13 total
integration + the handshake/edition unit tests).

- [ ] **Step 12: Wire `RELAY_REQUIRE_TLS` into `src/main.rs`**

Add env parsing and apply the builder. After the `trust_proxy` parse, add:

```rust
    let require_tls: bool = std::env::var("RELAY_REQUIRE_TLS")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let inspect = ws_relay::InspectConfig {
        require_tls,
        require_sni_match: false,
        client_ja4: Vec::new(),
        ja4_enforce: false,
    };
```

Change the edition construction to apply it:

```rust
    let edition: Arc<dyn RelayEdition> =
        Arc::new(CommunityEdition::new((*config).clone()).with_inspection(inspect));
```

Add a banner line after the existing `eprintln!` block:

```rust
    eprintln!("ws-relay: require_tls={require_tls}");
```

Also add a doc line to the header comment block listing `RELAY_REQUIRE_TLS`.
Import stays via the fully-qualified `ws_relay::InspectConfig` used above (no
`use` change required).

- [ ] **Step 13: Verify the binary builds and commit**

Run: `cargo build -p ws-relay && cargo test -p ws-relay`
Expected: clean build, all tests green.

```bash
git add src/handshake.rs src/edition.rs src/lib.rs src/main.rs tests/relay.rs
git commit -m "feat(relay): opt-in opening-handshake inspection + TLS detection

New RelayEdition hooks inspects_open/inspect_open (+OpenVerdict, default impls
so ws-relay-pro is unchanged); core opening phase buffers the first client
bytes (OPENING_CAP-bounded) and forwards none upstream until Allow; handshake.rs
ClientHello detection; InspectConfig + CommunityEdition::with_inspection;
RELAY_REQUIRE_TLS. Off by default — pump unchanged when disabled.

Claude-Session: https://claude.ai/code/session_01PDNBnmKeJFNNkYQEutj473"
```

---

## Task 2: SNI extraction + SNI==CONNECT-host binding

Extends the parser to pull the ClientHello SNI and adds the
`RELAY_REQUIRE_SNI_MATCH` check: the SNI must equal the CONNECT host
(case-insensitive, trailing-dot-normalized). Closes domain-fronting through an
allowed host.

**Files:**
- Modify: `src/handshake.rs` (add `sni` to `ClientHello`; walk the body)
- Modify: `src/edition.rs` (SNI branch in `inspect_open`)
- Modify: `src/main.rs` (`RELAY_REQUIRE_SNI_MATCH` env)
- Test: `src/handshake.rs`, `src/edition.rs` unit tests

**Interfaces:**
- Consumes: `HelloParse`, `ClientHello`, `parse_client_hello`, `build_client_hello`,
  `InspectConfig`, `OpenVerdict`, `Dest` from Task 1.
- Produces:
  - `ClientHello { pub sni: Option<String> }` (new public field)
  - `inspect_open` now rejects `4403 "SNI mismatch"` when `require_sni_match`
    and the SNI differs from `dest.host`.

- [ ] **Step 1: Write a failing SNI-extraction test in `src/handshake.rs`**

Add to `handshake::tests`:

```rust
    #[test]
    fn extracts_sni() {
        let hello = build_client_hello(0x0303, &[0x1301], Some("mail.example"), &[], &[], &[], &[]);
        match parse_client_hello(&hello) {
            HelloParse::Ok(ch) => assert_eq!(ch.sni.as_deref(), Some("mail.example")),
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn sni_absent_is_none() {
        let hello = build_client_hello(0x0303, &[0x1301], None, &[], &[], &[], &[]);
        match parse_client_hello(&hello) {
            HelloParse::Ok(ch) => assert!(ch.sni.is_none()),
            other => panic!("expected Ok, got {other:?}"),
        }
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p ws-relay --lib handshake`
Expected: FAIL to compile — `ClientHello` has no `sni` field.

- [ ] **Step 3: Add `sni` to `ClientHello` and walk the body**

Change the struct and add a body walk. Replace `ClientHello {}` with:

```rust
#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// The server_name (SNI) from the ClientHello, if present.
    pub sni: Option<String>,
}
```

In `parse_client_hello`, replace the final `HelloParse::Ok(ClientHello {})`
with a walk of the ClientHello body to extract SNI. The ClientHello message is
`body[4..4 + hs_len]`:

```rust
    let msg = &body[4..4 + hs_len];
    match parse_ch_body(msg) {
        Some(sni) => HelloParse::Ok(ClientHello { sni }),
        None => HelloParse::Malformed,
    }
}

/// Walk the ClientHello message body, returning `Some(sni_option)` when the
/// framing is well-formed (SNI may still be absent → `Some(None)`), or `None`
/// when any length runs past the buffer (malformed).
fn parse_ch_body(msg: &[u8]) -> Option<Option<String>> {
    let mut p = 0usize;
    // client_version(2) + random(32)
    p = p.checked_add(34)?;
    if p > msg.len() { return None; }
    // session_id: 1-byte length + data
    let sid_len = *msg.get(p)? as usize; p += 1;
    p = p.checked_add(sid_len)?;
    if p > msg.len() { return None; }
    // cipher_suites: 2-byte length + data
    let cs_len = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]) as usize; p += 2;
    p = p.checked_add(cs_len)?;
    if p > msg.len() { return None; }
    // compression_methods: 1-byte length + data
    let cm_len = *msg.get(p)? as usize; p += 1;
    p = p.checked_add(cm_len)?;
    if p > msg.len() { return None; }
    // extensions: optional. If absent, no SNI.
    if p == msg.len() { return Some(None); }
    let ext_total = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]) as usize; p += 2;
    let ext_end = p.checked_add(ext_total)?;
    if ext_end > msg.len() { return None; }
    let mut sni = None;
    while p + 4 <= ext_end {
        let ty = u16::from_be_bytes([msg[p], msg[p + 1]]);
        let len = u16::from_be_bytes([msg[p + 2], msg[p + 3]]) as usize;
        p += 4;
        if p + len > ext_end { return None; }
        let data = &msg[p..p + len];
        if ty == 0x0000 {
            sni = parse_sni(data);
        }
        p += len;
    }
    Some(sni)
}

/// Parse the server_name extension data, returning the first host_name.
fn parse_sni(data: &[u8]) -> Option<String> {
    if data.len() < 2 { return None; }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list = data.get(2..2 + list_len)?;
    let mut p = 0usize;
    while p + 3 <= list.len() {
        let name_type = list[p];
        let nlen = u16::from_be_bytes([list[p + 1], list[p + 2]]) as usize;
        p += 3;
        let name = list.get(p..p + nlen)?;
        if name_type == 0x00 {
            return String::from_utf8(name.to_vec()).ok();
        }
        p += nlen;
    }
    None
}
```

- [ ] **Step 4: Run parser tests to verify pass**

Run: `cargo test -p ws-relay --lib handshake`
Expected: all handshake tests pass, including the two new SNI tests and the
unchanged detection tests.

- [ ] **Step 5: Add the SNI-match check to `inspect_open` (failing test first)**

Add to `edition::tests`:

```rust
    #[test]
    fn sni_match_accepts_equal_rejects_different() {
        use crate::handshake::build_client_hello;
        let e = CommunityEdition::new(cfg(None, &[])).with_inspection(InspectConfig {
            require_sni_match: true,
            ..Default::default()
        });
        let dest = Dest { host: "mail.example".into(), port: 993 };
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
        let dest = Dest { host: "Mail.Example".into(), port: 993 };
        let hello = build_client_hello(0x0303, &[0x1301], Some("mail.example."), &[], &[], &[], &[]);
        assert!(matches!(e.inspect_open(&dest, &hello), OpenVerdict::Allow));
    }
```

Run: `cargo test -p ws-relay --lib edition` — Expected: FAIL (no SNI check yet).

- [ ] **Step 6: Implement the SNI branch**

In `CommunityEdition::inspect_open`, replace the `HelloParse::Ok(_hello)` arm
with a version that runs the SNI check:

```rust
            HelloParse::Ok(hello) => {
                if self.inspect.require_sni_match {
                    let host_ok = hello
                        .sni
                        .as_deref()
                        .map(|s| sni_eq(s, &_dest.host))
                        .unwrap_or(false);
                    if !host_ok {
                        return OpenVerdict::Reject(Reject {
                            close_code: 4403,
                            reason: "SNI mismatch".into(),
                        });
                    }
                }
                // JA4 (T3) slots in here.
                OpenVerdict::Allow
            }
```

Rename the `_dest` parameter to `dest` in the `inspect_open` signature (it is
now used). Add the comparison helper as a free function in `src/edition.rs`:

```rust
/// Case-insensitive, trailing-dot-normalized hostname equality.
fn sni_eq(a: &str, b: &str) -> bool {
    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
}
```

- [ ] **Step 7: Run edition tests to verify pass**

Run: `cargo test -p ws-relay --lib edition`
Expected: all pass, including the two SNI tests.

- [ ] **Step 8: Wire `RELAY_REQUIRE_SNI_MATCH` into `src/main.rs`**

Add the env parse alongside `require_tls`:

```rust
    let require_sni_match: bool = std::env::var("RELAY_REQUIRE_SNI_MATCH")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
```

Set the field in the `InspectConfig` literal:

```rust
        require_sni_match,
```

Update the banner line to `require_tls={require_tls} require_sni_match={require_sni_match}`
and add `RELAY_REQUIRE_SNI_MATCH` to the header doc comment.

- [ ] **Step 9: Build, test, commit**

Run: `cargo test -p ws-relay`
Expected: all green.

```bash
git add src/handshake.rs src/edition.rs src/main.rs
git commit -m "feat(relay): SNI extraction + SNI==CONNECT-host binding

parse_client_hello now walks the ClientHello body and extracts SNI (bounds-
checked, no panics); RELAY_REQUIRE_SNI_MATCH rejects 4403 when the SNI differs
from the CONNECT host (case-insensitive, trailing-dot-normalized). Closes
domain-fronting through an allowed host.

Claude-Session: https://claude.ai/code/session_01PDNBnmKeJFNNkYQEutj473"
```

---

## Task 3: JA4 client-fingerprint pin (observe / enforce)

Extends the parser to collect the JA4 inputs, adds `ClientHello::ja4r()` (raw,
unhashed JA4 — no crypto dependency), and the `RELAY_CLIENT_JA4` allowlist with
`RELAY_JA4_ENFORCE` observe/enforce modes.

**Files:**
- Modify: `src/handshake.rs` (collect ciphers/exts/alpn/versions/sig_algs;
  `ja4r()`; GREASE strip)
- Modify: `src/edition.rs` (JA4 branch in `inspect_open`)
- Modify: `src/main.rs` (`RELAY_CLIENT_JA4`, `RELAY_JA4_ENFORCE` env)
- Test: `src/handshake.rs` (JA4 vector), `src/edition.rs` (observe/enforce)

**Interfaces:**
- Consumes: everything from Tasks 1–2.
- Produces:
  - `ClientHello` gains `pub tls_version: u16`, `pub ciphers: Vec<u16>`,
    `pub ext_types: Vec<u16>`, `pub alpn: Vec<String>`, `pub sig_algs: Vec<u16>`.
  - `ClientHello::ja4r(&self) -> String` — the raw JA4 fingerprint.
  - `inspect_open` runs the JA4 pin: observe (log, allow) or enforce (reject
    `4403 "client fingerprint not allowed"`).

- [ ] **Step 1: Write a failing JA4 vector test**

Add to `handshake::tests`. This vector fully pins the algorithm:

```rust
    #[test]
    fn ja4r_known_vector() {
        // ciphers [1301,1302]; exts: SNI(0000), sig_algs(000d)=[0403,0804],
        // supported_versions(002b)=[0304], ALPN(0010)=["h2"].
        let hello = build_client_hello(
            0x0303,
            &[0x1301, 0x1302],
            Some("mail.x"),
            &["h2"],
            &[0x0403, 0x0804],
            &[0x0304],
            &[],
        );
        let ch = match parse_client_hello(&hello) {
            HelloParse::Ok(ch) => ch,
            other => panic!("expected Ok, got {other:?}"),
        };
        // t=tcp; version 13 (from supported_versions 0x0304); SNI present -> d;
        // 2 ciphers -> 02; 4 extensions -> 04; ALPN "h2" -> h2.
        // ciphers sorted: 1301,1302. exts minus SNI(0000)&ALPN(0010) sorted:
        // 000d,002b. sig_algs in order: 0403,0804.
        assert_eq!(ch.ja4r(), "t13d0204h2_1301,1302_000d,002b_0403,0804");
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p ws-relay --lib handshake`
Expected: FAIL to compile — no `ja4r` method / no JA4 fields.

- [ ] **Step 3: Collect JA4 inputs in the parser**

Extend `ClientHello`:

```rust
#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub sni: Option<String>,
    /// Effective TLS version: max of supported_versions (if present) else
    /// legacy client_version.
    pub tls_version: u16,
    /// Cipher suites in wire order, GREASE stripped.
    pub ciphers: Vec<u16>,
    /// Extension types in wire order, GREASE stripped.
    pub ext_types: Vec<u16>,
    /// ALPN protocol strings in order.
    pub alpn: Vec<String>,
    /// signature_algorithms in wire order.
    pub sig_algs: Vec<u16>,
}
```

Rework the body walk to collect these. Replace `parse_ch_body` so it returns the
full struct's inputs. Change its signature to return
`Option<ClientHello>` and build the struct inside (keeping the existing
bounds-check discipline). Add a GREASE helper and the extension sub-parsers:

```rust
/// The 16 GREASE values are 0x0A0A, 0x1A1A, … 0xFA FA.
fn is_grease(v: u16) -> bool {
    let hi = (v >> 8) as u8;
    let lo = (v & 0xff) as u8;
    hi == lo && (hi & 0x0f) == 0x0a
}
```

In the walk, capture `legacy_version = u16::from_be_bytes([msg[0], msg[1]])`
before advancing; collect ciphers (GREASE-stripped) from the cipher_suites
block; and for each extension record its type (GREASE-stripped) into
`ext_types`, and parse the bodies of `0x0000` (SNI, as before), `0x0010` (ALPN),
`0x000d` (sig_algs), `0x002b` (supported_versions). Compute:

```rust
    let tls_version = supported_versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(legacy_version);
```

ALPN parse (extension `0x0010` data): 2-byte list length, then entries of
1-byte length + bytes; push each as a `String` (lossy-safe via
`String::from_utf8(..).ok()`, skip non-UTF8). sig_algs parse (extension
`0x000d`): 2-byte list length then 2-byte entries. Every `get`/slice stays
bounds-checked exactly like `parse_ch_body`; any overrun → the walk returns
`None` → `HelloParse::Malformed`.

Add the `ja4r` method:

```rust
impl ClientHello {
    /// Raw (unhashed) JA4 fingerprint — no crypto dependency, human-readable.
    pub fn ja4r(&self) -> String {
        fn ver(v: u16) -> &'static str {
            match v {
                0x0304 => "13",
                0x0303 => "12",
                0x0302 => "11",
                0x0301 => "10",
                0x0300 => "s3",
                _ => "00",
            }
        }
        let sni_flag = if self.sni.is_some() { 'd' } else { 'i' };
        let nc = self.ciphers.len().min(99);
        let ne = self.ext_types.len().min(99);
        let alpn = match self.alpn.first() {
            Some(p) if !p.is_empty() => {
                let b = p.as_bytes();
                format!("{}{}", b[0] as char, b[b.len() - 1] as char)
            }
            _ => "00".to_string(),
        };
        let ja4_a = format!("t{}{}{:02}{:02}{}", ver(self.tls_version), sni_flag, nc, ne, alpn);

        let mut ciphers = self.ciphers.clone();
        ciphers.sort_unstable();
        let ja4_b = ciphers.iter().map(|c| format!("{c:04x}")).collect::<Vec<_>>().join(",");

        // Extensions excluding SNI (0x0000) and ALPN (0x0010), sorted.
        let mut exts: Vec<u16> = self
            .ext_types
            .iter()
            .copied()
            .filter(|t| *t != 0x0000 && *t != 0x0010)
            .collect();
        exts.sort_unstable();
        let ja4_c_ext = exts.iter().map(|e| format!("{e:04x}")).collect::<Vec<_>>().join(",");
        let ja4_c_sig = self.sig_algs.iter().map(|s| format!("{s:04x}")).collect::<Vec<_>>().join(",");

        format!("{ja4_a}_{ja4_b}_{ja4_c_ext}_{ja4_c_sig}")
    }
}
```

Note: the extension **count** `ne` includes SNI and ALPN (all extensions);
only the JA4_c **list** excludes them — matching the vector in Step 1.

- [ ] **Step 4: Run parser + JA4 tests to verify pass**

Run: `cargo test -p ws-relay --lib handshake`
Expected: all pass, including `ja4r_known_vector` and the unchanged SNI +
detection tests. If the vector differs, fix the parser/`ja4r` (do not edit the
expected string — it is the spec).

- [ ] **Step 5: Add observe/enforce tests to `edition.rs` (failing first)**

```rust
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
```

Run: `cargo test -p ws-relay --lib edition` — Expected: FAIL (no JA4 branch yet).

- [ ] **Step 6: Implement the JA4 branch**

In `inspect_open`, extend the `HelloParse::Ok(hello)` arm — after the SNI check,
before the final `OpenVerdict::Allow`:

```rust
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
```

- [ ] **Step 7: Run edition tests to verify pass**

Run: `cargo test -p ws-relay --lib edition`
Expected: all pass, including enforce-reject/allow and observe-allow.

- [ ] **Step 8: Wire `RELAY_CLIENT_JA4` + `RELAY_JA4_ENFORCE` into `src/main.rs`**

```rust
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
```

Set both fields in the `InspectConfig` literal (`client_ja4`, `ja4_enforce`).
Extend the banner: `... ja4_pins={} ja4_enforce={ja4_enforce}` with
`inspect.client_ja4.len()`. Add both vars to the header doc comment.

- [ ] **Step 9: Build, test, commit**

Run: `cargo test -p ws-relay && cargo build -p ws-relay`
Expected: all green, clean build.

```bash
git add src/handshake.rs src/edition.rs src/main.rs
git commit -m "feat(relay): JA4 client-fingerprint pin (observe/enforce)

parse_client_hello now collects JA4 inputs (ciphers/extensions/ALPN/versions/
sig_algs, GREASE-stripped); ClientHello::ja4r() builds the raw (unhashed) JA4 —
no crypto dep. RELAY_CLIENT_JA4 pins the client fingerprint; RELAY_JA4_ENFORCE
toggles observe (log, allow) vs enforce (reject 4403). Completes the
handshake-inspection gate.

Claude-Session: https://claude.ai/code/session_01PDNBnmKeJFNNkYQEutj473"
```

---

## Self-Review

**Spec coverage:**
- Seam hooks + default impls (no pro change) → T1 Steps 4, 13; spec "Seam
  extension". ✓
- Core opening phase (buffer, cap, NeedMore, flush-on-Allow, reject-drops-
  upstream) → T1 Steps 7–8; spec "Opening-inspection phase". ✓
- Zero-bytes-upstream-on-reject invariant → T1 Step 10 test 13. ✓
- Behavior-preserving when off → T1 Step 9; spec principle. ✓
- `RELAY_REQUIRE_TLS` detection → T1. `RELAY_REQUIRE_SNI_MATCH` → T2.
  `RELAY_CLIENT_JA4` + `RELAY_JA4_ENFORCE` → T3. ✓ (spec config table)
- Detection-implied-by-deeper-checks → parser returns NotTls/Malformed before
  the SNI/JA4 branches run, so any enabled check rejects non-TLS. ✓
- `InspectConfig` not in `RelayConfig`; `with_inspection` builder → T1 Steps
  4–5. ✓
- No new deps; raw `JA4_r` (no hashing) → T3 Step 3. ✓
- Parser robustness (bounds-checked, no panics) → `parse_ch_body`/`parse_sni`
  every length checked; malformed → `Malformed`. ✓
- Reject codes all 4403 with distinct reasons → T1/T2/T3. ✓

**Placeholder scan:** No TBD/TODO; every code step carries real code; every test
step names the exact `cargo test` filter and expected result.

**Type consistency:** `OpenVerdict`, `HelloParse`, `ClientHello`,
`InspectConfig`, `parse_client_hello`, `build_client_hello`, `with_inspection`,
`inspects_open`, `inspect_open`, `ja4r`, `sni_eq`, `is_grease` are used with the
same signatures across tasks. `ClientHello` grows additively (T1 empty → T2
`sni` → T3 JA4 fields); every constructor is inside `parse_client_hello`, so no
external literal breaks. `build_client_hello`'s 7-arg signature is fixed in T1
and all later call sites match.

**Deferred (from spec, not built here):** byte-volume/rate quotas; per-tenant
JA4 in Pro; wasmail-fingerprint capture runbook; optional JA4 crate.
