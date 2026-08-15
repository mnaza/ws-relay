# ws-relay handshake-inspection gate — design

**Repo:** `ws-relay` (OSS core). **Status:** design, pending review.

## Context & motivation

`ws-relay` is a dumb browser↔TCP relay: after four handshake-time gates
(Origin, per-IP rate limit, in-band token, destination allowlist) it dials
the upstream and splices opaque bytes both ways, never inspecting payload.

That opacity is the point (zero-trust — the relay carries only TLS ciphertext
for wasmail's in-browser mail client), but it also means the relay is, to an
abuser, a generic TCP proxy: nothing today forces the tunneled bytes to be
TLS. A caller could push plaintext through it — plaintext-SMTP spam on a mail
port, or any non-mail protocol — and use the relay's IP as an open conduit.
The operational risk is **the relay's own IP reputation**: connections egress
from the relay's IP, so an abuser tunneling spam gets *the relay* blacklisted,
which then breaks legitimate users whose mail providers reject the relay's IP.

wasmail speaks **implicit TLS only** (defaults `:993` IMAPS, `:465` SMTPS; no
STARTTLS anywhere in the codebase). Under implicit TLS the very first bytes
the client sends are a TLS **ClientHello** — cleartext on the wire by design.
That gives the relay a cheap, zero-trust-preserving opportunity to verify, at
connection open, that what it is about to tunnel really is a TLS handshake
from the expected client — without ever decrypting anything.

## Goal

Add an **opt-in handshake-inspection gate** to the OSS core: when enabled, the
relay peeks the first client→server bytes, confirms they are a TLS ClientHello,
optionally binds the ClientHello's SNI to the CONNECT destination, and
optionally pins the client's TLS fingerprint (JA4) to an operator-configured
allowlist. All three checks read only the cleartext handshake preamble; the
tunneled payload is never touched.

## Non-goals

- **No content inspection.** Everything after the ClientHello stays opaque.
  The gate reads only the handshake preamble that is already cleartext on the
  wire; it never decrypts.
- **No STARTTLS support.** Explicit-TLS ports (`:587`, `:143`, `:25`) begin in
  plaintext and would require parsing the mail protocol — that breaks the dumb
  relay. wasmail does not use them; out of scope.
- **Does not stop spam sent *inside* a legitimate TLS session.** A caller with
  valid credentials at a real provider can send spam through a genuine TLS
  tunnel; that ciphertext is indistinguishable from real mail and belongs to
  the destination provider's anti-abuse, not the relay. The gate stops
  plaintext tunneling and non-wasmail clients — not authenticated in-TLS abuse.
- **No behavioral/volume analysis in this slice.** Byte-volume quotas and
  connection-rate shaping are a separate axis (partly the Pro rate-limiter);
  deferred (see Future).

## Design principles

- **Composition through the seam.** The gate is a new pair of `RelayEdition`
  hooks; `CommunityEdition` implements them from config. A future Pro edition
  can override with per-tenant fingerprint allowlists without touching core.
- **Zero behavior change when off.** All checks default off. When no check is
  enabled the edition reports "no inspection needed" and the pump splices
  exactly as today — the opening bytes are never buffered.
- **Zero-trust preserved.** The gate reads only the TLS record header and the
  ClientHello (record type, versions, SNI, cipher/extension lists) — all
  cleartext, visible to any on-path observer. It never reads, buffers, or logs
  payload, credentials, or the tunneled ciphertext.
- **Fragility is operator-managed.** The JA4 pin couples the relay to the
  client's TLS stack version. Mitigated by: fingerprints come from config (a
  *list*, so a client update can be rolled — add the new fingerprint, deploy
  client, drop the old), and an observe mode that logs mismatches without
  rejecting until the operator flips to enforce.

## Architecture

### Seam extension

Two new hooks on `RelayEdition`:

```rust
/// Cheap predicate: does this edition need to inspect the opening client
/// bytes at all? `false` (Community default when no check is configured)
/// means the pump splices immediately, exactly as before this feature.
fn inspects_open(&self) -> bool;

/// Verdict over the client bytes accumulated so far at connection open.
/// The core keeps feeding bytes on `NeedMore`; `Allow` releases the buffered
/// bytes to the upstream and enters the normal pump; `Reject` closes both
/// sides with the carried WS close frame.
fn inspect_open(&self, dest: &Dest, opening: &[u8]) -> OpenVerdict;

pub enum OpenVerdict {
    Allow,
    NeedMore,
    Reject(Reject),
}
```

Both are **synchronous** (no I/O — pure parsing over `opening`), matching the
synchronous `record_usage`. `Dest` is the already-authorized destination
(post-SSRF); `inspect_open` uses `dest.host` for the SNI-match check.

**Both hooks carry default implementations** so existing `RelayEdition`
implementors compile unchanged (honoring "no `ws-relay-pro` change this slice"):

```rust
fn inspects_open(&self) -> bool { false }
fn inspect_open(&self, _dest: &Dest, _opening: &[u8]) -> OpenVerdict { OpenVerdict::Allow }
```

`ProEdition` inherits these defaults — inspection off, no code change — and a
future Pro slice can override them for per-tenant fingerprints. Only
`CommunityEdition` overrides them here.

### Separation of concerns

- **Core owns the byte plumbing.** It buffers the first client→server frames,
  enforces a hard cap (`OPENING_CAP = 8 KiB` — larger than any legitimate
  ClientHello; exceeding it is treated as non-TLS), and drives the
  `NeedMore` loop. The core is TLS-agnostic.
- **Edition owns TLS knowledge.** `inspect_open` is the only place that parses
  the TLS record, ClientHello, SNI, and JA4. Config lives with the edition.

### Lifecycle placement

Per connection, unchanged up to dial, then a new opening phase:

```
admit → read CONNECT → authenticate → authorize_dest → dial TCP
  → [NEW] opening inspection (if edition.inspects_open())
  → splice both directions → record_usage(Close)
```

Insertion point in `handle_connection` (`src/lib.rs`): between the dial/split
(current line ~286, after `tcp.into_split()`) and the pump `loop` (~311).

### Opening-inspection phase (core)

When `edition.inspects_open()` is `true`:

1. `let mut opening = Vec::new();`
2. Await **`ws_rx` only** (implicit TLS is client-first; the upstream stays
   silent until it receives the ClientHello, so we do not read `tcp_rx` yet):
   - `Message::Binary(data)` → append to `opening`, `bytes_up += data.len()`.
   - `Message::Close`/`None`/`Err` → client hung up; return (no reject frame
     needed).
   - text/ping/pong → ignore (as the main loop does).
3. After each append, call `edition.inspect_open(&dest, &opening)`:
   - `Allow` → **flush** `opening` to `tcp_tx` (`write_all`), then break out to
     the normal pump loop with `bytes_up` already carrying those bytes.
   - `NeedMore` → if `opening.len() > OPENING_CAP`, treat as reject
     (`4403 "handshake too large"`); else continue reading.
   - `Reject(r)` → send WS close `(r.close_code, r.reason)`, drop the upstream
     TCP (never wrote a byte to it), return.
4. On `Allow`, the existing pump loop runs unchanged for the rest of the
   connection.

**Critical invariant:** nothing is written to `tcp_tx` until `Allow`. A rejected
connection dialed the upstream but sent it zero bytes — no abuse reaches the
destination, and the upstream sees only a dropped connection.

When `edition.inspects_open()` is `false`, none of the above runs — the pump is
byte-for-byte identical to today.

## The three checks (`CommunityEdition::inspect_open`)

All read from `RelayConfig`, all default off:

| Env var | Default | Check | Reject (WS close) |
|---|---|---|---|
| `RELAY_REQUIRE_TLS` | `false` | First record byte `0x16` (handshake), record version `0x03 0x0X`, first handshake-message byte `0x01` (ClientHello). Non-TLS → reject. | `4403` `"non-TLS payload"` |
| `RELAY_REQUIRE_SNI_MATCH` | `false` | Parse the SNI `server_name` extension; require it equals `dest.host` (case-insensitive, trailing-dot-normalized). Implies ClientHello detection. | `4403` `"SNI mismatch"` |
| `RELAY_CLIENT_JA4` | empty = off | Comma-separated allowlist of JA4 fingerprints. Compute the ClientHello's JA4; require membership. | see below |
| `RELAY_JA4_ENFORCE` | `false` | When a JA4 list is set: `false` → **observe** (log mismatch via `tracing::warn`, allow); `true` → **enforce** (reject mismatch). | `4403` `"client fingerprint not allowed"` (enforce only) |

`inspects_open()` returns `true` iff any of: `RELAY_REQUIRE_TLS`,
`RELAY_REQUIRE_SNI_MATCH`, or a non-empty `RELAY_CLIENT_JA4`.

**Detection is implied by the deeper checks.** SNI and JA4 both require a
parseable ClientHello, so enabling either implies ClientHello detection: a
non-TLS or malformed opening is rejected (`"non-TLS payload"` /
`"malformed TLS handshake"`) regardless of `RELAY_REQUIRE_TLS`. JA4 **observe**
mode softens only the *fingerprint-mismatch* decision (a well-formed ClientHello
whose JA4 is not in the list is logged and allowed) — it never allows a
non-TLS/malformed opening through.

`NeedMore` semantics: the checks need a **complete** ClientHello. `inspect_open`
parses the TLS record length (bytes 3–4) and the handshake-message length; if
`opening` is shorter than the declared record, it returns `NeedMore`. Detection
of the leading `0x16`/`0x01` bytes can fail fast (reject) before the full record
arrives — a non-`0x16` first byte is never TLS regardless of length.

### Parsing details

- **TLS record header** (5 bytes): `type(1) version(2) length(2)`. ClientHello
  record: `type == 0x16`, `version` major `0x03`, `length` ≤ record max.
- **Handshake header** (4 bytes, inside the record body): `msg_type(1)
  length(3)`. ClientHello: `msg_type == 0x01`.
- **ClientHello body**: `client_version(2) random(32) session_id(var)
  cipher_suites(var) compression_methods(var) extensions(var)`. Walk to the
  extensions block; find extension `0x0000` (server_name) → the first
  `host_name` (type `0`) entry is the SNI.
- **JA4 (client), raw form `JA4_r`.** Per the FoxIO JA4 spec, but kept in its
  **raw (unhashed) form** to avoid pulling a hashing dependency into the OSS
  core and to keep fingerprints human-inspectable in config. Components:
  transport `t` (TCP) + TLS version + SNI presence (`d`/`i`) + 2-digit cipher
  count + 2-digit extension count + first/last ALPN, then the sorted cipher
  list and the sorted extension list (SNI `0x0000` and ALPN `0x0010` excluded
  from the extension list, per spec) plus signature algorithms. **GREASE**
  values (`0x?A?A`) are stripped before counting/sorting. A minimal
  ClientHello parser + `JA4_r` builder is hand-rolled (~150 lines, no new
  dep); if a vetted small crate is later preferred, that is a plan-time
  decision, not a design change.

## Config surface

Inspection config lives in a **new `InspectConfig` struct — not in
`RelayConfig`** (adding fields to `RelayConfig` would break `ws-relay-pro`'s
struct literals). `CommunityEdition` holds one and reads it in `inspect_open`:

```rust
#[derive(Clone, Default)]
pub struct InspectConfig {
    pub require_tls:       bool,        // RELAY_REQUIRE_TLS
    pub require_sni_match: bool,        // RELAY_REQUIRE_SNI_MATCH
    pub client_ja4:        Vec<String>, // RELAY_CLIENT_JA4 (empty = off)
    pub ja4_enforce:       bool,        // RELAY_JA4_ENFORCE
}
impl InspectConfig {
    /// Any check enabled? Drives `inspects_open()`.
    pub fn any(&self) -> bool {
        self.require_tls || self.require_sni_match || !self.client_ja4.is_empty()
    }
}
```

`CommunityEdition::new(config)` keeps its signature (so `ws-relay-pro`'s call is
unchanged) and defaults inspection **off**; the OSS binary opts in with a
non-breaking builder:

```rust
impl CommunityEdition {
    pub fn new(config: RelayConfig) -> Self;                 // unchanged; inspect = default (off)
    pub fn with_inspection(self, inspect: InspectConfig) -> Self;  // new; OSS main.rs uses it
}
```

`inspects_open()` returns `self.inspect.any()`. The binary's env loader
(`main.rs`) parses the four vars into an `InspectConfig` and calls
`.with_inspection(..)`. `ws-relay-pro` calls neither the builder nor the new
env, so it is untouched and inspection-disabled.

**OSS default posture: all off** — a fresh self-host behaves exactly as today.
**wasmail production posture (documented, not defaulted):** enable all three
(`RELAY_REQUIRE_TLS=true`, `RELAY_REQUIRE_SNI_MATCH=true`,
`RELAY_CLIENT_JA4=<wasmail-fingerprint>`, `RELAY_JA4_ENFORCE=true`). This is how
"TLS-mandatory" is realized for wasmail's own relay — by config, not by
changing the OSS default.

## Zero-trust invariants (must hold)

- The gate reads only the ClientHello preamble; it never reads or buffers bytes
  beyond the opening handshake, and never logs any tunneled bytes.
- On reject, zero bytes were written to the upstream.
- Logs carry only metadata already logged today (client IP, dest) plus, on JA4
  observe/enforce, the computed vs. expected fingerprint — never payload.
- The `opening` buffer is bounded by `OPENING_CAP`.

## Error handling / fail modes

- **Client disconnects mid-opening** (`Close`/`None`/`Err` before a verdict):
  drop the upstream, return — no reject frame, matching how the main loop
  treats a client close.
- **Cap exceeded before a complete ClientHello:** reject `4403 "handshake too
  large"` (a real ClientHello never approaches 8 KiB on the wasmail client).
- **Malformed ClientHello** (truncated past the record length, bad extension
  framing): reject `4403 "malformed TLS handshake"`. Parsing is defensive —
  every length read is bounds-checked; a parser panic is a bug, never a DoS
  vector (fuzz the parser, see Testing).
- **Upstream speaks first during opening** (abnormal for implicit TLS): not
  read during the opening phase; those bytes remain in the kernel buffer and
  are drained once the normal pump loop starts. No deadlock — the opening phase
  only blocks on `ws_rx`, and a client that never sends is closed by the
  existing idle/transport timeouts upstream of this code.

## Testing strategy

- **Unit (edition, pure `inspect_open`):** a fixtures set of real ClientHello
  byte blobs —
  - a wasmail rustls ClientHello → `Allow` under all checks with matching pin;
  - a plaintext blob (e.g. `EHLO ...`) → `Reject "non-TLS payload"` under
    `require_tls`;
  - a ClientHello with SNI ≠ dest → `Reject "SNI mismatch"`;
  - a ClientHello with a foreign fingerprint → `Allow` under observe, `Reject`
    under enforce;
  - a truncated record → `NeedMore` then, past cap, reject.
- **JA4 vector test:** compute `JA4_r` for a captured ClientHello and assert it
  equals an independently derived reference string (pin the exact expected
  value in the test).
- **Parser robustness:** a table of malformed/truncated ClientHellos asserting
  no panic and a clean `Reject`/`NeedMore` (candidate for `cargo fuzz` later).
- **Integration (core pump):** the existing relay integration harness, driving
  a WS client that sends (a) a valid ClientHello prefix → bytes reach the
  upstream sink; (b) plaintext with `require_tls` on → WS close `4403`, upstream
  received zero bytes. Reuse the existing test upstream/echo scaffolding.
- **Behavior-preservation:** with all checks off, the existing 12 relay tests
  stay green and no opening buffering occurs.

## Decomposition (one spec, three sequential plan tasks)

The checks are not independent — 2 and 3 stand on the buffered ClientHello and
the seam wiring from 1 — so this is one spec, built as three tasks:

1. **Plumbing + detection.** `OpenVerdict` + the two seam hooks (with default
   impls); core opening phase (buffer, cap, `NeedMore`, flush-on-Allow,
   reject-drops-upstream); `InspectConfig` + `CommunityEdition::with_inspection`
   + `inspects_open`/`inspect_open` with `RELAY_REQUIRE_TLS` only (ClientHello
   byte detection); `main.rs` env wiring; unit + integration +
   behavior-preservation tests.
2. **SNI bind.** ClientHello walk + SNI extraction; `RELAY_REQUIRE_SNI_MATCH`
   (SNI == `dest.host`); implies detection; unit tests.
3. **JA4 pin.** `JA4_r` builder (cipher/extension/sigalg walk, GREASE strip);
   `RELAY_CLIENT_JA4` list + `RELAY_JA4_ENFORCE` observe/enforce; JA4 vector
   test + observe-vs-enforce tests.

## Future / deferred (documented, not built here)

- **Byte-volume / connection-rate quotas** per client — the behavioral
  anti-abuse axis; overlaps the Pro rate-limiter (slice C). Separate slice.
- **Per-tenant JA4 allowlists in Pro** — Pro's `ProEdition::inspect_open`
  overriding Community's config-driven one; needs no core change.
- **Capturing/refreshing the wasmail fingerprint** — an operator runbook step
  (capture the current client's `JA4_r`, set the pin) rather than code.
- **A vetted JA4 crate** instead of the hand-rolled `JA4_r` builder — plan-time
  option if maintenance argues for it.

## Global constraints

- OSS `ws-relay` only; no change to `ws-relay-pro` in this slice.
- **No new runtime dependencies** — hand-rolled minimal ClientHello parser and
  `JA4_r` (raw, unhashed) builder; no hashing/TLS-parsing crate.
- Behavior-preserving when all checks are off: the existing relay tests stay
  green and the pump is byte-for-byte unchanged.
- Zero-trust invariants above are binding.
- Commit trailer: `Claude-Session: https://claude.ai/code/session_01PDNBnmKeJFNNkYQEutj473`.
- No git remote operations; commits only, no push.
