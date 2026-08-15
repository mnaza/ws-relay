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

/// Parsed ClientHello.
#[derive(Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// The server_name (SNI) from the ClientHello, if present.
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

/// The 16 GREASE values are 0x0A0A, 0x1A1A, … 0xFAFA.
fn is_grease(v: u16) -> bool {
    let hi = (v >> 8) as u8;
    let lo = (v & 0xff) as u8;
    hi == lo && (hi & 0x0f) == 0x0a
}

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
    let msg = &body[4..4 + hs_len];
    match parse_ch_body(msg) {
        Some(hello) => HelloParse::Ok(hello),
        None => HelloParse::Malformed,
    }
}

/// Walk the ClientHello message body, returning `Some(ClientHello)` when the
/// framing is well-formed (SNI/ALPN/etc. may still be absent/empty), or
/// `None` when any length runs past the buffer (malformed).
fn parse_ch_body(msg: &[u8]) -> Option<ClientHello> {
    let legacy_version = u16::from_be_bytes([*msg.first()?, *msg.get(1)?]);
    let mut p = 0usize;
    // client_version(2) + random(32)
    p = p.checked_add(34)?;
    if p > msg.len() {
        return None;
    }
    // session_id: 1-byte length + data
    let sid_len = *msg.get(p)? as usize;
    p += 1;
    p = p.checked_add(sid_len)?;
    if p > msg.len() {
        return None;
    }
    // cipher_suites: 2-byte length + data
    let cs_len = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]) as usize;
    p += 2;
    let cs_end = p.checked_add(cs_len)?;
    if cs_end > msg.len() {
        return None;
    }
    let mut ciphers = Vec::new();
    let mut cp = p;
    while cp + 2 <= cs_end {
        let c = u16::from_be_bytes([msg[cp], msg[cp + 1]]);
        if !is_grease(c) {
            ciphers.push(c);
        }
        cp += 2;
    }
    p = cs_end;
    // compression_methods: 1-byte length + data
    let cm_len = *msg.get(p)? as usize;
    p += 1;
    p = p.checked_add(cm_len)?;
    if p > msg.len() {
        return None;
    }
    // extensions: optional. If absent, no SNI/ALPN/etc.
    if p == msg.len() {
        return Some(ClientHello {
            sni: None,
            tls_version: legacy_version,
            ciphers,
            ext_types: Vec::new(),
            alpn: Vec::new(),
            sig_algs: Vec::new(),
        });
    }
    let ext_total = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]) as usize;
    p += 2;
    let ext_end = p.checked_add(ext_total)?;
    if ext_end > msg.len() {
        return None;
    }
    let mut sni = None;
    let mut ext_types = Vec::new();
    let mut alpn = Vec::new();
    let mut sig_algs = Vec::new();
    let mut supported_versions: Vec<u16> = Vec::new();
    while p + 4 <= ext_end {
        let ty = u16::from_be_bytes([msg[p], msg[p + 1]]);
        let len = u16::from_be_bytes([msg[p + 2], msg[p + 3]]) as usize;
        p += 4;
        if p + len > ext_end {
            return None;
        }
        let data = &msg[p..p + len];
        if !is_grease(ty) {
            ext_types.push(ty);
        }
        match ty {
            0x0000 => sni = parse_sni(data),
            0x0010 => alpn = parse_alpn(data)?,
            0x000d => sig_algs = parse_u16_list(data)?,
            0x002b => supported_versions = parse_supported_versions(data)?,
            _ => {}
        }
        p += len;
    }
    let tls_version = supported_versions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(legacy_version);
    Some(ClientHello {
        sni,
        tls_version,
        ciphers,
        ext_types,
        alpn,
        sig_algs,
    })
}

/// Parse the ALPN extension data (`0x0010`): 2-byte list length, then entries
/// of 1-byte length + bytes. Non-UTF8 entries are skipped.
fn parse_alpn(data: &[u8]) -> Option<Vec<String>> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list = data.get(2..2 + list_len)?;
    let mut p = 0usize;
    let mut out = Vec::new();
    while p < list.len() {
        let plen = *list.get(p)? as usize;
        p += 1;
        let proto = list.get(p..p + plen)?;
        if let Ok(s) = String::from_utf8(proto.to_vec()) {
            out.push(s);
        }
        p += plen;
    }
    Some(out)
}

/// Parse a 2-byte-length-prefixed list of 2-byte entries (signature_algorithms,
/// extension `0x000d`).
fn parse_u16_list(data: &[u8]) -> Option<Vec<u16>> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list = data.get(2..2 + list_len)?;
    if list.len() % 2 != 0 {
        return None;
    }
    Some(list.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
}

/// Parse the supported_versions extension data (`0x002b`): 1-byte list length
/// then 2-byte entries.
fn parse_supported_versions(data: &[u8]) -> Option<Vec<u16>> {
    let list_len = *data.first()? as usize;
    let list = data.get(1..1 + list_len)?;
    if list.len() % 2 != 0 {
        return None;
    }
    Some(list.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
}

/// Parse the server_name extension data, returning the first host_name.
fn parse_sni(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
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
    fn be16(v: u16) -> [u8; 2] {
        v.to_be_bytes()
    }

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
        for s in sig_algs {
            list.extend_from_slice(&be16(*s));
        }
        let mut data = Vec::new();
        data.extend_from_slice(&be16(list.len() as u16));
        data.extend_from_slice(&list);
        push_ext(&mut exts, 0x000d, &data);
    }
    if !supported_versions.is_empty() {
        let mut list = Vec::new();
        for v in supported_versions {
            list.extend_from_slice(&be16(*v));
        }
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
    for c in ciphers {
        body.extend_from_slice(&be16(*c));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_a_clienthello() {
        // A minimal well-formed ClientHello (no SNI, no extensions) — the body
        // walk (T2) requires a structurally complete message, so this uses the
        // shared fixture rather than a hand-rolled truncated body.
        let hello = build_client_hello(0x0303, &[0x1301], None, &[], &[], &[], &[]);
        assert_eq!(
            parse_client_hello(&hello),
            HelloParse::Ok(ClientHello {
                sni: None,
                tls_version: 0x0303,
                ciphers: vec![0x1301],
                ext_types: Vec::new(),
                alpn: Vec::new(),
                sig_algs: Vec::new(),
            })
        );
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
}
