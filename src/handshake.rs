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
