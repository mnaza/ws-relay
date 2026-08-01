//! A tiny mail client that reaches an IMAP server THROUGH the `ws-relay`,
//! demonstrating the relay's client protocol end to end. This is the native
//! stand-in for what the browser does: the browser can't open a raw TCP socket,
//! so it tunnels a real TLS+IMAP session through a WebSocket to the relay, which
//! forwards the opaque bytes to `host:port`. The relay only ever sees TLS
//! ciphertext — never your password or mail.
//!
//! The flow the relay defines (see `crates/ws-relay/src/lib.rs`):
//!   1. open a WebSocket to the relay;
//!   2. send a **text** frame `CONNECT <host> <port>` (or `CONNECT <token>
//!      <host> <port>` if the relay was started with `RELAY_TOKEN`);
//!   3. everything after is opaque **binary** frames — here, the TLS records of
//!      a normal IMAP-over-TLS session.
//!
//! Run it (needs a relay already listening and a real IMAP account —
//! ukr.net/Gmail/etc. want an *app password*, not your web password):
//!
//! ```text
//! # 1. start a relay that allows the destination (dev: any origin, no token):
//! RELAY_ALLOW=imap.ukr.net:993 RELAY_BIND=127.0.0.1:8080 cargo run -p ws-relay
//!
//! # 2. in another shell, run this example against it:
//! cargo run -p ws-relay --example simple_mail_client -- \
//!     ws://127.0.0.1:8080/ imap.ukr.net 993 you@ukr.net APP_PASSWORD
//! ```
//!
//! It prints the IMAP greeting, then the tagged responses to LOGIN, a top-level
//! LIST, and LOGOUT. The password is redacted from the printed command.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::{Sink, SinkExt, Stream};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

/// Bridges a (post-`CONNECT`) tungstenite WebSocket to a byte stream: bytes we
/// write become WS **binary** frames, and inbound binary frames are surfaced as
/// bytes. That's the whole "transport" the relay speaks — TLS runs on top of
/// it, exactly as it does in the browser.
struct WsByteStream<S> {
    ws: S,
    /// Bytes received in the last frame but not yet handed to the reader.
    inbound: Vec<u8>,
    read_pos: usize,
}

impl<S> WsByteStream<S> {
    fn new(ws: S) -> Self {
        Self {
            ws,
            inbound: Vec::new(),
            read_pos: 0,
        }
    }
}

impl<S> AsyncRead for WsByteStream<S>
where
    S: Stream<Item = Result<Message, WsError>> + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Serve any leftover bytes from a previous frame first.
        if this.read_pos < this.inbound.len() {
            let n = (this.inbound.len() - this.read_pos).min(buf.remaining());
            buf.put_slice(&this.inbound[this.read_pos..this.read_pos + n]);
            this.read_pos += n;
            return Poll::Ready(Ok(()));
        }
        // Otherwise pull the next inbound WS frame.
        loop {
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if data.is_empty() {
                        continue;
                    }
                    this.inbound = data;
                    let n = this.inbound.len().min(buf.remaining());
                    buf.put_slice(&this.inbound[..n]);
                    this.read_pos = n;
                    return Poll::Ready(Ok(()));
                }
                // Ignore control/text frames; keep waiting for binary.
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                // Stream ended: clean EOF (leave `buf` empty).
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for WsByteStream<S>
where
    S: Sink<Message, Error = WsError> + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.ws).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut this.ws).start_send(Message::Binary(data.to_vec())) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.get_mut().ws).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.get_mut().ws).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Send one tagged IMAP command and print the server's response lines up to and
/// including the tagged completion line (`<tag> OK/NO/BAD ...`).
async fn imap_cmd<S>(tls: &mut S, tag: &str, command: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Redact the password argument of LOGIN when echoing the command.
    let shown = if command.starts_with("LOGIN ") {
        let mut it = command.split(' ');
        format!("LOGIN {} ****", it.nth(1).unwrap_or(""))
    } else {
        command.to_string()
    };
    println!("→ {tag} {shown}");

    tls.write_all(format!("{tag} {command}\r\n").as_bytes())
        .await?;
    tls.flush().await?;

    let done = format!("{tag} ");
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "server closed",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        // Emit complete lines; stop at the tagged completion line.
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end();
            println!("← {text}");
            if text.starts_with(&done) {
                return Ok(());
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        eprintln!(
            "usage: simple_mail_client <ws-url> <imap-host> <port> <user> <app-password>\n\
             e.g.:  simple_mail_client ws://127.0.0.1:8080/ imap.ukr.net 993 you@ukr.net APP_PASS"
        );
        std::process::exit(2);
    }
    let ws_url = &args[1];
    let host = args[2].clone();
    let port: u16 = args[3].parse()?;
    let user = &args[4];
    let pass = &args[5];

    // 1. Open the WebSocket to the relay.
    let (mut ws, _resp) = tokio_tungstenite::connect_async(ws_url).await?;

    // 2. The relay's handshake: a single text frame naming the destination.
    //    (Add the token as the first field if the relay requires one.)
    ws.send(Message::Text(format!("CONNECT {host} {port}")))
        .await?;

    // 3. From here the WebSocket is just a byte pipe — run TLS over it.
    let transport = WsByteStream::new(ws);

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(host.clone())?;
    let mut tls = connector.connect(server_name, transport).await?;

    // 4. A minimal IMAP conversation over the TLS session.
    // Greeting (untagged `* OK ...`).
    let mut greeting = [0u8; 512];
    let n = tls.read(&mut greeting).await?;
    print!("← {}", String::from_utf8_lossy(&greeting[..n]));

    imap_cmd(&mut tls, "a1", &format!("LOGIN {user} {pass}")).await?;
    imap_cmd(&mut tls, "a2", "LIST \"\" \"*\"").await?;
    imap_cmd(&mut tls, "a3", "LOGOUT").await?;

    Ok(())
}
