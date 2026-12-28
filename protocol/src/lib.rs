//! Wire protocol shared by the OUTBOUND server and client.
//!
//! Layout of a client session (one QUIC connection, client dials the server):
//!
//! * **Control stream** – the first bidirectional stream, opened by the client.
//!   Carries length-prefixed [`ClientMsg`] / [`ServerMsg`] frames.
//! * **TCP streams** – for every public TCP connection the server opens a new
//!   bidirectional stream, writes one [`TcpStreamHeader`] frame, then raw bytes.
//! * **UDP datagrams** – QUIC DATAGRAM frames: `[tunnel_id u32][flow_id u32][payload]`.

pub mod device;

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// TLS ALPN identifier; bump when the protocol changes incompatibly.
pub const ALPN: &[u8] = b"outbound/0";
/// 2: Hello carries an optional device token.
pub const PROTOCOL_VERSION: u32 = 2;
/// Name the server certificate is issued for (and the client asks for).
pub const SERVER_NAME: &str = "outbound-server";
/// Default UDP port the server's QUIC listener uses.
pub const DEFAULT_SERVER_PORT: u16 = 4433;
/// Upper bound on a single control frame.
pub const MAX_FRAME_LEN: usize = 64 * 1024;
/// Bytes of tunnel/flow identifiers in front of every UDP datagram payload.
pub const DATAGRAM_HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        })
    }
}

/// Messages sent by the client on the control stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClientMsg {
    /// `token` is the device token; required by hosting servers that are managed.
    Hello { version: u32, client_name: String, token: Option<String> },
    /// Ask the server to listen publicly. `requested_port == 0` means "any free port".
    OpenTunnel { tunnel_id: u32, protocol: Protocol, requested_port: u16 },
    CloseTunnel { tunnel_id: u32 },
}

/// Messages sent by the server on the control stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerMsg {
    /// `public_host` is what clients should share; `None` means "use the host you dialed".
    Welcome { version: u32, public_host: Option<String> },
    Rejected { reason: String },
    TunnelOpened { tunnel_id: u32, public_port: u16 },
    TunnelFailed { tunnel_id: u32, reason: String },
    /// The server closed a tunnel on its own (e.g. an administrator closed it).
    TunnelClosed { tunnel_id: u32, reason: String },
}

/// First frame on every server-opened TCP stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpStreamHeader {
    pub tunnel_id: u32,
    /// The external client's address, for display/logging.
    pub peer: SocketAddr,
}

/// Write one length-prefixed frame.
pub async fn write_msg<W, T>(w: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = postcard::to_stdvec(msg).context("encoding frame")?;
    if body.len() > MAX_FRAME_LEN {
        bail!("frame too large ({} bytes)", body.len());
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame).await.context("writing frame")?;
    Ok(())
}

/// Read one length-prefixed frame. Returns `Ok(None)` on a clean end of stream.
pub async fn read_msg<R, T>(r: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = match r.read_u32().await {
        Ok(n) => n as usize,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("reading frame length"),
    };
    if len > MAX_FRAME_LEN {
        bail!("peer sent oversized frame ({len} bytes)");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.context("reading frame body")?;
    Ok(Some(postcard::from_bytes(&buf).context("decoding frame")?))
}

pub fn encode_datagram(tunnel_id: u32, flow_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATAGRAM_HEADER_LEN + payload.len());
    out.extend_from_slice(&tunnel_id.to_be_bytes());
    out.extend_from_slice(&flow_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Returns `(tunnel_id, flow_id, payload)`.
pub fn decode_datagram(buf: &[u8]) -> Option<(u32, u32, &[u8])> {
    if buf.len() < DATAGRAM_HEADER_LEN {
        return None;
    }
    let tunnel_id = u32::from_be_bytes(buf[0..4].try_into().ok()?);
    let flow_id = u32::from_be_bytes(buf[4..8].try_into().ok()?);
    Some((tunnel_id, flow_id, &buf[DATAGRAM_HEADER_LEN..]))
}

/// Copy bytes from `r` to `w` until EOF, then shut down `w` (propagating half-close).
/// Adds every transferred byte to `counter` as it goes, so stats are live.
pub async fn pump<R, W>(r: &mut R, w: &mut W, counter: &AtomicU64) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n]).await?;
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }
    w.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_roundtrip() {
        let dg = encode_datagram(7, 42, b"hello");
        assert_eq!(decode_datagram(&dg), Some((7, 42, &b"hello"[..])));
        assert_eq!(decode_datagram(&dg[..5]), None);
    }

    #[tokio::test]
    async fn frame_roundtrip_and_eof() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let msg = ClientMsg::OpenTunnel { tunnel_id: 3, protocol: Protocol::Udp, requested_port: 0 };
        write_msg(&mut a, &msg).await.unwrap();
        drop(a);
        let got: ClientMsg = read_msg(&mut b).await.unwrap().unwrap();
        assert!(matches!(got, ClientMsg::OpenTunnel { tunnel_id: 3, protocol: Protocol::Udp, requested_port: 0 }));
        assert!(read_msg::<_, ClientMsg>(&mut b).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn oversized_frame_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(u32::MAX).to_be_bytes()).await.unwrap();
        assert!(read_msg::<_, ClientMsg>(&mut b).await.is_err());
    }
}
