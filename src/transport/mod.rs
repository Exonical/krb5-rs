//! KDC transport layer.
//!
//! Provides async transport implementations for communicating with Kerberos
//! KDCs over UDP, TCP, or both (with automatic fallback).
//!
//! # Transport Trait
//!
//! All transports implement [`KdcTransport`], which provides a single
//! `send_recv` method for request-response exchanges with a KDC.
//!
//! # Implementations
//!
//! - [`TcpTransport`] — TCP-only with 4-byte big-endian length framing.
//! - [`UdpTransport`] — UDP-only, raw datagrams.
//! - [`UdpTcpTransport`] — UDP first, automatic fallback to TCP on
//!   `KRB_ERR_RESPONSE_TOO_BIG`.

/// Profile/DNS-located KDC transport on top of `sendto`.
pub mod located;
/// MIT `k5_sendto`/`k5_sendto_kdc` pass-timing engine.
pub mod sendto;

mod tcp;
mod udp;
mod udp_tcp;

pub use located::LocatedTransport;
pub use sendto::{
    sendto, sendto_kdc, HttpsTarget, KdcReply, SendtoConfig, SendtoError, SendtoTiming, Strategy,
};
pub use tcp::TcpTransport;
pub use udp::UdpTransport;
pub use udp_tcp::UdpTcpTransport;

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Krb5Error;

/// Maximum acceptable KDC response size (1 MiB).
///
/// Protects against allocating arbitrarily large buffers from an untrusted
/// 4-byte length prefix in TCP framing.
pub const MAX_KDC_RESPONSE_SIZE: usize = 1024 * 1024;

/// Default TCP connect + read timeout.
pub const DEFAULT_TCP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Default UDP receive timeout.
pub const DEFAULT_UDP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Maximum UDP datagram size for Kerberos (64 KiB).
const MAX_UDP_SIZE: usize = 65535;

/// Write `message` with the RFC 4120 §7.2.2 4-byte big-endian length prefix.
pub(crate) async fn write_framed<S: AsyncWrite + Unpin>(
    stream: &mut S,
    message: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(message.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("KDC request too large: {} bytes", message.len()),
        )
    })?;
    // One buffer avoids sending the length prefix in its own segment.
    let mut buf = Vec::with_capacity(4 + message.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(message);
    stream.write_all(&buf).await?;
    stream.flush().await
}

/// Read one length-prefixed KDC reply.
///
/// Like MIT's `service_tcp_read`, a zero length or one over
/// [`MAX_KDC_RESPONSE_SIZE`] is rejected as `InvalidData`.
pub(crate) async fn read_framed<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "KDC response length overflows usize",
        )
    })?;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "KDC response has zero length",
        ));
    }
    if len > MAX_KDC_RESPONSE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("KDC response too large: {len} bytes (max {MAX_KDC_RESPONSE_SIZE})"),
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Async transport for communicating with a Kerberos KDC.
///
/// The transport handles network-level concerns (framing, timeouts, retries)
/// and presents a simple request-response interface. Realm routing is the
/// caller's responsibility — the transport sends to a fixed address.
pub trait KdcTransport: Send + Sync {
    /// Send a DER-encoded Kerberos message to the KDC and return the response.
    ///
    /// The `realm` parameter is provided for transports that need it for
    /// KDC discovery (e.g., DNS SRV). Fixed-address transports may ignore it.
    fn send_recv(
        &self,
        realm: &str,
        message: &[u8],
    ) -> impl std::future::Future<Output = Result<Vec<u8>, Krb5Error>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_reply(wire: &[u8]) -> io::Result<Vec<u8>> {
        let mut stream = wire;
        read_framed(&mut stream).await
    }

    #[tokio::test]
    async fn framing_roundtrip() {
        let mut wire = Vec::new();
        write_framed(&mut wire, b"reply").await.expect("write");
        assert_eq!(&wire[..4], &5u32.to_be_bytes());
        assert_eq!(read_reply(&wire).await.expect("read"), b"reply");
    }

    #[tokio::test]
    async fn zero_length_reply_rejected() {
        let err = read_reply(&0u32.to_be_bytes())
            .await
            .expect_err("zero length");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn oversized_reply_rejected() {
        let len = u32::try_from(MAX_KDC_RESPONSE_SIZE + 1).expect("fits in u32");
        let err = read_reply(&len.to_be_bytes()).await.expect_err("too large");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn truncated_reply_rejected() {
        let mut wire = 8u32.to_be_bytes().to_vec();
        wire.extend_from_slice(b"short");
        let err = read_reply(&wire).await.expect_err("truncated");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
