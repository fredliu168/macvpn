//! Pinned TLS transport.
//!
//! Trust is a 32-byte SHA-256 digest of the gateway's DER certificate. The check runs during the
//! TLS handshake, before any HTTP request (and therefore before credentials) is written.

use crate::error::{Error, Result};
use base64::Engine;
use ring::digest::{digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// SHA-256 of a DER certificate.
pub fn cert_fingerprint(cert: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, cert);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn fingerprint_hex(fp: &[u8; 32]) -> String {
    fp.iter().map(|b| format!("{b:02x}")).collect()
}

/// Accepts 64 hex digits (optional ':' separators) or base64 (44 chars) of the DER SHA-256 digest.
pub fn parse_pin(input: &str) -> Result<[u8; 32]> {
    let cleaned: String = input
        .trim()
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '\t'))
        .collect();
    let hex_only = cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit());
    if hex_only {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&cleaned[2 * i..2 * i + 2], 16)
                .map_err(|_| Error("invalid server certificate fingerprint".into()))?;
        }
        return Ok(out);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|_| Error("--servercert must be a SHA-256 hex digest or base64 digest".into()))?;
    if decoded.len() != 32 {
        crate::bail!("--servercert must decode to exactly 32 bytes");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[derive(Debug)]
struct PinnedVerifier {
    pin: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual = cert_fingerprint(end_entity.as_ref());
        if let Some(expected) = self.pin {
            if actual != expected {
                return Err(rustls::Error::General(format!(
                    "certificate pin mismatch: gateway sha256={}",
                    fingerprint_hex(&actual)
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)] // ring's provider is intentionally used for portable macOS x64/arm64 builds
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn client_config(pin: Option<[u8; 32]>) -> Result<ClientConfig> {
    let provider = provider();
    let verifier = Arc::new(PinnedVerifier {
        pin,
        provider: provider.clone(),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error(format!("TLS version setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

/// Parse `https://host:port` or `host:port`. Paths are not accepted here.
pub fn parse_endpoint(input: &str) -> Result<(String, u16)> {
    let s = input.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let authority = s.split('/').next().unwrap_or(s);
    if authority.contains('@') {
        crate::bail!("credentials in the gateway URL are not accepted");
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| Error("invalid IPv6 gateway address".into()))?;
        let host = rest[..end].to_string();
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(443u16);
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| Error(format!("invalid gateway port '{p}'")))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443u16)
    };
    if host.is_empty() || port == 0 {
        crate::bail!("invalid gateway endpoint '{input}'");
    }
    Ok((host, port))
}

fn tcp_connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| Error(format!("resolve {host}:{port} failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        crate::bail!("{host} did not resolve to an address");
    }
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(Error(format!(
        "connect {host}:{port} failed: {}",
        last.map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".into())
    )))
}

/// A blocking TLS stream over TCP using rustls + ring.
pub struct TlsStream {
    pub(crate) inner: rustls::StreamOwned<ClientConnection, TcpStream>,
}

impl TlsStream {
    pub fn connect(host: &str, port: u16, pin: [u8; 32], timeout: Duration) -> Result<Self> {
        let config = Arc::new(client_config(Some(pin))?);
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| Error(format!("'{host}' is not a valid TLS server name")))?;
        let tcp = tcp_connect(host, port, timeout)?;
        let conn = ClientConnection::new(config, server_name)
            .map_err(|e| Error(format!("TLS client init failed: {e}")))?;
        Ok(Self {
            inner: rustls::StreamOwned::new(conn, tcp),
        })
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.inner
            .write_all(data)
            .map_err(|e| Error(format!("TLS write failed: {e}")))?;
        self.inner
            .flush()
            .map_err(|e| Error(format!("TLS flush failed: {e}")))
    }

    /// Returns Ok(None) on read timeout/would-block, Ok(Some(0)) on clean EOF.
    pub fn read_some(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        loop {
            match self.inner.read(buf) {
                Ok(n) => return Ok(Some(n)),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None)
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error(format!("TLS read failed: {e}"))),
            }
        }
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.inner
            .sock
            .set_read_timeout(timeout)
            .map_err(|e| Error(format!("set TLS read timeout failed: {e}")))
    }

    pub fn shutdown(&mut self) {
        self.inner.conn.send_close_notify();
        let _ = self.inner.flush();
        let _ = self.inner.sock.shutdown(std::net::Shutdown::Both);
    }
}

/// TLS-probe a gateway without sending any HTTP data. Used by `svpnctl probe`.
pub fn probe_certificate(host: &str, port: u16, timeout: Duration) -> Result<Vec<u8>> {
    let config = Arc::new(client_config(None)?);
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| Error(format!("'{host}' is not a valid TLS server name")))?;
    let mut tcp = tcp_connect(host, port, timeout)?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| Error(format!("TLS client init failed: {e}")))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .map_err(|e| Error(format!("TLS handshake failed: {e}")))?;
    }
    let cert = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| Error("TLS handshake completed without a peer certificate".into()))?;
    Ok(cert.as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_accepts_hex_with_colons_and_base64() {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        let hex = "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f";
        assert_eq!(parse_pin(hex).unwrap(), bytes);
        assert_eq!(
            parse_pin("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap(),
            bytes
        );
        assert!(parse_pin("abcd").is_err());
        assert!(parse_pin(&"zz".repeat(32)).is_err());
    }
}
