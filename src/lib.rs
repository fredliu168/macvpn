//! Independent implementation of the H3C iNode-compatible SSL VPN protocol.
//!
//! Layers:
//! - `tls`: pinned TLS transport (certificate DER SHA-256 verification before any HTTP bytes)
//! - `http`: minimal HTTP/1.1 client (content-length, chunked, cookies)
//! - `discovery`: `/svpn/index.cgi` -> gateway info XML
//! - `auth`: username/password login, iNode-compatible XML request
//! - `tunnel`: `NET_EXTEND` handshake, parameter parsing, IPv4 frame codec
//! - `platform`: macOS `utun` + route backend (other platforms compile a stub)

pub mod auth;
pub mod discovery;
pub mod error;
pub mod http;
pub mod platform;
pub mod tls;
pub mod tunnel;

pub use error::{Context, Error, Result};
pub use http::HttpClient;
pub use tls::parse_endpoint;
pub use tunnel::{FrameDecoder, Ipv4Net, Tunnel, TunnelParams};

/// User-Agent used for the first discovery request. The gateway answers 404 to generic agents.
pub const DISCOVERY_UA: &str = "SSLVPN-Client/3.0";
/// User-Agent used for login and the NET_EXTEND handshake.
pub const CLIENT_UA: &str = "SSLVPN-Client/7.0";
