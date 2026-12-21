//! Minimal HTTP/1.1 client over the pinned TLS stream.
//!
//! Intentionally small: one request per connection (`Connection: close`), no proxy, no
//! cross-origin redirects, no decompression. Responses may be Content-Length, chunked or EOF.

use crate::error::{Context, Error, Result};
use crate::tls::TlsStream;
use crate::{bail, parse_endpoint};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        decode_text(&self.body)
    }
}

/// The gateway's Chinese XML/error replies can be GBK (the original iNode speaks GBK on a
/// Chinese Windows). Decode UTF-8 strictly first, then fall back to GB18030 (a GBK superset).
pub fn decode_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => {
            let (text, _, _) = encoding_rs::GB18030.decode(bytes);
            text.into_owned()
        }
    }
}

pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub struct HttpClient {
    host: String,
    port: u16,
    pin: [u8; 32],
    cookies: Vec<(String, String)>,
    timeout: Duration,
}

impl HttpClient {
    pub fn new(host: impl Into<String>, port: u16, pin: [u8; 32], timeout: Duration) -> Self {
        Self {
            host: host.into(),
            port,
            pin,
            cookies: Vec::new(),
            timeout,
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn pin(&self) -> [u8; 32] {
        self.pin
    }
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    pub fn cookie_header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            None
        } else {
            Some(
                self.cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }
    pub fn has_cookie(&self, name: &str) -> bool {
        self.cookies.iter().any(|(k, _)| k == name)
    }

    /// Opens a fresh pinned TLS connection to the gateway. Used by the NET_EXTEND tunnel.
    pub fn open_stream(&self) -> Result<TlsStream> {
        TlsStream::connect(&self.host, self.port, self.pin, self.timeout)
    }

    /// Overrides the connect/read/write timeout for subsequent requests. Used for the
    /// best-effort logout call, where the gateway may keep the connection open without a
    /// Content-Length header.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    pub fn get(&mut self, path: &str, ua: &str) -> Result<HttpResponse> {
        self.request("GET", path, ua, None, &[])
    }

    pub fn post_form(&mut self, path: &str, ua: &str, body: &[u8]) -> Result<HttpResponse> {
        self.request(
            "POST",
            path,
            ua,
            Some("application/x-www-form-urlencoded"),
            body,
        )
    }

    pub fn request(
        &mut self,
        method: &str,
        path: &str,
        ua: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<HttpResponse> {
        for (label, value) in [("method", method), ("path", path), ("user agent", ua)] {
            if value.contains(['\r', '\n']) {
                bail!("invalid {label}: control characters are not allowed");
            }
        }
        let mut head = String::new();
        head.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
        head.push_str(&format!("Host: {}\r\n", self.authority()));
        head.push_str(&format!("User-Agent: {ua}\r\n"));
        head.push_str("Accept: */*\r\n");
        head.push_str("Connection: close\r\n");
        if let Some(cookie) = self.cookie_header() {
            if cookie.contains(['\r', '\n']) {
                bail!("refusing to send a cookie header containing CR/LF");
            }
            head.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        if method != "GET" {
            if let Some(ct) = content_type {
                head.push_str(&format!("Content-Type: {ct}\r\n"));
            }
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");

        let mut stream = self
            .open_stream()
            .map_err(|e| Error(format!("{method} {path}: TLS connect failed: {e}")))?;
        stream
            .write_all(head.as_bytes())
            .map_err(|e| Error(format!("{method} {path}: write request failed: {e}")))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .map_err(|e| Error(format!("{method} {path}: write request body failed: {e}")))?;
        }
        let mut pending = Vec::new();
        let response = read_response(&mut stream, &mut pending)
            .map_err(|e| Error(format!("{method} {path}: read response failed: {e}")))?;
        stream.shutdown();
        self.store_cookies(&response.headers);
        Ok(response)
    }

    fn store_cookies(&mut self, headers: &[(String, String)]) {
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let Some(first) = value.split(';').next() else {
                continue;
            };
            let Some((cookie_name, cookie_value)) = first.split_once('=') else {
                continue;
            };
            let cookie_name = cookie_name.trim();
            let cookie_value = cookie_value.trim();
            if cookie_name.is_empty()
                || cookie_name.contains(|c: char| c.is_control() || c == ';' || c == ',')
                || cookie_value.contains(|c: char| c.is_control())
            {
                continue;
            }
            if let Some(existing) = self.cookies.iter_mut().find(|(k, _)| k == cookie_name) {
                existing.1 = cookie_value.to_string();
            } else {
                self.cookies
                    .push((cookie_name.to_string(), cookie_value.to_string()));
            }
        }
    }

    /// GET with same-origin redirect following (used by discovery).
    pub fn get_follow(
        &mut self,
        path: &str,
        ua: &str,
        max_redirects: usize,
    ) -> Result<HttpResponse> {
        let mut current = path.to_string();
        for _ in 0..=max_redirects {
            let response = self.get(&current, ua)?;
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            let Some(location) = response.header("location") else {
                bail!("HTTP {} redirect has no Location header", response.status);
            };
            current = same_origin_path(location, &current, &self.host, self.port)?;
        }
        bail!("too many redirects while fetching {path}");
    }
}

/// Resolves a Location header, rejecting any cross-origin target.
pub fn same_origin_path(location: &str, current: &str, host: &str, port: u16) -> Result<String> {
    let location = location.trim();
    if location.is_empty() || location.contains(['\r', '\n']) {
        bail!("invalid empty redirect target");
    }
    let path = if let Some(rest) = location.strip_prefix("https://") {
        let slash = rest.find('/').unwrap_or(rest.len());
        let (h, p) = parse_endpoint(&rest[..slash])?;
        if !h.eq_ignore_ascii_case(host) || p != port {
            bail!("refusing cross-origin redirect to {h}:{p}");
        }
        rest[slash..].to_string()
    } else if location.starts_with("http://") {
        bail!("refusing redirect to plaintext http://");
    } else if location.starts_with('/') {
        if location.starts_with("//") {
            bail!("refusing protocol-relative redirect");
        }
        location.to_string()
    } else {
        let dir = current.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        format!("{dir}/{location}")
    };
    if path.split('/').any(|seg| seg == "..") || path.contains("\\") {
        bail!("refusing unsafe redirect path");
    }
    Ok(path)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_more(stream: &mut TlsStream, pending: &mut Vec<u8>, tmp: &mut [u8]) -> Result<usize> {
    match stream.read_some(tmp)? {
        Some(n) => {
            pending.extend_from_slice(&tmp[..n]);
            Ok(n)
        }
        None => Err(Error("timed out waiting for gateway data".into())),
    }
}

/// Reads status line and headers, leaving any bytes after CRLFCRLF in `pending`.
pub fn read_head(
    stream: &mut TlsStream,
    pending: &mut Vec<u8>,
) -> Result<(u16, Vec<(String, String)>)> {
    const MAX_HEAD: usize = 64 * 1024;
    let mut tmp = [0u8; 8192];
    let end = loop {
        if let Some(pos) = find_bytes(pending, b"\r\n\r\n") {
            break pos + 4;
        }
        if pending.len() > MAX_HEAD {
            bail!("HTTP response headers exceed {MAX_HEAD} bytes");
        }
        let n = read_more(stream, pending, &mut tmp)?;
        if n == 0 {
            bail!("gateway closed the connection before sending a complete HTTP header");
        }
    };
    let head: Vec<u8> = pending.drain(..end).collect();
    parse_head(&head)
}

fn parse_head(head: &[u8]) -> Result<(u16, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        bail!("malformed HTTP status line '{status_line}'");
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error(format!("malformed HTTP status code in '{status_line}'")))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            bail!("malformed HTTP header line '{line}'");
        };
        let name = name.trim();
        if name.is_empty() {
            bail!("empty HTTP header name");
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok((status, headers))
}

/// Reads a complete HTTP response. For NET_EXTEND handshakes use `read_head` directly.
pub fn read_response(stream: &mut TlsStream, pending: &mut Vec<u8>) -> Result<HttpResponse> {
    let mut tmp = [0u8; 8192];
    loop {
        let (status, headers) = read_head(stream, pending)?;
        if status == 100 {
            continue;
        }
        let chunked = header_value(&headers, "transfer-encoding")
            .map(|v| {
                v.to_ascii_lowercase()
                    .split(',')
                    .any(|p| p.trim() == "chunked")
            })
            .unwrap_or(false);
        let body = if chunked {
            read_chunked(stream, pending)?
        } else if let Some(len) = header_value(&headers, "content-length") {
            let len: usize = len
                .trim()
                .parse()
                .map_err(|_| Error(format!("invalid Content-Length '{len}'")))?;
            read_exact_pending(stream, pending, len, &mut tmp)?
        } else {
            read_to_eof(stream, pending, &mut tmp)?
        };
        return Ok(HttpResponse {
            status,
            headers,
            body,
        });
    }
}

fn ensure_pending(
    stream: &mut TlsStream,
    pending: &mut Vec<u8>,
    need: usize,
    tmp: &mut [u8],
) -> Result<()> {
    while pending.len() < need {
        let n = read_more(stream, pending, tmp)?;
        if n == 0 {
            bail!("unexpected EOF in HTTP response body");
        }
    }
    Ok(())
}

fn read_exact_pending(
    stream: &mut TlsStream,
    pending: &mut Vec<u8>,
    len: usize,
    tmp: &mut [u8],
) -> Result<Vec<u8>> {
    ensure_pending(stream, pending, len, tmp)?;
    Ok(pending.drain(..len).collect())
}

fn read_chunked(stream: &mut TlsStream, pending: &mut Vec<u8>) -> Result<Vec<u8>> {
    let mut tmp = [0u8; 8192];
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(pos) = find_bytes(pending, b"\r\n") {
                break pos;
            }
            if pending.len() > 8192 {
                bail!("chunk size line too long");
            }
            let n = read_more(stream, pending, &mut tmp)?;
            if n == 0 {
                bail!("unexpected EOF reading chunk size");
            }
        };
        let line = String::from_utf8_lossy(&pending[..line_end]).into_owned();
        pending.drain(..line_end + 2);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| Error(format!("invalid chunk size '{size_text}'")))?;
        if size == 0 {
            // Consume optional trailer headers terminated by an empty line.
            loop {
                if pending.starts_with(b"\r\n") {
                    pending.drain(..2);
                    break;
                }
                if let Some(pos) = find_bytes(pending, b"\r\n\r\n") {
                    pending.drain(..pos + 4);
                    break;
                }
                let n = read_more(stream, pending, &mut tmp)?;
                if n == 0 {
                    return Ok(body);
                }
            }
            return Ok(body);
        }
        if size > 16 * 1024 * 1024 {
            bail!("HTTP chunk of {size} bytes exceeds the 16 MiB limit");
        }
        ensure_pending(stream, pending, size + 2, &mut tmp)?;
        body.extend_from_slice(&pending[..size]);
        if &pending[size..size + 2] != b"\r\n" {
            bail!("malformed HTTP chunk terminator");
        }
        pending.drain(..size + 2);
    }
}

fn read_to_eof(stream: &mut TlsStream, pending: &mut Vec<u8>, tmp: &mut [u8]) -> Result<Vec<u8>> {
    let mut body = std::mem::take(pending);
    loop {
        match stream.read_some(tmp)? {
            Some(0) => break,
            Some(n) => body.extend_from_slice(&tmp[..n]),
            None => return Err(Error("timed out reading HTTP response body".into())),
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::{decode_text, same_origin_path};

    #[test]
    fn gateway_text_decodes_utf8_or_gbk() {
        assert_eq!(decode_text("认证成功".as_bytes()), "认证成功");
        // GBK for "认证失败"
        assert_eq!(decode_text(&[0xc8, 0xcf, 0xd6, 0xa4, 0xca, 0xa7, 0xb0, 0xdc]), "认证失败");
    }

    #[test]
    fn redirect_same_origin_only() {
        assert_eq!(
            same_origin_path("/client_getinfo.cgi", "/svpn/index.cgi", "gw", 443).unwrap(),
            "/client_getinfo.cgi"
        );
        assert_eq!(
            same_origin_path("next.cgi", "/a/b.cgi", "gw", 443).unwrap(),
            "/a/next.cgi"
        );
        assert!(same_origin_path("https://evil.example/x", "/a", "gw", 443).is_err());
        assert!(same_origin_path("//evil.example/x", "/a", "gw", 443).is_err());
        assert!(same_origin_path("http://gw/x", "/a", "gw", 443).is_err());
        assert!(same_origin_path("/a/../b", "/a", "gw", 443).is_err());
    }
}
