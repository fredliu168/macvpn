//! iNode v7-compatible login over the discovered gateway login endpoint.
//!
//! Wire facts (independently checked against iNode PC 7.3 E0598 strings, logs and memory):
//! - form body is `request=` + percent-encoded XML
//! - password is percent-encoded inside the XML, then the entire XML is percent-encoded again
//! - `<private>` carries a 22-byte client-version token: `01 16` followed by 20 obfuscated bytes
//!   (16 bytes of `LANG 0x11 VERSION...`, a 4-byte nonce, two XOR passes)
//! - success is `<data><result>Success</result>...` and a `svpnginfo` cookie

use crate::discovery::GatewayInfo;
use crate::error::{Error, Result};
use crate::http::HttpClient;
use crate::{bail, CLIENT_UA};
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};

/// Public wire-format constant used by iNode V7 client-version tokens.
const VERSION_MIX: &[u8] = b"Oly5D62FaE94W7";
const CLIENT_VERSION: &str = "V7.30-0598";

#[derive(Debug, Clone)]
pub struct ClientMeta {
    pub language: String,
    pub os: String,
    pub mac: String,
}

impl ClientMeta {
    pub fn local(mac: Option<String>, os: Option<String>) -> Self {
        let default_os = match std::env::consts::OS {
            "macos" => "MacOS",
            "windows" => "Windows",
            other => other,
        };
        Self {
            language: "CN".to_string(),
            os: os.unwrap_or_else(|| default_os.to_string()),
            mac: mac.unwrap_or_else(|| "0000-0000-0000".to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoginSummary {
    pub reply_message: Option<String>,
}

fn xor_mix(data: &mut [u8], key: &[u8]) {
    let len = data.len();
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()] ^ key[(len - 1 - i) % key.len()];
    }
}

/// Builds the iNode V7 client-version token (22 bytes, Base64). Deterministic given the nonce.
pub fn version_token_with_nonce(language: &str, version: &str, nonce: [u8; 4]) -> Result<String> {
    let mut plain = [0u8; 16];
    let lang = language.as_bytes();
    if lang.len() != 2 {
        bail!("client language must be two ASCII bytes");
    }
    let version = version.as_bytes();
    if version.len() + 3 > plain.len() {
        bail!("client version string is too long");
    }
    plain[..2].copy_from_slice(lang);
    plain[2] = 0x11;
    plain[3..3 + version.len()].copy_from_slice(version);
    let key: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    xor_mix(&mut plain, key.as_bytes());
    let mut encoded = [0u8; 20];
    encoded[..16].copy_from_slice(&plain);
    encoded[16..].copy_from_slice(&nonce);
    xor_mix(&mut encoded, VERSION_MIX);
    let mut token = Vec::with_capacity(22);
    token.extend_from_slice(&[1, 22]);
    token.extend_from_slice(&encoded);
    Ok(base64::engine::general_purpose::STANDARD.encode(token))
}

/// Generates a fresh version token using the OS RNG. Retries if the encoded bytes contain NUL.
pub fn client_version_token(language: &str) -> Result<String> {
    let rng = SystemRandom::new();
    for _ in 0..64 {
        let mut nonce = [0u8; 4];
        rng.fill(&mut nonce)
            .map_err(|_| Error("OS random generator failed".into()))?;
        let token = version_token_with_nonce(language, CLIENT_VERSION, nonce)?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(token.as_bytes())
            .map_err(|_| Error("internal base64 failure".into()))?;
        if !raw.contains(&0) {
            return Ok(token);
        }
    }
    Err(Error(
        "could not generate a version token without NUL bytes".into(),
    ))
}

/// Decodes a token; kept public for diagnostics and round-trip tests.
pub fn decode_version_token(token: &str) -> Result<String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(token.as_bytes())
        .map_err(|_| Error("invalid version token base64".into()))?;
    if raw.len() != 22 || raw[0] != 1 || raw[1] != 22 {
        bail!("invalid version token header");
    }
    let mut data = raw[2..].to_vec();
    xor_mix(&mut data, VERSION_MIX);
    let key: String = data[16..].iter().map(|b| format!("{b:02x}")).collect();
    xor_mix(&mut data[..16], key.as_bytes());
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Percent-encodes every byte outside RFC 3986 unreserved characters (uppercase hex).
pub fn percent_encode_component(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Builds the XML document that is placed (percent-encoded) in the `request` form field.
pub fn build_login_xml(
    username: &str,
    password: &str,
    meta: &ClientMeta,
    captcha: Option<&str>,
) -> Result<String> {
    let token = client_version_token(&meta.language)?;
    let vld = match captcha {
        Some(code) if !code.is_empty() => format!("<vldCode>{}</vldCode>", xml_escape(code)),
        _ => String::new(),
    };
    Ok(format!(
        "<data><username>{}</username><password>{}</password>{}<language>{}</language><OS>{}</OS><macAddress>{}</macAddress><private>{}</private></data>\r\n",
        xml_escape(username),
        percent_encode_component(password.as_bytes()),
        vld,
        xml_escape(&meta.language),
        xml_escape(&meta.os),
        xml_escape(&meta.mac),
        token
    ))
}

/// Complete form body (`request=<encoded xml>`).
pub fn build_login_body(
    username: &str,
    password: &str,
    meta: &ClientMeta,
    captcha: Option<&str>,
) -> Result<String> {
    let xml = build_login_xml(username, password, meta, captcha)?;
    Ok(format!(
        "request={}",
        percent_encode_component(xml.as_bytes())
    ))
}

/// Extracts `<result>` and `<replyMessage>` from a login response body.
pub fn parse_login_result(xml: &str) -> Result<(bool, Option<String>)> {
    let xml = xml.trim_start_matches('\u{feff}').trim();
    if xml.eq_ignore_ascii_case("success") {
        return Ok((true, None));
    }
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| Error(format!("invalid login response XML: {e}")))?;
    let root = doc.root_element();
    let find = |name: &str| {
        root.descendants()
            .find(|n| n.is_element() && n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    };
    let result = find("result");
    let reply = find("replyMessage").or_else(|| find("message"));
    let ok = result
        .as_deref()
        .map(|r| r.eq_ignore_ascii_case("success") || r.contains("Success"))
        .unwrap_or(false);
    if result.is_none() && !ok {
        if let Some(html_title) = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("title"))
            .and_then(|n| n.text())
        {
            return Err(Error(format!(
                "gateway returned a non-API response: {html_title}"
            )));
        }
    }
    Ok((ok, reply))
}

/// Submits credentials once. Never retries; failed credentials or captcha requests stop here.
pub fn login(
    client: &mut HttpClient,
    info: &GatewayInfo,
    username: &str,
    password: &str,
    meta: &ClientMeta,
    captcha: Option<&str>,
) -> Result<LoginSummary> {
    if username.is_empty() {
        bail!("username is empty");
    }
    if password.is_empty() {
        bail!("password is empty");
    }
    if !info.auth.password {
        bail!("gateway discovery reports that password authentication is disabled");
    }
    if info.auth.vldimg && captcha.map(|c| c.trim().is_empty()).unwrap_or(true) {
        bail!("gateway requires a verification code, which this build does not handle yet");
    }
    let body = build_login_body(username, password, meta, captcha)?;
    let response = client.post_form(&info.urls.login, CLIENT_UA, body.as_bytes())?;
    if response.status != 200 {
        bail!(
            "login failed: HTTP {} from {}",
            response.status,
            info.urls.login
        );
    }
    let text = response.body_text();
    let (ok, reply) = parse_login_result(&text)?;
    if !ok {
        bail!(
            "gateway rejected login: {}",
            reply.unwrap_or_else(|| "no reply message".to_string())
        );
    }
    if !client.has_cookie("svpnginfo") {
        bail!("login succeeded but gateway did not issue the svpnginfo tunnel cookie");
    }
    Ok(LoginSummary {
        reply_message: reply,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_token_roundtrip() {
        let token = version_token_with_nonce("CN", "V7.30-0598", [1, 2, 3, 4]).unwrap();
        let plain = decode_version_token(&token).unwrap();
        let bytes = plain.as_bytes();
        assert_eq!(&bytes[..3], b"CN\x11");
        assert_eq!(&bytes[3..13], b"V7.30-0598");
    }

    #[test]
    fn login_body_encodes_password_twice() {
        let meta = ClientMeta {
            language: "EN".into(),
            os: "MacOS".into(),
            mac: "aa-bb-cc-dd-ee-ff".into(),
        };
        let body = build_login_body("alice+ops", "p@ss word&<x>", &meta, None).unwrap();
        assert!(body.starts_with("request=%3Cdata%3E%3Cusername%3Ealice%2Bops"));
        // password characters are percent-encoded, then '%' itself is encoded again.
        assert!(body.contains("p%2540ss%2520word%2526%253Cx%253E"));
        assert!(body.contains("%3Cprivate%3E"));
        assert!(!body.contains("p@ss"));
    }

    #[test]
    fn result_parser_success_and_failure() {
        let (ok, _) = parse_login_result(
            "<data><result>Success</result><replyMessage></replyMessage></data>",
        )
        .unwrap();
        assert!(ok);
        let (ok, reply) = parse_login_result(
            "<data><result>Failed</result><replyMessage>bad password</replyMessage></data>",
        )
        .unwrap();
        assert!(!ok);
        assert_eq!(reply.as_deref(), Some("bad password"));
    }
}
