//! Gateway discovery: `GET /svpn/index.cgi` -> redirect -> gateway info XML.

use crate::error::{Context, Error, Result};
use crate::http::HttpClient;
use crate::{bail, DISCOVERY_UA};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCapabilities {
    pub password: bool,
    pub cert: bool,
    pub dkey: bool,
    pub vldimg: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayUrls {
    pub login: String,
    pub logout: String,
    pub checkonline: String,
    pub challenge: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayInfo {
    pub auth: AuthCapabilities,
    pub urls: GatewayUrls,
}

impl GatewayInfo {
    pub fn summary(&self) -> String {
        format!(
            "auth: password={} cert={} dkey={} vldimg={}\nurl.login: {}\nurl.logout: {}\nurl.checkonline: {}\nurl.challenge: {}",
            self.auth.password,
            self.auth.cert,
            self.auth.dkey,
            self.auth.vldimg,
            self.urls.login,
            self.urls.logout,
            self.urls.checkonline,
            self.urls.challenge
        )
    }
}

/// Performs the discovery request and parses the gateway info document.
pub fn discover(client: &mut HttpClient) -> Result<GatewayInfo> {
    let response = client.get_follow("/svpn/index.cgi", DISCOVERY_UA, 5)?;
    if response.status != 200 {
        bail!("discovery failed: HTTP {} from gateway", response.status);
    }
    let text = response.body_text();
    parse_gateway_info(&text)
}

fn child_text<'a, 'input>(node: roxmltree::Node<'a, 'input>, name: &str) -> Option<&'a str> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
        .and_then(|n| n.text())
        .map(str::trim)
}

fn normalize_url(value: &str, what: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.contains(['\r', '\n']) {
        bail!("gateway returned an invalid {what} URL");
    }
    if value.starts_with('/') {
        Ok(value.to_string())
    } else if value.contains("://") {
        // Keep only the path, and only for the same gateway; the client never follows a URL
        // carrying another host.
        let (_, rest) = value.split_once("://").unwrap_or(("", value));
        match rest.find('/') {
            Some(i) => Ok(rest[i..].to_string()),
            None => Ok("/".to_string()),
        }
    } else {
        Ok(format!("/{value}"))
    }
}

pub fn parse_gateway_info(xml: &str) -> Result<GatewayInfo> {
    let xml = xml.trim_start_matches('\u{feff}').trim();
    if xml.is_empty() {
        bail!("gateway returned an empty discovery document");
    }
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| Error(format!("invalid discovery XML: {e}")))?;
    let root = doc.root_element();
    if root.tag_name().name() != "data" {
        bail!("unexpected discovery XML root <{}>", root.tag_name().name());
    }
    let gateway: roxmltree::Node<'_, '_> = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "gatewayinfo")
        .context("discovery XML has no <gatewayinfo>")?;
    let auth_node = gateway
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "auth")
        .context("discovery XML has no <auth> section")?;
    let flag = |name: &str| {
        auth_node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    };
    let auth = AuthCapabilities {
        password: flag("supportPassword"),
        cert: flag("supportCert"),
        dkey: flag("supportDKey"),
        vldimg: flag("supportvldimg"),
    };
    let url_node = gateway
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "url")
        .context("discovery XML has no <url> section")?;
    let get = |name: &str| -> Result<String> {
        let v = child_text(url_node, name)
            .ok_or_else(|| Error(format!("discovery XML has no <{name}> URL")))?;
        normalize_url(v, name)
    };
    let urls = GatewayUrls {
        login: get("login")?,
        logout: get("logout")?,
        checkonline: get("checkonline")?,
        challenge: get("challenge")?,
    };
    Ok(GatewayInfo { auth, urls })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<data>
        <gatewayinfo>
            <auth><supportPassword>true</supportPassword><supportCert>false</supportCert><supportDKey>false</supportDKey><supportvldimg>false</supportvldimg></auth>
            <url><login>/_xml/login.cgi</login><logout>/_xml/logout.cgi</logout><checkonline>/_xml/checkonline.cgi</checkonline><challenge>/_xml/login_challenge.cgi</challenge></url>
        </gatewayinfo>
    </data>"#;

    #[test]
    fn parses_gateway_info() {
        let info = parse_gateway_info(SAMPLE).unwrap();
        assert!(info.auth.password);
        assert!(!info.auth.vldimg);
        assert_eq!(info.urls.login, "/_xml/login.cgi");
        assert_eq!(info.urls.challenge, "/_xml/login_challenge.cgi");
    }

    #[test]
    fn rejects_empty_document() {
        assert!(parse_gateway_info("").is_err());
    }
}
