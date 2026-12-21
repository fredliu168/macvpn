//! Route selection/validation and platform data-plane backends (macOS utun, Windows Wintun test).

use crate::bail;
use crate::error::Result;
use crate::tunnel::{Ipv4Net, Tunnel, TunnelParams};
use std::net::Ipv4Addr;

pub fn validate_routes(routes: &[Ipv4Net], gateway: Ipv4Addr) -> Result<Vec<Ipv4Net>> {
    let mut selected: Vec<Ipv4Net> = Vec::new();
    for net in routes {
        if net.is_default() {
            bail!("default route 0.0.0.0/0 is not installed by this client; pass internal CIDRs with --route or --gateway-routes");
        }
        if net.contains(gateway) {
            bail!("route {net} would capture the VPN gateway {gateway} itself; choose a narrower CIDR");
        }
        if !selected.contains(net) {
            selected.push(*net);
        }
    }
    Ok(selected)
}

/// Combines explicit `--route` entries with gateway-pushed routes (minus exclusions).
pub fn choose_routes(
    params: &TunnelParams,
    explicit: &[Ipv4Net],
    gateway_routes: bool,
    gateway: Ipv4Addr,
) -> Result<Vec<Ipv4Net>> {
    let mut all: Vec<Ipv4Net> = explicit.to_vec();
    if gateway_routes {
        for net in &params.routes {
            if net.is_default() {
                continue;
            }
            if params
                .exclude_routes
                .iter()
                .any(|ex| ex.contains(net.network()))
            {
                continue;
            }
            all.push(*net);
        }
    }
    validate_routes(&all, gateway)
}

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "macos")]
pub fn run_tunnel(
    tunnel: Tunnel,
    params: &TunnelParams,
    routes: &[Ipv4Net],
    mtu: u16,
    duration: Option<std::time::Duration>,
    stop_file: Option<&std::path::Path>,
) -> Result<()> {
    macos::run(tunnel, params, routes, mtu, duration, stop_file)
}

#[cfg(target_os = "windows")]
pub fn run_tunnel(
    tunnel: Tunnel,
    params: &TunnelParams,
    routes: &[Ipv4Net],
    mtu: u16,
    duration: Option<std::time::Duration>,
    stop_file: Option<&std::path::Path>,
) -> Result<()> {
    windows::run(tunnel, params, routes, mtu, duration, stop_file)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn run_tunnel(
    _tunnel: Tunnel,
    _params: &TunnelParams,
    _routes: &[Ipv4Net],
    _mtu: u16,
    _duration: Option<std::time::Duration>,
    _stop_file: Option<&std::path::Path>,
) -> Result<()> {
    Err(crate::error::Error(
        "the packet data path is only implemented for macOS utun and Windows Wintun".into(),
    ))
}

pub fn data_plane_available() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

pub fn data_plane_description() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS utun backend compiled in"
    } else if cfg!(target_os = "windows") {
        "Windows Wintun test backend compiled in (needs wintun.dll + elevation)"
    } else {
        "not available in this build target"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn route_validation_protects_gateway_and_default() {
        let gw = Ipv4Addr::new(203, 0, 113, 9);
        assert!(validate_routes(&[Ipv4Net::from_str("0.0.0.0/0").unwrap()], gw).is_err());
        assert!(validate_routes(&[Ipv4Net::from_str("203.0.113.0/24").unwrap()], gw).is_err());
        let ok = validate_routes(&[Ipv4Net::from_str("10.20.0.0/16").unwrap()], gw).unwrap();
        assert_eq!(ok.len(), 1);
    }
}
