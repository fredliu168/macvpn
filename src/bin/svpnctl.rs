//! svpnctl - command-line front end for the from-scratch svpn-mac protocol core.

use base64::Engine;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use svpn_core::auth::{self, ClientMeta};
use svpn_core::discovery;
use svpn_core::error::{Context, Result};
use svpn_core::http::HttpClient;
use svpn_core::platform;
use svpn_core::tls;
use svpn_core::tunnel::{self, Ipv4Net};
use svpn_core::{bail, parse_endpoint};

const HELP: &str = "svpnctl - experimental H3C iNode-compatible SSL VPN client

USAGE:
  svpnctl probe    https://HOST:PORT
  svpnctl discover https://HOST:PORT --servercert PIN
  svpnctl login    https://HOST:PORT --servercert PIN --username USER --password-stdin
  svpnctl tunnel-test https://HOST:PORT --servercert PIN --username USER --password-stdin [--seconds 3]
  svpnctl icmp-test https://HOST:PORT --servercert PIN --username USER --password-stdin [--target IP] [--count 3] [--seconds 1]
  svpnctl connect  https://HOST:PORT --servercert PIN --username USER --password-stdin [--route CIDR]... [--gateway-routes] [--mtu 1400] [--seconds N]
  svpnctl doctor

OPTIONS:
  --servercert PIN   Gateway certificate DER SHA-256: 64 hex digits (':' allowed) or base64
  --username USER    Account name
  --password-stdin   Read the password from the first line of stdin (never from argv)
  --mac MAC          Client MAC sent in login metadata (default 0000-0000-0000)
  --os OS            Client OS string in login metadata (default: build platform name)
  --captcha CODE     Verification code, if the gateway asks for one
  --route CIDR       Extra IPv4 route to install (repeatable; default route is rejected)
  --gateway-routes   Also install routes pushed by the gateway in NET_EXTEND
  --mtu N            utun MTU for connect (576..1500, default 1400)
  --seconds N        Auto-disconnect after N seconds (connect / tunnel-test); per-echo wait for icmp-test
  --target IP        ICMP target for icmp-test (default: tunnel GATEWAY from NET_EXTEND)
  --count N          Number of ICMP echo requests for icmp-test (default: 3)
  --stop-file PATH   Gracefully stop `connect` when PATH exists (used by the macOS GUI)
  -h, --help         Show this help

NOTES:
  * probe performs only a TLS handshake and prints the observed certificate fingerprint.
  * discover/login send no credentials until the pinned certificate is verified.
  * tunnel-test logs in and opens NET_EXTEND, reports parameters and any packets received.
  * icmp-test sends IPv4/ICMP echo inside NET_EXTEND (no utun, no root) and reports replies.
  * connect uses macOS utun (root/sudo) or, on Windows test builds, Wintun + wintun.dll (elevated).
  * The client never retries a rejected password or verification code automatically.
";

#[derive(Default)]
struct Opts {
    endpoint: Option<String>,
    servercert: Option<String>,
    username: Option<String>,
    password_stdin: bool,
    mac: Option<String>,
    os: Option<String>,
    captcha: Option<String>,
    routes: Vec<Ipv4Net>,
    gateway_routes: bool,
    mtu: Option<u16>,
    seconds: Option<u64>,
    target: Option<std::net::Ipv4Addr>,
    count: Option<u32>,
    stop_file: Option<PathBuf>,
}

fn parse_opts(args: &[String]) -> Result<Opts> {
    let mut o = Opts::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let mut value = |name: &str| -> Result<String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| svpn_core::Error(format!("{name} needs a value")))
        };
        match arg {
            "--servercert" => o.servercert = Some(value("--servercert")?),
            "--username" => o.username = Some(value("--username")?),
            "--password-stdin" => o.password_stdin = true,
            "--mac" => o.mac = Some(value("--mac")?),
            "--os" => o.os = Some(value("--os")?),
            "--captcha" => o.captcha = Some(value("--captcha")?),
            "--route" => {
                let v = value("--route")?;
                o.routes.push(v.parse::<Ipv4Net>()?);
            }
            "--gateway-routes" => o.gateway_routes = true,
            "--seconds" => {
                let v = value("--seconds")?;
                o.seconds = Some(
                    v.parse::<u64>()
                        .map_err(|_| svpn_core::Error("invalid --seconds value".into()))?,
                );
            }
            "--target" => {
                let v = value("--target")?;
                o.target = Some(
                    v.parse()
                        .map_err(|_| svpn_core::Error("invalid --target IPv4 address".into()))?,
                );
            }
            "--count" => {
                let v = value("--count")?;
                o.count = Some(
                    v.parse()
                        .map_err(|_| svpn_core::Error("invalid --count value".into()))?,
                );
            }
            "--stop-file" => {
                o.stop_file = Some(PathBuf::from(value("--stop-file")?));
            }
            "--mtu" => {
                let v = value("--mtu")?;
                o.mtu = Some(
                    v.parse::<u16>()
                        .map_err(|_| svpn_core::Error("invalid --mtu value".into()))?,
                );
            }
            other if other.starts_with('-') => bail!("unknown option '{other}' (see --help)"),
            other if o.endpoint.is_none() => o.endpoint = Some(other.to_string()),
            other => bail!("unexpected positional argument '{other}'"),
        }
        i += 1;
    }
    Ok(o)
}

fn required_endpoint(o: &Opts) -> Result<(String, u16)> {
    let endpoint = o
        .endpoint
        .as_deref()
        .ok_or_else(|| svpn_core::Error("missing gateway endpoint (https://HOST:PORT)".into()))?;
    parse_endpoint(endpoint)
}

fn required_pin(o: &Opts) -> Result<[u8; 32]> {
    let pin = o
        .servercert
        .as_deref()
        .ok_or_else(|| svpn_core::Error("--servercert PIN is required for this command".into()))?;
    tls::parse_pin(pin)
}

fn password_from_stdin() -> Result<String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| svpn_core::Error(format!("read password from stdin failed: {e}")))?;
    let line = buf.lines().next().unwrap_or("").to_string();
    if line.is_empty() {
        bail!("empty password on stdin");
    }
    Ok(line)
}

fn require_stdin_password(o: &Opts) -> Result<String> {
    if !o.password_stdin {
        bail!("--password-stdin is required (pipe the password on stdin; it is never accepted in argv)");
    }
    password_from_stdin()
}

fn require_username(o: &Opts) -> Result<String> {
    match o.username.as_deref() {
        Some(u) if !u.is_empty() => Ok(u.to_string()),
        _ => bail!("--username is required"),
    }
}

fn resolve_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Some(ip);
    }
    use std::net::ToSocketAddrs;
    (host, 443).to_socket_addrs().ok()?.find_map(|a| match a {
        std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
        std::net::SocketAddr::V6(_) => None,
    })
}

fn cmd_probe(o: &Opts) -> Result<()> {
    let (host, port) = required_endpoint(o)?;
    let der = tls::probe_certificate(&host, port, Duration::from_secs(12))?;
    let fp = tls::cert_fingerprint(&der);
    println!("gateway: {host}:{port}");
    println!("cert-sha256-hex: {}", tls::fingerprint_hex(&fp));
    println!(
        "cert-sha256-base64: {}",
        base64::engine::general_purpose::STANDARD.encode(fp)
    );
    println!("note: verify this fingerprint out-of-band with the network administrator");
    Ok(())
}

fn make_client(o: &Opts, timeout: Duration) -> Result<HttpClient> {
    let (host, port) = required_endpoint(o)?;
    let pin = required_pin(o)?;
    Ok(HttpClient::new(host, port, pin, timeout))
}

fn cmd_discover(o: &Opts) -> Result<()> {
    let mut client = make_client(o, Duration::from_secs(15))?;
    let info = discovery::discover(&mut client)?;
    println!("gateway: {}", client.authority());
    println!("{}", info.summary());
    Ok(())
}

fn login_flow(o: &Opts) -> Result<(HttpClient, discovery::GatewayInfo, ClientMeta)> {
    let username = require_username(o)?;
    let password = require_stdin_password(o)?;
    let mut client = make_client(o, Duration::from_secs(20))?;
    let info = discovery::discover(&mut client)?;
    let meta = ClientMeta::local(o.mac.clone(), o.os.clone());
    let result = auth::login(
        &mut client,
        &info,
        &username,
        &password,
        &meta,
        o.captcha.as_deref(),
    )?;
    if let Some(reply) = result.reply_message {
        println!("gateway message: {reply}");
    }
    Ok((client, info, meta))
}

fn cmd_login(o: &Opts) -> Result<()> {
    let (client, _info, _meta) = login_flow(o)?;
    println!("login: ok (tunnel session cookie acquired; value not printed)");
    println!("gateway: {}", client.authority());
    Ok(())
}

/// Best-effort logout. The gateway may keep this response open (no Content-Length), so use a
/// short timeout instead of blocking the command for the full request timeout.
fn logout_short(client: &mut HttpClient, path: &str) {
    client.set_timeout(Duration::from_secs(2));
    let _ = client.get(path, svpn_core::CLIENT_UA);
}

fn cmd_tunnel_test(o: &Opts) -> Result<()> {
    let seconds = o.seconds.unwrap_or(3).max(1);
    let (mut client, info, meta) = login_flow(o)?;
    let (mut tunnel, params) = tunnel::open_tunnel(&client, &meta.mac, Duration::from_secs(20))?;
    println!("net_extend: ok");
    println!("{}", params.summary());
    tunnel.set_read_timeout(Some(Duration::from_millis(200)))?;
    let started = std::time::Instant::now();
    let mut count = 0u64;
    let mut bytes = 0u64;
    while started.elapsed() < Duration::from_secs(seconds) {
        if let Some(pkt) = tunnel.recv_packet()? {
            count += 1;
            bytes += pkt.len() as u64;
        }
    }
    tunnel.shutdown();
    let elapsed = started.elapsed();
    logout_short(&mut client, &info.urls.logout);
    println!(
        "observed {count} gateway packet(s), {bytes} bytes in {}s (no packets sent)",
        elapsed.as_secs()
    );
    Ok(())
}

/// Sends ICMP echo requests as tunnel frames (no utun / root required). This validates that the
/// gateway forwards IPv4 packets over NET_EXTEND and that replies come back to the tunnel.
fn cmd_icmp_test(o: &Opts) -> Result<()> {
    let count = o.count.unwrap_or(3).clamp(1, 20) as u16;
    let wait = Duration::from_secs(o.seconds.unwrap_or(1).max(1));
    let (mut client, info, meta) = login_flow(o)?;
    let (mut tunnel, params) = tunnel::open_tunnel(&client, &meta.mac, Duration::from_secs(20))?;
    println!("net_extend: ok");
    println!("{}", params.summary());
    let dst = o.target.or(params.gateway).ok_or_else(|| {
        svpn_core::Error("no --target given and gateway pushed no GATEWAY".into())
    })?;
    let src = params.address;
    let id = (std::process::id() & 0xffff) as u16;
    tunnel.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut replies = 0u32;
    let mut rtts: Vec<f64> = Vec::new();
    for seq in 1..=count {
        let packet = tunnel::build_icmp_echo_request(src, dst, id, seq);
        let t0 = std::time::Instant::now();
        tunnel.send_packet(&packet)?;
        print!("icmp {src} -> {dst} seq={seq}: ");
        loop {
            match tunnel.recv_packet()? {
                Some(pkt) => {
                    if tunnel::match_icmp_echo_reply(&pkt, dst, src, id) == Some(seq) {
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        println!("reply in {ms:.1} ms");
                        rtts.push(ms);
                        replies += 1;
                        break;
                    }
                }
                None => {
                    if t0.elapsed() >= wait {
                        println!("timeout after {} ms", wait.as_millis());
                        break;
                    }
                }
            }
        }
        if seq < count {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    tunnel.shutdown();
    let summary = if rtts.is_empty() {
        format!("icmp summary: {replies}/{count} replies")
    } else {
        let min = rtts.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = rtts.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        format!("icmp summary: {replies}/{count} replies, rtt min {min:.1} ms max {max:.1} ms")
    };
    println!("{summary}");
    logout_short(&mut client, &info.urls.logout);
    if replies == 0 {
        bail!("no ICMP echo reply received through the tunnel");
    }
    Ok(())
}

fn cmd_connect(o: &Opts) -> Result<()> {
    if !platform::data_plane_available() {
        bail!("connect needs a packet data-plane backend; this build target does not have one");
    }
    let mtu = o.mtu.unwrap_or(1400);
    if !(576..=1500).contains(&mtu) {
        bail!("--mtu must be between 576 and 1500");
    }
    #[cfg(target_os = "macos")]
    if unsafe { libc::geteuid() } != 0 {
        bail!("connect requires root to create utun and install routes; rerun under sudo");
    }
    let (mut client, info, meta) = login_flow(o)?;
    let (tunnel, params) = tunnel::open_tunnel(&client, &meta.mac, Duration::from_secs(20))?;
    println!("{}", params.summary());
    let (host, _port) = required_endpoint(o)?;
    // Safety check targets the external TLS gateway endpoint, not params.gateway (which is the
    // in-tunnel next hop and must stay reachable through the tunnel).
    let gateway_ip = match resolve_ipv4(&host) {
        Some(ip) => ip,
        None => bail!("cannot determine the gateway's IPv4 address for route safety checks"),
    };
    let routes = platform::choose_routes(&params, &o.routes, o.gateway_routes, gateway_ip)?;
    if routes.is_empty() {
        println!("warning: no routes selected; only the tunnel interface will be created");
    }
    let duration = o.seconds.map(Duration::from_secs);
    let result = platform::run_tunnel(
        tunnel,
        &params,
        &routes,
        mtu,
        duration,
        o.stop_file.as_deref(),
    );
    // Best-effort logout on the control channel; tunnel shutdown happened in run_tunnel.
    logout_short(&mut client, &info.urls.logout);
    result
}

fn cmd_doctor() -> Result<()> {
    println!("os: {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("data-plane: {}", platform::data_plane_description());
    #[cfg(unix)]
    println!("euid: {}", unsafe { libc::geteuid() });
    for tool in ["/sbin/ifconfig", "/sbin/route"] {
        println!(
            "{tool}: {}",
            if std::path::Path::new(tool).exists() {
                "present"
            } else {
                "absent"
            }
        );
    }
    println!(
        "auth flow: discovery -> pinned TLS -> XML password login -> NET_EXTEND -> IPv4 frames"
    );
    Ok(())
}

fn real_main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print!("{HELP}");
        return Ok(());
    };
    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            print!("{HELP}");
            return Ok(());
        }
        "-V" | "--version" => {
            println!("svpnctl {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    let o = parse_opts(&args[1..]).context("parse arguments")?;
    match cmd.as_str() {
        "probe" => cmd_probe(&o),
        "discover" => cmd_discover(&o),
        "login" => cmd_login(&o),
        "tunnel-test" => cmd_tunnel_test(&o),
        "icmp-test" => cmd_icmp_test(&o),
        "connect" => cmd_connect(&o),
        "doctor" => cmd_doctor(),
        other => bail!("unknown command '{other}' (see --help)"),
    }
}

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
