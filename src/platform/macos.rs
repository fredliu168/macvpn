//! macOS packet tunnel data path: native `utun` + `/sbin/ifconfig` + `/sbin/route`.
//!
//! This file is compiled only on macOS. It does not use a kernel extension or NetworkExtension;
//! the process must run as root (the same practical requirement as OpenConnect/vpnc-scripts).

use crate::bail;
use crate::error::{Context, Error, Result};
use crate::tunnel::{
    build_icmp_echo_request, match_icmp_echo_reply, Ipv4Net, Tunnel, TunnelParams,
};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const AF_SYSTEM: c_int = 32;
const SYSPROTO_CONTROL: c_int = 2;
const AF_SYS_CONTROL: u16 = 2;
const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";
const UTUN_OPT_IFNAME: c_int = 2;
const CTLIOCGINFO: libc::c_ulong = 0xC064_4E03;
const AF_INET_U32: u32 = 2;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: c_int) {
    STOP.store(true, Ordering::SeqCst);
}

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [c_char; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

struct Utun {
    fd: c_int,
    ifname: String,
}

impl Utun {
    fn create() -> Result<Self> {
        let fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if fd < 0 {
            return Err(Error(format!(
                "socket(PF_SYSTEM, SYSPROTO_CONTROL) failed: {}",
                last_os_error()
            )));
        }
        // Ensure fd is closed on every error path below.
        let guard = FdGuard(fd);
        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; 96],
        };
        for (dst, src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.as_bytes()) {
            *dst = *src as c_char;
        }
        let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) };
        if rc < 0 {
            return Err(Error(format!(
                "ioctl(CTLIOCGINFO) failed: {}",
                last_os_error()
            )));
        }
        let addr = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: AF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: 0,
            sc_reserved: [0; 5],
        };
        let rc = unsafe {
            libc::connect(
                fd,
                &addr as *const SockaddrCtl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(Error(format!(
                "connect(utun control) failed: {}",
                last_os_error()
            )));
        }
        let mut name_buf = [0u8; 64];
        let mut name_len = name_buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name_buf.as_mut_ptr() as *mut c_void,
                &mut name_len,
            )
        };
        if rc < 0 {
            return Err(Error(format!(
                "getsockopt(UTUN_OPT_IFNAME) failed: {}",
                last_os_error()
            )));
        }
        let ifname = unsafe { CStr::from_ptr(name_buf.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned();
        if ifname.is_empty() {
            bail!("kernel returned an empty utun interface name");
        }
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(Error(format!(
                "fcntl(O_NONBLOCK) on utun failed: {}",
                last_os_error()
            )));
        }
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD, 0) };
        if fd_flags >= 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) };
        }
        std::mem::forget(guard);
        Ok(Self { fd, ifname })
    }

    /// Reads one IPv4 packet, skipping the 4-byte address-family prefix used by macOS utun.
    fn read_ipv4(&self, out: &mut [u8]) -> Result<Option<usize>> {
        let mut buf = vec![0u8; 65540];
        loop {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Error(format!("read(utun) failed: {e}")));
            }
            let n = n as usize;
            if n < 4 {
                bail!("short read from utun ({n} bytes)");
            }
            let family = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            if family != AF_INET_U32 {
                // IPv6 or another family: this build only forwards IPv4.
                continue;
            }
            let len = n - 4;
            if len < 20 {
                bail!("utun returned an IPv4 packet shorter than 20 bytes");
            }
            if out.len() < len {
                bail!("utun packet of {len} bytes exceeds caller buffer");
            }
            out[..len].copy_from_slice(&buf[4..n]);
            return Ok(Some(len));
        }
    }

    /// Writes an IPv4 packet with the 4-byte utun address-family prefix.
    fn write_ipv4(&self, packet: &[u8]) -> Result<()> {
        let mut buf = Vec::with_capacity(packet.len() + 4);
        buf.extend_from_slice(&AF_INET_U32.to_be_bytes());
        buf.extend_from_slice(packet);
        let mut offset = 0usize;
        let mut spins = 0usize;
        while offset < buf.len() {
            let n = unsafe {
                libc::write(
                    self.fd,
                    buf[offset..].as_ptr() as *const c_void,
                    buf.len() - offset,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    spins += 1;
                    if spins > 1000 {
                        bail!("write(utun) repeatedly returned EWOULDBLOCK");
                    }
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Error(format!("write(utun) failed: {e}")));
            }
            if n == 0 {
                bail!("write(utun) returned zero bytes");
            }
            offset += n as usize;
        }
        Ok(())
    }
}

impl Drop for Utun {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

struct FdGuard(c_int);
impl Drop for FdGuard {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn run_tool(program: &str, args: &[String]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| Error(format!("cannot run {program}: {e}")))?;
    if !output.status.success() {
        bail!(
            "{} {} failed ({}): {}",
            program,
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

struct RouteCleanup<'a> {
    ifname: String,
    routes: &'a [Ipv4Net],
}
impl Drop for RouteCleanup<'_> {
    fn drop(&mut self) {
        for net in self.routes.iter().rev() {
            let args = route_args("delete", net, &self.ifname);
            if let Err(e) = run_tool("/sbin/route", &args) {
                eprintln!("warning: route cleanup failed for {net}: {e}");
            }
        }
    }
}

fn route_args(action: &str, net: &Ipv4Net, ifname: &str) -> Vec<String> {
    vec![
        "-n".to_string(),
        action.to_string(),
        "-net".to_string(),
        net.to_string(),
        "-interface".to_string(),
        ifname.to_string(),
    ]
}

pub fn run(
    mut tunnel: Tunnel,
    params: &TunnelParams,
    routes: &[Ipv4Net],
    mtu: u16,
    duration: Option<Duration>,
    stop_file: Option<&Path>,
) -> Result<()> {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        bail!("creating utun and installing routes requires root; run the command under sudo");
    }
    let utun = Utun::create().context("create utun interface")?;
    println!("interface: {}", utun.ifname);
    println!(
        "tunnel address: {}/{}",
        params.address, params.netmask_prefix
    );

    let if_args: Vec<String> = vec![
        utun.ifname.clone(),
        "inet".into(),
        params.address.to_string(),
        params.address.to_string(),
        "netmask".into(),
        "255.255.255.255".into(),
        "mtu".into(),
        mtu.to_string(),
        "up".into(),
    ];
    run_tool("/sbin/ifconfig", &if_args).context("configure utun interface")?;

    // Register cleanup before installing routes so a failure on route N still removes 1..N-1.
    let _cleanup = RouteCleanup {
        ifname: utun.ifname.clone(),
        routes,
    };
    for net in routes {
        run_tool("/sbin/route", &route_args("add", net, &utun.ifname))
            .map_err(|e| Error(format!("install route {net} failed: {e}")))?;
        println!("route: {net} -> {}", utun.ifname);
    }

    unsafe {
        libc::signal(libc::SIGINT, on_signal as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as libc::sighandler_t);
    }
    tunnel.set_read_timeout(Some(Duration::from_millis(10)))?;
    println!("connected; press Ctrl-C to disconnect");

    // The gateway pushes KEEPALIVETIME (usually 30s): a client that only sits idle is
    // disconnected. iNode keeps the session alive with a small client -> gateway ICMP echo
    // request (the gateway statistics count it as "keepalive replies"). Send it a bit more
    // often than the advertised interval so an idle tunnel survives.
    let keepalive_interval = params
        .keepalive_time
        .filter(|&t| t > 0)
        .map(|t| Duration::from_secs((t.saturating_mul(3) / 4).max(1)));
    let keepalive_gateway = params.gateway;
    let mut next_keepalive = keepalive_interval.map(|d| Instant::now() + d);
    let mut keepalive_seq: u16 = 0;
    let mut keepalives_sent: u64 = 0;
    let mut keepalive_replies: u64 = 0;
    const KEEPALIVE_ID: u16 = 0x5356; // "SV"

    let mut packet = vec![0u8; 65536];
    let mut sent_packets: u64 = 0;
    let mut received_packets: u64 = 0;
    let started = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        // The GUI cannot rely on signals here (they may be ignored in the authorization
        // context), so it drops a stop file that the data loop polls instead.
        if stop_file.is_some_and(|path| path.exists()) {
            println!("stop file detected; disconnecting");
            break;
        }
        if let Some(limit) = duration {
            if started.elapsed() >= limit {
                println!("duration reached; disconnecting");
                break;
            }
        }
        if let (Some(deadline), Some(interval)) = (next_keepalive, keepalive_interval) {
            if Instant::now() >= deadline {
                if let Some(gw) = keepalive_gateway {
                    keepalive_seq = keepalive_seq.wrapping_add(1);
                    let echo =
                        build_icmp_echo_request(params.address, gw, KEEPALIVE_ID, keepalive_seq);
                    tunnel.send_packet(&echo)?;
                    keepalives_sent += 1;
                    if keepalives_sent == 1 {
                        println!("keepalive: ICMP echo to {gw} every {}s", interval.as_secs());
                    }
                }
                next_keepalive = Some(Instant::now() + interval);
            }
        }
        loop {
            if STOP.load(Ordering::SeqCst) || stop_file.is_some_and(|path| path.exists()) {
                break;
            }
            match utun.read_ipv4(&mut packet)? {
                Some(len) => {
                    tunnel.send_packet(&packet[..len])?;
                    sent_packets += 1;
                }
                None => break,
            }
        }
        for _ in 0..128 {
            if STOP.load(Ordering::SeqCst) || stop_file.is_some_and(|path| path.exists()) {
                break;
            }
            match tunnel.recv_packet()? {
                Some(packet) => {
                    if let Some(gw) = keepalive_gateway {
                        if match_icmp_echo_reply(&packet, gw, params.address, KEEPALIVE_ID)
                            .is_some()
                        {
                            keepalive_replies += 1;
                            continue;
                        }
                    }
                    utun.write_ipv4(&packet)?;
                    received_packets += 1;
                }
                None => break,
            }
        }
        if sent_packets == u64::MAX || received_packets == u64::MAX {
            sent_packets = 0;
            received_packets = 0;
        }
    }
    println!("keepalive: sent {keepalives_sent}, replies {keepalive_replies}");
    tunnel.shutdown();
    Ok(())
}
