//! Windows test data path using the official Wintun userspace driver (wintun.dll 0.14.1).
//!
//! This exists so the protocol core can be exercised against a real gateway on Windows.
//! It is a test backend, not part of the macOS product. Requires an elevated process and
//! `wintun.dll` (amd64) next to svpnctl.exe. The adapter name is unique per PID and removed on exit.

#![cfg(target_os = "windows")]

use crate::bail;
use crate::error::{Error, Result};
use crate::tunnel::{Ipv4Net, Tunnel, TunnelParams};
use std::ffi::{c_void, CString};
use std::os::windows::ffi::OsStrExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

type Handle = *mut c_void;
type HModule = *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> HModule;
    fn GetProcAddress(module: HModule, name: *const i8) -> *mut c_void;
    fn FreeLibrary(module: HModule) -> i32;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn on_console_ctrl(_event: u32) -> i32 {
    STOP.store(true, Ordering::SeqCst);
    1
}

unsafe fn symbol<T: Copy>(module: HModule, name: &str) -> Result<T> {
    let cname = CString::new(name).map_err(|_| Error("invalid symbol name".into()))?;
    let proc = GetProcAddress(module, cname.as_ptr());
    if proc.is_null() {
        bail!("wintun.dll does not export {name}");
    }
    Ok(std::mem::transmute_copy(&proc))
}

struct WintunApi {
    module: HModule,
    create_adapter: unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> Handle,
    close_adapter: unsafe extern "system" fn(Handle),
    start_session: unsafe extern "system" fn(Handle, u32) -> Handle,
    end_session: unsafe extern "system" fn(Handle),
    receive_packet: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(Handle, *const u8),
    allocate_send_packet: unsafe extern "system" fn(Handle, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(Handle, *const u8),
    driver_version: unsafe extern "system" fn() -> u32,
}

impl WintunApi {
    fn load() -> Result<Self> {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wintun.dll"));
            }
        }
        candidates.push(std::path::PathBuf::from("wintun.dll"));
        let mut module = std::ptr::null_mut();
        let mut last_error = None;
        for path in candidates {
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let h = unsafe { LoadLibraryW(wide.as_ptr()) };
            if !h.is_null() {
                module = h;
                break;
            }
            last_error = Some(std::io::Error::last_os_error());
        }
        if module.is_null() {
            bail!(
                "cannot load wintun.dll (place the official amd64 DLL next to svpnctl.exe): {}",
                last_error
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".into())
            );
        }
        let result = (|| -> Result<Self> {
            Ok(Self {
                module,
                create_adapter: unsafe { symbol(module, "WintunCreateAdapter")? },
                close_adapter: unsafe { symbol(module, "WintunCloseAdapter")? },
                start_session: unsafe { symbol(module, "WintunStartSession")? },
                end_session: unsafe { symbol(module, "WintunEndSession")? },
                receive_packet: unsafe { symbol(module, "WintunReceivePacket")? },
                release_receive_packet: unsafe { symbol(module, "WintunReleaseReceivePacket")? },
                allocate_send_packet: unsafe { symbol(module, "WintunAllocateSendPacket")? },
                send_packet: unsafe { symbol(module, "WintunSendPacket")? },
                driver_version: unsafe { symbol(module, "WintunGetRunningDriverVersion")? },
            })
        })();
        if result.is_err() {
            unsafe { FreeLibrary(module) };
        }
        result
    }
}

impl Drop for WintunApi {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.module) };
    }
}

struct AdapterGuard<'a> {
    api: &'a WintunApi,
    handle: Handle,
}
impl Drop for AdapterGuard<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { (self.api.close_adapter)(self.handle) };
        }
    }
}

struct SessionGuard<'a> {
    api: &'a WintunApi,
    handle: Handle,
}
impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { (self.api.end_session)(self.handle) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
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

struct RouteCleanup {
    name: String,
    routes: Vec<Ipv4Net>,
}
impl Drop for RouteCleanup {
    fn drop(&mut self) {
        for net in self.routes.iter().rev() {
            let args: Vec<String> = vec![
                "interface".into(),
                "ipv4".into(),
                "delete".into(),
                "route".into(),
                format!("prefix={net}"),
                format!("interface={}", self.name),
            ];
            if let Err(e) = run_tool("netsh", &args) {
                eprintln!("warning: route cleanup failed for {net}: {e}");
            }
        }
    }
}

pub fn run(
    mut tunnel: Tunnel,
    params: &TunnelParams,
    routes: &[Ipv4Net],
    _mtu: u16,
    duration: Option<Duration>,
    _stop_file: Option<&std::path::Path>,
) -> Result<()> {
    let api = WintunApi::load()?;
    let version = unsafe { (api.driver_version)() };
    println!(
        "wintun: driver version {}.{}",
        version >> 16,
        version & 0xffff
    );
    let name = format!("SVPNTest{}", std::process::id());
    let wname = wide(&name);
    let wtype = wide("SVPN");
    let adapter = unsafe { (api.create_adapter)(wname.as_ptr(), wtype.as_ptr(), std::ptr::null()) };
    if adapter.is_null() {
        bail!(
            "WintunCreateAdapter failed (run elevated / check the Wintun driver): {}",
            std::io::Error::last_os_error()
        );
    }
    let _adapter_guard = AdapterGuard {
        api: &api,
        handle: adapter,
    };
    let session = unsafe { (api.start_session)(adapter, 0x40_0000) };
    if session.is_null() {
        bail!(
            "WintunStartSession failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _session_guard = SessionGuard {
        api: &api,
        handle: session,
    };

    let if_args: Vec<String> = vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "address".into(),
        name.clone(),
        "static".into(),
        params.address.to_string(),
        "255.255.255.255".into(),
    ];
    run_tool("netsh", &if_args)
        .map_err(|e| Error(format!("configure Wintun interface failed: {e}")))?;
    println!("interface: {name}");
    println!(
        "tunnel address: {}/{}",
        params.address, params.netmask_prefix
    );

    let _cleanup = RouteCleanup {
        name: name.clone(),
        routes: routes.to_vec(),
    };
    for net in routes {
        let args: Vec<String> = vec![
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "route".into(),
            format!("prefix={net}"),
            format!("interface={name}"),
            "metric=1".into(),
            "store=active".into(),
        ];
        run_tool("netsh", &args).map_err(|e| Error(format!("install route {net} failed: {e}")))?;
        println!("route: {net} -> {name}");
    }

    unsafe {
        SetConsoleCtrlHandler(Some(on_console_ctrl), 1);
    }
    tunnel.set_read_timeout(Some(Duration::from_millis(5)))?;
    println!("connected; press Ctrl-C to disconnect");
    let started = Instant::now();
    let mut sent = 0u64;
    let mut received = 0u64;
    const NO_MORE_ITEMS: i32 = 259;
    while !STOP.load(Ordering::SeqCst) {
        if let Some(limit) = duration {
            if started.elapsed() >= limit {
                println!("duration reached; disconnecting");
                break;
            }
        }
        // Wintun -> gateway
        loop {
            let mut size = 0u32;
            let packet = unsafe { (api.receive_packet)(session, &mut size) };
            if packet.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(NO_MORE_ITEMS) {
                    eprintln!("warning: WintunReceivePacket returned: {err}");
                }
                break;
            }
            let slice = unsafe { std::slice::from_raw_parts(packet, size as usize) };
            // Windows may emit IPv6 ND/MLD packets on a new adapter; this build tunnels IPv4 only.
            if slice.len() < 20 || slice[0] >> 4 != 4 {
                unsafe { (api.release_receive_packet)(session, packet) };
                continue;
            }
            let send_result = tunnel.send_packet(slice);
            unsafe { (api.release_receive_packet)(session, packet) };
            send_result?;
            sent += 1;
        }
        // gateway -> Wintun
        for _ in 0..128 {
            match tunnel.recv_packet()? {
                Some(packet) => {
                    let mut spins = 0;
                    loop {
                        let dst =
                            unsafe { (api.allocate_send_packet)(session, packet.len() as u32) };
                        if !dst.is_null() {
                            unsafe {
                                std::ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
                                (api.send_packet)(session, dst);
                            }
                            break;
                        }
                        spins += 1;
                        if spins >= 20 {
                            eprintln!(
                                "warning: Wintun send ring full; dropping one received packet"
                            );
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    received += 1;
                }
                None => break,
            }
        }
    }
    tunnel.shutdown();
    println!("packets: wintun->gateway={sent} gateway->wintun={received}");
    Ok(())
}
