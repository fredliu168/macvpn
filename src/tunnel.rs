//! NET_EXTEND tunnel handshake, gateway parameter parsing and IPv4 frame codec.
//!
//! Frame layout observed in iNode and independent implementations:
//!   `01 00 <length:u16 big-endian> <IPv4 packet>` (length includes the IPv4 header).

use crate::error::{Error, Result};
use crate::http::{header_value, read_head, HttpClient};
use crate::tls::TlsStream;
use crate::{bail, CLIENT_UA};
use std::collections::VecDeque;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Net {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self> {
        if prefix > 32 {
            bail!("invalid IPv4 prefix length /{prefix}");
        }
        let mask = mask_from_prefix(prefix);
        Ok(Self {
            network: Ipv4Addr::from(u32::from(addr) & mask),
            prefix,
        })
    }

    pub fn network(&self) -> Ipv4Addr {
        self.network
    }
    pub fn prefix(&self) -> u8 {
        self.prefix
    }
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask_from_prefix(self.prefix))
    }
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        let mask = mask_from_prefix(self.prefix);
        (u32::from(addr) & mask) == u32::from(self.network)
    }
    pub fn is_default(&self) -> bool {
        self.prefix == 0
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Ipv4Net {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let (ip, mask) = s
            .split_once('/')
            .ok_or_else(|| Error(format!("route '{s}' has no prefix")))?;
        let addr: Ipv4Addr = ip
            .trim()
            .parse()
            .map_err(|_| Error(format!("invalid route address '{ip}'")))?;
        let mask = mask.trim();
        let prefix = if mask.contains('.') {
            let m: Ipv4Addr = mask
                .parse()
                .map_err(|_| Error(format!("invalid route mask '{mask}'")))?;
            let value = u32::from(m);
            let ones = value.leading_ones() as u8;
            if value != mask_from_prefix(ones) {
                bail!("non-contiguous netmask '{mask}'");
            }
            ones
        } else {
            mask.parse::<u8>()
                .map_err(|_| Error(format!("invalid route prefix '{mask}'")))?
        };
        Self::new(addr, prefix)
    }
}

pub fn mask_from_prefix(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    }
}

fn parse_prefix_or_mask(value: &str) -> Result<u8> {
    let value = value.trim();
    if value.contains('.') {
        let m: Ipv4Addr = value
            .parse()
            .map_err(|_| Error(format!("invalid netmask '{value}'")))?;
        let v = u32::from(m);
        let ones = v.leading_ones() as u8;
        if v != mask_from_prefix(ones) {
            bail!("non-contiguous netmask '{value}'");
        }
        Ok(ones)
    } else {
        let p: u8 = value
            .parse()
            .map_err(|_| Error(format!("invalid prefix '{value}'")))?;
        if p > 32 {
            bail!("prefix /{p} is out of range");
        }
        Ok(p)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelParams {
    pub address: Ipv4Addr,
    pub netmask_prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub routes: Vec<Ipv4Net>,
    pub exclude_routes: Vec<Ipv4Net>,
    pub wins: Vec<Ipv4Addr>,
    pub keepalive_time: Option<u64>,
    pub unparsed_routes: Vec<String>,
}

impl TunnelParams {
    pub fn from_headers(headers: &[(String, String)]) -> Result<Self> {
        let address = header_value(headers, "IPADDRESS")
            .ok_or_else(|| Error("NET_EXTEND response has no IPADDRESS header".into()))?
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| Error("NET_EXTEND IPADDRESS is not a valid IPv4 address".into()))?;
        let netmask_prefix = match header_value(headers, "SUBNETMASK") {
            Some(v) => parse_prefix_or_mask(v)?,
            None => 32,
        };
        let gateway = match header_value(headers, "GATEWAY") {
            Some(v) if !v.trim().is_empty() => Some(
                v.trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| Error(format!("invalid gateway address '{}'", v.trim())))?,
            ),
            _ => None,
        };
        let mut params = Self {
            address,
            netmask_prefix,
            gateway,
            routes: Vec::new(),
            exclude_routes: Vec::new(),
            wins: Vec::new(),
            keepalive_time: None,
            unparsed_routes: Vec::new(),
        };
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("ROUTES") {
                parse_route_list(value, &mut params.routes, &mut params.unparsed_routes);
            } else if name.eq_ignore_ascii_case("EXCLUDE ROUTES")
                || name.eq_ignore_ascii_case("EXCLUDEROUTES")
            {
                let mut ignored = Vec::new();
                parse_route_list(value, &mut params.exclude_routes, &mut ignored);
            } else if name.eq_ignore_ascii_case("WINS") {
                for item in value.split([';', ',']) {
                    if let Ok(ip) = item.trim().parse::<Ipv4Addr>() {
                        params.wins.push(ip);
                    }
                }
            } else if name.eq_ignore_ascii_case("KEEPALIVETIME") {
                params.keepalive_time = value.trim().parse::<u64>().ok();
            }
        }
        Ok(params)
    }

    pub fn summary(&self) -> String {
        let mut s = format!("tunnel ip: {}/{}", self.address, self.netmask_prefix);
        if let Some(gw) = self.gateway {
            s.push_str(&format!(" gateway: {gw}"));
        }
        if let Some(k) = self.keepalive_time {
            s.push_str(&format!(" keepalive: {k}s"));
        }
        for r in &self.routes {
            s.push_str(&format!("\nroute: {r}"));
        }
        for r in &self.exclude_routes {
            s.push_str(&format!("\nexclude-route: {r}"));
        }
        s
    }
}

fn parse_route_list(value: &str, out: &mut Vec<Ipv4Net>, unparsed: &mut Vec<String>) {
    for entry in value.split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        match Ipv4Net::from_str(entry) {
            Ok(net) => {
                if !out.contains(&net) {
                    out.push(net);
                }
            }
            Err(_) => unparsed.push(entry.to_string()),
        }
    }
}

/// Validates an IPv4 packet before framing.
pub fn validate_ipv4_packet(packet: &[u8]) -> Result<()> {
    if packet.len() < 20 || packet.len() > 65535 {
        bail!("invalid IPv4 packet length {}", packet.len());
    }
    if packet[0] >> 4 != 4 {
        bail!("unsupported IP version {}", packet[0] >> 4);
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || ihl > packet.len() {
        bail!(
            "invalid IPv4 IHL {ihl} for packet of {} bytes",
            packet.len()
        );
    }
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total != packet.len() {
        bail!(
            "IPv4 total length {total} differs from packet length {}",
            packet.len()
        );
    }
    Ok(())
}

/// RFC 1071 one's-complement checksum.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an IPv4 packet carrying an ICMP echo request, for the NET_EXTEND data path.
pub fn build_icmp_echo_request(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    const PAYLOAD: &[u8] = b"svpn-mac";
    let total = 20 + 8 + PAYLOAD.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[8] = 64;
    p[9] = 1; // ICMP
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let ip_sum = internet_checksum(&p[..20]);
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    p[20] = 8; // echo request
    p[24..26].copy_from_slice(&id.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p[28..].copy_from_slice(PAYLOAD);
    let icmp_sum = internet_checksum(&p[20..]);
    p[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    p
}

/// If `packet` is an ICMP echo reply from `expected_src` to `expected_dst` with `id`, returns
/// the echo sequence number.
pub fn match_icmp_echo_reply(
    packet: &[u8],
    expected_src: Ipv4Addr,
    expected_dst: Ipv4Addr,
    id: u16,
) -> Option<u16> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || ihl + 8 > packet.len() || packet[9] != 1 {
        return None;
    }
    if Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]) != expected_src
        || Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]) != expected_dst
    {
        return None;
    }
    if packet[ihl] != 0 || packet[ihl + 1] != 0 {
        return None;
    }
    if u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) != id {
        return None;
    }
    Some(u16::from_be_bytes([packet[ihl + 6], packet[ihl + 7]]))
}

/// Wraps an IPv4 packet in the 4-byte H3C tunnel frame header.
pub fn encode_frame(packet: &[u8]) -> Result<Vec<u8>> {
    validate_ipv4_packet(packet)?;
    let mut frame = Vec::with_capacity(packet.len() + 4);
    frame.extend_from_slice(&[1, 0]);
    frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    frame.extend_from_slice(packet);
    Ok(frame)
}

/// Incremental decoder tolerant of coalesced and split TLS records.
#[derive(Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.buffer.extend_from_slice(data);
        let mut used = 0usize;
        let mut packets = Vec::new();
        loop {
            let remaining = &self.buffer[used..];
            if remaining.len() < 4 {
                break;
            }
            if remaining[0] != 1 || remaining[1] != 0 {
                bail!(
                    "unsupported tunnel frame type {:02x} {:02x}",
                    remaining[0],
                    remaining[1]
                );
            }
            let len = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
            if len < 20 {
                bail!("invalid tunnel frame length {len}");
            }
            if remaining.len() < len + 4 {
                break;
            }
            let packet = &remaining[4..len + 4];
            validate_ipv4_packet(packet)?;
            packets.push(packet.to_vec());
            used += len + 4;
        }
        if used > 0 {
            self.buffer.drain(..used);
        }
        if self.buffer.len() > 65539 {
            bail!("tunnel receive buffer exceeded one maximum frame");
        }
        Ok(packets)
    }
}

pub struct Tunnel {
    stream: TlsStream,
    decoder: FrameDecoder,
    queue: VecDeque<Vec<u8>>,
    pending: Vec<u8>,
}

impl Tunnel {
    pub fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        let frame = encode_frame(packet)?;
        self.stream.write_all(&frame)
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn drain_queue(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(p) = self.queue.pop_front() {
            return Ok(Some(p));
        }
        if !self.pending.is_empty() {
            let data = std::mem::take(&mut self.pending);
            for packet in self.decoder.feed(&data)? {
                self.queue.push_back(packet);
            }
            if let Some(p) = self.queue.pop_front() {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }

    /// Returns Ok(None) when no complete packet is available before the socket timeout.
    pub fn recv_packet(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(p) = self.drain_queue()? {
            return Ok(Some(p));
        }
        let mut tmp = [0u8; 16384];
        match self.stream.read_some(&mut tmp)? {
            None => Ok(None),
            Some(0) => Err(Error("tunnel closed by gateway".into())),
            Some(n) => {
                let packets = self.decoder.feed(&tmp[..n])?;
                self.queue.extend(packets);
                self.drain_queue()
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.stream.shutdown();
    }
}

/// Opens a new pinned TLS stream and performs the `NET_EXTEND` handshake.
pub fn open_tunnel(
    client: &HttpClient,
    mac: &str,
    handshake_timeout: Duration,
) -> Result<(Tunnel, TunnelParams)> {
    if !client.has_cookie("svpnginfo") {
        bail!("cannot open tunnel without the svpnginfo login cookie");
    }
    if mac.contains(['\r', '\n']) {
        bail!("invalid MAC address header value");
    }
    let cookie = client.cookie_header().unwrap_or_default();
    let mut stream = client.open_stream()?;
    stream.set_read_timeout(Some(handshake_timeout))?;
    let request = format!(
        "NET_EXTEND / HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nCookie: {}\r\nMAC-Address: {}\r\nContent-Length: 0\r\n\r\n",
        client.authority(),
        CLIENT_UA,
        cookie,
        mac
    );
    stream.write_all(request.as_bytes())?;
    let mut pending = Vec::new();
    let (status, headers) = read_head(&mut stream, &mut pending)?;
    if status != 200 {
        let location = header_value(&headers, "location").unwrap_or("");
        bail!("NET_EXTEND handshake failed: HTTP {status} {location}");
    }
    let params = TunnelParams::from_headers(&headers)?;
    let tunnel = Tunnel {
        stream,
        decoder: FrameDecoder::new(),
        queue: VecDeque::new(),
        pending,
    };
    Ok((tunnel, params))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icmp_packet(id: u16, seq: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 1;
        p[12..16].copy_from_slice(&[10, 66, 0, 2]);
        p[16..20].copy_from_slice(&[10, 66, 0, 1]);
        p[20] = 8;
        p[24..26].copy_from_slice(&id.to_be_bytes());
        p[26..28].copy_from_slice(&seq.to_be_bytes());
        p
    }

    #[test]
    fn frame_roundtrip_and_split() {
        let p1 = icmp_packet(1, 1);
        let p2 = icmp_packet(1, 2);
        let f1 = encode_frame(&p1).unwrap();
        let f2 = encode_frame(&p2).unwrap();
        assert_eq!(&f1[..4], &[1, 0, 0, 28]);
        let mut all = f1.clone();
        all.extend_from_slice(&f2);
        let mut dec = FrameDecoder::new();
        assert!(dec.feed(&all[..3]).unwrap().is_empty());
        assert!(dec.feed(&all[3..20]).unwrap().is_empty());
        let first = dec.feed(&all[20..f1.len() + 2]).unwrap();
        assert_eq!(first, vec![p1.clone()]);
        let second = dec.feed(&all[f1.len() + 2..]).unwrap();
        assert_eq!(second, vec![p2]);
        assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn rejects_bad_frames() {
        let mut dec = FrameDecoder::new();
        assert!(dec.feed(&[2, 0, 0, 28]).is_err());
        let mut dec = FrameDecoder::new();
        assert!(dec.feed(&[1, 0, 0, 4, 0, 0, 0, 0]).is_err());
        let mut bad = icmp_packet(1, 1);
        bad[0] = 0x65;
        assert!(encode_frame(&bad).is_err());
    }

    #[test]
    fn parse_gateway_headers() {
        let headers: Vec<(String, String)> = [
            ("IPADDRESS", "10.66.0.2"),
            ("SUBNETMASK", "24"),
            ("GATEWAY", "10.66.0.1"),
            ("ROUTES", "172.16.0.0/16;192.168.100.7/24;bogus"),
            ("KEEPALIVETIME", "30"),
            ("WINS", "10.66.0.10;10.66.0.11"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let p = TunnelParams::from_headers(&headers).unwrap();
        assert_eq!(p.address, Ipv4Addr::new(10, 66, 0, 2));
        assert_eq!(p.netmask_prefix, 24);
        assert_eq!(p.routes.len(), 2);
        assert_eq!(p.routes[0].to_string(), "172.16.0.0/16");
        assert_eq!(p.routes[1].to_string(), "192.168.100.0/24");
        assert_eq!(p.unparsed_routes, vec!["bogus"]);
        assert_eq!(p.keepalive_time, Some(30));
        assert_eq!(p.wins.len(), 2);
    }

    #[test]
    fn route_parsing_variants() {
        assert_eq!(
            Ipv4Net::from_str("10.1.2.3/255.255.0.0")
                .unwrap()
                .to_string(),
            "10.1.0.0/16"
        );
        assert!(Ipv4Net::from_str("10.0.0.0/33").is_err());
        assert!(Ipv4Net::from_str("10.0.0.0/255.0.255.0").is_err());
    }

    #[test]
    fn icmp_echo_request_is_well_formed_and_reply_matches() {
        let src = Ipv4Addr::new(10, 1, 1, 3);
        let dst = Ipv4Addr::new(10, 1, 1, 1);
        let req = build_icmp_echo_request(src, dst, 0x4242, 7);
        assert_eq!(req.len(), 36);
        assert_eq!(req[9], 1);
        assert_eq!(req[20], 8);
        // Recompute the IPv4 header checksum: it must validate to zero.
        assert_eq!(internet_checksum(&req[..20]), 0);
        assert_eq!(internet_checksum(&req[20..]), 0);
        validate_ipv4_packet(&req).unwrap();

        let mut reply = vec![0u8; 20];
        reply[0] = 0x45;
        reply[2..4].copy_from_slice(&(20u16 + 8).to_be_bytes());
        reply[9] = 1;
        reply[12..16].copy_from_slice(&dst.octets());
        reply[16..20].copy_from_slice(&src.octets());
        let mut icmp = vec![0u8; 8];
        icmp[0] = 0; // echo reply
        icmp[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
        icmp[6..8].copy_from_slice(&7u16.to_be_bytes());
        reply.extend_from_slice(&icmp);
        assert_eq!(match_icmp_echo_reply(&reply, dst, src, 0x4242), Some(7));
        assert_eq!(match_icmp_echo_reply(&reply, dst, src, 0x4243), None);
        assert_eq!(match_icmp_echo_reply(&reply, src, dst, 0x4242), None);
        assert_eq!(match_icmp_echo_reply(&req, dst, src, 0x4242), None);
    }
}
