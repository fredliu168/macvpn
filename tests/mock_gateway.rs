//! End-to-end protocol-core test against a local mock TLS gateway.
//! Covers: certificate pinning before HTTP, discovery redirect + chunked XML, login form encoding,
//! cookie handling, NET_EXTEND parameter parsing and bidirectional IPv4 framing.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use svpn_core::auth::{self, ClientMeta};
use svpn_core::discovery;
use svpn_core::http::HttpClient;
use svpn_core::tls;
use svpn_core::tunnel;
use svpn_core::tunnel::{encode_frame, FrameDecoder};

const CERT_PEM: &[u8] = include_bytes!("fixtures/mock-cert.pem");
const KEY_PEM: &[u8] = include_bytes!("fixtures/mock-key.pem");
const PIN_HEX: &str = "8991b0e776497819580fc1a6cccc020936ef8a608b83db74960525806276f47f";

struct MockGateway {
    addr: SocketAddr,
    pin: [u8; 32],
    stop: Arc<AtomicBool>,
    http_hits: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl MockGateway {
    fn start() -> Self {
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &CERT_PEM[..])
            .map(|c| c.unwrap())
            .collect();
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut &KEY_PEM[..])
            .unwrap()
            .expect("test key");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let http_hits = Arc::new(AtomicUsize::new(0));
        let stop_thread = stop.clone();
        let hits_thread = http_hits.clone();
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => handle_connection(tcp, config.clone(), hits_thread.clone()),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            pin: tls::parse_pin(PIN_HEX).unwrap(),
            stop,
            http_hits,
            handle: Some(handle),
        }
    }
}

impl Drop for MockGateway {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_request<S: Read>(stream: &mut S) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let content_len = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body: Vec<u8> = buf[head_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(content_len);
    Some((first, headers, body))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn http_response(stream: &mut impl Write, status: &str, extra_headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
}

fn percent_decode(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&input[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn icmp_packet(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20] = 8; // echo request
    p[24..26].copy_from_slice(&id.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p
}

fn handle_connection(tcp: TcpStream, config: Arc<ServerConfig>, http_hits: Arc<AtomicUsize>) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let conn = match ServerConnection::new(config) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut stream = StreamOwned::new(conn, tcp);
    let Some((first, headers, body)) = read_request(&mut stream) else {
        return;
    };
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let ua = header(&headers, "user-agent").unwrap_or("");

    if method == "NET_EXTEND" {
        let cookie = header(&headers, "cookie").unwrap_or("");
        if cookie != "svpnginfo=mock-session-abc123" || header(&headers, "mac-address").is_none() {
            http_response(&mut stream, "403 Forbidden", "", b"");
            return;
        }
        http_hits.fetch_add(1, Ordering::SeqCst);
        let head = concat!(
            "HTTP/1.1 200 OK\r\n",
            "IPADDRESS: 10.66.0.2\r\n",
            "SUBNETMASK: 24\r\n",
            "GATEWAY: 10.66.0.1\r\n",
            "ROUTES: 172.16.0.0/16;192.168.100.0/24;bogus-route\r\n",
            "EXCLUDE ROUTES: 172.16.99.0/24\r\n",
            "KEEPALIVETIME: 30\r\n",
            "\r\n",
        );
        stream.write_all(head.as_bytes()).unwrap();
        // Two server packets coalesced into one TLS write; the second tests leftover handling
        // when they arrive in the same record as the header block.
        let g1 = icmp_packet([10, 66, 0, 1], [10, 66, 0, 2], 7, 1);
        let g2 = icmp_packet([10, 66, 0, 1], [10, 66, 0, 2], 7, 2);
        let mut frames = encode_frame(&g1).unwrap();
        frames.extend(encode_frame(&g2).unwrap());
        stream.write_all(&frames).unwrap();
        stream.flush().unwrap();

        // Read one client frame, then echo it back verbatim as two writes (split test).
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            if buf.len() >= 4 {
                let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                if buf.len() >= len + 4 {
                    let frame = buf[..len + 4].to_vec();
                    stream.write_all(&frame[..7]).unwrap();
                    stream.flush().unwrap();
                    std::thread::sleep(Duration::from_millis(10));
                    stream.write_all(&frame[7..]).unwrap();
                    stream.flush().unwrap();
                    break;
                }
            }
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        // Wait briefly so the client can read the echo before the socket closes.
        let _ = stream.read(&mut tmp);
        return;
    }

    http_hits.fetch_add(1, Ordering::SeqCst);
    match (method, path) {
        ("GET", "/svpn/index.cgi") => {
            if !ua.contains("SSLVPN-Client/3.0") {
                http_response(&mut stream, "404 Not Found", "", b"");
                return;
            }
            http_response(
                &mut stream,
                "302 Found",
                "Location-Action: Connection\r\nLocation: /client_getinfo.cgi\r\n",
                b"",
            );
        }
        ("GET", "/client_getinfo.cgi") => {
            if !ua.contains("SSLVPN-Client/3.0") {
                http_response(&mut stream, "404 Not Found", "", b"");
                return;
            }
            let xml = concat!(
                "<data>\n\t<gatewayinfo>\n\t\t<auth>\n",
                "\t\t\t<supportPassword>true</supportPassword>\n",
                "\t\t\t<supportCert>false</supportCert>\n",
                "\t\t\t<supportDKey>false</supportDKey>\n",
                "\t\t\t<supportvldimg>false</supportvldimg>\n",
                "\t\t</auth>\n\t\t<url>\n",
                "\t\t\t<login>/_xml/login.cgi</login>\n",
                "\t\t\t<logout>/_xml/logout.cgi</logout>\n",
                "\t\t\t<checkonline>/_xml/checkonline.cgi</checkonline>\n",
                "\t\t\t<challenge>/_xml/login_challenge.cgi</challenge>\n",
                "\t\t</url>\n\t</gatewayinfo>\n</data>\n",
            );
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n")
                .unwrap();
            for chunk in xml.as_bytes().chunks(53) {
                stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .unwrap();
                stream.write_all(chunk).unwrap();
                stream.write_all(b"\r\n").unwrap();
            }
            stream.write_all(b"0\r\n\r\n").unwrap();
            stream.flush().unwrap();
        }
        ("POST", "/_xml/login.cgi") => {
            let raw = String::from_utf8_lossy(&body);
            let Some(encoded) = raw.strip_prefix("request=") else {
                http_response(&mut stream, "400 Bad Request", "", b"bad form");
                return;
            };
            let xml = percent_decode(encoded);
            let is_deny = xml.contains("<username>deny</username>");
            let valid = (xml.contains("<username>alice+ops</username>") || is_deny)
                && (is_deny || xml.contains("<password>p%40ss%20word%26%3Cx%3E</password>"))
                && xml.contains("<private>")
                && xml.contains("<OS>MacOS</OS>")
                && !xml.contains("p@ss");
            if !valid {
                http_response(&mut stream, "400 Bad Request", "", b"bad login xml");
                return;
            }
            if is_deny {
                http_response(&mut stream, "200 OK", "", b"<data><result>Failed</result><replyMessage>bad password</replyMessage></data>");
                return;
            }
            http_response(
                &mut stream,
                "200 OK",
                "Set-Cookie: svpnginfo=mock-session-abc123; Path=/; HttpOnly\r\nContent-Type: text/html\r\n",
                b"<data><result>Success</result><replyMessage></replyMessage><private></private></data>",
            );
        }
        ("GET", "/_xml/logout.cgi") => {
            http_response(
                &mut stream,
                "200 OK",
                "",
                b"<data><result>Success</result></data>",
            );
        }
        _ => http_response(&mut stream, "404 Not Found", "", b""),
    }
}

fn test_meta() -> ClientMeta {
    ClientMeta {
        language: "CN".into(),
        os: "MacOS".into(),
        mac: "aa-bb-cc-dd-ee-ff".into(),
    }
}

#[test]
fn rejected_login_reports_gateway_message_and_keeps_no_cookie() {
    let gw = MockGateway::start();
    let mut client = HttpClient::new("127.0.0.1", gw.addr.port(), gw.pin, Duration::from_secs(5));
    let info = discovery::discover(&mut client).unwrap();
    let meta = test_meta();
    let e = auth::login(&mut client, &info, "deny", "wrong-password", &meta, None).unwrap_err();
    assert!(
        e.to_string().contains("bad password"),
        "unexpected error: {e}"
    );
    assert!(!client.has_cookie("svpnginfo"));
    assert_eq!(
        gw.http_hits.load(Ordering::SeqCst),
        3,
        "wrong password must not be retried"
    );
}

#[test]
fn full_protocol_flow_against_mock_gateway() {
    let gw = MockGateway::start();
    let host = "127.0.0.1";

    // 1. Wrong pin is rejected during TLS and no HTTP bytes reach the server.
    let mut wrong = HttpClient::new(host, gw.addr.port(), [0u8; 32], Duration::from_secs(5));
    let e = discovery::discover(&mut wrong).unwrap_err();
    assert!(
        e.to_string().contains("certificate pin mismatch"),
        "unexpected error: {e}"
    );
    assert_eq!(
        gw.http_hits.load(Ordering::SeqCst),
        0,
        "HTTP was sent despite pin mismatch"
    );

    // 2. Correct pin: discovery follows the redirect and decodes chunked XML.
    let mut client = HttpClient::new(host, gw.addr.port(), gw.pin, Duration::from_secs(5));
    let info = discovery::discover(&mut client).unwrap();
    assert!(info.auth.password && !info.auth.cert && !info.auth.vldimg);
    assert_eq!(info.urls.login, "/_xml/login.cgi");
    assert_eq!(info.urls.logout, "/_xml/logout.cgi");

    // 3. Login with tricky characters exercises XML escaping + double URL encoding.
    let meta = test_meta();
    auth::login(
        &mut client,
        &info,
        "alice+ops",
        "p@ss word&<x>",
        &meta,
        None,
    )
    .unwrap();
    assert!(client.has_cookie("svpnginfo"));
    assert_eq!(
        client.cookie_header().as_deref(),
        Some("svpnginfo=mock-session-abc123")
    );

    // 4. Tunnel handshake and parameter parsing.
    let (mut tunnel, params) =
        tunnel::open_tunnel(&client, &meta.mac, Duration::from_secs(5)).unwrap();
    assert_eq!(params.address.to_string(), "10.66.0.2");
    assert_eq!(params.netmask_prefix, 24);
    assert_eq!(params.gateway.unwrap().to_string(), "10.66.0.1");
    assert_eq!(params.routes.len(), 2);
    assert_eq!(params.routes[1].to_string(), "192.168.100.0/24");
    assert_eq!(params.unparsed_routes, vec!["bogus-route"]);
    assert_eq!(params.exclude_routes[0].to_string(), "172.16.99.0/24");
    assert_eq!(params.keepalive_time, Some(30));
    let selected =
        svpn_core::platform::choose_routes(&params, &[], true, "10.66.0.1".parse().unwrap())
            .unwrap();
    assert!(selected.iter().all(|n| n.to_string() != "172.16.99.0/24"));

    // 5. Two coalesced greeting packets; then echo one client packet back split across records.
    let expect1 = icmp_packet([10, 66, 0, 1], [10, 66, 0, 2], 7, 1);
    let expect2 = icmp_packet([10, 66, 0, 1], [10, 66, 0, 2], 7, 2);
    assert_eq!(tunnel.recv_packet().unwrap().unwrap(), expect1);
    assert_eq!(tunnel.recv_packet().unwrap().unwrap(), expect2);
    let client_pkt = icmp_packet([10, 66, 0, 2], [10, 66, 0, 1], 9, 3);
    tunnel.send_packet(&client_pkt).unwrap();
    let mut echoed = Vec::new();
    for _ in 0..10 {
        match tunnel.recv_packet().unwrap() {
            Some(p) => {
                echoed = p;
                break;
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    assert_eq!(echoed, client_pkt);
    // sanity: encoded frame round-trips through the standalone decoder
    let mut dec = FrameDecoder::new();
    let one = dec.feed(&encode_frame(&client_pkt).unwrap()).unwrap();
    assert_eq!(one, vec![client_pkt]);
    tunnel.shutdown();

    // 6. Best-effort logout still works on a fresh connection with stored cookie.
    let logout = client.get(&info.urls.logout, svpn_core::CLIENT_UA).unwrap();
    assert_eq!(logout.status, 200);
}
