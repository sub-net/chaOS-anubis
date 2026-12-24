//! Host CLI & live QEMU PVH IPv6 SPOE/HTTP proof harness for `chaOS-anubis`.
//!
//! Subcommands:
//! - `pmem-write <path> [--size-mib 2] [--key-hex <64hex>] [--deny <cidr>]... [--allow <cidr>]... [--deny-file <file>]`
//!   Atomically writes/updates a double-buffered `ANUBPM01` `virtio-pmem` image (zero VM restart).
//! - `proof-single <host.sock> <guest.sock> <guest_ipv6> <spoe_port> <http_port> <pmem_img> <key_hex>`
//!   Exercises live QEMU PVH `chaOS-anubis` over IPv6 NDP+TCP: SPOE, PoW solve, cookie pass,
//!   replay rejection, hot `virtio-pmem` CIDR ban reload, `/robots.txt`, `/healthz`, `/metrics`.
//! - `proof-dual-l2 <h1.sock> <g1.sock> <ip1> <h2.sock> <g2.sock> <ip2> <spoe_port> <http_port>`
//!   Exercises TWO live PVH `chaOS-anubis` VMs linked by raw L2 (`0x88B5`): proves stateless
//!   Ed25519 cookie acceptance across nodes + cross-node L2 replay rejection.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use anubis_core::crypto::{decode_hex_32, solve_pow_fast};
use anubis_core::net_types::{Cidr, Cidr4, Cidr6};
use anubis_core::pmem_feed::write_snapshot;
use anubis_core::spoe::{
    FrameParseStatus, SpoeFrame, TypedData, encode_haproxy_hello, encode_notify, parse_frame,
};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv6Address, Ipv6Cidr};

const IP_MTU: usize = 9000;

struct DgramNic {
    sock: UnixDatagram,
    peer: String,
    rx_queue: VecDeque<Vec<u8>>,
}

impl DgramNic {
    fn new(local: &str, peer: &str) -> Self {
        let _ = std::fs::remove_file(local);
        let sock = UnixDatagram::bind(local).expect("bind host dgram socket");
        sock.set_nonblocking(true).expect("set nonblocking");
        Self {
            sock,
            peer: peer.to_owned(),
            rx_queue: VecDeque::new(),
        }
    }

    fn drain_rx(&mut self) {
        let mut buf = vec![0u8; IP_MTU + 64];
        loop {
            match self.sock.recv(&mut buf) {
                Ok(n) if n > 0 => self.rx_queue.push_back(buf[..n].to_vec()),
                _ => break,
            }
        }
    }
}

struct HostRxToken(Vec<u8>);
impl RxToken for HostRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct HostTxToken<'a>(&'a DgramNic);
impl TxToken for HostTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        let _ = self.0.sock.send_to(&buf, &self.0.peer);
        r
    }
}

impl Device for DgramNic {
    type RxToken<'a>
        = HostRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = HostTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.drain_rx();
        let pkt = self.rx_queue.pop_front()?;
        Some((HostRxToken(pkt), HostTxToken(self)))
    }

    fn transmit(&mut self, _ts: Instant) -> Option<Self::TxToken<'_>> {
        Some(HostTxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 14 + IP_MTU;
        caps.max_burst_size = Some(16);
        caps
    }
}

struct HostPeer {
    nic: DgramNic,
    iface: Interface,
    guest_ip: Ipv6Address,
    next_port: u16,
    t0: StdInstant,
}

impl HostPeer {
    fn new(host_sock: &str, guest_sock: &str, guest_ip_str: &str, mac_last: u8) -> Self {
        let mut nic = DgramNic::new(host_sock, guest_sock);
        let guest_ip: Ipv6Address = guest_ip_str.parse().expect("valid guest ipv6");
        let mut host_octets = guest_ip.octets();
        host_octets[15] = 0x01;
        let host_ip = Ipv6Address::from(host_octets);

        let cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0x00, 0x00, 0xaa, 0xbb, mac_last,
        ])));
        let mut iface = Interface::new(cfg, &mut nic, Instant::ZERO);
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv6(Ipv6Cidr::new(host_ip, 64)))
                .unwrap();
        });
        Self {
            nic,
            iface,
            guest_ip,
            next_port: 40000,
            t0: StdInstant::now(),
        }
    }

    fn alloc_port(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port = self.next_port.wrapping_add(1).max(40000);
        p
    }

    fn http_get(&mut self, port: u16, req: &str) -> String {
        let raw = self.tcp_exchange(port, req.as_bytes(), |buf| {
            let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                return false;
            };
            let head = std::str::from_utf8(&buf[..hdr_end]).unwrap_or("");
            let cl = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            buf.len() >= hdr_end + 4 + cl
        });
        String::from_utf8(raw).expect("utf8 http response")
    }

    fn spoe_check(
        &mut self,
        port: u16,
        stream_id: u64,
        args: &[(&str, TypedData)],
    ) -> Vec<(String, TypedData)> {
        let mut wire = Vec::new();
        encode_haproxy_hello(16_384, false, &mut wire);
        encode_notify(stream_id, 1, "check-anubis", args, &mut wire);

        let raw = self.tcp_exchange(port, &wire, |buf| {
            let FrameParseStatus::Complete {
                frame: SpoeFrame::AgentHello { .. },
                consumed: n1,
            } = parse_frame(buf)
            else {
                return false;
            };
            matches!(
                parse_frame(&buf[n1..]),
                FrameParseStatus::Complete {
                    frame: SpoeFrame::Ack { .. },
                    ..
                }
            )
        });

        let FrameParseStatus::Complete {
            frame: SpoeFrame::AgentHello { .. },
            consumed: n1,
        } = parse_frame(&raw)
        else {
            panic!("missing AGENT-HELLO in response");
        };
        let FrameParseStatus::Complete {
            frame: SpoeFrame::Ack { actions, .. },
            ..
        } = parse_frame(&raw[n1..])
        else {
            panic!("missing ACK in response");
        };
        actions
    }

    fn tcp_exchange<F>(&mut self, port: u16, req_bytes: &[u8], mut is_done: F) -> Vec<u8>
    where
        F: FnMut(&[u8]) -> bool,
    {
        let mut sockets = SocketSet::new(vec![]);
        let sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 65536]),
            tcp::SocketBuffer::new(vec![0u8; 65536]),
        );
        let handle = sockets.add(sock);
        let local_port = self.alloc_port();
        let deadline = StdInstant::now() + Duration::from_secs(12);

        let cx = self.iface.context();
        sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(cx, (IpAddress::Ipv6(self.guest_ip), port), local_port)
            .expect("tcp connect");

        let mut sent = 0usize;
        let mut resp = Vec::new();
        let mut tmp = [0u8; 8192];

        while StdInstant::now() < deadline {
            let now = Instant::from_micros(self.t0.elapsed().as_micros() as i64);
            let _ = self.iface.poll(now, &mut self.nic, &mut sockets);
            let s = sockets.get_mut::<tcp::Socket>(handle);

            if sent < req_bytes.len()
                && s.can_send()
                && let Ok(n) = s.send_slice(&req_bytes[sent..])
            {
                sent += n;
            }
            while s.can_recv() {
                match s.recv_slice(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => resp.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
            if sent == req_bytes.len() && is_done(&resp) {
                s.close();
                for _ in 0..8 {
                    let now = Instant::from_micros(self.t0.elapsed().as_micros() as i64);
                    let _ = self.iface.poll(now, &mut self.nic, &mut sockets);
                    std::thread::sleep(Duration::from_millis(1));
                }
                return resp;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!(
            "timed out waiting for response from [{}]:{} (got {} bytes)",
            self.guest_ip,
            port,
            resp.len()
        );
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn find_header<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    let head = resp.split("\r\n\r\n").next()?;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim());
        }
    }
    None
}

fn extract_challenge_token(resp: &str) -> Option<&str> {
    let body = resp.split_once("\r\n\r\n")?.1;
    let rest = body.split_once("const t=\"")?.1;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn spoe_action_int(actions: &[(String, TypedData)]) -> i32 {
    for (k, v) in actions {
        if k == "action"
            && let TypedData::Int32(n) = v
        {
            return *n;
        }
    }
    panic!("missing action in SPOE ACK: {actions:?}");
}

fn spoe_rule_str(actions: &[(String, TypedData)]) -> &str {
    for (k, v) in actions {
        if k == "rule"
            && let TypedData::String(s) = v
        {
            return s.as_str();
        }
    }
    ""
}

fn write_pmem_file(
    path: &str,
    size_mib: usize,
    key_seed: Option<[u8; 32]>,
    deny_cidrs: &[String],
    allow_cidrs: &[String],
) -> u64 {
    let mut deny_v4: Vec<Cidr4> = Vec::new();
    let mut deny_v6: Vec<Cidr6> = Vec::new();
    let mut allow_v4: Vec<Cidr4> = Vec::new();
    let mut allow_v6: Vec<Cidr6> = Vec::new();

    for c in deny_cidrs {
        match Cidr::parse(c).unwrap_or_else(|| panic!("invalid deny CIDR: {c}")) {
            Cidr::V4(v) => deny_v4.push(v),
            Cidr::V6(v) => deny_v6.push(v),
        }
    }
    for c in allow_cidrs {
        match Cidr::parse(c).unwrap_or_else(|| panic!("invalid allow CIDR: {c}")) {
            Cidr::V4(v) => allow_v4.push(v),
            Cidr::V6(v) => allow_v6.push(v),
        }
    }

    let size_bytes = size_mib * 1024 * 1024;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .expect("open pmem file");
    let meta = file.metadata().expect("metadata");
    let mut buf = if meta.len() as usize >= size_bytes {
        let mut b = vec![0u8; meta.len() as usize];
        file.read_exact(&mut b).expect("read existing pmem");
        b
    } else {
        vec![0u8; size_bytes]
    };

    let generation = write_snapshot(
        &mut buf,
        now_unix_sec(),
        key_seed,
        &deny_v4,
        &deny_v6,
        &allow_v4,
        &allow_v6,
    )
    .expect("write_snapshot");

    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&buf).expect("write pmem image");
    file.sync_all().expect("sync pmem image");
    generation
}

fn cmd_pmem_write(args: &[String]) {
    if args.is_empty() {
        eprintln!(
            "usage: anubis-ctl pmem-write <path> [--size-mib N] [--key-hex <64hex>] [--deny CIDR] [--allow CIDR] [--deny-file PATH]"
        );
        std::process::exit(2);
    }
    let path = &args[0];
    let mut size_mib = 2usize;
    let mut key_seed: Option<[u8; 32]> = None;
    let mut deny: Vec<String> = Vec::new();
    let mut allow: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--size-mib" => {
                size_mib = args[i + 1].parse().expect("size-mib");
                i += 2;
            }
            "--key-hex" => {
                key_seed = Some(decode_hex_32(&args[i + 1]).expect("64-char hex key"));
                i += 2;
            }
            "--deny" => {
                deny.push(args[i + 1].clone());
                i += 2;
            }
            "--allow" => {
                allow.push(args[i + 1].clone());
                i += 2;
            }
            "--deny-file" => {
                let text = std::fs::read_to_string(&args[i + 1]).expect("read deny-file");
                for line in text.lines() {
                    let line = line.split('#').next().unwrap_or("").trim();
                    if !line.is_empty() {
                        deny.push(line.to_owned());
                    }
                }
                i += 2;
            }
            other => panic!("unknown flag: {other}"),
        }
    }

    let generation = write_pmem_file(path, size_mib, key_seed, &deny, &allow);
    println!(
        "pmem-write OK: path={path} gen={generation} deny={} allow={} key={}",
        deny.len(),
        allow.len(),
        key_seed.is_some()
    );
}

fn cmd_proof_single(args: &[String]) {
    let [
        host_sock,
        guest_sock,
        guest_ip,
        spoe_s,
        http_s,
        pmem_path,
        key_hex,
    ] = args
    else {
        panic!("expected 7 args for proof-single");
    };
    let spoe_port: u16 = spoe_s.parse().unwrap();
    let http_port: u16 = http_s.parse().unwrap();
    let key_seed = decode_hex_32(key_hex).expect("key_hex");
    let now = now_unix_sec();

    let mut peer = HostPeer::new(host_sock, guest_sock, guest_ip, 0x11);

    // 1. Health & robots.txt
    let robots = peer.http_get(
        http_port,
        "GET /robots.txt HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(
        robots.starts_with("HTTP/1.1 200 OK"),
        "robots failed: {robots}"
    );

    // 2. SPOE ALLOW trusted loopback IPv6
    let trusted_ip: Ipv6Address = "::1".parse().unwrap();
    let act = peer.spoe_check(
        spoe_port,
        1,
        &[
            ("src_ip", TypedData::Ipv6(trusted_ip.octets())),
            ("host", TypedData::String("example.com".into())),
            ("method", TypedData::String("GET".into())),
            ("path", TypedData::String("/".into())),
            ("ua", TypedData::String("curl/8.0".into())),
            ("now", TypedData::Uint64(now)),
        ],
    );
    assert_eq!(spoe_action_int(&act), 0);
    assert_eq!(spoe_rule_str(&act), "trusted-networks");

    // 3. SPOE DENY empty UA & GPTBot & domain fronting
    for (sid, ua, sni, expected_rule) in [
        (2, "", "example.com", "no-user-agent"),
        (
            3,
            "Mozilla/5.0 (compatible; GPTBot/1.0)",
            "example.com",
            "ai-block-aggressive",
        ),
        (4, "Mozilla/5.0", "evil.example.net", "domain-fronting"),
    ] {
        let act = peer.spoe_check(
            spoe_port,
            sid,
            &[
                ("src_ip", TypedData::Ipv4([198, 51, 100, 77])),
                ("host", TypedData::String("example.com".into())),
                ("method", TypedData::String("GET".into())),
                ("path", TypedData::String("/".into())),
                ("ua", TypedData::String(ua.into())),
                ("tls_sni", TypedData::String(sni.into())),
                ("now", TypedData::Uint64(now)),
            ],
        );
        assert_eq!(
            spoe_action_int(&act),
            2,
            "expected DENY for {expected_rule}"
        );
        assert_eq!(spoe_rule_str(&act), expected_rule);
    }

    // 4. SPOE CHALLENGE regular browser
    let ua = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/135.0";
    let act = peer.spoe_check(
        spoe_port,
        5,
        &[
            ("src_ip", TypedData::Ipv4([198, 51, 100, 77])),
            ("host", TypedData::String("example.com".into())),
            ("method", TypedData::String("GET".into())),
            ("path", TypedData::String("/docs".into())),
            ("ua", TypedData::String(ua.into())),
            ("now", TypedData::Uint64(now)),
        ],
    );
    assert_eq!(spoe_action_int(&act), 1);

    // 5. Fetch HTTP challenge -> solve SHA-256 PoW -> verify -> obtain signed Ed25519 cookie
    let chal_resp = peer.http_get(
        http_port,
        &format!("GET /docs HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {ua}\r\nX-Real-IP: 198.51.100.77\r\n\r\n"),
    );
    assert!(chal_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(
        find_header(&chal_resp, "X-Anubis-Challenge").is_none(),
        "challenge token must not be exposed in response header"
    );
    let token = extract_challenge_token(&chal_resp).expect("challenge token in HTML");
    let diff: u8 = find_header(&chal_resp, "X-Anubis-Difficulty")
        .expect("X-Anubis-Difficulty header")
        .parse()
        .expect("valid difficulty");
    assert_eq!(diff, 4, "expected default PoW difficulty 4");
    let sol = solve_pow_fast(token, diff);

    let verify_req = format!(
        "GET /.anubis/verify?token={token}&nonce={sol}&redir=%2Fdocs HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {ua}\r\nX-Real-IP: 198.51.100.77\r\n\r\n"
    );
    let verify_resp = peer.http_get(http_port, &verify_req);
    assert!(
        verify_resp.starts_with("HTTP/1.1 302 Found"),
        "verify failed: {verify_resp}"
    );
    let set_cookie = find_header(&verify_resp, "Set-Cookie").expect("Set-Cookie");
    let cookie_kv = set_cookie.split(';').next().unwrap();

    // 6. SPOE now returns ALLOW (pass-cookie) with the signed Ed25519 cookie!
    let act_pass = peer.spoe_check(
        spoe_port,
        6,
        &[
            ("src_ip", TypedData::Ipv4([198, 51, 100, 77])),
            ("host", TypedData::String("example.com".into())),
            ("method", TypedData::String("GET".into())),
            ("path", TypedData::String("/docs".into())),
            ("ua", TypedData::String(ua.into())),
            ("cookie", TypedData::String(cookie_kv.into())),
            ("now", TypedData::Uint64(now)),
        ],
    );
    assert_eq!(spoe_action_int(&act_pass), 0);
    assert_eq!(spoe_rule_str(&act_pass), "pass-cookie");

    // 7. Replaying the exact same solved challenge MUST fail with 403 replay_detected
    let replay_resp = peer.http_get(http_port, &verify_req);
    assert!(replay_resp.starts_with("HTTP/1.1 403 Forbidden"));
    assert_eq!(
        find_header(&replay_resp, "X-Anubis-Error"),
        Some("replay_detected")
    );

    // 8. Hot-reload virtio-pmem banning 198.51.100.77/32 with ZERO VM restart!
    let new_gen = write_pmem_file(
        pmem_path,
        2,
        Some(key_seed),
        &["198.51.100.77/32".into()],
        &[],
    );
    std::thread::sleep(Duration::from_millis(50));

    let act_banned = peer.spoe_check(
        spoe_port,
        7,
        &[
            ("src_ip", TypedData::Ipv4([198, 51, 100, 77])),
            ("host", TypedData::String("example.com".into())),
            ("method", TypedData::String("GET".into())),
            ("path", TypedData::String("/docs".into())),
            ("ua", TypedData::String(ua.into())),
            ("cookie", TypedData::String(cookie_kv.into())),
            ("now", TypedData::Uint64(now)),
        ],
    );
    assert_eq!(spoe_action_int(&act_banned), 2);
    assert_eq!(spoe_rule_str(&act_banned), "pmem-deny-cidr");

    // 9. Verify /healthz and /metrics
    let healthz = peer.http_get(
        http_port,
        "GET /healthz HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(
        healthz.contains(&format!("\"pmem_gen\":{new_gen}")),
        "healthz={healthz}"
    );
    let metrics = peer.http_get(
        http_port,
        "GET /metrics HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(metrics.contains("chaos_anubis_replays_blocked_total 1"));
    assert!(metrics.contains("chaos_anubis_spoe_cookie_pass_total 1"));

    println!(
        "[proof-single] PASS: SPOE ALLOW/DENY/CHALLENGE + SHA-256 PoW (nonce={sol}) + Ed25519 cookie + replay block + live virtio-pmem gen={new_gen} CIDR hot-reload"
    );
}

fn cmd_proof_dual_l2(args: &[String]) {
    let [h1, g1, ip1, h2, g2, ip2, spoe_s, http_s] = args else {
        panic!("expected 8 args for proof-dual-l2");
    };
    let spoe_port: u16 = spoe_s.parse().unwrap();
    let http_port: u16 = http_s.parse().unwrap();
    let now = now_unix_sec();

    let mut vm1 = HostPeer::new(h1, g1, ip1, 0x21);
    let mut vm2 = HostPeer::new(h2, g2, ip2, 0x22);

    let ua = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/135.0";

    // 1. Solve PoW on VM1
    let chal_resp = vm1.http_get(
        http_port,
        &format!("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {ua}\r\nX-Real-IP: 203.0.113.50\r\n\r\n"),
    );
    let token = extract_challenge_token(&chal_resp).expect("challenge token from VM1");
    let diff: u8 = find_header(&chal_resp, "X-Anubis-Difficulty")
        .expect("X-Anubis-Difficulty header from VM1")
        .parse()
        .expect("valid difficulty");
    assert_eq!(diff, 4, "expected default PoW difficulty 4");
    let sol = solve_pow_fast(token, diff);

    let verify_req = format!(
        "GET /.anubis/verify?token={token}&nonce={sol}&redir=%2F HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {ua}\r\nX-Real-IP: 203.0.113.50\r\n\r\n"
    );
    let v1 = vm1.http_get(http_port, &verify_req);
    assert!(
        v1.starts_with("HTTP/1.1 302 Found"),
        "VM1 verify failed: {v1}"
    );
    let cookie_kv = find_header(&v1, "Set-Cookie")
        .expect("Set-Cookie")
        .split(';')
        .next()
        .unwrap();

    // Give raw L2 0x88B5 frame a moment (< 1 ms typically) to arrive on VM2.
    std::thread::sleep(Duration::from_millis(40));

    // 2. Present VM1's Ed25519 cookie to VM2 via SPOE -> stateless ALLOW (zero Valkey!)
    let act2 = vm2.spoe_check(
        spoe_port,
        10,
        &[
            ("src_ip", TypedData::Ipv4([203, 0, 113, 50])),
            ("host", TypedData::String("example.com".into())),
            ("method", TypedData::String("GET".into())),
            ("path", TypedData::String("/".into())),
            ("ua", TypedData::String(ua.into())),
            ("cookie", TypedData::String(cookie_kv.into())),
            ("now", TypedData::Uint64(now)),
        ],
    );
    assert_eq!(spoe_action_int(&act2), 0);
    assert_eq!(spoe_rule_str(&act2), "pass-cookie");

    // 3. Replay VM1's solved challenge against VM2 -> MUST be blocked by L2 0x88B5 replay sync!
    let v2 = vm2.http_get(http_port, &verify_req);
    assert!(
        v2.starts_with("HTTP/1.1 403 Forbidden"),
        "VM2 failed to block L2 replay: {v2}"
    );
    assert_eq!(find_header(&v2, "X-Anubis-Error"), Some("replay_detected"));

    let m2 = vm2.http_get(
        http_port,
        "GET /metrics HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(
        m2.contains("chaos_anubis_l2_replays_synced_total 1"),
        "VM2 metrics missing L2 sync:\n{m2}"
    );

    println!(
        "[proof-dual-l2] PASS: VM1 PoW (nonce={sol}) -> VM2 stateless Ed25519 cookie ALLOW + VM2 raw L2 0x88B5 replay block!"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: anubis-ctl <pmem-write|proof-single|proof-dual-l2> ...");
        std::process::exit(2);
    }
    match args[0].as_str() {
        "pmem-write" => cmd_pmem_write(&args[1..]),
        "proof-single" => cmd_proof_single(&args[1..]),
        "proof-dual-l2" => cmd_proof_dual_l2(&args[1..]),
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
