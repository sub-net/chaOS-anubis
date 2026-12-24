//! `anubis-core`: pure `#![no_std]` anti-bot decision, crypto, SPOE, and HTTP challenge engine.

#![no_std]

extern crate alloc;

pub mod crypto;
pub mod http;
pub mod net_types;
pub mod pmem_feed;
pub mod policy;
pub mod replay;
pub mod spoe;

use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::{KeyRing, PassCookie, extract_pass_cookie};
use crate::http::{DEFAULT_CHALLENGE_TTL_SEC, DEFAULT_COOKIE_TTL_SEC, Metrics};
use crate::net_types::{IpAddr, parse_ipv6};
use crate::policy::{Action, Decision, DynamicPolicy, RequestMeta, evaluate_policy};
use crate::spoe::{SpoeMessage, TypedData, encode_ack_set_vars};

pub const DEFAULT_SPOE_PORT: u16 = 9000;
pub const DEFAULT_HTTP_PORT: u16 = 8930;

/// Parsed PVH `-append` kernel command line configuration.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub ipv6: [u8; 16],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 16]>,
    pub spoe_port: u16,
    pub http_port: u16,
    pub cluster_id: u16,
    pub key_seed: Option<[u8; 32]>,
    pub epoch_override: Option<u64>,
    pub challenge_ttl_sec: u64,
    pub cookie_ttl_sec: u64,
    pub difficulty: u8,
    pub kroki_hosts: Vec<String>,
    pub api_bearer_hosts: Vec<String>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            ipv6: parse_ipv6("fd00:dead:beef::30").unwrap(),
            prefix_len: 64,
            gateway: None,
            spoe_port: DEFAULT_SPOE_PORT,
            http_port: DEFAULT_HTTP_PORT,
            cluster_id: 10,
            key_seed: None,
            epoch_override: None,
            challenge_ttl_sec: DEFAULT_CHALLENGE_TTL_SEC,
            cookie_ttl_sec: DEFAULT_COOKIE_TTL_SEC,
            difficulty: policy::DEFAULT_POW_DIFFICULTY,
            kroki_hosts: Vec::new(),
            api_bearer_hosts: Vec::new(),
        }
    }
}

/// Parse space-separated `key=value` PVH kernel command line options.
///
/// Example:
/// `ip=2001:db8:100::30/64 gw=2001:db8:100::1 spoe_port=9000 http_port=8930 cluster=10`
pub fn parse_cmdline(cmdline: &str) -> NodeConfig {
    let mut cfg = NodeConfig::default();
    for tok in cmdline.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "ip" => {
                let (addr_s, pfx_s) = v.split_once('/').unwrap_or((v, "64"));
                if let Some(ip6) = parse_ipv6(addr_s) {
                    cfg.ipv6 = ip6;
                }
                if let Ok(p) = pfx_s.parse::<u8>()
                    && p <= 128
                {
                    cfg.prefix_len = p;
                }
            }
            "gw" => {
                if let Some(gw) = parse_ipv6(v) {
                    cfg.gateway = Some(gw);
                }
            }
            "spoe_port" => {
                if let Ok(p) = v.parse::<u16>()
                    && p > 0
                {
                    cfg.spoe_port = p;
                }
            }
            "http_port" => {
                if let Ok(p) = v.parse::<u16>()
                    && p > 0
                {
                    cfg.http_port = p;
                }
            }
            "cluster" => {
                if let Ok(c) = v.parse::<u16>() {
                    cfg.cluster_id = c;
                }
            }
            "key" => {
                if let Some(seed) = crypto::decode_hex_32(v) {
                    cfg.key_seed = Some(seed);
                }
            }
            "epoch" => {
                if let Ok(e) = v.parse::<u64>() {
                    cfg.epoch_override = Some(e);
                }
            }
            "challenge_ttl" => {
                if let Ok(t) = v.parse::<u64>()
                    && t > 0
                {
                    cfg.challenge_ttl_sec = t;
                }
            }
            "cookie_ttl" => {
                if let Ok(t) = v.parse::<u64>()
                    && t > 0
                {
                    cfg.cookie_ttl_sec = t;
                }
            }
            "difficulty" => {
                if let Ok(d) = v.parse::<u8>()
                    && (1..=8).contains(&d)
                {
                    cfg.difficulty = d;
                }
            }
            "kroki_hosts" => {
                for h in v.split(',') {
                    let h = h.trim();
                    if !h.is_empty() {
                        cfg.kroki_hosts.push(String::from(h));
                    }
                }
            }
            "api_bearer_hosts" => {
                for h in v.split(',') {
                    let h = h.trim();
                    if !h.is_empty() {
                        cfg.api_bearer_hosts.push(String::from(h));
                    }
                }
            }
            _ => {}
        }
    }
    cfg
}

/// Evaluate an incoming SPOE `NOTIFY` message list and write the `ACK` frame into `out`.
///
/// Returns `(Option<u64>, Decision)` where the optional `u64` is a wall-clock `now` hint
/// forwarded by HAProxy (`date()`) to keep the unikernel clock tightly synchronized.
#[allow(clippy::too_many_arguments)]
pub fn handle_spoe_notify(
    stream_id: u64,
    frame_id: u64,
    messages: &[SpoeMessage],
    keys: &KeyRing,
    dynamic: &DynamicPolicy,
    now_sec: u64,
    metrics: &mut Metrics,
    out: &mut Vec<u8>,
) -> (Option<u64>, Decision) {
    let mut src_ip = IpAddr::V4([0, 0, 0, 0]);
    let mut host = "";
    let mut method = "GET";
    let mut path = "/";
    let mut user_agent = "";
    let mut cookie_hdr = "";
    let mut has_bearer = false;
    let mut tls_sni = "";
    let mut sec_ch_ua = "";
    let mut has_cf_headers = false;
    let mut has_cf_worker = false;
    let mut has_firefox_ai = false;
    let mut peer_now: Option<u64> = None;

    for msg in messages {
        if msg.name != "check-anubis" {
            continue;
        }
        for (k, v) in &msg.args {
            match k.as_str() {
                "src_ip" => {
                    if let Some(ip) = v.as_ip() {
                        src_ip = ip;
                    }
                }
                "host" => {
                    if let Some(s) = v.as_str() {
                        host = s;
                    }
                }
                "method" => {
                    if let Some(s) = v.as_str() {
                        method = s;
                    }
                }
                "path" => {
                    if let Some(s) = v.as_str() {
                        path = s;
                    }
                }
                "ua" => {
                    if let Some(s) = v.as_str() {
                        user_agent = s;
                    }
                }
                "cookie" => {
                    if let Some(s) = v.as_str() {
                        cookie_hdr = s;
                    }
                }
                "has_bearer" => has_bearer = v.as_bool(),
                "tls_sni" => {
                    if let Some(s) = v.as_str() {
                        tls_sni = s;
                    }
                }
                "sec_ch_ua" => {
                    if let Some(s) = v.as_str() {
                        sec_ch_ua = s;
                    }
                }
                "cf_hdr" => has_cf_headers = v.as_bool(),
                "cf_worker" => {
                    has_cf_worker = v.as_bool();
                    if has_cf_worker {
                        has_cf_headers = true;
                    }
                }
                "ff_ai" => has_firefox_ai = v.as_bool(),
                "now" => {
                    if let Some(ts) = v.as_u64()
                        && ts > 1_700_000_000
                    {
                        peer_now = Some(ts);
                    }
                }
                _ => {}
            }
        }
    }

    let eff_now = peer_now.unwrap_or(now_sec);

    // Evaluate policy first so hard DENYs (empty UA, AI bots, domain fronting, pmem bans) cannot
    // be bypassed by a stale cookie, while valid Ed25519 cookies bypass CHALLENGEs.
    let meta = RequestMeta {
        src_ip,
        host,
        method,
        path,
        user_agent,
        has_bearer,
        tls_sni,
        sec_ch_ua,
        has_cf_headers,
        has_cf_worker,
        has_firefox_ai,
    };
    let mut decision = evaluate_policy(&meta, dynamic);

    if matches!(decision.action, Action::Challenge { .. })
        && let Some(cookie_val) = extract_pass_cookie(cookie_hdr)
        && PassCookie::verify(keys, cookie_val, src_ip, user_agent, eff_now).is_ok()
    {
        metrics.spoe_cookie_pass_total = metrics.spoe_cookie_pass_total.saturating_add(1);
        decision = Decision {
            action: Action::Allow,
            rule: "pass-cookie",
            weight: decision.weight,
        };
    }

    match decision.action {
        Action::Allow => metrics.spoe_allow_total = metrics.spoe_allow_total.saturating_add(1),
        Action::Challenge { .. } => {
            metrics.spoe_challenge_total = metrics.spoe_challenge_total.saturating_add(1)
        }
        Action::Deny => metrics.spoe_deny_total = metrics.spoe_deny_total.saturating_add(1),
    }

    let (difficulty, algo) = match decision.action {
        Action::Challenge { algo, difficulty } => (difficulty as i32, algo.as_str()),
        _ => (0, ""),
    };

    encode_ack_set_vars(
        stream_id,
        frame_id,
        &[
            ("action", TypedData::Int32(decision.action.as_spoe_int())),
            ("rule", TypedData::String(String::from(decision.rule))),
            ("weight", TypedData::Int32(decision.weight)),
            ("difficulty", TypedData::Int32(difficulty)),
            ("algo", TypedData::String(String::from(algo))),
        ],
        out,
    );

    (peer_now, decision)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::crypto::{ChallengeAlgo, ChallengeToken, solve_pow_fast};
    use crate::http::{
        HttpParseStatus, HttpSideEffect, RuntimeInfo, handle_http_request, parse_http_request,
    };
    use crate::net_types::{Cidr, Cidr4};
    use crate::pmem_feed::{poll_snapshot, write_snapshot};
    use crate::replay::{ReplayRing, decode_replay_add, encode_replay_add};
    use crate::spoe::{
        FrameParseStatus, SpoeFrame, decode_varint, encode_haproxy_hello, encode_notify,
        encode_varint, parse_frame,
    };

    const TEST_EPOCH: u64 = 1_797_345_600; // 2026-12-15

    fn test_keys() -> KeyRing {
        KeyRing::from_seed([0x42u8; 32])
    }

    #[test]
    fn spoe_varint_roundtrip_boundaries() {
        for &v in &[
            0u64, 1, 127, 239, 240, 255, 256, 2287, 2288, 2289, 16384, 1_000_000,
        ] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (dec, used) = decode_varint(&buf).expect("decode varint");
            assert_eq!(dec, v, "roundtrip failed for {v}");
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn spoe_hello_notify_ack_roundtrip() {
        let mut wire = Vec::new();
        encode_haproxy_hello(16_384, true, &mut wire);
        match parse_frame(&wire) {
            FrameParseStatus::Complete {
                frame:
                    SpoeFrame::HaproxyHello {
                        max_frame_size,
                        healthcheck,
                    },
                consumed,
            } => {
                assert_eq!(max_frame_size, 16_384);
                assert!(healthcheck);
                assert_eq!(consumed, wire.len());
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        let mut notify = Vec::new();
        encode_notify(
            7,
            3,
            "check-anubis",
            &[
                ("src_ip", TypedData::Ipv4([198, 51, 100, 77])),
                ("host", TypedData::String(String::from("example.com"))),
                ("method", TypedData::String(String::from("GET"))),
                ("path", TypedData::String(String::from("/"))),
                ("ua", TypedData::String(String::from("Mozilla/5.0"))),
                ("now", TypedData::Uint64(TEST_EPOCH)),
            ],
            &mut notify,
        );
        let FrameParseStatus::Complete {
            frame:
                SpoeFrame::Notify {
                    stream_id,
                    frame_id,
                    messages,
                },
            ..
        } = parse_frame(&notify)
        else {
            panic!("expected NOTIFY");
        };
        assert_eq!((stream_id, frame_id), (7, 3));

        let mut ack = Vec::new();
        let mut metrics = Metrics::default();
        let (peer_now, dec) = handle_spoe_notify(
            stream_id,
            frame_id,
            &messages,
            &test_keys(),
            &DynamicPolicy::default(),
            TEST_EPOCH,
            &mut metrics,
            &mut ack,
        );
        assert_eq!(peer_now, Some(TEST_EPOCH));
        assert_eq!(
            dec.action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 4
            }
        );

        let FrameParseStatus::Complete {
            frame: SpoeFrame::Ack { actions, .. },
            ..
        } = parse_frame(&ack)
        else {
            panic!("expected ACK");
        };
        assert!(
            actions
                .iter()
                .any(|(k, v)| k == "action" && *v == TypedData::Int32(1))
        );
        assert!(
            actions
                .iter()
                .any(|(k, v)| k == "difficulty" && *v == TypedData::Int32(4))
        );
    }

    #[test]
    fn policy_matches_edge_rules() {
        let mut dyn_pol = DynamicPolicy::default();
        dyn_pol.allow_v6.push(crate::net_types::Cidr6::new(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        ));
        dyn_pol.kroki_hosts.push(String::from("kroki.example.com"));
        dyn_pol.api_bearer_hosts.push(String::from("example.com"));
        let base = RequestMeta {
            src_ip: IpAddr::V4([198, 51, 100, 10]),
            host: "example.com",
            method: "GET",
            path: "/docs",
            user_agent: "Mozilla/5.0 (X11; Linux x86_64)",
            has_bearer: false,
            tls_sni: "example.com",
            sec_ch_ua: "",
            has_cf_headers: false,
            has_cf_worker: false,
            has_firefox_ai: false,
        };

        // Operator-configured trusted IPv6 -> ALLOW
        let mut r = base;
        r.src_ip = IpAddr::parse("2001:db8:100::55").unwrap();
        assert_eq!(evaluate_policy(&r, &dyn_pol).action, Action::Allow);
        assert_eq!(evaluate_policy(&r, &dyn_pol).rule, "trusted-networks");

        // Empty UA -> DENY
        let mut r = base;
        r.user_agent = "";
        assert_eq!(evaluate_policy(&r, &dyn_pol).rule, "no-user-agent");

        // Domain fronting -> DENY
        let mut r = base;
        r.tls_sni = "other.example.com";
        assert_eq!(evaluate_policy(&r, &dyn_pol).rule, "domain-fronting");

        // AI crawler -> DENY
        let mut r = base;
        r.user_agent = "Mozilla/5.0 AppleWebKit (compatible; GPTBot/1.0)";
        assert_eq!(evaluate_policy(&r, &dyn_pol).rule, "ai-block-aggressive");

        // Kroki GET SVG -> ALLOW
        let mut r = base;
        r.host = "kroki.example.com";
        r.tls_sni = "kroki.example.com";
        r.path = "/mermaid/svg/eNpL";
        assert_eq!(evaluate_policy(&r, &dyn_pol).rule, "kroki-get-renders");

        // Bearer API -> ALLOW only on configured api_bearer_hosts
        let mut r = base;
        r.path = "/api/v1/search";
        r.has_bearer = true;
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).rule,
            "bearer-auth-api-clients"
        );
        r.host = "other.example.com";
        r.tls_sni = "other.example.com";
        assert!(matches!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge { .. }
        ));

        // Regular browser -> weight 10 -> Fast difficulty 4
        assert_eq!(
            evaluate_policy(&base, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 4
            }
        );

        // Non-browser scraper (weight 0) -> Fast difficulty 4 (no metarefresh bypass)
        let mut r = base;
        r.user_agent = "curl/8.5.0";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 4
            }
        );

        // Sogou spider -> DENY
        let mut r = base;
        r.user_agent = "Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)";
        assert_eq!(evaluate_policy(&r, &dyn_pol).action, Action::Deny);

        // Browser + IE MSIE (+20) -> weight 30 -> Fast difficulty 6
        let mut r = base;
        r.user_agent = "Mozilla/4.0 (compatible; MSIE 8.0)";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 6
            }
        );

        // EOL Chrome 119 / Firefox 121 -> +20 weight -> extreme-suspicion (base+2 = 6)
        let mut r = base;
        r.user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36";
        r.sec_ch_ua = "\"Chromium\";v=\"119\", \"Google Chrome\";v=\"119\"";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 6
            }
        );
        let mut r = base;
        r.user_agent =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 6
            }
        );

        // Modern Windows Chrome 147 WITH matching Sec-Ch-Ua -> normal base difficulty (4)
        let mut r = base;
        r.user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";
        r.sec_ch_ua =
            "\"Google Chrome\";v=\"147\", \"Chromium\";v=\"147\", \"Not.A/Brand\";v=\"24\"";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 4
            }
        );

        // Modern Linux Chrome 147 WITH matching Sec-Ch-Ua -> mild-proof-of-work (base+1 = 5)
        let mut r = base;
        r.user_agent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";
        r.sec_ch_ua =
            "\"Google Chrome\";v=\"147\", \"Chromium\";v=\"147\", \"Not.A/Brand\";v=\"24\"";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 5
            }
        );

        // Modern Chrome 147 MISSING or MISMATCHED Sec-Ch-Ua over HTTPS -> extreme-suspicion (6)
        let mut r = base;
        r.user_agent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";
        r.sec_ch_ua = "";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 6
            }
        );
        r.sec_ch_ua = "\"Chromium\";v=\"120\"";
        assert_eq!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge {
                algo: ChallengeAlgo::Fast,
                difficulty: 6
            }
        );

        // /sitemap.xml is gated for unverified clients (verified crawlers bypass in HAProxy)
        let mut r = base;
        r.path = "/sitemap.xml";
        assert!(matches!(
            evaluate_policy(&r, &dyn_pol).action,
            Action::Challenge { .. }
        ));

        // Custom cmdline difficulty override
        let cfg = parse_cmdline("difficulty=5 cluster=10");
        assert_eq!(cfg.difficulty, 5);
    }

    #[test]
    fn pow_verify_cookie_and_replay_protection() {
        let keys = test_keys();
        let ip = IpAddr::parse("2001:db8:42::1").unwrap();
        let ip_same_64 = IpAddr::parse("2001:db8:42::9999").unwrap();
        let ua = "Mozilla/5.0";
        let mut replay = ReplayRing::with_capacity(256);
        let mut metrics = Metrics::default();
        let info = RuntimeInfo {
            version: "0.1.0",
            uptime_sec: 10,
            epoch_sec: TEST_EPOCH,
            pmem_gen: 1,
            pmem_deny_cidrs: 0,
            base_difficulty: 4,
            l2_attached: true,
            l2_tx_frames: 0,
            l2_rx_frames: 0,
            l2_replays_synced: 0,
            replay_active: 0,
            replay_capacity: 256,
            heap_used_bytes: 0,
            heap_free_bytes: 0,
        };

        let (tok, token_str) = ChallengeToken::issue(
            &keys,
            TEST_EPOCH,
            300,
            2,
            ChallengeAlgo::Fast,
            ip,
            ua,
            [7u8; 16],
        );
        let sol = solve_pow_fast(&token_str, 2);
        let raw_req = alloc::format!(
            "GET /.anubis/verify?token={token_str}&nonce={sol}&redir=%2Fdocs HTTP/1.1\r\nHost: example.com\r\nUser-Agent: {ua}\r\nX-Real-IP: 2001:db8:42::9999\r\n\r\n"
        );
        let HttpParseStatus::Complete(req) = parse_http_request(raw_req.as_bytes()) else {
            panic!("http parse");
        };
        let mut resp = Vec::new();
        let eff = handle_http_request(
            &req,
            ip_same_64,
            &keys,
            &DynamicPolicy::default(),
            &mut replay,
            &mut metrics,
            &info,
            [9u8; 16],
            300,
            3600,
            &mut resp,
        );
        let resp_str = core::str::from_utf8(&resp).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 302 Found"));
        assert!(resp_str.contains("Location: /docs\r\n"));
        assert_eq!(
            eff,
            HttpSideEffect::BroadcastReplay {
                nonce: tok.nonce,
                expires_at: tok.expires_at
            }
        );

        // Extract Set-Cookie and verify it passes on another IP in the same /64.
        let cookie_line = resp_str
            .lines()
            .find(|l| l.starts_with("Set-Cookie: "))
            .expect("Set-Cookie");
        let cookie_pair = cookie_line
            .strip_prefix("Set-Cookie: ")
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let cookie_val = extract_pass_cookie(cookie_pair).unwrap();
        assert!(PassCookie::verify(&keys, cookie_val, ip, ua, TEST_EPOCH + 10).is_ok());

        // Replay of the exact same solved challenge must fail with 403!
        let mut resp2 = Vec::new();
        let eff2 = handle_http_request(
            &req,
            ip_same_64,
            &keys,
            &DynamicPolicy::default(),
            &mut replay,
            &mut metrics,
            &info,
            [9u8; 16],
            300,
            3600,
            &mut resp2,
        );
        assert_eq!(eff2, HttpSideEffect::None);
        assert!(
            core::str::from_utf8(&resp2)
                .unwrap()
                .starts_with("HTTP/1.1 403 Forbidden")
        );

        // L2 replay wire roundtrip
        let wire = encode_replay_add(tok.nonce, tok.expires_at);
        assert_eq!(decode_replay_add(&wire), Some((tok.nonce, tok.expires_at)));

        // Embedded mascot WebP endpoints
        for sprite in [
            "/.anubis/mascot-check.webp",
            "/.anubis/mascot-ok.webp",
            "/.anubis/mascot-deny.webp",
        ] {
            let sreq = alloc::format!("GET {sprite} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let HttpParseStatus::Complete(parsed) = parse_http_request(sreq.as_bytes()) else {
                panic!("parse sprite req");
            };
            let mut sresp = Vec::new();
            handle_http_request(
                &parsed,
                ip,
                &keys,
                &DynamicPolicy::default(),
                &mut replay,
                &mut metrics,
                &info,
                [1u8; 16],
                300,
                3600,
                &mut sresp,
            );
            let hdr_end = sresp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = core::str::from_utf8(&sresp[..hdr_end]).unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK"));
            assert!(head.contains("Content-Type: image/webp"));
            let body = &sresp[hdr_end + 4..];
            assert!(body.starts_with(b"RIFF") && &body[8..12] == b"WEBP");
        }
    }

    #[test]
    fn challenge_script_is_balanced_and_internal_probes_stay_private() {
        let keys = KeyRing::from_seed([0x24; 32]);
        let ip = IpAddr::parse("198.51.100.77").unwrap();
        let peer_ip = IpAddr::parse("2001:db8:100::1").unwrap();
        let mut replay = ReplayRing::with_capacity(16);
        let mut metrics = Metrics::default();
        let info = RuntimeInfo {
            version: "0.1.6",
            uptime_sec: 10,
            epoch_sec: TEST_EPOCH,
            pmem_gen: 1,
            pmem_deny_cidrs: 0,
            base_difficulty: 4,
            l2_attached: true,
            l2_tx_frames: 0,
            l2_rx_frames: 0,
            l2_replays_synced: 0,
            replay_active: 0,
            replay_capacity: 16,
            heap_used_bytes: 0,
            heap_free_bytes: 0,
        };

        // 1. Challenge JS delimiters must balance (regression guard for missing `}`).
        let req_raw = b"GET / HTTP/1.1\r\nHost: ris.or.at\r\nUser-Agent: Mozilla/5.0\r\nX-Real-IP: 198.51.100.77\r\n\r\n";
        let HttpParseStatus::Complete(req) = parse_http_request(req_raw) else {
            panic!("parse challenge req");
        };
        let mut resp = Vec::new();
        handle_http_request(
            &req,
            peer_ip,
            &keys,
            &DynamicPolicy::default(),
            &mut replay,
            &mut metrics,
            &info,
            [3u8; 16],
            300,
            3600,
            &mut resp,
        );
        let html = core::str::from_utf8(&resp).unwrap();
        let script_start = html.find("<script>").expect("script tag") + "<script>".len();
        let script_end = html[script_start..]
            .find("</script>")
            .expect("close script");
        let js = &html[script_start..script_start + script_end];
        let mut stack: Vec<u8> = Vec::new();
        let mut quote: Option<u8> = None;
        let mut escaped = false;
        for &b in js.as_bytes() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    quote = None;
                }
                continue;
            }
            match b {
                b'\'' | b'"' => quote = Some(b),
                b'{' | b'(' | b'[' => stack.push(b),
                b'}' => assert_eq!(stack.pop(), Some(b'{'), "unmatched `}}` in JS: {js}"),
                b')' => assert_eq!(stack.pop(), Some(b'('), "unmatched `)` in JS: {js}"),
                b']' => assert_eq!(stack.pop(), Some(b'['), "unmatched `]` in JS: {js}"),
                _ => {}
            }
        }
        assert!(quote.is_none(), "unterminated string in JS");
        assert!(stack.is_empty(), "unclosed delimiters in JS: {stack:?}");

        // 2. External X-Real-IP on /healthz and /metrics must get challenged, not telemetry.
        for path in ["/healthz", "/metrics"] {
            let ext_raw = alloc::format!(
                "GET {path} HTTP/1.1\r\nHost: ris.or.at\r\nUser-Agent: curl/8.0\r\nX-Real-IP: 198.51.100.77\r\n\r\n"
            );
            let HttpParseStatus::Complete(ext_req) = parse_http_request(ext_raw.as_bytes()) else {
                panic!("parse ext {path}");
            };
            let mut ext_resp = Vec::new();
            handle_http_request(
                &ext_req,
                peer_ip,
                &keys,
                &DynamicPolicy::default(),
                &mut replay,
                &mut metrics,
                &info,
                [4u8; 16],
                300,
                3600,
                &mut ext_resp,
            );
            let ext_s = core::str::from_utf8(&ext_resp).unwrap();
            assert!(
                ext_s.contains("X-Anubis-Algo:") && !ext_s.contains("X-Anubis-Challenge:"),
                "external {path} leaked telemetry or token header: {ext_s}"
            );

            // Direct internal probe (no X-Real-IP) still serves telemetry.
            let int_raw = alloc::format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let HttpParseStatus::Complete(int_req) = parse_http_request(int_raw.as_bytes()) else {
                panic!("parse int {path}");
            };
            let mut int_resp = Vec::new();
            handle_http_request(
                &int_req,
                ip,
                &keys,
                &DynamicPolicy::default(),
                &mut replay,
                &mut metrics,
                &info,
                [5u8; 16],
                300,
                3600,
                &mut int_resp,
            );
            let int_s = core::str::from_utf8(&int_resp).unwrap();
            assert!(
                int_s.starts_with("HTTP/1.1 200 OK") && !int_s.contains("X-Anubis-Algo:"),
                "direct {path} failed: {int_s}"
            );
        }
    }

    #[test]
    fn pmem_double_buffer_snapshot_roundtrip() {
        let mut mem = alloc::vec![0u8; 256 * 1024];
        let Cidr::V4(ban) = Cidr::parse("203.0.113.0/24").unwrap() else {
            panic!();
        };
        let gen1 = write_snapshot(
            &mut mem,
            TEST_EPOCH,
            Some([0xAB; 32]),
            &[ban],
            &[],
            &[],
            &[],
        )
        .expect("write gen1");
        assert_eq!(gen1, 1);
        let snap1 = poll_snapshot(&mem, 0).expect("read gen1");
        assert_eq!(snap1.generation, 1);
        assert_eq!(snap1.deny_v4, alloc::vec![ban]);
        assert_eq!(snap1.key_seed, Some([0xAB; 32]));
        assert!(poll_snapshot(&mem, 1).is_none());

        let gen2 = write_snapshot(
            &mut mem,
            TEST_EPOCH + 60,
            None,
            &[ban, Cidr4::new([198, 51, 100, 9], 32)],
            &[],
            &[],
            &[],
        )
        .expect("write gen2");
        assert_eq!(gen2, 2);
        let snap2 = poll_snapshot(&mem, 1).expect("read gen2");
        assert_eq!(snap2.deny_v4.len(), 2);
    }
}
