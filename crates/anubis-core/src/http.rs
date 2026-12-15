//! Minimal `#![no_std]` HTTP/1.1 challenge, PoW verification, honeypot, and metrics engine.
//!
//! Routes handled by the Ring-0 unikernel HTTP listener (`:8930`):
//! - `GET /robots.txt`: `200 OK` (HAProxy `option httpchk`)
//! - `GET /healthz`: `200 OK` JSON telemetry
//! - `GET /metrics`: `200 OK` Prometheus text metrics
//! - `GET /.anubis/verify?token=...&nonce=...&redir=...`: verifies PoW/metarefresh + replay ring,
//!   sets `anubis-chaos-auth` Ed25519 cookie, 302 redirects to sanitized relative `redir`
//! - `GET /.anubis/honeypot/...`: records honeypot hit + broadcasts over L2 `0x88B5`, returns 200 tarpit
//! - Any other path (when routed by HAProxy on SPOE `CHALLENGE` decision): issues HMAC challenge
//!   token and serves embedded Sub-Net branded HTML + WebCrypto SHA-256 PoW solver (HTTP 200).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::{
    COOKIE_NAME, ChallengeAlgo, ChallengeToken, KeyRing, PassCookie, VerifyError,
    extract_pass_cookie, verify_pow_fast,
};
use crate::net_types::IpAddr;
use crate::policy::{Action, DynamicPolicy, RequestMeta, evaluate_policy};
use crate::replay::ReplayRing;

pub const DEFAULT_CHALLENGE_TTL_SEC: u64 = 300;
pub const DEFAULT_COOKIE_TTL_SEC: u64 = 7 * 24 * 3600;

#[derive(Debug, Default, Clone)]
pub struct Metrics {
    pub spoe_allow_total: u64,
    pub spoe_challenge_total: u64,
    pub spoe_deny_total: u64,
    pub spoe_cookie_pass_total: u64,
    pub http_requests_total: u64,
    pub challenges_issued_total: u64,
    pub challenges_verified_total: u64,
    pub challenges_failed_total: u64,
    pub replays_blocked_total: u64,
    pub honeypot_hits_total: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct RuntimeInfo<'a> {
    pub version: &'a str,
    pub uptime_sec: u64,
    pub epoch_sec: u64,
    pub pmem_gen: u64,
    pub pmem_deny_cidrs: usize,
    pub base_difficulty: u8,
    pub l2_attached: bool,
    pub l2_tx_frames: u64,
    pub l2_rx_frames: u64,
    pub l2_replays_synced: u64,
    pub replay_active: usize,
    pub replay_capacity: usize,
    pub heap_used_bytes: usize,
    pub heap_free_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpSideEffect {
    None,
    BroadcastReplay { nonce: [u8; 16], expires_at: u64 },
    BroadcastHoneypot { ip: IpAddr, seen_at: u64 },
}

pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub host: &'a str,
    pub user_agent: &'a str,
    pub x_real_ip: &'a str,
    pub cookie: &'a str,
    pub authorization: &'a str,
    pub tls_sni: &'a str,
    pub sec_ch_ua: &'a str,
    pub has_cf_headers: bool,
    pub has_cf_worker: bool,
    pub has_firefox_ai: bool,
    pub consumed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpParseStatus<T> {
    Complete(T),
    Incomplete,
    BadRequest,
}

/// Zero-copy parse of an HTTP/1.1 request head (no body needed for GET/HEAD endpoints).
pub fn parse_http_request<'a>(buf: &'a [u8]) -> HttpParseStatus<HttpRequest<'a>> {
    let Some(hdr_end) = find_crlf_crlf(buf) else {
        if buf.len() > 16 * 1024 {
            return HttpParseStatus::BadRequest;
        }
        return HttpParseStatus::Incomplete;
    };
    let consumed = hdr_end + 4;
    let Ok(head) = core::str::from_utf8(&buf[..hdr_end]) else {
        return HttpParseStatus::BadRequest;
    };
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return HttpParseStatus::BadRequest;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return HttpParseStatus::BadRequest;
    };

    let mut host = "";
    let mut user_agent = "";
    let mut x_real_ip = "";
    let mut cookie = "";
    let mut authorization = "";
    let mut tls_sni = "";
    let mut sec_ch_ua = "";
    let mut has_cf_headers = false;
    let mut has_cf_worker = false;
    let mut has_firefox_ai = false;

    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("host") {
            host = val;
        } else if name.eq_ignore_ascii_case("user-agent") {
            user_agent = val;
        } else if name.eq_ignore_ascii_case("x-real-ip") {
            x_real_ip = val;
        } else if name.eq_ignore_ascii_case("cookie") {
            cookie = val;
        } else if name.eq_ignore_ascii_case("authorization") {
            authorization = val;
        } else if name.eq_ignore_ascii_case("x-tls-sni-name") {
            tls_sni = val;
        } else if name.eq_ignore_ascii_case("sec-ch-ua") {
            sec_ch_ua = val;
        } else if name.eq_ignore_ascii_case("cf-worker") {
            has_cf_worker = true;
            has_cf_headers = true;
        } else if name.eq_ignore_ascii_case("cdn-loop")
            || name.eq_ignore_ascii_case("cf-ray")
            || name.eq_ignore_ascii_case("cf-ew-via")
            || name.eq_ignore_ascii_case("cf-visitor")
        {
            has_cf_headers = true;
        } else if name.eq_ignore_ascii_case("x-firefox-ai") {
            has_firefox_ai = true;
        }
    }

    HttpParseStatus::Complete(HttpRequest {
        method,
        target,
        host,
        user_agent,
        x_real_ip,
        cookie,
        authorization,
        tls_sni,
        sec_ch_ua,
        has_cf_headers,
        has_cf_worker,
        has_firefox_ai,
        consumed,
    })
}

/// Handle one HTTP/1.1 request and append the complete HTTP response to `out`.
#[allow(clippy::too_many_arguments)]
pub fn handle_http_request(
    req: &HttpRequest<'_>,
    peer_ip: IpAddr,
    keys: &KeyRing,
    dynamic: &DynamicPolicy,
    replay: &mut ReplayRing,
    metrics: &mut Metrics,
    info: &RuntimeInfo<'_>,
    nonce_rng: [u8; 16],
    challenge_ttl_sec: u64,
    cookie_ttl_sec: u64,
    out: &mut Vec<u8>,
) -> HttpSideEffect {
    metrics.http_requests_total = metrics.http_requests_total.saturating_add(1);
    let (path, query) = req.target.split_once('?').unwrap_or((req.target, ""));
    let client_ip = IpAddr::parse(req.x_real_ip).unwrap_or(peer_ip);

    if path == "/robots.txt" {
        write_response(
            out,
            "200 OK",
            "text/plain; charset=utf-8",
            &[],
            b"User-agent: *\nDisallow: /.anubis/\n",
        );
        return HttpSideEffect::None;
    }

    if path == "/healthz" {
        let body = format!(
            "{{\"status\":\"ok\",\"version\":\"{}\",\"uptime_s\":{},\"epoch\":{},\"difficulty\":{},\"pmem_gen\":{},\"pmem_deny_cidrs\":{},\"l2\":{},\"l2_rx\":{},\"l2_tx\":{},\"replay_active\":{}}}\n",
            info.version,
            info.uptime_sec,
            info.epoch_sec,
            info.base_difficulty,
            info.pmem_gen,
            info.pmem_deny_cidrs,
            info.l2_attached,
            info.l2_rx_frames,
            info.l2_tx_frames,
            info.replay_active,
        );
        write_response(
            out,
            "200 OK",
            "application/json",
            &[("Cache-Control", "no-store")],
            body.as_bytes(),
        );
        return HttpSideEffect::None;
    }

    if path == "/metrics" {
        let body = render_prometheus_metrics(metrics, info);
        write_response(
            out,
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            &[("Cache-Control", "no-store")],
            body.as_bytes(),
        );
        return HttpSideEffect::None;
    }

    if path.starts_with("/.anubis/honeypot") {
        metrics.honeypot_hits_total = metrics.honeypot_hits_total.saturating_add(1);
        write_response(
            out,
            "200 OK",
            "text/html; charset=utf-8",
            &[("Cache-Control", "no-store")],
            b"<!doctype html><html><head><title>OK</title></head><body><!-- honeypot --></body></html>\n",
        );
        return HttpSideEffect::BroadcastHoneypot {
            ip: client_ip,
            seen_at: info.epoch_sec,
        };
    }

    if path == "/.anubis/verify" {
        return handle_verify(
            req,
            query,
            client_ip,
            keys,
            replay,
            metrics,
            info.epoch_sec,
            cookie_ttl_sec,
            out,
        );
    }

    // Check if the client already carries a valid Ed25519 pass cookie (e.g. direct hit to /.anubis/challenge).
    if let Some(cookie_val) = extract_pass_cookie(req.cookie)
        && PassCookie::verify(keys, cookie_val, client_ip, req.user_agent, info.epoch_sec).is_ok()
    {
        let redir = sanitize_redir(query_param(query, "redir").as_deref().unwrap_or("/"));
        write_response(
            out,
            "302 Found",
            "text/plain; charset=utf-8",
            &[("Location", &redir), ("Cache-Control", "no-store")],
            b"Verified.\n",
        );
        return HttpSideEffect::None;
    }

    // Evaluate policy to pick difficulty/algo (or honor explicit challenge difficulty when invoked via /.anubis/challenge).
    let meta = RequestMeta {
        src_ip: client_ip,
        host: req.host,
        method: req.method,
        path: req.target,
        user_agent: req.user_agent,
        has_bearer: req.authorization.starts_with("Bearer "),
        tls_sni: req.tls_sni,
        sec_ch_ua: req.sec_ch_ua,
        has_cf_headers: req.has_cf_headers,
        has_cf_worker: req.has_cf_worker,
        has_firefox_ai: req.has_firefox_ai,
    };
    let decision = evaluate_policy(&meta, dynamic);
    let (algo, difficulty) = match decision.action {
        Action::Deny => {
            write_response(
                out,
                "403 Forbidden",
                "text/plain; charset=utf-8",
                &[
                    ("Cache-Control", "no-store"),
                    ("X-Anubis-Rule", decision.rule),
                ],
                b"Access denied by chaOS-anubis policy.\n",
            );
            return HttpSideEffect::None;
        }
        Action::Challenge { algo, difficulty } => (algo, difficulty),
        Action::Allow => (ChallengeAlgo::Fast, dynamic.effective_difficulty()),
    };

    let (_tok, token_str) = ChallengeToken::issue(
        keys,
        info.epoch_sec,
        challenge_ttl_sec,
        difficulty,
        algo,
        client_ip,
        req.user_agent,
        nonce_rng,
    );
    metrics.challenges_issued_total = metrics.challenges_issued_total.saturating_add(1);

    let redir_raw = if path == "/.anubis/challenge" {
        query_param(query, "redir").unwrap_or_else(|| String::from("/"))
    } else {
        String::from(req.target)
    };
    let redir = sanitize_redir(&redir_raw);
    let diff_str = format!("{difficulty}");
    let html = render_challenge_html(&token_str, algo, difficulty, &redir);
    write_response(
        out,
        "200 OK",
        "text/html; charset=utf-8",
        &[
            ("Cache-Control", "no-store, no-cache, must-revalidate"),
            ("X-Anubis-Algo", algo.as_str()),
            ("X-Anubis-Difficulty", &diff_str),
            ("X-Anubis-Rule", decision.rule),
            ("X-Anubis-Challenge", &token_str),
        ],
        html.as_bytes(),
    );
    HttpSideEffect::None
}

#[allow(clippy::too_many_arguments)]
fn handle_verify(
    req: &HttpRequest<'_>,
    query: &str,
    client_ip: IpAddr,
    keys: &KeyRing,
    replay: &mut ReplayRing,
    metrics: &mut Metrics,
    now_sec: u64,
    cookie_ttl_sec: u64,
    out: &mut Vec<u8>,
) -> HttpSideEffect {
    let Some(token_str) = query_param(query, "token") else {
        metrics.challenges_failed_total = metrics.challenges_failed_total.saturating_add(1);
        write_verify_error(out, "400 Bad Request", VerifyError::MalformedToken);
        return HttpSideEffect::None;
    };
    let nonce_str = query_param(query, "nonce").unwrap_or_default();
    let redir = sanitize_redir(&query_param(query, "redir").unwrap_or_else(|| String::from("/")));

    let tok = match ChallengeToken::verify_and_decode(
        keys,
        &token_str,
        client_ip,
        req.user_agent,
        now_sec,
    ) {
        Ok(t) => t,
        Err(err) => {
            metrics.challenges_failed_total = metrics.challenges_failed_total.saturating_add(1);
            write_verify_error(out, "403 Forbidden", err);
            return HttpSideEffect::None;
        }
    };

    match tok.algo {
        ChallengeAlgo::Fast => {
            if !verify_pow_fast(&token_str, &nonce_str, tok.difficulty) {
                metrics.challenges_failed_total = metrics.challenges_failed_total.saturating_add(1);
                write_verify_error(out, "403 Forbidden", VerifyError::InvalidPow);
                return HttpSideEffect::None;
            }
        }
        ChallengeAlgo::MetaRefresh => {
            if now_sec < tok.issued_at.saturating_add(tok.difficulty as u64) {
                metrics.challenges_failed_total = metrics.challenges_failed_total.saturating_add(1);
                write_verify_error(out, "403 Forbidden", VerifyError::TooFast);
                return HttpSideEffect::None;
            }
        }
    }

    if !replay.record_if_fresh(tok.nonce, tok.expires_at, now_sec) {
        metrics.replays_blocked_total = metrics.replays_blocked_total.saturating_add(1);
        write_verify_error(out, "403 Forbidden", VerifyError::ReplayDetected);
        return HttpSideEffect::None;
    }

    metrics.challenges_verified_total = metrics.challenges_verified_total.saturating_add(1);
    let cookie_val = PassCookie::issue(keys, now_sec, cookie_ttl_sec, client_ip, req.user_agent);
    let set_cookie = format!(
        "{COOKIE_NAME}={cookie_val}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={cookie_ttl_sec}"
    );
    write_response(
        out,
        "302 Found",
        "text/plain; charset=utf-8",
        &[
            ("Set-Cookie", &set_cookie),
            ("Location", &redir),
            ("Cache-Control", "no-store"),
        ],
        b"Verified.\n",
    );
    HttpSideEffect::BroadcastReplay {
        nonce: tok.nonce,
        expires_at: tok.expires_at,
    }
}

fn write_verify_error(out: &mut Vec<u8>, status: &str, err: VerifyError) {
    let body = format!("Challenge verification failed: {}\n", err.as_str());
    write_response(
        out,
        status,
        "text/plain; charset=utf-8",
        &[
            ("Cache-Control", "no-store"),
            ("X-Anubis-Error", err.as_str()),
        ],
        body.as_bytes(),
    );
}

fn write_response(
    out: &mut Vec<u8>,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: ");
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(
        format!(
            "\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        )
        .as_bytes(),
    );
    for (k, v) in extra_headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
}

fn render_prometheus_metrics(m: &Metrics, info: &RuntimeInfo<'_>) -> String {
    format!(
        "# TYPE chaos_anubis_spoe_requests_total counter\n\
chaos_anubis_spoe_requests_total{{action=\"allow\"}} {}\n\
chaos_anubis_spoe_requests_total{{action=\"challenge\"}} {}\n\
chaos_anubis_spoe_requests_total{{action=\"deny\"}} {}\n\
# TYPE chaos_anubis_spoe_cookie_pass_total counter\n\
chaos_anubis_spoe_cookie_pass_total {}\n\
# TYPE chaos_anubis_http_requests_total counter\n\
chaos_anubis_http_requests_total {}\n\
# TYPE chaos_anubis_challenges_issued_total counter\n\
chaos_anubis_challenges_issued_total {}\n\
# TYPE chaos_anubis_challenges_verified_total counter\n\
chaos_anubis_challenges_verified_total {}\n\
# TYPE chaos_anubis_challenges_failed_total counter\n\
chaos_anubis_challenges_failed_total {}\n\
# TYPE chaos_anubis_replays_blocked_total counter\n\
chaos_anubis_replays_blocked_total {}\n\
# TYPE chaos_anubis_honeypot_hits_total counter\n\
chaos_anubis_honeypot_hits_total {}\n\
# TYPE chaos_anubis_l2_tx_frames_total counter\n\
chaos_anubis_l2_tx_frames_total {}\n\
# TYPE chaos_anubis_l2_rx_frames_total counter\n\
chaos_anubis_l2_rx_frames_total {}\n\
# TYPE chaos_anubis_l2_replays_synced_total counter\n\
chaos_anubis_l2_replays_synced_total {}\n\
# TYPE chaos_anubis_pmem_generation gauge\n\
chaos_anubis_pmem_generation {}\n\
# TYPE chaos_anubis_pmem_deny_cidrs gauge\n\
chaos_anubis_pmem_deny_cidrs {}\n\
# TYPE chaos_anubis_replay_entries gauge\n\
chaos_anubis_replay_entries {}\n\
# TYPE chaos_anubis_pow_difficulty gauge\n\
chaos_anubis_pow_difficulty {}\n\
# TYPE chaos_anubis_uptime_seconds gauge\n\
chaos_anubis_uptime_seconds {}\n\
# TYPE chaos_anubis_heap_used_bytes gauge\n\
chaos_anubis_heap_used_bytes {}\n",
        m.spoe_allow_total,
        m.spoe_challenge_total,
        m.spoe_deny_total,
        m.spoe_cookie_pass_total,
        m.http_requests_total,
        m.challenges_issued_total,
        m.challenges_verified_total,
        m.challenges_failed_total,
        m.replays_blocked_total,
        m.honeypot_hits_total,
        info.l2_tx_frames,
        info.l2_rx_frames,
        info.l2_replays_synced,
        info.pmem_gen,
        info.pmem_deny_cidrs,
        info.replay_active,
        info.base_difficulty,
        info.uptime_sec,
        info.heap_used_bytes,
    )
}

fn render_challenge_html(token: &str, algo: ChallengeAlgo, difficulty: u8, redir: &str) -> String {
    let redir_enc = percent_encode(redir);
    let verify_url = format!("/.anubis/verify?token={token}&redir={redir_enc}");
    match algo {
        ChallengeAlgo::MetaRefresh => format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta http-equiv=\"refresh\" content=\"{difficulty};url={verify_url}\">\
<title>Checking browser — chaOS-anubis</title>\
<style>body{{margin:0;background:#151C24;color:#ECF0F1;font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh}}\
.card{{background:#1E2A36;border:1px solid #2C3E50;border-top:3px solid #27AE60;padding:2rem;max-width:440px;width:90%}}\
a{{color:#27AE60}}</style></head>\
<body><main class=\"card\"><h1>Checking your browser</h1>\
<p>Redirecting automatically in {difficulty}s. If not redirected, <a href=\"{verify_url}\">continue</a>.</p>\
<a href=\"/.anubis/honeypot/trap\" style=\"display:none\" aria-hidden=\"true\" tabindex=\"-1\">.</a>\
</main></body></html>\n"
        ),
        ChallengeAlgo::Fast => format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Proof of Work — chaOS-anubis</title>\
<style>body{{margin:0;background:#151C24;color:#ECF0F1;font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh}}\
.card{{background:#1E2A36;border:1px solid #2C3E50;border-top:3px solid #27AE60;padding:2rem;max-width:440px;width:90%}}\
.muted{{color:#95A5A6;font-size:.9rem}}</style></head>\
<body><main class=\"card\"><h1>Making sure you are not a bot</h1>\
<p id=\"st\">Computing SHA-256 challenge (difficulty {difficulty})...</p>\
<p class=\"muted\">Powered by chaOS-anubis Ring-0 Rust.</p>\
<a href=\"/.anubis/honeypot/trap\" style=\"display:none\" aria-hidden=\"true\" tabindex=\"-1\">.</a>\
</main><script>(async()=>{{const t={token:?},d={difficulty},r={redir_enc:?},enc=new TextEncoder();\
const fb=Math.floor(d/2),od=d%2,st=document.getElementById('st'),B=64;\
const chk=buf=>{{const b=new Uint8Array(buf);for(let i=0;i<fb;i++)if(b[i]!==0)return false;return !(od&&(b[fb]&0xf0));}};\
for(let n=0;;n+=B){{const p=new Array(B);for(let j=0;j<B;j++)p[j]=crypto.subtle.digest('SHA-256',enc.encode(t+':'+(n+j)));\
const res=await Promise.all(p);for(let j=0;j<B;j++)if(chk(res[j])){{location.replace('/.anubis/verify?token='+t+'&nonce='+(n+j)+'&redir='+r);return;}}\
if((n&4095)===0)st.textContent='Checked '+n+' nonces...';}}}})();</script></body></html>\n"
        ),
    }
}

/// Sanitize redirect target to a safe relative path (prevents open redirect and header injection).
pub fn sanitize_redir(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b < 0x20)
    {
        return String::from("/");
    }
    String::from(trimmed)
}

pub fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_upper(v: u8) -> char {
    match v {
        0..=9 => (b'0' + v) as char,
        10..=15 => (b'A' + v - 10) as char,
        _ => '0',
    }
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
