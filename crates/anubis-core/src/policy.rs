//! Edge anti-bot policy evaluator (`#![no_std]`).
//!
//! Inspired by TecharoHQ Anubis's rule and suspicion-weight threshold model:
//! - Loopback + operator-configured `virtio-pmem`/NVDIMM trusted allowlist
//! - Operator-configured `virtio-pmem`/NVDIMM deny CIDR blocklist (zero-restart reload)
//! - Pathological bots (empty User-Agent, domain fronting, headless browsers, known AI scrapers)
//! - Common web routes (`/.well-known/*`, `/favicon.*`, `/robots.txt`)
//! - Optional Bearer-authenticated `/api/` pass-through and Kroki GET render hosts
//! - Suspicion weight rules and tiered PoW / metarefresh thresholds (`0..30+`)

use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::ChallengeAlgo;
use crate::net_types::{Cidr4, Cidr6, IpAddr};

/// Final policy decision for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Challenge { algo: ChallengeAlgo, difficulty: u8 },
    Deny,
}

impl Action {
    pub const fn as_spoe_int(self) -> i32 {
        match self {
            Self::Allow => 0,
            Self::Challenge { .. } => 1,
            Self::Deny => 2,
        }
    }

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Challenge { .. } => "challenge",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub rule: &'static str,
    pub weight: i32,
}

/// Extracted request metadata supplied by HAProxy SPOE or the HTTP challenge listener.
#[derive(Debug, Clone, Copy)]
pub struct RequestMeta<'a> {
    pub src_ip: IpAddr,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub user_agent: &'a str,
    pub has_bearer: bool,
    pub tls_sni: &'a str,
    pub sec_ch_ua: &'a str,
    pub has_cf_headers: bool,
    pub has_cf_worker: bool,
    pub has_firefox_ai: bool,
}

/// Default SHA-256 PoW difficulty (leading hex zeroes, 4 = 65,536 hashes avg).
pub const DEFAULT_POW_DIFFICULTY: u8 = 4;

/// Dynamic policy overlays hot-reloaded from `virtio-pmem` / NVDIMM (zero VM restart).
#[derive(Debug, Clone)]
pub struct DynamicPolicy {
    pub deny_v4: Vec<Cidr4>,
    pub deny_v6: Vec<Cidr6>,
    pub allow_v4: Vec<Cidr4>,
    pub allow_v6: Vec<Cidr6>,
    pub kroki_hosts: Vec<String>,
    pub api_bearer_hosts: Vec<String>,
    pub base_difficulty: u8,
}

impl Default for DynamicPolicy {
    fn default() -> Self {
        Self {
            deny_v4: Vec::new(),
            deny_v6: Vec::new(),
            allow_v4: Vec::new(),
            allow_v6: Vec::new(),
            kroki_hosts: Vec::new(),
            api_bearer_hosts: Vec::new(),
            base_difficulty: DEFAULT_POW_DIFFICULTY,
        }
    }
}

impl DynamicPolicy {
    pub fn effective_difficulty(&self) -> u8 {
        if self.base_difficulty == 0 {
            DEFAULT_POW_DIFFICULTY
        } else {
            self.base_difficulty.clamp(1, 8)
        }
    }
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.allow_v4.iter().any(|c| c.contains(a)),
            IpAddr::V6(a) => self.allow_v6.iter().any(|c| c.contains(a)),
        }
    }

    pub fn is_denied(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.deny_v4.iter().any(|c| c.contains(a)),
            IpAddr::V6(a) => self.deny_v6.iter().any(|c| c.contains(a)),
        }
    }
}

/// Default loopback trusted IPv4 prefix (operator prefixes are loaded via pmem/NVDIMM allowlist).
pub const LOOPBACK_TRUSTED_V4: &[Cidr4] = &[Cidr4::new([127, 0, 0, 0], 8)];

/// Default loopback trusted IPv6 prefix (operator prefixes are loaded via pmem/NVDIMM allowlist).
pub const LOOPBACK_TRUSTED_V6: &[Cidr6] = &[Cidr6::new(
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    128,
)];

/// Lyrenth AI web index Hetzner IPs (from upstream `bots/lyrenth.yaml`).
const LYRENTH_DENY_V4: &[Cidr4] = &[
    Cidr4::new([46, 224, 73, 201], 32),
    Cidr4::new([46, 225, 147, 220], 32),
    Cidr4::new([49, 13, 94, 158], 32),
    Cidr4::new([159, 69, 116, 231], 32),
    Cidr4::new([159, 69, 189, 54], 32),
    Cidr4::new([168, 119, 98, 242], 32),
    Cidr4::new([178, 104, 212, 30], 32),
    Cidr4::new([178, 105, 66, 244], 32),
    Cidr4::new([178, 105, 70, 116], 32),
    Cidr4::new([178, 105, 121, 172], 32),
    Cidr4::new([178, 105, 195, 233], 32),
    Cidr4::new([178, 105, 197, 214], 32),
    Cidr4::new([178, 105, 200, 108], 32),
    Cidr4::new([178, 105, 207, 129], 32),
    Cidr4::new([178, 105, 220, 145], 32),
    Cidr4::new([178, 105, 223, 90], 32),
];

/// Upstream `meta/ai-block-aggressive.yaml` exact case-sensitive UA needles.
const AI_DENY_UA_SUBSTRINGS: &[&str] = &[
    "AI2Bot",
    "Ai2Bot-Dolma",
    "aiHitBot",
    "AIWebIndex",
    "Amazonbot",
    "anthropic-ai",
    "Brightbot 1.0",
    "Bytespider",
    "ChatGPT-User",
    "Claude-SearchBot",
    "Claude-User",
    "Claude-Web",
    "ClaudeBot",
    "cohere-ai",
    "cohere-training-data-crawler",
    "Cotoyogi",
    "Crawlspace",
    "Diffbot",
    "DuckAssistBot",
    "FacebookBot",
    "Factset_spyderbot",
    "FirecrawlAgent",
    "FriendlyCrawler",
    "Google-CloudVertexBot",
    "GoogleOther",
    "GPTBot",
    "iaskspider/2.0",
    "ICC-Crawler",
    "ImagesiftBot",
    "img2dataset",
    "imgproxy",
    "ISSCyberRiskCrawler",
    "Kangaroo Bot",
    "meta-externalagent",
    "Meta-ExternalAgent",
    "meta-externalfetcher",
    "Meta-ExternalFetcher",
    "meta-webindexer",
    "MistralAI-User",
    "NovaAct",
    "OAI-SearchBot",
    "omgili",
    "omgilibot",
    "Operator",
    "PanguBot",
    "Perplexity-User",
    "PerplexityBot",
    "PetalBot",
    "QualifiedBot",
    "Scrapy",
    "SemrushBot-OCOB",
    "SemrushBot-SWA",
    "Sidetrade indexer bot",
    "Sogou",
    "TikTokSpider",
    "Timpibot",
    "VelenPublicWebCrawler",
    "Webzio-Extended",
    "wpbot",
    "YouBot",
];

/// Upstream `bots/aggressive-brazilian-scrapers.yaml` UA needles (+20 weight).
const AGGRESSIVE_SCRAPER_UA_SUBSTRINGS: &[&str] = &[
    "MSIE",
    "Trident",
    "Presto",
    "Windows CE",
    "Windows 95",
    "Windows 98",
    "Win 9x",
    "Alexa Toolbar",
    "Windows NT 11.0",
    "iPod",
];

const KROKI_FORMATS: &[&str] = &["svg", "png", "jpeg", "pdf", "txt", "base64"];

/// Evaluate anti-bot policy rules in priority order (without cookie check).
pub fn evaluate_policy(req: &RequestMeta<'_>, dynamic: &DynamicPolicy) -> Decision {
    // 1. Loopback + operator pmem/NVDIMM trusted allowlist (FIRST rule).
    if is_loopback_trusted(req.src_ip) || dynamic.is_allowed(req.src_ip) {
        return Decision {
            action: Action::Allow,
            rule: "trusted-networks",
            weight: 0,
        };
    }

    // 2. Dynamic pmem blocklist (ban-server / honeypot / Alibaba+Huawei cloud ranges).
    if dynamic.is_denied(req.src_ip) {
        return Decision {
            action: Action::Deny,
            rule: "pmem-deny-cidr",
            weight: 0,
        };
    }

    // 3. Pathological bots: empty User-Agent (`bots/spec-violations.yaml`).
    if req.user_agent.is_empty() {
        return Decision {
            action: Action::Deny,
            rule: "no-user-agent",
            weight: 0,
        };
    }

    // 4. Domain fronting (`common/domain-fronting.yaml`).
    let host_only = strip_port(req.host);
    if !req.tls_sni.is_empty() && !req.tls_sni.eq_ignore_ascii_case(host_only) {
        return Decision {
            action: Action::Deny,
            rule: "domain-fronting",
            weight: 0,
        };
    }

    // 5. Headless browsers (`bots/headless-browsers.yaml`).
    if contains_ascii_ci(req.user_agent, "lightpanda")
        || contains_ascii_ci(req.sec_ch_ua, "lightpanda")
    {
        return Decision {
            action: Action::Deny,
            rule: "lightpanda",
            weight: 0,
        };
    }
    if req.user_agent.contains("HeadlessChrome") {
        return Decision {
            action: Action::Deny,
            rule: "headless-chrome",
            weight: 0,
        };
    }
    if req.user_agent.contains("HeadlessChromium") {
        return Decision {
            action: Action::Deny,
            rule: "headless-chromium",
            weight: 0,
        };
    }
    if contains_ascii_ci(req.user_agent, "hyperbrowser") {
        return Decision {
            action: Action::Deny,
            rule: "hyperbrowser",
            weight: 0,
        };
    }

    // 6. US AI scraper, Lyrenth, xAI (`bots/us-ai-scraper`, `bots/lyrenth`, `crawlers/xai`).
    if req
        .user_agent
        .contains("+https://github.com/US-Artificial-Intelligence/scraper")
    {
        return Decision {
            action: Action::Deny,
            rule: "us-artificial-intelligence-scraper",
            weight: 0,
        };
    }
    if let IpAddr::V4(v4) = req.src_ip
        && LYRENTH_DENY_V4.iter().any(|c| c.contains(v4))
    {
        return Decision {
            action: Action::Deny,
            rule: "lyrenth-ai-web-index-ips",
            weight: 0,
        };
    }
    if req.user_agent.contains("code-review-sourcing") && req.user_agent.contains("+xai-research") {
        return Decision {
            action: Action::Deny,
            rule: "xai-crawler-user-agent",
            weight: 0,
        };
    }

    // 7. Aggressive AI block (`meta/ai-block-aggressive.yaml`).
    for needle in AI_DENY_UA_SUBSTRINGS {
        if req.user_agent.contains(needle) {
            return Decision {
                action: Action::Deny,
                rule: "ai-block-aggressive",
                weight: 0,
            };
        }
    }

    // 8. Common "keeping the internet working" routes (`common/keep-internet-working.yaml`).
    let path_clean = strip_query(req.path);
    if path_clean.starts_with("/.well-known/") {
        return Decision {
            action: Action::Allow,
            rule: "well-known",
            weight: 0,
        };
    }
    if is_favicon_path(path_clean) {
        return Decision {
            action: Action::Allow,
            rule: "favicon",
            weight: 0,
        };
    }
    if path_clean == "/robots.txt" {
        return Decision {
            action: Action::Allow,
            rule: "robots-txt",
            weight: 0,
        };
    }

    // 9. Optional Kroki GET diagram embeds and Bearer-authenticated /api/ routes.
    if is_kroki_get_render(&dynamic.kroki_hosts, host_only, req.method, path_clean) {
        return Decision {
            action: Action::Allow,
            rule: "kroki-get-renders",
            weight: 0,
        };
    }
    if req.has_bearer
        && path_clean.starts_with("/api/")
        && dynamic
            .api_bearer_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host_only))
    {
        return Decision {
            action: Action::Allow,
            rule: "bearer-auth-api-clients",
            weight: 0,
        };
    }

    // 10. Accumulate WEIGH rules.
    let mut weight = 0i32;
    if req.has_cf_headers {
        weight += 15;
    }
    if req.has_cf_worker {
        weight += 15;
    }
    if req.user_agent.contains("Custom-AsyncHttpClient") {
        weight += 10;
    }
    if AGGRESSIVE_SCRAPER_UA_SUBSTRINGS
        .iter()
        .any(|s| req.user_agent.contains(s))
    {
        weight += 20;
    }
    if is_eol_browser(req.user_agent) {
        weight += 20;
    }
    if has_chromium_ch_ua_mismatch(req.user_agent, req.sec_ch_ua, req.tls_sni) {
        weight += 20;
    }
    if is_linux_chrome(req.user_agent) {
        weight += 10;
    }
    if req.has_firefox_ai {
        weight += 5;
    }
    if req.user_agent.contains("Mozilla") || req.user_agent.contains("Opera") {
        weight += 10;
    }

    // 11. Thresholds: all untrusted traffic solves SHA-256 PoW (`base`, `base+1`, `base+2`).
    let base = dynamic.effective_difficulty();
    let (rule, algo, difficulty) = if weight < 20 {
        let r = if weight <= 0 {
            "default-proof-of-work"
        } else {
            "moderate-suspicion"
        };
        (r, ChallengeAlgo::Fast, base)
    } else if weight < 30 {
        (
            "mild-proof-of-work",
            ChallengeAlgo::Fast,
            base.saturating_add(1).min(8),
        )
    } else {
        (
            "extreme-suspicion",
            ChallengeAlgo::Fast,
            base.saturating_add(2).min(8),
        )
    };

    Decision {
        action: Action::Challenge { algo, difficulty },
        rule,
        weight,
    }
}

pub fn is_loopback_trusted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => LOOPBACK_TRUSTED_V4.iter().any(|c| c.contains(v4)),
        IpAddr::V6(v6) => LOOPBACK_TRUSTED_V6.iter().any(|c| c.contains(v6)),
    }
}

pub fn strip_port(host: &str) -> &str {
    let h = host.trim();
    if let Some(rest) = h.strip_prefix('[') {
        if let Some((addr, _)) = rest.split_once(']') {
            return addr;
        }
        return h;
    }
    match h.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && !port.is_empty() => name,
        _ => h,
    }
}

fn strip_query(path: &str) -> &str {
    path.split_once('?').map_or(path, |(p, _)| p)
}

fn is_favicon_path(path: &str) -> bool {
    matches!(
        path,
        "/favicon.ico"
            | "/favicon.png"
            | "/favicon.gif"
            | "/favicon.jpg"
            | "/favicon.jpeg"
            | "/favicon.svg"
    )
}

fn is_kroki_get_render(kroki_hosts: &[String], host_only: &str, method: &str, path: &str) -> bool {
    if kroki_hosts.is_empty() || !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    if !kroki_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host_only))
    {
        return false;
    }
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let Some((engine, after_engine)) = rest.split_once('/') else {
        return false;
    };
    if engine.is_empty()
        || !engine
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let Some((fmt, after_fmt)) = after_engine.split_once('/') else {
        return false;
    };
    !after_fmt.is_empty() && KROKI_FORMATS.contains(&fmt)
}

pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Parse the major version integer right after `token` (e.g. `Chrome/120.0.0.0` -> `Some(120)`).
fn parse_ua_major(ua: &str, token: &str) -> Option<u32> {
    let idx = ua.find(token)?;
    let rest = &ua[idx + token.len()..];
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    rest[..digits_len].parse::<u32>().ok()
}

/// Detect long-EOL desktop browser versions heavily abused by residential-proxy scraper pools
/// (Chrome/Edge < 125 and Firefox < 125, leaving Firefox ESR 128+ untouched).
fn is_eol_browser(ua: &str) -> bool {
    if let Some(m) = parse_ua_major(ua, "Chrome/")
        && m < 125
    {
        return true;
    }
    if let Some(m) = parse_ua_major(ua, "Firefox/")
        && m < 125
    {
        return true;
    }
    false
}

/// Detect desktop Linux Chromium/Chrome UAs heavily used by headless scraper pools.
/// Adds +10 weight (bumping `base` to `base+1`) without tripping `extreme-suspicion`
/// on legitimate Linux Chrome users whose `Sec-Ch-Ua` and version are current.
fn is_linux_chrome(ua: &str) -> bool {
    ua.contains("X11; Linux") && ua.contains("Chrome/")
}

/// Real Chromium >= 100 over HTTPS (`!tls_sni.is_empty()`) always sends `Sec-Ch-Ua`
/// matching its major version (excluding Android WebViews `; wv)`).
fn has_chromium_ch_ua_mismatch(ua: &str, sec_ch_ua: &str, tls_sni: &str) -> bool {
    if tls_sni.is_empty() || ua.contains("; wv)") {
        return false;
    }
    let Some(major) = parse_ua_major(ua, "Chrome/") else {
        return false;
    };
    if major < 100 {
        return false;
    }
    let ch = sec_ch_ua.trim();
    if ch.is_empty() {
        return true;
    }
    // Check that at least one quoted `v="<num>"` entry matches `major` (within +/-1).
    let mut found_any_v = false;
    let mut rest = ch;
    while let Some(pos) = rest.find("v=\"") {
        rest = &rest[pos + 3..];
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len > 0
            && let Ok(v) = rest[..digits_len].parse::<u32>()
        {
            found_any_v = true;
            if major.abs_diff(v) <= 1 {
                return false;
            }
        }
    }
    found_any_v
}
