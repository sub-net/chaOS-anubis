#![no_std]
#![no_main]

//! `chaOS-anubis`: Ring-0 PVH unikernel edge anti-bot gate.
//!
//! - Dual IPv6 TCP listeners via `smoltcp` on NIC0 (`vmbr3103`):
//!   - SPOE v2.0 binary agent (`spoe_port=9000`) for HAProxy sub-ms `ALLOW`/`CHALLENGE`/`DENY`
//!   - Minimal HTTP/1.1 listener (`http_port=8930`) for PoW challenge/verify, `/robots.txt`,
//!     `/healthz`, `/metrics`, and `/.anubis/honeypot/*`
//! - Stateless Ed25519 pass cookies + HMAC-SHA256 PoW challenges (zero Valkey/Redis)
//! - Fixed-memory solved-challenge replay ring synced across nodes over VLAN 3120 raw L2 (`0x88B5`)
//! - Lock-free `virtio-pmem` (`ANUBPM01`) hot policy & signing-key feed (zero VM restart)

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::asm;

use anubis_core::crypto::KeyRing;
use anubis_core::http::{
    HttpParseStatus, HttpSideEffect, Metrics, RuntimeInfo, handle_http_request, parse_http_request,
};
use anubis_core::net_types::IpAddr;
use anubis_core::pmem_feed::poll_snapshot;
use anubis_core::policy::DynamicPolicy;
use anubis_core::replay::{
    DEFAULT_REPLAY_SLOTS, MSG_CLOCK_SYNC, MSG_HONEYPOT_HIT, MSG_REPLAY_ADD, ReplayRing,
    decode_clock_sync, decode_honeypot_hit, decode_replay_add, encode_honeypot_hit,
    encode_replay_add,
};
use anubis_core::spoe::{
    FrameParseStatus, MAX_FRAME_SIZE, SpoeFrame, encode_agent_disconnect, encode_agent_hello,
    parse_frame,
};
use anubis_core::{handle_spoe_notify, parse_cmdline};
use chaos::ipv6::smoltcp::iface::{PollResult, SocketHandle, SocketSet, SocketStorage};
use chaos::ipv6::smoltcp::socket::tcp::{self, State as TcpState};
use chaos::ipv6::smoltcp::wire::{IpAddress, Ipv6Address};
use chaos::{BootContext, Module, kprintln};

const SPOE_CONNS: usize = 64;
const HTTP_CONNS: usize = 64;
const TOTAL_CONNS: usize = SPOE_CONNS + HTTP_CONNS;
const TCP_BUF_SIZE: usize = 16 * 1024;
const MAX_RX_STAGING: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnKind {
    Spoe,
    Http,
}

struct ConnState {
    kind: ConnKind,
    port: u16,
    handle: SocketHandle,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_off: usize,
    closing: bool,
}

impl ConnState {
    fn reset(&mut self) {
        self.rx_buf.clear();
        self.tx_buf.clear();
        self.tx_off = 0;
        self.closing = false;
    }
}

struct WallClock {
    base_epoch_sec: u64,
    base_mono_sec: u64,
}

impl WallClock {
    fn new(initial_epoch_sec: u64, now_mono_sec: u64) -> Self {
        Self {
            base_epoch_sec: initial_epoch_sec,
            base_mono_sec: now_mono_sec,
        }
    }

    #[inline]
    fn now_sec(&self, now_mono_sec: u64) -> u64 {
        self.base_epoch_sec
            .saturating_add(now_mono_sec.saturating_sub(self.base_mono_sec))
    }

    #[inline]
    fn sync(&mut self, epoch_sec: u64, now_mono_sec: u64) {
        if epoch_sec > 1_700_000_000 {
            self.base_epoch_sec = epoch_sec;
            self.base_mono_sec = now_mono_sec;
        }
    }
}

struct ChaosAnubisModule;

impl Module for ChaosAnubisModule {
    const NAME: &'static str = "chaOS-anubis";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn run(ctx: &mut BootContext) -> ! {
        let now_ms = || chaos::time::now_ns() / 1_000_000;
        let cmdline = resolve_cmdline(ctx);
        let cfg = parse_cmdline(cmdline);
        let ipv6 = Ipv6Address::from(cfg.ipv6);
        let ipv6_str = format!("{ipv6}");

        let boot_mono_sec = now_ms() / 1_000;
        let init_epoch = cfg
            .epoch_override
            .or_else(read_cmos_rtc_epoch)
            .unwrap_or(1_797_345_600);
        let mut clock = WallClock::new(init_epoch, boot_mono_sec);

        let mut dynamic = DynamicPolicy {
            kroki_hosts: cfg.kroki_hosts.clone(),
            api_bearer_hosts: cfg.api_bearer_hosts.clone(),
            base_difficulty: cfg.difficulty,
            ..DynamicPolicy::default()
        };
        let mut pmem_gen = 0u64;
        let pmem_aperture = ctx
            .pmem_dev
            .map(|p| p.aperture())
            .or_else(|| ctx.nvdimm.primary_aperture());

        // Key precedence: 1. virtio-pmem snapshot, 2. cmdline key=, 3. hardware RNG ephemeral.
        let mut key_source = "rng-ephemeral";
        let mut keys: Option<KeyRing> = None;

        if let Some(ap) = pmem_aperture
            && let Some(snap) = poll_snapshot(ap, 0)
        {
            pmem_gen = snap.generation;
            if snap.epoch_sec > 0 {
                clock.sync(snap.epoch_sec, boot_mono_sec);
            }
            if let Some(seed) = snap.key_seed {
                keys = Some(KeyRing::from_seed(seed));
                key_source = "virtio-pmem";
            }
            dynamic.deny_v4 = snap.deny_v4;
            dynamic.deny_v6 = snap.deny_v6;
            dynamic.allow_v4 = snap.allow_v4;
            dynamic.allow_v6 = snap.allow_v6;
        }

        if keys.is_none()
            && let Some(seed) = cfg.key_seed
        {
            keys = Some(KeyRing::from_seed(seed));
            key_source = "cmdline";
        }

        let mut keys = keys.unwrap_or_else(|| {
            let mut seed = [0u8; 32];
            chaos::rng::fill_bytes(&mut seed);
            KeyRing::from_seed(seed)
        });

        let Some(mut net) = ctx.net.take() else {
            kprintln!("[anubis] FATAL: no virtio-net-pci NIC0 attached; halting.");
            chaos::halt();
        };
        let mut l2 = ctx.l2.take();

        net.add_ipv6_cidr(ipv6, cfg.prefix_len);
        if let Some(gw) = cfg.gateway {
            net.set_default_gateway_v6(Ipv6Address::from(gw));
        }

        let mut storage: Vec<SocketStorage<'_>> = Vec::with_capacity(TOTAL_CONNS);
        for _ in 0..TOTAL_CONNS {
            storage.push(SocketStorage::EMPTY);
        }
        let mut sockets = SocketSet::new(storage);
        let mut conns: Vec<ConnState> = Vec::with_capacity(TOTAL_CONNS);

        for i in 0..TOTAL_CONNS {
            let (kind, port) = if i < SPOE_CONNS {
                (ConnKind::Spoe, cfg.spoe_port)
            } else {
                (ConnKind::Http, cfg.http_port)
            };
            let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let mut sock = tcp::Socket::new(rx, tx);
            let _ = sock.listen(port);
            let handle = sockets.add(sock);
            conns.push(ConnState {
                kind,
                port,
                handle,
                rx_buf: Vec::with_capacity(2048),
                tx_buf: Vec::with_capacity(2048),
                tx_off: 0,
                closing: false,
            });
        }

        let mut replay = ReplayRing::with_capacity(DEFAULT_REPLAY_SLOTS);
        let mut metrics = Metrics::default();
        let mut l2_replays_synced = 0u64;

        kprintln!(
            "[anubis] READY v={} ip=[{}]:{}/{} spoe={} http={} cluster={} diff={} key={} pmem_gen={} deny_cidrs={} l2={} epoch={} boot_us={}",
            Self::VERSION,
            ipv6_str,
            cfg.spoe_port,
            cfg.prefix_len,
            cfg.spoe_port,
            cfg.http_port,
            cfg.cluster_id,
            cfg.difficulty,
            key_source,
            pmem_gen,
            dynamic.deny_v4.len() + dynamic.deny_v6.len(),
            l2.is_some(),
            clock.now_sec(now_ms() / 1_000),
            chaos::time::now_us(),
        );

        let mut last_activity_ms = now_ms();
        let mut tmp_rx = [0u8; 8192];

        loop {
            let mut did_work = net.poll(&mut sockets) == PollResult::SocketStateChanged;
            let t_ms = now_ms();
            let t_sec = t_ms / 1_000;

            // 1. Lock-free virtio-pmem hot policy/key reload (< 10 ns Acquire check).
            if let Some(ap) = pmem_aperture
                && let Some(snap) = poll_snapshot(ap, pmem_gen)
            {
                pmem_gen = snap.generation;
                if snap.epoch_sec > 0 {
                    clock.sync(snap.epoch_sec, t_sec);
                }
                if let Some(seed) = snap.key_seed {
                    keys = KeyRing::from_seed(seed);
                }
                dynamic.deny_v4 = snap.deny_v4;
                dynamic.deny_v6 = snap.deny_v6;
                dynamic.allow_v4 = snap.allow_v4;
                dynamic.allow_v6 = snap.allow_v6;
                kprintln!(
                    "[anubis] pmem reload gen={} deny_v4={} deny_v6={} allow_v4={} allow_v6={}",
                    pmem_gen,
                    dynamic.deny_v4.len(),
                    dynamic.deny_v6.len(),
                    dynamic.allow_v4.len(),
                    dynamic.allow_v6.len(),
                );
                did_work = true;
            }

            // 2. Poll VLAN 3120 raw Layer-2 Ethernet fabric (`0x88B5`) for peer replay sync.
            if let Some(ref mut fabric) = l2 {
                let cluster_id = cfg.cluster_id;
                let now_epoch = clock.now_sec(t_sec);
                let rx_n = fabric.poll_recv(|frame| {
                    if frame.cluster_id != cluster_id {
                        return;
                    }
                    match frame.msg_type {
                        MSG_REPLAY_ADD => {
                            if let Some((nonce, exp)) = decode_replay_add(frame.payload)
                                && replay.record_if_fresh(nonce, exp, now_epoch)
                            {
                                l2_replays_synced = l2_replays_synced.saturating_add(1);
                            }
                        }
                        MSG_HONEYPOT_HIT => {
                            if let Some((ip, seen_at)) = decode_honeypot_hit(frame.payload) {
                                kprintln!("[anubis] L2_HONEYPOT ip={} at={}", ip, seen_at);
                            }
                        }
                        MSG_CLOCK_SYNC => {
                            if let Some(ep) = decode_clock_sync(frame.payload) {
                                clock.sync(ep, t_sec);
                            }
                        }
                        _ => {}
                    }
                });
                if rx_n > 0 {
                    did_work = true;
                }
            }

            // 3. Process SPOE + HTTP TCP sockets.
            for c in &mut conns {
                let sock = sockets.get_mut::<tcp::Socket>(c.handle);

                if !sock.is_open() {
                    c.reset();
                    let _ = sock.listen(c.port);
                    continue;
                }

                // Drain pending TX bytes.
                if c.tx_off < c.tx_buf.len()
                    && sock.can_send()
                    && let Ok(sent) = sock.send_slice(&c.tx_buf[c.tx_off..])
                {
                    if sent > 0 {
                        did_work = true;
                    }
                    c.tx_off += sent;
                    if c.tx_off >= c.tx_buf.len() {
                        c.tx_buf.clear();
                        c.tx_off = 0;
                    }
                }

                // Read incoming RX bytes.
                while sock.can_recv() && c.rx_buf.len() < MAX_RX_STAGING && !c.closing {
                    match sock.recv_slice(&mut tmp_rx) {
                        Ok(0) => break,
                        Ok(n) => {
                            did_work = true;
                            c.rx_buf.extend_from_slice(&tmp_rx[..n]);
                        }
                        Err(_) => break,
                    }
                }

                if !c.rx_buf.is_empty() && !c.closing {
                    match c.kind {
                        ConnKind::Spoe => {
                            let mut consumed_total = 0usize;
                            while consumed_total < c.rx_buf.len() {
                                match parse_frame(&c.rx_buf[consumed_total..]) {
                                    FrameParseStatus::Complete { frame, consumed } => {
                                        did_work = true;
                                        consumed_total += consumed;
                                        match frame {
                                            SpoeFrame::HaproxyHello {
                                                max_frame_size,
                                                healthcheck,
                                            } => {
                                                encode_agent_hello(
                                                    max_frame_size.min(MAX_FRAME_SIZE),
                                                    &mut c.tx_buf,
                                                );
                                                if healthcheck {
                                                    c.closing = true;
                                                    break;
                                                }
                                            }
                                            SpoeFrame::HaproxyDisconnect { .. } => {
                                                encode_agent_disconnect(0, "normal", &mut c.tx_buf);
                                                c.closing = true;
                                                break;
                                            }
                                            SpoeFrame::Notify {
                                                stream_id,
                                                frame_id,
                                                messages,
                                            } => {
                                                let now_epoch = clock.now_sec(t_sec);
                                                let (peer_now, _dec) = handle_spoe_notify(
                                                    stream_id,
                                                    frame_id,
                                                    &messages,
                                                    &keys,
                                                    &dynamic,
                                                    now_epoch,
                                                    &mut metrics,
                                                    &mut c.tx_buf,
                                                );
                                                if let Some(pn) = peer_now {
                                                    clock.sync(pn, t_sec);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    FrameParseStatus::Incomplete => break,
                                    FrameParseStatus::Error(msg) => {
                                        encode_agent_disconnect(1, msg, &mut c.tx_buf);
                                        c.closing = true;
                                        consumed_total = c.rx_buf.len();
                                        break;
                                    }
                                }
                            }
                            if consumed_total > 0 {
                                c.rx_buf.drain(..consumed_total);
                            }
                        }
                        ConnKind::Http => match parse_http_request(&c.rx_buf) {
                            HttpParseStatus::Complete(req) => {
                                did_work = true;
                                let peer_ip = match sock.remote_endpoint().map(|ep| ep.addr) {
                                    Some(IpAddress::Ipv6(v6)) => IpAddr::V6(v6.octets()),
                                    _ => IpAddr::V6(cfg.ipv6),
                                };
                                let (heap_used_bytes, heap_free_bytes) =
                                    chaos::heap::stats().unwrap_or((0, 0));
                                let (l2_attached, l2_tx_frames, l2_rx_frames) = match l2.as_ref() {
                                    Some(f) => (true, f.tx_frames(), f.rx_frames()),
                                    None => (false, 0, 0),
                                };
                                let now_epoch = clock.now_sec(t_sec);
                                let info = RuntimeInfo {
                                    version: Self::VERSION,
                                    uptime_sec: t_sec,
                                    epoch_sec: now_epoch,
                                    pmem_gen,
                                    pmem_deny_cidrs: dynamic.deny_v4.len() + dynamic.deny_v6.len(),
                                    base_difficulty: dynamic.effective_difficulty(),
                                    l2_attached,
                                    l2_tx_frames,
                                    l2_rx_frames,
                                    l2_replays_synced,
                                    replay_active: replay.active_estimate(),
                                    replay_capacity: replay.capacity(),
                                    heap_used_bytes,
                                    heap_free_bytes,
                                };
                                let mut nonce_rng = [0u8; 16];
                                chaos::rng::fill_bytes(&mut nonce_rng);

                                let side_effect = handle_http_request(
                                    &req,
                                    peer_ip,
                                    &keys,
                                    &dynamic,
                                    &mut replay,
                                    &mut metrics,
                                    &info,
                                    nonce_rng,
                                    cfg.challenge_ttl_sec,
                                    cfg.cookie_ttl_sec,
                                    &mut c.tx_buf,
                                );

                                match side_effect {
                                    HttpSideEffect::None => {}
                                    HttpSideEffect::BroadcastReplay { nonce, expires_at } => {
                                        if let Some(ref mut fabric) = l2 {
                                            let pkt = encode_replay_add(nonce, expires_at);
                                            let _ = fabric.broadcast(
                                                cfg.cluster_id,
                                                MSG_REPLAY_ADD,
                                                &pkt,
                                            );
                                        }
                                    }
                                    HttpSideEffect::BroadcastHoneypot { ip, seen_at } => {
                                        kprintln!("[anubis] HONEYPOT ip={} at={}", ip, seen_at);
                                        if let Some(ref mut fabric) = l2 {
                                            let pkt = encode_honeypot_hit(ip, seen_at);
                                            let _ = fabric.broadcast(
                                                cfg.cluster_id,
                                                MSG_HONEYPOT_HIT,
                                                &pkt,
                                            );
                                        }
                                    }
                                }

                                let consumed = req.consumed;
                                c.rx_buf.drain(..consumed);
                                c.closing = true;
                            }
                            HttpParseStatus::Incomplete => {}
                            HttpParseStatus::BadRequest => {
                                c.tx_buf.extend_from_slice(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                c.rx_buf.clear();
                                c.closing = true;
                            }
                        },
                    }
                }

                // Flush immediately.
                if c.tx_off < c.tx_buf.len()
                    && sock.can_send()
                    && let Ok(sent) = sock.send_slice(&c.tx_buf[c.tx_off..])
                {
                    if sent > 0 {
                        did_work = true;
                    }
                    c.tx_off += sent;
                    if c.tx_off >= c.tx_buf.len() {
                        c.tx_buf.clear();
                        c.tx_off = 0;
                    }
                }

                if (c.closing || sock.state() == TcpState::CloseWait) && c.tx_off >= c.tx_buf.len()
                {
                    did_work = true;
                    sock.close();
                }
            }

            // 4. Console status on COM1 keystroke.
            if chaos::serial::poll_console() {
                did_work = true;
                kprintln!(
                    "[anubis] STATUS up={}s spoe(allow={} chal={} deny={} cookie={}) pow(issued={} ok={} replay={}) pmem_gen={} l2_sync={}",
                    t_sec,
                    metrics.spoe_allow_total,
                    metrics.spoe_challenge_total,
                    metrics.spoe_deny_total,
                    metrics.spoe_cookie_pass_total,
                    metrics.challenges_issued_total,
                    metrics.challenges_verified_total,
                    metrics.replays_blocked_total,
                    pmem_gen,
                    l2_replays_synced,
                );
            }

            // 5. MSI-X RX IRQ armed low-power idle (drops idle vCPU to < 1%).
            if did_work {
                last_activity_ms = t_ms;
                core::hint::spin_loop();
            } else if t_ms.saturating_sub(last_activity_ms) >= 2 {
                let irq_armed =
                    net.rx_irq_capable() && l2.as_ref().is_none_or(|f| f.rx_irq_capable());
                if irq_armed {
                    net.set_rx_irq(true);
                    if let Some(ref mut fabric) = l2 {
                        fabric.set_rx_irq(true);
                    }
                }
                if !net.has_rx_ready() && !l2.as_ref().is_some_and(|f| f.has_rx_ready()) {
                    let fallback_us = if irq_armed { 250_000 } else { 1_000 };
                    let wait_us = match net.poll_delay_us(&sockets) {
                        Some(0) => 0,
                        Some(d) => d.clamp(100, fallback_us),
                        None => fallback_us,
                    };
                    if wait_us > 0 {
                        let _ = chaos::idle_us(wait_us);
                    }
                }
                if irq_armed {
                    net.set_rx_irq(false);
                    if let Some(ref mut fabric) = l2 {
                        fabric.set_rx_irq(false);
                    }
                }
            } else {
                core::hint::spin_loop();
            }
        }
    }
}

fn resolve_cmdline(ctx: &BootContext) -> &'static str {
    #[cfg(feature = "pvh")]
    if let Some(cmd) = ctx.cmdline
        && !cmd.is_empty()
    {
        return cmd;
    }
    let _ = ctx;
    option_env!("CHAOS_ANUBIS_CMDLINE").unwrap_or("")
}

/// Read UTC wall clock from x86_64 MC146818 CMOS RTC (`0x70`/`0x71`) at boot.
fn read_cmos_rtc_epoch() -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mut spins = 0u32;
        while (cmos_read(0x0A) & 0x80) != 0 && spins < 100_000 {
            spins += 1;
            core::hint::spin_loop();
        }
        let mut sec = cmos_read(0x00);
        let mut min = cmos_read(0x02);
        let mut hour = cmos_read(0x04);
        let mut day = cmos_read(0x07);
        let mut mon = cmos_read(0x08);
        let mut year = cmos_read(0x09);
        let reg_b = cmos_read(0x0B);

        if (reg_b & 0x04) == 0 {
            sec = bcd_to_bin(sec);
            min = bcd_to_bin(min);
            hour = bcd_to_bin(hour & 0x7F) | (hour & 0x80);
            day = bcd_to_bin(day);
            mon = bcd_to_bin(mon);
            year = bcd_to_bin(year);
        }
        if (reg_b & 0x02) == 0 && (hour & 0x80) != 0 {
            hour = ((hour & 0x7F) + 12) % 24;
        }
        let full_year = 2000u64 + year as u64;
        if !(2024..=2099).contains(&full_year)
            || !(1..=12).contains(&mon)
            || !(1..=31).contains(&day)
        {
            return None;
        }
        let days = days_from_civil(full_year as i64, mon as i64, day as i64);
        if days < 0 {
            return None;
        }
        Some((days as u64) * 86_400 + (hour as u64) * 3_600 + (min as u64) * 60 + (sec as u64))
    }
    #[cfg(not(target_arch = "x86_64"))]
    None
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn cmos_read(reg: u8) -> u8 {
    let val: u8;
    unsafe {
        asm!("out 0x70, al", in("al") reg, options(nomem, nostack));
        asm!("in al, 0x71", out("al") val, options(nomem, nostack));
    }
    val
}

#[inline]
fn bcd_to_bin(v: u8) -> u8 {
    (v & 0x0F) + ((v >> 4) * 10)
}

/// Howard Hinnant civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

chaos::entry!(ChaosAnubisModule);
