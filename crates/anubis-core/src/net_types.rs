//! Pure `#![no_std]` IPv4 / IPv6 and CIDR types with fast bitmask matching.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpAddr {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let s = s
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(s);
        if let Some(v4) = parse_ipv4(s) {
            return Some(Self::V4(v4));
        }
        if let Some(v6) = parse_ipv6(s) {
            // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) to canonical IPv4 so CIDR tables match both.
            if v6[..10] == [0u8; 10] && v6[10] == 0xff && v6[11] == 0xff {
                return Some(Self::V4([v6[12], v6[13], v6[14], v6[15]]));
            }
            return Some(Self::V6(v6));
        }
        None
    }

    /// Binding bytes for session/challenge affinity:
    /// full /32 for IPv4, /64 prefix for IPv6 (tolerates RFC 4941 privacy address rotation).
    pub fn binding_bytes(&self) -> (&[u8], u8) {
        match self {
            Self::V4(b) => (b.as_slice(), 4),
            Self::V6(b) => (&b[..8], 6),
        }
    }

    pub fn to_wire_bytes(&self) -> (u8, [u8; 16]) {
        match self {
            Self::V4(b) => {
                let mut out = [0u8; 16];
                out[..4].copy_from_slice(b);
                (4, out)
            }
            Self::V6(b) => (6, *b),
        }
    }

    pub fn from_wire_bytes(family: u8, bytes: [u8; 16]) -> Option<Self> {
        match family {
            4 => Some(Self::V4([bytes[0], bytes[1], bytes[2], bytes[3]])),
            6 => Some(Self::V6(bytes)),
            _ => None,
        }
    }
}

impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(b) => write!(f, "{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
            Self::V6(b) => {
                for i in 0..8 {
                    if i > 0 {
                        f.write_str(":")?;
                    }
                    let w = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
                    write!(f, "{w:x}")?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr4 {
    pub net: u32,
    pub mask: u32,
    pub prefix: u8,
}

impl Cidr4 {
    pub const fn new(octets: [u8; 4], prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else if prefix >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix)
        };
        let net = u32::from_be_bytes(octets) & mask;
        Self { net, mask, prefix }
    }

    #[inline]
    pub const fn contains(&self, ip: [u8; 4]) -> bool {
        (u32::from_be_bytes(ip) & self.mask) == self.net
    }

    pub fn octets(&self) -> [u8; 4] {
        self.net.to_be_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr6 {
    pub net: u128,
    pub mask: u128,
    pub prefix: u8,
}

impl Cidr6 {
    pub const fn new(octets: [u8; 16], prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else if prefix >= 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - prefix)
        };
        let net = u128::from_be_bytes(octets) & mask;
        Self { net, mask, prefix }
    }

    #[inline]
    pub const fn contains(&self, ip: [u8; 16]) -> bool {
        (u128::from_be_bytes(ip) & self.mask) == self.net
    }

    pub fn octets(&self) -> [u8; 16] {
        self.net.to_be_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4(Cidr4),
    V6(Cidr6),
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        match IpAddr::parse(addr_str)? {
            IpAddr::V4(b) => {
                let p = match prefix_opt {
                    Some(ps) => ps.parse::<u8>().ok()?,
                    None => 32,
                };
                if p > 32 {
                    return None;
                }
                Some(Self::V4(Cidr4::new(b, p)))
            }
            IpAddr::V6(b) => {
                let p = match prefix_opt {
                    Some(ps) => ps.parse::<u8>().ok()?,
                    None => 128,
                };
                if p > 128 {
                    return None;
                }
                Some(Self::V6(Cidr6::new(b, p)))
            }
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(c), IpAddr::V4(a)) => c.contains(a),
            (Self::V6(c), IpAddr::V6(a)) => c.contains(a),
            _ => false,
        }
    }
}

pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut idx = 0usize;
    for part in s.split('.') {
        if idx >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        let val = part.parse::<u8>().ok()?;
        out[idx] = val;
        idx += 1;
    }
    if idx == 4 { Some(out) } else { None }
}

pub fn parse_ipv6(s: &str) -> Option<[u8; 16]> {
    if !s.contains(':') {
        return None;
    }
    let (head_str, tail_str) = match s.split_once("::") {
        Some((h, t)) => {
            if t.contains("::") {
                return None;
            }
            (h, Some(t))
        }
        None => (s, None),
    };

    let mut head = [0u16; 8];
    let mut head_len = 0usize;
    if !head_str.is_empty() {
        for part in head_str.split(':') {
            if head_len >= 8 {
                return None;
            }
            if part.contains('.') {
                let v4 = parse_ipv4(part)?;
                if head_len + 2 > 8 {
                    return None;
                }
                head[head_len] = u16::from_be_bytes([v4[0], v4[1]]);
                head[head_len + 1] = u16::from_be_bytes([v4[2], v4[3]]);
                head_len += 2;
            } else {
                if part.is_empty() || part.len() > 4 {
                    return None;
                }
                head[head_len] = u16::from_str_radix(part, 16).ok()?;
                head_len += 1;
            }
        }
    }

    let mut tail = [0u16; 8];
    let mut tail_len = 0usize;
    if let Some(ts) = tail_str
        && !ts.is_empty()
    {
        for part in ts.split(':') {
            if tail_len >= 8 {
                return None;
            }
            if part.contains('.') {
                let v4 = parse_ipv4(part)?;
                if tail_len + 2 > 8 {
                    return None;
                }
                tail[tail_len] = u16::from_be_bytes([v4[0], v4[1]]);
                tail[tail_len + 1] = u16::from_be_bytes([v4[2], v4[3]]);
                tail_len += 2;
            } else {
                if part.is_empty() || part.len() > 4 {
                    return None;
                }
                tail[tail_len] = u16::from_str_radix(part, 16).ok()?;
                tail_len += 1;
            }
        }
    }

    let words = if tail_str.is_some() {
        if head_len + tail_len > 7 {
            return None;
        }
        let mut w = [0u16; 8];
        w[..head_len].copy_from_slice(&head[..head_len]);
        let start = 8 - tail_len;
        w[start..].copy_from_slice(&tail[..tail_len]);
        w
    } else {
        if head_len != 8 {
            return None;
        }
        head
    };

    let mut out = [0u8; 16];
    for (i, w) in words.iter().enumerate() {
        let be = w.to_be_bytes();
        out[i * 2] = be[0];
        out[i * 2 + 1] = be[1];
    }
    Some(out)
}
