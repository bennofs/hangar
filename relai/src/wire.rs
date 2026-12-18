//! Strict IP framing. No reassembly, source routes, or extension headers.
//! A flow key always lists the client first, including on inbound connections.
use crate::policy::{Config, Policy, Shared};
use std::net::*;
pub const MAC: [u8; 6] = [2, 2, 2, 2, 2, 3];
pub const LINK: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct Key(pub SocketAddr, pub SocketAddr, pub u8);
impl Key {
    pub fn reverse(self) -> Self {
        Self(self.1, self.0, self.2)
    }
}
pub fn word(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn put(b: &mut [u8], x: u16) {
    b[..2].copy_from_slice(&x.to_be_bytes())
}
fn sum(b: &[u8]) -> u32 {
    b.chunks(2)
        .map(|p| ((p[0] as u32) << 8) + p.get(1).copied().unwrap_or(0) as u32)
        .sum()
}
fn fold(mut s: u32) -> u16 {
    while s > 65535 {
        s = (s >> 16) + (s & 65535)
    }
    !(s as u16)
}
fn checksum(src: IpAddr, dst: IpAddr, p: u8, b: &[u8]) -> u16 {
    let extra = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(d)) => sum(&a.octets()) + sum(&d.octets()),
        (IpAddr::V6(a), IpAddr::V6(d)) => sum(&a.octets()) + sum(&d.octets()),
        _ => unreachable!(),
    };
    fold(
        sum(b)
            + if p == 1 {
                0
            } else {
                extra + p as u32 + b.len() as u32
            },
    )
}
pub struct Packet<'a> {
    pub key: Key,
    pub raw: &'a [u8],
    pub body: &'a [u8],
}
pub fn parse(b: &[u8]) -> Option<Packet<'_>> {
    let (src, dst, p, n, len) = match b.first()? >> 4 {
        4 if b.len() >= 20
            && b[0] == 69
            && word(&b[6..]) & 0xbfff == 0
            && b[8] != 0
            && fold(sum(&b[..20])) == 0 =>
        {
            (
                IpAddr::from(<[u8; 4]>::try_from(&b[12..16]).ok()?),
                IpAddr::from(<[u8; 4]>::try_from(&b[16..20]).ok()?),
                b[9],
                20,
                word(&b[2..]) as usize,
            )
        }
        6 if b.len() >= 40 && b[7] != 0 => (
            IpAddr::from(<[u8; 16]>::try_from(&b[8..24]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&b[24..40]).ok()?),
            b[6],
            40,
            40 + word(&b[4..]) as usize,
        ),
        _ => return None,
    };
    let raw = b.get(..len)?;
    let body = raw.get(n..)?;
    if body.len() < 8
        || !(p == 17 && src.is_ipv4() && word(&body[6..]) == 0) && checksum(src, dst, p, body) != 0
    {
        return None;
    }
    let (s, d) = match p {
        6 if body.len() >= 20 && (5..=body.len() / 4).contains(&((body[12] >> 4) as usize)) => {
            (word(body), word(&body[2..]))
        }
        17 if word(&body[4..]) as usize == body.len() => (word(body), word(&body[2..])),
        1 if src.is_ipv4() => (word(&body[4..]), word(&body[4..])),
        58 if src.is_ipv6() => (word(&body[4..]), word(&body[4..])),
        _ => return None,
    };
    Some(Packet {
        key: Key((src, s).into(), (dst, d).into(), p),
        raw,
        body,
    })
}
pub fn ip(src: IpAddr, dst: IpAddr, p: u8, mut body: Vec<u8>) -> Vec<u8> {
    let n = body.len() as u16;
    let mut h = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(d)) => {
            let mut h = vec![69, 0, 0, 0, 0, 0, 64, 0, 64, p, 0, 0];
            put(&mut h[2..], n + 20);
            h.extend(a.octets());
            h.extend(d.octets());
            let cs = fold(sum(&h));
            put(&mut h[10..], cs);
            h
        }
        (IpAddr::V6(a), IpAddr::V6(d)) => {
            let mut h = vec![96, 0, 0, 0, 0, 0, p, 255];
            put(&mut h[4..], n);
            h.extend(a.octets());
            h.extend(d.octets());
            h
        }
        _ => unreachable!(),
    };
    let off = match p {
        17 => 6,
        6 => 16,
        _ => 2,
    };
    put(&mut body[off..], 0);
    let cs = checksum(src, dst, p, &body);
    put(
        &mut body[off..],
        if p == 17 && cs == 0 { 65535 } else { cs },
    );
    h.extend(body);
    h
}
pub fn udp(k: Key, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 8];
    put(&mut b, k.0.port());
    put(&mut b[2..], k.1.port());
    put(&mut b[4..], (data.len() + 8) as u16);
    b.extend(data);
    ip(k.0.ip(), k.1.ip(), 17, b)
}
pub fn ethernet(mac: [u8; 6], packet: &[u8]) -> Vec<u8> {
    let mut b = mac.to_vec();
    b.extend(MAC);
    b.extend(if packet[0] >> 4 == 4 {
        [8, 0]
    } else {
        [134, 221]
    });
    b.extend(packet);
    b
}
pub fn arp(c: &Config, b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 42
        || b[14..22] != [0, 1, 8, 0, 6, 4, 0, 1]
        || b[22..28] != b[6..12]
        || b[38..42] != c.gw().octets()
        || b[28..32] != c.v4().octets()
    {
        return None;
    }
    let mut v = b[6..12].to_vec();
    v.extend(MAC);
    v.extend(&b[12..21]);
    v.push(2);
    v.extend(MAC);
    v.extend(c.gw().octets());
    v.extend(&b[22..32]);
    Some(v)
}
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub fn advertisement(prefix: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let gw = Ipv6Addr::from_bits(prefix.to_bits() + 1);
    let mut r = vec![134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    r.extend(MAC);
    r.extend([3, 4, 64, 192, 0, 1, 81, 128, 0, 0, 14, 16, 0, 0, 0, 0]);
    r.extend(prefix.octets());
    r.extend([25, 3, 0, 0, 0, 0, 7, 8]);
    r.extend(gw.octets());
    ip(LINK.into(), dst.into(), 58, r)
}
pub fn ndp(c: &Config, p: &Packet) -> Option<Vec<u8>> {
    let prefix = c.prefix()?;
    let gw = Ipv6Addr::from_bits(prefix.to_bits() + 1);
    let IpAddr::V6(a) = p.key.0.ip() else {
        return None;
    };
    if p.raw[7] != 255
        || p.body[1] != 0
        || !(a.is_unicast_link_local() || a.is_unspecified() || c.client(a.into()))
    {
        return None;
    }
    let dst = if a.is_unspecified() { ALL_NODES } else { a };
    match p.body[0] {
        133 => Some(advertisement(prefix, dst)),
        135 => {
            let target = Ipv6Addr::from(<[u8; 16]>::try_from(p.body.get(8..24)?).ok()?);
            if target != gw && target != LINK {
                return None;
            }
            let mut r = vec![
                136,
                0,
                0,
                0,
                if a.is_unspecified() { 160 } else { 224 },
                0,
                0,
                0,
            ];
            r.extend(target.octets());
            r.extend([2, 1]);
            r.extend(MAC);
            Some(ip(target.into(), dst.into(), 58, r))
        }
        _ => None,
    }
}
pub fn dhcp(c: &Config, p: &Packet, mac: [u8; 6]) -> Option<Vec<u8>> {
    let b = p.body.get(8..)?;
    if b.len() < 240 || b[..3] != [1, 1, 6] || b[28..34] != mac || b[236..240] != [99, 130, 83, 99]
    {
        return None;
    }
    let mut i = 240;
    let mut kind = 0;
    while i < b.len() {
        let t = b[i];
        i += 1;
        if t == 255 {
            break;
        }
        if t == 0 {
            continue;
        }
        let len = *b.get(i)? as usize;
        i += 1;
        let v = b.get(i..i + len)?;
        i += len;
        match t {
            53 if len == 1 => kind = v[0],
            54 if v != c.gw().octets() => return None,
            _ => (),
        }
    }
    let mut v = vec![0; 240];
    v[..3].copy_from_slice(&[2, 1, 6]);
    v[4..12].copy_from_slice(&b[4..12]);
    v[16..20].copy_from_slice(&c.v4().octets());
    v[20..24].copy_from_slice(&c.gw().octets());
    v[28..34].copy_from_slice(&mac);
    v[236..].copy_from_slice(&[99, 130, 83, 99]);
    v.extend([
        53,
        1,
        match kind {
            1 => 2,
            3 => 5,
            _ => return None,
        },
        1,
        4,
    ]);
    v.extend(c.netmask().to_be_bytes());
    v.extend([51, 4, 255, 255, 255, 255]);
    for t in [54, 3, 6] {
        v.extend([t, 4]);
        v.extend(c.gw().octets())
    }
    v.push(255);
    v.resize(300, 0);
    Some(udp(
        Key((c.gw(), 67).into(), (Ipv4Addr::BROADCAST, 68).into(), 17),
        &v,
    ))
}
pub fn dns(shared: &Shared, b: &[u8], tcp: bool) -> Option<Vec<u8>> {
    answer_dns(shared, b, tcp, false)
}
/// Inbound DNS is limited to the gateway name and never runs a host lookup.
pub fn internal_dns(shared: &Shared, b: &[u8]) -> Option<Vec<u8>> {
    answer_dns(shared, b, false, true)
}
fn answer_dns(shared: &Shared, b: &[u8], tcp: bool, internal_only: bool) -> Option<Vec<u8>> {
    if b.len() < 17 || b[2] & 0xf8 != 0 || word(&b[4..]) != 1 || b[6..10] != [0; 4] {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let n = *b.get(i)? as usize;
        i += 1;
        if n == 0 {
            break;
        }
        if n > 63 || i + n > 266 {
            return None;
        }
        let label = std::str::from_utf8(b.get(i..i + n)?).ok()?;
        if label.contains('.') {
            return None;
        }
        labels.push(label);
        i += n;
    }
    let q = word(b.get(i..i + 2)?);
    if b.get(i + 2..i + 4)? != [0, 1] {
        return None;
    }
    let mut r = b[..i + 4].to_vec();
    r[2] = 128 | (b[2] & 1);
    r[3] = 128;
    r[10..12].fill(0);
    let kind = simple_dns::TYPE::from(q);
    let limit = if tcp { u16::MAX as usize } else { 512 };
    let name = labels.join(".").to_ascii_lowercase();
    if internal_only && name != "relai.internal" {
        return None;
    }
    match Policy::resolve(shared, &name, kind) {
        Err(code) => r[3] |= code as u8,
        Ok(answers) => {
            let mut count = 0u16;
            for answer in answers {
                let bytes = match answer.ip {
                    IpAddr::V4(v) => v.octets().to_vec(),
                    IpAddr::V6(v) => v.octets().to_vec(),
                };
                if r.len() + 12 + bytes.len() > limit {
                    r[2] |= 2;
                    break;
                }
                r.extend([192, 12, 0, q as u8, 0, 1]);
                r.extend(answer.ttl.to_be_bytes());
                r.extend([0, bytes.len() as u8]);
                r.extend(bytes);
                count += 1;
            }
            put(&mut r[6..], count);
        }
    }
    Some(r)
}

/// Only the first eight transport bytes are guaranteed in an ICMP error.
/// Recover the quoted tuple without treating a truncated quote as a packet.
pub fn related(p: &Packet) -> Option<Key> {
    if !matches!((p.key.2, p.body[0]), (1, 3 | 11 | 12) | (58, 1..=4)) {
        return None;
    }
    let b = &p.body[8..];
    let (a, d, proto, t) = match p.key.2 {
        1 if b.len() >= 28
            && b[0] == 69
            && word(&b[6..]) & 0x1fff == 0
            && fold(sum(&b[..20])) == 0 =>
        {
            (
                IpAddr::from(<[u8; 4]>::try_from(&b[12..16]).ok()?),
                IpAddr::from(<[u8; 4]>::try_from(&b[16..20]).ok()?),
                b[9],
                &b[20..],
            )
        }
        58 if b.len() >= 48 && b[0] >> 4 == 6 => (
            IpAddr::from(<[u8; 16]>::try_from(&b[8..24]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&b[24..40]).ok()?),
            b[6],
            &b[40..],
        ),
        _ => return None,
    };
    let (src, dst) = match proto {
        6 | 17 => (word(t), word(&t[2..])),
        1 | 58 => (word(&t[4..]), word(&t[4..])),
        _ => return None,
    };
    Some(Key((a, src).into(), (d, dst).into(), proto))
}

// Virtio and veth can deliver CHECKSUM_PARTIAL frames to AF_PACKET.
// Complete only the TCP/UDP pseudo-header seed, leaving other packets
// (including malformed checksums) to the normal validation path.
#[cfg(target_os = "linux")]
pub fn complete_partial(frame: &mut [u8]) {
    if frame.len() < 14 + 20 {
        return;
    }
    let (eth, ip) = frame.split_at_mut(14);
    let (start, end, proto, addresses) = match word(&eth[12..]) {
        0x0800 if ip[0] == 0x45 => (20, word(&ip[2..]) as usize, ip[9], sum(&ip[12..20])),
        0x86dd if ip.len() >= 40 => (40, 40 + word(&ip[4..]) as usize, ip[6], sum(&ip[8..40])),
        _ => return,
    };
    let Some(body) = ip.get_mut(start..end) else {
        return;
    };
    let offset = match proto {
        6 if body.len() >= 20 => 16,
        17 if body.len() >= 8 => 6,
        _ => return,
    };
    let seed = !fold(addresses + proto as u32 + body.len() as u32);
    if word(&body[offset..]) == seed {
        let cs = fold(sum(body));
        put(
            &mut body[offset..],
            if proto == 17 && cs == 0 { 65535 } else { cs },
        );
    }
}
