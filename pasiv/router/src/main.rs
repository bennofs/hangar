//! One isolated tap, one preassigned IPv4 address and one SLAAC prefix.
//! No lease database, relays, DNS listener or off-link replies.
use anyhow::{Context, Result, ensure};
use rustix::event::{PollFd, PollFlags, poll};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket};
use std::os::unix::net::UnixDatagram;
use std::{
    env,
    time::{Duration, Instant},
};

const COOKIE: [u8; 4] = [99, 130, 83, 99];
const LEASE: u32 = 120;

// RFC 2131/2132. Only direct Ethernet BOOTREQUESTs with DHCP options.
fn dhcp(packet: &[u8], guest: Ipv4Addr, gateway: Ipv4Addr, bits: u8) -> Option<Vec<u8>> {
    if packet.get(236..240)? != COOKIE || packet[..3] != [1, 1, 6] || packet[24..28] != [0; 4] {
        return None;
    }
    let mut options = &packet[240..];
    let mut kind = None;
    let mut requested = &packet[12..16]; // ciaddr on renewal
    let mut client = None;
    loop {
        let (&code, tail) = options.split_first()?;
        options = tail;
        match code {
            0 => continue,
            255 => break,
            _ => {}
        }
        let (&len, tail) = options.split_first()?;
        let (value, rest) = tail.split_at_checked(len as usize)?;
        options = rest;
        match code {
            53 if len == 1 => kind = Some(value[0]),
            50 if len == 4 => requested = value,
            54 if value != gateway.octets() => return None,
            61 if len > 0 => client = Some(value),
            61 => return None,
            50 | 53 => return None,
            _ => {}
        }
    }
    let reply = match kind? {
        1 => 2,                                // DISCOVER -> OFFER
        3 if requested == guest.octets() => 5, // REQUEST -> ACK
        3 => 6,                                // NAK a stale lease after an address change.
        _ => return None,
    };
    let mut out = vec![0; 236];
    out[..3].copy_from_slice(&[2, 1, 6]);
    out[4..8].copy_from_slice(&packet[4..8]); // transaction ID
    out[10..12].copy_from_slice(&packet[10..12]);
    out[28..34].copy_from_slice(&packet[28..34]); // Ethernet address
    out.extend(COOKIE);
    out.extend([53, 1, reply, 54, 4]);
    out.extend(gateway.octets());
    if let Some(id) = client {
        out.extend([61, id.len() as u8]);
        out.extend(id);
    }
    if reply != 6 {
        out[16..20].copy_from_slice(&guest.octets());
        out.extend([51, 4]);
        out.extend(LEASE.to_be_bytes());
        out.extend([1, 4]);
        out.extend((u32::MAX << (32 - bits)).to_be_bytes());
        out.extend([3, 4]);
        out.extend(gateway.octets());
        out.extend([6, 4, 1, 1, 1, 1]);
    }
    out.push(255);
    out.resize(out.len().max(300), 0);
    Some(out)
}

// Linux supplies the ICMPv6 checksum and selects tap0's link-local source.
fn advertisement(subnet: Ipv6Addr) -> Vec<u8> {
    let mut ra = vec![134, 0, 0, 0, 64, 0, 0, 30];
    ra.extend([0; 8]); // unspecified reachability and retransmit timers
    ra.extend([3, 4, 64, 0xc0]); // prefix information, on-link and autonomous
    ra.extend(3600u32.to_be_bytes());
    ra.extend(1800u32.to_be_bytes());
    ra.extend([0; 4]);
    ra.extend(subnet.octets());
    ra.extend([25, 3, 0, 0]); // recursive DNS server (RFC 8106)
    ra.extend(60u32.to_be_bytes());
    ra.extend(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
    ra
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let guest = args.next().context("guest IPv4 address")?.parse()?;
    let gateway = args.next().context("gateway IPv4 address")?.parse()?;
    let bits: u8 = args.next().context("IPv4 prefix length")?.parse()?;
    let subnet = args.next().context("IPv6 subnet")?.parse()?;
    ensure!((1..=30).contains(&bits), "invalid DHCP mask");
    let v4 = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    v4.bind_device(Some(b"tap0"))?;
    v4.set_broadcast(true)?;
    v4.bind(&std::net::SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67).into())?;
    let v4 = UdpSocket::from(v4);

    let index = rustix::net::netdevice::name_to_index(&v4, "tap0")?;
    let v6 = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
    v6.bind_device(Some(b"tap0"))?;
    v6.set_multicast_hops_v6(255)?;
    v6.set_unicast_hops_v6(255)?;
    v6.set_multicast_if_v6(index)?;
    let v6 = UdpSocket::from(v6);
    let all_nodes = SocketAddrV6::new("ff02::1".parse()?, 0, 0, index);
    let ra = advertisement(subnet);
    let mut fds = [
        PollFd::new(&v4, PollFlags::IN),
        PollFd::new(&v6, PollFlags::IN),
    ];
    let mut buf = [0; 2048];
    let mut next = Instant::now();
    let mut earliest = next;
    let mut unicast_after = next;
    let mut pending = None;
    if let Some(path) = env::var_os("NOTIFY_SOCKET") {
        UnixDatagram::unbound()?.send_to(b"READY=1", path)?;
    }
    loop {
        let deadline = if pending.is_some() {
            next.min(unicast_after)
        } else {
            next
        };
        let timeout = deadline.saturating_duration_since(Instant::now());
        match poll(&mut fds, Some(&timeout.try_into()?)) {
            Err(rustix::io::Errno::INTR) => continue,
            result => result?,
        };
        if !fds[0].revents().is_empty() {
            let (n, src) = v4.recv_from(&mut buf)?;
            if src.port() == 68
                && n < buf.len()
                && let Some(reply) = dhcp(&buf[..n], guest, gateway, bits)
            {
                // Renewals already have an address. Initial replies and
                // negative acknowledgments use the isolated link broadcast.
                let dest = if buf[12..16] == guest.octets() && reply[16..20] == guest.octets() {
                    guest
                } else {
                    Ipv4Addr::BROADCAST
                };
                let _ = v4.send_to(&reply, (dest, 68));
            }
        }
        if !fds[1].revents().is_empty() {
            let (n, src) = v6.recv_from(&mut buf)?;
            if n >= 8
                && buf[..2] == [133, 0]
                && let std::net::IpAddr::V6(ip) = src.ip()
            {
                if ip.is_unicast_link_local() {
                    // The initial multicast can precede guest link-up. Coalesce
                    // requests from the single guest without delaying multicast.
                    pending = Some(SocketAddrV6::new(ip, 0, 0, index));
                } else if ip.is_unspecified() {
                    // Multicast advertisements must be at least 3s apart.
                    next = next.min(earliest.max(Instant::now() + Duration::from_millis(100)));
                }
            }
        }
        if Instant::now() >= unicast_after
            && let Some(dest) = pending.take()
        {
            unicast_after = Instant::now() + Duration::from_millis(100);
            if v6.send_to(&ra, dest).is_err() {
                next = next.min(earliest);
            }
        }
        if Instant::now() >= next {
            // The tap may still be waiting for carrier during boot.
            let delay = if v6.send_to(&ra, all_nodes).is_ok() {
                earliest = Instant::now() + Duration::from_secs(3);
                10
            } else {
                1
            };
            next = Instant::now() + Duration::from_secs(delay);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GUEST: Ipv4Addr = Ipv4Addr::new(10, 192, 0, 6);
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 192, 0, 1);

    #[test]
    fn custom_mask_and_router_prefix() {
        let req = request(&[53, 1, 1, 255]);
        let offer = dhcp(&req, GUEST, GATEWAY, 27).unwrap();
        assert!(offer.windows(6).any(|w| w == [1, 4, 255, 255, 255, 224]));
        let net = "fd00:ac::".parse::<Ipv6Addr>().unwrap();
        assert_eq!(advertisement(net)[32..48], net.octets());
    }
    fn request(options: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 236];
        packet[..3].copy_from_slice(&[1, 1, 6]);
        packet.extend(COOKIE);
        packet.extend(options);
        packet
    }

    #[test]
    fn renewal_keeps_address_and_shared_gateway() {
        let mut req = request(&[53, 1, 3, 255]);
        req[12..16].copy_from_slice(&GUEST.octets());
        let ack = dhcp(&req, GUEST, GATEWAY, 10).unwrap();
        assert_eq!(ack[242], 5);
        assert_eq!(ack[16..20], GUEST.octets());
        assert!(ack.windows(6).any(|w| w == [51, 4, 0, 0, 0, 120]));
        assert!(ack.windows(6).any(|w| w == [1, 4, 255, 192, 0, 0]));
        assert!(ack.windows(6).any(|w| w == [3, 4, 10, 192, 0, 1]));
    }

    #[test]
    fn stale_lease_gets_nak_but_other_servers_and_truncated_requests_are_ignored() {
        let req = request(&[53, 1, 3, 50, 4, 10, 192, 0, 10, 255]);
        assert_eq!(dhcp(&req, GUEST, GATEWAY, 10).unwrap()[242], 6);
        for n in 0..req.len() {
            assert!(dhcp(&req[..n], GUEST, GATEWAY, 10).is_none());
        }
        let other = request(&[53, 1, 3, 54, 4, 10, 192, 0, 9, 255]);
        assert!(dhcp(&other, GUEST, GATEWAY, 10).is_none());
    }

    #[test]
    fn zero_length_client_id_is_rejected() {
        let req = request(&[53, 1, 1, 61, 0, 255]);
        assert!(dhcp(&req, GUEST, GATEWAY, 10).is_none());
    }
}
