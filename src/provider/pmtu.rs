//! Outer path limits belong to a UDP claim, independently of the inner flow.
use super::{Output, Peer, Providers, Session};
use crate::wire::{Packet, related, udp, word};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const MAX_INNER: usize = 1500;
const LIFETIME: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(super) struct Path {
    learned: Option<(usize, Instant)>,
    // A minimum IPv4 ICMP quote includes only the outer UDP header. Keep
    // a small window so interleaved flows can receive immediate feedback.
    recent: VecDeque<Vec<u8>>,
}

impl Peer {
    fn overhead(self) -> usize {
        let addr = match self {
            Self::Host(a) => a,
            Self::Link(_, k) => k.0,
        };
        if addr.is_ipv4() { 28 } else { 48 }
    }
}

impl Session {
    fn inner_mtu(&self) -> usize {
        let ceiling = match self.peer {
            Peer::Link(..) => MAX_INNER - self.peer.overhead(),
            Peer::Host(_) => MAX_INNER,
        };
        match self.path.learned {
            Some((mtu, at)) if at.elapsed() < LIFETIME => mtu.min(ceiling),
            _ => ceiling,
        }
    }

    fn learn(&mut self, outer: usize) -> bool {
        let inner = outer.saturating_sub(self.peer.overhead());
        if inner < 68 || inner >= self.inner_mtu() {
            return false;
        }
        self.path.learned = Some((inner, Instant::now()));
        true
    }

    pub(super) fn size_error(&self, id: u64, packet: &[u8]) -> Option<Output> {
        let mtu = self.inner_mtu();
        let v6 = packet.first().is_some_and(|v| v >> 4 == 6);
        (packet.len() > mtu || (v6 && mtu < 1280)).then(|| Output::Mtu(id, packet.to_vec(), mtu))
    }

    pub(super) fn remember(&mut self, packet: &[u8]) {
        let mut buf = if self.path.recent.len() == 4 {
            self.path.recent.pop_front().unwrap()
        } else {
            Vec::new()
        };
        buf.clear();
        buf.extend_from_slice(packet);
        self.path.recent.push_back(buf);
    }
}

impl Providers {
    pub fn link_mtu(&mut self, fd: i32, p: &Packet) -> Option<Output> {
        let outer = match (p.key.2, p.body[0], p.body[1]) {
            (1, 3, 4) => word(&p.body[6..]) as usize,
            (58, 2, 0) => u32::from_be_bytes(p.body[4..8].try_into().ok()?) as usize,
            _ => return None,
        };
        let k = related(p)?;
        if k.2 != 17 || p.key.1.ip() != k.0.ip() {
            return None;
        }
        let peer = Peer::Link(fd, k.reverse());
        let (&id, s) = self.sessions.iter_mut().find(|(_, s)| s.peer == peer)?;
        let h = peer.overhead() - 8;
        let quote = &p.body[8..];
        let len = word(&quote[h + 4..]) as usize;
        let total = if h == 20 {
            word(&quote[2..]) as usize
        } else {
            40 + word(&quote[4..]) as usize
        };
        if total != h + len || outer >= total {
            return None;
        }
        // Compare the UDP length, checksum and any quoted payload. Routers
        // change TTL and the IPv4 header checksum on the way.
        let mut matches = s
            .path
            .recent
            .iter()
            .enumerate()
            .filter(|(_, b)| b.len() + 8 == len && udp(k, b)[h..].starts_with(&quote[h..]));
        let (index, packet) = matches.next()?;
        // Different inner packets can have the same outer checksum. An
        // ambiguous quote still establishes a limit for the whole claim.
        let ambiguous = matches.any(|(_, b)| b != packet);
        if !s.learn(outer) || ambiguous {
            return None;
        }
        s.size_error(id, &s.path.recent[index])
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use nix::{
        libc,
        sys::socket::{self, ControlMessageOwned, MsgFlags, SockaddrStorage, sockopt},
    };
    use rustix::net::sockopt::{
        self as ip, Ipv4PathMtuDiscovery as V4, Ipv6PathMtuDiscovery as V6,
    };
    use std::{
        io::{self, IoSliceMut},
        net::*,
        os::fd::AsRawFd,
    };

    pub(in crate::provider) fn enable(socket: &UdpSocket, v6: bool) -> io::Result<()> {
        if v6 {
            socket::setsockopt(socket.as_raw_fd(), sockopt::Ipv6RecvErr, &true)?;
        } else {
            socket::setsockopt(socket.as_raw_fd(), sockopt::Ipv4RecvErr, &true)?;
        }
        Ok(())
    }

    // Only the engine owns this socket. Restore normal fragmentation policy
    // before ordinary guest traffic or a claim acknowledgement uses it.
    fn send(socket: &UdpSocket, addr: SocketAddr, packet: &[u8]) -> io::Result<()> {
        if addr.is_ipv6() {
            ip::set_ipv6_mtu_discover(socket, V6::DO)?;
            let result = socket.send_to(packet, addr);
            ip::set_ipv6_mtu_discover(socket, V6::WANT)?;
            result?;
        } else {
            ip::set_ip_mtu_discover(socket, V4::DO)?;
            let result = socket.send_to(packet, addr);
            ip::set_ip_mtu_discover(socket, V4::WANT)?;
            result?;
        }
        Ok(())
    }

    impl Providers {
        pub(in crate::provider) fn send_host(
            &mut self,
            id: u64,
            addr: SocketAddr,
            packet: &[u8],
            limit: usize,
        ) -> anyhow::Result<Vec<Output>> {
            let i = addr.is_ipv6() as usize;
            let mut out = vec![];
            // An asynchronous error on this shared socket can belong to
            // another peer. Drain it and allow one retry of a failed send.
            for attempt in 0..2 {
                let Err(err) = send(&self.listeners[i].1, addr, packet) else {
                    self.sessions.get_mut(&id).unwrap().remember(packet);
                    break;
                };
                let too_big = err.raw_os_error() == Some(libc::EMSGSIZE);
                self.drain_errors(i, limit, too_big.then_some(addr), &mut out);
                if let Some(error) = self.sessions[&id].size_error(id, packet) {
                    out.push(error);
                    break;
                }
                if attempt == 1 {
                    if !too_big {
                        return Err(err.into());
                    }
                    // No usable MTU hint. Preserve the flow.
                    out.push(Output::Mtu(id, packet.to_vec(), 0));
                }
            }
            Ok(out)
        }

        pub(in crate::provider) fn drain_errors(
            &mut self,
            i: usize,
            limit: usize,
            failed: Option<SocketAddr>,
            out: &mut Vec<Output>,
        ) {
            let mut buf = [0; MAX_INNER];
            let mut control = nix::cmsg_space!(libc::sock_extended_err, libc::sockaddr_in6);
            for _ in 0..limit {
                let mut slices = [IoSliceMut::new(&mut buf)];
                let Ok(msg) = socket::recvmsg::<SockaddrStorage>(
                    self.listeners[i].1.as_raw_fd(),
                    &mut slices,
                    Some(&mut control),
                    MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT,
                ) else {
                    break;
                };
                let Some(addr) = msg.address else { continue };
                // msg_name is the original destination. The ancillary
                // offender address can instead be an intermediate router.
                let peer = if let Some(a) = addr.as_sockaddr_in() {
                    SocketAddr::V4((*a).into())
                } else if let Some(a) = addr.as_sockaddr_in6() {
                    SocketAddr::V6((*a).into())
                } else {
                    continue;
                };
                let Some(err) = msg.cmsgs().find_map(|c| match c {
                    ControlMessageOwned::Ipv4RecvErr(e, _)
                    | ControlMessageOwned::Ipv6RecvErr(e, _)
                        if e.ee_errno == libc::EMSGSIZE as u32 =>
                    {
                        Some(e)
                    }
                    _ => None,
                }) else {
                    continue;
                };
                // Linux can omit the UDP port on local IPv4 errors. Only
                // the synchronous failing send can disambiguate those.
                let peer = if peer.port() == 0 && err.ee_origin == libc::SO_EE_ORIGIN_LOCAL {
                    let Some(addr) = failed.filter(|a| a.ip() == peer.ip()) else {
                        continue;
                    };
                    addr
                } else {
                    peer
                };
                let n = msg.bytes;
                if let Some(reply) = self.host_mtu(
                    peer,
                    err.ee_info as usize,
                    &buf[..n],
                    failed == Some(peer) && err.ee_origin == libc::SO_EE_ORIGIN_LOCAL,
                ) {
                    out.push(reply);
                }
            }
        }

        fn host_mtu(
            &mut self,
            peer: SocketAddr,
            outer: usize,
            quote: &[u8],
            local: bool,
        ) -> Option<Output> {
            let (&id, s) = self
                .sessions
                .iter_mut()
                .find(|(_, s)| s.tunnel.is_none() && s.peer == Peer::Host(peer))?;
            if local {
                // The caller has the complete packet for synchronous errors.
                s.learn(outer);
                return None;
            }
            // A short ICMP quote can identify the outer peer alone. Learn
            // the limit but wait for the next send to identify the flow.
            let index = s
                .path
                .recent
                .iter()
                .rposition(|b| b.starts_with(quote) && b.len() + s.peer.overhead() > outer)?;
            let header = if quote.first().is_some_and(|v| v >> 4 == 6) {
                48
            } else {
                28
            };
            if !s.learn(outer) || quote.len() < header {
                return None;
            }
            s.size_error(id, &s.path.recent[index])
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn delayed_error_is_scoped_to_the_sending_claim_and_expires() {
            let mut providers = Providers::default();
            let a = "127.0.0.1:1234".parse().unwrap();
            let b = "127.0.0.1:1235".parse().unwrap();
            let (one, two) = (1, 2);
            for (id, addr) in [(one, a), (two, b)] {
                let mut s = Session {
                    path: Path::default(),
                    peer: Peer::Host(addr),
                    tunnel: None,
                    token: Some(id.to_string()),
                    last: Instant::now(),
                };
                s.remember(&[0x45; 1450]);
                s.remember(&[0x60; 1400]);
                providers.sessions.insert(id, s);
            }
            assert!(providers.host_mtu(a, 1300, &[1; 8], false).is_none());
            assert!(
                matches!(providers.host_mtu(a, 1400, &[0x45; 28], false), Some(Output::Mtu(id, packet, 1372)) if id == one && packet.len() == 1450)
            );
            assert_eq!(providers.sessions[&two].inner_mtu(), MAX_INNER);
            assert!(providers.host_mtu(a, 1300, &[], false).is_none());
            let session = providers.sessions.get_mut(&one).unwrap();
            assert_eq!(session.inner_mtu(), 1272);
            assert!(!session.learn(1400));
            session.path.learned.as_mut().unwrap().1 -= LIFETIME;
            assert_eq!(session.inner_mtu(), MAX_INNER);
        }
    }
}
#[cfg(target_os = "linux")]
pub(super) use linux::enable;
