//! Pasiv provides one dedicated point-to-point Ethernet device per peer.
use anyhow::{Context, Result, ensure};
use nix::{
    ifaddrs::getifaddrs,
    libc,
    sys::socket::{self, SockaddrStorage},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{fs, os::fd::AsRawFd, path::Path, process::Command};

pub struct Interface {
    socket: Socket,
    index: usize,
}

impl Interface {
    pub fn open(name: &str) -> Result<Self> {
        let address = getifaddrs()?
            .filter(|a| a.interface_name == name)
            .filter_map(|a| a.address)
            .find_map(|a| a.as_link_addr().copied())
            .context("missing pod interface")?;
        ensure!(address.hatype() == libc::ARPHRD_ETHER, "expected Ethernet");
        // Keep the kernel off the private link. Relai answers ARP and NDP
        // itself, using its own MAC, distinct from the VM's virtio MAC.
        fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1")?;
        let busybox = if Path::new("/run/busybox").exists() {
            "/run/busybox"
        } else {
            "busybox"
        };
        ensure!(
            Command::new(busybox)
                .args(["ifconfig", name, "-arp", "promisc", "up"])
                .status()?
                .success(),
            "cannot bring up {name}"
        );
        let socket = Socket::new(
            Domain::from(libc::AF_PACKET),
            Type::RAW,
            Some(Protocol::from(socket::SockProtocol::EthAll as i32)),
        )?;
        socket.set_nonblocking(true)?;
        socket::bind(socket.as_raw_fd(), &address)?;
        Ok(Self {
            socket,
            index: address.ifindex(),
        })
    }

    pub fn pump(&self, engine: &mut crate::Engine, buf: &mut [u8]) -> Result<bool> {
        use nix::errno::Errno;
        let fd = self.socket.as_raw_fd();
        for _ in 0..engine.cfg.limits.queue {
            match socket::recvfrom::<SockaddrStorage>(fd, buf) {
                // A packet from another device can queue between socket and bind.
                Ok((n, Some(a)))
                    if a.as_link_addr().is_some_and(|s| {
                        s.ifindex() == self.index && s.pkttype() != libc::PACKET_OUTGOING
                    }) =>
                {
                    crate::wire::complete_partial(&mut buf[..n]);
                    let _ = engine.frame(&buf[..n]);
                }
                Ok(_) => (),
                Err(Errno::EAGAIN | Errno::EINTR) => break,
                Err(e) => return Err(e.into()),
            }
        }
        engine.tick(buf);
        for _ in 0..engine.cfg.limits.queue {
            let Some(frame) = engine.out.front() else {
                break;
            };
            match nix::unistd::write(fd, frame) {
                Ok(n) => ensure!(n == frame.len(), "short Ethernet write"),
                Err(Errno::EAGAIN | Errno::EINTR) => break,
                // An oversized upstream datagram must not take down the pod.
                Err(Errno::EMSGSIZE | Errno::ENOBUFS) => (),
                Err(e) => return Err(e.into()),
            }
            engine.out.pop_front();
        }
        Ok(true)
    }
}
