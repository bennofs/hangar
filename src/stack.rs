//! One isolated smoltcp endpoint per four-tuple. The local Unix stream
//! transfers backpressure to a bounded application worker in either direction.
use anyhow::Result;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device},
    socket::tcp::{Socket, State},
    time::Instant,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr},
};
struct Link {
    rx: Option<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
    limit: usize,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, n: usize, f: F) -> R {
        let mut p = vec![0; n];
        let r = f(&mut p);
        self.0.push(p);
        r
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> phy::DeviceCapabilities {
        let mut c = phy::DeviceCapabilities::default();
        c.medium = phy::Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.rx.take()?), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.tx.len() < self.limit).then_some(Tx(&mut self.tx))
    }
}
pub struct Endpoint {
    iface: Interface,
    link: Link,
    set: SocketSet<'static>,
    handle: SocketHandle,
    pipe: socket2::Socket,
    eof: bool,
    born: std::time::Instant,
}
impl Endpoint {
    pub fn new(
        local: SocketAddr,
        peer: Option<SocketAddr>,
        mtu: usize,
        cap: usize,
        limit: usize,
        pipe: impl Into<socket2::Socket>,
    ) -> Result<Self> {
        let pipe = pipe.into();
        pipe.set_nonblocking(true)?;
        let mut link = Link {
            rx: None,
            tx: vec![],
            mtu,
            limit,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = crate::random_u64()?;
        let mut iface = Interface::new(config, &mut link, Instant::ZERO);
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(local.ip().into(), 0)).unwrap());
        let mut set = SocketSet::new(vec![]);
        let mut s = Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; cap]),
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; cap]),
        );
        s.set_nagle_enabled(false);
        if let Some(remote) = peer {
            s.connect(iface.context(), remote, local)?
        } else {
            s.listen(local)?
        }
        let handle = set.add(s);
        Ok(Self {
            iface,
            link,
            set,
            handle,
            pipe,
            eof: false,
            born: std::time::Instant::now(),
        })
    }
    pub fn state(&self) -> State {
        self.set.get::<Socket>(self.handle).state()
    }
    pub fn step(&mut self, input: Option<Vec<u8>>) -> io::Result<Vec<Vec<u8>>> {
        let now = Instant::from_millis(self.born.elapsed().as_millis() as i64);
        self.link.rx = input;
        self.iface.poll(now, &mut self.link, &mut self.set);
        let s = self.set.get_mut::<Socket>(self.handle);
        if s.can_recv() {
            s.recv(|b| transfer(self.pipe.write(b))).unwrap()?;
        }
        if !s.may_recv()
            && !self.eof
            && matches!(
                s.state(),
                State::CloseWait | State::Closing | State::TimeWait
            )
        {
            self.pipe.shutdown(Shutdown::Write)?;
            self.eof = true
        }
        if s.can_send() {
            let mut end = false;
            s.send(|b| {
                let r = self.pipe.read(b);
                end = matches!(r, Ok(0));
                transfer(r)
            })
            .unwrap()?;
            if end {
                s.close()
            }
        }
        self.iface.poll(now, &mut self.link, &mut self.set);
        Ok(std::mem::take(&mut self.link.tx))
    }
}
fn transfer(r: io::Result<usize>) -> (usize, io::Result<()>) {
    match r {
        Ok(n) => (n, Ok(())),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(())),
        Err(e) => (0, Err(e)),
    }
}
