use super::*;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[derive(Args)]
#[command(group(clap::ArgGroup::new("mode").required(true).args(["stdio","listen"])))]
pub struct Tunnel {
    vm: String,
    port: std::num::NonZeroU16,
    /// Forward UDP datagrams instead of TCP streams
    #[arg(long)]
    udp: bool,
    /// UDP uses a two-byte big-endian length per packet
    #[arg(long)]
    stdio: bool,
    /// Bind a local PORT (loopback) or IP:PORT
    #[arg(short,long,value_parser=listen_addr)]
    listen: Option<SocketAddr>,
}
impl Tunnel {
    pub fn run(self, c: &Catalog) -> Result<()> {
        let p = c.find(&self.vm)?;
        ensure!(p["status"]["state"] == "running", "VM is not running");
        let ip = p["vms"][0]["status"]["network"][0]
            .as_str()
            .context("tunnel requires an online VM")?
            .parse::<std::net::Ipv4Addr>()?;
        let dest = SocketAddr::new(ip.into(), self.port.get());
        match (self.listen, self.udp) {
            (None, false) => {
                let mut stream = TcpStream::connect(dest)?;
                let mut w = stream.try_clone()?;
                thread::spawn(move || {
                    let _ = io::copy(&mut io::stdin().lock(), &mut w);
                    let _ = w.shutdown(Shutdown::Write);
                });
                let mut buf = [0; 16384];
                let mut out = io::stdout().lock();
                loop {
                    let n = stream.read(&mut buf)?;
                    if n == 0 {
                        return Ok(());
                    }
                    out.write_all(&buf[..n])?;
                    out.flush()?;
                }
            }
            (Some(addr), false) => {
                let listener = TcpListener::bind(addr)?;
                eprintln!("Listening on {}", listener.local_addr()?);
                for s in listener.incoming() {
                    let s = s?;
                    thread::Builder::new().spawn(move || {
                        if let Err(e) = TcpStream::connect(dest).and_then(|d| forward(s, d)) {
                            eprintln!("pasiv: tunnel: {e}");
                        }
                    })?;
                }
                Ok(())
            }
            (None, true) => {
                let sock = connected(dest)?;
                let w = sock.try_clone()?;
                thread::spawn(move || {
                    let mut b = [0; 65507];
                    while let Ok(n) = sock.recv(&mut b) {
                        let mut out = io::stdout().lock();
                        if out
                            .write_all(&(n as u16).to_be_bytes())
                            .and_then(|_| out.write_all(&b[..n]))
                            .and_then(|_| out.flush())
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                let mut input = io::stdin().lock();
                let mut b = [0; 65507];
                let mut len = [0; 2];
                while input.read(&mut len[..1])? != 0 {
                    input.read_exact(&mut len[1..])?;
                    let packet = b
                        .get_mut(..u16::from_be_bytes(len) as usize)
                        .context("oversized UDP datagram")?;
                    input.read_exact(packet)?;
                    w.send(packet)?;
                }
                Ok(())
            }
            (Some(addr), true) => listen_udp(UdpSocket::bind(addr)?, dest),
        }
    }
}
fn forward(mut a: TcpStream, mut b: TcpStream) -> io::Result<()> {
    let mut r = a.try_clone()?;
    let mut w = b.try_clone()?;
    thread::spawn(move || {
        let _ = io::copy(&mut r, &mut w);
        let _ = w.shutdown(Shutdown::Write);
    });
    let result = io::copy(&mut b, &mut a);
    let _ = a.shutdown(Shutdown::Write);
    result.map(|_| ())
}
fn connected(dest: SocketAddr) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind("0.0.0.0:0")?;
    s.connect(dest)?;
    Ok(s)
}
fn listen_udp(socket: UdpSocket, dest: SocketAddr) -> Result<()> {
    use rustix::event::{PollFd, PollFlags, poll};
    use std::time::Instant;
    eprintln!("Listening on {}", socket.local_addr()?);
    let mut peers: Vec<(SocketAddr, UdpSocket, Instant)> = vec![];
    let mut buf = [0; 65507];
    loop {
        let mut fds = vec![PollFd::new(&socket, PollFlags::IN)];
        fds.extend(peers.iter().map(|(_, s, _)| PollFd::new(s, PollFlags::IN)));
        match poll(&mut fds, Some(&Duration::from_secs(60).try_into()?)) {
            Err(rustix::io::Errno::INTR) => continue,
            result => result?,
        };
        let ready: Vec<_> = fds.into_iter().map(|fd| !fd.revents().is_empty()).collect();
        for (i, (addr, s, last)) in peers.iter_mut().enumerate() {
            if ready[i + 1]
                && let Ok(n) = s.recv(&mut buf)
            {
                let _ = socket.send_to(&buf[..n], *addr);
                *last = Instant::now();
            }
        }
        peers.retain(|(_, _, last)| last.elapsed() < Duration::from_secs(60));
        if ready[0] {
            let (n, addr) = socket.recv_from(&mut buf)?;
            let i = match peers.iter().position(|(a, _, _)| *a == addr) {
                Some(i) => i,
                None if peers.len() >= 256 => continue,
                None => {
                    peers.push((addr, connected(dest)?, Instant::now()));
                    peers.len() - 1
                }
            };
            peers[i].2 = Instant::now();
            let _ = peers[i].1.send(&buf[..n]);
        }
    }
}
pub fn listen_addr(s: &str) -> Result<SocketAddr, std::net::AddrParseError> {
    match s.parse::<u16>() {
        Ok(port) => Ok(([127, 0, 0, 1], port).into()),
        Err(_) => s.parse(),
    }
}
