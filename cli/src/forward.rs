use super::*;
use std::{
    io,
    net::{Shutdown, SocketAddr, TcpListener, UdpSocket},
};

fn open(q: &mut Request) -> Result<BufReader<UnixStream>> {
    let stream = client::connect(q)?;
    send(&stream, q)?;
    let mut r = BufReader::new(stream);
    let response: Value = recv(&mut r)?;
    if let Some(e) = response["error"].as_str() {
        bail!("{e}");
    }
    ensure!(response["tunnel"] == true, "expected tunnel response");
    Ok(r)
}

pub fn run(mut q: Request, listen: Option<SocketAddr>, udp: bool) -> Result<()> {
    let Some(addr) = listen else {
        let mut r = open(&mut q)?;
        let mut w = r.get_ref().try_clone()?;
        thread::Builder::new().spawn(move || {
            if let Err(e) = io::copy(&mut io::stdin().lock(), &mut w) {
                eprintln!("pasiv: stdin: {e}");
            }
            let _ = w.shutdown(Shutdown::Write);
        })?;
        // A blocking splice from the Unix socket can hold the stdout pipe
        // lock while the reader needs it to consume a buffered SSH banner.
        let mut out = io::stdout().lock();
        let mut buf = [0; 16384];
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                return Ok(());
            }
            out.write_all(&buf[..n])?;
            out.flush()?;
        }
    };
    if udp {
        return listen_udp(&mut q, UdpSocket::bind(addr)?);
    }
    let listener = TcpListener::bind(addr)?;
    eprintln!("Listening on {}", listener.local_addr()?);
    for stream in listener.incoming() {
        let stream = stream?;
        let mut request = q.clone();
        thread::Builder::new().spawn(move || {
            let result = open(&mut request).and_then(|r| tunnel::tcp(r, stream));
            if let Err(e) = result {
                eprintln!("pasiv: tunnel: {e}");
            }
        })?;
    }
    Ok(())
}

fn listen_udp(q: &mut Request, socket: UdpSocket) -> Result<()> {
    eprintln!("Listening on {}", socket.local_addr()?);
    // Each local sender gets its own connected UDP socket at the broker.
    let mut peers: Vec<(SocketAddr, BufReader<UnixStream>)> = Vec::new();
    let mut packet = [0; tunnel::MAX_PACKET + 1];
    loop {
        let mut fds = vec![tunnel::readable(&socket)];
        fds.extend(peers.iter().map(|(_, r)| tunnel::readable(r.get_ref())));
        let buffered = peers.iter().any(|(_, r)| !r.buffer().is_empty());
        tunnel::poll(&mut fds, buffered.then_some(Duration::ZERO))?;
        // Release the descriptor borrows before removing disconnected peers.
        let ready: Vec<_> = fds.into_iter().map(|fd| !fd.revents().is_empty()).collect();
        for i in (0..peers.len()).rev() {
            let (addr, r) = &mut peers[i];
            if ready[i + 1] || !r.buffer().is_empty() {
                match tunnel::read_packet(r, &mut packet) {
                    Ok(data) => {
                        let _ = socket.send_to(data, *addr);
                    }
                    Err(_) => {
                        peers.swap_remove(i);
                    }
                }
            }
        }
        if !ready[0] {
            continue;
        }
        let (n, addr) = socket.recv_from(&mut packet)?;
        if n > tunnel::MAX_PACKET {
            continue;
        }
        let index = match peers.iter().position(|(a, _)| *a == addr) {
            Some(i) => i,
            None if peers.len() >= 256 => continue,
            None => {
                match open(q) {
                    Ok(r) => peers.push((addr, r)),
                    Err(e) => {
                        eprintln!("pasiv: tunnel: {e}");
                        continue;
                    }
                }
                peers.len() - 1
            }
        };
        if let Err(e) = tunnel::write_packet(peers[index].1.get_ref(), &packet[..n]) {
            eprintln!("pasiv: tunnel: {e}");
            peers.swap_remove(index);
        }
    }
}
