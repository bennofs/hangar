//! After a successful JSON handshake, TCP is raw and UDP is length-prefixed.
use anyhow::{Result, ensure};
use std::{
    borrow::Borrow,
    io::{self, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream, UdpSocket},
    os::{fd::AsRawFd, unix::net::UnixStream},
    thread,
    time::Duration,
};

pub fn listen_addr(s: &str) -> Result<SocketAddr, std::net::AddrParseError> {
    match s.parse::<u16>() {
        Ok(port) => Ok(([127, 0, 0, 1], port).into()),
        Err(_) => s.parse(),
    }
}

pub fn tcp(
    mut broker: BufReader<impl Read + Borrow<UnixStream>>,
    mut tcp: TcpStream,
) -> Result<()> {
    let mut writer = broker.get_ref().borrow().try_clone()?;
    let mut reader = tcp.try_clone()?;
    let reverse = thread::Builder::new().spawn(move || {
        let result = io::copy(&mut reader, &mut writer);
        let _ = writer.shutdown(Shutdown::Write);
        if result.is_err() {
            let _ = reader.shutdown(Shutdown::Both);
            let _ = writer.shutdown(Shutdown::Both);
        }
        result
    })?;
    let result = io::copy(&mut broker, &mut tcp);
    let _ = tcp.shutdown(Shutdown::Write);
    if result.is_err() {
        let _ = tcp.shutdown(Shutdown::Both);
        let _ = broker.get_ref().borrow().shutdown(Shutdown::Both);
    }
    reverse.join().unwrap()?;
    result?;
    Ok(())
}

pub const MAX_PACKET: usize = 65507;

pub fn write_packet(mut stream: &UnixStream, packet: &[u8]) -> Result<()> {
    ensure!(packet.len() <= MAX_PACKET, "oversized UDP datagram");
    stream.write_all(&(packet.len() as u16).to_be_bytes())?;
    stream.write_all(packet)?;
    Ok(())
}

pub fn read_packet(mut stream: impl Read, buffer: &mut [u8]) -> Result<&[u8]> {
    let mut len = [0; 2];
    stream.read_exact(&mut len)?;
    let n = u16::from_be_bytes(len) as usize;
    ensure!(n <= buffer.len(), "oversized UDP datagram");
    stream.read_exact(&mut buffer[..n])?;
    Ok(&buffer[..n])
}

pub fn readable(s: &impl AsRawFd) -> libc::pollfd {
    libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

pub fn poll(fds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout_ms) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

pub fn udp(mut broker: BufReader<&UnixStream>, socket: UdpSocket, stdio: bool) -> Result<()> {
    // Listener peers have no close signal. Stdio ends explicitly at EOF.
    let idle_ms = if stdio { -1 } else { 60_000 };
    let stream = *broker.get_ref();
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut packet = [0; MAX_PACKET];
    let mut fds = [readable(stream), readable(&socket)];
    loop {
        let buffered = !broker.buffer().is_empty();
        if poll(&mut fds, if buffered { 0 } else { idle_ms })? == 0 && !buffered {
            return Ok(());
        }
        if fds[1].revents != 0 {
            let n = socket.recv(&mut packet)?;
            write_packet(stream, &packet[..n])?;
        }
        if buffered || fds[0].revents != 0 {
            if std::io::BufRead::fill_buf(&mut broker)?.is_empty() {
                return Ok(());
            }
            socket.send(read_packet(&mut broker, &mut packet)?)?;
        }
    }
}
