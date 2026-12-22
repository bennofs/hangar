//! Duplex Unix socket transport. No knowledge of VM state or message framing.
use crate::poll;
use anyhow::Result;
use std::{
    io::{BufReader, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

// Keep both readers: either handshake can read the first payload bytes.
// Once connected, EOF and I/O errors must never append a broker frame.
pub(super) fn relay(input: BufReader<UnixStream>, guest: BufReader<UnixStream>) -> Result<()> {
    use rustix::event::{PollFd, PollFlags};
    use std::io::{BufRead, ErrorKind};

    // Nonblocking writes bypass SO_SNDTIMEO. Keep the client's existing
    // write limit while output is queued, even if input keeps arriving.
    let write_limit = input.get_ref().write_timeout()?;
    let mut blocked = None;
    let mut streams = [input, guest];
    for s in &streams {
        s.get_ref().set_nonblocking(true)?;
    }
    let mut eof = [false; 2];
    while eof != [true, true] {
        // Each reader is also its direction's bounded write queue. After a
        // half-close, keep watching for a full disconnect on the idle end.
        let mut fds = [0, 1].map(|i| {
            if eof[i] {
                PollFd::new(streams[i].get_ref(), PollFlags::empty())
            } else if streams[i].buffer().is_empty() {
                poll::readable(streams[i].get_ref())
            } else {
                PollFd::new(streams[1 - i].get_ref(), PollFlags::OUT)
            }
        });
        let timeout =
            blocked.map(|deadline: Instant| deadline.saturating_duration_since(Instant::now()));
        if timeout == Some(Duration::ZERO) || !matches!(poll::poll(&mut fds, timeout), Ok(1..)) {
            break;
        }
        let events = fds.map(|fd| fd.revents());
        for i in 0..2 {
            if events[i].is_empty() {
                continue;
            }
            if eof[i] {
                return Ok(());
            }
            let [a, b] = &mut streams;
            let (src, mut dst) = if i == 0 {
                (a, b.get_ref())
            } else {
                (b, a.get_ref())
            };
            match src.fill_buf().and_then(|bytes| dst.write(bytes)) {
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => (),
                // The destination may have closed after sending its final
                // bytes. Drain those in the other direction before returning.
                Ok(0) | Err(_) => {
                    eof[i] = true;
                    let _ = dst.shutdown(std::net::Shutdown::Write);
                }
                Ok(n) => {
                    src.consume(n);
                    if i == 1 {
                        blocked = None;
                    }
                }
            }
            if i == 1
                && !src.buffer().is_empty()
                && let Some(limit) = write_limit
            {
                blocked.get_or_insert_with(|| Instant::now() + limit);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BrokerOp, Operation, Request, json, recv};
    use std::{io::Read, thread};
    #[test]
    fn raw_relay_preserves_handshake_read_ahead_and_half_closes() -> Result<()> {
        use std::{io::BufRead, net::Shutdown};
        let (mut client, input) = UnixStream::pair()?;
        let (mut peer, guest) = UnixStream::pair()?;
        let mut input = BufReader::new(input);
        let mut guest = BufReader::new(guest);
        let mut request = serde_cbor::to_vec(&json!({
            "version":1, "namespace":"test", "op":"vsock", "vm":"v", "port":1025
        }))?;
        request.extend_from_slice(b"\x00\xffinput");
        client.write_all(&request)?;
        client.shutdown(Shutdown::Write)?;
        let request: Request = recv(&mut input)?;
        assert!(matches!(
            request.op,
            Operation::Broker(BrokerOp::Vsock { port: 1025, .. })
        ));
        peer.write_all(b"OK 42\noutput\xff")?;
        guest.read_line(&mut String::new())?;
        assert!(!input.buffer().is_empty() && !guest.buffer().is_empty());
        let worker = thread::spawn(move || relay(input, guest));
        let mut bytes = vec![];
        peer.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"\x00\xffinput");
        peer.write_all(b"tail")?;
        peer.shutdown(Shutdown::Write)?;
        bytes.clear();
        client.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"output\xfftail");
        worker.join().unwrap()
    }

    #[test]
    fn raw_relay_releases_idle_peer_after_disconnect() -> Result<()> {
        for disconnect_client in [true, false] {
            let (client, input) = UnixStream::pair()?;
            let (peer, guest) = UnixStream::pair()?;
            let (closing, mut idle) = if disconnect_client {
                (client, peer)
            } else {
                (peer, client)
            };
            idle.set_read_timeout(Some(Duration::from_secs(2)))?;
            let (done, finished) = std::sync::mpsc::channel();
            let worker = thread::spawn(move || {
                let result = relay(BufReader::new(input), BufReader::new(guest));
                let _ = done.send(result);
            });
            closing.shutdown(std::net::Shutdown::Write)?;
            assert_eq!(idle.read(&mut [0])?, 0);
            drop(closing);
            finished.recv_timeout(Duration::from_secs(2))??;
            worker.join().unwrap();
        }
        Ok(())
    }

    #[test]
    fn raw_relay_keeps_reverse_traffic_moving_under_backpressure() -> Result<()> {
        let (mut client, input) = UnixStream::pair()?;
        let (mut peer, guest) = UnixStream::pair()?;
        for s in [&client, &peer] {
            s.set_read_timeout(Some(Duration::from_secs(3)))?;
            s.set_write_timeout(Some(Duration::from_secs(3)))?;
        }
        let worker = thread::spawn(move || relay(BufReader::new(input), BufReader::new(guest)));
        client.set_nonblocking(true)?;
        let mut sent = 0;
        loop {
            match client.write(&[42; 8192]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        client.set_nonblocking(false)?;
        client.shutdown(std::net::Shutdown::Write)?;
        peer.write_all(b"reply")?;
        let mut reply = [0; 5];
        client.read_exact(&mut reply)?;
        assert_eq!(&reply, b"reply");
        let mut received = Vec::new();
        peer.read_to_end(&mut received)?;
        assert_eq!(received, vec![42; sent]);
        drop(peer);
        worker.join().unwrap()
    }
}
