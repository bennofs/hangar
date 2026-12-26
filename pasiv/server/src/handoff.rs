//! Send the descriptor last. Until sendmsg succeeds only the broker can
//! reply. Afterwards only the supervisor can reply, even across a restart.
use crate::{VmRequest, poll, readable};
use anyhow::{Context, Result, ensure};
use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, SendAncillaryBuffer, SendAncillaryMessage,
};
use std::io::{BufReader, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub fn send(mut control: &UnixStream, client: &impl AsFd, request: &VmRequest) -> Result<()> {
    control.set_write_timeout(Some(Duration::from_secs(5)))?;
    let payload = serde_cbor::to_vec(request)?;
    control.write_all(&u32::try_from(payload.len())?.to_be_bytes())?;
    control.write_all(&payload)?;
    let fds = [client.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ensure!(
        ancillary.push(SendAncillaryMessage::ScmRights(&fds)),
        "missing descriptor space"
    );
    ensure!(
        net::sendmsg(
            control,
            &[IoSlice::new(&[1])],
            &mut ancillary,
            net::SendFlags::NOSIGNAL
        )? == 1,
        "failed to transfer client"
    );
    Ok(())
}

pub fn receive(mut control: &UnixStream) -> Result<(UnixStream, VmRequest)> {
    control.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut len = [0; 4];
    control.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(len <= 64 << 20, "oversize supervisor request");
    let mut payload = vec![0; len];
    control.read_exact(&mut payload)?;
    let request = serde_cbor::from_slice(&payload)?;
    let stream = UnixStream::from(receive_fd(control)?);
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok((stream, request))
}

pub fn receive_fd(socket: &UnixStream) -> Result<std::os::fd::OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut [0])],
        &mut ancillary,
        net::RecvFlags::CMSG_CLOEXEC,
    )?;
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = ancillary.drain().next() else {
        anyhow::bail!("missing descriptor")
    };
    fds.next().context("missing descriptor")
}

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
                readable(streams[i].get_ref())
            } else {
                PollFd::new(streams[1 - i].get_ref(), PollFlags::OUT)
            }
        });
        let timeout =
            blocked.map(|deadline: Instant| deadline.saturating_duration_since(Instant::now()));
        if timeout == Some(Duration::ZERO) || !matches!(poll(&mut fds, timeout), Ok(1..)) {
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
