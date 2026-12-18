use rustix::event::{PollFd, PollFlags};
use std::{io, os::fd::AsFd, time::Duration};
pub fn readable(s: &impl AsFd) -> PollFd<'_> {
    PollFd::new(s, PollFlags::IN)
}

pub fn poll(fds: &mut [PollFd<'_>], timeout: Option<Duration>) -> io::Result<usize> {
    let start = std::time::Instant::now();
    loop {
        let remaining = timeout
            .map(|d| d.saturating_sub(start.elapsed()).try_into())
            .transpose()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        match rustix::event::poll(fds, remaining.as_ref()) {
            Err(rustix::io::Errno::INTR) => continue,
            result => return result.map_err(Into::into),
        }
    }
}
