//! Linux vhost-user, one split RX/TX queue pair. Use positional I/O on
//! shared guest memory files instead of mapping mutable memory into Rust.
//! Only VERSION_1 and protocol negotiation are offered, with no offloads.
use crate::engine::Engine;
use anyhow::{Context, Result, bail, ensure};
use nix::{
    errno::Errno,
    sys::{
        socket::{ControlMessageOwned, MsgFlags, recvmsg},
        uio::{pread, pwrite},
    },
    unistd,
};
use std::{
    io::{IoSliceMut, Write},
    os::{
        fd::AsRawFd,
        unix::net::{UnixListener, UnixStream},
    },
    path::Path,
};
struct Fd(i32);
impl Drop for Fd {
    fn drop(&mut self) {
        let _ = unistd::close(self.0);
    }
}
struct Region {
    file: Fd,
    guest: u64,
    user: u64,
    len: u64,
    off: u64,
}
#[derive(Default)]
struct Ring {
    num: u16,
    index: u16,
    desc: u64,
    avail: u64,
    used: u64,
    enabled: bool,
    call: Option<Fd>,
    kick: Option<Fd>,
}
pub struct Backend {
    conn: UnixStream,
    mem: Vec<Region>,
    rings: [Ring; 2],
    buffer: Vec<u8>,
    fds: Vec<Fd>,
    protocol: bool,
}
fn u64le(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes(b[..2].try_into().unwrap())
}
fn locate(mem: &[Region], addr: u64, user: bool, size: usize) -> Result<(i32, i64)> {
    for r in mem {
        let base = if user { r.user } else { r.guest };
        if let Some(off) = addr.checked_sub(base)
            && off <= r.len
            && size as u64 <= r.len - off
        {
            return Ok((
                r.file.0,
                r.off
                    .checked_add(off)
                    .context("offset overflow")?
                    .try_into()?,
            ));
        }
    }
    bail!("unmapped guest address")
}
fn read<const N: usize>(mem: &[Region], addr: u64) -> Result<[u8; N]> {
    let (fd, off) = locate(mem, addr, true, N)?;
    let mut b = [0; N];
    ensure!(pread(fd, &mut b, off)? == N, "short ring read");
    Ok(b)
}
fn write(mem: &[Region], addr: u64, b: &[u8]) -> Result<()> {
    let (fd, off) = locate(mem, addr, true, b.len())?;
    ensure!(pwrite(fd, b, off)? == b.len(), "short ring write");
    Ok(())
}
impl Ring {
    fn transfer(&mut self, mem: &[Region], frame: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        if !self.enabled || self.num == 0 || self.kick.is_none() {
            return Ok(None);
        }
        let available = u16le(&read::<2>(mem, self.avail + 2)?);
        if available == self.index {
            return Ok(None);
        }
        ensure!(
            available.wrapping_sub(self.index) <= self.num,
            "ring overrun"
        );
        let slot = u64::from(self.index % self.num);
        let head = u16le(&read::<2>(mem, self.avail + 4 + 2 * slot)?);
        let mut id = head;
        let mut packet = Vec::new();
        if let Some(f) = frame {
            packet.resize(12, 0);
            packet.extend(f)
        }
        let mut size = 0;
        for count in 0..self.num {
            ensure!(id < self.num, "descriptor index");
            let d = read::<16>(mem, self.desc + 16 * u64::from(id))?;
            let len = u32le(&d[8..]) as usize;
            let flags = u16le(&d[12..]);
            ensure!(
                flags & !3 == 0 && (flags & 2 != 0) == frame.is_some(),
                "invalid descriptor"
            );
            let (fd, off) = locate(mem, u64le(&d), false, len)?;
            if frame.is_some() {
                let n = len.min(packet.len() - size);
                ensure!(
                    pwrite(fd, &packet[size..size + n], off)? == n,
                    "short packet write"
                );
                size += n;
            } else {
                ensure!(packet.len() + len <= 65601, "oversized frame");
                let old = packet.len();
                packet.resize(old + len, 0);
                ensure!(
                    pread(fd, &mut packet[old..], off)? == len,
                    "short packet read"
                )
            }
            if flags & 1 == 0 {
                break;
            }
            ensure!(count + 1 < self.num, "descriptor cycle");
            id = u16le(&d[14..]);
        }
        if frame.is_some() && size != packet.len() {
            size = 0
        }
        let mut entry = [0; 8];
        entry[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        entry[4..].copy_from_slice(&(size as u32).to_le_bytes());
        write(mem, self.used + 4 + 8 * slot, &entry)?;
        self.index = self.index.wrapping_add(1);
        write(mem, self.used + 2, &self.index.to_le_bytes())?;
        if let Some(fd) = &self.call
            && u16le(&read::<2>(mem, self.avail)?) & 1 == 0
        {
            unistd::write(fd.0, &1u64.to_ne_bytes())?;
        }
        Ok(Some(packet))
    }
}
impl Backend {
    pub fn open(path: &Path) -> Result<Self> {
        let listener = UnixListener::bind(path)?;
        let (conn, _) = listener.accept()?;
        std::fs::remove_file(path)?;
        Ok(Self {
            conn,
            mem: vec![],
            rings: Default::default(),
            buffer: vec![],
            fds: vec![],
            protocol: false,
        })
    }
    fn command(&mut self) -> Result<()> {
        let req = u32le(&self.buffer);
        let flags = u32le(&self.buffer[4..]);
        let b = &self.buffer[12..];
        ensure!(flags & 7 == 1, "vhost flags");
        let mut reply = None;
        match req {
            1 => reply = Some((1u64 << 32) | (1 << 30)),
            2 if b.len() == 8 => {
                self.protocol = u64le(b) & (1 << 30) != 0;
                for r in &mut self.rings {
                    r.enabled = !self.protocol
                }
            }
            3 => (),
            4 => {
                self.rings = Default::default();
                self.mem.clear()
            }
            5 if b.len() >= 8 => {
                let n = u32le(b) as usize;
                ensure!(b.len() == 8 + n * 32 && self.fds.len() == n, "memory table");
                self.mem = b[8..]
                    .as_chunks::<32>()
                    .0
                    .iter()
                    .zip(self.fds.drain(..))
                    .map(|(r, file)| Region {
                        file,
                        guest: u64le(r),
                        len: u64le(&r[8..]),
                        user: u64le(&r[16..]),
                        off: u64le(&r[24..]),
                    })
                    .collect()
            }
            8..=10 | 11 | 18 if b.len() == 8 || b.len() == 40 => {
                let i = u32le(b);
                let v = u32le(&b[4..]);
                let r = self.rings.get_mut(i as usize).context("queue index")?;
                match req {
                    8 => {
                        r.num = v.try_into()?;
                        ensure!(r.num.is_power_of_two(), "queue size")
                    }
                    9 if b.len() == 40 => {
                        r.desc = u64le(&b[8..]);
                        r.used = u64le(&b[16..]);
                        r.avail = u64le(&b[24..]);
                        ensure!(
                            r.desc.max(r.used).max(r.avail) < i64::MAX as u64,
                            "ring address"
                        )
                    }
                    10 => r.index = v as u16,
                    11 => {
                        reply = Some(u64::from(i) | (u64::from(r.index) << 32));
                        r.enabled = false
                    }
                    18 => r.enabled = v != 0,
                    _ => bail!("ring request"),
                }
            }
            12..=14 if b.len() == 8 => {
                let r = self.rings.get_mut(b[0] as usize).context("event queue")?;
                let fd = if b[1] & 1 == 0 {
                    Some(self.fds.pop().context("event fd")?)
                } else {
                    None
                };
                if let Some(f) = &fd {
                    crate::nonblock(f.0)?
                }
                match req {
                    12 => r.kick = fd,
                    13 => r.call = fd,
                    _ => (),
                }
            }
            15 => reply = Some(1 | 8),
            16 => (),
            17 => reply = Some(2),
            _ => bail!("unsupported vhost request {req}"),
        }
        self.fds.clear();
        if let Some(v) = reply.or_else(|| (flags & 8 != 0).then_some(0)) {
            let mut out = req.to_le_bytes().to_vec();
            out.extend(5u32.to_le_bytes());
            out.extend(8u32.to_le_bytes());
            out.extend(v.to_le_bytes());
            self.conn.write_all(&out)?
        }
        Ok(())
    }
    pub fn pump(&mut self, e: &mut Engine, buf: &mut [u8]) -> Result<bool> {
        for _ in 0..e.cfg.limits.queue {
            let total = if self.buffer.len() < 12 {
                12
            } else {
                12 + u32le(&self.buffer[8..]) as usize
            };
            ensure!(total <= buf.len(), "vhost message size");
            let mut cmsg = nix::cmsg_space!([i32; 256]);
            let mut io = [IoSliceMut::new(&mut buf[..total - self.buffer.len()])];
            let n = match recvmsg::<()>(
                self.conn.as_raw_fd(),
                &mut io,
                Some(&mut cmsg),
                MsgFlags::MSG_DONTWAIT,
            ) {
                Err(Errno::EAGAIN) => break,
                Err(err) => return Err(err.into()),
                Ok(msg) => {
                    for item in msg.cmsgs() {
                        if let ControlMessageOwned::ScmRights(fds) = item {
                            self.fds.extend(fds.into_iter().map(Fd));
                        }
                    }
                    msg.bytes
                }
            };
            if n == 0 {
                return Ok(false);
            }
            self.buffer.extend(&buf[..n]);
            if self.buffer.len() >= 12
                && self.buffer.len() == 12 + u32le(&self.buffer[8..]) as usize
            {
                self.command()?;
                self.buffer.clear()
            }
        }
        for r in &self.rings {
            if let Some(f) = &r.kick {
                let _ = unistd::read(f.0, &mut [0; 8]);
            }
        }
        for _ in 0..e.cfg.limits.queue {
            let Some(b) = self.rings[1].transfer(&self.mem, None)? else {
                break;
            };
            if b.len() >= 26 && b[..2] == [0, 0] {
                let _ = e.frame(&b[12..]);
            }
        }
        e.tick(buf);
        while let Some(b) = e.out.front() {
            if self.rings[0].transfer(&self.mem, Some(b))?.is_none() {
                break;
            }
            e.out.pop_front();
        }
        Ok(true)
    }
}

#[cfg(test)]
#[path = "tests/virtio.rs"]
pub mod fixture;
