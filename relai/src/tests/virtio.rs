//! Single outstanding descriptor per ring for the in-process benchmark.
//! The process suite tests the control protocol separately.
use super::*;
use std::os::fd::IntoRawFd;
pub struct Guest {
    backend: Backend,
    _control: UnixStream,
}
impl Guest {
    pub fn new(path: &Path) -> Result<Self> {
        let file = std::fs::File::create_new(path)?;
        file.set_len(65536)?;
        let (control, conn) = UnixStream::pair()?;
        control.set_nonblocking(true)?;
        let ring = |off| -> Result<Ring> {
            Ok(Ring {
                num: 1,
                desc: off,
                avail: off + 512,
                used: off + 1024,
                enabled: true,
                kick: Some(Fd(unistd::dup(control.as_raw_fd())?)),
                ..Ring::default()
            })
        };
        let backend = Backend {
            conn,
            mem: vec![Region {
                file: Fd(file.into_raw_fd()),
                guest: 0,
                user: 0,
                len: 65536,
                off: 0,
            }],
            rings: [ring(0)?, ring(4096)?],
            buffer: vec![],
            fds: vec![],
            protocol: true,
        };
        write(&backend.mem, 0, &16384u64.to_le_bytes())?;
        write(&backend.mem, 8, &2048u32.to_le_bytes())?;
        write(&backend.mem, 12, &2u16.to_le_bytes())?;
        write(&backend.mem, 4096, &32768u64.to_le_bytes())?;
        Ok(Self {
            backend,
            _control: control,
        })
    }
    pub fn exchange(
        &mut self,
        engine: &mut Engine,
        frame: Option<&[u8]>,
        buf: &mut [u8],
    ) -> Result<Option<Vec<u8>>> {
        let b = &mut self.backend;
        let rx = b.rings[0].index;
        write(&b.mem, 514, &rx.wrapping_add(1).to_le_bytes())?;
        if let Some(frame) = frame {
            write(&b.mem, 32768 + 12, frame)?;
            write(&b.mem, 4104, &((frame.len() + 12) as u32).to_le_bytes())?;
            write(
                &b.mem,
                4096 + 514,
                &b.rings[1].index.wrapping_add(1).to_le_bytes(),
            )?;
        }
        b.pump(engine, buf)?;
        if b.rings[0].index == rx {
            return Ok(None);
        }
        let n = u32le(&read::<4>(&b.mem, 1032)?) as usize;
        let packet = read::<2048>(&b.mem, 16384)?;
        Ok(Some(packet[12..n].to_vec()))
    }
}
