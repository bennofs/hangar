//! Drain the serial FIFO while the VM runs and retain its last 64 KiB.
use crate::Vm;
use anyhow::Result;
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, File},
    io::{Read, Write},
    sync::Arc,
    thread,
};

const CAPACITY: usize = 64 * 1024;

pub(super) fn start(v: &mut Vm) -> Result<()> {
    let path = v.dir().join("serial");
    if !path.try_exists()? {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )?;
    }
    // Closing the last writer releases the reader after a failed boot.
    v.runtime.serial_writer = Some(Arc::new(
        File::options().read(true).write(true).open(&path)?,
    ));
    let mut pipe = File::open(path)?;
    let ring = v.runtime.log.clone();
    thread::Builder::new().spawn(move || {
        let mut buf = [0; 8192];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let mut log = ring.lock().unwrap();
            fault_point!("lock.serial.write", continue);
            log.extend(&buf[..n]);
            let discard = log.len().saturating_sub(CAPACITY);
            log.drain(..discard);
        }
    })?;
    Ok(())
}

pub(super) fn flush(v: &mut Vm) {
    let path = v.dir().join("serial.log");
    if let Ok(log) = v.runtime.log.lock()
        && !log.is_empty()
    {
        let tmp = v.dir().join("serial.log.tmp");
        let bytes: Vec<_> = log.iter().copied().collect();
        drop(log);
        if let Ok(mut f) = File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            && f.write_all(&bytes).is_ok()
        {
            let _ = fs::rename(&tmp, &path);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
    v.runtime.serial_writer = None;
}

pub(super) fn read(v: &Vm) -> Result<Vec<u8>> {
    let log = v.runtime.log.lock().unwrap();
    fault_point!("lock.serial.read");
    if log.is_empty() && !v.live.observed.running {
        drop(log);
        Ok(match File::open(v.dir().join("serial.log")) {
            Ok(f) => {
                let mut bytes = Vec::new();
                f.take(CAPACITY as u64).read_to_end(&mut bytes)?;
                bytes
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        })
    } else {
        Ok(log.iter().copied().collect())
    }
}
