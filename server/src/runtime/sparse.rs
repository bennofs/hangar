//! Reclaim zero-filled pages without copying the RAM image or changing offsets.
use anyhow::{Result, ensure};
use rustix::fs::{FallocateFlags, SeekFrom, fallocate, seek};
use std::fs::File;
use std::os::unix::fs::FileExt;

const PAGE: usize = 4096;
const BUFFER: usize = 1024 * 1024;

fn punch(file: &File, start: u64, end: u64) -> Result<()> {
    if start < end {
        fallocate(
            file,
            FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
            start,
            end - start,
        )?;
    }
    Ok(())
}

pub(super) fn punch_zeros(file: &File, size: u64) -> Result<()> {
    let mut buffer = vec![0; BUFFER];
    let mut pos = 0;
    while pos < size {
        // Skip unplugged slots and any holes already emitted by the VMM.
        pos = match seek(file, SeekFrom::Data(pos)) {
            Ok(p) => p,
            Err(rustix::io::Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        let end = seek(file, SeekFrom::Hole(pos))?;
        ensure!(pos < end && end <= size, "invalid snapshot extent");
        // Keep runs open across read boundaries, batching adjacent pages.
        let mut start = pos;
        while pos < end {
            let len = (end - pos).min(BUFFER as u64) as usize;
            file.read_exact_at(&mut buffer[..len], pos)?;
            for page in buffer[..len].chunks(PAGE) {
                if page != [0; PAGE] {
                    punch(file, start, pos)?;
                    start = pos + page.len() as u64;
                }
                pos += page.len() as u64;
            }
        }
        punch(file, start, end)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{MemfdFlags, memfd_create};
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn only_zero_runs_are_deallocated() -> Result<()> {
        let file = File::from(memfd_create("snapshot", MemfdFlags::CLOEXEC)?);
        let mut bytes = vec![0u8; 5 * BUFFER + 19];
        // Nonzero boundary bytes, a run crossing read buffers, an existing
        // gap and an unaligned final extent.
        bytes[PAGE - 1] = 1;
        bytes[2 * BUFFER] = 2;
        bytes[4 * BUFFER + PAGE] = 3;
        *bytes.last_mut().unwrap() = 4;
        file.write_all_at(&bytes[..3 * BUFFER], 0)?;
        file.write_all_at(&bytes[4 * BUFFER..], (4 * BUFFER) as u64)?;
        let before = file.metadata()?.blocks();
        for _ in 0..2 {
            punch_zeros(&file, bytes.len() as u64)?;
            let meta = file.metadata()?;
            assert_eq!(meta.len(), bytes.len() as u64);
            assert!(meta.blocks() < before);
            let mut actual = vec![0; bytes.len()];
            file.read_exact_at(&mut actual, 0)?;
            assert!(actual == bytes);
        }
        Ok(())
    }

    #[test]
    fn zero_image_keeps_its_logical_length() -> Result<()> {
        let file = File::from(memfd_create("snapshot", MemfdFlags::CLOEXEC)?);
        file.write_all_at(&vec![0; BUFFER], 0)?;
        punch_zeros(&file, BUFFER as u64)?;
        assert_eq!(file.metadata()?.len(), BUFFER as u64);
        assert_eq!(file.metadata()?.blocks(), 0);
        Ok(())
    }
}
