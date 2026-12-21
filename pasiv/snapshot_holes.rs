// Shared by the two packaged VMMs. Pasiv only restores immutable snapshots.
// A private file mapping faults in 4 KiB COW pages even over sparse holes.
// Replace whole, empty 2 MiB spans before applying the VMM's THP advice.
use std::io;
use std::os::fd::RawFd;

const HUGE: usize = 2 << 20;

// Probe only at candidate boundaries. If a data extent intersects a candidate,
// skip to the next aligned boundary past it, even on very fragmented files.
fn holes(
    fd: RawFd,
    mut pos: i64,
    end: i64,
    mut replace: impl FnMut(i64, usize) -> io::Result<()>,
) -> io::Result<()> {
    while end - pos >= HUGE as i64 {
        // SAFETY: fd belongs to the restore path, which uses explicit offsets.
        let data = unsafe { libc::lseek(fd, pos, libc::SEEK_DATA) };
        let data = if data < 0 {
            if io::Error::last_os_error().raw_os_error() != Some(libc::ENXIO) {
                break; // No extent reporting. Keep the original file mapping.
            }
            end // The caller already checked the complete range against EOF.
        } else {
            data.min(end)
        };
        let len = (data - pos) as usize / HUGE * HUGE;
        if len != 0 {
            replace(pos, len)?;
        }
        if data == end {
            break;
        }
        // SAFETY: same descriptor, and data lies inside the file.
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        if hole <= data || hole >= end {
            break;
        }
        pos += ((hole - pos) as usize).next_multiple_of(HUGE) as i64;
    }
    Ok(())
}

/// # Safety
/// The caller exclusively owns this fresh, writable private mapping of an
/// immutable file. Its full range is within EOF and not yet visible to KVM.
/// On failure the mapping must be dropped, never handed to a guest.
pub(super) unsafe fn restore(
    fd: RawFd,
    offset: u64,
    base: *mut libc::c_void,
    size: usize,
    flags: i32,
) -> io::Result<()> {
    let head = base.align_offset(HUGE);
    if head >= size {
        return Ok(());
    }
    let start = offset as i64;
    holes(fd, start + head as i64, start + size as i64, |pos, len| {
        // SAFETY: holes() yields only whole spans within this mapping.
        let ptr = unsafe {
            libc::mmap(
                base.add((pos - start) as usize),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE
                    | libc::MAP_FIXED
                    | libc::MAP_ANONYMOUS
                    | (flags & libc::MAP_NORESERVE),
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}
