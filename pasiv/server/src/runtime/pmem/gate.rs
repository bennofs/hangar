//! FUSE checkpoint gate and switchable block disk. The supervisor can
//! reconnect after a crash. Only these two files enter the VMM jail.
use super::*;
use fuser::{BsdFileFlags, FopenFlags, ReplyEmpty, ReplyOpen, TimeOrNow};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, Generation, INodeNo, KernelConfig,
    LockOwner, Notifier, OpenFlags, ReplyAttr, ReplyData, ReplyEntry, ReplyWrite, Request, Session,
    SessionACL, WriteFlags,
};
use std::os::unix::fs::FileExt;
use std::time::SystemTime;
use std::{ffi::OsStr, io, os::unix::net::UnixListener, time::UNIX_EPOCH};

const ROOT: INodeNo = INodeNo(1);
const DISK: INodeNo = INodeNo(3);
const GATE: INodeNo = INodeNo(2);
const SIZE: u64 = 2 << 20;
const PAGE: u64 = 4096;
const TARGET: u64 = SIZE - 2 * PAGE;

// The two bytes are also the control reply and checkpoint format.
#[derive(Clone)]
struct Gate(
    Arc<Mutex<[u8; 2]>>,
    Arc<Mutex<Option<File>>>,
    Arc<Mutex<Option<UnixStream>>>,
);

impl Gate {
    // Serialize the descriptor switch with each in-flight I/O. FOPEN_DIRECT_IO
    // prevents the FUSE page cache from surviving a switch or hiding writes
    // from another VM sharing the same file.
    fn disk<T>(&self, f: impl FnOnce(&File) -> io::Result<T>) -> Result<T, Errno> {
        let disk = self.1.lock().unwrap();
        f(disk.as_ref().ok_or(Errno::ENOENT)?).map_err(Into::into)
    }

    fn disk_attr(&self) -> Result<FileAttr, Errno> {
        let mut a = attr(DISK);
        a.size = self.disk(|f| Ok(f.metadata()?.len()))?;
        Ok(a)
    }

    fn load(&self, page: u8) -> u8 {
        let mut state = self.0.lock().unwrap();
        if state[1] == b'?' {
            return 0;
        }
        if state[0] == page {
            return state[1];
        }
        // Never block a vCPU in FUSE. The guest retries zero until invalidation.
        *state = [page, b'?'];
        self.2.lock().unwrap().take();
        0
    }

    fn control(&self, listener: UnixListener, notifier: Notifier) -> io::Result<()> {
        for client in listener.incoming() {
            let mut client = client?;
            let mut cmd = [0];
            use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
            let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            if recvmsg(
                &client,
                &mut [io::IoSliceMut::new(&mut cmd)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            )
            .is_err()
            {
                continue;
            }
            if cmd[0] == b'D' {
                if let Some(RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next()
                    && let Some(fd) = fds.next()
                {
                    *self.1.lock().unwrap() = Some(fd.into());
                    notifier.inval_inode(DISK, -1, 0)?;
                    let _ = client.write_all(b"D");
                }
                continue;
            }
            let mut state = self.0.lock().unwrap();
            if cmd[0] == b'W' {
                if state[1] != b'?' {
                    *self.2.lock().unwrap() = Some(client);
                }
                continue;
            }
            let complete = matches!(cmd[0], b'A' | b'E') && state[1] == b'?';
            if complete {
                state[1] = cmd[0];
            }
            let reply = *state;
            drop(state);
            // Invalidation can synchronously require writeback. Leave the
            // dispatch thread free and acknowledge only after both pages drop.
            if complete {
                notifier.inval_inode(GATE, TARGET as i64, (2 * PAGE) as i64)?;
            }
            // The supervisor can exit before it receives the result.
            let _ = client.write_all(&reply);
        }
        Ok(())
    }
}

fn attr(ino: INodeNo) -> FileAttr {
    let dir = ino == ROOT;
    FileAttr {
        ino,
        size: if dir { 0 } else { SIZE },
        blocks: 0,
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: if dir {
            FileType::Directory
        } else {
            FileType::RegularFile
        },
        perm: if dir { 0o755 } else { 0o666 },
        nlink: if dir { 2 } else { 1 },
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: PAGE as u32,
        flags: 0,
    }
}

impl Filesystem for Gate {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Linux rounds down to pages. One byte is fuser's minimum and
        // prevents a load from prefetching the next request page.
        let _ = config.set_max_readahead(1);
        Ok(())
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent == ROOT && name == "disk" {
            match self.disk_attr() {
                Ok(a) => reply.entry(&Duration::ZERO, &a, Generation(0)),
                Err(e) => reply.error(e),
            }
        } else if parent == ROOT && name == "gate" {
            reply.entry(&Duration::ZERO, &attr(GATE), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        if ino == DISK {
            match self.disk_attr() {
                Ok(a) => reply.attr(&Duration::ZERO, &a),
                Err(e) => reply.error(e),
            }
        } else {
            reply.attr(&Duration::ZERO, &attr(ino));
        }
    }

    fn open(&self, _: &Request, ino: INodeNo, _: OpenFlags, _: bool, reply: ReplyOpen) {
        reply.opened(
            FileHandle(0),
            if ino == DISK {
                FopenFlags::FOPEN_DIRECT_IO
            } else {
                FopenFlags::empty()
            },
        );
    }

    // Cloud Hypervisor issues ftruncate before notifying the block driver.
    // The supervisor has already resized the real file. Never let the VMM
    // change its length (it may also be mapped as persistent memory).
    fn setattr(
        &self,
        _: &Request,
        ino: INodeNo,
        _: Option<u32>,
        _: Option<u32>,
        _: Option<u32>,
        size: Option<u64>,
        _: Option<TimeOrNow>,
        _: Option<TimeOrNow>,
        _: Option<SystemTime>,
        _: Option<FileHandle>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<BsdFileFlags>,
        _: bool,
        reply: ReplyAttr,
    ) {
        match self.disk_attr() {
            Ok(a) if ino == DISK && size == Some(a.size) => reply.attr(&Duration::ZERO, &a),
            _ => reply.error(Errno::EPERM),
        }
    }

    fn fsync(&self, _: &Request, ino: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        if ino == DISK
            && let Err(e) = self.disk(File::sync_all)
        {
            reply.error(e);
        } else {
            reply.ok();
        }
    }

    fn fallocate(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        off: u64,
        len: u64,
        mode: i32,
        reply: ReplyEmpty,
    ) {
        use rustix::fs::{FallocateFlags, fallocate};
        if ino != DISK || mode != libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE {
            return reply.error(Errno::EOPNOTSUPP);
        }
        match self.disk(|f| {
            Ok(fallocate(
                f,
                FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                off,
                len,
            )?)
        }) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        if ino == DISK {
            let mut data = vec![0; size as usize];
            return match self.disk(|f| f.read_at(&mut data, offset)) {
                Ok(n) => reply.data(&data[..n]),
                Err(e) => reply.error(e),
            };
        }
        let mut data = [0; PAGE as usize];
        if u64::from(size) == PAGE && (offset == TARGET || offset == TARGET + PAGE) {
            data[0] = self.load(if offset == TARGET { b'0' } else { b'1' });
        }
        reply.data(&data[..data.len().min(size as usize)]);
    }

    fn write(
        &self,
        _: &Request,
        ino: INodeNo,
        _: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        if ino == DISK {
            return match self.disk(|f| {
                f.lock_shared()?;
                let result = (|| {
                    if offset.saturating_add(data.len() as u64) > f.metadata()?.len() {
                        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                    }
                    f.write_all_at(data, offset)
                })();
                f.unlock()?;
                result
            }) {
                Ok(()) => reply.written(data.len() as u32),
                Err(e) => reply.error(e),
            };
        }
        // KVM can dirty pages even for loads. Never persist guest data.
        reply.written(data.len() as u32);
    }
}

pub fn serve(initial: &str) -> Result<()> {
    use rustix::thread::{Gid, Uid, set_thread_gid, set_thread_groups, set_thread_uid};
    let state: [u8; 2] = initial.as_bytes().try_into()?;
    ensure!(
        matches!(&state, b"-E" | [b'0' | b'1', b'A' | b'B' | b'E']),
        "invalid pmem state"
    );
    let gate = Gate(Arc::new(Mutex::new(state)), Arc::default(), Arc::default());
    let listener = UnixListener::bind("pmem.sock")?;
    let mut config = Config::default();
    config.acl = SessionACL::All;
    let session = Session::new(gate.clone(), "pmem", &config)?;
    // Drop privileges while still single threaded, before serving the VMM.
    env::set_current_dir("/")?;
    set_thread_groups(&[])?;
    set_thread_gid(Gid::from_raw(65534))?;
    set_thread_uid(Uid::from_raw(65534))?;
    let notifier = session.notifier();
    thread::Builder::new().spawn(move || {
        if let Err(e) = gate.control(listener, notifier) {
            eprintln!("pmem control: {e}");
            std::process::exit(1);
        }
    })?;
    session.run()?;
    Ok(())
}

#[test]
fn first_fault_wakes_watcher_once() -> Result<()> {
    let (sender, mut receiver) = UnixStream::pair()?;
    receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
    let gate = Gate(
        Arc::new(Mutex::new(*b"0A")),
        Arc::default(),
        Arc::new(Mutex::new(Some(sender))),
    );
    assert_eq!(gate.load(b'0'), b'A');
    assert!(gate.2.lock().unwrap().is_some());
    assert_eq!(gate.load(b'1'), 0);
    assert_eq!(receiver.read(&mut [0])?, 0);
    assert_eq!(gate.load(b'1'), 0);
    assert_eq!(*gate.0.lock().unwrap(), *b"1?");
    Ok(())
}
