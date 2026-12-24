//! FUSE checkpoint gate. A restarted supervisor can reconnect to the same gate.
use anyhow::{Context, Result, ensure};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    KernelConfig, LockOwner, Notifier, OpenFlags, ReplyAttr, ReplyData, ReplyEntry, ReplyWrite,
    Request, Session, SessionACL, WriteFlags,
};
use std::{
    env,
    ffi::OsStr,
    io::{self, Read, Write},
    os::unix::net::{UnixDatagram, UnixListener, UnixStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, UNIX_EPOCH},
};

const ROOT: INodeNo = INodeNo(1);
const GATE: INodeNo = INodeNo(2);
const SIZE: u64 = 2 << 20;
const PAGE: u64 = 4096;
const TARGET: u64 = SIZE - 2 * PAGE;

// The two bytes are also the control reply and checkpoint format.
#[derive(Clone)]
struct Gate(Arc<Mutex<[u8; 2]>>, Arc<Mutex<Option<UnixStream>>>);

impl Gate {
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
        self.1.lock().unwrap().take();
        0
    }

    fn control(&self, listener: UnixListener, notifier: Notifier) -> io::Result<()> {
        for client in listener.incoming() {
            let mut client = client?;
            let mut cmd = [0];
            if client.read_exact(&mut cmd).is_err() {
                continue;
            }
            let mut state = self.0.lock().unwrap();
            if cmd[0] == b'W' {
                if state[1] != b'?' {
                    *self.1.lock().unwrap() = Some(client);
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
        if parent == ROOT && name == "gate" {
            reply.entry(&Duration::ZERO, &attr(GATE), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        reply.attr(&Duration::ZERO, &attr(ino));
    }

    fn open(&self, _: &Request, _: INodeNo, _: OpenFlags, _: bool, reply: fuser::ReplyOpen) {
        reply.opened(FileHandle(0), FopenFlags::empty());
    }

    fn fsync(&self, _: &Request, _: INodeNo, _: FileHandle, _: bool, reply: fuser::ReplyEmpty) {
        reply.ok();
    }

    fn read(
        &self,
        _: &Request,
        _: INodeNo,
        _: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let mut data = [0; PAGE as usize];
        if u64::from(size) == PAGE && (offset == TARGET || offset == TARGET + PAGE) {
            data[0] = self.load(if offset == TARGET { b'0' } else { b'1' });
        }
        reply.data(&data[..data.len().min(size as usize)]);
    }

    fn write(
        &self,
        _: &Request,
        _: INodeNo,
        _: FileHandle,
        _: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        // KVM can dirty pages even for loads. Never persist guest data.
        reply.written(data.len() as u32);
    }
}

fn main() -> Result<()> {
    use rustix::thread::{Gid, Uid, set_thread_gid, set_thread_groups, set_thread_uid};
    let initial = env::args().nth(1).context("gate state")?;
    let state: [u8; 2] = initial.as_bytes().try_into()?;
    ensure!(
        matches!(&state, b"-E" | [b'0' | b'1', b'A' | b'B' | b'E']),
        "invalid gate state"
    );
    let gate = Gate(Arc::new(Mutex::new(state)), Arc::default());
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
            eprintln!("gate control: {e}");
            std::process::exit(1);
        }
    })?;
    if let Some(path) = env::var_os("NOTIFY_SOCKET") {
        UnixDatagram::unbound()?.send_to(b"READY=1", path)?;
    }
    session.run()?;
    Ok(())
}

#[test]
fn first_fault_wakes_watcher_once() -> Result<()> {
    let (sender, mut receiver) = UnixStream::pair()?;
    receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
    let gate = Gate(
        Arc::new(Mutex::new(*b"0A")),
        Arc::new(Mutex::new(Some(sender))),
    );
    assert_eq!(gate.load(b'0'), b'A');
    assert!(gate.1.lock().unwrap().is_some());
    assert_eq!(gate.load(b'1'), 0);
    assert_eq!(receiver.read(&mut [0])?, 0);
    assert_eq!(gate.load(b'1'), 0);
    assert_eq!(*gate.0.lock().unwrap(), *b"1?");
    Ok(())
}
