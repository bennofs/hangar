//! Exercise the real isolated disk service without a hypervisor.
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    mem::MaybeUninit,
    os::{fd::AsFd, unix::net::UnixStream},
    path::Path,
    process::Command,
    thread,
    time::Duration,
};

fn switch(dir: &Path, file: &File) {
    let mut socket = UnixStream::connect(dir.join("pmem.sock")).unwrap();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [file.as_fd()];
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    sendmsg(
        &socket,
        &[std::io::IoSlice::new(b"D")],
        &mut control,
        SendFlags::empty(),
    )
    .unwrap();
    let mut ack = [0];
    socket.read_exact(&mut ack).unwrap();
    assert_eq!(ack, *b"D");
}

#[test]
#[ignore = "requires root and FUSE"]
fn switch_disk_descriptors() {
    let dir = std::env::temp_dir().join(format!("pasiv-fuse-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("pmem")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pasivd"))
        .current_dir(&dir)
        .args(["pmem", "-E"])
        .spawn()
        .unwrap();
    let result = std::panic::catch_unwind(|| {
        for _ in 0..100 {
            if dir.join("pmem/gate").exists() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let first = File::create_new(dir.join("first")).unwrap();
        first.set_len(8192).unwrap();
        switch(&dir, &first);
        let mut disk = File::options()
            .read(true)
            .write(true)
            .open(dir.join("pmem/disk"))
            .unwrap();
        assert_eq!(disk.seek(SeekFrom::End(0)).unwrap(), 8192);
        disk.rewind().unwrap();
        disk.write_all(b"old").unwrap();
        disk.sync_all().unwrap();
        assert_eq!(&fs::read(dir.join("first")).unwrap()[..3], b"old");
        fs::write(dir.join("second"), b"new").unwrap();
        let second = File::open(dir.join("second")).unwrap();
        switch(&dir, &second);
        assert_eq!(disk.seek(SeekFrom::End(0)).unwrap(), 3);
        disk.set_len(3).unwrap();
        assert!(disk.set_len(1).is_err());
        disk.rewind().unwrap();
        let mut buf = [0; 3];
        disk.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"new");
        disk.rewind().unwrap();
        assert!(disk.write_all(b"bad").is_err());
        assert_eq!(fs::read(dir.join("second")).unwrap(), b"new");
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = rustix::mount::unmount(dir.join("pmem"), rustix::mount::UnmountFlags::DETACH);
    fs::remove_dir_all(dir).unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
