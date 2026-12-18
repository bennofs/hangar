//! Capture under the pod lock. Anonymous reflinks survive rename and unlink,
//! and dropping the last descriptor cleans up even on disconnect or crash.
use super::*;
use rustix::fs::{Dir, Mode, OFlags, SeekFrom, ioctl_ficlone, openat, seek};
use std::os::unix::fs::FileExt;

const CHUNK: usize = 256 * 1024;
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Item<'a> {
    Begin {
        vm: &'a Value,
    },
    File {
        path: &'a str,
        size: u64,
    },
    Data {
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: &'a [u8],
    },
    EndFile,
    Done,
}

pub(super) struct Snapshot {
    vm: Value,
    files: BTreeMap<String, File>,
}

fn directory(parent: &File, name: &str) -> Result<File> {
    Ok(openat(parent, name, READ | OFlags::DIRECTORY, Mode::empty())?.into())
}

fn sources(dir: &File, slot: Option<Slot>) -> Result<BTreeMap<String, File>> {
    let mut files = BTreeMap::new();
    let mut add = |parent: &File, prefix: &str, name: &str, optional: bool| -> Result<()> {
        let file = match openat(parent, name, READ, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) if optional => return Ok(()),
            result => File::from(result?),
        };
        ensure!(file.metadata()?.is_file(), "expected regular file");
        files.insert(format!("{prefix}{name}"), file);
        Ok(())
    };
    add(dir, "", "disk", false)?;
    add(dir, "", "tpm-state", true)?;
    if let Some(slot) = slot {
        let checkpoint = directory(dir, slot.name())?;
        add(&checkpoint, "checkpoint/", "disk", false)?;
        add(&checkpoint, "checkpoint/", "tpm-state", true)?;
        let state = directory(&checkpoint, "state")?;
        for entry in Dir::read_from(&state)? {
            let entry = entry?;
            let name = entry.file_name().to_str()?;
            if matches!(name, "." | "..") {
                continue;
            }
            ensure!(
                !name.contains(['\\', ':']) && !name.chars().any(char::is_control),
                "invalid state filename"
            );
            add(&state, "checkpoint/state/", name, false)?;
        }
    }
    Ok(files)
}

impl Snapshot {
    pub fn capture(vm: &Vm) -> Result<Self> {
        ensure!(!vm.live.running, "stop first");
        let dir = directory(&File::open(root())?, &vm.id)?;
        let mut files = sources(&dir, vm.checkpoint)?;
        for file in files.values_mut() {
            let clone = File::from(openat(
                &dir,
                ".",
                OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?);
            ioctl_ficlone(&clone, &*file).context("snapshotting export")?;
            *file = clone;
        }
        Ok(Self {
            vm: vm.resource(),
            files,
        })
    }

    pub fn stream(self, mut output: impl Write) -> Result<()> {
        send(&mut output, &Item::Begin { vm: &self.vm })?;
        let mut buf = vec![0; CHUNK];
        for (path, file) in self.files {
            let size = file.metadata()?.len();
            send(&mut output, &Item::File { path: &path, size })?;
            let mut offset = 0;
            while offset < size {
                offset = match seek(&file, SeekFrom::Data(offset)) {
                    Ok(pos) => pos,
                    Err(rustix::io::Errno::NXIO) => break,
                    Err(e) => return Err(e.into()),
                };
                let end = seek(&file, SeekFrom::Hole(offset))?;
                ensure!(offset < end && end <= size, "invalid export extent");
                while offset < end {
                    let len = (end - offset).min(CHUNK as u64) as usize;
                    let data = &mut buf[..len];
                    file.read_exact_at(data, offset)?;
                    send(&mut output, &Item::Data { offset, data })?;
                    offset += len as u64;
                }
            }
            send(&mut output, &Item::EndFile)?;
        }
        send(output, &Item::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{MemfdFlags, memfd_create};
    use serde_cbor::Value as Cbor;
    use std::os::unix::fs::symlink;

    #[test]
    fn sparse_sequence() -> Result<()> {
        let disk = File::from(memfd_create("disk", MemfdFlags::CLOEXEC)?);
        let start = 1u64 << 33;
        disk.write_all_at(&vec![7; CHUNK + 4096], start)?;
        disk.set_len(start * 2)?;
        let snapshot = Snapshot {
            vm: json!({"vm":"test"}),
            files: BTreeMap::from([("disk".into(), disk)]),
        };
        let mut bytes = vec![];
        snapshot.stream(&mut bytes)?;
        let mut input = &bytes[..];
        assert_eq!(
            recv::<Value>(&mut input)?,
            json!({"type":"begin","vm":{"vm":"test"}})
        );
        assert_eq!(
            recv::<Value>(&mut input)?,
            json!({"type":"file","path":"disk","size":start*2})
        );
        for (offset, len) in [(start, CHUNK), (start + CHUNK as u64, 4096)] {
            let item: BTreeMap<String, Cbor> = recv(&mut input)?;
            assert_eq!(item["type"], Cbor::Text("data".into()));
            assert_eq!(item["offset"], Cbor::Integer(offset.into()));
            assert!(item["data"] == Cbor::Bytes(vec![7; len]));
        }
        assert_eq!(recv::<Value>(&mut input)?, json!({"type":"end_file"}));
        assert_eq!(recv::<Value>(&mut input)?, json!({"type":"done"}));
        assert!(input.is_empty());
        Ok(())
    }

    #[test]
    fn only_active_regular_files() -> Result<()> {
        let base = env::temp_dir().join(random(12)?);
        fs::create_dir(&base)?;
        let dir = File::open(&base)?;
        let active = base.join("checkpoint-b");
        let state = active.join("state");
        fs::create_dir_all(&state)?;
        symlink("checkpoint-b", base.join("checkpoint-a"))?;
        for name in [
            "disk",
            "tpm-state",
            "checkpoint-b/disk",
            "checkpoint-b/tpm-state",
            "checkpoint-b/state/ram",
            "checkpoint-b/state/vm",
            "checkpoint-b/state/memory-ranges",
            "checkpoint-b/state/config.json",
            "serial",
        ] {
            File::create(base.join(name))?;
        }
        assert_eq!(sources(&dir, None)?.len(), 2);
        assert_eq!(
            sources(&dir, Some(Slot::B))?
                .into_keys()
                .collect::<Vec<_>>(),
            [
                "checkpoint/disk",
                "checkpoint/state/config.json",
                "checkpoint/state/memory-ranges",
                "checkpoint/state/ram",
                "checkpoint/state/vm",
                "checkpoint/tpm-state",
                "disk",
                "tpm-state"
            ]
        );
        assert!(sources(&dir, Some(Slot::A)).is_err());
        symlink("ram", state.join("link"))?;
        assert!(sources(&dir, Some(Slot::B)).is_err());
        fs::remove_file(base.join("tpm-state"))?;
        assert_eq!(sources(&dir, None)?.len(), 1);
        symlink("missing", base.join("tpm-state"))?;
        assert!(sources(&dir, None).is_err());
        fs::remove_dir_all(base)?;
        Ok(())
    }

    #[test]
    fn disconnected_reader_aborts_stream() -> Result<()> {
        let (writer, reader) = UnixStream::pair()?;
        drop(reader);
        let snapshot = Snapshot {
            vm: json!({}),
            files: BTreeMap::new(),
        };
        assert!(snapshot.stream(writer).is_err());
        Ok(())
    }
}
