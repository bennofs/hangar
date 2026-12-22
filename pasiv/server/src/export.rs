//! Capture under the VM lock. Anonymous reflinks survive rename and unlink,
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
        let exported = if prefix.ends_with("volumes/") {
            &name[7..]
        } else {
            name
        };
        files.insert(format!("{prefix}{exported}"), file);
        Ok(())
    };
    fn owned(dir: &File) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let file = entry.file_name().to_str()?;
            if let Some(name) = file.strip_prefix("volume-") {
                ensure!(
                    volumes::name_ok(name) && name != "root",
                    "invalid volume name"
                );
                names.push(file.to_owned());
            }
        }
        Ok(names)
    }
    add(dir, "", "disk", true)?;
    for file in owned(dir)? {
        add(dir, "volumes/", &file, false)?;
    }
    add(dir, "", "tpm-state", true)?;
    if let Some(slot) = slot {
        let checkpoint = directory(dir, slot.name())?;
        add(&checkpoint, "checkpoint/", "disk", true)?;
        for file in owned(&checkpoint)? {
            add(&checkpoint, "checkpoint/volumes/", &file, false)?;
        }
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
        ensure!(!vm.live.observed.running, "stop first");
        if !vm.machine.exportable {
            return Ok(Self {
                vm: vm.resource(),
                files: BTreeMap::new(),
            });
        }
        let dir = directory(&File::open(root())?, vm.storage())?;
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
            for_data(&file, size, 1, &mut buf, |offset, data| {
                send(&mut output, &Item::Data { offset, data })
            })?;
            send(&mut output, &Item::EndFile)?;
        }
        send(output, &Item::Done)
    }
}

// Round extents outwards for hashing so allocation boundaries cannot
// affect the block stream. Each aligned block is visited at most once.
fn for_data(
    file: &File,
    size: u64,
    align: u64,
    buf: &mut [u8],
    mut visit: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut offset = 0;
    while offset < size {
        let start = match seek(file, SeekFrom::Data(offset)) {
            Ok(pos) => pos,
            Err(rustix::io::Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        let end = seek(file, SeekFrom::Hole(start))?;
        ensure!(start < end && end <= size, "invalid file extent");
        offset = start / align * align;
        let end = end.next_multiple_of(align).min(size);
        while offset < end {
            let len = (end - offset).min(buf.len() as u64) as usize;
            file.read_exact_at(&mut buf[..len], offset)?;
            visit(offset, &buf[..len])?;
            offset += len as u64;
        }
    }
    Ok(())
}

fn file_hash(file: &File, buf: &mut [u8]) -> Result<blake3::Hash> {
    const BLOCK: usize = 4096;
    let size = file.metadata()?.len();
    let mut hash = blake3::Hasher::new();
    hash.update(&size.to_le_bytes());
    for_data(file, size, BLOCK as u64, buf, |offset, data| {
        for (i, block) in data.chunks(BLOCK).enumerate() {
            if block.iter().any(|&b| b != 0) {
                hash.update(&(offset + (i * BLOCK) as u64).to_le_bytes());
                hash.update(block);
            }
        }
        Ok(())
    })?;
    Ok(hash.finalize())
}

pub fn vm_hash(vm: &Vm) -> Result<String> {
    ensure!(vm.state == "stopped", "stop first");
    let mut hash = blake3::Hasher::new_derive_key("pasiv VM contents v1");
    let mut buf = vec![0; CHUNK];
    let dir = directory(&File::open(root())?, vm.storage())?;
    let files = sources(&dir, vm.checkpoint)?;
    // Frozen is local lifecycle policy, retained by replace.
    let mut contents = vm.machine.clone();
    contents.frozen = false;
    for volume in contents.volumes.values_mut() {
        volume.id.clear();
    }
    let mut saved = vm.live.observed.saved_devices.clone();
    for a in saved.values_mut().filter(|a| a.reference.vm.is_none()) {
        a.id.clear();
    }
    hash.update(&serde_cbor::to_vec(&(
        &contents,
        vm.live.observed.saved_mode,
        &saved,
        files.len(),
    ))?);
    for (path, file) in files {
        hash.update(&serde_cbor::to_vec(&path)?);
        hash.update(file_hash(&file, &mut buf)?.as_bytes());
    }
    Ok(hash.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{MemfdFlags, memfd_create};
    use serde_cbor::Value as Cbor;
    use std::os::unix::fs::symlink;

    #[test]
    fn sparse_hash_is_independent_of_allocation() -> Result<()> {
        let disk = File::from(memfd_create("disk", MemfdFlags::CLOEXEC)?);
        let size = (1u64 << 40) + 7;
        disk.set_len(size)?;
        let mut buf = vec![0; CHUNK];
        let empty = file_hash(&disk, &mut buf)?;
        disk.write_all_at(&[0; 8192], 0)?;
        assert_eq!(empty, file_hash(&disk, &mut buf)?);
        disk.write_all_at(&[1], size - 1)?;
        let last = file_hash(&disk, &mut buf)?;
        assert_ne!(empty, last);
        disk.write_all_at(&[0], size - 1)?;
        disk.write_all_at(&[1], 6)?;
        assert_ne!(last, file_hash(&disk, &mut buf)?);
        disk.write_all_at(&[0], 6)?;
        assert_eq!(empty, file_hash(&disk, &mut buf)?);
        disk.set_len(size - 1)?;
        assert_ne!(empty, file_hash(&disk, &mut buf)?);
        Ok(())
    }

    #[test]
    fn metadata_only_export() -> Result<()> {
        let mut v = Vm::new("test", serde_json::from_value(json!({"exportable":false}))?)?;
        let vm = &mut v;
        vm.checkpoint = Some(Slot::A);
        vm.live.observed.saved_mode = Some(BootMode::Initrd);
        vm.live.observed.running = true;
        assert!(matches!(Snapshot::capture(vm), Err(e) if e.to_string() == "stop first"));
        vm.live.observed.running = false;

        let mut bytes = vec![];
        Snapshot::capture(vm)?.stream(&mut bytes)?;
        let mut input = &bytes[..];
        let begin = recv::<Value>(&mut input)?;
        assert_eq!(begin, json!({"type":"begin","vm":vm.resource()}));
        assert_eq!(begin["vm"]["spec"]["exportable"], false);
        assert_eq!(begin["vm"]["status"]["checkpoint"], "full");
        assert_eq!(recv::<Value>(&mut input)?, json!({"type":"done"}));
        assert!(input.is_empty());
        Ok(())
    }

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
        fs::remove_file(base.join("tpm-state"))?;
        fs::remove_file(base.join("disk"))?;
        fs::remove_file(state.join("link"))?;
        File::create(base.join("volume-data"))?;
        File::create(active.join("volume-old"))?;
        File::create(base.join("block"))?;
        let files = sources(&dir, Some(Slot::B))?;
        assert!(files.contains_key("volumes/data"));
        assert!(files.contains_key("checkpoint/volumes/old"));
        assert!(!files.contains_key("disk") && !files.contains_key("block"));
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
