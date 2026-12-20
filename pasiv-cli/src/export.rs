//! Extract one supervisor snapshot without exposing partial output.
use super::*;
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Item {
    Begin {
        vm: Value,
    },
    File {
        path: String,
        size: u64,
    },
    Data {
        offset: u64,
        data: serde_cbor::Value,
    },
    EndFile {},
    Done {},
}

pub fn export(c: &Catalog, target: &str, path: &Path) -> Result<()> {
    let (pod, vm) = c.find_vm(target)?;
    let id = vm["vm"].as_str().context("Pasiv did not return a VM ID")?;
    let raw_size = if pod["spec"]["frozen"] == true && pod["vms"][0]["vm"] == id {
        c.describe(pod)["size"].as_u64()
    } else {
        None
    };
    let stream = c.api.open("export", json!({"vm":id}))?;
    extract(&mut BufReader::new(stream), id, &pod["pod"], raw_size, path)
        .with_context(|| format!("Could not export {target} to {}", path.display()))
}

fn valid_path(path: &str, checkpoint: bool) -> bool {
    match path {
        "disk" | "tpm-state" => true,
        "checkpoint/disk" | "checkpoint/tpm-state" => checkpoint,
        _ => {
            checkpoint
                && path.strip_prefix("checkpoint/state/").is_some_and(|name| {
                    !matches!(name, "" | "." | "..")
                        && !name.contains(['/', '\\', ':'])
                        && !name.chars().any(char::is_control)
                })
        }
    }
}

fn receive_file(input: &mut impl Read, file: File, size: u64) -> Result<()> {
    file.set_len(size)?;
    let mut end = 0;
    loop {
        match recv_limited(input, 512 << 10)? {
            Item::Data {
                offset,
                data: serde_cbor::Value::Bytes(bytes),
            } => {
                ensure!(
                    (1..=256 * 1024).contains(&bytes.len())
                        && offset >= end
                        && offset <= size
                        && bytes.len() as u64 <= size - offset,
                    "The exported file contains overlapping or out-of-range data"
                );
                file.write_all_at(&bytes, offset)?;
                end = offset + bytes.len() as u64;
            }
            Item::EndFile {} => return Ok(file.sync_all()?),
            _ => bail!("Pasiv sent unexpected data before the file was complete"),
        }
    }
}

fn extract(
    input: &mut impl Read,
    id: &str,
    pod: &Value,
    raw_size: Option<u64>,
    path: &Path,
) -> Result<()> {
    let Item::Begin { vm } = recv_limited(input, 64 << 20)? else {
        bail!("Pasiv did not send the export details")
    };
    ensure!(
        vm["vm"] == id && vm["pod"] == *pod,
        "The export belongs to a different VM"
    );
    let settings_only = vm["spec"]["exportable"] == false;
    let checkpoint = match vm["status"]["checkpoint"].as_str() {
        Some("none") => false,
        Some("disk" | "full") => !settings_only,
        _ => bail!("Pasiv returned an invalid checkpoint type"),
    };
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(
            path.parent()
                .context("Choose a destination file or directory")?,
        )?;
    let dir = tmp.path();
    if checkpoint {
        fs::create_dir_all(dir.join("checkpoint/state"))?;
    }
    loop {
        match recv_limited(input, 512 << 10)? {
            Item::File { path, size } => {
                ensure!(
                    !settings_only && valid_path(&path, checkpoint),
                    "Pasiv sent an unexpected file name {path:?}"
                );
                // Exclusive creation rejects duplicate names, including filesystem aliases.
                let file = File::options()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join(path))?;
                receive_file(input, file, size)?;
            }
            Item::Done {} => break,
            _ => bail!("Pasiv sent an unexpected message between files"),
        }
    }

    let disk = dir.join("disk");
    ensure!(
        settings_only || disk.is_file(),
        "The export did not include a disk"
    );
    let source = if settings_only || checkpoint || dir.join("tpm-state").try_exists()? {
        ensure!(
            !checkpoint || dir.join("checkpoint/disk").is_file(),
            "The export did not include the checkpoint disk"
        );
        serde_json::to_writer_pretty(File::create_new(dir.join("settings.json"))?, &vm)?;
        dir
    } else {
        if let Some(size) = raw_size {
            ensure!(
                size <= disk.metadata()?.len(),
                "The exported disk is smaller than expected"
            );
            File::options().write(true).open(&disk)?.set_len(size)?;
        }
        &disk
    };
    renameat_with(CWD, source, CWD, path, RenameFlags::NOREPLACE).map_err(|err| {
        if err == rustix::io::Errno::EXIST {
            anyhow::anyhow!("The destination already exists. Choose a new path")
        } else {
            anyhow::Error::from(io::Error::from(err))
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_cbor::{Value as Cbor, value::to_value};

    fn frame(value: Value) -> Cbor {
        to_value(value).unwrap()
    }
    fn begin(id: &str, checkpoint: &str) -> Cbor {
        frame(json!({"type":"begin","vm":{"vm":id,"pod":"p","status":{"checkpoint":checkpoint}}}))
    }
    fn file(path: &str) -> Cbor {
        frame(json!({"type":"file","path":path,"size":8}))
    }
    fn data(offset: u64) -> Cbor {
        let mut item = frame(json!({"type":"data","offset":offset}));
        let Cbor::Map(map) = &mut item else {
            unreachable!()
        };
        map.insert(Cbor::Text("data".into()), Cbor::Bytes(vec![1, 2]));
        item
    }
    fn unpack(path: &Path, items: &[Cbor]) -> Result<()> {
        let mut stream = Vec::new();
        for item in items {
            serde_cbor::to_writer(&mut stream, item)?;
        }
        extract(&mut stream.as_slice(), "v", &json!("p"), Some(4), path)
    }

    #[test]
    fn raw_length_and_tpm_only_directory_never_clobber() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        let done = frame(json!({"type":"done"}));
        let mut items = vec![
            begin("v", "none"),
            file("disk"),
            data(1),
            end.clone(),
            done.clone(),
        ];
        unpack(&path, &items)?;
        assert!(unpack(&path, &items).is_err());
        assert_eq!(fs::read(&path)?, [0, 1, 2, 0]);
        fs::remove_file(&path)?;
        items.pop();
        items.extend([file("tpm-state"), data(0), end, done]);
        unpack(&path, &items)?;
        assert!(unpack(&path, &items).is_err());
        assert_eq!(fs::metadata(path.join("disk"))?.len(), 8);
        assert_eq!(&fs::read(path.join("tpm-state"))?[..2], &[1, 2]);
        assert!(path.join("settings.json").is_file());
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn non_exportable_vm_keeps_only_settings_even_with_a_checkpoint() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("out");
        let vm =
            json!({"vm":"v","pod":"p","spec":{"exportable":false},"status":{"checkpoint":"full"}});
        let header = frame(json!({"type":"begin","vm":vm}));
        let done = frame(json!({"type":"done"}));
        assert!(unpack(&path, std::slice::from_ref(&header)).is_err());
        for name in [
            "disk",
            "tpm-state",
            "checkpoint/disk",
            "checkpoint/state/memory",
        ] {
            let items = [
                header.clone(),
                file(name),
                frame(json!({"type":"end_file"})),
                done.clone(),
            ];
            assert!(unpack(&path, &items).is_err());
            assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        }
        unpack(&path, &[header, done])?;
        assert_eq!(fs::read_dir(&path)?.count(), 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(path.join("settings.json"))?)?,
            vm
        );
        Ok(())
    }

    #[test]
    fn disk_checkpoint_exports_without_memory_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        unpack(
            &path,
            &[
                begin("v", "disk"),
                file("disk"),
                end.clone(),
                file("checkpoint/disk"),
                end,
                frame(json!({"type":"done"})),
            ],
        )?;
        assert!(path.join("checkpoint/disk").is_file());
        assert_eq!(fs::read_dir(path.join("checkpoint/state"))?.count(), 0);
        Ok(())
    }

    #[test]
    fn invalid_or_interrupted_streams_leave_no_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dest = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        let done = frame(json!({"type":"done"}));
        for (header, tail) in [
            (begin("other", "none"), vec![end.clone(), done.clone()]),
            (begin("v", "full"), vec![end.clone(), done.clone()]),
            (begin("v", "none"), vec![end.clone()]),
            (begin("v", "none"), vec![done.clone()]),
            (
                begin("v", "none"),
                vec![end.clone(), file("disk"), end.clone(), done.clone()],
            ),
            (begin("v", "none"), vec![data(7), end.clone(), done.clone()]),
            (
                begin("v", "none"),
                vec![data(u64::MAX), end.clone(), done.clone()],
            ),
            (
                begin("v", "none"),
                vec![data(2), data(3), end.clone(), done.clone()],
            ),
            (
                begin("v", "none"),
                vec![
                    frame(json!({"type":"data","offset":0,"data":[1]})),
                    end.clone(),
                    done.clone(),
                ],
            ),
            (
                begin("v", "none"),
                vec![end, frame(json!({"error":"failed"})), done],
            ),
        ] {
            let mut items = vec![header, file("disk")];
            items.extend(tail);
            assert!(unpack(&dest, &items).is_err());
            assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        }
        for path in [
            "/disk",
            "../disk",
            "settings.json",
            "checkpoint/state/..",
            "checkpoint/state/../x",
            "checkpoint/state/x\\y",
            "checkpoint/state/",
            "checkpoint/state/x:y",
        ] {
            assert!(!valid_path(path, true));
        }
        Ok(())
    }
}
