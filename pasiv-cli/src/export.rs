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
    let vm = c.find(target)?;
    let id = vm["vm"].as_str().context("Pasiv did not return a VM ID")?;
    let raw_size = if vm["spec"]["frozen"] == true {
        c.describe(vm)["size"].as_u64()
    } else {
        None
    };
    let stream = c.api.open("export", json!({"vm":id}))?;
    extract(&mut BufReader::new(stream), id, raw_size, path)
        .with_context(|| format!("Could not export {target} to {}", path.display()))
}

fn volume_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn state_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
}

fn checkpoint_file(path: &str) -> bool {
    matches!(path, "tpm-state" | "disk")
        || path
            .strip_prefix("volumes/")
            .is_some_and(|name| name != "root" && volume_name(name))
        || path.strip_prefix("state/").is_some_and(state_name)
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

fn extract(input: &mut impl Read, id: &str, raw_size: Option<u64>, path: &Path) -> Result<()> {
    let Item::Begin { vm } = recv_limited(input, 64 << 20)? else {
        bail!("Pasiv did not send the export details")
    };
    ensure!(vm["vm"] == id, "The export belongs to a different VM");
    let settings_only = vm["spec"]["exportable"] == false;
    let entries = vm["status"]["checkpoints"]
        .as_array()
        .context("Invalid checkpoint list")?;
    let spec = &vm["spec"];
    let volumes = spec["volumes"]
        .as_object()
        .context("Invalid exported volume table")?;
    let raw = spec["frozen"] == true
        && volumes.len() == 1
        && volumes.contains_key("root")
        && spec["disk"]["volume"] == "root"
        && spec["disk"]["vm"].is_null();
    let mut expected = std::collections::BTreeSet::new();
    if !settings_only {
        for name in volumes.keys() {
            ensure!(volume_name(name), "Invalid exported volume name {name:?}");
            let file = if name == "root" {
                "disk".to_owned()
            } else {
                format!("volumes/{name}")
            };
            expected.insert(file);
        }
    }
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(
            path.parent()
                .context("Choose a destination file or directory")?,
        )?;
    let dir = tmp.path();
    let mut checkpoints = std::collections::BTreeSet::new();
    if !settings_only {
        for entry in entries {
            let id = entry["id"].as_str().context("missing checkpoint ID")?;
            ensure!(
                id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid checkpoint ID"
            );
            ensure!(
                matches!(entry["kind"].as_str(), Some("disk" | "full")),
                "invalid checkpoint kind"
            );
            let name = format!("checkpoint-{id}");
            ensure!(checkpoints.insert(name.clone()), "duplicate checkpoint ID");
            fs::create_dir_all(dir.join(name).join("state"))?;
        }
    }
    if !settings_only && volumes.keys().any(|name| name != "root") {
        fs::create_dir(dir.join("volumes"))?;
    }
    loop {
        match recv_limited(input, 512 << 10)? {
            Item::File { path, size } => {
                let saved = path
                    .split_once('/')
                    .filter(|(dir, _)| checkpoints.contains(*dir));
                ensure!(
                    !settings_only
                        && (expected.remove(&path)
                            || path == "tpm-state"
                            || saved.is_some_and(|(_, file)| checkpoint_file(file))),
                    "Pasiv sent an unexpected file name {path:?}"
                );
                // Checkpoint volumes may differ from the current set.
                if let Some((name, file)) = saved
                    && file.starts_with("volumes/")
                {
                    fs::create_dir_all(dir.join(name).join("volumes"))?;
                }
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
    ensure!(expected.is_empty(), "Missing exported files: {expected:?}");
    let source = if !raw
        || settings_only
        || !checkpoints.is_empty()
        || dir.join("tpm-state").try_exists()?
    {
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
    fn begin(id: &str, checkpoints: Value) -> Cbor {
        frame(
            json!({"type":"begin","vm":{"vm":id,"spec":{"frozen":true,"volumes":{"root":{}},"disk":{"volume":"root"}},"status":{"checkpoints":checkpoints}}}),
        )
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
        extract(&mut stream.as_slice(), "v", Some(4), path)
    }

    #[test]
    fn raw_length_and_tpm_only_directory_never_clobber() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        let done = frame(json!({"type":"done"}));
        let mut items = vec![
            begin("v", json!([])),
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
        let vm = json!({"vm":"v","spec":{"exportable":false,"volumes":{"root":{}}},"status":{"checkpoints":[{"id":"1234567890abcdef12345678","kind":"full"}]}});
        let header = frame(json!({"type":"begin","vm":vm}));
        let done = frame(json!({"type":"done"}));
        assert!(unpack(&path, std::slice::from_ref(&header)).is_err());
        for name in [
            "disk",
            "tpm-state",
            "checkpoint-1234567890abcdef12345678/disk",
            "checkpoint-1234567890abcdef12345678/state/memory",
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
                begin(
                    "v",
                    json!([{"id":"1234567890abcdef12345678","kind":"disk"}]),
                ),
                file("disk"),
                end.clone(),
                file("checkpoint-1234567890abcdef12345678/disk"),
                end,
                frame(json!({"type":"done"})),
            ],
        )?;
        assert!(
            path.join("checkpoint-1234567890abcdef12345678/disk")
                .is_file()
        );
        assert_eq!(
            fs::read_dir(path.join("checkpoint-1234567890abcdef12345678/state"))?.count(),
            0
        );
        Ok(())
    }

    #[test]
    fn only_owned_volumes_are_required_and_checkpoints_have_their_own_set() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        let done = frame(json!({"type":"done"}));
        let header = frame(
            json!({"type":"begin","vm":{"vm":"v","status":{"checkpoints":[{"id":"1234567890abcdef12345678","kind":"disk"}]},
            "spec":{"volumes":{"work.img":{}},"disk":{"volume":"root","vm":"peer"}}}}),
        );
        assert!(unpack(&path, &[header.clone(), done.clone()]).is_err());
        for unexpected in ["disk", "volumes/other", "volumes/../disk"] {
            assert!(
                unpack(
                    &path,
                    &[
                        header.clone(),
                        file("volumes/work.img"),
                        end.clone(),
                        file(unexpected),
                        end.clone(),
                        done.clone()
                    ]
                )
                .is_err()
            );
        }
        unpack(
            &path,
            &[
                header,
                file("volumes/work.img"),
                end.clone(),
                file("checkpoint-1234567890abcdef12345678/volumes/old"),
                end,
                done,
            ],
        )?;
        assert!(!path.join("disk").exists());
        assert!(path.join("volumes/work.img").is_file());
        assert!(
            path.join("checkpoint-1234567890abcdef12345678/volumes/old")
                .is_file()
        );
        Ok(())
    }

    #[test]
    fn frozen_multi_volume_exports_keep_the_whole_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        let header = frame(
            json!({"type":"begin","vm":{"vm":"v","status":{"checkpoints":[]},
            "spec":{"frozen":true,"volumes":{"root":{},"data":{}},"disk":{"volume":"root"}}}}),
        );
        unpack(
            &path,
            &[
                header,
                file("disk"),
                end.clone(),
                file("volumes/data"),
                end,
                frame(json!({"type":"done"})),
            ],
        )?;
        assert_eq!(fs::metadata(path.join("disk"))?.len(), 8);
        assert!(path.join("volumes/data").is_file());
        assert!(path.join("settings.json").is_file());
        Ok(())
    }

    #[test]
    fn invalid_or_interrupted_streams_leave_no_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dest = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        let done = frame(json!({"type":"done"}));
        for (header, tail) in [
            (begin("other", json!([])), vec![end.clone(), done.clone()]),
            (begin("v", json!([])), vec![end.clone()]),
            (begin("v", json!([])), vec![done.clone()]),
            (
                begin("v", json!([])),
                vec![end.clone(), file("disk"), end.clone(), done.clone()],
            ),
            (
                begin("v", json!([])),
                vec![data(7), end.clone(), done.clone()],
            ),
            (
                begin("v", json!([])),
                vec![data(u64::MAX), end.clone(), done.clone()],
            ),
            (
                begin("v", json!([])),
                vec![data(2), data(3), end.clone(), done.clone()],
            ),
            (
                begin("v", json!([])),
                vec![
                    frame(json!({"type":"data","offset":0,"data":[1]})),
                    end.clone(),
                    done.clone(),
                ],
            ),
            (
                begin("v", json!([])),
                vec![end, frame(json!({"error":"failed"})), done],
            ),
        ] {
            let mut items = vec![header, file("disk")];
            items.extend(tail);
            assert!(unpack(&dest, &items).is_err());
            assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        }
        for path in [
            "volumes/..",
            "volumes/../x",
            "volumes/root",
            "volumes/.hidden",
            "volumes/a/b",
            "/disk",
            "../disk",
            "settings.json",
            "state/..",
            "state/../x",
            "state/x\\y",
            "state/",
            "state/x:y",
        ] {
            assert!(!checkpoint_file(path));
        }
        Ok(())
    }
}
