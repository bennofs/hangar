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
    let id = vm["vm"].as_str().context("missing VM ID")?;
    let raw_size = if pod["spec"]["frozen"] == true && pod["vms"][0]["vm"] == id {
        c.describe(pod)["size"].as_u64()
    } else {
        None
    };
    let stream = c.api.open("export", json!({"vm":id}))?;
    extract(&mut BufReader::new(stream), id, &pod["pod"], raw_size, path)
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
                    "invalid export extent"
                );
                file.write_all_at(&bytes, offset)?;
                end = offset + bytes.len() as u64;
            }
            Item::EndFile {} => return Ok(file.sync_all()?),
            _ => bail!("expected export bytes or end_file"),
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
        bail!("missing export header")
    };
    ensure!(vm["vm"] == id && vm["pod"] == *pod, "wrong VM in export");
    let checkpoint = vm["status"]["checkpoint"]
        .as_bool()
        .context("missing checkpoint status")?;
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(path.parent().context("missing destination")?)?;
    let dir = tmp.path();
    if checkpoint {
        fs::create_dir_all(dir.join("checkpoint/state"))?;
    }
    loop {
        match recv_limited(input, 512 << 10)? {
            Item::File { path, size } => {
                ensure!(
                    valid_path(&path, checkpoint),
                    "unexpected export path {path:?}"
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
            _ => bail!("expected export file or done"),
        }
    }

    let disk = dir.join("disk");
    ensure!(disk.is_file(), "missing disk");
    let source = if checkpoint || dir.join("tpm-state").try_exists()? {
        ensure!(
            !checkpoint || dir.join("checkpoint/disk").is_file(),
            "missing checkpoint disk"
        );
        serde_json::to_writer_pretty(File::create_new(dir.join("settings.json"))?, &vm)?;
        dir
    } else {
        if let Some(size) = raw_size {
            ensure!(size <= disk.metadata()?.len(), "invalid raw disk length");
            File::options().write(true).open(&disk)?.set_len(size)?;
        }
        &disk
    };
    renameat_with(CWD, source, CWD, path, RenameFlags::NOREPLACE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_cbor::{Value as Cbor, value::to_value};

    fn frame(value: Value) -> Cbor {
        to_value(value).unwrap()
    }
    fn begin(id: &str, checkpoint: bool) -> Cbor {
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
            begin("v", false),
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
    fn invalid_or_interrupted_streams_leave_no_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dest = temp.path().join("out");
        let end = frame(json!({"type":"end_file"}));
        let done = frame(json!({"type":"done"}));
        for (header, tail) in [
            (begin("other", false), vec![end.clone(), done.clone()]),
            (begin("v", true), vec![end.clone(), done.clone()]),
            (begin("v", false), vec![end.clone()]),
            (begin("v", false), vec![done.clone()]),
            (
                begin("v", false),
                vec![end.clone(), file("disk"), end.clone(), done.clone()],
            ),
            (begin("v", false), vec![data(7), end.clone(), done.clone()]),
            (
                begin("v", false),
                vec![data(u64::MAX), end.clone(), done.clone()],
            ),
            (
                begin("v", false),
                vec![data(2), data(3), end.clone(), done.clone()],
            ),
            (
                begin("v", false),
                vec![
                    frame(json!({"type":"data","offset":0,"data":[1]})),
                    end.clone(),
                    done.clone(),
                ],
            ),
            (
                begin("v", false),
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
