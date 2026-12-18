//! Local-only export. Read immutable files, never mount guest filesystems.
use super::*;
use rustix::fs::{self as rfs, SeekFrom as Offset};
use std::io::{Seek, SeekFrom};

fn sparse(src: &Path, mut out: &File, size: Option<u64>) -> Result<()> {
    let mut input = File::open(src)?;
    let len = input.metadata()?.len();
    let end = size.unwrap_or(len);
    ensure!(end <= len, "invalid export size");
    out.set_len(end)?;
    let mut pos = 0;
    while pos < end {
        let start = match rfs::seek(&input, Offset::Data(pos)) {
            Err(rustix::io::Errno::NXIO) => break,
            result => result?,
        };
        if start >= end {
            break;
        }
        pos = rfs::seek(&input, Offset::Hole(start))?.min(end);
        ensure!(pos > start, "invalid disk extent");
        input.seek(SeekFrom::Start(start))?;
        out.seek(SeekFrom::Start(start))?;
        ensure!(
            io::copy(&mut Read::by_ref(&mut input).take(pos - start), &mut out)? == pos - start,
            "short export"
        );
    }
    out.sync_all()?;
    Ok(())
}
fn disks(src: &Path, dst: &Path) -> Result<()> {
    for name in ["disk", "tpm-state"] {
        let input = src.join(name);
        if name == "disk" || input.try_exists()? {
            sparse(&input, &File::create_new(dst.join(name))?, None)?;
        }
    }
    Ok(())
}

fn export_checkpoint(src: &Path, dir: &Path, vm: &Value) -> Result<()> {
    let slot = match vm["status"]["checkpoint_slot"].as_str() {
        Some(slot @ ("a" | "b")) => slot,
        _ => bail!("invalid checkpoint slot"),
    };
    disks(src, dir)?;
    serde_json::to_writer_pretty(File::create_new(dir.join("settings.json"))?, vm)?;
    let checkpoint = src.join(format!("checkpoint-{slot}"));
    let out = dir.join("checkpoint");
    fs::create_dir(&out)?;
    disks(&checkpoint, &out)?;
    let state = out.join("state");
    fs::create_dir(&state)?;
    for entry in fs::read_dir(checkpoint.join("state"))? {
        let entry = entry?;
        sparse(
            &entry.path(),
            &File::create_new(state.join(entry.file_name()))?,
            None,
        )?;
    }
    Ok(())
}

pub fn export(api: &Api, p: &Value, path: &Path) -> Result<()> {
    ensure!(
        api.inlet.local(),
        "export requires a loopback Inlet on the Pasiv host"
    );
    ensure!(
        p["spec"]["frozen"] == true && p["vms"].as_array().is_some_and(|v| v.len() == 1),
        "expected a single-VM frozen image"
    );
    let vm = &p["vms"][0];
    let id = vm["vm"].as_str().context("missing VM ID")?;
    ensure!(
        id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid VM ID"
    );
    let src = Path::new("/var/lib/pasiv").join(id);
    let parent = path.parent().context("missing destination")?;
    let verify = || -> Result<()> {
        let current = api.call("get", json!({"kind":"pod","id":p["pod"]}))?;
        ensure!(
            current["generation"] == p["generation"] && current["vms"] == p["vms"],
            "image changed during export"
        );
        Ok(())
    };
    if vm["status"]["checkpoint"] != true {
        let out = tempfile::NamedTempFile::new_in(parent)?;
        sparse(&src.join("disk"), out.as_file(), p["size"].as_u64())?;
        verify()?;
        out.persist_noclobber(path)?;
    } else {
        let tmp = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in(parent)?;
        let dir = tmp.path();
        export_checkpoint(&src, dir, vm)?;
        verify()?;
        rfs::renameat_with(rfs::CWD, dir, rfs::CWD, path, rfs::RenameFlags::NOREPLACE)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_current_disk_and_active_checkpoint_separately() -> Result<()> {
        let src = tempfile::tempdir()?;
        let dst = tempfile::tempdir()?;
        let vm = json!({"status":{"checkpoint":true,"checkpoint_slot":"b"}});
        fs::write(src.path().join("disk"), b"current")?;
        let checkpoint = src.path().join("checkpoint-b");
        fs::create_dir_all(checkpoint.join("state"))?;
        fs::write(checkpoint.join("disk"), b"old")?;
        fs::write(checkpoint.join("tpm-state"), b"tpm")?;
        fs::write(checkpoint.join("state/ram"), b"memory")?;
        export_checkpoint(src.path(), dst.path(), &vm)?;
        for (path, expected) in [
            ("disk", "current"),
            ("checkpoint/disk", "old"),
            ("checkpoint/tpm-state", "tpm"),
            ("checkpoint/state/ram", "memory"),
        ] {
            assert_eq!(fs::read_to_string(dst.path().join(path))?, expected);
        }
        Ok(())
    }
}
