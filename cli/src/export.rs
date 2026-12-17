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
pub fn export(api: &Api, p: &Value, path: &Path) -> Result<()> {
    ensure!(
        api.path == Path::new("/run/pasiv.sock"),
        "export requires the local system daemon"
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
        let current = api.call("get", json!({"pod":p["pod"]}))?;
        ensure!(
            current["generation"] == p["generation"] && current["vms"] == p["vms"],
            "image changed during export"
        );
        Ok(())
    };
    if vm["status"]["saved"] != true {
        let out = tempfile::NamedTempFile::new_in(parent)?;
        sparse(&src.join("disk"), out.as_file(), p["size"].as_u64())?;
        verify()?;
        out.persist_noclobber(path)?;
    } else {
        let tmp = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in(parent)?;
        let dir = tmp.path();
        sparse(
            &src.join("disk"),
            &File::create_new(dir.join("disk"))?,
            None,
        )?;
        serde_json::to_writer_pretty(File::create_new(dir.join("settings.json"))?, vm)?;
        fs::create_dir(dir.join("state"))?;
        for entry in fs::read_dir(src.join("state"))? {
            let entry = entry?;
            sparse(
                &entry.path(),
                &File::create_new(dir.join("state").join(entry.file_name()))?,
                None,
            )?;
        }
        verify()?;
        rfs::renameat_with(rfs::CWD, dir, rfs::CWD, path, rfs::RenameFlags::NOREPLACE)?;
    }
    Ok(())
}
