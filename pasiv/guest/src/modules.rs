//! Preload common drivers before the shared checkpoint. The same
//! modprobe indexes serve early boot, kernel requests and manual late loads.
use anyhow::{Result, ensure};
use rustix::{mount, system};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    os::{fd::AsRawFd, unix::fs::FileExt},
    process::Command,
};

fn load(name: &str) -> Result<()> {
    let status = Command::new("/sbin/modprobe").args(["--", name]).status()?;
    ensure!(status.success(), "modprobe {name}: {status}");
    Ok(())
}

pub fn preload(cmdline: &str) -> Result<OsString> {
    for name in fs::read_to_string("/boot-modules")?.split_whitespace() {
        load(name)?;
    }
    for arg in cmdline.split_whitespace() {
        match arg {
            "pasiv.kvm=intel" => load("kvm-intel")?,
            "pasiv.kvm=amd" => load("kvm-amd")?,
            _ => (),
        }
    }
    system::init_module(&fs::read("/lifecycle.ko")?, c"")?;
    fs::remove_file("/lifecycle.ko")?;

    // Register the driver only. Binding it here would cache the template
    // disk's contents and geometry in every clone.
    fs::write("/sys/bus/virtio/drivers_autoprobe", "0")?;
    load("virtio_blk")?;
    fs::write("/sys/bus/virtio/drivers_autoprobe", "1")?;
    // The boot disk is the only virtio block device at checkpoint time.
    for entry in fs::read_dir("/sys/bus/virtio/devices")? {
        let entry = entry?;
        if fs::read_to_string(entry.path().join("device"))?.trim() == "0x0002" {
            return Ok(entry.file_name());
        }
    }
    anyhow::bail!("missing virtio boot disk")
}

pub fn reseed(seed: &str) -> Result<()> {
    ensure!(
        seed.len() == 64 && seed.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid boot seed"
    );
    fs::write("/sys/module/lifecycle/parameters/fork_seed", seed)?;
    Ok(())
}

pub fn resume(seed: &str, disk: &OsStr) -> Result<()> {
    reseed(seed)?;
    fs::write("/sys/bus/virtio/drivers_probe", disk.as_encoded_bytes())?;
    Ok(())
}

// The signature is a hint only. The filesystem driver validates the volume.
pub fn filesystem(device: &str) -> Option<&'static str> {
    let disk = File::open(device).ok()?;
    let mut buf = [0; 8];
    for (name, offset, magic) in [
        ("xfs", 0, b"XFSB".as_slice()),
        ("ext4", 1080, b"\x53\xef"),
        ("btrfs", 65600, b"_BHRfS_M"),
    ] {
        let bytes = &mut buf[..magic.len()];
        if disk.read_exact_at(bytes, offset).is_ok() && bytes == magic {
            return Some(name);
        }
    }
    None
}

fn directory() -> Result<String> {
    Ok(format!(
        "/lib/modules/{}",
        system::uname().release().to_str()?
    ))
}

pub fn open() -> Result<File> {
    Ok(File::open(directory()?)?)
}

// Resolve distro symlinks (e.g. /lib -> /usr/lib) inside the new root.
// Only mount this kernel's directory. Keep the image's other releases intact.
pub fn expose(modules: File) -> Result<()> {
    let path = directory()?;
    fs::create_dir_all(&path)?;
    mount::mount_bind(format!("/proc/self/fd/{}", modules.as_raw_fd()), path)?;
    // Minimal images often have no /sbin/modprobe. Use our static BusyBox
    // both for explicit loads and for kernel requests such as fs-overlay.
    std::os::unix::fs::symlink("busybox", "/run/modprobe")?;
    fs::write("/proc/sys/kernel/modprobe", "/run/modprobe")?;
    Ok(())
}
