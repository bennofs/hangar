use super::*;

pub fn clear(v: &Vm) -> Result<()> {
    for name in ["block", "block.next"] {
        let path = v.dir().join(name);
        if path.try_exists()? {
            fs::remove_file(path)?;
        }
    }
    let dir = v.dir().join("pins");
    if dir.try_exists()? {
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}

pub fn prepare(v: &mut Vm, restore: bool) -> Result<()> {
    let _guard = volumes::lock()?;
    clear(v)?;
    let dir = v.dir().join("pins");
    for mode in ["ro", "rw"] {
        fs::create_dir_all(dir.join(mode))?;
    }
    let disk = volumes::pin(v, &v.machine.disk, "disk", &v.dir())?;
    v.live.devices = BTreeMap::from([("disk".into(), disk)]);
    for (slot, r) in &v.machine.pmem_links {
        let id = format!("slot{slot}");
        let a = volumes::pin(v, r, &id, &dir)?;
        v.live.devices.insert(id, a);
    }
    if restore {
        for (id, a) in &mut v.live.devices {
            let saved = v
                .live
                .saved_devices
                .get(id)
                .context("checkpoint device layout changed")?;
            a.pci.clone_from(&saved.pci);
            ensure!(
                a == saved,
                "checkpoint device {id} changed size, access or volume"
            );
        }
        ensure!(
            v.live.devices.len() == v.live.saved_devices.len(),
            "checkpoint device removed"
        );
    }
    Ok(())
}

// Imported disks can be resized by another supervisor. Sample the live
// length under the same lock as its capacity notification. Keep shared
// locks until the VMM and owned files have both been captured.
pub fn checkpoint(v: &mut Vm) -> Result<Vec<File>> {
    let _guard = volumes::lock()?;
    let dir = v.dir();
    let mut pins = Vec::new();
    for (id, a) in &mut v.live.devices {
        let path = if id == "disk" {
            dir.join("block")
        } else {
            dir.join("pins").join(&a.path(id)[1..])
        };
        let file = File::open(path)?;
        file.lock_shared()?;
        let size = file.metadata()?.len();
        if id == "disk" {
            a.size = size;
        } else {
            ensure!(
                a.size == size,
                "reattach {id} after resizing before a full checkpoint"
            );
        }
        pins.push(file);
    }
    Ok(pins)
}

pub fn ch_config(id: &str, a: &Attachment) -> Value {
    json!({"id":id,"file":a.path(id),"discard_writes":a.ro})
}

fn scan(v: &Vm, rescan: bool) -> Result<BTreeSet<String>> {
    Ok(serde_json::from_str(&guest(v, Guest::PmemScan(rescan))?)?)
}

fn attach(v: &Vm, id: &str, a: &Attachment) -> Result<Option<String>> {
    if v.machine.boot.backend == Backend::Firecracker {
        let before = scan(v, false)?;
        api(
            v,
            "PUT",
            &format!("/pmem/{id}"),
            json!({"id":id,"path_on_host":a.path(id),"read_only":a.ro}),
        )?;
        let after = scan(v, true)?;
        let mut added = after.difference(&before);
        let bdf = added
            .next()
            .context("pmem not found after PCI rescan")?
            .clone();
        ensure!(added.next().is_none(), "ambiguous PCI rescan");
        Ok(Some(bdf))
    } else {
        api(v, "PUT", "/api/v1/vm.add-pmem", ch_config(id, a))?;
        Ok(None)
    }
}

pub fn attach_all(v: &mut Vm) -> Result<()> {
    for (id, a) in v.live.devices.clone() {
        if id != "disk" {
            let pci = attach(v, &id, &a)?;
            v.live.devices.get_mut(&id).unwrap().pci = pci;
        }
    }
    Ok(())
}

fn detach(v: &Vm, id: &str, a: &Attachment) -> Result<()> {
    let pin = v.dir().join("pins").join(&a.path(id)[1..]);
    if v.machine.boot.backend == Backend::Firecracker {
        guest(
            v,
            Guest::PmemRemove(a.pci.clone().context("missing pmem PCI address")?),
        )?;
        api(v, "DELETE", &format!("/pmem/{id}"), Value::Null)?;
    } else {
        api(v, "PUT", "/api/v1/vm.remove-device", json!({"id":id}))?;
    }
    // Cloud Hypervisor only requests ACPI ejection. Keep the pin until the
    // guest has acknowledged removal and the VMM has unmapped the device.
    let maps = verify(v)?.join("maps");
    let watch = v.live.watch.as_ref().context("missing VMM watch")?;
    let path = a.path(id);
    while fs::read_to_string(&maps)?
        .lines()
        .any(|line| line.ends_with(&path))
    {
        ensure!(
            !watch.wait_exit(Duration::from_millis(20))?,
            "VMM exited during pmem ejection"
        );
    }
    fs::remove_file(pin)?;
    Ok(())
}

pub fn resize_disk(v: &Vm, size: u64) -> Result<()> {
    if v.machine.boot.backend == Backend::Firecracker {
        api(
            v,
            "PATCH",
            "/drives/d0",
            json!({"drive_id":"d0","path_on_host":"/disk0"}),
        )?;
    } else {
        api(
            v,
            "PUT",
            "/api/v1/vm.resize-disk",
            json!({"id":"d0","desired_size":size}),
        )?;
    }
    Ok(())
}

pub fn update(v: &Vm, next: &mut Vm, touched: &mut bool) -> Result<()> {
    let dir = v.dir().join("pins");
    // Check access, sizes and slot replacements before touching a running guest.
    for (slot, r) in &next.machine.pmem_links {
        if v.machine.pmem_links.get(slot) == Some(r) {
            continue;
        }
        let id = format!("slot{slot}");
        let (path, _) = volumes::resolve(next, r)?;
        let size = path.metadata()?.len();
        if v.machine.boot.backend == Backend::CloudHypervisor {
            ensure!(
                size.is_multiple_of(2 << 20),
                "Cloud Hypervisor pmem requires a multiple of 2 MiB"
            );
        }
        if let Some(old) = v.live.devices.get(&id) {
            ensure!(
                size >= dir.join(&old.path(&id)[1..]).metadata()?.len(),
                "smaller pmem replacement"
            );
        }
    }
    if v.machine.disk != next.machine.disk {
        let (path, ro) = volumes::resolve(next, &next.machine.disk)?;
        let size = path.metadata()?.len();
        let staged = v.dir().join("block.next");
        fs::hard_link(path, &staged)?;
        *touched = true;
        pmem::disk(v, &staged, ro)?;
        resize_disk(v, size)?;
        fs::rename(&staged, v.dir().join("block"))?;
        // rename is a no-op for two hard links to the same inode.
        if staged.try_exists()? {
            fs::remove_file(staged)?;
        }
        let mut reference = next.machine.disk.clone();
        if reference.vm.as_ref() == Some(&v.id) {
            reference.vm = None;
        }
        next.live.devices.insert(
            "disk".into(),
            Attachment {
                reference,
                ro,
                size,
                pci: None,
            },
        );
    }
    for (slot, r) in &v.machine.pmem_links {
        if next.machine.pmem_links.get(slot) != Some(r) {
            let id = format!("slot{slot}");
            *touched = true;
            detach(v, &id, &v.live.devices[&id])?;
            next.live.devices.remove(&id);
        }
    }
    for (slot, r) in &next.machine.pmem_links {
        if v.machine.pmem_links.get(slot) != Some(r) {
            let id = format!("slot{slot}");
            *touched = true;
            let mut a = volumes::pin(next, r, &id, &dir)?;
            a.pci = attach(next, &id, &a)?;
            next.live.devices.insert(id, a);
        }
    }
    Ok(())
}
