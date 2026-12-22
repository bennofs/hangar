use super::*;
use coordination::DeviceOutcome;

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
    v.live.devices = v
        .desired_devices()
        .map(|(slot, r)| {
            let device = volumes::describe(v, r, &slot)?;
            Ok((slot, device))
        })
        .collect::<Result<_>>()?;
    if restore {
        for (id, a) in &mut v.live.devices {
            let saved = v
                .live
                .observed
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
            v.live.devices.len() == v.live.observed.saved_devices.len(),
            "checkpoint device removed"
        );
    }
    coordination::report(
        v,
        Report::BootBegin(v.live.devices.clone(), v.machine.volumes.clone()),
    )?;
    for (slot, a) in &v.live.devices {
        volumes::pin(v, a, slot, true)?;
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
    for (id, a) in &v.live.devices {
        let path = if id == "disk" {
            dir.join("block")
        } else {
            dir.join("pins").join(&a.path(id)[1..])
        };
        let file = File::open(path)?;
        file.lock_shared()?;
        let size = file.metadata()?.len();
        if id == "disk" {
            ensure!(a.size == size, "disk resize pending");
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

fn change(v: &mut Vm, slot: &str, reference: Option<&VolumeRef>) -> Result<()> {
    let operation = random(12)?;
    let mut device;
    {
        let _lock = volumes::lock()?;
        device = match reference {
            Some(r) => volumes::describe(v, r, slot)?,
            None => v.live.devices[slot].clone(),
        };
        if reference.is_some() && v.live.devices.get(slot) == Some(&device) {
            return Ok(());
        }
        let tr = volumes::Transition {
            slot: slot.into(),
            operation: operation.clone(),
            device: device.clone(),
            detach: reference.is_none(),
        };
        coordination::report(v, Report::Begin(tr))?;
        if reference.is_some()
            && let Err(e) = volumes::pin(v, &device, slot, false)
        {
            coordination::report(v, Report::Finish(operation, DeviceOutcome::Cancelled))?;
            return Err(e);
        }
    }
    if slot == "disk" {
        let staged = v.dir().join("block.next");
        pmem::disk(v, &staged, device.ro)?;
        resize_disk(v, device.size)?;
        fs::rename(&staged, v.dir().join("block"))?;
        if staged.try_exists()? {
            fs::remove_file(staged)?;
        }
    } else if reference.is_none() {
        detach(v, slot, &device)?;
    } else {
        device.pci = attach(v, slot, &device)?;
    }
    coordination::report(
        v,
        Report::Finish(operation, DeviceOutcome::Applied(device.pci)),
    )
}

pub fn disk(v: &mut Vm) -> Result<()> {
    change(v, "disk", Some(&v.machine.disk.clone()))
}

pub fn pmems(v: &mut Vm) -> Result<()> {
    for id in v.live.devices.keys().cloned().collect::<Vec<_>>() {
        if let Some(slot) = id.strip_prefix("slot")
            && !v.machine.pmem_links.contains_key(slot)
        {
            change(v, &id, None)?;
        }
    }
    for (slot, r) in v.machine.pmem_links.clone() {
        let id = format!("slot{slot}");
        if !v.live.devices.contains_key(&id) {
            change(v, &id, Some(&r))?;
        }
    }
    Ok(())
}
