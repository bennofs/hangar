use super::*;
use coordination::DeviceOutcome;

pub fn prepare(v: &mut Vm, start: &Start) -> Result<()> {
    coordination::report(v, Report::BootBegin(v.machine.volumes.clone()))?;
    if let Start::Restore(_, checkpoint) = start {
        for (id, a) in &mut v.live.devices {
            let saved = checkpoint
                .devices
                .get(id)
                .context("checkpoint device layout changed")?;
            a.pci.clone_from(&saved.pci);
            ensure!(
                a == saved,
                "checkpoint device {id} changed size, access or volume"
            );
        }
        ensure!(
            v.live.devices.len() == checkpoint.devices.len(),
            "checkpoint device removed"
        );
    }
    Ok(())
}

// Hold shared file locks until the VMM and owned storage have both been captured.
pub fn checkpoint(v: &mut Vm) -> Result<Vec<File>> {
    let _guard = volumes::lock()?;
    let mut pins = Vec::new();
    for (id, a) in &v.live.devices {
        let file = File::open(a.pin(v, id))?;
        file.lock_shared()?;
        ensure!(
            a.size == file.metadata()?.len(),
            "match {id} to the backing size before a full checkpoint"
        );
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
    let watch = v.runtime.watch.as_ref().context("missing VMM watch")?;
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
    Ok(())
}

fn resize_disk(v: &Vm, size: u64) -> Result<()> {
    if v.machine.boot.backend == Backend::Firecracker {
        api(
            v,
            "PATCH",
            "/drives/d0",
            json!({"drive_id":"d0","size_bytes":size}),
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

fn change(v: &mut Vm, slot: &str) -> Result<()> {
    coordination::report(v, Report::Begin(slot.into()))?;
    let tr = v.live.transition.as_ref().context("missing reservation")?;
    let pci = if slot == "disk" {
        resize_disk(v, tr.device.size)?;
        None
    } else if tr.detach {
        detach(v, slot, &tr.device)?;
        None
    } else {
        attach(v, slot, &tr.device)?
    };
    coordination::report(
        v,
        Report::Finish(tr.operation.clone(), DeviceOutcome::Applied(pci)),
    )
}

pub fn disk(v: &mut Vm) -> Result<()> {
    if v.live.devices["disk"].reference == v.machine.targets.disk {
        return Ok(());
    }
    change(v, "disk")
}

pub fn pmems(v: &mut Vm) -> Result<()> {
    for id in v.live.devices.keys().cloned().collect::<Vec<_>>() {
        if let Some(slot) = id.strip_prefix("slot")
            && !v.machine.targets.pmem_links.contains_key(slot)
        {
            change(v, &id)?;
        }
    }
    let slots = v
        .machine
        .targets
        .pmem_links
        .keys()
        .map(|slot| format!("slot{slot}"))
        .collect::<Vec<_>>();
    for id in slots {
        if !v.live.devices.contains_key(&id) {
            change(v, &id)?;
        }
    }
    Ok(())
}
