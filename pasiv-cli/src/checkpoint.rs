use super::*;

fn managed(vm: &Value) -> bool {
    vm["status"]["state"] == "running"
        && !matches!(vm["status"]["boot"].as_str(), Some("uefi" | "windows"))
}

fn eligible(vm: &Value) -> bool {
    let spec = &vm["spec"];
    spec["backend"] == "firecracker" && spec["balloon_mib"] == 0 && vm["status"]["balloon_mib"] == 0
}

fn target_mib(metrics: &Value, configured: u64) -> Option<u64> {
    let actual = metrics["actual_bytes"].as_u64()? >> 20;
    let stats = metrics["untrusted_guest"].as_str()?;
    let mib = |key| {
        let mut fields = stats
            .lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_whitespace();
        let kib = fields.next()?.parse::<u64>().ok()?;
        (fields.next()? == "kB").then_some(kib / 1024)
    };
    let total = mib("MemTotal:")?;
    let available = mib("MemAvailable:")?;
    if available > total || total > actual {
        return None;
    }
    // Reserve room for allocations and migration, reclaiming whole Linux blocks.
    let reserve = 128.max((total - available) / 4);
    let reclaim = available.saturating_sub(reserve);
    let target = 512.max(actual.saturating_sub(reclaim).next_multiple_of(128));
    (target < actual && (configured == 0 || target < configured)).then_some(target)
}

impl Api {
    fn set_memory(&self, vm: &Value, mib: u64) -> Result<Value> {
        let mut spec = vm["spec"].clone();
        spec["memory_mib"] = json!(mib);
        self.submit("update", vm, json!({"spec":spec}))
    }

    fn restore_memory(&self, changed: &Value, original: u64) -> Result<()> {
        let restored = match self.set_memory(changed, original) {
            Ok(vm) => vm,
            Err(_) => {
                // Another writer may have changed an unrelated field, or the reply
                // may have been lost. Only replace our own temporary target.
                let latest = self.call("get", json!({"kind":"vm","id":changed["vm"]}))?;
                if latest["spec"]["memory_mib"] != changed["spec"]["memory_mib"] {
                    return Ok(());
                }
                self.set_memory(&latest, original)?
            }
        };
        self.wait_applied(restored)?;
        Ok(())
    }

    fn compact(&self, vm: &Value, changes: &mut Vec<(Value, u64)>) -> Result<()> {
        let original = vm["spec"]["memory_mib"]
            .as_u64()
            .context("Missing memory target")?;
        let metrics = self.mutate("metrics", vm, json!({}))?;
        let Some(target) = target_mib(&metrics, original) else {
            return Ok(());
        };
        match self.set_memory(vm, target) {
            Ok(changed) => {
                // Even a failed reconciliation leaves the reduced target in the spec.
                changes.push((changed.clone(), original));
                self.wait_applied(changed)?;
            }
            Err(e) if error::temporary(&e) => {
                // A lost response can hide a committed update. Recover only
                // the expected next generation with the exact requested spec.
                let current = self
                    .call("get", json!({"kind":"vm","id":vm["vm"]}))
                    .with_context(|| {
                        format!(
                            "{}. Check memory target for {}",
                            error::message(&e),
                            vm["vm"]
                        )
                    })?;
                let mut expected = vm["spec"].clone();
                expected["memory_mib"] = json!(target);
                let generation = vm["generation"].as_u64().context("Missing VM generation")?;
                if current["generation"].as_u64() == generation.checked_add(1)
                    && current["spec"] == expected
                {
                    changes.push((current, original));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    pub fn checkpoint(
        &self,
        vms: &[&Value],
        kind: &str,
        compact: bool,
        volumes: Option<&[String]>,
    ) -> Result<()> {
        ensure!(!compact || kind == "full", "--compact requires --kind full");
        #[derive(Serialize)]
        struct Reference<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            vm: Option<&'a str>,
            volume: &'a str,
        }
        let selected = volumes.map(|names| {
            names
                .iter()
                .map(|name| {
                    let (vm, volume) = name
                        .split_once('/')
                        .map_or((None, name.as_str()), |(id, volume)| (Some(id), volume));
                    Reference { vm, volume }
                })
                .collect::<Vec<_>>()
        });
        let mut ids = std::collections::HashSet::new();
        for vm in vms {
            let id = vm["vm"].as_str().context("Missing VM ID")?;
            ensure!(ids.insert(id), "Duplicate checkpoint target {id}");
            for reference in selected.as_deref().unwrap_or_default() {
                let volume = reference.volume;
                if let Some(owner) = reference.vm {
                    let status = &vm["status"];
                    let devices = std::iter::once(&status["disk"]).chain(
                        status["pmem_links"]
                            .as_object()
                            .into_iter()
                            .flat_map(|slots| slots.values()),
                    );
                    ensure!(
                        devices.into_iter().any(|device| {
                            let r = &device["reference"];
                            r["volume"] == volume
                                && !owner.is_empty()
                                && r["vm"].as_str().is_some_and(|id| {
                                    id.trim_start_matches('0')
                                        .eq_ignore_ascii_case(owner.trim_start_matches('0'))
                                })
                        }),
                        "{id}: unknown attached import {owner}/{volume}"
                    );
                } else {
                    ensure!(
                        vm["spec"]["volumes"][volume].is_object(),
                        "{id}: unknown volume {volume}"
                    );
                }
            }
            if vms.len() > 1 {
                ensure!(
                    matches!(vm["status"]["state"].as_str(), Some("running" | "paused")),
                    "{id} must be running or paused for a coordinated checkpoint"
                );
            }
        }
        for vm in vms.iter().filter(|vm| managed(vm)) {
            self.mutate("sync", vm, json!({}))?;
        }

        let mut changes = Vec::new();
        let mut paused = Vec::new();
        let mut streams = Vec::new();
        let mut errors = Vec::new();
        let prepare = (|| -> Result<()> {
            if compact {
                for vm in vms.iter().filter(|vm| managed(vm) && eligible(vm)) {
                    self.compact(vm, &mut changes)?;
                }
            }
            // A single running VM is paused and resumed by its supervisor.
            if vms.len() > 1 {
                for &vm in vms.iter().filter(|vm| vm["status"]["state"] == "running") {
                    let result = self.mutate("pause", vm, json!({}));
                    if result.is_ok() || result.as_ref().is_err_and(error::temporary) {
                        paused.push(vm);
                    }
                    result?;
                }
            }
            // Open every stream before waiting for any capture.
            for vm in vms {
                let mut request = json!({"vm":vm["vm"],"kind":kind});
                if let Some(refs) = &selected {
                    request["volumes"] = json!(refs);
                }
                let stream = self.open("checkpoint", request)?;
                streams.push((&vm["vm"], BufReader::new(stream)));
            }
            Ok(())
        })();
        if let Err(e) = prepare {
            errors.push(error::message(&e));
        }

        // Even after a partial failure, wait for every submitted capture to settle.
        streams.retain_mut(|(id, reader)| {
            match recv::<Value>(reader) {
                Ok(frame) if frame["type"] == "captured" => return true,
                Ok(_) => errors.push(format!("{id}: expected capture confirmation")),
                Err(e) => errors.push(format!("{id}: {}", error::message(&e))),
            }
            false
        });
        for vm in paused {
            if let Err(e) = self.mutate("resume", vm, json!({})) {
                errors.push(format!(
                    "Could not resume {}: {}",
                    vm["vm"],
                    error::message(&e)
                ));
            }
        }
        for (vm, original) in changes.into_iter().rev() {
            if let Err(e) = self.restore_memory(&vm, original) {
                errors.push(format!(
                    "Could not restore {} to {original} MiB: {}",
                    vm["vm"],
                    error::message(&e)
                ));
            }
        }
        for (id, mut reader) in streams {
            match recv::<Value>(&mut reader) {
                Ok(frame) if frame["type"] == "done" && frame["vm"]["vm"] == *id => {
                    match frame["checkpoint"].as_str() {
                        Some(saved) if !saved.is_empty() => println!("{saved}"),
                        _ => errors.push(format!("{id}: missing checkpoint ID")),
                    }
                }
                Ok(_) => errors.push(format!("{id}: invalid checkpoint completion")),
                Err(e) => errors.push(format!("{id}: {}", error::message(&e))),
            }
        }
        ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reclaim_only_whole_blocks_with_headroom() {
        let target = |total: u64, available: u64, configured| {
            target_mib(
                &json!({
                    "actual_bytes":1024 << 20,
                    "untrusted_guest":format!("MemTotal: {} kB\nMemAvailable: {} kB", total*1024, available*1024)
                }),
                configured,
            )
        };
        assert_eq!(target(960, 900, 0), Some(512));
        assert_eq!(target(960, 400, 0), Some(768));
        assert_eq!(target(960, 400, 640), None);
        assert_eq!(target(960, 250, 0), None);
        assert_eq!(target(960, 970, 0), None);
        assert_eq!(target(1100, 900, 0), None);
        assert_eq!(target_mib(&json!({"actual_bytes":1024 << 20}), 0), None);
    }
}
