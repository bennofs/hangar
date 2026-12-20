use super::*;

fn managed(vm: &Value) -> bool {
    vm["status"]["running"] == true
        && !matches!(vm["status"]["boot"].as_str(), Some("uefi" | "windows"))
}

fn eligible(vm: &Value) -> bool {
    let spec = &vm["spec"];
    spec["backend"] == "firecracker"
        && spec["checkpoint"] == "full"
        && spec["balloon_mib"] == 0
        && vm["status"]["balloon_mib"] == 0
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
        self.mutate("update", vm, json!({"spec":spec}))
    }

    fn restore_memory(&self, changed: &Value, original: u64) -> Result<()> {
        if self.set_memory(changed, original).is_err() {
            // Another writer may have changed an unrelated field, or the reply
            // may have been lost. Only replace our own temporary target.
            let latest = self.call("get", json!({"kind":"vm","id":changed["vm"]}))?;
            if latest["spec"]["memory_mib"] == changed["spec"]["memory_mib"] {
                self.set_memory(&latest, original)?;
            }
        }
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
            Ok(changed) => changes.push((changed, original)),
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

    pub fn checkpoint(&self, pod: &Value, compact: bool) -> Result<()> {
        let members = pod["vms"].as_array().context("Missing pod members")?;
        for vm in members.iter().filter(|vm| managed(vm)) {
            self.mutate("sync", vm, json!({}))?;
        }
        let mut changes = Vec::new();
        let mut result = (|| -> Result<()> {
            if compact {
                for vm in members.iter().filter(|vm| managed(vm) && eligible(vm)) {
                    self.compact(vm, &mut changes)?;
                }
            }
            self.mutate("checkpoint", pod, json!({}))?;
            Ok(())
        })();
        for (vm, original) in changes.into_iter().rev() {
            if let Err(e) = self.restore_memory(&vm, original) {
                let message = format!(
                    "Could not restore {} to {original} MiB: {}",
                    vm["vm"],
                    error::message(&e)
                );
                result = match result {
                    Ok(()) => Err(anyhow::anyhow!(message)),
                    Err(previous) => Err(previous.context(message)),
                };
            }
        }
        result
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
