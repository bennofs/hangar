use super::*;

impl Vm {
    pub(super) fn desired(&mut self, current: Vm) -> Result<()> {
        if self.is_idle() && current.is_idle() && self.storage() != current.storage() {
            *self = current;
            return capacity(self);
        }
        ensure!(
            self.live.boot_id == current.live.boot_id && self.storage() == current.storage(),
            "stale supervisor"
        );
        self.machine = current.machine;
        self.generation = current.generation;
        self.lease = current.lease;
        self.cpu_weight = current.cpu_weight;
        self.live.errors = current.live.errors;
        self.live.applied_generation = current.live.applied_generation;
        self.live.owned = current.live.owned;
        self.live.storage_revision = current.live.storage_revision;
        capacity(self)
    }

    fn settings(&mut self) -> Result<()> {
        let target = (self.machine.memory_mib, self.machine.balloon_mib);
        if self.live.settings == Some(target) {
            return Ok(());
        }
        if let Some((memory_mib, balloon_mib)) = self.live.settings.take() {
            if balloon_mib != target.1 {
                self.live.observed.oom = false;
                if let Some(w) = &self.live.watch {
                    w.oom_reported();
                }
            }
            runtime::memory::update(self, memory_mib, balloon_mib)?;
        } else {
            runtime::memory::apply(self)?;
            runtime::memory::set_balloon(self)?;
            runtime::memory::read_balloon(self);
        }
        self.live.settings = Some(target);
        Ok(())
    }

    fn network(&mut self, watch: Option<&coordination::Watch>) -> Result<()> {
        let boot = self.booting();
        let uplink = self.machine.uplink;
        let old = self.live.network.clone();
        let links;
        {
            let _guard = network::lock()?;
            // A peer may have changed its offer while we waited for the network lock.
            links = if let Some(watch) = watch
                && let Some(links) = watch.current_links()?
            {
                links.clone()
            } else {
                let (snapshot, current) = coordination::watch(&self.id)?.context("VM deleted")?;
                check_generation(self.generation, current.generation)?;
                snapshot.links
            };
            if !boot
                && !(uplink == Access::None && self.lease.is_some())
                && old
                    .as_ref()
                    .is_some_and(|(a, l)| *a == uplink && *l == links)
            {
                return Ok(());
            }
            // A partial host or guest update invalidates the cached topology,
            // even if the next request cancels back to the old configuration.
            self.live.network = None;
            let was = old.as_ref().map(|(access, _)| *access != Access::None);
            let host = uplink != Access::None;
            // Resetting a peer TAP would discard the ingress selector even
            // when its existing veth pair is already correct after recovery.
            let reset = was.map_or(host || self.lease.is_some(), |attached| attached != host);
            if self.machine.boot.interfaces > 0 && reset {
                network::disconnect(self)?;
                if host {
                    network::configure_tap(self, self.lease.context("missing lease")?)?;
                    network::attach(self)?;
                }
            } else if host && !boot {
                network::policy(self)?;
            }
            network::wire(self, &links)?;
        }
        if uplink == Access::None && self.lease.is_some() {
            coordination::report(self, Report::ReleaseLease)?;
        }
        if boot
            || old.as_ref().is_none_or(|(a, l)| {
                (*a == Access::None) != (uplink == Access::None)
                    || l.get("0") != links.get("0")
                    || l.keys().any(|k| k.starts_with("0."))
                        != links.keys().any(|k| k.starts_with("0."))
            })
        {
            guest_link(self, &links)?;
        }
        self.live.network = Some((uplink, links));
        Ok(())
    }

    fn subsystem(&mut self, key: &str, apply: impl FnOnce(&mut Self) -> Result<()>) {
        match apply(self) {
            Ok(()) => {
                self.live.errors.remove(key);
            }
            Err(e) => {
                self.live.errors.insert(key.into(), diagnostic(&e));
            }
        }
    }

    pub(super) fn reconcile(
        &mut self,
        busy: bool,
        watch: Option<&coordination::Watch>,
    ) -> Result<()> {
        let boot = self.booting();
        let before = self.status();
        let running = self.live.observed.running
            && (boot || (self.cpu_weight != 0 && self.state == "running"));
        if running {
            if self.live.deferred_recovery {
                runtime::recover_settings(self)?;
            }
            self.subsystem("memory", Self::settings);
            self.subsystem("network", |v| v.network(watch));
        }
        if !busy && !boot {
            let _lock = if self.is_idle() && self.live.owned != self.machine.volumes {
                let f = File::open(self.dir())?;
                f.lock()?;
                Some(f)
            } else {
                None
            };
            self.subsystem("volumes", volumes::reconcile);
            if running {
                self.subsystem("disk", runtime::devices::disk);
                if self.live.transition.is_none() {
                    self.subsystem("pmem_links", runtime::devices::pmems);
                }
                if self.live.transition.is_some() {
                    // A lost VMM response cannot prove which backing is live.
                    self.shutdown()?;
                    return Ok(());
                }
            }
        }
        if self.live.errors.is_empty()
            && (running || self.is_idle())
            && (!busy || self.live.owned == self.machine.volumes && self.devices_match())
        {
            self.live.applied_generation = self.generation;
        }
        let after = self.status();
        if !boot && after != before {
            coordination::report(self, Report::Status(after))?;
        }
        Ok(())
    }
}
