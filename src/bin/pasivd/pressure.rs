//! Host pressure is sampled outside the catalog lock. Targets are advisory:
//! neither a successful balloon request nor memory.high proves pages were freed.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Recover,
    Hold,
    Reclaim,
    Critical,
}

#[derive(Debug)]
pub struct Busy;
impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("host memory pressure: retry later")
    }
}
impl std::error::Error for Busy {}

struct Host {
    available: u64,
    critical: u64,
    total: u64,
    stalled: bool,
    thrashing: bool,
}

impl Host {
    fn read(reserve: u32) -> Result<Self> {
        let info = fs::read_to_string("/proc/meminfo")?;
        let psi = match fs::read_to_string("/proc/pressure/memory") {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        Self::parse(&info, &psi, reserve)
    }

    fn parse(info: &str, psi: &str, reserve: u32) -> Result<Self> {
        let mib = |key| -> Result<u64> {
            let value = info
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(|v| v.split_whitespace().next())
                .context("missing memory counter")?;
            Ok(value.parse::<u64>()? / 1024)
        };
        let total = mib("MemTotal:")?;
        let available = mib("MemAvailable:")?;
        ensure!(total > 0 && available <= total, "invalid memory counters");
        let psi = if psi.is_empty() {
            MemoryPsi::default()
        } else {
            MemoryPsi::parse(psi).context("invalid PSI counters")?
        };
        Ok(Self {
            total,
            available,
            critical: u64::from(reserve).max(total / 20),
            stalled: demand(Some(psi)) == Demand::High,
            thrashing: psi.full >= 5.0,
        })
    }

    fn level(&self) -> Level {
        // Leave hysteresis above the reserve even on small hosts.
        if self.thrashing || self.available <= self.critical {
            Level::Critical
        } else if self.stalled || self.available < self.critical + self.total / 20 {
            Level::Reclaim
        } else if self.available > self.critical + self.total * 15 / 100 {
            Level::Recover
        } else {
            Level::Hold
        }
    }

    fn admit(&self, pending: u64) -> Result<()> {
        ensure!(
            !self.thrashing && self.available.saturating_sub(pending) > self.critical,
            Busy
        );
        Ok(())
    }
}

pub fn admit(reserve: u32, pending: u64) -> Result<()> {
    Host::read(reserve)?.admit(pending)
}

pub fn recent(sample: Option<(Instant, MemoryPsi)>) -> Option<MemoryPsi> {
    let (at, psi) = sample?;
    (at.elapsed() < Duration::from_secs(6)).then_some(psi)
}

// Keep guest I/O off the host pressure loop. Old agents close unknown requests.
pub fn sample_guests(st: &Store) {
    loop {
        let keys: Vec<_> = st
            .state
            .lock()
            .unwrap()
            .objects
            .iter()
            .filter(|(_, o)| o.slot.is_some())
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            st.locks.try_write(&key, || {
                let Some(o) = running(st, &key) else { return };
                let reading = runtime::memory_psi(st, &o).map(|p| (Instant::now(), p));
                if let Some(obj) = st.state.lock().unwrap().objects.get_mut(&key) {
                    obj.memory_psi = reading;
                }
            });
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn running(st: &Store, key: &str) -> Option<Object> {
    st.state
        .lock()
        .unwrap()
        .objects
        .get(key)
        .filter(|o| o.slot.is_some())
        .cloned()
}

// A full stall affects every runnable task. Use the same thresholds as the
// host and a wide neutral band so noisy readings don't reverse a transfer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Demand {
    Low,
    Normal,
    High,
}

fn demand(psi: Option<MemoryPsi>) -> Demand {
    match psi {
        Some(p) if p.some >= 5.0 || p.full >= 1.0 => Demand::High,
        Some(p) if p.some < 1.0 && p.full < 0.2 => Demand::Low,
        _ => Demand::Normal,
    }
}

struct Budget {
    key: String,
    id: String,
    current: Option<u32>,
    max: u32,
    demand: Demand,
}

impl Budget {
    fn step(&self) -> u32 {
        (self.max / 16).max(16)
    }

    fn target(&self, level: Level, floor: u32) -> Option<u32> {
        let current = self.current?;
        let step = self.step();
        let target = match (level, self.demand) {
            (Level::Critical, _) => current.saturating_sub(step * 4),
            (Level::Reclaim, Demand::High) => current.saturating_sub(step / 4),
            (Level::Reclaim, _) => current.saturating_sub(step),
            (Level::Recover, Demand::High) => current.saturating_add(step * 2),
            (Level::Recover, _) => current.saturating_add(step),
            (Level::Hold, _) => current,
        };
        Some(target.clamp(floor.min(self.max), self.max))
    }

    // Revalidate after locking. A restart can reuse the same id.
    fn matches(&self, o: &Object) -> bool {
        o.id == self.id && o.memory_mib == self.max && o.memory_target_mib == self.current
    }

    fn apply_locked(&self, st: &Store, o: &Object, target: Option<u32>) -> bool {
        let result = match target {
            Some(n) => runtime::set_memory_target(st, o, n).map(|_| n),
            None => runtime::memory_target(st, o),
        };
        if let Err(e) = &result {
            eprintln!("memory pressure update for {}: {e}", o.id);
        }
        let applied = result.is_ok();
        // Re-read after a timeout, restart or memory snapshot restore.
        if let Some(obj) = st.state.lock().unwrap().objects.get_mut(&self.key) {
            obj.memory_target_mib = result.ok();
        }
        applied
    }

    fn apply(&self, st: &Store, target: Option<u32>) {
        st.locks.try_write(&self.key, || {
            if let Some(o) = running(st, &self.key).filter(|o| self.matches(o)) {
                self.apply_locked(st, &o, target);
            }
        });
    }
}

// Trade at most one small step per interval. Budget the entire grant against
// measured headroom even if the donor ignores its balloon.
fn transfer(guests: &[Budget], floor: u32, headroom: u64) -> Option<(&Budget, &Budget, u32)> {
    let donor = guests
        .iter()
        .filter(|g| g.demand == Demand::Low && g.current.is_some_and(|n| n > floor))
        .max_by_key(|g| g.current)?;
    let receiver = guests
        .iter()
        .filter(|g| g.demand == Demand::High && g.current.is_some_and(|n| n < g.max))
        .max_by_key(|g| g.max - g.current.unwrap())?;
    let amount = 128
        .min(donor.step())
        .min(receiver.step())
        .min(donor.current? - floor)
        .min(receiver.max - receiver.current?);
    (headroom >= u64::from(amount)).then_some((donor, receiver, amount))
}

fn tick(st: &Store, host: Host, last_transfer: &mut Option<Instant>) {
    let level = host.level();
    let floor = st.config.min_memory_mib;
    let mut guests: Vec<_> = st
        .state
        .lock()
        .unwrap()
        .objects
        .iter()
        .filter(|(_, o)| o.slot.is_some())
        .map(|(key, o)| Budget {
            key: key.clone(),
            id: o.id.clone(),
            current: o.memory_target_mib,
            max: o.memory_mib,
            demand: demand(recent(o.memory_psi)),
        })
        .collect();
    let mut headroom = host
        .available
        .saturating_sub(host.critical + host.total / 20);
    if level == Level::Recover {
        guests.sort_by_key(|g| std::cmp::Reverse(g.demand));
    } else if level == Level::Reclaim {
        guests.sort_by_key(|g| g.demand);
    }
    for g in &guests {
        let Some(mut target) = g.target(level, floor) else {
            g.apply(st, None);
            continue;
        };
        let current = g.current.unwrap();
        if target > current {
            target = current + headroom.min(u64::from(target - current)) as u32;
            headroom -= u64::from(target - current);
        }
        if target != current {
            g.apply(st, Some(target));
        }
    }
    if level == Level::Hold
        && last_transfer.is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
        && let Some((donor, receiver, amount)) = transfer(&guests, floor, headroom)
    {
        // Lock both names without waiting. Never debit a donor for a busy,
        // stopped or replaced recipient. Recheck both samples after locking.
        st.locks.try_write(&receiver.key, || {
            st.locks.try_write(&donor.key, || {
                let Some(to) = running(st, &receiver.key).filter(|o| receiver.matches(o)) else {
                    return;
                };
                let Some(from) = running(st, &donor.key).filter(|o| donor.matches(o)) else {
                    return;
                };
                if demand(recent(from.memory_psi)) == Demand::Low
                    && demand(recent(to.memory_psi)) == Demand::High
                    && donor.apply_locked(st, &from, Some(donor.current.unwrap() - amount))
                {
                    *last_transfer = Some(Instant::now());
                    receiver.apply_locked(st, &to, Some(receiver.current.unwrap() + amount));
                }
            });
        });
    }
}

pub fn run(st: &Store) {
    let mut last_transfer = None;
    loop {
        match Host::read(st.config.memory_reserve_mib) {
            Ok(host) => tick(st, host, &mut last_transfer),
            Err(e) => eprintln!("reading host memory pressure: {e}"),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(current: u32, demand: Demand) -> Budget {
        Budget {
            key: String::new(),
            id: String::new(),
            current: Some(current),
            max: 1024,
            demand,
        }
    }
    fn sample(available: u64, some: u32, full: u32) -> Host {
        Host::parse(
            &format!(
                "MemTotal: 10240000 kB\nMemAvailable: {} kB",
                available * 1024
            ),
            &format!("some avg10={some}.00 avg60=0.00\nfull avg10={full}.00 avg60=0.00"),
            0,
        )
        .unwrap()
    }

    #[test]
    fn only_fresh_valid_samples_influence_demand() {
        let psi =
            MemoryPsi::parse("some avg10=2.50 avg60=0.01\nfull avg10=1.00 avg60=0.00").unwrap();
        assert_eq!(demand(recent(Some((Instant::now(), psi)))), Demand::High);
        assert_eq!(
            demand(recent(Some((Instant::now() - Duration::from_secs(7), psi)))),
            Demand::Normal
        );
        for bad in [
            "",
            "some avg10=1",
            "some avg10=NaN\nfull avg10=0",
            "some avg10=101\nfull avg10=0",
            "some avg10=1\nfull avg10=2",
            "some avg10=1\nfull avg10=-1",
        ] {
            assert_eq!(MemoryPsi::parse(bad), None);
        }
        assert_eq!(demand(None), Demand::Normal);
        assert_eq!(demand(Some(MemoryPsi::default())), Demand::Low);
    }

    #[test]
    fn high_stalls_slow_reclaim_and_speed_recovery_unless_critical() {
        let idle = budget(768, Demand::Low);
        let busy = budget(768, Demand::High);
        for (level, low, high) in [
            (Level::Reclaim, 704, 752),
            (Level::Recover, 832, 896),
            (Level::Critical, 512, 512),
        ] {
            assert_eq!(idle.target(level, 512), Some(low));
            assert_eq!(busy.target(level, 512), Some(high));
        }
    }

    #[test]
    fn transfers_need_both_signals_and_real_headroom() {
        let mut guests = [budget(704, Demand::Low), budget(944, Demand::High)];
        assert!(transfer(&guests, 512, 63).is_none());
        let (from, to, amount) = transfer(&guests, 512, 64).unwrap();
        assert_eq!(
            (from.current, to.current, amount),
            (Some(704), Some(944), 64)
        );
        guests[0].current = Some(520);
        assert_eq!(transfer(&guests, 512, 128).unwrap().2, 8);
        guests[1].current = Some(1020);
        assert_eq!(transfer(&guests, 512, 128).unwrap().2, 4);
        guests[0].demand = Demand::Normal;
        assert!(transfer(&guests, 512, 128).is_none());
        guests[0].demand = Demand::Low;
        guests[1].current = None;
        assert!(transfer(&guests, 512, 128).is_none());
    }

    #[test]
    fn headroom_and_stalls_trigger_reclaim_independently() {
        for (available, some, full, expected) in [
            (500, 0, 0, Level::Critical),
            (999, 0, 0, Level::Reclaim),
            (1000, 0, 0, Level::Hold),
            (2000, 0, 0, Level::Hold),
            (2001, 0, 0, Level::Recover),
            (5000, 5, 0, Level::Reclaim),
            (5000, 2, 1, Level::Reclaim),
            (5000, 8, 5, Level::Critical),
        ] {
            assert_eq!(sample(available, some, full).level(), expected);
        }
        let no_psi =
            Host::parse("MemTotal: 10240000 kB\nMemAvailable: 2048000 kB", "", 2048).unwrap();
        assert_eq!(no_psi.level(), Level::Critical);
        assert!(Host::parse("", "", 0).is_err());
    }

    #[test]
    fn admission_counts_pending_starts_and_never_credits_requested_reclaim() {
        let host = sample(1500, 0, 0);
        assert!(host.admit(512).is_ok());
        assert!(host.admit(1024).is_err());
        assert!(sample(5000, 10, 5).admit(128).is_err());
    }

    #[test]
    fn pressure_is_bounded_and_reversible() {
        let mut guest = budget(1024, Demand::Normal);
        for (level, expected) in [
            (Level::Reclaim, 960),
            (Level::Hold, 960),
            (Level::Critical, 704),
            (Level::Critical, 512),
            (Level::Critical, 512),
            (Level::Recover, 576),
        ] {
            guest.current = guest.target(level, 512);
            assert_eq!(guest.current, Some(expected));
        }
        guest.current = Some(1000);
        assert_eq!(guest.target(Level::Recover, 512), Some(1024));
        guest.max = 256;
        guest.current = Some(256);
        assert_eq!(guest.target(Level::Critical, 512), Some(256));
    }
}
