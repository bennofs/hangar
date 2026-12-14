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
        let avg = |key| -> Result<f32> {
            if psi.is_empty() {
                return Ok(0.0);
            }
            Ok(psi
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(|v| v.split_whitespace().next())
                .context("missing PSI counter")?
                .parse()?)
        };
        let full = avg("full avg10=")?;
        Ok(Self {
            total,
            available,
            critical: u64::from(reserve).max(total / 20),
            stalled: avg("some avg10=")? >= 5.0 || full >= 1.0,
            thrashing: full >= 5.0,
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

impl Level {
    fn target(self, current: u32, max: u32, floor: u32) -> u32 {
        let step = (max / 16).max(16);
        match self {
            Self::Recover => current.saturating_add(step),
            Self::Hold => current,
            Self::Reclaim => current.saturating_sub(step),
            Self::Critical => current.saturating_sub(step * 4),
        }
        .clamp(floor.min(max), max)
    }
}

fn tick(st: &Store, level: Level) {
    let keys: Vec<_> = st
        .state
        .lock()
        .unwrap()
        .objects
        .iter()
        .filter(|(_, o)| {
            o.slot.is_some()
                && o.memory_target_mib.is_none_or(|current| {
                    level.target(current, o.memory_mib, st.config.min_memory_mib) != current
                })
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in keys {
        st.locks.try_write(&key, || {
            let Some(o) = st
                .state
                .lock()
                .unwrap()
                .objects
                .get(&key)
                .filter(|o| o.slot.is_some())
                .cloned()
            else {
                return;
            };
            let result = (|| -> Result<u32> {
                // A restored snapshot or surviving VM can already have an inflated balloon.
                let current = match o.memory_target_mib {
                    Some(n) => n,
                    None => runtime::memory_target(st, &o)?,
                };
                let target = level.target(current, o.memory_mib, st.config.min_memory_mib);
                if target != current {
                    runtime::set_memory_target(st, &o, target)?;
                }
                Ok(target)
            })();
            if let Err(e) = &result {
                eprintln!("memory pressure update for {}: {e}", o.id);
            }
            // A timeout may have applied the change. Re-read before the next adjustment.
            if let Some(obj) = st.state.lock().unwrap().objects.get_mut(&key) {
                obj.memory_target_mib = result.ok();
            }
        });
    }
}

pub fn run(st: &Store) {
    loop {
        match Host::read(st.config.memory_reserve_mib) {
            Ok(host) => tick(st, host.level()),
            Err(e) => eprintln!("reading host memory pressure: {e}"),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut target = 1024;
        for (level, expected) in [
            (Level::Reclaim, 960),
            (Level::Hold, 960),
            (Level::Critical, 704),
            (Level::Critical, 512),
            (Level::Critical, 512),
            (Level::Recover, 576),
        ] {
            target = level.target(target, 1024, 512);
            assert_eq!(target, expected);
        }
        assert_eq!(Level::Recover.target(1000, 1024, 512), 1024);
        assert_eq!(Level::Critical.target(256, 256, 512), 256);
    }
}
