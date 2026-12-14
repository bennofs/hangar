//! Runtime reservations never enter the catalog. Startup recovery reconciles
//! the durable runtime records before the first request can reserve anything.
use pasiv::catalog::Catalog;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock, Weak};

#[derive(Default)]
pub struct Locks {
    names: Mutex<HashMap<String, Weak<RwLock<()>>>>,
    slots: Mutex<BTreeSet<u32>>,
}

impl Locks {
    // All keys include the owning scope. Take locks in canonical order, with
    // writes winning over duplicate reads. Never wait while holding the map
    // or catalog mutex. Weak entries let deleted names fall out of the map.
    pub fn with<T>(&self, writes: &[String], read: Option<&str>, f: impl FnOnce() -> T) -> T {
        let keys: BTreeSet<_> = writes.iter().map(String::as_str).chain(read).collect();
        let locks: Vec<_> = {
            let mut names = self.names.lock().unwrap();
            names.retain(|_, lock| lock.strong_count() > 0);
            keys.into_iter()
                .map(|key| {
                    let entry = names.entry(key.to_owned()).or_default();
                    let lock = entry.upgrade().unwrap_or_else(|| {
                        let lock = Arc::new(RwLock::new(()));
                        *entry = Arc::downgrade(&lock);
                        lock
                    });
                    let shared = read == Some(key) && !writes.iter().any(|w| w == key);
                    (lock, shared)
                })
                .collect()
        };
        let mut exclusive = Vec::new();
        let mut shared = None;
        for (lock, is_read) in &locks {
            if *is_read {
                shared = Some(lock.read().unwrap());
            } else {
                exclusive.push(lock.write().unwrap());
            }
        }
        let result = f();
        drop((exclusive, shared));
        result
    }

    // Called with the catalog locked. Once committed, the object itself
    // reserves the slot. Failed launches hold it through network teardown.
    pub fn reserve_slot(&self, db: &Catalog) -> Slot<'_> {
        let active: BTreeSet<_> = db.objects.values().filter_map(|o| o.slot).collect();
        let mut pending = self.slots.lock().unwrap();
        let number = (0..)
            .find(|n| !active.contains(n) && !pending.contains(n))
            .unwrap();
        pending.insert(number);
        Slot {
            number,
            locks: self,
        }
    }
}
pub struct Slot<'a> {
    pub number: u32,
    locks: &'a Locks,
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.locks.slots.lock().unwrap().remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn restores_share_the_source_and_reserve_distinct_destinations() {
        let locks = Locks::default();
        let (tx, rx) = mpsc::channel();
        thread::scope(|s| {
            locks.with(&["team/a".into()], Some("team/base"), || {
                s.spawn(|| {
                    locks.with(&["team/b".into()], Some("team/base"), || {
                        tx.send(()).unwrap()
                    })
                });
                rx.recv_timeout(Duration::from_secs(2))
                    .expect("second restore could not enter");
                let names = locks.names.lock().unwrap();
                for name in ["team/base", "team/a"] {
                    let lock = names[name].upgrade().unwrap();
                    assert!(
                        lock.try_write().is_err(),
                        "unexpected write access to {name}"
                    );
                }
            });
        });
        locks.with(
            &["team/base".into(), "team/a".into(), "team/base".into()],
            None,
            || {},
        );
    }

    #[test]
    fn pending_slots_are_unique_and_rollback_releases_them() {
        let locks = Locks::default();
        let db = Catalog::default();
        let first = locks.reserve_slot(&db);
        let second = locks.reserve_slot(&db);
        assert_eq!((first.number, second.number), (0, 1));
        drop(first);
        assert_eq!(locks.reserve_slot(&db).number, 0);
    }
}
