//! The catalog lock orders snapshot + subscription with commit + publication.
//! Never wait for a socket here. Subscribers own their pending state.
use anyhow::{Context, Result};
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use tokio::sync::{Notify, watch};

type Key = (&'static str, String);
type Frame = Arc<[u8]>;
type Update = (Frame, bool);

fn key(value: &Value) -> Option<Key> {
    ["vm", "metadata"]
        .into_iter()
        .find_map(|kind| value[kind].as_str().map(|id| (kind, id.to_owned())))
}

#[derive(Default)]
struct Namespace {
    resources: HashMap<Key, watch::Sender<Option<Update>>>,
    subscribers: Vec<Arc<Inbox>>,
}

static WATCHES: LazyLock<Mutex<HashMap<String, Namespace>>> = LazyLock::new(Default::default);

#[derive(Default)]
struct Inbox {
    ready: Notify,
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    frames: HashMap<Key, Frame>,
    bytes: usize,
    overflow: bool,
}

impl Inbox {
    fn push(&self, key: &Key, frame: &Frame) {
        let mut pending = self.pending.lock();
        if pending.overflow {
            return;
        }
        let wake = pending.frames.is_empty();
        if let Some(old) = pending.frames.insert(key.clone(), frame.clone()) {
            pending.bytes -= old.len();
        }
        pending.bytes += frame.len();
        pending.overflow = pending.bytes > 64 << 20 || pending.frames.len() > 16384;
        if wake {
            self.ready.notify_one();
        }
    }
}

enum Target {
    Resource(Key, Option<watch::Receiver<Option<Update>>>),
    All(Arc<Inbox>),
}

pub struct Subscription {
    namespace: String,
    target: Target,
}

impl Subscription {
    pub fn new(ns: &str, initial: &Value) -> Self {
        let mut watches = WATCHES.lock();
        let entry = watches.entry(ns.to_owned()).or_default();
        let target = if let Some(key) = key(initial) {
            let tx = entry
                .resources
                .entry(key.clone())
                .or_insert_with(|| watch::Sender::new(None));
            Target::Resource(key, Some(tx.subscribe()))
        } else {
            let inbox = Arc::new(Inbox::default());
            entry.subscribers.push(inbox.clone());
            Target::All(inbox)
        };
        Self {
            namespace: ns.to_owned(),
            target,
        }
    }

    pub async fn next(&mut self) -> Option<(Vec<Frame>, bool)> {
        match &mut self.target {
            Target::Resource(_, rx) => {
                let rx = rx.as_mut()?;
                rx.changed().await.ok()?;
                let (frame, deleted) = rx.borrow_and_update().clone()?;
                Some((vec![frame], deleted))
            }
            Target::All(inbox) => {
                inbox.ready.notified().await;
                let batch = std::mem::take(&mut *inbox.pending.lock());
                if batch.overflow {
                    return None;
                }
                Some((batch.frames.into_values().collect(), false))
            }
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut watches = WATCHES.lock();
        let Some(entry) = watches.get_mut(&self.namespace) else {
            return;
        };
        match &mut self.target {
            Target::Resource(key, rx) => {
                // Drop under the registry lock so concurrent disconnects
                // agree on the last receiver, even when an ID was reused.
                drop(rx.take());
                if entry
                    .resources
                    .get(key)
                    .is_some_and(|tx| tx.receiver_count() == 0)
                {
                    entry.resources.remove(key);
                }
            }
            Target::All(inbox) => entry.subscribers.retain(|other| !Arc::ptr_eq(inbox, other)),
        }
        if entry.subscribers.is_empty() && entry.resources.is_empty() {
            watches.remove(&self.namespace);
        }
    }
}

pub struct Change {
    namespace: String,
    key: Key,
    frame: Frame,
    deleted: bool,
}

impl Change {
    pub fn prepare(ns: &str, value: &Value) -> Result<Option<Self>> {
        let watches = WATCHES.lock();
        let Some(entry) = watches.get(ns) else {
            return Ok(None);
        };
        let key = key(value).context("missing resource identity")?;
        if entry.subscribers.is_empty() && !entry.resources.contains_key(&key) {
            return Ok(None);
        }
        drop(watches);
        Ok(Some(Self {
            namespace: ns.to_owned(),
            key,
            frame: serde_cbor::to_vec(value)?.into(),
            deleted: value["deleted"] == true,
        }))
    }

    pub fn publish(self) {
        let mut watches = WATCHES.lock();
        let Some(entry) = watches.get_mut(&self.namespace) else {
            return;
        };
        for inbox in &entry.subscribers {
            inbox.push(&self.key, &self.frame);
        }
        if let Some(tx) = entry.resources.get(&self.key) {
            tx.send_replace(Some((self.frame, self.deleted)));
            // A reused ID belongs to a different object.
            if self.deleted {
                entry.resources.remove(&self.key);
            }
        }
    }
}
