// One turn is one guest invocation. At every level the owner alternates
// with all descendants collectively, which take turns by immediate child.
use anyhow::{Result, ensure};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

#[derive(Default)]
struct Queue {
    local: VecDeque<oneshot::Sender<Turn>>,
    children: VecDeque<(i64, Queue)>,
    prefer_child: bool,
}

impl Queue {
    fn push(&mut self, path: &[i64], tx: oneshot::Sender<Turn>) {
        let Some((&id, tail)) = path.split_first() else {
            self.local.push_back(tx);
            return;
        };
        let index = self
            .children
            .iter()
            .position(|(key, _)| *key == id)
            .unwrap_or_else(|| {
                self.children.push_back((id, Queue::default()));
                self.children.len() - 1
            });
        self.children[index].1.push(tail, tx);
    }

    fn pop(&mut self) -> Option<oneshot::Sender<Turn>> {
        if !self.local.is_empty() && (!self.prefer_child || self.children.is_empty()) {
            self.prefer_child = true;
            return self.local.pop_front();
        }
        let (key, mut child) = self.children.pop_front()?;
        let tx = child.pop();
        if !child.local.is_empty() || !child.children.is_empty() {
            self.children.push_back((key, child));
        }
        self.prefer_child = false;
        tx
    }
}

#[derive(Default)]
struct State {
    busy: bool,
    waiting: usize,
    queue: Queue,
}

#[derive(Default)]
pub struct Scheduler(Arc<Mutex<State>>);
pub struct Turn(Option<Arc<Mutex<State>>>);

impl Scheduler {
    pub async fn enter(&self, path: &[i64]) -> Result<Turn> {
        let rx = {
            let mut state = self.0.lock().unwrap();
            if !state.busy {
                state.busy = true;
                return Ok(Turn(Some(self.0.clone())));
            }
            ensure!(state.waiting < 256, "sandbox queue full");
            let (tx, rx) = oneshot::channel();
            state.queue.push(path, tx);
            state.waiting += 1;
            rx
        };
        Ok(rx.await?)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let Some(inner) = self.0.take() else { return };
        let mut state = inner.lock().unwrap();
        while let Some(tx) = state.queue.pop() {
            state.waiting -= 1;
            // Skip cancelled callers without recursively dropping a live turn.
            match tx.send(Turn(Some(inner.clone()))) {
                Ok(()) => return,
                Err(mut turn) => turn.0 = None,
            }
        }
        state.busy = false;
    }
}

// A registration can have several parents. Charge its own guest to the
// deepest lineage. When it calls another parent, follow the actual edge.
pub struct Branch {
    id: i64,
    parent: Option<Arc<Branch>>,
    depth: usize,
    direct: Arc<Semaphore>,
    children: Arc<Semaphore>,
    descendants: Arc<Semaphore>,
    upstream: Arc<Semaphore>,
}

const DIRECT_SLOTS: u32 = 16;
const SUBTREE_SLOTS: usize = 24;

impl Branch {
    pub fn new(id: i64, parent: Option<Arc<Self>>) -> Arc<Self> {
        Arc::new(Self {
            id,
            depth: parent.as_ref().map_or(1, |p| p.depth + 1),
            parent,
            direct: Arc::new(Semaphore::new(DIRECT_SLOTS as usize)),
            children: Arc::new(Semaphore::new(SUBTREE_SLOTS)),
            descendants: Arc::new(Semaphore::new(SUBTREE_SLOTS)),
            upstream: Arc::new(Semaphore::new(64)),
        })
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    // Reserve room for direct calls and immediate children even when a
    // deeper subtree is holding open idle streams. Never wait for capacity
    // while holding permits on another branch.
    pub fn admit(&self) -> Result<Vec<OwnedSemaphorePermit>> {
        let mut slots = vec![self.direct.clone().try_acquire_owned()?];
        for (distance, ancestor) in
            std::iter::successors(self.parent.as_deref(), |b| b.parent.as_deref()).enumerate()
        {
            let pool = if distance == 0 {
                &ancestor.children
            } else {
                &ancestor.descendants
            };
            match pool.clone().try_acquire_owned() {
                Ok(slot) => slots.push(slot),
                Err(error) => {
                    // A grandparent's deep pool can be filled by *our own*
                    // descendants. Allow one direct operation for an active
                    // delegator at any depth, without opening a bypass for
                    // every idle leaf. Take all direct permits for that turn.
                    drop(slots);
                    if self.children.available_permits() == SUBTREE_SLOTS
                        && self.descendants.available_permits() == SUBTREE_SLOTS
                    {
                        return Err(error.into());
                    }
                    return Ok(vec![
                        self.direct.clone().try_acquire_many_owned(DIRECT_SLOTS)?,
                    ]);
                }
            }
        }
        Ok(slots)
    }

    pub fn upstream(&self) -> Result<OwnedSemaphorePermit> {
        Ok(self.upstream.clone().try_acquire_owned()?)
    }

    pub fn path(&self, callers: &[i64]) -> Vec<i64> {
        let mut path: Vec<_> = std::iter::successors(Some(self), |b| b.parent.as_deref())
            .take(128)
            .map(|b| b.id)
            .collect();
        path.reverse();
        path.extend(callers.iter().rev());
        path
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn streams_preserve_owner_capacity() {
        let root = Branch::new(1, None);
        let child = Branch::new(2, Some(root.clone()));
        let mut held = Vec::new();
        for id in 3..27 {
            let leaf = Branch::new(id, Some(child.clone()));
            assert_eq!(leaf.path(&[]), root.path(&[id, 2]));
            held.push(leaf.admit().unwrap());
        }
        let leaf = Branch::new(27, Some(child.clone()));
        assert!(leaf.admit().is_err());
        assert!(root.admit().is_ok());
        assert!(child.admit().is_ok());
        drop(held);
        assert!(leaf.admit().is_ok());
    }

    #[test]
    fn deep_owner_can_still_call_through_saturated_ancestors() {
        let root = Branch::new(1, None);
        let child = Branch::new(2, Some(root));
        let owner = Branch::new(3, Some(child));
        let mut held = Vec::new();
        for id in 4..28 {
            let leaf = Branch::new(id, Some(owner.clone()));
            held.push(leaf.admit().unwrap());
        }
        let direct = owner.admit().unwrap();
        assert!(owner.admit().is_err());
        drop(direct);
        assert!(owner.admit().is_ok());
    }

    #[tokio::test]
    async fn recursive_turns() {
        let s = Scheduler::default();
        let held = s.enter(&[1, 2, 3]).await.unwrap();
        let mut pending = Vec::new();
        for path in [&[1, 2, 3][..], &[1, 2, 4], &[1, 2], &[1, 5], &[1]] {
            for _ in 0..16 {
                let mut f = Box::pin(s.enter(path));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(f.as_mut().poll(&mut cx).is_pending());
                pending.push((path, f));
            }
        }
        drop(held);
        let mut order = Vec::new();
        while !pending.is_empty() {
            let i = std::future::poll_fn(|cx| {
                for (i, (_, f)) in pending.iter_mut().enumerate() {
                    if let std::task::Poll::Ready(turn) = f.as_mut().poll(cx) {
                        drop(turn.unwrap());
                        return std::task::Poll::Ready(i);
                    }
                }
                std::task::Poll::Pending
            })
            .await;
            order.push(*pending.swap_remove(i).0.last().unwrap());
        }
        assert_eq!(
            &order[..16],
            &[1, 2, 1, 5, 1, 3, 1, 5, 1, 2, 1, 5, 1, 4, 1, 5]
        );
        assert_eq!(order.len(), 80);
    }
}
