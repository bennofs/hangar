//! One async task per client connection. Only session memory survives a poll.
use serde::{Deserialize, Serialize};
pub use serde_cbor::{Value, from_slice, to_vec};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::poll_fn,
    task::Poll,
};

pub type Bytes = Vec<u8>;
pub type RequestId = u32;
pub type Upstream = u32;

#[derive(Serialize, Deserialize)]
pub struct RegisterAuthlet {
    #[serde(with = "serde_bytes")]
    pub wasm: Bytes,
    pub upstreams: Vec<String>,
    pub session_size: u32,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct User {
    pub sub: String,
    /// Verified access token claims, including sub, encoded as CBOR.
    #[serde(with = "serde_bytes")]
    pub claims: Bytes,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[non_exhaustive]
pub struct Env {
    pub user: Option<User>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(bound(
    serialize = "B: serde_bytes::Serialize",
    deserialize = "B: serde_bytes::Deserialize<'de>"
))]
pub enum Event<B = Bytes> {
    Request(#[serde(with = "serde_bytes")] B),
    Response {
        id: RequestId,
        result: UpstreamResponse<B>,
    },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(bound(
    serialize = "B: serde_bytes::Serialize",
    deserialize = "B: serde_bytes::Deserialize<'de>"
))]
pub enum UpstreamResponse<B = Bytes> {
    Data(#[serde(with = "serde_bytes")] B),
    End,
    Error,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub enum Action {
    Request {
        upstream: Upstream,
        id: RequestId,
        #[serde(with = "serde_bytes")]
        data: Bytes,
    },
    Respond(#[serde(with = "serde_bytes")] Bytes),
    End,
}

#[derive(Default)]
pub struct Session {
    env: RefCell<Env>,
    next_id: Cell<RequestId>,
    events: RefCell<VecDeque<Event>>,
    actions: RefCell<Vec<Action>>,
}

impl Session {
    /// An owned copy of this invocation's environment. Read again after an
    /// await for updates. Editing the copy cannot change the host's claims.
    pub fn env(&self) -> Env {
        self.env.borrow().clone()
    }

    /// Start a stream. Use send to continue it with the same ID.
    pub fn open(&self, upstream: Upstream, data: Bytes) -> RequestId {
        let id = self.next_id.get();
        self.next_id.set(id.checked_add(1).unwrap());
        self.send(upstream, id, data);
        id
    }

    pub fn send(&self, upstream: Upstream, id: RequestId, data: Bytes) {
        self.actions
            .borrow_mut()
            .push(Action::Request { upstream, id, data });
    }

    pub fn respond(&self, data: Bytes) {
        self.actions.borrow_mut().push(Action::Respond(data));
    }

    async fn take(&self, matches: impl Fn(&Event) -> bool) -> Event {
        poll_fn(|_| {
            let mut queue = self.events.borrow_mut();
            match queue.iter().position(&matches) {
                Some(index) => Poll::Ready(queue.remove(index).unwrap()),
                None => Poll::Pending,
            }
        })
        .await
    }

    pub async fn event(&self) -> Event {
        self.take(|_| true).await
    }

    pub async fn recv(&self) -> Bytes {
        let Event::Request(bytes) = self.take(|e| matches!(e, Event::Request(_))).await else {
            unreachable!()
        };
        bytes
    }

    pub async fn response(&self, id: RequestId) -> UpstreamResponse {
        let Event::Response { result, .. } = self
            .take(|e| matches!(e, Event::Response { id: i, .. } if *i == id))
            .await
        else {
            unreachable!()
        };
        result
    }

    /// Wait for the first item. Returning from the authlet closes all streams.
    pub async fn request(&self, upstream: Upstream, data: Bytes) -> UpstreamResponse {
        self.response(self.open(upstream, data)).await
    }

    /// Relay one Pasiv operation, including subsequent client input.
    pub async fn proxy(&self, upstream: Upstream, first: Bytes) {
        let id = self.open(upstream, first);
        loop {
            match self.event().await {
                Event::Request(data) => self.send(upstream, id, data),
                Event::Response { id: i, result } if i == id => match result {
                    UpstreamResponse::Data(data) => self.respond(data),
                    _ => return,
                },
                _ => panic!("unexpected response"),
            }
        }
    }
}

pub fn request(namespace: &str, op: &str) -> Bytes {
    to_vec(&std::collections::BTreeMap::from([
        ("namespace", Value::Text(namespace.into())),
        ("version", Value::Integer(1)),
        ("op", Value::Text(op.into())),
    ]))
    .unwrap()
}

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod guest;

#[macro_export]
macro_rules! export {
    (@init $async:literal) => {
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn siev_init(input: *const u8) -> i32 {
            unsafe { $crate::guest::init(input, $async) }
        }
    };
    (sync $call:path) => {
        $crate::export!(@init false);
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn siev(ptr: *mut u8) -> *const u8 {
            unsafe { $crate::guest::run_sync(ptr, $call) }
        }
    };
    ($call:path) => {
        $crate::export!(@init true);
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn siev(ptr: *mut u8) -> *const u8 {
            unsafe { $crate::guest::run(ptr, $call) }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_environment_fields_are_ignored() {
        #[derive(Serialize)]
        struct Extended {
            user: Option<User>,
            extra: u32,
        }
        let env = Extended {
            user: Some(User {
                sub: "alice".into(),
                claims: to_vec(&std::collections::BTreeMap::from([("sub", "alice")])).unwrap(),
            }),
            extra: 7,
        };
        let decoded: Env = from_slice(&to_vec(&env).unwrap()).unwrap();
        assert_eq!(decoded.user, env.user);
    }

    #[test]
    fn events_borrow_payloads_from_one_invocation() {
        let wire = to_vec(&Event::Response {
            id: 17,
            result: UpstreamResponse::Data(vec![1u8, 2]),
        })
        .unwrap();
        let event: Event<&[u8]> = from_slice(&wire).unwrap();
        assert_eq!(
            event,
            Event::Response {
                id: 17,
                result: UpstreamResponse::Data(&[1, 2][..]),
            }
        );
    }
}
