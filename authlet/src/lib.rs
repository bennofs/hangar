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

    /// Reserve a stream on this slot. The first send starts the operation.
    pub fn open(&self, upstream: Upstream) -> Connection<'_> {
        let id = self.next_id.get();
        self.next_id.set(id.checked_add(1).unwrap());
        Connection {
            session: self,
            upstream,
            id,
        }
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

    /// Wait for a follow-up client request, leaving upstream responses queued.
    pub async fn recv(&self) -> Bytes {
        let Event::Request(bytes) = self.take(|e| matches!(e, Event::Request(_))).await else {
            unreachable!()
        };
        bytes
    }
}

/// A handle to one upstream stream within a client session.
pub struct Connection<'a> {
    session: &'a Session,
    upstream: Upstream,
    id: RequestId,
}

impl Connection<'_> {
    pub fn send(&self, data: Bytes) {
        self.session.actions.borrow_mut().push(Action::Request {
            upstream: self.upstream,
            id: self.id,
            data,
        });
    }

    /// Wait for the next item on this stream, leaving other events queued.
    pub async fn recv(&self) -> UpstreamResponse {
        let Event::Response { result, .. } = self
            .session
            .take(|e| matches!(e, Event::Response { id, .. } if *id == self.id))
            .await
        else {
            unreachable!()
        };
        result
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
    fn connections_on_one_slot_route_independently() {
        use std::task::{Context, Waker};

        let session = Session::default();
        let a = session.open(2);
        let b = session.open(2);
        assert_ne!(a.id, b.id);
        assert!(session.actions.borrow().is_empty());
        for (connection, byte) in [(&a, 1), (&b, 2), (&a, 3)] {
            connection.send(vec![byte]);
            assert_eq!(
                session.actions.take(),
                [Action::Request {
                    upstream: 2,
                    id: connection.id,
                    data: vec![byte],
                }]
            );
        }

        session.events.borrow_mut().extend([
            Event::Response {
                id: b.id,
                result: UpstreamResponse::Data(vec![4]),
            },
            Event::Request(vec![5]),
        ]);
        let mut cx = Context::from_waker(Waker::noop());
        let mut reply = std::pin::pin!(a.recv());
        assert!(reply.as_mut().poll(&mut cx).is_pending());
        session.events.borrow_mut().push_back(Event::Response {
            id: a.id,
            result: UpstreamResponse::End,
        });
        assert_eq!(
            reply.as_mut().poll(&mut cx),
            Poll::Ready(UpstreamResponse::End)
        );
        assert_eq!(
            std::pin::pin!(b.recv()).poll(&mut cx),
            Poll::Ready(UpstreamResponse::Data(vec![4]))
        );
        assert_eq!(
            std::pin::pin!(session.recv()).poll(&mut cx),
            Poll::Ready(vec![5])
        );
    }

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
