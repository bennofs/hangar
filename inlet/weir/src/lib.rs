//! One async task per client connection. Only session memory survives a poll.
pub mod connect;
use serde::{Deserialize, Serialize};
pub use serde_cbor::{Value, from_slice, to_vec};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, VecDeque},
    future::poll_fn,
    rc::{Rc, Weak},
    task::Poll,
};

pub const MAX_SESSION: usize = 64 << 20;
pub const MAX_ENV: usize = 1 << 20;
// Include CBOR framing for a 4 MiB payload.
pub const MAX_EVENT: usize = (4 << 20) + 128;
pub const MAX_ACTIONS: usize = 5 << 20;

pub type Bytes = Vec<u8>;
pub type RequestId = u32;
pub type Upstream = String;

#[derive(Serialize, Deserialize)]
pub struct RegisterWeir {
    #[serde(with = "serde_bytes")]
    pub wasm: Bytes,
    /// CBOR value supplied to this registration on every invocation.
    #[serde(default = "null")]
    pub configuration: Value,
    /// Private CBOR value for this registration, encrypted at rest by Inlet.
    #[serde(default = "null")]
    pub secrets: Value,
    /// Upstream names used by Session::open and their bearer tokens.
    pub upstreams: BTreeMap<Upstream, String>,
    pub session_size: u32,
    /// Optional lifetime from registration. A delegated upstream can expire sooner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<std::num::NonZeroU32>,
    /// Maximum time from registration or the last explicit keepalive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_seconds: Option<std::num::NonZeroU32>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct User {
    pub sub: String,
    /// Verified access token claims, including sub, encoded as CBOR.
    #[serde(with = "serde_bytes")]
    pub claims: Bytes,
}

fn null() -> Value {
    Value::Null
}

#[derive(Serialize, Deserialize, Clone)]
#[non_exhaustive]
pub struct Env {
    pub user: Option<User>,
    /// Latest committed value for this registration, initially null.
    #[serde(default = "null")]
    pub state: Value,
    /// Advances on every successful update, even if the value is unchanged.
    #[serde(default)]
    pub state_revision: u64,
    #[serde(default = "null")]
    pub configuration: Value,
    /// Private CBOR value for this registration, encrypted at rest by Inlet.
    #[serde(default = "null")]
    pub secrets: Value,
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env")
            .field("user", &self.user)
            .field("configuration", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl Default for Env {
    fn default() -> Self {
        Self {
            user: None,
            state: Value::Null,
            state_revision: 0,
            configuration: Value::Null,
            secrets: Value::Null,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(bound(
    serialize = "B: serde_bytes::Serialize",
    deserialize = "B: serde_bytes::Deserialize<'de>"
))]
pub enum Event<B = Bytes> {
    Updated(UpdateResult),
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
    Denied { code: u16, message: String },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub enum UpdateResult {
    Success,
    Conflict,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub enum Action {
    Log(Value),
    Update(Value),
    Request {
        upstream: Upstream,
        id: RequestId,
        #[serde(with = "serde_bytes")]
        data: Bytes,
    },
    Respond(#[serde(with = "serde_bytes")] Bytes),
    Deny {
        code: u16,
        message: String,
    },
    End,
}

struct Inbox<T>(RefCell<VecDeque<T>>);

impl<T> Default for Inbox<T> {
    fn default() -> Self {
        Self(RefCell::default())
    }
}

impl<T> Inbox<T> {
    #[cfg(any(target_arch = "wasm32", test))]
    fn push(&self, item: T) {
        self.0.borrow_mut().push_back(item);
    }

    async fn recv(&self) -> T {
        poll_fn(|_| match self.0.borrow_mut().pop_front() {
            Some(item) => Poll::Ready(item),
            None => Poll::Pending,
        })
        .await
    }
}

#[derive(Default)]
pub struct Session {
    env: RefCell<Env>,
    next_id: Cell<RequestId>,
    requests: Inbox<Bytes>,
    update_reply: RefCell<Option<Weak<Inbox<UpdateResult>>>>,
    connections: RefCell<BTreeMap<RequestId, Weak<Inbox<UpstreamResponse>>>>,
    actions: RefCell<Vec<Action>>,
}

impl Session {
    /// An owned copy of this invocation's environment. Read again after an
    /// await for updates. Editing the copy cannot change the host's claims.
    pub fn env(&self) -> Env {
        self.env.borrow().clone()
    }

    /// Reserve a stream on the named upstream. The first send starts the operation.
    pub fn open(&self, upstream: &str) -> Connection<'_> {
        let id = self.next_id.get();
        self.next_id.set(id.checked_add(1).unwrap());
        let responses = Rc::new(Inbox::default());
        self.connections
            .borrow_mut()
            .insert(id, Rc::downgrade(&responses));
        Connection {
            responses,
            session: self,
            upstream: upstream.to_owned(),
            id,
        }
    }

    /// Queue a structured record. The host commits logs before executing this
    /// invocation's other actions and aborts the connection on write failure.
    pub fn log(&self, record: Value) {
        self.actions.borrow_mut().push(Action::Log(record));
    }

    pub fn respond(&self, data: Bytes) {
        self.actions.borrow_mut().push(Action::Respond(data));
    }

    /// End the operation with a public HTTP error (400–599, at most 4096 UTF-8 bytes).
    /// Return from the handler after calling this. The host ignores later actions.
    pub fn deny(&self, code: u16, message: impl Into<String>) {
        self.actions.borrow_mut().push(Action::Deny {
            code,
            message: message.into(),
        });
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn dispatch(&self, event: Event) {
        match event {
            Event::Updated(result) => {
                if let Some(reply) = self.update_reply.take().and_then(|w| w.upgrade()) {
                    reply.push(result);
                }
            }
            Event::Request(bytes) => self.requests.push(bytes),
            Event::Response { id, result } => {
                // A reply may still be in flight after its connection is dropped.
                if let Some(inbox) = self.connections.borrow().get(&id).and_then(Weak::upgrade) {
                    inbox.push(result);
                }
            }
        }
    }

    /// Replace the shared state if unchanged since session start or the last
    /// update result. On conflict, recompute from env() before retrying.
    /// Only one update may be outstanding, even if its future is dropped.
    pub async fn update(&self, state: Value) -> UpdateResult {
        let reply = Rc::new(Inbox::default());
        assert!(
            self.update_reply.borrow().is_none(),
            "update already pending"
        );
        self.update_reply.replace(Some(Rc::downgrade(&reply)));
        self.actions.borrow_mut().push(Action::Update(state));
        reply.recv().await
    }

    /// Wait for a follow-up client request.
    pub async fn recv(&self) -> Bytes {
        self.requests.recv().await
    }
}

/// A handle to one upstream stream within a client session.
pub struct Connection<'a> {
    responses: Rc<Inbox<UpstreamResponse>>,
    session: &'a Session,
    upstream: Upstream,
    id: RequestId,
}

impl Connection<'_> {
    pub fn send(&self, data: Bytes) {
        self.session.actions.borrow_mut().push(Action::Request {
            upstream: self.upstream.clone(),
            id: self.id,
            data,
        });
    }

    /// Wait for the next item on this stream.
    pub async fn recv(&self) -> UpstreamResponse {
        self.responses.recv().await
    }
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        self.session.connections.borrow_mut().remove(&self.id);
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
        unsafe extern "C" fn inlet_init(size: u32) -> i32 {
            unsafe { $crate::guest::init(size, $async) }
        }
    };
    (sync $call:path) => {
        $crate::export!(@init false);
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn inlet(ptr: *mut u8, env: *const u8, event: *const u8) -> *const u8 {
            unsafe { $crate::guest::run_sync(ptr, env, event, $call) }
        }
    };
    ($call:path) => {
        $crate::export!(@init true);
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn inlet(ptr: *mut u8, env: *const u8, event: *const u8) -> *const u8 {
            unsafe { $crate::guest::run(ptr, env, event, $call) }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_on_one_upstream_route_independently() {
        use std::task::{Context, Waker};

        let session = Session::default();
        let a = session.open("pasiv");
        let b = session.open("pasiv");
        assert_ne!(a.id, b.id);
        assert!(session.actions.borrow().is_empty());
        for (connection, byte) in [(&a, 1), (&b, 2), (&a, 3)] {
            connection.send(vec![byte]);
            assert_eq!(
                session.actions.take(),
                [Action::Request {
                    upstream: "pasiv".into(),
                    id: connection.id,
                    data: vec![byte],
                }]
            );
        }

        session.dispatch(Event::Response {
            id: b.id,
            result: UpstreamResponse::Data(vec![4]),
        });
        session.dispatch(Event::Request(vec![5]));
        session.dispatch(Event::Response {
            id: b.id,
            result: UpstreamResponse::End,
        });
        let mut cx = Context::from_waker(Waker::noop());
        let mut reply = std::pin::pin!(a.recv());
        assert!(reply.as_mut().poll(&mut cx).is_pending());
        session.dispatch(Event::Response {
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
            std::pin::pin!(b.recv()).poll(&mut cx),
            Poll::Ready(UpstreamResponse::End)
        );
        assert_eq!(
            std::pin::pin!(session.recv()).poll(&mut cx),
            Poll::Ready(vec![5])
        );
    }

    #[test]
    fn dropping_connection_releases_buffer_and_ignores_late_replies() {
        let session = Session::default();
        let connection = session.open("pasiv");
        let id = connection.id;
        let inbox = Rc::downgrade(&connection.responses);
        session.dispatch(Event::Response {
            id,
            result: UpstreamResponse::Data(vec![1]),
        });
        drop(connection);
        assert!(inbox.upgrade().is_none());
        session.dispatch(Event::Response {
            id,
            result: UpstreamResponse::End,
        });
        assert!(session.connections.borrow().is_empty());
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
