//! One async task per client connection. Only connection memory survives a poll.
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

// A zero wasm32 heap_end marks a new async connection.
pub const INITIAL_IMAGE: [u8; 4] = [0; 4];
pub const MAX_MEMORY: usize = 64 << 20;
pub const MAX_ENV: usize = 1 << 20;
// Include CBOR framing for a 4 MiB payload.
pub const MAX_EVENT: usize = (4 << 20) + 128;
pub const MAX_ACTIONS: usize = 5 << 20;

pub type Bytes = Vec<u8>;
pub type RequestId = u32;
pub type Upstream = String;

/// Configured weirs name a module and upstreams. Delegations supply bytes and tokens.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeirSpec<W, U, M = u32> {
    pub wasm: W,
    /// CBOR value supplied to this registration on every invocation.
    #[serde(default = "null")]
    pub configuration: Value,
    /// Private CBOR value for this registration, encrypted at rest by Weirwall.
    #[serde(default = "null")]
    pub secrets: Value,
    /// Local aliases used by Context::open.
    #[serde(default)]
    pub upstreams: BTreeMap<Upstream, U>,
    pub memory_size: M,
}

#[derive(Serialize, Deserialize)]
pub struct RegisterWeir {
    #[serde(flatten)]
    pub spec: WeirSpec<serde_bytes::ByteBuf, String>,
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
    #[serde(default)]
    pub state: State,
    #[serde(default = "null")]
    pub configuration: Value,
    /// Private CBOR value for this registration, encrypted at rest by Weirwall.
    #[serde(default = "null")]
    pub secrets: Value,
}

/// Latest committed snapshot. Every successful write advances the revision.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct State {
    #[serde(alias = "state_revision")]
    pub revision: u64,
    #[serde(alias = "state")]
    pub value: Value,
}

impl Default for State {
    fn default() -> Self {
        Self {
            revision: 0,
            value: Value::Null,
        }
    }
}

/// Public error returned by a handler. Use HTTP 400–599 and at most 4096 UTF-8 bytes.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Denial {
    pub code: u16,
    pub message: String,
}

impl Denial {
    pub fn new(code: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpstreamError {
    Denied(Denial),
    Internal,
}

impl From<UpstreamError> for Denial {
    fn from(error: UpstreamError) -> Self {
        match error {
            UpstreamError::Denied(denial) => denial,
            UpstreamError::Internal => Self::new(502, "upstream error"),
        }
    }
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
            state: State::default(),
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
    Forked(Result<String, Denial>),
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
    Fork {
        state: Value,
    },
    Update {
        revision: u64,
        value: Value,
    },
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
pub struct Context {
    env: RefCell<Env>,
    next_id: Cell<RequestId>,
    requests: Inbox<Bytes>,
    fork_reply: RefCell<Option<Weak<Inbox<Result<String, Denial>>>>>,
    update_reply: RefCell<Option<Weak<Inbox<UpdateResult>>>>,
    connections: RefCell<BTreeMap<RequestId, Weak<Inbox<UpstreamResponse>>>>,
    actions: RefCell<Vec<Action>>,
}

impl Context {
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
            ctx: self,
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

    #[cfg(any(target_arch = "wasm32", test))]
    fn dispatch(&self, events: impl IntoIterator<Item = Event>) {
        for event in events {
            match event {
                Event::Forked(result) => {
                    if let Some(reply) = self.fork_reply.take().and_then(|w| w.upgrade()) {
                        reply.push(result);
                    }
                }
                Event::Updated(result) => {
                    if let Some(reply) = self.update_reply.take().and_then(|w| w.upgrade()) {
                        reply.push(result);
                    }
                }
                Event::Request(bytes) => self.requests.push(bytes),
                Event::Response { id, result } => {
                    // A reply may still be in flight after its connection is dropped.
                    if let Some(inbox) = self.connections.borrow().get(&id).and_then(Weak::upgrade)
                    {
                        inbox.push(result);
                    }
                }
            }
        }
    }

    /// Register this weir with its existing configuration and new state. The bearer
    /// token is returned only to this handler. Only one fork may be pending.
    pub async fn fork(&self, state: Value) -> Result<String, Denial> {
        let reply = Rc::new(Inbox::default());
        assert!(self.fork_reply.borrow().is_none(), "fork already pending");
        self.fork_reply.replace(Some(Rc::downgrade(&reply)));
        self.actions.borrow_mut().push(Action::Fork { state });
        reply.recv().await
    }

    /// Replace the shared state at the supplied revision.
    /// On conflict, recompute from env() before retrying.
    /// Only one update may be outstanding, even if its future is dropped.
    pub async fn update(&self, revision: u64, value: Value) -> UpdateResult {
        let reply = Rc::new(Inbox::default());
        assert!(
            self.update_reply.borrow().is_none(),
            "update already pending"
        );
        self.update_reply.replace(Some(Rc::downgrade(&reply)));
        self.actions
            .borrow_mut()
            .push(Action::Update { revision, value });
        reply.recv().await
    }

    /// Wait for a follow-up client request.
    pub async fn recv(&self) -> Bytes {
        self.requests.recv().await
    }
}

/// A handle to one upstream stream within a client connection.
pub struct Connection<'a> {
    responses: Rc<Inbox<UpstreamResponse>>,
    ctx: &'a Context,
    upstream: Upstream,
    id: RequestId,
}

impl Connection<'_> {
    pub fn send(&self, data: Bytes) {
        self.ctx.actions.borrow_mut().push(Action::Request {
            upstream: self.upstream.clone(),
            id: self.id,
            data,
        });
    }

    /// Wait for the next item on this stream.
    pub async fn recv(&self) -> Result<Option<Bytes>, UpstreamError> {
        match self.responses.recv().await {
            UpstreamResponse::Data(bytes) => Ok(Some(bytes)),
            UpstreamResponse::End => Ok(None),
            UpstreamResponse::Error => Err(UpstreamError::Internal),
            UpstreamResponse::Denied { code, message } => {
                Err(UpstreamError::Denied(Denial::new(code, message)))
            }
        }
    }
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        self.ctx.connections.borrow_mut().remove(&self.id);
    }
}

#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod guest;

#[macro_export]
macro_rules! export {
    (@init $async:literal) => {
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn weirwall_init(size: u32) -> i32 {
            unsafe { $crate::guest::init(size, $async) }
        }
    };
    (sync $call:path) => {
        $crate::export!(@init false);
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn weirwall(ptr: *mut u8, env: *const u8, event: *const u8) -> *const u8 {
            unsafe { $crate::guest::run_sync(ptr, env, event, $call) }
        }
    };
    ($call:path) => {
        $crate::export!(@init true);
        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn weirwall(ptr: *mut u8, env: *const u8, event: *const u8) -> *const u8 {
            unsafe { $crate::guest::run(ptr, env, event, None, $call) }
        }

        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        unsafe extern "C" fn weirwall_compact(
            ptr: *mut u8,
            env: *const u8,
            event: *const u8,
            limit: u32,
        ) -> *const u8 {
            unsafe { $crate::guest::run(ptr, env, event, Some(limit as usize), $call) }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_on_one_upstream_route_independently() {
        use std::task::Waker;

        let ctx = Context::default();
        let a = ctx.open("service");
        let b = ctx.open("service");
        assert_ne!(a.id, b.id);
        assert!(ctx.actions.borrow().is_empty());
        for (connection, byte) in [(&a, 1), (&b, 2), (&a, 3)] {
            connection.send(vec![byte]);
            assert_eq!(
                ctx.actions.take(),
                [Action::Request {
                    upstream: "service".into(),
                    id: connection.id,
                    data: vec![byte],
                }]
            );
        }

        ctx.dispatch([
            Event::Response {
                id: b.id,
                result: UpstreamResponse::Data(vec![4]),
            },
            Event::Request(vec![5]),
            Event::Response {
                id: b.id,
                result: UpstreamResponse::End,
            },
        ]);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        let mut reply = std::pin::pin!(a.recv());
        assert!(reply.as_mut().poll(&mut cx).is_pending());
        ctx.dispatch([Event::Response {
            id: a.id,
            result: UpstreamResponse::End,
        }]);
        assert_eq!(reply.as_mut().poll(&mut cx), Poll::Ready(Ok(None)));
        assert_eq!(
            std::pin::pin!(b.recv()).poll(&mut cx),
            Poll::Ready(Ok(Some(vec![4])))
        );
        assert_eq!(
            std::pin::pin!(b.recv()).poll(&mut cx),
            Poll::Ready(Ok(None))
        );
        assert_eq!(
            std::pin::pin!(ctx.recv()).poll(&mut cx),
            Poll::Ready(vec![5])
        );
    }

    #[test]
    fn upstream_errors_preserve_only_public_details() {
        let ctx = Context::default();
        for (result, expected) in [
            (
                UpstreamResponse::Denied {
                    code: 429,
                    message: "slow down".into(),
                },
                Denial::new(429, "slow down"),
            ),
            (UpstreamResponse::Error, Denial::new(502, "upstream error")),
        ] {
            let stream = ctx.open("service");
            ctx.dispatch([Event::Response {
                id: stream.id,
                result,
            }]);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let Poll::Ready(Err(error)) = std::pin::pin!(stream.recv()).poll(&mut cx) else {
                panic!("expected terminal error")
            };
            assert_eq!(Denial::from(error), expected);
        }
    }

    #[test]
    fn update_uses_the_callers_revision() {
        let ctx = Context::default();
        ctx.env.borrow_mut().state.revision = 8;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut update = std::pin::pin!(ctx.update(3, Value::Null));
        assert!(update.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            ctx.actions.take(),
            [Action::Update {
                revision: 3,
                value: Value::Null
            }]
        );
        ctx.dispatch([Event::Updated(UpdateResult::Conflict)]);
        assert_eq!(update.poll(&mut cx), Poll::Ready(UpdateResult::Conflict));
    }

    #[test]
    fn dropping_connection_releases_buffer_and_ignores_late_replies() {
        let ctx = Context::default();
        let connection = ctx.open("service");
        let id = connection.id;
        let inbox = Rc::downgrade(&connection.responses);
        ctx.dispatch([Event::Response {
            id,
            result: UpstreamResponse::Data(vec![1]),
        }]);
        drop(connection);
        assert!(inbox.upgrade().is_none());
        ctx.dispatch([Event::Response {
            id,
            result: UpstreamResponse::End,
        }]);
        assert!(ctx.connections.borrow().is_empty());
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
        let wire = to_vec(&vec![Event::Response {
            id: 17,
            result: UpstreamResponse::Data(vec![1u8, 2]),
        }])
        .unwrap();
        let event: Vec<Event<&[u8]>> = from_slice(&wire).unwrap();
        assert_eq!(
            event,
            [Event::Response {
                id: 17,
                result: UpstreamResponse::Data(&[1, 2][..]),
            }]
        );
    }
}
