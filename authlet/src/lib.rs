//! Rust interface for Siev policies. One instance belongs to one token.
use serde::{Deserialize, Serialize};
pub use serde_cbor::{Value, from_slice, to_vec};

pub type Bytes = Vec<u8>;

#[derive(Serialize, Deserialize)]
pub enum Event {
    SignIn(String),
    Delegated,
    Request(#[serde(with = "serde_bytes")] Bytes),
    Response {
        #[serde(with = "serde_bytes")]
        context: Bytes,
        #[serde(with = "serde_bytes")]
        response: Bytes,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Action {
    /// Accept initialization. Only valid during sign-in or delegation.
    Accept,
    /// Hand off the entire operation, including any subsequent stream.
    Forward(#[serde(with = "serde_bytes")] Bytes),
    /// Ask the parent for one item, then resume with the supplied context.
    Call {
        #[serde(with = "serde_bytes")]
        request: Bytes,
        #[serde(with = "serde_bytes")]
        context: Bytes,
    },
    /// End the operation with a single CBOR value.
    Reply(#[serde(with = "serde_bytes")] Bytes),
    Deny,
}

pub trait Authlet: Default {
    /// The provider's stable subject for a root, None for a delegated instance.
    fn init(&mut self, _subject: Option<&str>) -> bool {
        true
    }
    fn request(&mut self, request: Bytes) -> Action;
    /// Other operations may run between request and response.
    fn response(&mut self, _context: Bytes, _response: Bytes) -> Action {
        Action::Deny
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

pub fn with_namespace(request: &[u8], namespace: &str) -> Action {
    let Ok(Value::Map(mut fields)) = from_slice(request) else {
        return Action::Deny;
    };
    fields.insert(
        Value::Text("namespace".into()),
        Value::Text(namespace.into()),
    );
    Action::Forward(to_vec(&fields).unwrap())
}

// Hyperlight copies a Vec parameter into malloc(len), and reads a
// little-endian length followed by bytes at the returned address. There
// is only one parameter and no re-entry or host imports.
#[doc(hidden)]
#[derive(Default)]
pub struct Guest<T> {
    policy: T,
    buffer: Bytes,
}

impl<T: Authlet> Guest<T> {
    pub fn allocate(&mut self, len: usize) -> *mut u8 {
        self.buffer.resize(len, 0);
        self.buffer.as_mut_ptr()
    }

    pub fn run(&mut self, ptr: *const u8) -> *const u8 {
        assert_eq!(ptr, self.buffer.as_ptr());
        let action = match from_slice(&self.buffer).unwrap() {
            Event::SignIn(sub) => self.init(Some(&sub)),
            Event::Delegated => self.init(None),
            Event::Request(bytes) => self.policy.request(bytes),
            Event::Response { context, response } => self.policy.response(context, response),
        };
        let bytes = to_vec(&action).unwrap();
        self.buffer.clear();
        self.buffer.extend((bytes.len() as u32).to_le_bytes());
        self.buffer.extend(bytes);
        self.buffer.as_ptr()
    }

    fn init(&mut self, subject: Option<&str>) -> Action {
        if self.policy.init(subject) {
            Action::Accept
        } else {
            Action::Deny
        }
    }
}

#[macro_export]
macro_rules! export {
    ($policy:ty) => {
        #[cfg(target_arch = "wasm32")]
        mod siev_exports {
            use super::*;
            std::thread_local! {
                static GUEST: std::cell::RefCell<$crate::Guest<$policy>> = Default::default();
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn malloc(len: usize) -> *mut u8 {
                GUEST.with_borrow_mut(|g| g.allocate(len))
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn free(_: *mut u8) {
                // The next malloc reuses the buffer.
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn siev(ptr: *const u8) -> *const u8 {
                GUEST.with_borrow_mut(|g| g.run(ptr))
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn namespace_is_mandatory_and_overwritten() {
        assert!(matches!(with_namespace(b"\x01", "a"), Action::Deny));
        for bytes in [request("other", "metrics"), vec![0xa0]] {
            let Action::Forward(bytes) = with_namespace(&bytes, "mine") else {
                panic!()
            };
            let fields: std::collections::BTreeMap<String, Value> = from_slice(&bytes).unwrap();
            assert_eq!(fields["namespace"], Value::Text("mine".into()));
        }
    }
}
