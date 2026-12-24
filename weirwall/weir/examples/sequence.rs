use weirwall_weir::{Action, Env, Event, to_vec};

// Number the first 255 client items using a one-byte buffer.
pub fn call(_: Env, state: &mut [u8], mut events: Vec<Event<&[u8]>>) -> Vec<Action> {
    // A scratch global is reset on every invocation, even within one connection.
    std::thread_local! {
        static CALLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    assert!(!CALLED.replace(true));
    let Some(Event::Request(bytes)) = events.drain(..).next() else {
        return vec![Action::End];
    };
    let Some(next) = state[0].checked_add(1) else {
        return vec![Action::End];
    };
    state[0] = next;
    vec![Action::Respond(
        to_vec(&(next, serde_bytes::Bytes::new(bytes))).unwrap(),
    )]
}

weirwall_weir::export!(sync call);
