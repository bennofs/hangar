use inlet_weir::{Bytes, Session, Value, from_slice, to_vec};

// Send null to read, or a replacement value to attempt a write.
// The caller can recompute a rejected write from the returned snapshot.
pub async fn handle(session: &Session, mut input: Bytes) {
    loop {
        let before = session.env().state_revision;
        let result = match from_slice(&input).unwrap() {
            Value::Null => None,
            value => Some(session.update(value).await),
        };
        let env = session.env();
        session.respond(to_vec(&(before, result, env.state_revision, env.state)).unwrap());
        input = session.recv().await;
    }
}

inlet_weir::export!(handle);
