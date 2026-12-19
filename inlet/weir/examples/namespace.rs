mod relay;

use inlet_weir::{Bytes, Session, Value, from_slice, to_vec};

pub async fn handle(session: &Session, input: Bytes) {
    let Some(user) = session.env().user else {
        return session.deny(403, "authorization denied");
    };
    let namespace = format!("user-{}", user.sub);
    if namespace.len() > 255 {
        return session.deny(403, "authorization denied");
    }
    let Ok(Value::Map(mut fields)) = from_slice(&input) else {
        return session.deny(400, "expected a request map");
    };
    // Copy defaults to the enforced source namespace when the destination is omitted.
    fields.remove(&Value::Text("to_namespace".into()));
    fields.insert(Value::Text("namespace".into()), Value::Text(namespace));
    relay::run(session, to_vec(&fields).unwrap()).await;
}

inlet_weir::export!(handle);
