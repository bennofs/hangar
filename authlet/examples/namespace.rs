mod relay;

use siev_authlet::{Bytes, Session, Value, from_slice, to_vec};

pub async fn handle(session: &Session, input: Bytes) {
    let Some(user) = session.env().user else {
        return;
    };
    let namespace = format!("user-{}", user.sub);
    if namespace.len() > 255 {
        return;
    }
    let Ok(Value::Map(mut fields)) = from_slice(&input) else {
        return;
    };
    fields.insert(Value::Text("namespace".into()), Value::Text(namespace));
    relay::run(session, to_vec(&fields).unwrap()).await;
}

siev_authlet::export!(handle);
