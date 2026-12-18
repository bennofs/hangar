use siev_authlet::{Session, Value, from_slice, to_vec};

pub async fn call(session: &Session) {
    let Some(user) = session.env().user else {
        return;
    };
    let namespace = format!("user-{}", user.sub);
    if namespace.len() > 255 {
        return;
    }
    let Ok(Value::Map(mut fields)) = from_slice(&session.recv().await) else {
        return;
    };
    fields.insert(Value::Text("namespace".into()), Value::Text(namespace));
    session.proxy(0, to_vec(&fields).unwrap()).await;
}

siev_authlet::export!(call);
