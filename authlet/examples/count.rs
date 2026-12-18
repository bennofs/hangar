use siev_authlet::{Session, UpstreamResponse, Value, from_slice, request, to_vec};

pub async fn call(session: &Session) {
    session.recv().await;
    if let UpstreamResponse::Data(bytes) = session.request(0, request("default", "metrics")).await
        && let Ok(Value::Map(fields)) = from_slice(&bytes)
        && let Some(Value::Integer(count)) = fields.get(&Value::Text("vms".into()))
    {
        session.respond(to_vec(count).unwrap());
    }
}

siev_authlet::export!(call);
