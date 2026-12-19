use inlet_weir::{Bytes, Session, UpstreamResponse, Value, from_slice, request, to_vec};

pub async fn handle(session: &Session, _: Bytes) {
    let connection = session.open("pasiv");
    let namespace = match session.env().configuration {
        Value::Text(name) => name,
        Value::Null => "default".into(),
        _ => return,
    };
    connection.send(request(&namespace, "metrics"));
    if let UpstreamResponse::Data(bytes) = connection.recv().await
        && let Ok(Value::Map(fields)) = from_slice(&bytes)
        && let Some(Value::Integer(count)) = fields.get(&Value::Text("vms".into()))
    {
        session.respond(to_vec(count).unwrap());
    }
}

inlet_weir::export!(handle);
