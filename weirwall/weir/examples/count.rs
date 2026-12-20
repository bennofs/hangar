mod pasiv;
use weirwall_weir::{Bytes, Context, Denial, Value, from_slice, to_vec};

pub async fn handle(ctx: &Context, _: Bytes) -> Result<(), Denial> {
    let connection = ctx.open("pasiv");
    let namespace = match ctx.env().configuration {
        Value::Text(name) => name,
        Value::Null => "default".into(),
        _ => return Err(Denial::new(500, "invalid namespace")),
    };
    connection.send(pasiv::request(&namespace, "metrics"));
    if let Some(bytes) = connection.recv().await?
        && let Ok(Value::Map(fields)) = from_slice(&bytes)
        && let Some(Value::Integer(count)) = fields.get(&Value::Text("vms".into()))
    {
        ctx.respond(to_vec(count).unwrap());
    }
    Ok(())
}

weirwall_weir::export!(handle);
