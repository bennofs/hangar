mod relay;

use weirwall_weir::{Bytes, Context, Denial, Value, from_slice, to_vec};

pub async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    let Some(user) = ctx.env().user else {
        return Err(Denial::new(403, "authorization denied"));
    };
    let namespace = format!("user-{}", user.sub);
    if namespace.len() > 255 {
        return Err(Denial::new(403, "authorization denied"));
    }
    let Ok(Value::Map(mut fields)) = from_slice(&input) else {
        return Err(Denial::new(400, "expected a request map"));
    };
    // Copy defaults to the enforced source namespace when the destination is omitted.
    fields.remove(&Value::Text("to_namespace".into()));
    fields.insert(Value::Text("namespace".into()), Value::Text(namespace));
    relay::run(ctx, to_vec(&fields).unwrap()).await
}

weirwall_weir::export!(handle);
