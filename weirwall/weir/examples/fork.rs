use weirwall_weir::{Bytes, Context, Denial, Value, from_slice, to_vec};

// Simulate provisioning. In production, take the ID from the trusted
// provisioning response and authorize the caller before handing out a token.
pub async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    let Value::Text(id) = from_slice(&input).map_err(|_| Denial::new(400, "expected ID"))? else {
        return Err(Denial::new(400, "expected ID"));
    };
    match ctx.env().state.value {
        Value::Null => {
            let token = ctx.fork(Value::Text(id)).await?;
            ctx.respond(to_vec(&token).unwrap());
        }
        Value::Text(allowed) if allowed == id => ctx.respond(input),
        _ => return Err(Denial::new(403, "wrong instance")),
    }
    Ok(())
}

weirwall_weir::export!(handle);
