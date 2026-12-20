use weirwall_weir::{Bytes, Context, Denial, Value, from_slice, to_vec};

// Send null to read, or a replacement value to attempt a write.
// The caller can recompute a rejected write from the returned snapshot.
pub async fn handle(ctx: &Context, mut input: Bytes) -> Result<(), Denial> {
    let mut revision = ctx.env().state.revision;
    loop {
        let before = ctx.env().state.revision;
        let result = match from_slice(&input).unwrap() {
            Value::Null => None,
            value => Some(ctx.update(revision, value).await),
        };
        let state = ctx.env().state;
        revision = state.revision;
        ctx.respond(to_vec(&(before, result, revision, state.value)).unwrap());
        input = ctx.recv().await;
    }
}

weirwall_weir::export!(handle);
