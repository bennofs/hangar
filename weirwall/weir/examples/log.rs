use weirwall_weir::{Bytes, Context, Denial, from_slice};

// Echo a CBOR item and record it privately for the creator.
pub async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    let record = from_slice(&input).unwrap();
    ctx.respond(input);
    ctx.log(record);
    Ok(())
}

weirwall_weir::export!(handle);
