use weirwall_weir::{Bytes, Context, Denial, to_vec};

// Send the same item to both upstreams and return the count reply first.
pub async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    let count = ctx.open("count");
    count.send(input.clone());
    let pasiv = ctx.open("pasiv");
    pasiv.send(input.clone());
    if let Some(first) = count.recv().await?
        && let Some(second) = pasiv.recv().await?
    {
        let user = ctx.env().user.map(|u| u.sub);
        ctx.respond(to_vec(&(user, input, first, second)).unwrap());
    }
    Ok(())
}

weirwall_weir::export!(handle);
