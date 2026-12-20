use futures_util::future::{Either, select};
use std::pin::pin;
use weirwall_weir::{Bytes, Context, Denial};

// Both examples relay a single operation through the pasiv upstream.
pub async fn run(ctx: &Context, first: Bytes) -> Result<(), Denial> {
    let connection = ctx.open("pasiv");
    connection.send(first);
    loop {
        match select(pin!(ctx.recv()), pin!(connection.recv())).await {
            Either::Left((data, _)) => connection.send(data),
            Either::Right((result, _)) => match result? {
                Some(data) => ctx.respond(data),
                None => return Ok(()),
            },
        }
    }
}
