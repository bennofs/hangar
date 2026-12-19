use futures_util::future::{Either, select};
use inlet_weir::{Bytes, Context, Denial};
use std::pin::pin;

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
