//! Request the SSH userauth service from a loopback server with a pinned key.
use futures_util::future::join;
use weirwall_weir::{
    Bytes, Context, Denial,
    connect::{Identity, Transport, Trust},
    to_vec,
};

pub async fn handle(ctx: &Context, _: Bytes) -> Result<(), Denial> {
    let Ok((port, pinned)) =
        serde_cbor::value::from_value::<(u16, Vec<u8>)>(ctx.env().configuration)
    else {
        return Err(Denial::new(500, "expected port and host key"));
    };
    let stream = ctx
        .connect(
            "network",
            "127.0.0.1",
            port,
            Transport::Ssh(Trust::Replace(vec![])),
            |addresses| {
                addresses
                    .into_iter()
                    .filter(|ip| ip.is_loopback())
                    .collect()
            },
            |peer| matches!(&peer.identity, Identity::Ssh { key, .. } if key.as_ref() == pinned),
        )
        .await?;

    // Poll the receive first. The server waits for our request before replying.
    let (reply, ()) = join(stream.recv(), async {
        stream.send(b"\x05\0\0\0\x0cssh-userauth".to_vec());
    })
    .await;
    let Some(packet) = reply? else {
        return Err(Denial::new(502, "missing service reply"));
    };
    stream.close();
    ctx.respond(to_vec(&packet).unwrap());
    Ok(())
}

weirwall_weir::export!(handle);
