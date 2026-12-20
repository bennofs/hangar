//! Send one fixed probe to a configured local TCP service and read its response.
use weirwall_weir::{Bytes, Context, Denial, connect::Transport, to_vec};

pub async fn handle(ctx: &Context, _: Bytes) -> Result<(), Denial> {
    let weirwall_weir::Value::Integer(port) = ctx.env().configuration else {
        return Err(Denial::new(500, "missing port"));
    };
    let Ok(port) = u16::try_from(port) else {
        return Err(Denial::new(500, "bad port"));
    };
    let stream = ctx
        .connect(
            "network",
            "localhost",
            port,
            Transport::Tcp,
            |addresses| {
                addresses
                    .into_iter()
                    .filter(|ip| ip.is_loopback() && ip.is_ipv4())
                    .collect()
            },
            |peer| peer.validation.is_ok(),
        )
        .await?;
    stream.send(b"ping".to_vec());
    stream.shutdown();
    let mut reply = Vec::new();
    while reply.len() < 4 {
        let Some(bytes) = stream.recv().await? else {
            return Err(Denial::new(502, "short response"));
        };
        reply.extend(bytes);
    }
    ctx.respond(to_vec(&reply).unwrap());
    Ok(())
}

weirwall_weir::export!(handle);
