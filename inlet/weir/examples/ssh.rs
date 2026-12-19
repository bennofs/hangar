//! Request the SSH userauth service from a loopback server with a pinned key.
use futures_util::future::join;
use inlet_weir::{
    Bytes, Session,
    connect::{Identity, Transport, Trust},
    to_vec,
};

pub async fn handle(session: &Session, _: Bytes) {
    let Ok((port, pinned)) =
        serde_cbor::value::from_value::<(u16, Vec<u8>)>(session.env().configuration)
    else {
        return session.deny(500, "expected port and host key");
    };
    let Ok(stream) = session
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
        .await
    else {
        return session.deny(502, "SSH connection failed");
    };

    // Poll the receive first. The server waits for our request before replying.
    let (reply, ()) = join(stream.recv(), async {
        stream.send(b"\x05\0\0\0\x0cssh-userauth".to_vec());
    })
    .await;
    let Ok(Some(packet)) = reply else {
        return session.deny(502, "missing service reply");
    };
    stream.close();
    session.respond(to_vec(&packet).unwrap());
}

inlet_weir::export!(handle);
