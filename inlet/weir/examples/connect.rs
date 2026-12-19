//! Send one fixed probe to a configured local TCP service and read its response.
use inlet_weir::{Bytes, Session, connect::Transport, to_vec};

pub async fn handle(session: &Session, _: Bytes) {
    let inlet_weir::Value::Integer(port) = session.env().configuration else {
        return session.deny(500, "missing port");
    };
    let Ok(port) = u16::try_from(port) else {
        return session.deny(500, "bad port");
    };
    let Ok(stream) = session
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
        .await
    else {
        return session.deny(502, "connection failed");
    };
    stream.send(b"ping".to_vec());
    stream.shutdown();
    let mut reply = Vec::new();
    while reply.len() < 4 {
        let Ok(Some(bytes)) = stream.recv().await else {
            return session.deny(502, "short response");
        };
        reply.extend(bytes);
    }
    session.respond(to_vec(&reply).unwrap());
}

inlet_weir::export!(handle);
