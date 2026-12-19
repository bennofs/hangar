use inlet_weir::{Bytes, Session, UpstreamResponse::Data, to_vec};

// Send the same item to both upstreams and return the count reply first.
pub async fn handle(session: &Session, input: Bytes) {
    let count = session.open("count");
    count.send(input.clone());
    let pasiv = session.open("pasiv");
    pasiv.send(input.clone());
    if let Data(first) = count.recv().await
        && let Data(second) = pasiv.recv().await
    {
        let user = session.env().user.map(|u| u.sub);
        session.respond(to_vec(&(user, input, first, second)).unwrap());
    }
}

inlet_weir::export!(handle);
