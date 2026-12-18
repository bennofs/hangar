use siev_authlet::{Bytes, Session, UpstreamResponse::Data, to_vec};

// Send the same item to both slots, then return their first replies in
// slot order together with the original input and common subject.
pub async fn handle(session: &Session, input: Bytes) {
    let a = session.open(0);
    a.send(input.clone());
    let b = session.open(1);
    b.send(input.clone());
    if let Data(first) = a.recv().await
        && let Data(second) = b.recv().await
    {
        let user = session.env().user.map(|u| u.sub);
        session.respond(to_vec(&(user, input, first, second)).unwrap());
    }
}

siev_authlet::export!(handle);
