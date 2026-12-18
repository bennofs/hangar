use siev_authlet::{Session, UpstreamResponse::Data, to_vec};

// Send the same item to both slots, then return their first replies in
// slot order together with the original input and common subject.
pub async fn call(session: &Session) {
    let input = session.recv().await;
    let a = session.open(0, input.clone());
    let b = session.open(1, input.clone());
    if let Data(first) = session.response(a).await
        && let Data(second) = session.response(b).await
    {
        let user = session.env().user.map(|u| u.sub);
        session.respond(to_vec(&(user, input, first, second)).unwrap());
    }
}

siev_authlet::export!(call);
