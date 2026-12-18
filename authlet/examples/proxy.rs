use siev_authlet::Session;

pub async fn call(session: &Session) {
    session.proxy(0, session.recv().await).await;
}

siev_authlet::export!(call);
