mod relay;

use siev_authlet::{Bytes, Session};

pub async fn handle(session: &Session, input: Bytes) {
    relay::run(session, input).await;
}

siev_authlet::export!(handle);
