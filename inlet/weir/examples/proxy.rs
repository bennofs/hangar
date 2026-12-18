mod relay;

use inlet_weir::{Bytes, Session};

pub async fn handle(session: &Session, input: Bytes) {
    relay::run(session, input).await;
}

inlet_weir::export!(handle);
