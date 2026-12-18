use futures_util::future::{Either, select};
use siev_authlet::{Bytes, Session, UpstreamResponse};
use std::pin::pin;

// Both examples relay a single operation through slot zero.
pub async fn run(session: &Session, first: Bytes) {
    let connection = session.open(0);
    connection.send(first);
    loop {
        match select(pin!(session.recv()), pin!(connection.recv())).await {
            Either::Left((data, _)) => connection.send(data),
            Either::Right((UpstreamResponse::Data(data), _)) => session.respond(data),
            Either::Right((UpstreamResponse::End | UpstreamResponse::Error, _)) => return,
        }
    }
}
