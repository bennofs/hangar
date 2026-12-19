use inlet_weir::{Bytes, Session, from_slice};

// Echo a CBOR item and record it privately for the creator.
pub async fn handle(session: &Session, input: Bytes) {
    let record = from_slice(&input).unwrap();
    session.respond(input);
    session.log(record);
}

inlet_weir::export!(handle);
