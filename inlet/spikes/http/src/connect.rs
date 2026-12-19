use serde::{Deserialize, Serialize};
/// First message on a "tls" stream. Subsequent messages are CBOR byte strings.
#[derive(Serialize, Deserialize, Debug)]
pub struct Connect {
    pub host: String,
    pub port: u16,
}
