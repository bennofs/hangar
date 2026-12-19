use inlet_weir::Bytes;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

pub type Headers = Vec<(String, ByteBuf)>;

#[derive(Serialize, Deserialize)]
pub struct Call {
    pub method: String,
    pub url: String,
    pub headers: Headers,
    #[serde(with = "serde_bytes")]
    pub body: Bytes,
}

#[derive(Serialize, Deserialize)]
pub struct Reply {
    pub status: u16,
    pub headers: Headers,
    #[serde(with = "serde_bytes")]
    pub body: Bytes,
}

pub fn headers(map: &http::HeaderMap) -> Headers {
    map.iter()
        .map(|(name, value)| (name.to_string(), ByteBuf::from(value.as_bytes())))
        .collect()
}
