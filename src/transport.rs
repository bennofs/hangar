use crate::policy::{Instance, LIMIT};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, de::IgnoredAny};
use siev_authlet::{Action, Event};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

pub enum Output {
    Reply(Vec<u8>),
    Stream(UnixStream),
}

fn check(bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= LIMIT);
    serde_cbor::from_slice::<IgnoredAny>(bytes)?;
    Ok(())
}

// Preserve bytes following the first item, e.g. pipelined terminal input.
async fn first(stream: &mut (impl AsyncRead + Unpin)) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0; 16384];
    loop {
        let n = stream.read(&mut chunk).await?;
        ensure!(n != 0, "missing CBOR item");
        buf.extend_from_slice(&chunk[..n]);
        let mut de = serde_cbor::Deserializer::from_slice(&buf);
        match IgnoredAny::deserialize(&mut de) {
            Ok(_) => {
                let end = de.byte_offset();
                ensure!(end <= LIMIT);
                let rest = buf.split_off(end);
                return Ok((buf, rest));
            }
            Err(e) if e.is_eof() && buf.len() < LIMIT => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

pub async fn dispatch(socket: &Path, instance: Arc<Instance>, request: Vec<u8>) -> Result<Output> {
    check(&request)?;
    let mut current = Some(instance);
    let mut event = Event::Request(request);
    let mut waiting = Vec::new();
    // Bound repeated calls independently of the depth of the delegation chain.
    for _ in 0..128 {
        let response = if let Some(node) = current {
            match node.invoke(event).await? {
                Action::Forward(bytes) => {
                    check(&bytes)?;
                    event = Event::Request(bytes);
                    current = node.parent.clone();
                    continue;
                }
                Action::Call { request, context } => {
                    check(&request)?;
                    ensure!(context.len() <= LIMIT);
                    event = Event::Request(request);
                    current = node.parent.clone();
                    waiting.push((node, context));
                    continue;
                }
                Action::Reply(bytes) => {
                    check(&bytes)?;
                    bytes
                }
                Action::Deny | Action::Accept => bail!("denied"),
            }
        } else {
            let Event::Request(bytes) = event else {
                unreachable!()
            };
            let mut upstream = UnixStream::connect(socket).await?;
            upstream.write_all(&bytes).await?;
            if waiting.is_empty() {
                return Ok(Output::Stream(upstream));
            }
            first(&mut upstream).await?.0
        };
        let Some((caller, context)) = waiting.pop() else {
            return Ok(Output::Reply(response));
        };
        event = Event::Response { context, response };
        current = Some(caller);
    }
    bail!("operation budget exceeded")
}

pub async fn single(socket: &Path, node: Arc<Instance>, bytes: Vec<u8>) -> Result<Vec<u8>> {
    match dispatch(socket, node, bytes).await? {
        Output::Reply(bytes) => Ok(bytes),
        Output::Stream(mut upstream) => Ok(first(&mut upstream).await?.0),
    }
}

pub async fn tunnel(
    mut client: impl AsyncRead + AsyncWrite + Unpin,
    socket: &Path,
    node: Arc<Instance>,
) -> Result<()> {
    let start = async {
        let (request, rest) = first(&mut client).await?;
        anyhow::Ok((dispatch(socket, node, request).await?, rest))
    };
    match timeout(Duration::from_secs(30), start).await {
        Ok(Ok((Output::Stream(mut upstream), rest))) => {
            upstream.write_all(&rest).await?;
            relay(client, upstream).await?;
        }
        Ok(Ok((Output::Reply(bytes), _))) => client.write_all(&bytes).await?,
        _ => {
            client
                .write_all(&serde_cbor::to_vec(&std::collections::BTreeMap::from([(
                    "error",
                    "Siev denied operation",
                )]))?)
                .await?
        }
    }
    Ok(())
}

// The server closes after one operation. Don't wait for the client to
// close first. A client half-close still permits reading the response.
pub async fn relay(
    client: impl AsyncRead + AsyncWrite + Unpin,
    server: impl AsyncRead + AsyncWrite + Unpin,
) -> Result<()> {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    let response = tokio::io::copy(&mut sr, &mut cw);
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => { result?; }
        result = tokio::io::copy(&mut cr,&mut sw) => {
            result?;
            sw.shutdown().await?;
            response.await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn item_boundary() {
        let data = b"\x82\x01\x02\x63Eof";
        assert!(check(data).is_err());
        assert!(check(&data[..2]).is_err());
        let (one, rest) = first(&mut data.as_slice()).await.unwrap();
        assert_eq!(one, &data[..3]);
        assert_eq!(rest, &data[3..]);
    }
}
