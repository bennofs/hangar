//! Adapt full-duplex WebSockets to the blocking guest and tunnel relays.
//! Each direction has its own EOF so TCP half-closes survive a reverse proxy.
use anyhow::{Context, Result, bail};
use futures_util::{SinkExt, StreamExt};
use std::os::unix::net::UnixStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

pub fn pair() -> Result<(UnixStream, tokio::net::UnixStream)> {
    let (local, remote) = UnixStream::pair()?;
    remote.set_nonblocking(true)?;
    Ok((local, tokio::net::UnixStream::from_std(remote)?))
}

// Only tunnels can continue after the guest has finished sending output.
pub enum Session {
    Tunnel,
    Guest,
    Client,
}

pub async fn bridge<S: AsyncRead + AsyncWrite + Unpin>(
    ws: WebSocketStream<S>,
    mut local: tokio::net::UnixStream,
    session: Session,
) -> Result<()> {
    let (mut output, mut input) = ws.split();
    let (mut reader, mut writer) = local.split();
    let upload = async {
        let mut buf = [0; 65536];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                output.send(Message::text("eof")).await?;
                return Ok::<_, anyhow::Error>(());
            }
            output.send(Message::binary(buf[..n].to_vec())).await?;
        }
    };
    let download = async {
        let mut closed = false;
        loop {
            match input.next().await.context("WebSocket disconnected")?? {
                Message::Binary(_) if closed => continue,
                Message::Binary(data) => {
                    // A fast command can exit before its stdin arrives. Stop
                    // feeding it, but let the other half drain the exit frame.
                    if let Err(e) = writer.write_all(&data).await {
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        ) {
                            closed = true;
                            continue;
                        }
                        return Err(e.into());
                    }
                }
                Message::Text(text) if text == "eof" => {
                    if !matches!(session, Session::Client) {
                        writer.shutdown().await?;
                    }
                    return Ok(true);
                }
                Message::Close(_) => return Ok(false),
                Message::Ping(_) | Message::Pong(_) => (),
                _ => bail!("unexpected WebSocket message"),
            }
        }
    };
    {
        tokio::pin!(upload, download);
        tokio::select! {
            result = &mut upload => {
                result?;
                if matches!(session, Session::Guest) {
                    // Drain late stdin until the client acknowledges EOF. Closing
                    // with unread data can reset the connection before it reads
                    // the exit status. Bound the wait for unresponsive clients.
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), download).await;
                } else {
                    download.await?;
                }
            }
            result = &mut download => {
                let half_closed = result?;
                if half_closed && !matches!(session, Session::Client) { upload.await?; }
            }
        }
    }
    // Both sides may close immediately after the final output.
    let _ = output.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, net::Shutdown};
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test]
    async fn late_input_does_not_cancel_pending_output() {
        let (mut guest, peer) = pair().unwrap();
        let (client, server) = tokio::io::duplex(128);
        let mut ws = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        // Hold output in the bridge until the write to closed stdin fails.
        guest.write_all(&[42; 4096]).unwrap();
        guest.shutdown(Shutdown::Both).unwrap();
        ws.send(Message::binary(vec![1])).await.unwrap();
        let task = tokio::spawn(bridge(server, peer, Session::Guest));
        let result = ws.next().await.unwrap().unwrap();
        assert_eq!(result.into_data().as_ref(), &[42; 4096]);
        assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("eof"));
        ws.close(None).await.unwrap();
        task.await.unwrap().unwrap();
    }
}
