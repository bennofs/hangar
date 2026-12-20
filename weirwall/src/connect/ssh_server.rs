//! Transport-only loopback peer for the connect and Wasm tests.
use anyhow::{Result, ensure};
use puressh::{
    auth::Authenticator,
    driver::{Event, ServerDriver},
    hazmat::transport::RekeyPolicy,
    hostkey::HostKey,
    server::{AuthenticatorFactory, CommandHandler, Config, ExecResult, SessionEnv},
};
use std::{sync::Arc, time::Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

struct Unused;
impl AuthenticatorFactory for Unused {
    fn build(&self) -> Box<dyn Authenticator> {
        unreachable!()
    }
}
impl CommandHandler for Unused {
    fn handle(&self, _: &str, _: &SessionEnv, _: &str) -> ExecResult {
        unreachable!()
    }
}

pub struct Server {
    socket: TcpStream,
    driver: Box<ServerDriver>,
}

impl Server {
    pub async fn accept(socket: TcpStream, key: Box<dyn HostKey + Send + Sync>) -> Result<Self> {
        let config = Config::new(vec![key], Arc::new(Unused), vec![], Arc::new(Unused));
        let mut driver = Box::new(ServerDriver::new(Arc::new(config)));
        driver.start(Instant::now())?;
        let mut server = Self { socket, driver };
        server.flush().await?;
        ensure!(matches!(
            server.event().await?,
            Some(Event::HandshakeComplete)
        ));
        Ok(server)
    }

    async fn flush(&mut self) -> Result<()> {
        while let Some(frame) = self.driver.poll_transmit() {
            self.socket.write_all(&frame).await?;
        }
        Ok(())
    }

    async fn event(&mut self) -> Result<Option<Event>> {
        let mut buf = vec![0; 8192];
        loop {
            if let Some(event) = self.driver.poll_event() {
                return Ok(Some(event));
            }
            let n = self.socket.read(&mut buf).await?;
            if n == 0 {
                return Ok(None);
            }
            self.driver.handle_input(&buf[..n], Instant::now())?;
            self.flush().await?;
        }
    }

    pub async fn service_request(mut self) -> Result<Vec<u8>> {
        let Some(Event::AppData(mut packet)) = self.event().await? else {
            anyhow::bail!("missing service request")
        };
        assert_eq!(packet, b"\x05\0\0\0\x0cssh-userauth");
        packet[0] = 6;
        self.driver.enqueue_payload(&packet)?;
        self.flush().await?;
        Ok(self.driver.session_id().to_vec())
    }

    pub async fn unsolicited_and_rekey(
        mut self,
        sent: tokio::sync::oneshot::Sender<()>,
    ) -> Result<()> {
        self.driver.enqueue_payload(b"\xf0early")?;
        self.flush().await?;
        sent.send(()).unwrap();
        let Some(Event::AppData(packet)) = self.event().await? else {
            anyhow::bail!("missing request")
        };
        assert_eq!(packet, b"\xf1request");
        let mut policy = RekeyPolicy::default();
        policy.max_bytes = 1;
        self.driver.set_rekey_policy(policy);
        self.driver.handle_timeout(Instant::now())?;
        ensure!(self.driver.is_kexing());
        // The driver defers this reply until the new keys are active.
        self.driver.enqueue_payload(b"\xf2reply")?;
        self.flush().await?;
        ensure!(self.event().await?.is_none());
        Ok(())
    }
}
