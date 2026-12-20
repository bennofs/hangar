use super::*;
use puressh::{
    cert::{CertType, CertificateBuilder},
    hostkey::{CertHostKey, Ed25519HostKey, HostKey},
    key::PublicKey,
};
use serde_bytes::ByteBuf;
use tokio::{net::TcpListener, sync::mpsc};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
};

struct Probe {
    commands: mpsc::Sender<Vec<u8>>,
    events: mpsc::Receiver<(RequestId, Response)>,
}

impl Probe {
    async fn start(port: u16, transport: Transport) -> Self {
        let (commands, rx) = mpsc::channel(8);
        let (tx, events) = mpsc::channel(8);
        tokio::spawn(async move {
            let end = run(rx, tx.clone(), 1, None).await.unwrap_or_else(|err| {
                eprintln!("{err:#}");
                Response::Error
            });
            let _ = tx.send((1, end)).await;
        });
        let mut probe = Self { commands, events };
        probe
            .send(Command::Open {
                host: "localhost".into(),
                port,
                transport,
            })
            .await;
        let Event::Resolved(ips) = probe.event().await else {
            panic!()
        };
        assert!(ips.contains(&IpAddr::from([127, 0, 0, 1])));
        probe
    }

    async fn select(&self) {
        self.send(Command::Select(vec![[127, 0, 0, 1].into()]))
            .await;
    }

    async fn send(&self, command: Command) {
        self.commands.send(to_vec(&command).unwrap()).await.unwrap();
    }

    async fn recv(&mut self) -> Response {
        timeout(Duration::from_secs(8), self.events.recv())
            .await
            .unwrap()
            .unwrap()
            .1
    }

    async fn event(&mut self) -> Event {
        let item = self.recv().await;
        let Response::Data(bytes) = item else {
            panic!("{item:?}")
        };
        from_slice(&bytes).unwrap()
    }
}

#[tokio::test]
async fn deny_before_dial() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    for (command, deny) in [
        (Command::Select(vec![]), true),
        (Command::Abort, true),
        (Command::Select(vec![[192, 0, 2, 1].into()]), false),
        (Command::Approve, false),
    ] {
        let mut probe = Probe::start(listener.local_addr()?.port(), Transport::Tcp).await;
        probe.send(command).await;
        let result = probe.recv().await;
        if deny {
            assert!(matches!(result, Response::Denied { .. }));
        } else {
            assert_eq!(result, Response::Error);
        }
    }
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn tcp_select_and_half_close() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut probe = Probe::start(listener.local_addr()?.port(), Transport::Tcp).await;
    probe.select().await;
    assert_eq!(
        probe.event().await,
        Event::Connected {
            address: [127, 0, 0, 1].into(),
            ssh_session_id: None
        }
    );
    let (mut socket, _) = listener.accept().await?;
    probe.send(Command::Data(vec![1, 2, 3].into())).await;
    probe.send(Command::Shutdown).await;
    let mut buf = Vec::new();
    socket.read_to_end(&mut buf).await?;
    assert_eq!(buf, [1, 2, 3]);
    socket.write_all(&[42]).await?;
    socket.shutdown().await?;
    assert_eq!(probe.event().await, Event::Data(vec![42].into()));
    assert_eq!(probe.recv().await, Response::End);
    Ok(())
}

#[tokio::test]
async fn tls_approval() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let cert = generated.cert.der().clone();
    let ca = ByteBuf::from(cert.as_ref());
    let key = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
    #[allow(deprecated)]
    let config = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key.into())?;
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
    for (trust, valid, allow) in [
        (Trust::Replace(vec![ca.clone()]), true, false),
        (Trust::Extend(vec![ca.clone()]), true, true),
        (Trust::Replace(vec![]), false, true),
        (Trust::default(), false, false),
    ] {
        let mut probe = Probe::start(listener.local_addr()?.port(), Transport::Tls(trust)).await;
        probe.select().await;
        let mut socket = acceptor.accept(listener.accept().await?.0).await?;
        socket.write_all(b"early").await?;
        let Event::Peer(peer) = probe.event().await else {
            panic!()
        };
        assert_eq!(peer.validation.is_ok(), valid, "{peer:?}");
        assert_eq!(
            peer.identity,
            Identity::Tls {
                chain: vec![ca.clone()]
            }
        );
        assert!(
            timeout(Duration::from_millis(20), probe.events.recv())
                .await
                .is_err()
        );
        if allow {
            probe.send(Command::Approve).await;
            assert!(matches!(probe.event().await, Event::Connected { .. }));
            assert_eq!(probe.event().await, Event::Data(b"early".to_vec().into()));
            probe.send(Command::Data(vec![42].into())).await;
            assert_eq!(socket.read_u8().await?, 42);
            probe.send(Command::Close).await;
            assert_eq!(probe.recv().await, Response::End);
        } else {
            probe.send(Command::Abort).await;
            assert!(matches!(probe.recv().await, Response::Denied { .. }));
        }
    }
    Ok(())
}

#[tokio::test]
async fn ssh_transport() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let signer = Ed25519HostKey::from_seed(rand::random());
    let authority = ByteBuf::from(
        PublicKey::parse_wire_blob(&signer.public_blob())?
            .to_authorized_keys_line()
            .into_bytes(),
    );
    for (principal, trust, valid) in [
        (
            Some("localhost"),
            Trust::Replace(vec![authority.clone()]),
            true,
        ),
        (
            Some("other.example"),
            Trust::Replace(vec![authority.clone()]),
            false,
        ),
        (Some("localhost"), Trust::Extend(vec![authority]), true),
        (Some("localhost"), Trust::Replace(vec![]), false),
        (None, Trust::Replace(vec![]), false),
    ] {
        let key = Ed25519HostKey::from_seed(rand::random());
        let blob = key.public_blob();
        let key: Box<dyn HostKey + Send + Sync> = if let Some(name) = principal {
            let mut builder = CertificateBuilder::new(blob.clone(), CertType::Host, vec![1; 32]);
            builder.valid_principals = vec![name.into()];
            let cert = builder.sign(&signer.public_blob(), |msg| signer.sign(msg))?;
            Box::new(CertHostKey::new(
                Box::new(key),
                &cert,
                "ssh-ed25519-cert-v01@openssh.com",
            )?)
        } else {
            Box::new(key)
        };
        let mut probe = Probe::start(port, Transport::Ssh(trust)).await;
        probe.select().await;
        let socket = listener.accept().await?.0;
        let server = tokio::spawn(async move {
            ssh_server::Server::accept(socket, key)
                .await?
                .service_request()
                .await
        });
        let Event::Peer(peer) = probe.event().await else {
            panic!()
        };
        assert_eq!(peer.validation.is_ok(), valid, "{:?}", peer.validation);
        let Identity::Ssh {
            key,
            certificate: cert,
        } = peer.identity
        else {
            panic!()
        };
        assert_eq!(key.as_ref(), blob);
        assert_eq!(cert.is_some(), principal.is_some());
        probe.send(Command::Approve).await;
        let Event::Connected {
            ssh_session_id: Some(id),
            ..
        } = probe.event().await
        else {
            panic!()
        };
        probe
            .send(Command::Data(ByteBuf::from(
                b"\x05\0\0\0\x0cssh-userauth".as_slice(),
            )))
            .await;
        assert_eq!(
            probe.event().await,
            Event::Data(ByteBuf::from(b"\x06\0\0\0\x0cssh-userauth".as_slice()))
        );
        assert_eq!(id.as_ref(), server.await??);
        assert_eq!(probe.recv().await, Response::End);
    }
    Ok(())
}

#[tokio::test]
async fn ssh_unsolicited_packets_and_rekey() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let mut probe = Probe::start(port, Transport::Ssh(Trust::Replace(vec![]))).await;
    probe.select().await;
    let (sent, ready) = tokio::sync::oneshot::channel();
    let socket = listener.accept().await?.0;
    let server = tokio::spawn(async move {
        let key = Ed25519HostKey::from_seed(rand::random());
        ssh_server::Server::accept(socket, Box::new(key))
            .await?
            .unsolicited_and_rekey(sent)
            .await
    });
    assert!(matches!(probe.event().await, Event::Peer(_)));
    timeout(Duration::from_secs(8), ready).await??;
    assert!(
        timeout(Duration::from_millis(50), probe.events.recv())
            .await
            .is_err()
    );
    probe.send(Command::Approve).await;
    assert!(matches!(probe.event().await, Event::Connected { .. }));
    assert_eq!(
        probe.event().await,
        Event::Data(ByteBuf::from(&b"\xf0early"[..]))
    );
    probe
        .send(Command::Data(ByteBuf::from(&b"\xf1request"[..])))
        .await;
    assert_eq!(
        probe.event().await,
        Event::Data(ByteBuf::from(&b"\xf2reply"[..]))
    );
    probe.send(Command::Close).await;
    assert_eq!(probe.recv().await, Response::End);
    server.await??;
    Ok(())
}

#[tokio::test]
#[ignore = "requires OpenSSH ssh-keygen and /usr/sbin/sshd"]
async fn openssh_host_certificate() -> Result<()> {
    use std::{
        os::fd::OwnedFd,
        process::{Command as Process, Stdio},
    };
    let dir = tempfile::tempdir()?;
    let keygen = |args: &[&str]| -> Result<()> {
        ensure!(
            Process::new("ssh-keygen")
                .current_dir(dir.path())
                .args(args)
                .status()?
                .success()
        );
        Ok(())
    };
    for file in ["host", "ca"] {
        keygen(&["-q", "-t", "ed25519", "-N", "", "-f", file])?;
    }
    keygen(&[
        "-q",
        "-s",
        "ca",
        "-I",
        "weirwall-test",
        "-h",
        "-n",
        "localhost",
        "host.pub",
    ])?;
    let ca = std::fs::read(dir.path().join("ca.pub"))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut probe = Probe::start(
        listener.local_addr()?.port(),
        Transport::Ssh(Trust::Replace(vec![ca.into()])),
    )
    .await;
    probe.select().await;
    let socket = listener.accept().await?.0.into_std()?;
    socket.set_nonblocking(false)?;
    // Inetd mode accepts exactly this loopback connection and opens no listener.
    let mut server = Process::new("/usr/sbin/sshd")
        .args(["-i", "-e", "-f", "/dev/null", "-h"])
        .arg(dir.path().join("host"))
        .arg("-o")
        .arg(format!(
            "HostCertificate={}",
            dir.path().join("host-cert.pub").display()
        ))
        .args(["-o", "DenyUsers=*"])
        .stdin(Stdio::from(OwnedFd::from(socket.try_clone()?)))
        .stdout(Stdio::from(OwnedFd::from(socket)))
        .spawn()?;
    let Event::Peer(peer) = probe.event().await else {
        panic!()
    };
    assert!(matches!(
        peer.identity,
        Identity::Ssh {
            certificate: Some(_),
            ..
        }
    ));
    assert_eq!(peer.validation, Ok(()));
    probe.send(Command::Approve).await;
    assert!(matches!(
        probe.event().await,
        Event::Connected {
            ssh_session_id: Some(_),
            ..
        }
    ));
    probe
        .send(Command::Data(ByteBuf::from(
            b"\x05\0\0\0\x0cssh-userauth".as_slice(),
        )))
        .await;
    assert_eq!(
        probe.event().await,
        Event::Data(ByteBuf::from(b"\x06\0\0\0\x0cssh-userauth".as_slice()))
    );
    probe.send(Command::Close).await;
    assert_eq!(probe.recv().await, Response::End);
    server.wait()?;
    Ok(())
}
