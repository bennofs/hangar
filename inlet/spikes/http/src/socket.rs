use super::{connect::Connect, upstream::public};
use anyhow::{Result, ensure};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

pub fn connector() -> Result<TlsConnector> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(std::sync::Arc::new(config)))
}

pub async fn connect(connector: TlsConnector, target: Connect) -> Result<TlsStream<TcpStream>> {
    let name = ServerName::try_from(target.host.as_str())?.to_owned();
    let addresses: Vec<_> = lookup_host((target.host.as_str(), target.port))
        .await?
        .filter(|addr| public(addr.ip()))
        .collect();
    ensure!(!addresses.is_empty(), "no public address");
    let socket = TcpStream::connect(&addresses[..]).await?;
    socket.set_nodelay(true)?;
    Ok(connector.connect(name, socket).await?)
}
