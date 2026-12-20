use anyhow::{Context, Result, ensure};
use serde_bytes::ByteBuf;
use std::sync::{Arc, OnceLock};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
        client::{
            WebPkiServerVerifier,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        },
        crypto::{self, WebPkiSupportedAlgorithms},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    },
};
use weirwall_weir::connect::{Identity, Peer, Trust};

fn roots(trust: Trust) -> Result<RootCertStore> {
    static SYSTEM: OnceLock<RootCertStore> = OnceLock::new();
    let (mut store, additional) = match trust {
        Trust::Extend(certs) => (
            SYSTEM
                .get_or_init(|| {
                    let mut store = RootCertStore::empty();
                    store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
                    store
                })
                .clone(),
            certs,
        ),
        Trust::Replace(certs) => (RootCertStore::empty(), certs),
    };
    for cert in additional {
        if cert.trim_ascii_start().starts_with(b"-----BEGIN") {
            let before = store.len();
            for entry in CertificateDer::pem_slice_iter(&cert) {
                store.add(entry?)?;
            }
            ensure!(store.len() > before, "empty CA bundle");
        } else {
            store.add(CertificateDer::from(cert.into_vec()))?;
        }
    }
    Ok(store)
}

// Defer *trust* to the guest. The handshake must still authenticate the
// presented key. No application data or resumption state is shared before approval.
#[derive(Debug)]
struct DeferredTrust(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for DeferredTrust {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(message, cert, sig, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(message, cert, sig, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

pub(super) async fn start(
    socket: TcpStream,
    host: String,
    trust: Trust,
) -> Result<(TlsStream<TcpStream>, Peer)> {
    let name = ServerName::try_from(host)?;
    let address = socket.peer_addr()?.ip();
    let store = tokio::task::spawn_blocking(move || roots(trust)).await??;
    // Use the same provider as Weirwall's reqwest client.
    #[allow(deprecated)]
    let provider = Arc::new(crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DeferredTrust(
            provider.signature_verification_algorithms,
        )))
        .with_no_client_auth();
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name.clone(), socket)
        .await?;
    let chain = stream
        .get_ref()
        .1
        .peer_certificates()
        .context("missing TLS chain")?;
    let (leaf, intermediates) = chain.split_first().context("empty TLS chain")?;
    let validation = if store.is_empty() {
        Err("empty trust store".to_owned())
    } else {
        WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider)
            .build()?
            .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    let identity = Identity::Tls {
        chain: chain
            .iter()
            .map(|cert| ByteBuf::from(cert.as_ref()))
            .collect(),
    };
    Ok((
        stream,
        Peer {
            address,
            identity,
            validation,
        },
    ))
}
