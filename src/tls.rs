//! TLS termination. Only explicit intercept rules can skip chain verification.
//! Even on those connections rustls verifies handshake signatures.
use crate::{audit::Audit, policy::Config};
use anyhow::{Context, Result, ensure};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    *,
};
use std::{io::Cursor, sync::Arc};

// Share rcgen's ring backend to keep a single native crypto dependency.
#[expect(
    deprecated,
    reason = "ring supports the classical key exchanges used here"
)]
pub fn provider() -> Arc<crypto::CryptoProvider> {
    static PROVIDER: std::sync::LazyLock<Arc<crypto::CryptoProvider>> =
        std::sync::LazyLock::new(|| Arc::new(crypto::ring::default_provider()));
    PROVIDER.clone()
}

#[derive(Debug)]
struct Intercept;
impl ServerCertVerifier for Intercept {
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
        m: &[u8],
        c: &CertificateDer<'_>,
        s: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(m, c, s, &provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        s: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(m, c, s, &provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
struct Keys(Audit);
impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("pcapng")
    }
}
impl KeyLog for Keys {
    fn log(&self, label: &str, random: &[u8], secret: &[u8]) {
        use std::fmt::Write;
        let mut line = label.to_owned();
        for b in [random, secret] {
            line.push(' ');
            for x in b {
                write!(line, "{x:02x}").unwrap()
            }
        }
        line.push('\n');
        let _ = self.0.lock().unwrap().capture(line.as_bytes(), true);
    }
}
pub fn server(c: &Config, n: &str, a: &Audit) -> Result<ServerConnection> {
    let key = rcgen::KeyPair::generate()?;
    let leaf = rcgen::CertificateParams::new(vec![n.into()])?
        .signed_by(&key, c.issuer.as_ref().context("missing CA")?)?;
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    if c.pcap.enabled {
        cfg.key_log = Arc::new(Keys(a.clone()))
    }
    Ok(ServerConnection::new(Arc::new(cfg))?)
}
pub fn client(n: &str, intercept: bool, a: &Audit, capture: bool) -> Result<ClientConnection> {
    let b =
        ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?;
    let mut cfg = if intercept {
        b.dangerous()
            .with_custom_certificate_verifier(Arc::new(Intercept))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        ensure!(!roots.is_empty(), "no trust roots");
        b.with_root_certificates(roots).with_no_client_auth()
    };
    if capture {
        cfg.key_log = Arc::new(Keys(a.clone()))
    }
    Ok(ClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from(n.to_owned())?,
    )?)
}
pub fn hello(bytes: &[u8]) -> Result<Option<String>> {
    let mut a = server::Acceptor::default();
    let mut input = Cursor::new(bytes);
    while a.read_tls(&mut input)? > 0 {
        if let Some(h) = a.accept().map_err(|(e, _)| e)? {
            return Ok(Some(
                h.client_hello()
                    .server_name()
                    .context("missing SNI")?
                    .to_ascii_lowercase(),
            ));
        }
    }
    Ok(None)
}
