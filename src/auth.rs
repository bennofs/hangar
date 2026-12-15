//! A local socket is the local human credential. Explicit keys never inherit it.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use sha2::{Digest, Sha256};
pub fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
pub fn oidc(token: &str) -> Result<(String, u64)> {
    let issuer = env::var("PASIV_ISSUER")?;
    let audience = env::var("PASIV_AUDIENCE")?;
    let (data, sig) = token.rsplit_once('.').context("token")?;
    let (head, body) = data.split_once('.').context("token")?;
    let header: Value = serde_json::from_slice(&B64.decode(head)?)?;
    ensure!(
        header["alg"] == "RS256" && header["kid"].is_string(),
        "token algorithm"
    );
    let endpoint = env::var("PASIV_JWKS")?;
    let document = if Path::new(&endpoint).is_absolute() {
        fs::read_to_string(endpoint)?
    } else {
        ensure!(endpoint.starts_with("https://"), "JWKS requires HTTPS");
        run(Command::new("curl").args([
            "--disable",
            "--proto",
            "=https",
            "-fsS",
            "--max-time",
            "5",
            "--",
            &endpoint,
        ]))?
    };
    let keys: Value = serde_json::from_str(&document)?;
    let k = keys["keys"]
        .as_array()
        .context("JWKS")?
        .iter()
        .find(|k| {
            k["kid"] == header["kid"]
                && k["kty"] == "RSA"
                && (k["use"].is_null() || k["use"] == "sig")
                && (k["alg"].is_null() || k["alg"] == "RS256")
        })
        .context("unknown signing key")?;
    let part =
        |field: &str| -> Result<Vec<u8>> { Ok(B64.decode(k[field].as_str().context("JWK")?)?) };
    let key = RsaPublicKeyComponents {
        n: part("n")?,
        e: part("e")?,
    };
    key.verify(
        &RSA_PKCS1_2048_8192_SHA256,
        data.as_bytes(),
        &B64.decode(sig)?,
    )
    .map_err(|_| anyhow::anyhow!("signature"))?;
    let c: Value = serde_json::from_slice(&B64.decode(body)?)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let expiry = c["exp"].as_u64().context("expiry")?;
    ensure!(
        c["iss"] == issuer
            && (c["aud"] == audience
                || c["aud"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == &audience)))
            && expiry > now
            && (c["nbf"].is_null() || c["nbf"].as_u64().is_some_and(|t| t <= now))
            && (c["iat"].is_null() || c["iat"].as_u64().is_some_and(|t| t <= now)),
        "claims"
    );
    let sub = c["sub"].as_str().context("subject")?;
    ensure!(!sub.is_empty(), "subject");
    Ok((
        format!("oidc-{}", hash(&format!("{issuer}\0{sub}"))),
        expiry,
    ))
}
pub fn user(q: &Request, local: bool) -> Result<Option<String>> {
    if let Some(t) = &q.token {
        // Only a verified JWT grants membership. The catalog checks opaque keys.
        if !t.contains('.') {
            return Ok(None);
        }
        let (user, _) = oidc(t).map_err(|_| anyhow::anyhow!("invalid OIDC token"))?;
        return Ok(Some(user));
    }
    ensure!(local, "authentication required");
    Ok(Some("local".into()))
}
