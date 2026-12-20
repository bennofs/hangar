use super::{Http, Status};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse},
};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub issuer: String,
    pub weirs: std::collections::BTreeSet<String>,
    pub client_id: String,
    client_secret: Option<String>,
    scopes: Vec<String>,
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
}

pub struct Provider {
    config: Config,
    metadata: Metadata,
}

pub fn validate_url(value: &str) -> Result<Url> {
    let url = Url::parse(value)?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "HTTP or HTTPS required"
    );
    Ok(url)
}

fn validate_endpoint(issuer: &Url, value: &str) -> Result<()> {
    let url = validate_url(value)?;
    ensure!(
        issuer.scheme() == "http"
            || url.scheme() == "https"
            || matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "HTTPS issuer requires HTTPS endpoints outside loopback"
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn http_endpoints_require_http_issuer_outside_loopback() {
    let issuer = validate_url("http://id.test:8080").unwrap();
    assert!(validate_endpoint(&issuer, "http://id.test:8080/token").is_ok());
    let secure = validate_url("https://id.test").unwrap();
    assert!(validate_endpoint(&secure, "http://id.test/token").is_err());
    assert!(validate_endpoint(&secure, "http://localhost/token").is_ok());
    assert!(validate_url("ftp://weirwall.test").is_err());
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Deserialize)]
pub struct Tokens {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    token_type: String,
    id_token: Option<String>,
    pub expires_in: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Claims {
    pub data: serde_bytes::ByteBuf,
    pub until: u64,
}

// A successful provider rotation is durable before fetching UserInfo. If that
// second request fails transiently, retry with the pending access token.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub refresh: String,
    pub access: AccessToken,
    pub claims: Option<Claims>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccessToken {
    pub access: String,
    pub expires: Option<u64>,
}

impl AccessToken {
    pub fn new(access: String, expires_in: Option<u64>) -> Self {
        Self {
            access,
            expires: expires_in.map(|t| now().saturating_add(t)),
        }
    }
}

impl Config {
    pub async fn discover(&self, client: &Client) -> Result<Provider> {
        let issuer = validate_url(&self.issuer)?;
        ensure!(issuer.query().is_none() && issuer.fragment().is_none());
        ensure!(
            !self.client_id.is_empty() && self.client_secret.as_ref().is_none_or(|s| !s.is_empty())
        );
        ensure!(
            self.scopes.iter().any(|s| s == "openid"),
            "openid scope required"
        );
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let metadata: Metadata = client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(metadata.issuer == self.issuer, "OIDC issuer mismatch");
        for url in [
            &metadata.authorization_endpoint,
            &metadata.token_endpoint,
            &metadata.userinfo_endpoint,
            &metadata.jwks_uri,
        ] {
            validate_endpoint(&issuer, url)?;
        }
        Ok(Provider {
            config: self.clone(),
            metadata,
        })
    }
}

fn gateway(_: reqwest::Error) -> Status {
    Status::BAD_GATEWAY
}

fn nonce(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(super::digest(&format!("nonce:{verifier}")))
}

impl Provider {
    fn request(&self, client: &Client, url: &str) -> reqwest::RequestBuilder {
        let request = client.post(url);
        match &self.config.client_secret {
            Some(secret) => request.basic_auth(&self.config.client_id, Some(secret)),
            None => request,
        }
    }

    pub fn authorize(&self, callback: &str, state: &str, verifier: &str) -> Url {
        let mut url = Url::parse(&self.metadata.authorization_endpoint).unwrap();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", callback)
            .append_pair("scope", &self.config.scopes.join(" "))
            .append_pair("state", state)
            .append_pair("nonce", &nonce(verifier))
            .append_pair(
                "code_challenge",
                &URL_SAFE_NO_PAD.encode(super::digest(verifier)),
            )
            .append_pair("code_challenge_method", "S256");
        url
    }

    async fn exchange<'a>(
        &'a self,
        client: &Client,
        mut fields: Vec<(&'a str, &'a str)>,
    ) -> Http<reqwest::Response> {
        if self.config.client_secret.is_none() {
            fields.push(("client_id", &self.config.client_id));
        }
        self.request(client, &self.metadata.token_endpoint)
            .form(&fields)
            .send()
            .await
            .map_err(gateway)
    }

    async fn tokens(response: reqwest::Response) -> Http<Tokens> {
        if !response.status().is_success() {
            let code = response.status();
            let error = response.json::<Value>().await.unwrap_or_default();
            return Err(
                if code.is_client_error() && error["error"] == "invalid_grant" {
                    Status::UNAUTHORIZED
                } else {
                    Status::BAD_GATEWAY
                },
            );
        }
        let tokens: Tokens = response.json().await.map_err(gateway)?;
        if !tokens.token_type.eq_ignore_ascii_case("bearer")
            || tokens.access_token.is_empty()
            || tokens.refresh_token.as_ref().is_some_and(String::is_empty)
        {
            return Err(Status::BAD_GATEWAY);
        }
        Ok(tokens)
    }

    pub async fn login(
        &self,
        client: &Client,
        callback: &str,
        code: &str,
        verifier: &str,
        ttl: u32,
    ) -> Http<(String, Credentials)> {
        let response = self
            .exchange(
                client,
                vec![
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", callback),
                    ("code_verifier", verifier),
                ],
            )
            .await?;
        let tokens = Self::tokens(response).await?;
        let refresh = tokens.refresh_token.ok_or(Status::UNAUTHORIZED)?;
        let access = AccessToken::new(tokens.access_token, tokens.expires_in);
        let sub = self
            .verify(
                client,
                tokens.id_token.as_deref().ok_or(Status::UNAUTHORIZED)?,
                &nonce(verifier),
            )
            .await?;
        let (subject, claims) = self.userinfo(client, &access, ttl).await?;
        if subject != sub {
            return Err(Status::UNAUTHORIZED);
        }
        Ok((
            sub,
            Credentials {
                refresh,
                access,
                claims: Some(claims),
            },
        ))
    }

    async fn verify(&self, client: &Client, token: &str, nonce: &str) -> Http<String> {
        let header = decode_header(token).map_err(|_| Status::UNAUTHORIZED)?;
        if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256) {
            return Err(Status::UNAUTHORIZED);
        }
        let keys: JwkSet = client
            .get(&self.metadata.jwks_uri)
            .send()
            .await
            .map_err(gateway)?
            .error_for_status()
            .map_err(gateway)?
            .json()
            .await
            .map_err(gateway)?;
        let mut candidates = keys.keys.iter().filter(|key| {
            let common = &key.common;
            (header.kid.is_none() || header.kid == common.key_id)
                && common
                    .public_key_use
                    .as_ref()
                    .is_none_or(|u| *u == PublicKeyUse::Signature)
                && common
                    .key_operations
                    .as_ref()
                    .is_none_or(|ops| ops.contains(&KeyOperations::Verify))
                && common
                    .key_algorithm
                    .is_none_or(|a| a == KeyAlgorithm::from(header.alg))
        });
        let jwk = candidates.next().ok_or(Status::UNAUTHORIZED)?;
        if candidates.next().is_some() {
            return Err(Status::UNAUTHORIZED);
        }
        let key = DecodingKey::from_jwk(jwk).map_err(|_| Status::UNAUTHORIZED)?;
        let mut validation = Validation::new(header.alg);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["iss", "aud", "sub", "exp"]);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.client_id]);
        let claims = decode::<Value>(token, &key, &validation)
            .map_err(|_| Status::UNAUTHORIZED)?
            .claims;
        if claims["nonce"] != nonce
            || claims["iss"] != self.config.issuer
            || claims["exp"].as_u64().is_none_or(|t| t <= now())
            || claims["iat"].as_u64().is_none_or(|t| t > now() + 60)
            || claims
                .get("azp")
                .is_some_and(|azp| azp != &self.config.client_id)
            || (claims["aud"].as_array().is_some_and(|a| a.len() > 1)
                && claims.get("azp").is_none())
        {
            return Err(Status::UNAUTHORIZED);
        }
        claims["sub"]
            .as_str()
            .map(String::from)
            .ok_or(Status::UNAUTHORIZED)
    }

    pub async fn refresh(&self, client: &Client, refresh: &str) -> Http<Tokens> {
        Self::tokens(
            self.exchange(
                client,
                vec![("grant_type", "refresh_token"), ("refresh_token", refresh)],
            )
            .await?,
        )
        .await
    }

    pub async fn userinfo(
        &self,
        client: &Client,
        token: &AccessToken,
        ttl: u32,
    ) -> Http<(String, Claims)> {
        let response = client
            .get(&self.metadata.userinfo_endpoint)
            .bearer_auth(&token.access)
            .send()
            .await
            .map_err(gateway)?;
        if response.status() == Status::UNAUTHORIZED {
            return Err(Status::UNAUTHORIZED);
        }
        if !response.status().is_success() {
            return Err(Status::BAD_GATEWAY);
        }
        let mut claims: Value = response.json().await.map_err(gateway)?;
        // A provider extension must never expose credentials to the guest.
        let fields = claims.as_object_mut().ok_or(Status::BAD_GATEWAY)?;
        for name in ["access_token", "refresh_token", "id_token", "token"] {
            fields.remove(name);
        }
        let mut until = now() + u64::from(ttl);
        if let Some(expires) = token.expires {
            if expires <= now() {
                return Err(Status::UNAUTHORIZED);
            }
            until = until.min(expires);
        }
        if let Some(exp) = claims.get("exp") {
            until = until.min(
                exp.as_u64()
                    .filter(|t| *t > now())
                    .ok_or(Status::UNAUTHORIZED)?,
            );
        }
        let sub = claims["sub"]
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 1024)
            .ok_or(Status::UNAUTHORIZED)?
            .to_owned();
        let data = serde_cbor::to_vec(&claims).map_err(|_| Status::BAD_GATEWAY)?;
        if data.len() > 512 << 10 {
            return Err(Status::BAD_GATEWAY);
        }
        Ok((
            sub,
            Claims {
                data: data.into(),
                until,
            },
        ))
    }
}
