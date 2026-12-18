use super::{Http, Status};
use anyhow::{Result, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub token_url: String,
    pub introspection_url: String,
    pub client_id: String,
    client_secret: String,
    redirect_uri: String,
    pub audience: Option<String>,
}

pub fn validate_url(value: &str) -> Result<()> {
    let url = Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            || (url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))),
        "HTTPS required outside loopback"
    );
    Ok(())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Code {
    code: String,
    code_verifier: String,
}

#[derive(Deserialize)]
pub struct Tokens {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    token_type: String,
    pub expires_in: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Claims {
    pub data: serde_bytes::ByteBuf,
    pub until: u64,
}

// A successful provider rotation is durable before introspection. If that
// second request fails transiently, retry with the pending access token.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub refresh: String,
    pub pending: Option<Pending>,
    pub claims: Option<Claims>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Pending {
    pub access: String,
    pub expires: Option<u64>,
}

impl Pending {
    pub fn new(access: String, expires_in: Option<u64>) -> Self {
        Self {
            access,
            expires: expires_in.map(|t| now().saturating_add(t)),
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        validate_url(&self.introspection_url)?;
        validate_url(&self.token_url)?;
        Url::parse(&self.redirect_uri)?;
        ensure!(!self.client_id.is_empty() && !self.client_secret.is_empty());
        ensure!(self.audience.as_ref().is_none_or(|a| !a.is_empty()));
        Ok(())
    }

    async fn exchange(&self, client: &reqwest::Client, fields: &[(&str, &str)]) -> Http<Tokens> {
        let response = client
            .post(&self.token_url)
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(fields)
            .send()
            .await
            .map_err(|_| Status::BAD_GATEWAY)?;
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
        let tokens: Tokens = response.json().await.map_err(|_| Status::BAD_GATEWAY)?;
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
        client: &reqwest::Client,
        code: Code,
        ttl: u32,
    ) -> Http<(String, Credentials)> {
        if code.code.is_empty()
            || !(43..=128).contains(&code.code_verifier.len())
            || !code
                .code_verifier
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
        {
            return Err(Status::BAD_REQUEST);
        }
        let tokens = self
            .exchange(
                client,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code.code),
                    ("code_verifier", &code.code_verifier),
                    ("redirect_uri", &self.redirect_uri),
                ],
            )
            .await?;
        let refresh = tokens.refresh_token.ok_or(Status::UNAUTHORIZED)?;
        let access = Pending::new(tokens.access_token, tokens.expires_in);
        let (sub, claims) = self.introspect(client, &access, ttl).await?;
        Ok((
            sub,
            Credentials {
                refresh,
                pending: None,
                claims: Some(claims),
            },
        ))
    }

    pub async fn refresh(&self, client: &reqwest::Client, refresh: &str) -> Http<Tokens> {
        self.exchange(
            client,
            &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
        )
        .await
    }

    pub async fn introspect(
        &self,
        client: &reqwest::Client,
        token: &Pending,
        ttl: u32,
    ) -> Http<(String, Claims)> {
        let response = client
            .post(&self.introspection_url)
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[
                ("token", token.access.as_str()),
                ("token_type_hint", "access_token"),
            ])
            .send()
            .await
            .map_err(|_| Status::BAD_GATEWAY)?;
        if !response.status().is_success() {
            return Err(Status::BAD_GATEWAY);
        }
        let mut claims: Value = response.json().await.map_err(|_| Status::BAD_GATEWAY)?;
        // A provider extension must never expose credentials to the guest.
        let fields = claims.as_object_mut().ok_or(Status::BAD_GATEWAY)?;
        for name in ["access_token", "refresh_token", "id_token", "token"] {
            fields.remove(name);
        }
        if claims["active"] != true
            || claims
                .get("client_id")
                .is_some_and(|id| id != &self.client_id)
            || self.audience.as_ref().is_some_and(|aud| {
                claims["aud"] != *aud
                    && !claims["aud"]
                        .as_array()
                        .is_some_and(|list| list.iter().any(|a| a == aud))
            })
            || claims
                .get("nbf")
                .is_some_and(|v| v.as_u64().is_none_or(|t| t > now()))
        {
            return Err(Status::UNAUTHORIZED);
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
