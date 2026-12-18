use super::{App, Env, Http, Status, digest, secret};
use anyhow::{Result, ensure};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    authorize_url: String,
    token_url: String,
    userinfo_url: String,
    redirect_uri: String,
    client_id: String,
    client_secret: String,
    scope: String,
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

impl Config {
    pub fn validate(&self) -> Result<()> {
        for url in [
            &self.authorize_url,
            &self.token_url,
            &self.userinfo_url,
            &self.redirect_uri,
        ] {
            validate_url(url)?;
        }
        Ok(())
    }

    fn cookie(&self) -> (&'static str, &'static str) {
        if self.redirect_uri.starts_with("https://") {
            ("__Host-siev", "; Secure")
        } else {
            ("siev", "")
        }
    }
}

pub struct Login {
    browser: String,
    pub(crate) verifier: String,
    expires: Instant,
}

pub async fn login(State(app): State<App>) -> Http<impl IntoResponse> {
    let config = &app.config.oauth;
    let state = secret();
    let browser = secret();
    let verifier = secret();
    let mut url = Url::parse(&config.authorize_url).unwrap();
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", &config.client_id),
        ("scope", &config.scope),
        ("redirect_uri", &config.redirect_uri),
        ("state", &state),
        ("code_challenge_method", "S256"),
        ("code_challenge", &URL_SAFE_NO_PAD.encode(digest(&verifier))),
    ]);
    let mut pending = app.pending.lock().unwrap();
    pending.retain(|_, login| login.expires > Instant::now());
    if pending.len() >= 1024 {
        return Err(Status::TOO_MANY_REQUESTS);
    }
    pending.insert(
        state,
        Login {
            browser: browser.clone(),
            verifier,
            expires: Instant::now() + Duration::from_secs(300),
        },
    );
    let (name, secure) = config.cookie();
    Ok((
        [(
            header::SET_COOKIE,
            format!("{name}={browser}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300{secure}"),
        )],
        Redirect::to(url.as_str()),
    ))
}

#[derive(Deserialize)]
pub struct Callback {
    state: String,
    code: String,
}
#[derive(Deserialize)]
struct Access {
    access_token: String,
}

#[derive(Deserialize, Serialize)]
pub struct UserInfo {
    sub: String,
    #[serde(flatten)]
    claims: serde_json::Map<String, serde_json::Value>,
}

impl UserInfo {
    pub fn into_env(self) -> Http<Env> {
        if self.sub.trim().is_empty() || self.sub.len() > 1024 {
            return Err(Status::UNAUTHORIZED);
        }
        let userinfo = serde_cbor::to_vec(&self).map_err(|_| Status::BAD_GATEWAY)?;
        Ok(Env {
            user: Some(crate::policy::User {
                sub: self.sub,
                claims: userinfo.into(),
            }),
        })
    }
}

pub async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    Query(query): Query<Callback>,
) -> Http<impl IntoResponse> {
    let config = &app.config.oauth;
    let (name, secure) = config.cookie();
    let browser = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.split(';')
                .filter_map(|s| s.trim().split_once('='))
                .find(|(k, _)| *k == name)
        })
        .ok_or(Status::UNAUTHORIZED)?
        .1;
    let login = app
        .pending
        .lock()
        .unwrap()
        .remove(&query.state)
        .filter(|l| l.browser == browser && l.expires > Instant::now())
        .ok_or(Status::UNAUTHORIZED)?;
    let access: Access = app
        .client
        .post(&config.token_url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &query.code),
            ("redirect_uri", &config.redirect_uri),
            ("client_id", &config.client_id),
            ("client_secret", &config.client_secret),
            ("code_verifier", &login.verifier),
        ])
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| Status::BAD_GATEWAY)?
        .json()
        .await
        .map_err(|_| Status::BAD_GATEWAY)?;
    let user: UserInfo = app
        .client
        .get(&config.userinfo_url)
        .bearer_auth(access.access_token)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| Status::UNAUTHORIZED)?
        .json()
        .await
        .map_err(|_| Status::UNAUTHORIZED)?;
    let env = user.into_env()?;
    let _permit = app
        .builds
        .try_acquire()
        .map_err(|_| Status::TOO_MANY_REQUESTS)?;
    let token = app
        .issue(app.root.clone(), vec![], env, app.config.session_size)
        .await?;
    Ok((
        [(
            header::SET_COOKIE,
            format!("{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"),
        )],
        token,
    ))
}
