//! Browser authorization upgrades an existing CLI session. Neither the browser
//! nor the identity provider receives a Weirwall bearer token.
use super::{App, Http, Pair, Status, bearer, digest, secret};
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};

pub async fn begin(State(app): State<App>) -> Http<Json<Value>> {
    let pair = Pair::new(&app.config);
    let link = secret("login_");
    let url = format!("{}/login?request={link}", app.config.public_url);
    app.database(move |store| {
        store.begin(&pair, digest(&link))?;
        let mut response = serde_json::to_value(pair)?;
        response["login_url"] = Value::String(url);
        Ok(Json(response))
    })
    .await
}

pub async fn identity(State(app): State<App>, headers: HeaderMap) -> Http<Response> {
    let access = super::store::Credential::parse(bearer(&headers)?)?;
    match app.database(move |store| store.identity(access)).await? {
        None => Err(Status::UNAUTHORIZED),
        Some(None) => Ok(Status::ACCEPTED.into_response()),
        Some(Some(identity)) => {
            let mut response = json!({"sub": identity.sub});
            if let Some(weir) = identity.weir {
                response["weir"] = json!(weir);
            } else {
                response["weirs"] = if identity.is_static {
                    json!(
                        app.config.static_tokens[&identity.sub]
                            .weirs
                            .keys()
                            .collect::<Vec<_>>()
                    )
                } else {
                    json!(app.config.oidc.as_ref().ok_or(Status::UNAUTHORIZED)?.weirs)
                };
            }
            Ok(Json(response).into_response())
        }
    }
}

#[derive(Deserialize)]
pub struct TokenRequest {
    weir: String,
}

pub async fn token(
    State(app): State<App>,
    headers: HeaderMap,
    Json(request): Json<TokenRequest>,
) -> Http<Json<Value>> {
    let access = super::store::Credential::parse(bearer(&headers)?)?;
    let token = secret("access_");
    let hash = digest(&token);
    let server = app.clone();
    let expires_in = app
        .database(move |store| store.mint(access, &request.weir, hash, &server.config))
        .await??;
    Ok(Json(json!({"token":token, "expires_in":expires_in})))
}

pub async fn keepalive(State(app): State<App>, headers: HeaderMap) -> Http<Json<Value>> {
    let access = super::store::Credential::parse(bearer(&headers)?)?;
    let super::store::Credential::Access(hash) = access else {
        return Err(Status::UNAUTHORIZED);
    };
    let server = app.clone();
    let expires_in = app
        .database(move |store| store.session_keepalive(hash, &server.config))
        .await??;
    Ok(Json(json!({"expires_in": expires_in})))
}

#[derive(Deserialize)]
pub struct Link {
    request: String,
}

fn binding(state: &str, verifier: &str) -> [u8; 32] {
    digest(&format!("callback:{state}:{verifier}"))
}

fn cookie_name(origin: &str, state: &str) -> String {
    let prefix = if origin.starts_with("https://") {
        "__Host-"
    } else {
        ""
    };
    format!("{prefix}weirwall-{state}")
}

pub async fn authorize(
    State(app): State<App>,
    headers: HeaderMap,
    Query(link): Query<Link>,
) -> Http<Response> {
    let origin = &app.config.public_url;
    // Terminal launches are direct navigations. Reject browser requests
    // initiated by other sites and prefetches before consuming the link.
    if !link.request.starts_with("login_")
        || headers
            .get("sec-fetch-site")
            .is_some_and(|site| site != "none" && site != "same-origin")
        || headers
            .get("sec-fetch-mode")
            .is_some_and(|mode| mode != "navigate")
        || headers.contains_key("sec-purpose")
        || headers.contains_key("purpose")
    {
        return Err(Status::FORBIDDEN);
    }
    let state = secret("");
    let verifier = secret("");
    let next = binding(&state, &verifier);
    app.database(move |store| store.advance(digest(&link.request), Some(next)))
        .await?
        .ok_or(Status::GONE)?;
    let url = app
        .provider
        .as_ref()
        .ok_or(Status::UNAUTHORIZED)?
        .authorize(&format!("{origin}/callback"), &state, &verifier);
    let secure = if origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={verifier}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        cookie_name(origin, &state),
        app.config.access_ttl_seconds,
        secure
    );
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response())
}

#[derive(Deserialize)]
pub struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

pub async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    Query(reply): Query<Callback>,
) -> Http<Response> {
    let origin = &app.config.public_url;
    if reply.state.len() != 43
        || !reply
            .state
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(Status::BAD_REQUEST);
    }
    let name = cookie_name(origin, &reply.state);
    let verifier = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find_map(|(k, v)| (k == name).then_some(v))
        .ok_or(Status::FORBIDDEN)?;
    let hash = binding(&reply.state, verifier);
    let access = app
        .database(move |store| store.advance(hash, None))
        .await?
        .ok_or(Status::GONE)?;
    let result = async {
        let oidc = app.config.oidc.as_ref().ok_or(Status::UNAUTHORIZED)?;
        if reply.error.is_some() || reply.iss.is_some_and(|iss| iss != oidc.issuer) {
            return Err(Status::FORBIDDEN);
        }
        let code = reply
            .code
            .filter(|s| !s.is_empty())
            .ok_or(Status::BAD_REQUEST)?;
        let (sub, credentials) = app
            .provider
            .as_ref()
            .ok_or(Status::UNAUTHORIZED)?
            .login(
                &app.client,
                &format!("{origin}/callback"),
                &code,
                verifier,
                app.config.claims_ttl_seconds,
            )
            .await?;
        if oidc.weirs.is_empty() {
            return Err(Status::FORBIDDEN);
        }
        let subject = app.store.lock().await.user(sub);
        let _guard = subject.refresh.lock().await;
        let user = subject.clone();
        if !app
            .database(move |store| store.login(&user, credentials, access))
            .await?
        {
            return Err(Status::GONE);
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        app.database(move |store| store.logout(access)).await?;
    }
    let secure = if origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let clear = format!("{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}");
    let (status, message) = match result {
        Ok(()) => (
            Status::OK,
            "Weirwall CLI authorized. You can close this tab.",
        ),
        Err(status) => (
            status,
            "Sign-in failed. Start a new session in your terminal.",
        ),
    };
    Ok((status, [(header::SET_COOKIE, clear)], message).into_response())
}
