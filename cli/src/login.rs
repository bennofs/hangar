//! OAuth device authorization for public clients (RFC 8628).
use super::*;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::process::Stdio;

fn path() -> Result<PathBuf> {
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::home_dir()
                .filter(|p| {
                    p.is_absolute()
                        && p.metadata()
                            .is_ok_and(|m| m.uid() == rustix::process::geteuid().as_raw())
                })
                .map(|p| p.join(".local/state"))
        })
        .context("set XDG_STATE_HOME to a private absolute directory")?;
    let id = hash(sockets().to_str().context("invalid socket path")?);
    Ok(base.join("pasiv").join(id))
}

#[derive(Serialize, Deserialize)]
struct Session {
    config: Value,
    endpoint: String,
    user: String,
    access_token: String,
    refresh_token: Option<String>,
    expires_at: u64,
    refresh_at: u64,
}

fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

// Lock the directory because atomic replacement changes the credential inode.
fn lock(file: &Path) -> Result<Option<File>> {
    let dir = match File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(file.parent().unwrap())
    {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let m = dir.metadata()?;
    ensure!(
        m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0,
        "Pasiv state directory must be private"
    );
    dir.lock()?;
    Ok(Some(dir))
}

pub fn saved() -> Result<Option<String>> {
    let Ok(file) = path() else { return Ok(None) };
    let Some(_guard) = lock(&file)? else {
        return Ok(None);
    };
    let mut f = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&file)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0,
        "unsafe Pasiv credential file"
    );
    let mut token = String::new();
    f.read_to_string(&mut token)?;
    if !token.starts_with('{') {
        return Ok(Some(token));
    }
    let session: Session =
        serde_json::from_str(&token).context("invalid credentials, run pasiv login")?;
    let time = now()?;
    if time < session.refresh_at || (session.refresh_token.is_none() && time < session.expires_at) {
        return Ok(Some(session.access_token));
    }
    let refresh = session
        .refresh_token
        .as_deref()
        .context("session expired, run pasiv login")?;
    ensure!(
        broker(None)? == session.config,
        "OIDC configuration changed, run pasiv login"
    );
    let result = request(
        &session.endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", field(&session.config, "client_id")?),
            ("refresh_token", refresh),
        ],
        15,
    )
    .context("OAuth refresh failed")?;
    match result["error"].as_str() {
        Some("invalid_grant") => bail!("refresh token expired or revoked, run pasiv login"),
        Some(_) => bail!("OAuth refresh failed"),
        None => (),
    }
    let next = validate(
        &result,
        session.config,
        session.endpoint,
        session.refresh_token,
    )?;
    ensure!(
        next.user == session.user,
        "OAuth identity changed, run pasiv login"
    );
    save(&file, &next)?;
    Ok(Some(next.access_token))
}

pub fn logout() -> Result<()> {
    let file = path()?;
    let Some(_guard) = lock(&file)? else {
        return Ok(());
    };
    match fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn broker(token: Option<String>) -> Result<Value> {
    let s =
        UnixStream::connect(sockets().join("api")).context("cannot connect to pasiv service")?;
    send(
        &s,
        &Request {
            op: Op::Login,
            scope: None,
            token,
        },
    )?;
    let response: Value = recv(&mut BufReader::new(s))?;
    if let Some(e) = response["error"].as_str() {
        bail!("{e}")
    }
    response
        .get("ok")
        .cloned()
        .context("invalid broker response")
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .with_context(|| format!("invalid OAuth field {key}"))
}

fn https(url: &str) -> Result<()> {
    ensure!(
        url.starts_with("https://") && !url.chars().any(char::is_whitespace),
        "OAuth requires HTTPS"
    );
    Ok(())
}

fn request(url: &str, fields: &[(&str, &str)], timeout: u64) -> Result<Value> {
    https(url)?;
    let mut c = Command::new("curl");
    c.args([
        "--disable",
        "--proto",
        "=https",
        "-sS",
        "--max-filesize",
        "1048576",
        "--max-time",
        &timeout.to_string(),
    ]);
    // Keep device and refresh tokens out of the process argument list.
    let mut input = "";
    for &(key, value) in fields {
        c.arg("--data-urlencode");
        if matches!(key, "device_code" | "refresh_token") {
            input = value;
            c.arg(format!("{key}@-"));
        } else {
            c.arg(format!("{key}={value}"));
        }
    }
    let mut child = c
        .args(["--", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output()?;
    ensure!(out.status.success(), "OAuth request failed");
    sent?;
    serde_json::from_slice(&out.stdout).context("invalid OAuth response")
}

pub fn login() -> Result<()> {
    let file = path()?;
    let config = broker(None)?;
    let issuer = field(&config, "issuer")?;
    let client = field(&config, "client_id")?;
    let audience = field(&config, "audience")?;
    let discovery = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let metadata = request(&discovery, &[], 15)?;
    ensure!(
        metadata["issuer"] == issuer,
        "OIDC discovery issuer mismatch"
    );
    let endpoint = field(&metadata, "token_endpoint")?;
    https(endpoint)?;
    let device_url = field(&metadata, "device_authorization_endpoint")?;
    let authorize = |scope: &str| {
        request(
            device_url,
            &[
                ("client_id", client),
                ("scope", scope),
                ("audience", audience),
            ],
            15,
        )
    };
    let mut device = authorize("openid offline_access")?;
    if device["error"] == "invalid_scope" {
        device = authorize("openid")?;
    }
    let code = field(&device, "device_code")?;
    let uri = field(&device, "verification_uri")?;
    https(uri)?;
    let expires = device["expires_in"]
        .as_u64()
        .context("missing device code lifetime")?;
    let mut delay = device["interval"].as_u64().unwrap_or(5).max(1);
    let start = Instant::now();
    eprintln!("Open {uri} and enter code {}", field(&device, "user_code")?);
    let token = loop {
        ensure!(
            delay < expires.saturating_sub(start.elapsed().as_secs()),
            "device code expired"
        );
        thread::sleep(Duration::from_secs(delay));
        let remaining = expires.saturating_sub(start.elapsed().as_secs());
        ensure!(remaining > 0, "device code expired");
        let result = request(
            endpoint,
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", code),
                ("client_id", client),
            ],
            remaining.min(30),
        )?;
        match result["error"].as_str() {
            Some("authorization_pending") => continue,
            Some("slow_down") => delay = delay.saturating_add(5),
            Some("access_denied") => bail!("login declined"),
            Some("expired_token") => bail!("device code expired"),
            Some(_) => bail!("OAuth token request failed"),
            None => break result,
        }
    };
    let session = validate(&token, config, endpoint.to_owned(), None)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(file.parent().unwrap())?;
    let _guard = lock(&file)?.context("missing Pasiv state directory")?;
    save(&file, &session)?;
    if session.refresh_token.is_none() {
        eprintln!(
            "Provider issued no refresh token. Run pasiv login again when this token expires."
        );
    }
    println!("Logged in to Pasiv.");
    Ok(())
}

fn validate(
    result: &Value,
    config: Value,
    endpoint: String,
    previous: Option<String>,
) -> Result<Session> {
    ensure!(
        field(result, "token_type")?.eq_ignore_ascii_case("bearer"),
        "expected a bearer token"
    );
    let access_token = field(result, "access_token")?.to_owned();
    let verified =
        broker(Some(access_token.clone())).context("broker rejected the OAuth access token")?;
    let user = field(&verified, "user")?.to_owned();
    let mut expires_at = verified["exp"]
        .as_u64()
        .context("missing verified expiry")?;
    let time = now()?;
    if let Some(ttl) = result["expires_in"].as_u64() {
        expires_at = expires_at.min(time.saturating_add(ttl));
    }
    ensure!(expires_at > time, "OAuth access token expired");
    let refresh_at = expires_at - ((expires_at - time) / 10).min(30);
    let refresh_token = if result.get("refresh_token").is_some() {
        Some(field(result, "refresh_token")?.to_owned())
    } else {
        previous
    };
    Ok(Session {
        config,
        endpoint,
        user,
        access_token,
        refresh_token,
        expires_at,
        refresh_at,
    })
}

fn save(file: &Path, session: &Session) -> Result<()> {
    let token = serde_json::to_vec(session)?;
    let dir = file.parent().unwrap();
    let tmp = dir.join(random(16)?);
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = f
        .write_all(&token)
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::rename(&tmp, file));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result?;
    Ok(())
}
