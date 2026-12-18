use super::*;
use reqwest::{Client as Http, StatusCode as Status, Url, header};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use tokio::runtime::Runtime;

#[derive(Deserialize, Serialize)]
struct Pair {
    access_token: String,
    refresh_token: String,
}

struct Store {
    dir: File,
    path: PathBuf,
}

impl Store {
    fn lock(origin: &str) -> Result<Self> {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .context("set HOME or XDG_STATE_HOME")?;
        let root = base.join("pasiv");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)?;
        let dir = File::open(&root)?;
        let meta = dir.metadata()?;
        ensure!(
            meta.is_dir()
                && meta.mode() & 0o077 == 0
                && meta.uid() == rustix::process::geteuid().as_raw(),
            "expected private state directory {}",
            root.display()
        );
        dir.lock()?;
        let path = root.join(format!("{:x}.json", Sha256::digest(origin)));
        Ok(Self { dir, path })
    }
    fn save(&self, pair: &Pair) -> Result<()> {
        ensure!(
            !pair.access_token.is_empty() && !pair.refresh_token.is_empty(),
            "empty Inlet credentials"
        );
        let mut tmp = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
        serde_json::to_writer(&mut tmp, pair)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path)?;
        self.dir.sync_all()?;
        Ok(())
    }
    fn remove(&self) -> Result<()> {
        fs::remove_file(&self.path)?;
        self.dir.sync_all()?;
        Ok(())
    }
}

pub struct Client {
    runtime: Runtime,
    http: Http,
    url: Url,
    token: String,
}
impl Client {
    pub fn new(origin: &str) -> Result<Self> {
        let url = Url::parse(origin)?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.path() == "/"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "expected an HTTP(S) Inlet origin"
        );
        let http = Http::builder()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(15))
            .build()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        Ok(Self {
            runtime,
            http,
            url,
            token: String::new(),
        })
    }
    pub fn authenticate(&mut self, op: &Op) -> Result<Option<String>> {
        let session = self.url.join("session")?;
        let external = std::env::var("INLET_TOKEN");
        if matches!(op, Op::Login) {
            ensure!(
                matches!(external, Err(std::env::VarError::NotPresent)),
                "unset INLET_TOKEN to log in"
            );
            self.runtime.block_on(self.login(session))?;
            return Ok(None);
        }
        self.runtime.block_on(async {
            let mut saved = None;
            if let Ok(token) = external {
                ensure!(!token.is_empty(), "empty INLET_TOKEN");
                self.token = token;
            } else {
                ensure!(
                    matches!(external, Err(std::env::VarError::NotPresent)),
                    "invalid INLET_TOKEN"
                );
                let store = Store::lock(self.url.as_str())?;
                let pair: Pair = serde_json::from_reader(
                    File::open(&store.path).context("run pasiv login first")?,
                )?;
                self.token = pair.access_token;
                saved = Some((store, pair.refresh_token));
            }
            if matches!(op, Op::Logout) {
                let token = saved.as_ref().map_or(&self.token, |(_, refresh)| refresh);
                let status = self
                    .http
                    .delete(session)
                    .bearer_auth(token)
                    .send()
                    .await?
                    .status();
                ensure!(
                    matches!(status, Status::NO_CONTENT | Status::UNAUTHORIZED),
                    "logout failed ({status})"
                );
                if let Some((store, _)) = saved {
                    store.remove()?;
                }
                ensure!(status == Status::NO_CONTENT, "session no longer valid");
                return Ok(None);
            }
            let identity = |token: &str| self.http.get(session.clone()).bearer_auth(token).send();
            let mut res = identity(&self.token).await?;
            if res.status() == Status::UNAUTHORIZED
                && let Some((store, refresh)) = saved
            {
                // A crash or lost response must never replay a spent refresh token.
                store.remove()?;
                let rotated = self
                    .http
                    .post(self.url.join("refresh")?)
                    .bearer_auth(refresh)
                    .send()
                    .await
                    .context("refresh failed, run pasiv login")?;
                ensure!(
                    rotated.status() == Status::OK,
                    "refresh failed ({}), run pasiv login",
                    rotated.status()
                );
                let pair: Pair = rotated
                    .json()
                    .await
                    .context("invalid refresh response, run pasiv login")?;
                store.save(&pair)?;
                self.token = pair.access_token;
                res = identity(&self.token).await?;
            }
            ensure!(
                res.status() == Status::OK,
                "session unavailable ({}), check INLET_TOKEN or run pasiv login",
                res.status()
            );
            Ok(Some(Self::subject(res).await?))
        })
    }

    async fn subject(res: reqwest::Response) -> Result<String> {
        #[derive(Deserialize)]
        struct Identity {
            sub: String,
        }
        let Identity { sub } = res.json().await?;
        ensure!(
            !sub.trim().is_empty() && !sub.contains("::") && !sub.ends_with(':'),
            "invalid Inlet subject"
        );
        Ok(sub)
    }

    async fn login(&self, session: Url) -> Result<()> {
        use tokio::signal::unix::{SignalKind, signal};
        #[derive(Deserialize)]
        struct Login {
            #[serde(flatten)]
            pair: Pair,
            login_url: String,
            expires_in: u32,
        }
        let mut interrupt = signal(SignalKind::interrupt())?;
        let started = tokio::time::Instant::now();
        let res = self.http.post(session.clone()).send().await?;
        ensure!(
            res.status() == Status::OK,
            "login failed ({})",
            res.status()
        );
        let login: Login = res.json().await?;
        let deadline = started + Duration::from_secs(login.expires_in.into());
        eprintln!("Open this link to sign in:");
        println!("{}", login.login_url);
        io::stdout().flush()?;
        eprintln!("Waiting for authentication...");
        let poll = async {
            loop {
                let res = self
                    .http
                    .get(session.clone())
                    .bearer_auth(&login.pair.access_token)
                    .send()
                    .await?;
                match res.status() {
                    Status::ACCEPTED => tokio::time::sleep(Duration::from_secs(2)).await,
                    Status::OK => return Self::subject(res).await,
                    Status::UNAUTHORIZED => {
                        bail!("login expired or invalid, run pasiv login again")
                    }
                    status => bail!("login failed ({status})"),
                }
            }
        };
        let result = tokio::select! {
            biased;
            _ = interrupt.recv() => Err(anyhow::anyhow!("login cancelled")),
            _ = tokio::time::sleep_until(deadline) => Err(anyhow::anyhow!("login expired, run pasiv login again")),
            result = poll => result,
        };
        let result = result.and_then(|sub| {
            Store::lock(self.url.as_str())?.save(&login.pair)?;
            Ok(sub)
        });
        if result.is_err() {
            let revoked = self
                .http
                .delete(session)
                .bearer_auth(&login.pair.refresh_token)
                .timeout(Duration::from_secs(3))
                .send()
                .await;
            if !matches!(revoked, Ok(r) if matches!(r.status(), Status::NO_CONTENT | Status::UNAUTHORIZED))
            {
                eprintln!("Could not confirm cancellation with Inlet");
            }
        }
        eprintln!("Logged in as {}.", result?);
        Ok(())
    }

    pub fn stream(&self) -> Result<UnixStream> {
        self.runtime.block_on(async {
            let res = self
                .http
                .get(self.url.join("stream")?)
                .bearer_auth(&self.token)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "pasiv/1")
                .send()
                .await?;
            ensure!(
                res.status() == Status::SWITCHING_PROTOCOLS
                    && res
                        .headers()
                        .get(header::UPGRADE)
                        .is_some_and(|v| v == "pasiv/1"),
                "Inlet upgrade failed ({})",
                res.status()
            );
            let mut stream = res.upgrade().await?;
            // Keep the blocking, cloneable handles used by terminal and import.
            let (socket, relay) = UnixStream::pair()?;
            relay.set_nonblocking(true)?;
            let mut relay = tokio::net::UnixStream::from_std(relay)?;
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut relay, &mut stream).await;
            });
            Ok(socket)
        })
    }
}
