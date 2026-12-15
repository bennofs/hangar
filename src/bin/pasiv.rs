use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use pasiv::*;
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    path::PathBuf,
    time::Duration,
};
#[derive(Parser)]
struct Cli {
    #[arg(long, env = "PASIV_URL")]
    url: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    /// Select the local personal scope or log in with an OAuth access token.
    Login,
    #[command(subcommand)]
    Scope(Scope),
    #[command(subcommand)]
    Image(Image),
    /// Start and attach. Leaving the shell stops the instance.
    Launch(Start),
    /// Open a shell or execute a command in a running instance.
    Exec {
        name: String,
        #[arg(last = true)]
        command: Vec<String>,
    },
    #[command(flatten)]
    Action(Action),
}
#[derive(Subcommand)]
enum Scope {
    Create {
        name: String,
    },
    Join,
    /// Select a joined scope, or omit the name to return to personal.
    Use {
        name: Option<String>,
    },
    Key {
        name: Option<String>,
    },
    /// Permanently restrict a scope to offline instances.
    Offline {
        name: Option<String>,
    },
}
#[derive(Subcommand)]
enum Image {
    Import {
        source: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        private: bool,
    },
    Share {
        image: String,
        scope: String,
    },
    Export {
        image: String,
    },
    Default {
        image: String,
    },
    List,
}
struct Client {
    login: Login,
    file: PathBuf,
    http: ureq::Agent,
}
impl Client {
    fn save(&self) -> Result<()> {
        let d = self.file.parent().unwrap();
        fs::create_dir_all(d)?;
        let mut f = tempfile::NamedTempFile::new_in(d)?;
        serde_json::to_writer(&mut f, &self.login)?;
        f.persist(&self.file)?;
        Ok(())
    }
    fn req(&self, method: &str, path: &str) -> ureq::Request {
        let mut r = self
            .http
            .request(method, &format!("{}{path}", self.login.url))
            .set("Authorization", &format!("Bearer {}", self.login.token));
        if let Some(s) = &self.login.scope {
            r = r.set("X-Pasiv-Scope", s);
        }
        r
    }
    fn call(&self, a: Action) -> Result<Value> {
        Ok(response(self.req("POST", "/v1").send_json(serde_json::to_value(a)?))?.into_json()?)
    }
    fn shell(&self, name: String, command: Vec<String>, launch_id: Option<String>) -> Result<i32> {
        let id = self.call(Action::Open {
            name,
            command,
            launch_id,
        })?["session"]
            .as_str()
            .context("missing session")?
            .to_owned();
        let _tty = Terminal::new()?;
        let mut eof = false;
        loop {
            let mut size = libc::winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                libc::ioctl(0, libc::TIOCGWINSZ, &mut size);
            }
            let mut input = vec![];
            let mut p = libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            };
            if !eof && unsafe { libc::poll(&mut p, 1, 0) } > 0 {
                let mut buf = [0; 4096];
                let n = io::stdin().read(&mut buf)?;
                if n == 0 {
                    input.push(4);
                    eof = true;
                } else {
                    input.extend_from_slice(&buf[..n]);
                }
                if input.contains(&29) {
                    self.call(Action::Close { session: id })?;
                    return Ok(0);
                }
            }
            let out: Output = serde_json::from_value(self.call(Action::Exchange {
                session: id.clone(),
                input,
                rows: size.ws_row,
                cols: size.ws_col,
            })?)?;
            io::stdout().write_all(&out.output)?;
            io::stdout().flush()?;
            if let Some(code) = out.exit {
                return Ok(code);
            }
        }
    }
}
fn response(r: std::result::Result<ureq::Response, ureq::Error>) -> Result<ureq::Response> {
    match r {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(n, r)) => bail!("HTTP {n}: {}", r.into_string()?),
        Err(e) => Err(e.into()),
    }
}
struct Terminal(Option<libc::termios>);
impl Terminal {
    fn new() -> Result<Self> {
        if !io::stdin().is_terminal() {
            return Ok(Self(None));
        }
        unsafe {
            let mut old = std::mem::zeroed();
            ensure!(libc::tcgetattr(0, &mut old) == 0, "terminal error");
            let mut raw = old;
            libc::cfmakeraw(&mut raw);
            ensure!(
                libc::tcsetattr(0, libc::TCSANOW, &raw) == 0,
                "terminal error"
            );
            Ok(Self(Some(old)))
        }
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        if let Some(old) = self.0 {
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &old);
            }
        }
    }
}
fn run() -> Result<i32> {
    let cli = Cli::parse();
    // Never use the daemon-generated login with a caller-supplied endpoint or profile.
    let local = cli.url.is_none()
        && std::env::var_os("PASIV_SESSION").is_none()
        && std::env::var_os("PASIV_TOKEN").is_none()
        && PathBuf::from(LOCAL_SESSION).is_file();
    let file = if local {
        PathBuf::from(LOCAL_SESSION)
    } else {
        std::env::var_os("PASIV_SESSION")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                    .join(".config/pasiv/session")
            })
    };
    let mut login = if file.try_exists()? {
        serde_json::from_reader::<_, Login>(File::open(&file)?)?
    } else {
        Login::default()
    };
    let url = if local {
        login.url.clone()
    } else {
        cli.url.unwrap_or_else(|| "http://127.0.0.1:8787".into())
    };
    check_endpoint(&url)?;
    if login.url != url {
        login = Login {
            url,
            ..Default::default()
        };
    }
    if let Ok(t) = std::env::var("PASIV_TOKEN")
        && t != login.token
    {
        login.token = t;
        login.scope = None;
    }
    let mut c = Client {
        file,
        login,
        http: ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(360))
            .build(),
    };
    let v = match cli.cmd {
        Cmd::Login => {
            if !local {
                c.login.token = match std::env::var("PASIV_TOKEN") {
                    Ok(t) => t,
                    _ => rpassword::prompt_password("OAuth access token: ")?,
                };
            }
            c.login.scope = None;
            let v = c.call(Action::Whoami)?;
            c.save()?;
            v
        }
        Cmd::Scope(Scope::Create { name }) => c.call(Action::CreateScope { name })?,
        Cmd::Scope(Scope::Key { name }) => {
            let v = c.call(Action::Key { name })?;
            println!("{}", v["key"].as_str().context("missing key")?);
            return Ok(0);
        }
        Cmd::Scope(Scope::Offline { name }) => c.call(Action::OfflineScope { name })?,
        Cmd::Scope(Scope::Use { name }) => {
            c.login.scope = name;
            let v = c.call(Action::Whoami)?;
            c.save()?;
            v
        }
        Cmd::Scope(Scope::Join) => {
            let key = rpassword::prompt_password("Scope API key: ")?;
            if c.login.token.is_empty() || c.login.token.starts_with("psv_") {
                c.login.token = key.clone();
                c.login.scope = None;
            }
            let v = c.call(Action::Join { key })?;
            c.login.scope = Some(v["scope"].as_str().context("missing scope")?.into());
            c.save()?;
            v
        }
        Cmd::Image(Image::Share { image, scope }) => c.call(Action::Share { image, scope })?,
        Cmd::Image(Image::List) => c.call(Action::Images)?,
        Cmd::Image(Image::Default { image }) => c.call(Action::Default { image })?,
        Cmd::Image(Image::Export { image }) => {
            let mut reader = response(
                c.req("GET", "/v1/archive")
                    .set("X-Pasiv-Name", &image)
                    .call(),
            )?
            .into_reader();
            io::copy(&mut reader, &mut io::stdout())?;
            return Ok(0);
        }
        Cmd::Image(Image::Import {
            source,
            name,
            private,
        }) => {
            if source == "-" || std::path::Path::new(&source).is_file() {
                let mut r = c.req("POST", "/v1/archive");
                if let Some(n) = name {
                    r = r.set("X-Pasiv-Name", &n);
                }
                let data: Box<dyn Read> = if source == "-" {
                    Box::new(io::stdin())
                } else {
                    Box::new(File::open(source)?)
                };
                response(r.send(data))?.into_json()?
            } else {
                c.call(Action::Import {
                    source,
                    name,
                    public: Some(!private),
                })?
            }
        }
        Cmd::Launch(s) => {
            let v = c.call(Action::Start(s))?;
            let name = v["name"].as_str().context("missing name")?.to_owned();
            eprintln!("{name}");
            let expected_id = Some(v["id"].as_str().context("missing id")?.to_owned());
            let result = c.shell(name.clone(), vec![], expected_id.clone());
            c.call(Action::Stop { name, expected_id })?;
            return result;
        }
        Cmd::Exec { name, command } => return c.shell(name, command, None),
        Cmd::Action(a) => c.call(a)?,
    };
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(0)
}
fn main() -> Result<()> {
    std::process::exit(run()?)
}
