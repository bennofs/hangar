use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use pasiv_server::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    env,
    fs::{self, File},
    io::{BufReader, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

mod client;
mod forward;
mod http;
mod import;
mod login;

#[derive(Parser)]
#[command(version, about = "Run isolated virtual machines")]
struct Cli {
    /// Broker URL (defaults to HTTPS), or unix for local sockets
    #[arg(long, env = "PASIV_HOST")]
    host: Option<String>,
    #[command(flatten)]
    request: Request,
}

static HOST: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

fn host() -> Option<&'static str> {
    HOST.get().unwrap().as_deref()
}

fn xdg_dir(variable: &str, fallback: &str) -> Option<PathBuf> {
    env::var_os(variable)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::home_dir()
                .filter(|p| {
                    p.is_absolute()
                        && p.metadata()
                            .is_ok_and(|m| m.uid() == rustix::process::geteuid().as_raw())
                })
                .map(|p| p.join(fallback))
        })
}

fn default_host() -> Result<Option<String>> {
    let Some(dir) = xdg_dir("XDG_CONFIG_HOME", ".config") else {
        return Ok(None);
    };
    let path = dir.join("pasiv/host");
    match fs::read_to_string(&path) {
        Ok(value) => Ok(Some(value.trim().to_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn main() -> Result<()> {
    let Cli { host, request: q } = Cli::parse();
    let destination = match host {
        Some(value) => Some(value),
        None => default_host()?,
    };
    HOST.set(
        destination
            .as_deref()
            .filter(|s| *s != "unix")
            .map(http::origin)
            .transpose()?,
    )
    .unwrap();
    match q.op {
        Op::Login => login::login(),
        Op::Logout => login::logout(),
        Op::Tunnel { listen, udp, .. } => forward::run(q, listen, udp),
        _ => client::request(q),
    }
}
