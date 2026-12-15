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
mod import;
mod login;

fn main() -> Result<()> {
    let q = Request::parse();
    match q.op {
        Op::Login => login::login(),
        Op::Logout => login::logout(),
        Op::Tunnel { listen, udp, .. } => forward::run(q, listen, udp),
        _ => client::request(q),
    }
}
