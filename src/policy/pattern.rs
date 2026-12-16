//! Compile anonymous FETCH patterns once and validate complete requests
//! before constructing an independent, origin-form upstream message.
use super::{Proto, Rule, name};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
pub struct Target {
    pub rule: Rule,
    pub https: bool,
    pub pattern: Regex,
    pub filter: Option<String>,
}
pub fn authority(s: &str, default: u16) -> Result<(String, u16)> {
    let (h, p) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once(']').context("IPv6 literal")?;
        h.parse::<std::net::Ipv6Addr>()?;
        (
            h,
            if p.is_empty() {
                default
            } else {
                p.strip_prefix(':').context("port")?.parse()?
            },
        )
    } else if let Some((h, p)) = s.split_once(':') {
        (h, p.parse()?)
    } else {
        (s, default)
    };
    let h = h.to_ascii_lowercase();
    ensure!(
        p > 0 && (h == "*" || name(&h) || h.parse::<std::net::IpAddr>().is_ok()),
        "invalid authority"
    );
    Ok((h, p))
}
pub fn canonical(s: &str) -> Result<String> {
    ensure!(
        s.starts_with('/') && s.is_ascii() && !s.contains('#'),
        "invalid path"
    );
    let mut out = String::new();
    let mut b = s.as_bytes().iter().copied();
    while let Some(c) = b.next() {
        if c != b'%' {
            out.push(c as char);
            continue;
        }
        let hi = (b.next().context("escape")? as char)
            .to_digit(16)
            .context("hex")?;
        let lo = (b.next().context("escape")? as char)
            .to_digit(16)
            .context("hex")?;
        let v = (16 * hi + lo) as u8;
        if v.is_ascii_alphanumeric() || b"-._~".contains(&v) {
            out.push(v as char)
        } else {
            out.push_str(&format!("%{v:02X}"))
        }
    }
    ensure!(
        !out.split('/').any(|p| matches!(p, "." | "..")),
        "dot segment"
    );
    Ok(out)
}
fn compile(s: &str) -> Result<Regex> {
    let mut pat = String::from("\\A");
    let mut depth = 0;
    let mut query = false;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => pat.push_str(&regex::escape(&it.next().context("escape")?.to_string())),
            '*' => pat.push_str(if query { ".*" } else { "[^?]*" }),
            ':' => {
                ensure!(
                    it.peek()
                        .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_'),
                    "invalid parameter"
                );
                while it
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    it.next();
                }
                pat.push_str(if query { "[^&]+" } else { "[^/?]+" })
            }
            '{' => {
                depth += 1;
                pat.push_str("(?:")
            }
            '}' => {
                ensure!(depth > 0, "group");
                depth -= 1;
                pat.push(')');
                if it.peek() == Some(&'?') {
                    it.next();
                    pat.push('?')
                }
            }
            '?' if !query => {
                ensure!(depth == 0, "query inside group");
                query = true;
                pat.push_str("\\?")
            }
            '(' | ')' | '#' => bail!("unsupported pattern"),
            _ => pat.push_str(&regex::escape(&c.to_string())),
        }
    }
    if !query {
        pat.push_str("(?:\\?.*)?")
    }
    pat.push_str("\\z");
    Ok(Regex::new(&pat)?)
}
impl Target {
    pub fn parse(line: &str, route: Option<String>) -> Result<Vec<Self>> {
        let fields: Vec<_> = line.split_whitespace().collect();
        let (url, filter) = match fields.as_slice() {
            ["GET", u] => (*u, None),
            [
                "POST",
                u,
                f @ ("json" | "form-data" | "git-upload-pack" | "git-lfs-download"),
            ] => (*u, Some(f.to_string())),
            ["GITCLONE", u] => {
                ensure!(
                    !u.ends_with('/')
                        && !u.split_once("://").context("repository")?.1.contains('?'),
                    "invalid repository"
                );
                let base = if u.ends_with(".git") {
                    u.to_string()
                } else {
                    format!("{u}{{.git}}?")
                };
                let mut t = Self::parse(
                    &format!("GET {base}/info/refs?service=git-upload-pack"),
                    route.clone(),
                )?;
                t.extend(Self::parse(
                    &format!("POST {base}/git-upload-pack? git-upload-pack"),
                    route,
                )?);
                return Ok(t);
            }
            _ => bail!("invalid FETCH rule"),
        };
        let (scheme, rest) = url.split_once("://").context("scheme")?;
        let (host, path) = rest.split_at(rest.find('/').context("path")?);
        let schemes: &[bool] = match scheme {
            "http" => &[false],
            "https" => &[true],
            "http{s}?" => {
                ensure!(
                    !host
                        .trim_end_matches(']')
                        .rsplit(']')
                        .next()
                        .unwrap()
                        .contains(':')
                        || host.ends_with(']'),
                    "port with both schemes"
                );
                &[false, true]
            }
            _ => bail!("scheme"),
        };
        let split = path
            .match_indices('?')
            .find(|(i, _)| !path[..*i].ends_with(['}', '\\']))
            .map_or(path.len(), |(i, _)| i);
        let pattern = compile(&(canonical(&path[..split])? + &path[split..]))?;
        schemes
            .iter()
            .map(|&https| {
                let (host, port) = authority(host, if https { 443 } else { 80 })?;
                Ok(Self {
                    https,
                    rule: Rule {
                        protocol: Proto::Fetch,
                        host,
                        port,
                        route: route.clone(),
                        intercept: false,
                    },
                    pattern: pattern.clone(),
                    filter: filter.clone(),
                })
            })
            .collect()
    }
}
