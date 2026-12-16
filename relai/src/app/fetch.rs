//! Parse and reconstruct each HTTP transaction, including on reused connections.
use crate::policy::{Config, Proto, Rule, Target, authority, canonical};
use crate::{
    app::{Permit, Transport, Worker},
    policy::Shared,
    tls,
};
use anyhow::{Context, Result, bail, ensure};
use std::io::{BufRead, BufReader, Read, Write};

fn validate(filter: &str, content: &str, data: &[u8]) -> Result<()> {
    let media = content
        .split(';')
        .next()
        .unwrap()
        .trim()
        .to_ascii_lowercase();
    match (filter, media.as_str()) {
        ("json", "application/json") => ensure!(
            serde_json::from_slice::<serde_json::Value>(data)?.is_object(),
            "JSON object required"
        ),
        ("git-lfs-download", "application/vnd.git-lfs+json") => {
            #[derive(serde::Deserialize)]
            struct Batch {
                operation: String,
                #[serde(flatten)]
                other: std::collections::HashMap<String, serde_json::Value>,
            }
            let b: Batch = serde_json::from_slice(data)?;
            ensure!(
                b.operation == "download"
                    && !b.other.keys().any(|k| k.eq_ignore_ascii_case("operation")),
                "LFS download only"
            )
        }
        ("git-upload-pack", "application/x-git-upload-pack-request") => {
            ensure!(!data.is_empty(), "empty pkt-line");
            let mut d = data;
            while !d.is_empty() {
                let h = d.get(..4).context("truncated pkt-line")?;
                ensure!(h.iter().all(u8::is_ascii_hexdigit), "pkt-line");
                let n = usize::from_str_radix(std::str::from_utf8(h)?, 16)?;
                ensure!(n != 3 && n <= 65520, "pkt-line length");
                d = d.get(n.max(4)..).context("short pkt-line")?
            }
        }
        ("form-data", "application/x-www-form-urlencoded") => {
            ensure!(
                !data.iter().any(|b| b.is_ascii_control() || *b == b';'),
                "invalid form"
            );
            for (i, c) in data.iter().enumerate() {
                if *c == b'%' {
                    ensure!(
                        data.get(i + 1..i + 3)
                            .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit)),
                        "bad escape"
                    )
                }
            }
        }
        ("form-data", "multipart/form-data") => {
            let mut boundaries = content
                .split(';')
                .skip(1)
                .filter_map(|s| s.trim().split_once('='))
                .filter(|(k, _)| k.eq_ignore_ascii_case("boundary"));
            let (_, raw) = boundaries.next().context("missing boundary")?;
            let boundary = raw
                .strip_prefix('"')
                .and_then(|b| b.strip_suffix('"'))
                .unwrap_or(raw);
            ensure!(
                boundaries.next().is_none()
                    && (1..=70).contains(&boundary.len())
                    && boundary
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&c)),
                "invalid multipart boundary"
            );
            let marker = format!("--{boundary}");
            let mut remaining = data
                .strip_prefix(marker.as_bytes())
                .context("multipart preamble")?;
            let separator = format!("\r\n{marker}");
            loop {
                remaining = remaining
                    .strip_prefix(b"\r\n")
                    .context("multipart delimiter")?;
                let header_end = remaining
                    .windows(4)
                    .position(|s| s == b"\r\n\r\n")
                    .context("unterminated multipart headers")?;
                let mut headers = super::header_slots(&remaining[..header_end + 4]);
                let httparse::Status::Complete((len, fields)) =
                    httparse::parse_headers(remaining, &mut headers)?
                else {
                    bail!("incomplete multipart headers")
                };
                ensure!(
                    single(fields, "content-disposition")?.is_some_and(|s| s
                        .split(';')
                        .next()
                        .is_some_and(|k| k.eq_ignore_ascii_case("form-data"))),
                    "invalid form part"
                );
                let payload = &remaining[len..];
                let end = payload
                    .windows(separator.len())
                    .position(|s| s == separator.as_bytes())
                    .context("unterminated multipart")?;
                remaining = &payload[end + separator.len()..];
                if matches!(remaining, b"--" | b"--\r\n") {
                    break;
                }
            }
        }
        _ => bail!("body type denied"),
    }
    Ok(())
}
struct Body(Shared);
impl Drop for Body {
    fn drop(&mut self) {
        self.0.lock().unwrap().bodies -= 1
    }
}
fn head(s: &mut impl BufRead, limit: usize) -> Result<Vec<u8>> {
    let mut b = vec![];
    loop {
        let n = s.take((limit - b.len()) as u64).read_until(b'\n', &mut b)?;
        if b.is_empty() {
            return Ok(b);
        }
        ensure!(
            n >= 2 && b.ends_with(b"\r\n"),
            "truncated or oversized header"
        );
        if n == 2 {
            return Ok(b);
        }
    }
}
fn single<'a>(headers: &[httparse::Header<'a>], key: &str) -> Result<Option<&'a str>> {
    let mut values = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(key));
    let v = values
        .next()
        .map(|h| std::str::from_utf8(h.value))
        .transpose()?;
    ensure!(values.next().is_none(), "duplicate header");
    Ok(v)
}
fn length(headers: &[httparse::Header]) -> Result<Option<usize>> {
    single(headers, "content-length")?
        .map(|s| {
            ensure!(
                !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()),
                "invalid length"
            );
            Ok(s.parse()?)
        })
        .transpose()
}
fn matches(t: &Target, rule: &Rule, https: bool, method: &str, url: &str) -> bool {
    t.rule == *rule
        && t.https == https
        && t.pattern.is_match(url)
        && matches!(
            (method, &t.filter),
            ("GET" | "HEAD", None) | ("POST", Some(_))
        )
}
fn allowed(
    cfg: &Config,
    p: &Permit,
    https: bool,
    method: &str,
    url: &str,
    body: Option<(&str, &[u8])>,
) -> bool {
    p.decision
        .steps
        .iter()
        .filter(|(_, r)| r.protocol == Proto::Fetch)
        .all(|(depth, rule)| {
            cfg.layers.get(*depth).is_some_and(|layer| {
                layer.targets.iter().any(|t| {
                    matches(t, rule, https, method, url)
                        && body.is_none_or(|(ct, data)| {
                            t.filter
                                .as_deref()
                                .is_some_and(|f| validate(f, ct, data).is_ok())
                        })
                })
            })
        })
}
pub fn serve(w: &Worker, p: &mut Permit, front: Transport, https: bool) -> Result<()> {
    let mut client = BufReader::new(front);
    loop {
        let cfg = w.policy.lock().unwrap().cfg.clone();
        let b = head(&mut client, cfg.limits.buffer)?;
        if b.is_empty() {
            return Ok(());
        }
        let mut headers = super::header_slots(&b);
        let mut r = httparse::Request::new(&mut headers);
        ensure!(
            r.parse(&b)?.is_complete() && r.version == Some(1),
            "invalid HTTP"
        );
        let method = r.method.context("method")?;
        let path = r.path.context("path")?;
        let (raw, query) = path.split_once('?').unwrap_or((path, ""));
        let clean = canonical(raw)?;
        let url = format!("{clean}?{query}");
        p.event.method = method.into();
        p.event.path = clean;
        let result = (|| -> Result<bool> {
            ensure!(
                !path.contains(['#', '\\']) && !path.starts_with("//"),
                "invalid target"
            );
            let host = single(r.headers, "host")?.context("no host")?;
            let (n, port) = authority(host, if https { 443 } else { 80 })?;
            ensure!(
                n == p.event.peer && port == w.key.1.port(),
                "authority mismatch"
            );
            for key in ["transfer-encoding", "expect", "upgrade", "trailer"] {
                ensure!(single(r.headers, key)?.is_none(), "unsupported framing")
            }
            let len = length(r.headers)?.unwrap_or(0);
            ensure!(len <= cfg.limits.body_bytes, "body too large");
            let mut body = vec![];
            let mut permit = None;
            ensure!(allowed(&cfg, p, https, method, &url, None), "FETCH denied");
            let mut media = None;
            if method == "POST" {
                {
                    let mut s = w.policy.lock().unwrap();
                    ensure!(s.bodies < s.cfg.limits.bodies, "body limit");
                    s.bodies += 1;
                    permit = Some(Body(w.policy.clone()))
                }
                body.resize(len, 0);
                client.read_exact(&mut body)?;
                match single(r.headers, "content-encoding")? {
                    None | Some("identity") => (),
                    Some("gzip") => {
                        let mut decoded = vec![];
                        flate2::read::MultiGzDecoder::new(&body[..])
                            .take(cfg.limits.body_bytes as u64 + 1)
                            .read_to_end(&mut decoded)?;
                        ensure!(
                            decoded.len() <= cfg.limits.body_bytes,
                            "decoded body too large"
                        );
                        body = decoded
                    }
                    _ => bail!("unsupported encoding"),
                }
                let ct = single(r.headers, "content-type")?.context("missing media type")?;
                media = Some((ct, body.as_slice()));
                ensure!(allowed(&cfg, p, https, method, &url, media), "invalid POST");
            } else {
                ensure!(len == 0, "body denied")
            }
            let mut request = format!(
                "{method} {url_without_empty} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n",
                url_without_empty = if path.contains('?') {
                    &url
                } else {
                    &p.event.path
                }
            );
            for h in r.headers.iter() {
                let k = h.name.to_ascii_lowercase();
                if matches!(
                    k.as_str(),
                    "accept"
                        | "accept-encoding"
                        | "accept-language"
                        | "user-agent"
                        | "range"
                        | "if-none-match"
                        | "if-modified-since"
                        | "git-protocol"
                        | "content-type"
                ) {
                    request.push_str(&format!("{k}: {}\r\n", std::str::from_utf8(h.value)?))
                }
            }
            request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
            let decoded_len = body.len();
            let mut checked_cfg = cfg.clone();
            let mut check = |p: &mut Permit| -> Result<()> {
                w.check(p)?;
                let current = w.policy.lock().unwrap().cfg.clone();
                if !std::sync::Arc::ptr_eq(&checked_cfg, &current) {
                    ensure!(
                        len.max(decoded_len) <= current.limits.body_bytes
                            && allowed(&current, p, https, method, &url, media),
                        "FETCH authorization revoked"
                    );
                    checked_cfg = current;
                }
                Ok(())
            };
            check(p)?;
            w.record(&p.event, true, false, request.len() + body.len())?;
            let mut upstream = w.connect(p)?;
            if https {
                upstream = upstream.tls(
                    tls::client(&n, p.decision.upstream_mitm(), &w.audit, cfg.pcap.enabled)?.into(),
                )
            }
            check(p)?;
            upstream.write_all(request.as_bytes())?;
            for chunk in body.chunks(16384) {
                check(p)?;
                upstream.write_all(chunk)?
            }
            upstream.flush()?;
            drop(permit);
            let mut up = BufReader::new(upstream);
            let b = head(&mut up, cfg.limits.buffer)?;
            let mut headers = super::header_slots(&b);
            let mut res = httparse::Response::new(&mut headers);
            ensure!(res.parse(&b)?.is_complete(), "incomplete response");
            let code = res.code.context("status")?;
            ensure!(code >= 200, "upgrade or provisional response");
            let length = length(res.headers)?;
            let te = single(res.headers, "transfer-encoding")?;
            ensure!(
                te.is_none() || te == Some("chunked") && length.is_none(),
                "ambiguous response"
            );
            let no_body = method == "HEAD" || matches!(code, 204 | 304);
            let close = single(r.headers, "connection")?
                .is_some_and(|v| v.eq_ignore_ascii_case("close"))
                || (!no_body && length.is_none());
            let mut out = format!("HTTP/1.1 {code} {}\r\n", res.reason.unwrap_or(""));
            for h in res.headers.iter() {
                if !matches!(
                    h.name.to_ascii_lowercase().as_str(),
                    "set-cookie"
                        | "set-cookie2"
                        | "alt-svc"
                        | "connection"
                        | "upgrade"
                        | "keep-alive"
                        | "proxy-authenticate"
                        | "transfer-encoding"
                        | "trailer"
                ) {
                    out.push_str(&format!(
                        "{}: {}\r\n",
                        h.name,
                        std::str::from_utf8(h.value)?
                    ))
                }
            }
            if close {
                out.push_str("Connection: close\r\n")
            }
            out.push_str("\r\n");
            let mut send = |data: &[u8]| -> Result<()> {
                check(p)?;
                w.record(&p.event, false, true, data.len())?;
                client.get_mut().write_all(data)?;
                Ok(())
            };
            send(out.as_bytes())?;
            if !no_body {
                let mut buf = [0; 16384];
                loop {
                    let mut left = if te.is_some() {
                        let mut line = String::new();
                        up.by_ref()
                            .take(cfg.limits.buffer as u64)
                            .read_line(&mut line)?;
                        let size = usize::from_str_radix(
                            line.strip_suffix("\r\n")
                                .context("chunk length")?
                                .split(';')
                                .next()
                                .unwrap(),
                            16,
                        )?;
                        if size == 0 {
                            break;
                        }
                        size
                    } else {
                        length.unwrap_or(usize::MAX)
                    };
                    while left > 0 {
                        let take = left.min(buf.len());
                        let n = up.read(&mut buf[..take])?;
                        if n == 0 {
                            ensure!(length.is_none() && te.is_none(), "short response");
                            break;
                        }
                        send(&buf[..n])?;
                        left -= n
                    }
                    if te.is_none() {
                        break;
                    }
                    let mut crlf = [0; 2];
                    up.read_exact(&mut crlf)?;
                    ensure!(&crlf == b"\r\n", "chunk delimiter")
                }
            }
            client.get_mut().flush()?;
            Ok(close)
        })();
        match result {
            Ok(false) => (),
            Ok(true) => {
                client.get_mut().finish()?;
                return Ok(());
            }
            Err(e) => {
                let _ = w.record(&p.event.clone().deny(&e.to_string()), true, false, 0);
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_only_posts() {
        let lfs = |b: &[u8]| validate("git-lfs-download", "application/vnd.git-lfs+json", b);
        assert!(lfs(br#"{"operation":"download"}"#).is_ok());
        for body in [
            r#"{"operation":"upload"}"#,
            r#"{"operation":"upload","operation":"download"}"#,
            r#"{"Operation":"upload","operation":"download"}"#,
        ] {
            assert!(lfs(body.as_bytes()).is_err())
        }
        let git = |b: &[u8]| {
            validate(
                "git-upload-pack",
                "application/x-git-upload-pack-request",
                b,
            )
        };
        assert!(git(b"0008done0000").is_ok());
        assert!(git(b"0008bad").is_err());
        assert!(validate("json", "application/json", b"[]").is_err());
        assert!(
            validate(
                "form-data",
                "application/x-www-form-urlencoded",
                b"data=%QQ"
            )
            .is_err()
        );
        assert!(
            validate(
                "form-data",
                "multipart/form-data; boundary=x",
                b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nfoo\r\n--x--\r\n"
            )
            .is_ok()
        );
    }
    #[test]
    fn clone_scope() {
        let t = Target::parse(
            "GITCLONE https://code.test/org/:repo",
            crate::policy::RuleMode::Pass {},
        )
        .unwrap();
        assert!(
            t[0].pattern
                .is_match("/org/repo.git/info/refs?service=git-upload-pack")
        );
        assert!(
            !t[0]
                .pattern
                .is_match("/org/repo.git/info/refs?service=git-receive-pack")
        );
        assert!(t[1].pattern.is_match("/org/repo/git-upload-pack?"));
        assert!(!t[1].pattern.is_match("/org/repo/git-receive-pack?"));
        assert!(canonical("/org/%2e./file").is_err());
    }
}
