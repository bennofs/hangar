use super::wire::{Call, Reply, headers};
use anyhow::{Result, ensure};
use http::Method;
use inlet_weir::{Bytes, from_slice, to_vec};
use reqwest::{
    Client, Url,
    dns::{Addrs, Name, Resolve, Resolving},
};
use std::{net::IpAddr, sync::Arc, time::Duration};

// Conservative subset of public unicast. Also exclude the Azure platform VIP.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !matches!(
            v.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
                | [168, 63, 129, 16]
        ),
        IpAddr::V6(v) => {
            matches!(v.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3ffe | 0x3fff, ..]
                )
        }
    }
}

struct PublicDns;
impl Resolve for PublicDns {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            // Pass only checked socket addresses directly to the connector.
            let addresses = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| public(a.ip()))
                .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err("no public address".into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

pub fn client() -> Result<Client> {
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(PublicDns))
        .timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(2)
        .build()?)
}

fn destination(input: &str) -> Result<Url> {
    let url = Url::parse(input)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid HTTP URL"
    );
    // Literal IPs bypass the connector's DNS resolver.
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing host"))?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse() {
        ensure!(public(ip), "non-public address");
    }
    Ok(url)
}

pub async fn exchange(client: &Client, data: Bytes) -> Result<Bytes> {
    ensure!(data.len() <= 64 * 1024);
    let call: Call = from_slice(&data)?;
    let method = Method::from_bytes(call.method.as_bytes())?;
    ensure!(method != Method::CONNECT);
    let mut request = client.request(method, destination(&call.url)?);
    for (name, value) in call.headers {
        let name = http::HeaderName::from_bytes(name.as_bytes())?;
        ensure!(!matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "upgrade"
                | "te"
                | "trailer"
                | "proxy-authorization"
                | "proxy-connection"
                | "keep-alive"
        ));
        request = request.header(name, value.into_vec());
    }
    let mut response = request.body(call.body).send().await?;
    let mut reply = Reply {
        status: response.status().as_u16(),
        headers: headers(response.headers()),
        body: Vec::new(),
    };
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            reply.body.len() + chunk.len() <= 64 * 1024,
            "body too large"
        );
        reply.body.extend_from_slice(&chunk);
    }
    let encoded = to_vec(&reply)?;
    ensure!(encoded.len() <= 80 * 1024, "reply too large");
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destinations() {
        for url in [
            "http://127.1",
            "http://0xa9fea9fe",
            "http://10.1.1.1",
            "http://[::ffff:127.0.0.1]",
            "http://[fc00::1]",
            "http://[fe80::1]",
            "http://[::1]",
            "file:///tmp",
            "https://foo@example.com",
        ] {
            assert!(destination(url).is_err(), "{url}");
        }
        for url in [
            "https://example.com",
            "http://1.1.1.1",
            "https://[2606:4700:4700::1111]",
        ] {
            assert!(destination(url).is_ok(), "{url}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocks_local_dns() {
        assert!(
            PublicDns
                .resolve("localhost".parse().unwrap())
                .await
                .is_err()
        );
    }
}
