//! Translate the guest gateway in the router. For host loopback, use a
//! link-local hop so only the host end of this veth needs route_localnet.
use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const PORT: u16 = 1055;
const HOP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 105, 5)), PORT);

fn origin(target: SocketAddr, lease: Lease) -> SocketAddr {
    let ip = match target {
        SocketAddr::V4(_) => lease.gateway.into(),
        SocketAddr::V6(_) => lease.router6().into(),
    };
    SocketAddr::new(ip, PORT)
}

pub fn url(target: Option<SocketAddr>, lease: Option<Lease>) -> Option<String> {
    Some(format!("http://{}", origin(target?, lease?)))
}

pub fn router_rules(target: SocketAddr, lease: Lease) -> String {
    let gateway = origin(target, lease).ip();
    let next = if target.ip().is_loopback() {
        HOP
    } else {
        target
    };
    let family = if target.is_ipv4() { "ip" } else { "ip6" };
    let dest = next.ip();
    let port = next.port();
    format!(
        r#"
 chain pre {{ type nat hook prerouting priority dstnat; policy accept;
  iifname "tap0" {family} daddr {gateway} tcp dport {PORT} dnat {family} to {next}
 }}
 chain guard {{ type filter hook forward priority -10; policy accept;
  iifname "tap0" {family} daddr {dest} tcp dport {port} ct status dnat ct original {family} daddr {gateway} ct original proto-dst {PORT} accept
  iifname "tap0" {family} daddr {dest} tcp dport {port} drop
  iifname "tap0" ct direction original ct status dnat drop
 }}"#
    )
}

#[derive(Default)]
pub struct Rules {
    pub nat: String,
    pub input: String,
    pub forward: String,
}

pub fn host_rules(h: &str, guest: &str, prefix: &str, target: Option<SocketAddr>) -> Rules {
    let Some(target) = target else {
        return Rules::default();
    };
    let (family, source) = if target.is_ipv4() {
        ("ip", guest)
    } else {
        ("ip6", prefix)
    };
    let endpoint = format!(
        "{family} saddr {source} {family} daddr {} tcp dport {}",
        target.ip(),
        target.port()
    );
    if target.ip().is_loopback() {
        let hop = HOP.ip();
        return Rules {
            nat: format!(
                r#"add chain inet pasiv nat_{h}
add rule inet pasiv nat_{h} ip saddr {guest} ip daddr {hop} tcp dport {PORT} dnat ip to {target}
add element inet pasiv vm_nat {{ "{h}" : jump nat_{h} }}"#
            ),
            input: format!(
                "{endpoint} ct status dnat ct original ip daddr {hop} ct original proto-dst {PORT} accept"
            ),
            forward: String::new(),
        };
    }
    Rules {
        nat: String::new(),
        input: format!("{endpoint} accept"),
        forward: format!("{endpoint} accept"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_advertise_configured_uplinks() {
        let pool = Pool::parse(["--weirwall-address", "127.0.0.1:8080"].map(String::from)).unwrap();
        let lease = pool.allocate("0", &BTreeSet::new()).unwrap();
        let supervisor = Pool::parse(pool.args()).unwrap();
        assert_eq!(supervisor.weirwall, Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(
            url(supervisor.weirwall, Some(lease)).unwrap(),
            "http://10.192.0.1:1055"
        );
        assert_eq!(
            url(Some("[fd95::12]:8080".parse().unwrap()), Some(lease)).unwrap(),
            "http://[fd84:7061:7370::1]:1055"
        );
        assert_eq!(url(supervisor.weirwall, None), None);
        assert_eq!(url(Pool::parse([]).unwrap().weirwall, Some(lease)), None);
        for bad in [
            "localhost:8080",
            "127.0.0.1",
            "0.0.0.0:8080",
            "[::1]:8080",
            "[fd95::12]:0",
        ] {
            assert!(Pool::parse([format!("--weirwall-address={bad}")]).is_err());
        }
    }

    #[test]
    #[ignore = "requires root, unshare, ip, nft, python3 and curl"]
    fn live_forwarding() {
        let lease = Pool::parse([])
            .unwrap()
            .allocate("0", &BTreeSet::new())
            .unwrap();
        let mut test = Command::new("unshare");
        test.args([
            "--net",
            "bash",
            "-ec",
            include_str!("../../../tests/weirwall.sh"),
        ])
        .env("BASE", incoming_rules(""))
        .env("REMOVE", remove_rules("pztest"))
        .env("DISABLED", namespace_rules(""))
        .env(
            "HOST_OFF",
            super::super::host_rules(
                "pztest",
                &lease.guest.to_string(),
                &lease.prefix(),
                Access::Outbound,
                None,
            ),
        );
        for (family, address) in [("V4", "127.0.0.1:8080"), ("V6", "[fd95::12]:8080")] {
            let target = address.parse().unwrap();
            test.env(
                format!("ROUTER_{family}"),
                namespace_rules(&router_rules(target, lease)),
            )
            .env(
                format!("HOST_{family}"),
                super::super::host_rules(
                    "pztest",
                    &lease.guest.to_string(),
                    &lease.prefix(),
                    Access::Outbound,
                    Some(target),
                ),
            );
        }
        assert!(test.status().unwrap().success());
    }
}
