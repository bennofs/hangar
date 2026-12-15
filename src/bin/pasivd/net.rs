use super::*;
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
pub struct Address {
    pub host: String,
    pub gateway: String,
    pub guest: String,
    pub router: String,
    pub ipv6: String,
}
impl Address {
    fn policy(&self, online: bool) -> String {
        let h = &self.host;
        let guest = &self.guest;
        let v6 = &self.ipv6;
        if online {
            format!(
                r#"table inet {h} {{
 chain input {{ type filter hook input priority -10; policy accept;
 iifname "{h}" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
 iifname "{h}" drop
 }}
 chain forward {{ type filter hook forward priority -10; policy accept;
 iifname "{h}" oifname "pvs*" drop
 iifname "{h}" ip saddr != {guest} drop
 iifname "{h}" ip6 saddr != {v6} drop
 iifname "{h}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 }} drop
 iifname "{h}" ip6 daddr {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }} drop
 oifname "{h}" ct state != {{ established, related }} drop
 }}
 chain nat {{ type nat hook postrouting priority srcnat; policy accept;
 ip saddr {guest} masquerade
 ip6 saddr {v6} masquerade
 }}
}}
"#
            )
        } else {
            format!(
                "table inet {h} {{\n chain input {{ type filter hook input priority -10; iifname \"{h}\" drop\n }}\n chain forward {{ type filter hook forward priority -10; iifname \"{h}\" drop\n oifname \"{h}\" drop\n }}\n}}\n"
            )
        }
    }
    fn apply_policy(&self, rules: &str) -> Result<()> {
        let mut nft = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .spawn()?;
        nft.stdin.take().unwrap().write_all(rules.as_bytes())?;
        ensure!(nft.wait()?.success(), "network policy failed");
        Ok(())
    }
    pub fn set_online(&self, online: bool) -> Result<()> {
        self.apply_policy(&format!(
            "delete table inet {}\n{}",
            self.host,
            self.policy(online)
        ))
    }
    pub fn new(c: &Config, n: u32) -> Result<Self> {
        let a = c.ipv4.parse::<Ipv4Net>()?;
        let b = c.ipv6.parse::<Ipv6Net>()?;
        ensure!(
            a.addr() == a.network()
                && b.addr() == b.network()
                && a.prefix_len() >= 8
                && b.prefix_len() >= 8,
            "invalid subnet"
        );
        let offset = u64::from(n) * 4;
        let base = (u32::from(a.addr()) as u64) + offset;
        let v6 = u128::from(b.addr())
            .checked_add(offset as u128 + 3)
            .context("address pool exhausted")?;
        ensure!(
            base + 3 <= u32::from(a.broadcast()) as u64 && b.contains(&Ipv6Addr::from(v6)),
            "address pool exhausted"
        );
        Ok(Self {
            host: format!("pvs{n}"),
            gateway: Ipv4Addr::from(base as u32 + 1).to_string(),
            guest: Ipv4Addr::from(base as u32 + 2).to_string(),
            router: Ipv6Addr::from(v6 - 2).to_string(),
            ipv6: Ipv6Addr::from(v6 - 1).to_string(),
        })
    }
    pub fn params(&self) -> Vec<String> {
        vec![
            self.guest.clone(),
            self.gateway.clone(),
            self.ipv6.clone(),
            self.router.clone(),
        ]
    }
    pub fn available(&self) -> Result<()> {
        let h = &self.host;
        ensure!(
            !Path::new("/sys/class/net").join(h).try_exists()?
                && !Path::new("/run/netns").join(h).try_exists()?
                && !cmd("nft", &["list", "tables"])?
                    .lines()
                    .any(|s| s == format!("table inet {h}")),
            "network slot already in use"
        );
        Ok(())
    }
    pub fn setup(&self, vm: bool, slot: u32, online: bool) -> Result<()> {
        let h = &self.host;
        let guest = &self.guest;
        let v6 = &self.ipv6;
        self.apply_policy(&self.policy(online))?;
        if vm {
            cmd(
                "ip",
                &[
                    "tuntap",
                    "add",
                    h,
                    "mode",
                    "tap",
                    "user",
                    &(200000 + slot).to_string(),
                ],
            )?;
        } else {
            cmd("ip", &["netns", "add", h])?;
            cmd(
                "ip",
                &[
                    "link", "add", h, "type", "veth", "peer", "name", "eth0", "netns", h,
                ],
            )?;
        }
        if online {
            cmd(
                "ip",
                &["addr", "add", &format!("{}/30", self.gateway), "dev", h],
            )?;
            cmd(
                "ip",
                &[
                    "-6",
                    "addr",
                    "add",
                    &format!("{}/126", self.router),
                    "dev",
                    h,
                    "nodad",
                ],
            )?;
        }
        cmd("ip", &["link", "set", h, "up"])?;
        if !vm && online {
            for args in [
                vec!["link", "set", "lo", "up"],
                vec!["link", "set", "eth0", "up"],
                vec!["addr", "add", &format!("{guest}/30"), "dev", "eth0"],
                vec![
                    "-6",
                    "addr",
                    "add",
                    &format!("{v6}/126"),
                    "dev",
                    "eth0",
                    "nodad",
                ],
                vec!["route", "add", "default", "via", &self.gateway],
                vec!["-6", "route", "add", "default", "via", &self.router],
            ] {
                cmd("ip", &[&["-n", h][..], &args].concat())?;
            }
        }
        Ok(())
    }
    pub fn down(&self) -> Result<()> {
        let h = &self.host;
        if Path::new("/sys/class/net").join(h).exists() {
            cmd("ip", &["link", "del", h])?;
        }
        if Path::new("/run/netns").join(h).exists() {
            cmd("ip", &["netns", "del", h])?;
        }
        if cmd("nft", &["list", "table", "inet", h]).is_ok() {
            cmd("nft", &["delete", "table", "inet", h])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Config {
        toml::from_str(include_str!("../../../pasiv.example.toml")).unwrap()
    }
    #[test]
    fn pool_bounds() {
        let mut c = config();
        c.ipv4 = "10.0.0.0/30".into();
        assert_eq!(Address::new(&c, 0).unwrap().guest, "10.0.0.2");
        assert!(Address::new(&c, 1).is_err());
        c.ipv4 = "10.0.0.0/24".into();
        c.ipv6 = "fd00::/126".into();
        assert!(Address::new(&c, 1).is_err());
        c.ipv4 = "10.0.0.3/24".into();
        assert!(Address::new(&c, 0).is_err());
    }
    #[test]
    fn offline_policy_drops_both_directions_without_nat() {
        let a = Address::new(&config(), 0).unwrap();
        let rules = a.policy(false);
        assert!(rules.contains("iifname \"pvs0\" drop"));
        assert!(rules.contains("oifname \"pvs0\" drop"));
        assert!(!rules.contains("masquerade"));
    }
    #[test]
    fn online_policy_blocks_internal_and_link_local_destinations() {
        let a = Address::new(&config(), 0).unwrap();
        let rules = a.policy(true);
        for destination in [
            "10.0.0.0/8",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10",
        ] {
            assert!(rules.contains(destination), "missing {destination}");
        }
    }
    #[test]
    #[ignore = "requires isolated mount and network namespaces"]
    fn dual_stack_nat() -> Result<()> {
        for ns in ["net", "mnt"] {
            ensure!(
                fs::read_link(format!("/proc/self/ns/{ns}"))?
                    != fs::read_link(format!("/proc/1/ns/{ns}"))?,
                "run via scripts/test-nat.sh"
            );
        }
        let a = Address::new(&config(), 0)?;
        cmd(
            "sysctl",
            &[
                "-qw",
                "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.forwarding=1",
            ],
        )?;
        a.setup(false, 0, true)?;
        cmd("ip", &["netns", "add", "upstream"])?;
        cmd(
            "ip",
            &[
                "link", "add", "uplink", "type", "veth", "peer", "name", "wan", "netns", "upstream",
            ],
        )?;
        cmd("ip", &["link", "set", "uplink", "up"])?;
        cmd("ip", &["-n", "upstream", "link", "set", "wan", "up"])?;
        cmd("ip", &["addr", "add", "192.0.2.1/24", "dev", "uplink"])?;
        cmd(
            "ip",
            &["addr", "add", "2001:db8::1/64", "dev", "uplink", "nodad"],
        )?;
        cmd(
            "ip",
            &[
                "-n",
                "upstream",
                "addr",
                "add",
                "192.0.2.2/24",
                "dev",
                "wan",
            ],
        )?;
        cmd(
            "ip",
            &[
                "-n",
                "upstream",
                "addr",
                "add",
                "2001:db8::2/64",
                "dev",
                "wan",
                "nodad",
            ],
        )?;
        // The upstream has no route to the guest pools. Echo its observed peer.
        let mut echo = Command::new("ip")
            .args([
                "netns",
                "exec",
                "upstream",
                "python3",
                "-c",
                r#"
import socket as s
for family,addr in [(s.AF_INET,'192.0.2.2'),(s.AF_INET6,'2001:db8::2')]:
 with s.socket(family,s.SOCK_DGRAM) as sock:
  sock.bind((addr,4400));sock.settimeout(4)
  data,peer=sock.recvfrom(100)
  sock.sendto(peer[0].encode(),peer)
"#,
            ])
            .spawn()?;

        let out = cmd(
            "ip",
            &[
                "netns",
                "exec",
                &a.host,
                "python3",
                "-c",
                r#"
import socket as s
for family,addr in [(s.AF_INET,'192.0.2.2'),(s.AF_INET6,'2001:db8::2')]:
 with s.socket(family,s.SOCK_DGRAM) as sock:
  sock.settimeout(.2)
  for attempt in range(15):
   sock.sendto(b'hello',(addr,4400))
   try:
    print(sock.recv(100).decode())
    break
   except TimeoutError: pass
"#,
            ],
        );
        let status = echo.wait()?;
        a.down()?;
        cmd("ip", &["netns", "del", "upstream"])?;
        assert_eq!(out?, "192.0.2.1\n2001:db8::1\n");
        ensure!(status.success(), "upstream failed");
        Ok(())
    }
}
