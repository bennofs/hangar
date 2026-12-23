//! Allocate a fixed IPv4 address and a routed SLAAC /64 per uplink.
//! Keep the lease with the VM so daemon restarts never renumber live guests.
use super::*;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy)]
pub struct Pool {
    v4: Ipv4Addr,
    bits4: u8,
    v6: Ipv6Addr,
    bits6: u8,
    pub weirwall: Option<SocketAddr>,
}
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
pub struct Lease {
    pub guest: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub bits: u8,
    pub subnet: Ipv6Addr,
}
impl Lease {
    pub fn router6(self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.subnet) + 1)
    }
    pub fn addresses(self, [a, b, c, d, e, f]: [u8; 6]) -> [String; 4] {
        // Linux SLAAC uses the modified EUI-64 of the restored guest NIC.
        let iid = u64::from_be_bytes([a ^ 2, b, c, 0xff, 0xfe, d, e, f]);
        [
            self.guest.to_string(),
            self.gateway.to_string(),
            Ipv6Addr::from(u128::from(self.subnet) | u128::from(iid)).to_string(),
            "fe80::1".into(),
        ]
    }
    pub fn prefix(self) -> String {
        format!("{}/64", self.subnet)
    }
}
impl Pool {
    pub fn args(self) -> Vec<String> {
        let mut args = vec![
            format!("--ipv4-subnet={}/{}", self.v4, self.bits4),
            format!("--ipv6-subnet={}/{}", self.v6, self.bits6),
        ];
        if let Some(address) = self.weirwall {
            args.push(format!("--weirwall-address={address}"));
        }
        args
    }
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut ipv4 = "10.192.0.0/10".to_owned();
        let mut ipv6 = "fd84:7061:7370::/44".to_owned();
        let mut weirwall = None;
        let mut args = args.into_iter();
        while let Some(opt) = args.next() {
            let (flag, value) = match opt.split_once('=') {
                Some((k, v)) => (k, v.to_owned()),
                None => (opt.as_str(), args.next().context("expected option value")?),
            };
            match flag {
                "--ipv4-subnet" => ipv4 = value,
                "--ipv6-subnet" => ipv6 = value,
                "--weirwall-address" => {
                    let address: SocketAddr = value.parse().context("expected Weirwall IP:port")?;
                    ensure!(
                        !address.ip().is_unspecified()
                            && !address.ip().is_multicast()
                            && address.port() != 0
                            && !matches!(address, SocketAddr::V6(v6) if v6.ip().is_loopback() || v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some()),
                        "expected a concrete Weirwall endpoint"
                    );
                    weirwall = Some(address);
                }
                _ => bail!("unknown option {flag}"),
            }
        }
        let (a, b) = ipv4.split_once('/').context("expected IPv4 CIDR")?;
        let (c, d) = ipv6.split_once('/').context("expected IPv6 CIDR")?;
        let pool = Self {
            v4: a.parse()?,
            bits4: b.parse()?,
            v6: c.parse()?,
            bits6: d.parse()?,
            weirwall,
        };
        ensure!(
            (1..=30).contains(&pool.bits4) && u32::from(pool.v4) << (pool.bits4) == 0,
            "expected aligned IPv4 subnet with prefix length 1..30"
        );
        ensure!(
            (26..=64).contains(&pool.bits6) && u128::from(pool.v6) << (pool.bits6) == 0,
            "expected aligned IPv6 subnet with prefix length 26..64 (at most 38 VM ID bits)"
        );
        Ok(pool)
    }
    pub fn capacity(self) -> u64 {
        1 << (64 - self.bits6)
    }
    pub fn width(self) -> usize {
        usize::from((64 - self.bits6).div_ceil(4).max(1))
    }
    pub fn subnet(self, id: &str) -> Result<Ipv6Addr> {
        let n = u64::from_str_radix(id, 16)?;
        ensure!(
            n < self.capacity(),
            "VM {id} does not fit configured IPv6 subnet"
        );
        Ok(Ipv6Addr::from(u128::from(self.v6) | (u128::from(n) << 64)))
    }
    pub fn allocate(self, id: &str, used: &BTreeSet<String>) -> Result<Lease> {
        let base = u32::from(self.v4);
        let guest = (2..(1u32 << (32 - self.bits4)) - 1)
            .map(|n| Ipv4Addr::from(base + n))
            .find(|a| !used.contains(&a.to_string()))
            .context("IPv4 subnet exhausted")?;
        let subnet = self.subnet(id)?;
        Ok(Lease {
            guest,
            gateway: Ipv4Addr::from(base + 1),
            bits: self.bits4,
            subnet,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_bits_and_mac() -> Result<()> {
        let pool = Pool::parse([])?;
        assert_eq!((pool.capacity(), pool.width()), (1 << 20, 5));
        assert_eq!(pool.subnet("abcde")?.to_string(), "fd84:7061:737a:bcde::");
        let mut v = Vm::with_id("test", Machine::default(), "abcde".into(), 5)?;
        assert_eq!(v.mac(0), "02:00:00:0a:bc:de");
        let largest = Pool::parse(["--ipv6-subnet=fc00::/26".into()])?;
        v.id = "3fffffffff".into();
        assert!(largest.subnet(&v.id).is_ok());
        assert!(largest.subnet("4000000000").is_err());
        let macs: BTreeSet<_> = (0..255).map(|i| v.mac_bytes(i)).collect();
        assert_eq!(macs.len(), 255);
        assert!(macs.iter().all(|mac| mac[0] & 3 == 2));
        assert!(!macs.contains(&[0xfe, 0xff, 0xff, 0xff, 0xff, 0xff]));
        Ok(())
    }

    #[test]
    fn custom_subnets() {
        let pool = Pool::parse(
            [
                "--ipv4-subnet",
                "172.20.8.0/29",
                "--ipv6-subnet=fd01:2::/63",
            ]
            .map(String::from),
        )
        .unwrap();
        let mut used = BTreeSet::new();
        let first = pool.allocate("0", &used).unwrap();
        assert_eq!(
            first.addresses([2, 0, 0, 0, 0, 1]),
            ["172.20.8.2", "172.20.8.1", "fd01:2::ff:fe00:1", "fe80::1"]
        );
        used.insert(first.guest.to_string());
        let second = pool.allocate("1", &used).unwrap();
        assert_eq!(
            second.addresses([2, 0, 0, 0, 0, 1]),
            [
                "172.20.8.3",
                "172.20.8.1",
                "fd01:2:0:1:0:ff:fe00:1",
                "fe80::1"
            ]
        );
        used.insert(second.guest.to_string());
        assert!(pool.allocate("2", &used).is_err());
    }
    #[test]
    fn invalid_subnets() {
        for flag in [
            "--ipv4-subnet=10.1.1.1/24",
            "--ipv4-subnet=10.0.0.0/31",
            "--ipv6-subnet=fd00::/65",
            "--ipv6-subnet=fd00::/25",
            "--ipv6-subnet=fd00::1/48",
            "--ipv6-subnet=10.0.0.0/8",
        ] {
            assert!(Pool::parse([flag.into()]).is_err());
        }
    }
}
