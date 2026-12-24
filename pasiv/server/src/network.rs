//! A separate network namespace gives every VMM the same restore-safe tap name.
//! The host firewall is installed before the uplink is brought up.
#[cfg(feature = "fault-injection")]
use crate::faults;
use crate::{
    Access, Link, Vm, add_properties, check_output, diagnostic, lock_file, run, runtime,
    start_unit, startup_pool, unit_cmd,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::{env, fs};

pub fn create_namespace(vm: &Vm) -> Result<()> {
    ip(&["netns", "add", &vm.iface()])?;
    fault_point!("network.namespace");
    Ok(())
}

pub fn finish_prepare(vm: &Vm) -> Result<()> {
    let iface = vm.iface();
    let will_apply_router_rules = vm.lease.is_some() && startup_pool()?.weirwall.is_some();
    if !will_apply_router_rules {
        apply_firewall(Some(&iface), &namespace_rules(""))?;
    }
    attach(vm)
}

pub fn prepare(vm: &Vm) -> Result<()> {
    create_namespace(vm)?;
    finish_prepare(vm)
}

pub fn attach(vm: &Vm) -> Result<()> {
    let iface = vm.iface();
    let Some(lease) = vm.lease else { return Ok(()) };
    let guest = lease.guest.to_string();
    let prefix = lease.prefix();
    ip(&[
        "link", "add", &iface, "type", "veth", "peer", "name", "uplink", "netns", &iface,
    ])?;
    fault_point!("network.veth");
    // Link-local next hops work for both families (RFC 5549). The host
    // routes the same guest addresses regardless of which side owns them.
    let target = startup_pool()?.weirwall;
    if let Some(target) = target {
        apply_firewall(Some(&iface), &namespace_rules(&router_rules(target, lease)))?;
        if target.ip().is_loopback() {
            fs::write(
                format!("/proc/sys/net/ipv4/conf/{iface}/route_localnet"),
                b"1",
            )
            .with_context(|| format!("enabling route_localnet on {iface}"))?;
        }
    }
    policy(vm)?;
    fault_point!("network.firewall");
    host_ip_batch(&format!(
        "addr add fe80::1/64 dev {iface} nodad\n\
         link set {iface} up\n\
         route add {guest}/32 via inet6 fe80::2 dev {iface}\n\
         route add {prefix} via fe80::2 dev {iface}\n"
    ))?;
    setup(&iface)
}

pub fn configure_tap(vm: &Vm, lease: Lease) -> Result<()> {
    let ns = vm.iface();
    let [guest, gateway, _, gateway6] = lease.addresses(vm.mac_bytes(0));
    // Stop peer traffic in both directions before exposing the host stack.
    let mut pre = String::new();
    for name in inspect_interfaces(&ns)?
        .peers
        .keys()
        .filter(|n| *n == "peer0" || n.starts_with("peer0."))
    {
        writeln!(pre, "link del {name}")?;
    }
    writeln!(pre, "link set tap0 alias uplink")?;
    net_batch("ip", &ns, &pre)?;
    net_batch("tc", &ns, &selector("tap0", "pass"))?;
    ip(&[
        "-n",
        &ns,
        "link",
        "set",
        "tap0",
        "address",
        "fe:ff:ff:ff:ff:ff",
        "up",
    ])?;
    sysctl(
        Some(&ns),
        &[
            "net.ipv4.ip_forward=1",
            "net.ipv4.conf.tap0.proxy_arp=1",
            "net.ipv6.conf.all.forwarding=1",
            // Send router advertisements from fe80::1, never a MAC-derived address.
            "net.ipv6.conf.tap0.addr_gen_mode=1",
            "net.ipv6.conf.tap0.disable_ipv6=0",
        ],
    )?;
    let router6 = lease.router6();
    net_batch(
        "ip",
        &ns,
        &format!(
            "addr replace {gateway} peer {guest}/32 dev tap0\n\
             addr replace {router6}/64 dev tap0 nodad\n\
             addr replace {gateway6}/64 dev tap0 nodad\n"
        ),
    )?;
    advertise(vm, lease)
}

// Both ends carry the full opposite endpoint as an alias. An incomplete
// setup has no alias and is rebuilt on recovery. Leave other pairs alone.
pub fn wire(vm: &Vm, links: &BTreeMap<String, Link>) -> Result<()> {
    let local_ns = vm.iface();
    let mut stale = inspect_interfaces(&local_ns)?.peers;
    let mut missing = Vec::new();
    for (slot, link) in links {
        let name = format!("peer{slot}");
        let alias = format!("{}:{}", link.vm, link.key());
        if stale.get(&name) == Some(&alias) {
            stale.remove(&name);
        } else {
            missing.push((slot, link));
        }
    }

    for name in stale.keys() {
        ip(&["-n", &local_ns, "link", "del", name])?;
    }
    for (slot, link) in missing {
        create_peer(vm, &local_ns, slot, link)?;
    }
    Ok(())
}

pub fn disconnect(vm: &Vm) -> Result<()> {
    let ns = vm.iface();
    unlink(vm)?;
    apply_firewall(None, &remove_rules(&ns))?;
    apply_firewall(Some(&ns), &namespace_rules(""))?;
    runtime::release_transient_units(&[format!("pasiv-dhcp-{}.service", vm.id)])?;
    net_batch("ip", &ns, "link set tap0 down\naddr flush dev tap0\n")?;
    sysctl(
        Some(&ns),
        &[
            "net.ipv6.conf.tap0.disable_ipv6=1",
            "net.ipv4.conf.tap0.proxy_arp=0",
        ],
    )?;
    net_batch("tc", &ns, &selector("tap0", "drop"))?;
    net_batch("ip", &ns, "link set tap0 alias peer\nlink set tap0 up\n")
}

pub fn remove(vm: &Vm) -> Result<()> {
    let _guard = lock()?;
    unlink(vm)?;
    let iface = vm.iface();
    if Path::new("/run/netns").join(&iface).try_exists()? {
        ip(&["netns", "del", &iface])?;
        fault_point!("network.namespace.removed");
    }
    // destroy is idempotent when the table has already gone away.
    apply_firewall(None, &remove_rules(&iface))
        .with_context(|| format!("removing VM firewall for {iface}"))?;
    fault_point!("network.removed");
    Ok(())
}

pub fn policy(vm: &Vm) -> Result<()> {
    let lease = vm.lease.context("missing lease")?;
    apply_firewall(
        None,
        &host_rules(
            &vm.iface(),
            &lease.guest.to_string(),
            &lease.prefix(),
            vm.machine.targets.uplink,
            startup_pool()?.weirwall,
        ),
    )
}

pub fn reload_firewall() -> Result<()> {
    let incoming = match env::var_os("PASIV_INCOMING_RULES_FILE") {
        Some(path) => fs::read_to_string(path).context("reading incoming firewall rules")?,
        None => String::new(),
    };
    apply_firewall(None, &incoming_rules(&incoming))
}

// Allocate a fixed IPv4 address and a routed SLAAC /64 per uplink.
// Keep the lease with the VM so daemon restarts never renumber live guests.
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
                Some((flag, value)) => (flag, value.to_owned()),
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

impl Lease {
    pub fn router6(self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.subnet) + 1)
    }

    pub fn addresses(self, [a, b, c, d, e, f]: [u8; 6]) -> [String; 4] {
        [
            self.guest.to_string(),
            self.gateway.to_string(),
            self.guest6([a, b, c, d, e, f]).to_string(),
            "fe80::1".into(),
        ]
    }

    pub fn guest6(self, [a, b, c, d, e, f]: [u8; 6]) -> Ipv6Addr {
        // Linux SLAAC uses the modified EUI-64 of the restored guest NIC.
        let iid = u64::from_be_bytes([a ^ 2, b, c, 0xff, 0xfe, d, e, f]);
        Ipv6Addr::from(u128::from(self.subnet) | u128::from(iid))
    }

    pub fn prefix(self) -> String {
        format!("{}/64", self.subnet)
    }
}

fn setup(ns: &str) -> Result<()> {
    // After boot new devices inherit disable_ipv6=1 from tap setup.
    sysctl(Some(ns), &["net.ipv6.conf.uplink.disable_ipv6=0"])?;
    net_batch(
        "ip",
        ns,
        "link set uplink up\n\
         addr add fe80::2/64 dev uplink nodad\n\
         route add ::/0 via fe80::1 dev uplink\n\
         route add 0.0.0.0/0 via inet6 fe80::1 dev uplink\n",
    )
}

fn advertise(vm: &Vm, lease: Lease) -> Result<()> {
    let mut cmd = unit_cmd(&format!("pasiv-dhcp-{}", vm.id), "notify");
    cmd.arg(format!("--slice=pasiv-{}.slice", vm.id));
    add_properties(
        &mut cmd,
        &[
            &format!("BindsTo={}", vm.unit()),
            &format!("After={}", vm.unit()),
            &format!("NetworkNamespacePath=/run/netns/{}", vm.iface()),
            "DynamicUser=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "ProtectHome=yes",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW",
            "Restart=on-failure",
        ],
    );
    cmd.arg(env::current_exe()?.with_file_name("pasiv-router"))
        .arg(lease.guest.to_string())
        .arg(lease.gateway.to_string())
        .arg(lease.bits.to_string())
        .arg(lease.subnet.to_string());
    start_unit(&mut cmd, "starting DHCP router")
}

pub fn veth_exists(vm: &Vm) -> Result<bool> {
    let iface = vm.iface();
    // sysfs can be mounted for a different network namespace than the
    // broker's. Query the namespace where ip created the veth instead.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    match rustix::net::netdevice::name_to_index(&socket, iface.as_str()) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NODEV) => Ok(false),
        Err(e) => Err(e).context("looking up VM network interface"),
    }
}

fn unlink(vm: &Vm) -> Result<()> {
    if veth_exists(vm)? {
        ip(&["link", "del", &vm.iface()])?;
        fault_point!("network.unlinked");
    }
    Ok(())
}

pub fn create_taps(vm: &Vm) -> Result<()> {
    if vm.machine.boot.interfaces == 0 {
        return Ok(());
    }
    let ns = vm.iface();
    let mut create = String::new();
    for i in 0..vm.machine.boot.interfaces {
        writeln!(
            create,
            "tuntap add dev tap{i} mode tap user {}",
            vm.live.observed.uid
        )?;
    }
    net_batch("ip", &ns, &create)
}

pub fn finish_tap(vm: &Vm) -> Result<()> {
    let ns = vm.iface();
    let lease = (vm.machine.boot.interfaces > 0)
        .then_some(vm.lease)
        .flatten();
    let mut up = String::new();
    let mut filters = String::new();
    for i in 0..vm.machine.boot.interfaces {
        let action = if i == 0 && lease.is_some() {
            "pass"
        } else {
            "drop"
        };
        if i == 0
            && let Some(lease) = lease
        {
            let [guest, gateway, _, gateway6] = lease.addresses(vm.mac_bytes(0));
            let router6 = lease.router6();
            writeln!(up, "link set tap0 alias uplink")?;
            writeln!(up, "link set tap0 address fe:ff:ff:ff:ff:ff up")?;
            writeln!(up, "addr replace {gateway} peer {guest}/32 dev tap0")?;
            writeln!(up, "addr replace {router6}/64 dev tap0 nodad")?;
            writeln!(up, "addr replace {gateway6}/64 dev tap0 nodad")?;
        } else {
            writeln!(up, "link set tap{i} up")?;
        }
        writeln!(filters, "qdisc add dev tap{i} clsact")?;
        writeln!(
            filters,
            "filter add dev tap{i} ingress chain 1 pref 2 matchall skip_hw action drop"
        )?;
        filters.push_str(&selector(&format!("tap{i}"), action));
    }
    if let Some(lease) = lease {
        let mut settings: Vec<String> = vec![
            "net.ipv6.conf.default.disable_ipv6=1".into(),
            "net.ipv4.ip_forward=1".into(),
            "net.ipv4.conf.tap0.proxy_arp=1".into(),
            "net.ipv6.conf.all.forwarding=1".into(),
            // Send router advertisements from fe80::1, never a MAC-derived address.
            "net.ipv6.conf.tap0.addr_gen_mode=1".into(),
            "net.ipv6.conf.tap0.disable_ipv6=0".into(),
        ];
        for i in 1..vm.machine.boot.interfaces {
            settings.push(format!("net.ipv6.conf.tap{i}.disable_ipv6=1"));
        }
        let refs: Vec<&str> = settings.iter().map(String::as_str).collect();
        sysctl(Some(&ns), &refs)?;
        net_batch("ip", &ns, &up)?;
        net_batch("tc", &ns, &filters)?;
        advertise(vm, lease)?;
    } else {
        let mut settings: Vec<String> = vec!["net.ipv6.conf.default.disable_ipv6=1".into()];
        for i in 0..vm.machine.boot.interfaces {
            settings.push(format!("net.ipv6.conf.tap{i}.disable_ipv6=1"));
        }
        let refs: Vec<&str> = settings.iter().map(String::as_str).collect();
        sysctl(Some(&ns), &refs)?;
        if !up.is_empty() {
            net_batch("ip", &ns, &up)?;
            net_batch("tc", &ns, &filters)?;
        }
    }
    Ok(())
}

pub fn tap(vm: &Vm) -> Result<()> {
    create_taps(vm)?;
    finish_tap(vm)
}

pub fn reciprocal(vm: &Vm, i: &str, link: &Link, other: &Vm) -> bool {
    // Shutdown hooks can still need their peer until the guest powers off.
    other.state.controllable()
        && other.id == link.vm
        && other
            .machine
            .targets
            .links
            .get(&link.key())
            .is_some_and(|back| back.vm == vm.id && back.key() == i)
}

#[derive(Default)]
struct Devices {
    peers: BTreeMap<String, String>,
    uplink: bool,
}

fn inspect_interfaces(ns: &str) -> Result<Devices> {
    let devices: Value =
        serde_json::from_str(&run(Command::new("ip").args(["-n", ns, "-j", "link"]))?)?;
    let mut result = Devices::default();
    for d in devices.as_array().context("ip link")? {
        if let Some(name) = d["ifname"].as_str().filter(|n| n.starts_with("peer")) {
            result.peers.insert(
                name.into(),
                d["ifalias"].as_str().unwrap_or_default().into(),
            );
        }
        if d["ifname"] == "tap0" && d["ifalias"] == "uplink" {
            result.uplink = true;
        }
    }
    Ok(result)
}

fn create_peer(vm: &Vm, local_ns: &str, slot: &str, link: &Link) -> Result<()> {
    let peer_ns = format!("pz{}", link.vm);
    let peer_slot = link.key();
    let local_name = format!("peer{slot}");
    let peer_name = format!("peer{peer_slot}");
    let alias = format!("{}:{peer_slot}", link.vm);
    // A live update can release the network lock for guest DHCP before
    // committing. Never override a staged uplink or mix the two modes.
    let remote = inspect_interfaces(&peer_ns)?;
    let base = format!("peer{}", link.interface);
    let conflict = if link.vlan.is_some() {
        remote.peers.contains_key(&base)
    } else {
        let prefix = format!("{base}.");
        remote.peers.keys().any(|name| name.starts_with(&prefix))
    };
    if conflict || (link.interface == 0 && remote.uplink) {
        bail!("peer network change pending");
    }
    if remote.peers.contains_key(&peer_name) {
        ip(&["-n", &peer_ns, "link", "del", &peer_name])?;
    }
    ip(&[
        "-n",
        local_ns,
        "link",
        "add",
        &local_name,
        "type",
        "veth",
        "peer",
        "name",
        &peer_name,
        "netns",
        &peer_ns,
    ])?;
    connect(local_ns, &local_name, slot)?;
    connect(&peer_ns, &peer_name, &peer_slot)?;
    ip(&[
        "-n",
        &peer_ns,
        "link",
        "set",
        &peer_name,
        "alias",
        &format!("{}:{slot}", vm.id),
    ])?;
    ip(&["-n", local_ns, "link", "set", &local_name, "alias", &alias])?;
    Ok(())
}

// Forward at ingress, before host or bridge protocol handlers can consume
// frames. Only a tagged endpoint modifies the frame, by exactly one tag.
fn connect(ns: &str, dev: &str, key: &str) -> Result<()> {
    let (port, vlan) = key
        .split_once('.')
        .map_or((key, None), |(port, vlan)| (port, Some(vlan)));
    let tap = format!("tap{port}");
    let push = vlan
        .map(|vid| format!("vlan push id {vid} action "))
        .unwrap_or_default();
    let mut batch = format!("qdisc add dev {dev} clsact\n");
    writeln!(
        batch,
        "filter add dev {dev} ingress matchall skip_hw action {push}mirred egress redirect dev {tap}"
    )?;
    if let Some(vid) = vlan {
        writeln!(
            batch,
            "filter replace dev {tap} ingress chain 1 pref 1 protocol 802.1Q handle {vid} flower skip_hw vlan_id {vid} action vlan pop action mirred egress redirect dev {dev}"
        )?;
        batch.push_str(&selector(&tap, "goto chain 1"));
    } else {
        batch.push_str(&selector(
            &tap,
            &format!("mirred egress redirect dev {dev}"),
        ));
    }
    net_batch("tc", ns, &batch)?;
    ip(&["-n", ns, "link", "set", dev, "up"])
}

// Replace the whole ingress decision atomically. Chain 1 is only reachable
// in trunk mode, so old VLAN rules cannot intercept tagged frames on a direct
// link. When a veth disappears Linux invalidates its mirred redirects. A new
// link replaces the same handle even if the previous peer went away first.
fn selector(tap: &str, action: &str) -> String {
    format!("filter replace dev {tap} ingress pref 1 handle 1 flower skip_hw action {action}\n")
}

// A single table owns all VM maps and base hooks. Reload replaces only the
// base hook dispatch rules and incoming chain, leaving VM entries intact.
fn incoming_rules(incoming: &str) -> String {
    format!(
        r#"
add table inet pasiv
add map inet pasiv vm_nat {{ type ifname : verdict; }}
add map inet pasiv vm_input {{ type ifname : verdict; }}
add map inet pasiv vm_out {{ type ifname : verdict; }}
add map inet pasiv vm_in {{ type ifname : verdict; }}
add chain inet pasiv pre {{ type nat hook prerouting priority dstnat; policy accept; }}
add chain inet pasiv input {{ type filter hook input priority -100; policy accept; }}
add chain inet pasiv post {{ type nat hook postrouting priority srcnat; policy accept; }}
add chain inet pasiv forward {{ type filter hook forward priority -100; policy accept; }}
add chain inet pasiv incoming
flush chain inet pasiv pre
flush chain inet pasiv input
flush chain inet pasiv post
flush chain inet pasiv forward
flush chain inet pasiv incoming
table inet pasiv {{
 chain pre {{
  iifname vmap @vm_nat
 }}
 chain input {{
  iifname vmap @vm_input
 }}
 chain post {{
  iifname "pz*" oifname != "pz*" masquerade
 }}
 chain forward {{
  meta nfproto ipv4 iifname "pz*" oifname "pz*" drop
  iifname vmap @vm_out
  oifname vmap @vm_in
 }}
 chain incoming {{
{incoming}
 }}
}}
"#
    )
}

// Host-originated packets never traverse the forward hook.
// Return from out_* on VM-to-VM traffic so forward also checks fwd_in_*.
fn host_rules(
    h: &str,
    guest: &str,
    prefix: &str,
    access: Access,
    target: Option<std::net::SocketAddr>,
) -> String {
    let WeirwallRules {
        nat,
        input,
        forward,
    } = weirwall_rules(h, guest, prefix, target);
    let peer_policy = if access == Access::Shared {
        "accept"
    } else {
        "drop"
    };
    let remove = remove_rules(h);
    format!(
        r#"{remove}table inet pasiv {{
 chain in_{h} {{
  icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
  {input}
  ip saddr {guest} ct direction reply ct state established accept
  ip6 saddr {prefix} ct direction reply ct state established accept
  drop
 }}
 chain out_{h} {{
  ip saddr != {guest} drop
  ip6 saddr != {prefix} drop
  oifname "pz*" return
  ct direction reply ct state established accept
  {forward}
  ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop
  ip6 daddr != 2000::/3 drop
  accept
 }}
 chain fwd_in_{h} {{
  iifname "pz*" ct direction reply ct state established accept
  iifname "pz*" {peer_policy}
  ct state established,related accept
  jump incoming
  drop
 }}
}}
{nat}
add element inet pasiv vm_input {{ "{h}" : jump in_{h} }}
add element inet pasiv vm_out {{ "{h}" : jump out_{h} }}
add element inet pasiv vm_in {{ "{h}" : jump fwd_in_{h} }}
"#
    )
}

fn namespace_rules(extra: &str) -> String {
    format!(
        r#"destroy table inet pasiv
table inet pasiv {{
 chain forward {{ type filter hook forward priority filter; policy drop;
 iifname "tap0" oifname "uplink" accept
 iifname "uplink" oifname "tap0" accept
 }}
 {extra}
}}"#
    )
}

// Translate the guest gateway in the router. For host loopback, use a
// link-local hop so only the host end of this veth needs route_localnet.

const PORT: u16 = 1055;

const HOP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 105, 5)), PORT);

pub fn weirwall_url(target: Option<SocketAddr>, lease: Option<Lease>) -> Option<String> {
    Some(format!("http://{}", origin(target?, lease?)))
}

fn origin(target: SocketAddr, lease: Lease) -> SocketAddr {
    let ip = match target {
        SocketAddr::V4(_) => lease.gateway.into(),
        SocketAddr::V6(_) => lease.router6().into(),
    };
    SocketAddr::new(ip, PORT)
}

fn router_rules(target: SocketAddr, lease: Lease) -> String {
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
struct WeirwallRules {
    nat: String,
    input: String,
    forward: String,
}

fn weirwall_rules(h: &str, guest: &str, prefix: &str, target: Option<SocketAddr>) -> WeirwallRules {
    let Some(target) = target else {
        return WeirwallRules::default();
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
        return WeirwallRules {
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
    WeirwallRules {
        nat: String::new(),
        input: format!("{endpoint} accept"),
        forward: format!("{endpoint} accept"),
    }
}

fn remove_rules(h: &str) -> String {
    format!(
        r#"add table inet pasiv
add map inet pasiv vm_nat {{ type ifname : verdict; }}
add map inet pasiv vm_input {{ type ifname : verdict; }}
add map inet pasiv vm_out {{ type ifname : verdict; }}
add map inet pasiv vm_in {{ type ifname : verdict; }}
destroy element inet pasiv vm_nat {{ "{h}" }}
destroy element inet pasiv vm_input {{ "{h}" }}
destroy element inet pasiv vm_out {{ "{h}" }}
destroy element inet pasiv vm_in {{ "{h}" }}
destroy chain inet pasiv nat_{h}
destroy chain inet pasiv in_{h}
destroy chain inet pasiv out_{h}
destroy chain inet pasiv fwd_in_{h}
"#
    )
}

fn apply_firewall(ns: Option<&str>, rules: &str) -> Result<()> {
    #[cfg(feature = "fault-injection")]
    let rules = faults::network_rules(ns.is_none(), rules)?;
    let mut cmd = network_command(ns, "nft");
    run_batch(cmd.args(["-f", "-"]), "nft", rules.as_bytes()).context("applying network policy")
}

fn host_ip_batch(batch: &str) -> Result<()> {
    let mut cmd = Command::new("ip");
    run_batch(cmd.args(["-batch", "-"]), "ip", batch.as_bytes())
        .context("configuring host VM network")
}

// Batch mode stops at the first error. Only generated device names and
// validated numeric IDs enter the batch.
fn net_batch(program: &str, ns: &str, batch: &str) -> Result<()> {
    let mut cmd = Command::new(program);
    run_batch(
        cmd.args(["-n", ns, "-batch", "-"]),
        program,
        batch.as_bytes(),
    )
    .context("configuring VM network")
}

fn run_batch(command: &mut Command, program: &str, input: &[u8]) -> Result<()> {
    use rustix::fs::{MemfdFlags, memfd_create};
    use std::io::{Seek, Write};

    // Supply a complete input file so a child filling stderr cannot block
    // the parent halfway through writing a batch.
    let mut batch = File::from(memfd_create("pasiv-network", MemfdFlags::CLOEXEC)?);
    batch.write_all(input)?;
    batch.rewind()?;
    let output = command
        .stdin(batch)
        .stdout(Stdio::null())
        .output()
        .with_context(|| format!("running {program} batch"))?;
    check_output(program, &output)
}

fn network_command(ns: Option<&str>, program: &str) -> Command {
    if let Some(ns) = ns {
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", ns, program]);
        cmd
    } else {
        Command::new(program)
    }
}

fn ip(args: &[&str]) -> Result<()> {
    // These arguments are broker-generated interface names, addresses and
    // fixed operations. Never log subprocess output or policy contents.
    run(Command::new("ip").args(args))
        .inspect_err(|e| eprintln!("pasivd: ip {}: {}", args.join(" "), diagnostic(e)))
        .with_context(|| format!("ip {}", args.join(" ")))?;
    Ok(())
}

fn sysctl(ns: Option<&str>, settings: &[&str]) -> Result<()> {
    let mut cmd = network_command(ns, "sysctl");
    run(cmd.arg("-qw").args(settings))?;
    Ok(())
}

// Serialize topology changes across supervisors, including the catalog
// commit that makes a new endpoint visible to its peer.
pub fn lock() -> Result<File> {
    lock_file("network.lock")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Machine, State};

    #[test]
    fn incoming_rules_define_shared_vmaps_and_base_chains() {
        let rules = incoming_rules("tcp dport 443 accept");
        for expected in [
            "add table inet pasiv",
            "add map inet pasiv vm_input { type ifname : verdict; }",
            "add map inet pasiv vm_out { type ifname : verdict; }",
            "add map inet pasiv vm_in { type ifname : verdict; }",
            "iifname vmap @vm_input",
            r#"meta nfproto ipv4 iifname "pz*" oifname "pz*" drop"#,
            "iifname vmap @vm_out",
            "oifname vmap @vm_in",
            "iifname \"pz*\" oifname != \"pz*\" masquerade",
            "tcp dport 443 accept",
        ] {
            assert!(rules.contains(expected), "missing {expected} in:\n{rules}");
        }
    }

    #[test]
    fn remove_rules_destroy_elements_and_chains() {
        let rules = remove_rules("pzabcdef012345");
        for expected in [
            "destroy element inet pasiv vm_input { \"pzabcdef012345\" }",
            "destroy element inet pasiv vm_out { \"pzabcdef012345\" }",
            "destroy element inet pasiv vm_in { \"pzabcdef012345\" }",
            "destroy chain inet pasiv in_pzabcdef012345",
            "destroy chain inet pasiv out_pzabcdef012345",
            "destroy chain inet pasiv fwd_in_pzabcdef012345",
        ] {
            assert!(rules.contains(expected), "missing {expected} in:\n{rules}");
        }
        assert!(!rules.contains("destroy table inet pz"));
    }

    #[test]
    fn reciprocal_links_require_both_interfaces_and_ids() -> Result<()> {
        let mut a = Vm::new("a", Machine::default())?;
        let mut b = Vm::new("b", Machine::default())?;
        a.state = State::Running;
        b.state = State::Paused;
        let link = Link {
            vm: b.id.clone(),
            interface: 1,
            vlan: Some(47),
        };
        assert!(!reciprocal(&a, "0.12", &link, &b));
        b.machine.targets.links.insert(
            "1.47".into(),
            Link {
                vm: a.id.clone(),
                interface: 0,
                vlan: Some(12),
            },
        );
        assert!(reciprocal(&a, "0.12", &link, &b));
        assert!(!reciprocal(&a, "0.13", &link, &b));
        b.state = State::Stopping;
        assert!(reciprocal(&a, "0.12", &link, &b));
        b.state = State::Stopped;
        assert!(!reciprocal(&a, "0.12", &link, &b));
        Ok(())
    }

    #[test]
    fn outbound_accepts_only_peer_replies() {
        let rules = host_rules("pz1", "10.0.0.1", "fd00::/64", Access::Outbound, None);
        assert!(rules.contains(
            r#"iifname "pz*" ct direction reply ct state established accept
  iifname "pz*" drop"#
        ));
        assert!(rules.contains("ip saddr != 10.0.0.1 drop"));
        assert!(rules.contains("ip6 saddr != fd00::/64 drop"));
    }

    #[test]
    fn host_rules_return_for_vm_to_vm_and_populate_vmaps() {
        let rules = host_rules(
            "pzabcdef012345",
            "10.192.0.2",
            "fd84:7061:7370::/64",
            Access::Shared,
            None,
        );
        assert!(rules.contains("oifname \"pz*\" return"));
        assert!(!rules.contains("oifname \"pz*\" accept"));
        assert!(rules.contains("iifname \"pz*\" accept"));
        assert!(rules.contains(
            "add element inet pasiv vm_input { \"pzabcdef012345\" : jump in_pzabcdef012345 }"
        ));
        assert!(rules.contains(
            "add element inet pasiv vm_out { \"pzabcdef012345\" : jump out_pzabcdef012345 }"
        ));
        assert!(rules.contains(
            "add element inet pasiv vm_in { \"pzabcdef012345\" : jump fwd_in_pzabcdef012345 }"
        ));
    }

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

    #[test]
    fn only_advertise_configured_uplinks() {
        let pool = Pool::parse(["--weirwall-address", "127.0.0.1:8080"].map(String::from)).unwrap();
        let lease = pool.allocate("0", &BTreeSet::new()).unwrap();
        let supervisor = Pool::parse(pool.args()).unwrap();
        assert_eq!(supervisor.weirwall, Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(
            weirwall_url(supervisor.weirwall, Some(lease)).unwrap(),
            "http://10.192.0.1:1055"
        );
        assert_eq!(
            weirwall_url(Some("[fd95::12]:8080".parse().unwrap()), Some(lease)).unwrap(),
            "http://[fd84:7061:7370::1]:1055"
        );
        assert_eq!(weirwall_url(supervisor.weirwall, None), None);
        assert_eq!(
            weirwall_url(Pool::parse([]).unwrap().weirwall, Some(lease)),
            None
        );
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
            include_str!("../../tests/weirwall.sh"),
        ])
        .env("BASE", incoming_rules(""))
        .env("REMOVE", remove_rules("pztest"))
        .env("DISABLED", namespace_rules(""))
        .env(
            "HOST_OFF",
            host_rules(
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
                host_rules(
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
