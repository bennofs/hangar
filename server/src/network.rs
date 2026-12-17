//! A separate network namespace gives every VMM the same restore-safe tap name.
//! The host firewall is installed before the uplink is brought up.
use super::*;
pub mod advertisements;
pub mod relai;
use std::process::Stdio;
fn ip(args: &[&str]) -> Result<()> {
    // These arguments are broker-generated interface names, addresses and
    // fixed operations. Never log subprocess output or policy contents.
    run(Command::new("ip").args(args))
        .inspect_err(|e| eprintln!("pasivd: ip {}: {}", args.join(" "), diagnostic(e)))
        .with_context(|| format!("ip {}", args.join(" ")))?;
    Ok(())
}
// The namespace route points to tap0 for direct routing or to the private
// injection TUN for Relai. Neither path crosses the scope's egress policy.
pub fn tunnel(v: &Vm, scope_relai: bool, port: u16, udp: bool) -> Result<socket2::Socket> {
    use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
    use socket2::{Domain, Socket, Type};
    use std::os::fd::AsFd;
    let kind = if udp { Type::DGRAM } else { Type::STREAM };
    let ns = File::open(Path::new("/run/netns").join(v.iface()))?;
    let device = if v.machine.network.direct(scope_relai) {
        "tap0"
    } else {
        "inject0"
    };
    let socket = thread::Builder::new()
        .spawn(move || -> Result<Socket> {
            move_into_link_name_space(ns.as_fd(), Some(LinkNameSpaceType::Network))?;
            let socket = Socket::new(Domain::IPV4, kind, None)?;
            socket.bind_device(Some(device.as_bytes()))?;
            Ok(socket)
        })?
        .join()
        .unwrap()?;
    let address = std::net::SocketAddrV4::new(addresses(v)[0].parse()?, port);
    socket.connect_timeout(&address.into(), Duration::from_secs(5))?;
    Ok(socket)
}

pub fn addresses(v: &Vm) -> [String; 4] {
    slot_addresses(v.slot)
}
// A /44 of private space reserves 20 bits for the catalog slot.
fn subnet(slot: u32) -> u128 {
    0xfd847061737000000000000000000000 | (u128::from(slot) << 64)
}
pub fn prefix(slot: u32) -> String {
    format!("{}/64", std::net::Ipv6Addr::from(subnet(slot)))
}
fn slot_addresses(slot: u32) -> [String; 4] {
    // Only the guest addresses cross the namespace boundary.
    [
        std::net::Ipv4Addr::from(0x0ac00002 + slot * 4).to_string(),
        "10.192.0.1".into(),
        std::net::Ipv6Addr::from(subnet(slot) + 2).to_string(),
        "fe80::1".into(),
    ]
}
pub fn remove(v: &Vm) -> Result<()> {
    let h = v.iface();
    // sysfs can be mounted for a different network namespace than the
    // broker's. Query the namespace where ip created the veth instead.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    match rustix::net::netdevice::name_to_index(&socket, h.as_str()) {
        Ok(_) => {
            ip(&["link", "del", &h])?;
            checkpoint!("network.unlinked");
        }
        Err(rustix::io::Errno::NODEV) => (),
        Err(e) => return Err(e).context("looking up VM network interface"),
    }
    if Path::new("/run/netns").join(&h).try_exists()? {
        ip(&["netns", "del", &h])?;
        checkpoint!("network.namespace.removed");
    }
    // destroy is idempotent when the table has already gone away.
    apply(None, &remove_rules(&h)).with_context(|| format!("removing VM firewall for {h}"))?;
    checkpoint!("network.removed");
    Ok(())
}
pub fn prepare(v: &Vm) -> Result<()> {
    let h = v.iface();
    let [guest, ..] = addresses(v);
    let prefix = prefix(v.slot);
    ip(&["netns", "add", &h])?;
    checkpoint!("network.namespace");
    ip(&[
        "link", "add", &h, "type", "veth", "peer", "name", "uplink", "netns", &h,
    ])?;
    checkpoint!("network.veth");
    // Link-local next hops work for both families (RFC 5549). The host
    // routes the same guest addresses regardless of which side owns them.
    ip(&["-6", "addr", "add", "fe80::1/64", "dev", &h, "nodad"])?;
    install_firewall(v)?;
    checkpoint!("network.firewall");
    ip(&["link", "set", &h, "up"])?;
    setup(&h)?;
    ip(&[
        "-4",
        "route",
        "add",
        &format!("{guest}/32"),
        "via",
        "inet6",
        "fe80::2",
        "dev",
        &h,
    ])?;
    ip(&["-6", "route", "add", &prefix, "via", "fe80::2", "dev", &h])
}

pub fn reload_firewall() -> Result<()> {
    let incoming = match env::var_os("PASIV_INCOMING_RULES_FILE") {
        Some(path) => fs::read_to_string(path).context("reading incoming firewall rules")?,
        None => String::new(),
    };
    apply(None, &incoming_rules(&incoming))
}

// A jump can only target a chain in the same table. Replace its contents
// in one transaction, leaving all VM forwarding chains attached.
fn incoming_rules(incoming: &str) -> String {
    format!(
        r#"
add table inet pasiv
add chain inet pasiv incoming
flush chain inet pasiv incoming
table inet pasiv {{
 chain incoming {{
{incoming}
 }}
}}
"#
    )
}

fn remove_rules(h: &str) -> String {
    format!("destroy table inet {h}\nadd table inet pasiv\ndestroy chain inet pasiv {h}\n")
}

pub fn install_firewall(v: &Vm) -> Result<()> {
    apply(
        None,
        &host_rules(&v.iface(), &addresses(v)[0], &prefix(v.slot)),
    )
}

// Only direct mode participates in the administrator's forwarding policy.
// Host-originated packets never traverse this hook.
fn relai_guard(h: &str) -> String {
    format!(r#"oifname "{h}" ct direction original drop"#)
}

fn host_rules(h: &str, guest: &str, prefix: &str) -> String {
    let remove = remove_rules(h);
    let guard = relai_guard(h);
    format!(
        r#"
{remove}table inet {h} {{
 chain input {{
 type filter hook input priority -100; policy accept;
 iifname "{h}" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
 iifname "{h}" ip saddr {guest} ct direction reply ct state established accept
 iifname "{h}" ip6 saddr {prefix} ct direction reply ct state established accept
 iifname "{h}" drop
 }}
 chain relai {{
 type filter hook forward priority -101; policy accept;
 {guard}
 }}
 chain post {{
 type nat hook postrouting priority srcnat; policy accept;
 iifname "{h}" masquerade
 }}
 }}
 table inet pasiv {{
 chain {h} {{
 type filter hook forward priority -100; policy accept;
 iifname "{h}" ip saddr != {guest} drop
 iifname "{h}" ip6 saddr != {prefix} drop
 iifname "{h}" oifname "pv*" drop
 iifname "{h}" ct direction reply ct state established accept
 iifname "{h}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} drop
 iifname "{h}" ip6 daddr != 2000::/3 drop
 oifname "{h}" ct state established,related accept
 oifname "{h}" jump incoming
 oifname "{h}" drop
 }}
 }}
 "#
    )
}

fn setup(ns: &str) -> Result<()> {
    let local = |args: &[&str]| ip(&[&["-n", ns][..], args].concat());
    local(&["link", "set", "lo", "up"])?;
    local(&["link", "set", "uplink", "up"])?;
    local(&["-6", "addr", "add", "fe80::2/64", "dev", "uplink", "nodad"])?;
    local(&[
        "-6", "route", "add", "default", "via", "fe80::1", "dev", "uplink",
    ])?;
    local(&[
        "link",
        "add",
        "br0",
        "type",
        "bridge",
        "mcast_snooping",
        "0",
    ])?;
    local(&["link", "set", "br0", "up"])?;
    ip(&[
        "netns",
        "exec",
        ns,
        "sysctl",
        "-qw",
        // Let systemd dynamic users implement ICMP grants with ping sockets.
        "net.ipv4.ping_group_range=61184 65519",
        "net.ipv6.conf.br0.disable_ipv6=1",
        // Keep kernel solicitations on the proxy TAP from replacing Relai’s learned guest MAC.
        "net.ipv6.conf.default.disable_ipv6=1",
        "net.ipv6.conf.uplink.accept_ra=0",
    ])?;
    // Relai owns the guest addresses on uplink. Look up new inbound flows
    // before local delivery, leaving replies to Relai's sockets local.
    // Table 50 is empty whenever the injection TUN is absent.
    for family in ["-4", "-6"] {
        local(&[family, "rule", "add", "pref", "100", "lookup", "local"])?;
        local(&[
            family, "rule", "add", "pref", "50", "iif", "uplink", "fwmark", "1", "lookup", "50",
        ])?;
        local(&[family, "rule", "del", "pref", "0", "lookup", "local"])?;
    }
    // Forward DNS from a retained Relai DHCP lease after switching online.
    apply(
        Some(ns),
        r#"
        table inet pasiv {
            chain inbound {
                type filter hook prerouting priority mangle;
                iifname "uplink" ct direction original meta mark set 1
            }
            chain forward {
                type filter hook forward priority filter;
                iifname "uplink" oifname "uplink" drop
                iifname "inject0" ct direction reply ct state established accept
                iifname "inject0" drop
            }
            chain dns {
                type nat hook prerouting priority dstnat; policy accept;
                iifname "tap0" fib daddr type local meta l4proto { tcp, udp } th dport 53 ip daddr 10.192.0.0/10 dnat ip to 1.1.1.1
                iifname "tap0" fib daddr type local meta l4proto { tcp, udp } th dport 53 ip6 daddr fd84:7061:7370::/44 dnat ip6 to 2606:4700:4700::1111
            }
        }
    "#,
    )
}

fn apply(ns: Option<&str>, rules: &str) -> Result<()> {
    let mut cmd = if let Some(ns) = ns {
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", ns, "nft"]);
        cmd
    } else {
        Command::new("nft")
    };
    let mut child = cmd
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting nft")?;
    let write = child.stdin.take().unwrap().write_all(rules.as_bytes());
    check_output("nft", &child.wait_with_output()?).context("applying network policy")?;
    write.context("writing nft rules")
}
pub fn tap(v: &Vm, scope_relai: bool) -> Result<Link> {
    ip(&[
        "-n",
        &v.iface(),
        "tuntap",
        "add",
        "dev",
        "tap0",
        "mode",
        "tap",
        "user",
        &v.live.uid.to_string(),
    ])?;
    let link = Link::from(v);
    link.configure(v, scope_relai)?;
    Ok(link)
}

fn advertise(v: &Vm) -> Result<()> {
    let mut cmd = Command::new("systemd-run");
    cmd.args([
        "--collect",
        "--service-type=notify",
        &format!("--unit=pasiv-dhcp-{}", v.id),
        &format!("--property=BindsTo={}", v.unit()),
        &format!("--property=After={}", v.unit()),
        &format!("--property=NetworkNamespacePath=/run/netns/{}", v.iface()),
        "--property=DynamicUser=yes",
        "--property=PrivateDevices=yes",
        "--property=NoNewPrivileges=yes",
        "--property=ProtectHome=yes",
        "--property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW",
        "--property=AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW",
        "--property=Restart=on-failure",
    ])
    .arg(env::current_exe()?)
    .arg("router")
    .arg(v.slot.to_string());
    start_unit(
        &mut cmd,
        &format!("pasiv-dhcp-{}.service", v.id),
        "starting DHCP router",
    )?;
    Ok(())
}

// The broker holds the store lock. Publish both files together so a failed
// first start can be retried without replacing an established CA.
pub fn prepare_ca() -> Result<String> {
    let dir = root().join("ca");
    if !dir.try_exists()? {
        let stage = root().join("ca.new");
        fs::create_dir_all(&stage)?;
        run(Command::new("openssl").current_dir(&stage).args([
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-days",
            "3650",
            "-subj",
            "/CN=Pasiv Relai CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
        ]))?;
        for file in ["ca.key", "ca.crt"] {
            File::open(stage.join(file))?.sync_all()?;
        }
        File::open(&stage)?.sync_all()?;
        fs::rename(stage, &dir)?;
        File::open(root())?.sync_all()?;
    }
    fs::write(
        dir.join("check.toml"),
        "policies = [\"/dev/stdin\"]\nca_cert = \"ca.crt\"\nca_key = \"ca.key\"\n",
    )?;
    fs::write(
        dir.join("settings.toml"),
        format!("settings = \"/dev/stdin\"\n{OUTPUTS}"),
    )?;
    validate("").context("checking Relai CA")?;
    // Export only the certificate, even if the PEM file contains other data.
    let cert = run(Command::new("openssl")
        .current_dir(dir)
        .args(["x509", "-in", "ca.crt", "-outform", "PEM"]))?;
    Ok(format!("{cert}\n"))
}

// Both validation and startup use the same broker-owned defaults.
const OUTPUTS: &str = r#"[log]
directory = "relai-logs"
budget = 8388608
[pcap]
directory = "relai-pcap"
"#;

pub fn validate(policy: &str) -> Result<()> {
    check("check.toml", policy).map(|_| ())
}

pub fn settings(text: &str) -> Result<Value> {
    let effective = check("settings.toml", text)?;
    Ok(json!({"settings":text, "effective":effective}))
}

fn check(file: &str, text: &str) -> Result<Value> {
    let mut child = Command::new(env::var("PASIV_RELAI")?)
        .arg("check")
        .current_dir(root().join("ca"))
        .args([file, "--settings"])
        .stdout(Stdio::piped())
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting Relai configuration check")?;
    let write = child.stdin.take().unwrap().write_all(text.as_bytes());
    let result = child.wait_with_output()?;
    check_output("relai check", &result).context("invalid Relai configuration")?;
    write.context("writing Relai configuration")?;
    Ok(serde_json::from_slice(&result.stdout)?)
}

pub fn audit(v: &Vm, kind: u8, follow: bool) -> Result<UnixStream> {
    ensure!(v.live.running, "VM stopped");
    let mut stream = UnixStream::connect(format!("/run/pasiv-relai-{}/audit.sock", v.iface()))
        .context("Relai is not running")?;
    stream.write_all(&[kind, u8::from(follow)])?;
    Ok(stream)
}

fn active(unit: &str) -> Result<bool> {
    let output = Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .output()
        .context("checking systemd unit state")?;
    // systemctl reports inactive and unknown units with codes 3 and 4.
    if matches!(output.status.code(), Some(3 | 4)) {
        return Ok(false);
    }
    check_output("systemctl is-active", &output).with_context(|| format!("checking {unit}"))?;
    Ok(true)
}

fn replace(dir: &Path, name: &str, contents: &str) -> Result<()> {
    let file = dir.join(name);
    if fs::read_to_string(&file).as_deref().ok() == Some(contents) {
        return Ok(());
    }
    let tmp = dir.join("next");
    fs::write(&tmp, contents)?;
    fs::rename(tmp, file)?;
    Ok(())
}

fn scope_dir(scope: &str) -> PathBuf {
    root().join("scopes").join(hash(scope))
}

pub fn publish_scope(scope: &str, policy: &str) -> Result<()> {
    let dir = scope_dir(scope);
    fs::create_dir_all(&dir)?;
    replace(&dir, "policy.toml", policy)
}

// A start can change both policy and firmware before the catalog commits.
// Identity, scope and slot are stable for the lifetime of the TAP.
pub struct Link {
    network: Network,
    firmware: bool,
}
impl From<&Vm> for Link {
    fn from(v: &Vm) -> Self {
        Self {
            network: v.machine.network.clone(),
            firmware: v.machine.boot.mode.firmware(),
        }
    }
}
impl Link {
    pub fn configure(&self, v: &Vm, scope_relai: bool) -> Result<()> {
        let ns = v.iface();
        let unit = format!("pasiv-relai-{ns}.service");
        let dhcp = format!("pasiv-dhcp-{}.service", v.id);
        let [guest, gateway, guest6, gateway6] = addresses(v);
        let local = |args: &[&str]| ip(&[&["-n", &ns][..], args].concat());
        // Linux removes the IPv4 default when the last IPv4 address leaves
        // uplink. Install it after assigning or releasing the guest address.
        let default_v4 = || {
            local(&[
                "-4", "route", "replace", "default", "via", "inet6", "fe80::1", "dev", "uplink",
            ])
        };
        let dir = v.dir().join(&ns);
        let running = active(&unit)?;
        if !self.network.direct(scope_relai) {
            fs::create_dir_all(&dir)?;
            let mut policies = Vec::new();
            // Relai lists the outermost layer first and evaluates from inside out.
            if scope_relai {
                policies.push("../scope/policy.toml");
            }
            if !self.network.online {
                replace(&dir, "vm.toml", &self.network.relai_config)?;
                policies.push("vm.toml");
            }
            replace(&dir, "settings.toml", &self.network.relai_settings)?;
            let prefix = prefix(v.slot);
            let config = format!(
                "ca_cert = \"/run/credentials/{unit}/ca.crt\"\nca_key = \"/run/credentials/{unit}/ca.key\"\npolicies = {policies:?}\nipv4 = \"{guest}\"\nipv4_prefix_len = {IPV4_PREFIX_LEN}\ngateway = \"{gateway}\"\nipv6 = \"{prefix}\"\ninbound = [1]\naudit_socket = \"audit.sock\"\nsettings = \"settings.toml\"\n{OUTPUTS}"
            );
            replace(&dir, "network.toml", &config)?;
            if running {
                // Relai polls the integration, settings and policy files.
                return Ok(());
            }
            apply(
                None,
                &format!(
                    "flush chain inet {ns} relai\nadd rule inet {ns} relai {}\n",
                    relai_guard(&ns)
                ),
            )?;
            // Recovery and mode changes can reuse a worker name without a VM
            // reboot. Also cancel any outstanding automatic restart.
            if self.firmware {
                runtime::release_transient_units(&[unit.clone(), dhcp])?;
            } else {
                runtime::release_transient_units(std::slice::from_ref(&unit))?;
            }
            ip(&[
                "netns",
                "exec",
                &ns,
                "sysctl",
                "-qw",
                "net.ipv4.ip_forward=0",
                "net.ipv6.conf.all.forwarding=0",
                "net.ipv6.conf.tap0.disable_ipv6=1",
            ])?;
            local(&["addr", "flush", "dev", "tap0"])?;
            local(&[
                "link",
                "set",
                "tap0",
                "address",
                "02:00:00:00:00:04",
                "master",
                "br0",
                "up",
            ])?;
            ip(&[
                "netns",
                "exec",
                &ns,
                "sysctl",
                "-qw",
                "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.forwarding=1",
            ])?;
            // Relai terminates guest flows and opens new sockets on the uplink.
            // Use the VM's addresses directly so the host sees the original IPs.
            local(&["addr", "replace", &format!("{guest}/32"), "dev", "uplink"])?;
            local(&[
                "-6",
                "addr",
                "replace",
                &format!("{guest6}/128"),
                "dev",
                "uplink",
                "nodad",
            ])?;
            default_v4()?;
            // Mount the directory even in VM-only mode. Relai can then follow
            // atomic replacements and later enable the layer without restarting.
            let scope = scope_dir(&v.scope);
            fs::create_dir_all(&scope)?;
            // Bind only the audit stores writable. Policy and credentials stay
            // read-only, and systemd still removes the socket on shutdown.
            let logs = v.dir().join("relai-logs");
            let captures = v.dir().join("relai-pcap");
            for path in [&logs, &captures] {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)?;
            }
            fs::write(dir.join("resolv.conf"), "nameserver 1.1.1.1\n")?;
            start_unit(Command::new("systemd-run").args([
            "--collect",
            "--service-type=notify",
            &format!("--unit={unit}"),
            &format!("--property=BindsTo={}", v.unit()),
            &format!("--property=After={}", v.unit()),
            &format!("--property=NetworkNamespacePath=/run/netns/{ns}"),
            &format!(
                "--property=BindReadOnlyPaths={0}:/run/pasiv-relai-{ns}/policy {0}/resolv.conf:/etc/resolv.conf {1}:/run/pasiv-relai-{ns}/scope",
                dir.display(),
                scope.display()
            ),
            &format!("--property=LoadCredential=ca.crt:{}/ca/ca.crt", root().display()),
            &format!("--property=LoadCredential=ca.key:{}/ca/ca.key", root().display()),
            &format!("--setenv=SSL_CERT_FILE={}", env::var("PASIV_RELAI_ROOTS")?),
            &format!(
                "--property=BindPaths={0}:/run/pasiv-relai-{ns}/relai-logs {1}:/run/pasiv-relai-{ns}/relai-pcap",
                logs.display(),
                captures.display()
            ),
            &format!("--property=RuntimeDirectory=pasiv-relai-{ns}"),
            "--property=RuntimeDirectoryMode=0700",
            &format!("--property=WorkingDirectory=/run/pasiv-relai-{ns}"),
            "--property=DynamicUser=yes",
            "--property=NoNewPrivileges=yes",
            "--property=ProtectHome=yes",
            "--property=Restart=on-failure",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN",
            "--property=AmbientCapabilities=CAP_NET_ADMIN CAP_CHOWN",
            "--property=TimeoutStartSec=10",
            env::current_exe()?.to_str().context("invalid pasivd path")?,
            "relai",
            &v.slot.to_string(),
            &env::var("PASIV_IP")?,
            &env::var("PASIV_RELAI")?,
        ]), &unit, "starting Relai")?;
        } else {
            runtime::release_transient_units(&[unit])?;
            // Hand the addresses back to the guest before enabling forwarding.
            local(&["addr", "flush", "dev", "uplink", "scope", "global"])?;
            default_v4()?;
            local(&["link", "set", "tap0", "nomaster"])?;
            local(&["link", "set", "tap0", "address", "02:02:02:02:02:03", "up"])?;
            ip(&[
                "netns",
                "exec",
                &ns,
                "sysctl",
                "-qw",
                "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.forwarding=1",
                // Send router advertisements from fe80::1, never a MAC-derived address.
                "net.ipv6.conf.tap0.addr_gen_mode=1",
                "net.ipv6.conf.tap0.disable_ipv6=0",
            ])?;
            local(&[
                "addr",
                "replace",
                &gateway,
                "peer",
                &format!("{guest}/32"),
                "dev",
                "tap0",
            ])?;
            // Keep Relai's advertised DNS address reachable for retained RDNSS leases.
            let dns6 = std::net::Ipv6Addr::from(subnet(v.slot) + 1);
            local(&[
                "-6",
                "addr",
                "replace",
                &format!("{dns6}/64"),
                "dev",
                "tap0",
                "nodad",
            ])?;
            local(&[
                "-6",
                "addr",
                "replace",
                &format!("{gateway6}/64"),
                "dev",
                "tap0",
                "nodad",
            ])?;
            apply(None, &format!("flush chain inet {ns} relai\n"))?;
            if self.firmware && !active(&dhcp)? {
                runtime::release_transient_units(&[dhcp])?;
                advertise(v)?;
            }
        }
        Ok(())
    }
}

#[test]
#[ignore = "requires unshare, nft, ip and ping with network namespace support"]
fn incoming_firewall() {
    let status = Command::new("bash")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/incoming.sh"))
        .env("DEFAULT_RULES", incoming_rules(""))
        .env(
            "VM_RULES",
            host_rules("pvtest", "10.192.0.2", "fd84:7061:7370::/64"),
        )
        .env("REMOVE_RULES", remove_rules("pvtest"))
        .env(
            "CUSTOM_RULES",
            incoming_rules(r#"iifname "vpn" ip saddr 10.1.0.2 icmp type echo-request accept"#),
        )
        .status()
        .unwrap();
    assert!(status.success());
}
