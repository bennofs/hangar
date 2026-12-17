# Installation and host requirements

Add Pasiv as a flake input (for example, `inputs.pasiv.url = "path:/path/to/pasiv";`). In your flake outputs, include the following module in the NixOS configuration with the `pasiv` input in scope.

The service uses a private directory on a reflink-capable filesystem such as Btrfs or XFS. The host needs KVM, cgroup v2, nftables, systemd with private PID namespaces, IPv4 and IPv6 forwarding and an upstream route for each address family. Reserve `10.192.0.0/10` and `fd84:7061:7370::/44` for guests. Keep IPv6 enabled on the virtual Ethernet links, even on IPv4-only upstream networks. Both IPv4 and IPv6 routes use IPv6 link-local next hops. Each VM gets its own IPv4 address and private IPv6 /64. Isolated guest links reuse the gateways `10.192.0.1` and `fe80::1`. The host masquerades outbound traffic, so this does not require public prefix delegation.

```nix
{
  imports = [ pasiv.nixosModules.default ];
  services.pasiv = {
    enable = true;
    localUid = 1000;
    # Optional. Use a dedicated audience and an issuer with RS256 signing keys.
    oidc = {
      issuer = "https://login.example.org";
      audience = "pasiv";
      clientId = "pasiv-cli"; # Public OAuth device client. Defaults to audience.
      jwks = "https://login.example.org/keys";
    };
  };
}
```

TCP is disabled by default. To add loopback listeners, set
`services.pasiv.listen = [ "127.0.0.1:7400" "[::1]:7400" ];`.
The module creates `pasiv.socket` with one systemd `ListenStream=` per address.
Keep the default `Accept=no`. The broker starts at boot for VM recovery and
accepts the inherited TCP listeners alongside its own Unix sockets. Outside
systemd, use `pasivd --listen 127.0.0.1:7400` and repeat the flag for more addresses.

The broker serves plain HTTP/1.1. TCP uses bearer authentication even on
loopback. Only the local Unix socket grants local human access.

Each login method defaults to disabled. The module enables host overcommit, forwarding, zswap and multi-gen LRU (MGLRU) and provisions an 8 GiB swap file. Set `swapMiB = 0` for existing swap. Custom host kernels need `CONFIG_LRU_GEN=y`. Check that the host firewall permits forwarding and that upstream IPv6 routes survive enabling forwarding. Host scheduling and automatic memory resizing stay external.

Enable `nix-command` and `flakes` and run `nix build` from the checkout. [flake.lock](../flake.lock) pins nixpkgs and Crane. Cargo.lock pins crates. The build uses the Nix kernel, selected modules, static BusyBox and a static Rust PID 1. Nix can substitute matching derivations from configured caches. Use `--option substitute false` for local source builds. The module targets x86-64 and AArch64 Linux.

## Incoming connections to VMs

The host can connect to guest IPv4 and IPv6 addresses in both direct and
Relai mode. Guests can reply but cannot initiate connections to the host.

By default Pasiv drops new connections forwarded to guests. To allow HTTPS
from a VPN to directly networked guests, add this to the NixOS deployment.

```nix
services.pasiv.incomingRules = ''
  iifname "wg0" ip saddr 10.20.0.0/16 tcp dport 443 accept
'';
```

Each VM's forwarding chain jumps to the shared `incoming` chain in the
host's `inet pasiv` table. Only packets forwarded toward a VM reach it,
after established and related traffic is accepted. Unmatched packets drop.
Replies to allowed connections can reach private clients. Guests still
cannot initiate connections to private networks, the host or other VMs.

The client needs a route to the guest or separate destination NAT, and the
host firewall must also permit forwarding. These rules do not publish host
ports, change broker listeners or provide a path through Relai. Use direct
networking (`--online` without a scope Relai policy) for routed access.

`nixos-rebuild switch` reloads the chain when `incomingRules` changes,
including when you remove the option. New connections to running and future
VMs use the updated rules. Established connections continue. A rules-only
change requires no broker or VM restart. Inspect the active rules with
`sudo nft list chain inet pasiv incoming`.

Outside NixOS, set `PASIV_INCOMING_RULES_FILE` to an absolute path containing
the chain body. Use the same environment for broker startup and for
`pasivd reload-firewall` after edits. An empty file clears the rules.
Only administrators should control this file. Pasiv submits its contents
verbatim to privileged `nft`. Unreadable files or invalid rules fail startup
or reload. A failed reload leaves the previous chain intact.

## HTTPS

Terminate TLS at a reverse proxy and keep the HTTP listener on loopback.
Forward the original path, the Authorization and X-Pasiv-Scope headers, and
WebSocket upgrades. Never proxy the local human socket. A proxy on the same
host can also use the token-only Unix socket at `/run/pasiv/api`.

For example, put this location in an nginx HTTPS server with a certificate for
`vm.example.org`. Adjust the idle timeout for long-running sessions.

```nginx
location /v1/ {
    proxy_pass http://127.0.0.1:7400;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 1h;
    proxy_buffering off;
    client_max_body_size 4m;
}
```

Set [the CLI host](usage.md#authentication) to `https://vm.example.org`.
The CLI uses HTTPS for [REST requests](api.md) and WSS for interactive
sessions. Deploy matching CLI and broker versions together. The former
newline-delimited request protocol is no longer accepted on either socket.
