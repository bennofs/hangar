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
