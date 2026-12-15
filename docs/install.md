# Installation and host requirements

Import [module.nix](../module.nix) in a NixOS configuration. The service uses a private directory on a reflink-capable filesystem such as Btrfs or XFS. The host needs KVM, cgroup v2, nftables, systemd with private PID namespaces, IPv4 and IPv6 forwarding and an upstream route for each address family. Reserve `10.192.0.0/10` and `fd84:7061:7370::/44` for guests and `10.160.0.0/11` for UEFI router links. Each VM gets its own private IPv6 /64. The host masquerades outbound traffic, so this does not require public prefix delegation.

When upgrading from the old /126 addressing scheme, stop and start existing VMs to pick up the new addresses. Running VMs retain their old network configuration until restarted. Recreate older memory snapshots to use the updated guest network setup.

```nix
{
  imports = [ ./pasiv/module.nix ];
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

Each login method defaults to disabled. The module enables host overcommit, forwarding, zswap and multi-gen LRU (MGLRU) and provisions an 8 GiB swap file. Set `swapMiB = 0` for existing swap. Custom host kernels need `CONFIG_LRU_GEN=y`. Check that the host firewall permits forwarding and that upstream IPv6 routes survive enabling forwarding. Host scheduling and automatic memory resizing stay external.

Build with `nix-build`. [pin.nix](../pin.nix) fixes nixpkgs by revision and hash. Cargo.lock pins crates. The build uses the Nix kernel, selected modules, static BusyBox and a static Rust PID 1. Nix can substitute matching derivations from configured caches. Use `--option substitute false` for local source builds. The module targets x86-64 and AArch64 Linux.
