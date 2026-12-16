# pasiv

Run Linux microVMs on a single KVM host with Firecracker or Cloud Hypervisor. Cloud Hypervisor can also boot prepared UEFI disks, including Windows on x86-64.
Pasiv is under development.

## Install

On NixOS, put `/var/lib/pasiv` on a reflink-capable filesystem and add Pasiv as a flake input (`inputs.pasiv.url = "path:/path/to/pasiv";`). Import the module with `pasiv` in scope, set `localUid` to your user ID and run `sudo nixos-rebuild switch`.

```nix
{
  imports = [ pasiv.nixosModules.default ];
  services.pasiv = { enable = true; localUid = 1000; };
}
```

## Usage

Start a shell from an OCI image.

```sh
pasiv import base docker://docker.io/library/busybox:latest
pasiv run demo --from base -t -- /bin/sh
```

Boot systemd from an unpartitioned raw disk. Capture disk and memory without stopping the VM, then resume a copy.

```sh
pasiv import system ./root.raw --raw
pasiv run server --from system --systemd
pasiv exec server -t /bin/sh
pasiv capture checkpoint --from server
pasiv stop server
pasiv run copy --from checkpoint
```

Download a partitioned raw disk over HTTPS and boot it with UEFI without a Pasiv agent.

```sh
pasiv import appliance https://images.example.org/appliance.raw --raw
pasiv run vm --from appliance --uefi --cpus 2 --memory 4096
pasiv inspect vm
```

[Host setup and OIDC](docs/install.md) · [Images, networking and VM operations](docs/usage.md) · [HTTP API](docs/api.md) · [Testing](docs/testing.md)
