# pasiv

Run Linux microVMs on a single KVM host with Firecracker or Cloud Hypervisor. Cloud Hypervisor can also boot prepared UEFI disks.
Pasiv is under development. Review the [isolation and testing limits](REVIEW.md) before running untrusted workloads.

## Install

On NixOS, put `/var/lib/pasiv` on a reflink-capable filesystem and add the module to your configuration. Set `localUid` to your user ID, then run `sudo nixos-rebuild switch`.

```nix
{
  imports = [ ./pasiv/module.nix ];
  services.pasiv = { enable = true; localUid = 1000; };
}
```

## Usage

Start a shell from an OCI image.

```sh
pasiv image import base docker://docker.io/library/busybox:latest
pasiv run demo --image base -t -- /bin/sh
```

Boot an unpartitioned raw disk containing systemd.

```sh
pasiv image import system ./root.raw --raw
pasiv run server --image system --systemd
pasiv exec server -t /bin/sh
pasiv stop server
```

Have the server download a partitioned raw disk over HTTPS and boot it with UEFI without a Pasiv agent.

```sh
pasiv image import appliance https://images.example.org/appliance.raw --raw
pasiv run vm --image appliance --uefi --cpus 2 --memory 4096
pasiv inspect vm
```

[Host setup and OIDC](docs/install.md) · [Images, networking and VM operations](docs/usage.md) · [Testing](docs/testing.md)
