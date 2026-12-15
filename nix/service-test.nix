{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "pasiv-local";
  requiredFeatures.kvm = true;
  qemu.forceAccel = true;
  nodes.machine = {
    imports = [ module ];
    services.pasiv.enable = true;
    virtualisation.diskSize = 4096;
    virtualisation.memorySize = 4096;
  };
  testScript = ''
    import shlex

    machine.wait_for_unit("pasiv.service")
    machine.succeed("pasiv whoami | grep pasiv-local")
    frontend = machine.succeed("systemctl list-units --plain --no-legend 'pasiv-frontend-*.service' | awk '{print $1}'").strip()
    assert frontend.startswith("pasiv-frontend-") and frontend.endswith(".service")
    machine.succeed(f"test $(systemctl show -p User --value {frontend}) = 199999")
    machine.succeed(f"test $(systemctl show -p NoNewPrivileges --value {frontend}) = yes")
    machine.succeed(f"test $(systemctl show -p ProtectSystem --value {frontend}) = strict")
    machine.succeed("test $(stat -c %a /run/pasiv/session) = 600")
    machine.succeed("test $(stat -c %a /var/lib/pasiv) = 700")
    machine.fail("su -s /bin/sh nobody -c 'test -r /run/pasiv/session'")
    machine.fail("su -s /bin/sh pasiv-frontend -c 'test -r /run/pasiv/session'")
    machine.fail("su -s /bin/sh pasiv-frontend -c 'test -r /var/lib/pasiv/catalog'")
    machine.fail("PASIV_TOKEN=invalid pasiv whoami")
    machine.succeed("pasiv image list | grep public/default")
    machine.succeed("pasiv image export public/default >/tmp/default.tar")
    machine.succeed("pasiv image import /tmp/default.tar --name copied")
    # Exercise the same read-only mounts as a VM launch without nested KVM.
    env = machine.succeed("systemctl show -p Environment --value pasiv.service")
    values = dict(item.split("=", 1) for item in shlex.split(env))
    machine.succeed("mkdir /run/test-vmm")
    for name, binary in [
        ("FIRECRACKER", "${pkgs.firecracker}/bin/firecracker"),
        ("CLOUD_HYPERVISOR", "${pkgs.cloud-hypervisor}/bin/cloud-hypervisor"),
    ]:
        libs = machine.succeed("cat " + values[f"PASIV_{name}_LIBS"]).strip()
        machine.succeed(
            "systemd-run --wait --pipe --collect -p RootDirectory=/run/test-vmm "
            f"-p 'BindReadOnlyPaths={binary}:/vmm {libs}' /vmm --version"
        )
    machine.succeed("pasiv start demo --memory 512M")
    machine.succeed("pasiv exec demo -- /bin/echo pasiv-ready | grep pasiv-ready")
    unit = machine.succeed("systemctl list-units --plain --no-legend 'pasiv-*.service' | awk '$1 !~ /frontend/ {print $1}'").strip()
    machine.succeed(f"test $(systemctl show -p User --value {unit}) = 199998")
    ident = unit.removeprefix("pasiv-").removesuffix(".service")
    cg = machine.succeed(f"systemctl show -p ControlGroup --value {unit}").strip()
    machine.succeed(f"for pid in $(cat /sys/fs/cgroup{cg}/cgroup.procs); do awk '/^Uid:/ {{if ($2 == 0 || $3 == 0 || $4 == 0 || $5 == 0) exit 1}}' /proc/$pid/status || exit 1; done")
    machine.succeed(f"grep -q -E '^ *0 +199998 +1$' /proc/$(head -1 /sys/fs/cgroup{cg}/cgroup.procs)/uid_map")
    machine.succeed("pasiv exec demo -- /bin/sh -c 'touch /root/pasiv-id-probe && chown 1000:1000 /root/pasiv-id-probe'")
    machine.succeed(f"test $(stat -c %u:%g /var/lib/pasiv/run/{ident}/physical/root/pasiv-id-probe) = 1000:1000")
    machine.succeed(f"test $(stat -c %u:%g /var/lib/pasiv/run/{ident}/root/root/pasiv-id-probe) = 1000999:1000999")
    machine.succeed("pasiv snapshot demo demo-live --mode memory-disk")
    machine.succeed("pasiv stop demo")
    machine.succeed("pasiv restore demo-live --name demo-copy")
    machine.succeed("pasiv exec demo-copy -- /bin/echo restored | grep restored")
    machine.succeed("pasiv delete demo demo-copy demo-live")
    machine.succeed("pasiv login")
    machine.succeed("pasiv scope create demo")
    machine.succeed("systemctl restart pasiv.service")
    frontends = machine.succeed("systemctl list-units --plain --no-legend 'pasiv-frontend-*.service' | awk '{print $1}'").split()
    assert len(frontends) == 1, frontends
    machine.succeed("pasiv whoami | grep pasiv-local")
    machine.succeed("pasiv scope use demo")
    machine.succeed("pasiv image list | grep public/default")
  '';
}
