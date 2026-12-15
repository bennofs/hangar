{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "pasiv-local";
  requiredFeatures.kvm = false;
  qemu.forceAccel = false;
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
    machine.succeed("test $(stat -c %a /run/pasiv/session) = 600")
    machine.succeed("test $(stat -c %a /var/lib/pasiv) = 700")
    machine.fail("su -s /bin/sh nobody -c 'test -r /run/pasiv/session'")
    machine.fail("PASIV_TOKEN=invalid pasiv whoami")
    machine.succeed("pasiv image list | grep public/default")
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
    machine.succeed("pasiv delete demo")
    machine.succeed("pasiv login")
    machine.succeed("pasiv scope create demo")
    machine.succeed("systemctl restart pasiv.service")
    machine.succeed("pasiv whoami | grep pasiv-local")
    machine.succeed("pasiv scope use demo")
    machine.succeed("pasiv image list | grep public/default")
  '';
}
