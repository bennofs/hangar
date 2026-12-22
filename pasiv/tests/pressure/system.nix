{ flake, package }:
let
  system = "x86_64-linux";
  pkgs = flake.inputs.nixpkgs.legacyPackages.${system};
  python = pkgs.python3.withPackages (p: [ p.cbor2 ]);
  os = flake.inputs.nixpkgs.lib.nixosSystem {
    inherit system;
    modules = [
      (import ../../module.nix { ${system}.default = package; })
      ({ modulesPath, ... }: {
        imports = [ (modulesPath + "/profiles/minimal.nix") ];
        system.stateVersion = "26.05";
        boot.loader.grub.enable = false;
        boot.kernelPackages = pkgs.linuxPackages_6_18;
        boot.initrd.availableKernelModules = [ "virtio_pci" "virtio_blk" ];
        boot.kernelModules = [ "kvm_intel" "kvm_amd" "vhost_vsock" ];
        fileSystems."/" = { device = "/dev/disk/by-label/labroot"; fsType = "ext4"; };
        nix.enable = false;
        fileSystems."/var/lib/pasiv" = {
          device = "/dev/disk/by-id/virtio-labdata";
          fsType = "btrfs";
          autoFormat = true;
        };
        systemd.slices.pasiv.wantedBy = [ "multi-user.target" ];
        networking.useDHCP = false;
        services.pasiv.enable = true;

        # Exercise the production hierarchy with thresholds for this tiny host.
        systemd.slices.pasiv.sliceConfig = {
          MemoryHigh = "480M";
          MemoryMax = "640M";
          MemorySwapMax = 0;
          TasksMax = 512;
        };
        services.openssh = {
          enable = true;
          startWhenNeeded = false;
          settings.AuthorizedKeysFile = "/run/lab-admin.pub";
        };
        # The Wasm compiler re-execs /proc/self/exe with an empty environment.
        systemd.services.weirwall.preStart = ''
          ${pkgs.patchelf}/bin/patchelf --set-interpreter ${pkgs.stdenv.cc.bintools.dynamicLinker} \
            --set-rpath ${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.glibc}/lib /weirwall
        '';
        systemd.services.weirwall.serviceConfig.ExecStart = "/weirwall serve /lab.json";
        systemd.services.pressure = {
          wantedBy = [ "multi-user.target" ];
          path = [ pkgs.openssh ];
          wants = [ "sshd.service" "pasiv.service" "weirwall.service" ];
          after = [ "sshd.service" "pasiv.service" "weirwall.service" ];
          serviceConfig = {
            Type = "oneshot";
            StandardOutput = "journal+console";
            StandardError = "journal+console";
          };
          script = ''
            ssh-keygen -q -t ed25519 -N "" -f /run/lab-admin
            echo "127.0.0.1 $(cat /etc/ssh/ssh_host_ed25519_key.pub)" > /run/lab-hosts
            if ! ${python}/bin/python -u /probe.py; then
              journalctl -b -u 'pasiv*' -u weirwall --no-pager -n 40
            else
              echo PRESSURE-PASS
            fi
            systemctl poweroff
          '';
        };
      })
    ];
  };
in os.config.system.build.toplevel
