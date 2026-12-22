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
        systemd.slices.guests.wantedBy = [ "multi-user.target" ];
        networking.useDHCP = false;
        services.pasiv.enable = true;

        systemd.slices.control.sliceConfig = {
          MemoryLow = "256M";
          CPUWeight = 1000;
          IOWeight = 1000;
        };
        systemd.slices.guests.sliceConfig = {
          MemoryHigh = "480M";
          MemoryMax = "640M";
          MemorySwapMax = 0;
          CPUQuota = "100%";
          TasksMax = 512;
        };
        systemd.services.pasiv.preStart = ''
          cd /run/systemd/system
          mkdir -p pasiv-.service.d pasiv-supervisor-.service.d
          printf '[Service]\nSlice=guests.slice\n' > pasiv-.service.d/pressure.conf
          printf '[Service]\nSlice=control.slice\n' > pasiv-supervisor-.service.d/pressure.conf
        '';
        systemd.services.pasiv.serviceConfig.Slice = "control.slice";
        systemd.services.weirwall.serviceConfig = {
          Slice = "control.slice";
          ExecStart = "${pkgs.glibc}/lib/ld-linux-x86-64.so.2 --library-path ${pkgs.stdenv.cc.cc.lib}/lib /weirwall serve /lab.json";
        };
        systemd.services.pressure = {
          wantedBy = [ "multi-user.target" ];
          wants = [ "pasiv.service" "weirwall.service" ];
          after = [ "pasiv.service" "weirwall.service" ];
          serviceConfig = {
            Type = "oneshot";
            StandardOutput = "journal+console";
            StandardError = "journal+console";
          };
          script = ''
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
