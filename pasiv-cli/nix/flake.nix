{
  description = "Pasiv shared Nix store";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }: {
    checks = nixpkgs.lib.mapAttrs (_: packages: { compatibility = packages.default; }) self.packages;
    packages = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        fetchers = pkgs.nix.libs.nix-fetchers.overrideAttrs (old: {
          postPatch = (old.postPatch or "") + ''
            substituteInPlace fetchers.cc \
              --replace-fail '#include <thread>' '#include <thread>
            #include "${./native/notify.hh}"' \
              --replace-fail 'checkLocks(*this, result);' 'checkLocks(*this, result);
                    notifyPasiv(result);'
          '';
        });
        # Load the patched library first, keeping the rest of the pinned CLI intact.
        guestNix = pkgs.runCommand "pasiv-guest-nix" { nativeBuildInputs = [ pkgs.patchelf ]; } ''
          mkdir -p "$out/bin"
          cp -L ${pkgs.nix}/bin/nix "$out/bin/nix"
          chmod u+w "$out/bin/nix"
          patchelf --add-needed ${fetchers}/lib/libnixfetchers.so "$out/bin/nix"
          for tool in ${pkgs.nix}/bin/*; do
            [ "$(basename "$tool")" = nix ] || ln -s nix "$out/bin/$(basename "$tool")"
          done
        '';
        weir = pkgs.rustPlatform.buildRustPackage {
          pname = "pasiv-nix-weir";
          version = "0.1.0";
          src = ./weir;
          cargoLock.lockFile = ./weir/Cargo.lock;
          nativeBuildInputs = [ pkgs.lld ];
          # Recreate the relative Cargo dependency without copying the server.
          postUnpack = ''
            mkdir -p pasiv-cli/nix weirwall
            cp ${./preboot.sh} pasiv-cli/nix/preboot.sh
            cp -R ${../../weirwall/weir} weirwall/weir
            mv "$sourceRoot" pasiv-cli/nix/weir
            sourceRoot=pasiv-cli/nix/weir
          '';
          buildPhase = ''
            cargo build --offline --locked --release --target wasm32-unknown-unknown
          '';
          installPhase = ''
            install -Dm644 target/wasm32-unknown-unknown/release/pasiv_nix_weir.wasm "$out/share/pasiv-nix/pasiv_nix.wasm"
          '';
        };
        adapter = pkgs.stdenv.mkDerivation {
          pname = "pasiv-nix-adapter";
          version = pkgs.nix.version;
          src = ./native;
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.nix.dev pkgs.boost189 pkgs.nlohmann_json ];
          buildPhase = ''
            $CXX -std=c++23 -O2 adapter.cc -o adapter $(pkg-config --cflags --libs nix-main nix-store nix-fetchers)
          '';
          installPhase = ''
            install -Dm755 adapter "$out/libexec/pasiv-nix-adapter"
          '';
        };
        # Compile the common Go packages once. Each role still has its own
        # runtime closure and builders do not depend on the adapter.
        roles = [ "builder" "client" "coordinator" ];
        binaries = pkgs.buildGoModule {
          pname = "pasiv-nix";
          version = "0.1.0";
          src = ./.;
          vendorHash = "sha256-tL6z8FKp+ehOx3+Qm28iuKVchaMF7d29/CDuxC+CGHA=";
          env.CGO_ENABLED = 0;
          subPackages = map (role: "cmd/pasiv-nix-${role}") roles;
          doCheck = true;
          nativeCheckInputs = [ pkgs.erofs-utils pkgs.nix ];
          checkPhase = ''
            export PN_ADAPTER=${adapter}/libexec/pasiv-nix-adapter
            go test ./...
          '';
        };
        components = bins: pkgs.lib.genAttrs roles (role: pkgs.runCommand "pasiv-nix-${role}" {} (''
          install -Dm755 ${bins}/bin/pasiv-nix-${role} "$out/bin/pasiv-nix-${role}"
        '' + pkgs.lib.optionalString (role != "builder") ''
          mkdir -p "$out/libexec"
          ln -s ${adapter}/libexec/pasiv-nix-adapter "$out/libexec/"
        ''));
        inherit (components binaries) client coordinator builder;
        guest = components (binaries.overrideAttrs { doCheck = false; });
        systemClosure = (nixpkgs.lib.nixosSystem {
          inherit system;
          specialArgs.coordinator = guest.coordinator;
          modules = [ ./system.nix ];
        }).config.system.build.toplevel;
      in rec {
        inherit adapter weir client coordinator builder guestNix;
        # Run compatibility checks on the packaged components, not every
        # time the tools guest provisions a fresh namespace.
        bootstrap = import ./bootstrap.nix { inherit pkgs; };
        standalone = import ./standalone.nix ({ inherit pkgs guestNix; } // guest);
        runtime = import ./runtime.nix { inherit pkgs guestNix; inherit (guest) builder client; };
        release = pkgs.runCommand "pasiv-release" {} ''
          mkdir "$out"
          ln -s ${systemClosure} "$out/system"
          ln -s ${bootstrap} "$out/bootstrap"
          ln -s ${runtime} "$out/runtime"
          ln -s ${guest.coordinator} "$out/coordinator"
          install -Dm755 ${./nix-boot.sh} "$out/boot"
        '';
        default = pkgs.symlinkJoin {
          name = "pasiv-nix";
          paths = [ client coordinator builder weir ];
        };
      });
  };
}
