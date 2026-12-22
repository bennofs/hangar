{ pkgs }:
pkgs.runCommand "pasiv-systemd.raw" {
  nativeBuildInputs = [ pkgs.e2fsprogs pkgs.pax-utils ];
} ''
  mkdir -p fs/{etc/systemd/system,usr/lib/systemd,bin,nix/store,var,run,dev,sys,proc,tmp}
  cp ${pkgs.pkgsStatic.busybox}/bin/busybox fs/bin/busybox
  ln -s busybox fs/bin/sh
    # This fixture boots PID 1 and a static oneshot. Copy just their runtime
    # files so the timed hash, transfer and comparison stay small.
    # PID 1 uses dlopen for mount and module support.
    lddtree -l ${pkgs.systemd}/lib/systemd/{systemd,systemd-executor} \
      ${pkgs.util-linuxMinimal.lib}/lib/libmount.so.1 ${pkgs.kmod.lib}/lib/libkmod.so.2 > runtime
    while read -r p; do install -Dm755 "$p" "fs$p"; done < runtime
  ln -s ${pkgs.systemd}/lib/systemd/systemd fs/usr/lib/systemd/systemd
  cat > fs/.pasiv-init <<'INIT'
  #!/bin/sh
  echo '#!/bin/sh' >/run/pasiv-poweroff
  echo 'kill -38 1' >>/run/pasiv-poweroff
  /bin/busybox chmod +x /run/pasiv-poweroff
  /run/pasiv-agent </dev/null &
  exec /usr/lib/systemd/systemd
  INIT
  chmod +x fs/.pasiv-init
  echo ID=pasiv-fixture > fs/etc/os-release
  # The minimal fixture has no distribution shutdown units.
  cat > fs/etc/systemd/system/poweroff.target <<'UNIT'
  [Unit]
  DefaultDependencies=no
  Requires=poweroff.service
  UNIT
  cat > fs/etc/systemd/system/poweroff.service <<'UNIT'
  [Unit]
  DefaultDependencies=no
  [Service]
  Type=oneshot
  ExecStart=/bin/busybox touch /poweroff-requested
  ExecStart=/bin/busybox poweroff -f
  UNIT
  cat > fs/etc/systemd/system/default.target <<'UNIT'
  [Unit]
  Description=Fixture
  DefaultDependencies=no
  Wants=proof.service
  UNIT
  cat > fs/etc/systemd/system/proof.service <<'UNIT'
  [Unit]
  Description=Verify systemd workload execution
  DefaultDependencies=no
  [Service]
  Type=oneshot
  ExecStart=/bin/sh -c 'echo ok >/run/pasiv-ready'
  UNIT
  truncate -s 48M "$out"
  mkfs.ext4 -q -F -d fs "$out"
''
