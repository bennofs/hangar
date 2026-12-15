{
  runCommand,
  pkgsStatic,
  umoci,
}:

# A small offline default for a fresh host. Keep every applet inside the image.
runCommand "pasiv-busybox.tar" { nativeBuildInputs = [ umoci ]; } ''
  mkdir -p root/{dev/pts,etc,proc,sys,tmp,root,usr}
  cp -a ${pkgsStatic.busybox}/bin root/bin
  ln -s ../bin root/usr/bin
  ln -s bin root/sbin
  chmod 1777 root/tmp
  echo 'root:x:0:0:root:/root:/bin/sh' > root/etc/passwd
  echo 'root:x:0:' > root/etc/group
  tar --sort=name --mtime=@1 --owner=0 --group=0 -cf layer.tar -C root .

  umoci init --layout image
  umoci new --image image:latest
  umoci raw add-layer --history.created 1970-01-01T00:00:01Z --image image:latest layer.tar
  umoci config --no-history --image image:latest --created 1970-01-01T00:00:01Z \
    --config.env PATH=/bin --config.cmd /bin/sleep --config.cmd 2147483647
  umoci gc --layout image
  tar --sort=name --mtime=@1 --owner=0 --group=0 -cf "$out" -C image oci-layout index.json blobs
''
