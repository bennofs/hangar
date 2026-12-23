set -eu
PATH=$PATH:/usr/sbin
umask 077
mount -t tmpfs none /run
mkdir /run/store
# Use host tools and a disposable state directory in place of the bootstrap
# image and disk. Exercise the same link commands as an exec in the initrd.
cat > /run/fixtures <<'SH'
bootstrap() { :; }
disk() { :; }
install_disk() { :; }
cp() { :; }
case "$1" in
    network) coordinator_network; exit ;;
    reconnect) connect_client; exit ;;
esac
SH
ln -s "$(command -v busybox)" /run/busybox
ln -s "$1" /run/pasiv-nix-client
sed -e 's|^export HOME=.*|export PATH=/run:$PATH|' -e 's|^state=.*|state=/run/$guest|' \
    -e '/^case "${1:-}" in$/i . /run/fixtures' \
    "$(dirname "$0")/../nix-boot.sh" > /run/boot
exec "$1" links
