# Read the matching kernel's modules.dep. Names can change between kernel
# versions, so include entire software subsystems and virtual driver families.
function available(tree, family, name) {
    if (tree == "arch")
        return $1 ~ /\/(crypto|kvm)\//
    # Switch tags and radio control pins describe physical network devices.
    if (tree == "net" && (family == "dsa" || name == "rfkill-gpio"))
        return 0
    if (tree != "drivers" && tree != "sound")
        return 1

    # Virtio devices live in many subsystems, including sound and graphics.
    if (name ~ /^virtio|[-_]virtio$/)
        return 1
    if (tree == "sound")
        return family == "core" || name ~ /^snd-(aloop|dummy|virmidi)$/

    if (family ~ /^(md|vhost|virtio)$/)
        return 1
    if (family == "block")
        return name ~ /^(aoe|brd|drbd|loop|nbd|null_blk|rbd|rnbd-client|rnbd-server|rnull_mod|ublk_drv|zloop|zram)$/
    if (family == "net")
        return $1 ~ /\/(bonding|ipvlan|netdevsim|ovpn|ppp|team|virtual|vxlan|wireguard)\// ||
               name ~ /^(amt|bareudp|dummy|geneve|gtp|ifb|macsec|macvlan|macvtap|netconsole|nlmon|pfcp|tap|tun|vcan|veth|vrf|vsockmon|vxcan)$/ ||
               name ~ /_hwsim$/

    # Network-backed storage, virtual peripherals and userspace drivers.
    return name ~ /^(iscsi_tcp|iscsi_target_mod|nvme-tcp|nvmet-tcp|target_core_.+|tcm_loop)$/ ||
           name ~ /^(binder_linux|uhid|uinput|vduse|vhci-hcd|vkms)$/
}

/^kernel\// {
    n = split($1, path, "/")
    name = path[n]
    sub(/\.ko.*/, "", name)
    if (available(path[2], path[3], name))
        print name
}
