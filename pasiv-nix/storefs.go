package main

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	target         = "/nix/store"
	bootstrapImage = "/etc/pasiv-nix-bootstrap.erofs"
)

type storeMount struct {
	Boot string
	ID   uint64
}

func mountID(fd int) uint64 {
	var st unix.Statx_t
	check(unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID_UNIQUE, &st))
	require(st.Mask&unix.STATX_MNT_ID_UNIQUE != 0, "missing mount ID")
	return st.Mnt_id
}

func (c Config) openRoot(active, busy bool) int {
	fd := must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	if active {
		return fd
	}
	// A crash can leave the boot mount attached before registration.
	var root storeMount
	if load(c.State+"/store-root", &root) && root.Boot == bootID() && root.ID == mountID(fd) {
		return fd
	}
	unix.Close(fd)
	require(!busy, "previous store images still in use")
	return c.storeRoot()
}

// Prepare the entire detached mount before exposing it at /nix/store.
func (c Config) storeRoot() int {
	if c.Role == "builder" {
		check(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	}
	var original unix.Stat_t
	check(unix.Stat(target, &original))
	boot := localEROFS(bootstrapImage)
	defer boot.Close()
	mount := c.mountStore()
	defer unix.Close(mount)
	root := must(unix.Openat(mount, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)

	prepareRoot(root, original)
	publishBootstrap(root, boot)

	// Record the mount ID first so openRoot can recognize an interrupted attach.
	save(c.State+"/store-root", storeMount{Boot: bootID(), ID: mountID(root)})
	check(unix.MoveMount(mount, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH))
	return must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
}

func prepareRoot(root int, original unix.Stat_t) {
	// chown may clear set-ID bits, so restore the full guest mode last.
	check(unix.Fchown(root, int(original.Uid), int(original.Gid)))
	check(unix.Fchmod(root, uint32(original.Mode)&07777))
	if err := unix.Mkdirat(root, trash, 0700); err != unix.EEXIST {
		check(err)
	}
	var entry unix.Stat_t
	check(unix.Fstatat(root, trash, &entry, unix.AT_SYMLINK_NOFOLLOW))
	require(entry.Uid == 0 && entry.Mode&(unix.S_IFMT|0777) == unix.S_IFDIR|0700, "unsafe StoreFS trash directory")
}

func publishBootstrap(root int, boot *os.File) {
	var routes []route
	for _, name := range must(boot.Readdirnames(-1)) {
		path := prefix + name
		if !storePattern.MatchString(path) {
			continue
		}
		r := storeRoute(int(boot.Fd()), path)
		r.Flags = bootstrapFlag
		routes = append(routes, r)
	}
	check(updateRoutes(root, routes))
}

func (c Config) mountStore() int {
	image := c.storeImage()
	defer image.Close()
	loop := loopDevice(image, os.O_RDWR, 0)
	defer loop.Close()
	ctx := fsopen("storefs")
	defer unix.Close(ctx)
	check(unix.FsconfigSetString(ctx, "source", loop.Name()))
	return mountFD(ctx, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV)
}

// Format only a new temporary file. Publish it without replacing any
// existing image, including a damaged or unrecognised filesystem.
func (c Config) storeImage() *os.File {
	path := c.State + "/store.img"
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if !os.IsNotExist(err) {
		check(err)
		return file
	}
	check(os.MkdirAll(c.State, 0700))
	tmp := must(os.CreateTemp(c.State, ".store-*.img"))
	defer tmp.Close()
	defer os.Remove(tmp.Name())
	size := int64(256 << 30)
	if os.Getenv("PN_DISPOSABLE_GUEST") == "1" {
		size = 64 << 20
	}
	check(tmp.Truncate(size))
	run(nil, "mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "discard,lazy_itable_init=1,lazy_journal_init=1", tmp.Name())
	check(tmp.Sync())
	check(os.Link(tmp.Name(), path))
	dir := must(os.Open(c.State))
	defer dir.Close()
	check(dir.Sync())
	return must(os.OpenFile(path, os.O_RDWR, 0))
}

// Local images use their own loop devices, with no PMEM extents to lease.
// The detached mount pins the autoclearing loop for the lifetime of its routes.
func localEROFS(path string) *os.File {
	file := must(os.Open(path))
	defer file.Close()
	loop := loopDevice(file, os.O_RDONLY, unix.LO_FLAGS_READ_ONLY)
	defer loop.Close()
	mount := mountEROFS(loop.Name(), false)
	defer unix.Close(mount)
	fd := must(unix.Openat(mount, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	return os.NewFile(uintptr(fd), path)
}

func (c Config) mountLayer(volume *os.File, layer Layer, images *imageSet) int {
	var pins []Extent
	if c.Role != "builder" {
		pins = ranges(append(layer.metadata(), index(volume, layer).blocks()...))
	}
	return c.lower(layer, c.Volume, images, pins)
}

// Expose layer metadata followed by the shared data arena. The mount keeps
// the device alive after deferred removal, even if an open file outlives GC.
func (c Config) lower(l Layer, source string, images *imageSet, pins []Extent) int {
	name := fmt.Sprintf("pn-%d-%d-%d", os.Getpid(), l.Meta.Offset, time.Now().UnixNano())
	if c.Role == "builder" {
		// Disposable workers have separate state, including in the VM tests.
		name = "worker-" + name
	} else {
		require(pins != nil, "missing store image footprint")
		images.add(pins)
		save(c.State+"/devices/"+name, DeviceLease{pins})
	}
	sectors := l.Meta.Length / 512
	table := fmt.Sprintf("0 %d linear %s %d\n%d %d linear %s 0", sectors, source, l.Meta.Offset/512, sectors, l.Data/512, c.Volume)
	run(nil, "dmsetup", "create", name, "--readonly", "--table", table)
	defer run(nil, "dmsetup", "remove", "--deferred", name)
	minor := run(nil, "dmsetup", "info", "--columns", "--noheadings", "-o", "minor", name)
	return mountEROFS("/dev/dm-"+minor, source == c.Volume)
}

func mountEROFS(device string, dax bool) int {
	ctx := fsopen("erofs")
	defer unix.Close(ctx)
	check(unix.FsconfigSetFlag(ctx, "ro"))
	check(unix.FsconfigSetString(ctx, "source", device))
	if dax {
		check(unix.FsconfigSetString(ctx, "dax", "always"))
	}
	return mountFD(ctx, unix.MOUNT_ATTR_RDONLY|unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV)
}

func loopDevice(file *os.File, mode int, flags uint32) *os.File {
	ctl := must(os.Open("/dev/loop-control"))
	defer ctl.Close()
	id := must(unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE))
	loop := must(os.OpenFile(fmt.Sprintf("/dev/loop%d", id), mode, 0))
	config := unix.LoopConfig{
		Fd:   uint32(file.Fd()),
		Info: unix.LoopInfo64{Flags: flags | unix.LO_FLAGS_AUTOCLEAR},
	}
	if err := unix.IoctlLoopConfigure(int(loop.Fd()), &config); err != nil {
		loop.Close()
		check(err)
	}
	return loop
}

func fsopen(kind string) int { return must(unix.Fsopen(kind, unix.FSOPEN_CLOEXEC)) }

func mountFD(ctx int, flags int) int {
	check(unix.FsconfigCreate(ctx))
	return must(unix.Fsmount(ctx, unix.FSMOUNT_CLOEXEC, flags))
}
