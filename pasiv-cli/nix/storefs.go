package pasivnix

import (
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	target          = "/nix/store"
	bootstrapImage  = "/etc/pasiv-nix-bootstrap.erofs"
	premountedStore = "/run/pasiv-store-premounted"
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

func isStoreFS(fd int) bool {
	var batch routeBatch
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), routeUpdate, uintptr(unsafe.Pointer(&batch)))
	return errno == 0
}

func (c Config) openRoot(active, busy bool) int {
	fd := must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	// A crash can leave the boot mount attached before registration.
	var root storeMount
	if load(c.State+"/store-root", &root) && root.Boot == bootID() && root.ID == mountID(fd) {
		return fd
	}
	// Shared nix/seed clones already have StoreFS mounted at /nix/store, and
	// preboot routed the runtime EROFS directly into it.
	if !active && !busy {
		if _, err := os.Stat(premountedStore); err == nil && isStoreFS(fd) {
			ensureTrash(fd)
			c.save(c.State+"/store-root", storeMount{Boot: bootID(), ID: mountID(fd)})
			return fd
		}
	}
	unix.Close(fd)
	require(!active, "store root mount changed")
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
	var boot *os.File
	if _, err := os.Stat("/run/pasiv-boot"); os.IsNotExist(err) {
		boot = localEROFS(bootstrapImage)
		defer boot.Close()
	} else {
		check(err)
		boot = must(os.Open(target))
		defer boot.Close()
	}
	mount := c.mountStore()
	defer unix.Close(mount)
	root := must(unix.Openat(mount, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)

	prepareRoot(root, original)
	publishBootstrap(root, boot)

	// Record the mount ID first so openRoot can recognize an interrupted attach.
	c.save(c.State+"/store-root", storeMount{Boot: bootID(), ID: mountID(root)})
	check(unix.MoveMount(mount, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH))
	return must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
}

func prepareRoot(root int, original unix.Stat_t) {
	// chown may clear set-ID bits, so restore the full guest mode last.
	check(unix.Fchown(root, int(original.Uid), int(original.Gid)))
	check(unix.Fchmod(root, uint32(original.Mode)&07777))
	ensureTrash(root)
}

func ensureTrash(root int) {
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
	run(nil, "mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "nodiscard,assume_storage_prezeroed=1,lazy_itable_init=1,lazy_journal_init=1", tmp.Name())
	check(tmp.Sync())
	check(os.Link(tmp.Name(), path))
	dir := must(os.Open(c.State))
	defer dir.Close()
	check(dir.Sync())
	return must(os.OpenFile(path, os.O_RDWR, 0))
}

// Local images use their own loop devices, with no PMEM extents to pin.
// The detached mount pins the autoclearing loop for the lifetime of its routes.
func loopEROFS(path string) int {
	file := must(os.Open(path))
	defer file.Close()
	loop := loopDevice(file, os.O_RDONLY, unix.LO_FLAGS_READ_ONLY)
	defer loop.Close()
	return mountEROFS(loop.Name(), false)
}

func localEROFS(path string) *os.File {
	mount := loopEROFS(path)
	defer unix.Close(mount)
	fd := must(unix.Openat(mount, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	return os.NewFile(uintptr(fd), path)
}

// Expose layer metadata followed by the shared data arena. The mount keeps
// the device alive after deferred removal, even if an open file outlives GC.
func (c Config) lower(l Layer, source string) int {
	var meta Extent
	if source == c.Volume {
		meta = l.Meta
	}
	name := fmt.Sprintf(imageName, os.Getpid(), time.Now().UnixNano(), meta.Offset, meta.Length)
	if c.Role == "builder" {
		// Disposable workers have separate state, including in the VM tests.
		name = "worker-" + name
	}
	sectors := uint64(l.Meta.Length / 512)
	dev := dmCreateLinear(name, source, uint64(l.Meta.Offset/512), sectors, c.Volume, uint64(l.Data/512))
	defer dmRemoveDeferred(name)
	path, cleanup := dmDevicePath(dev)
	defer cleanup()
	return mountEROFS(path, source == c.Volume)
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
