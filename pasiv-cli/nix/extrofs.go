package pasivnix

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	target         = "/nix/store"
	bootstrapImage = "/etc/pasiv-nix-bootstrap.erofs"
)

// ioctls on the root directory of an extrofs mount, see extrofs.h.
const (
	extrofsReload = 0x4010b801
	extrofsInUse  = 0xc018b802
)

type reloadArgs struct {
	FD       int32
	Reserved uint32
	NID      uint64
}

type inUseArgs struct {
	Ranges, Used     *Extent
	Count, UsedCount uint32
}

// Show the EROFS directory with this inode number in the store, instead of
// the previous one. source is any file on the volume's filesystem. A
// coordinator in the same VM, as in tests, makes this fail with EBUSY while its
// writes are still in the page cache.
func reload(root, source int, nid uint64) {
	args := reloadArgs{FD: int32(source), NID: nid}
	for try := 0; ; try++ {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(root), extrofsReload, uintptr(unsafe.Pointer(&args)))
		if errno == 0 {
			return
		}
		if errno != unix.EBUSY || try == 100 {
			panic(os.NewSyscallError("store reload", errno))
		}
		unix.Sync()
	}
}

func queryInUse(root int, candidates, used []Extent) (uint32, unix.Errno) {
	args := inUseArgs{
		Ranges: unsafe.SliceData(candidates), Count: uint32(len(candidates)),
		Used: unsafe.SliceData(used), UsedCount: uint32(len(used)),
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(root), extrofsInUse, uintptr(unsafe.Pointer(&args)))
	return args.UsedCount, errno
}

// Which parts of these sorted volume ranges can this VM still read?
func inUse(root int, candidates []Extent) []Extent {
	if len(candidates) == 0 {
		return nil
	}
	for capacity := 256; ; capacity *= 2 {
		used := make([]Extent, capacity)
		n, errno := queryInUse(root, candidates, used)
		if errno == unix.ENOSPC && capacity < 1<<30 {
			continue
		}
		if errno != 0 {
			panic(os.NewSyscallError("store usage query", errno))
		}
		return used[:n]
	}
}

func isExtroFS(fd int) bool {
	_, errno := queryInUse(fd, nil, nil)
	return errno != unix.ENOTTY
}

// VMs cloned from a seed start with an empty extrofs at /nix/store, and
// preboot has attached the runtime. An earlier process may also have mounted
// it. Never mount store.img twice.
func (c Config) openRoot(active bool) int {
	fd := must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	if isExtroFS(fd) {
		return fd
	}
	unix.Close(fd)
	require(!active, "store mount changed")
	return c.storeRoot()
}

// Prepare the entire detached mount before exposing it at /nix/store.
func (c Config) storeRoot() int {
	if c.Role == "builder" {
		check(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	}
	old := must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(old)
	var st unix.Stat_t
	check(unix.Fstat(old, &st))
	mount := c.mountStore()
	defer unix.Close(mount)
	root := must(unix.Openat(mount, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)
	// chown may clear set-ID bits, so restore the full guest mode last.
	check(unix.Fchown(root, int(st.Uid), int(st.Gid)))
	check(unix.Fchmod(root, uint32(st.Mode)&07777))
	if prebooted() {
		// This process runs from the release directory that preboot mounted
		// here. A lease protects it, unlike the published root directory.
		reload(root, old, st.Ino)
	}
	check(unix.MoveMount(mount, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH))
	return must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
}

func prebooted() bool {
	_, err := os.Stat("/run/pasiv-boot")
	if !os.IsNotExist(err) {
		check(err)
	}
	return err == nil
}

func (c Config) mountStore() int {
	image := c.storeImage()
	defer image.Close()
	loop := loopDevice(image, os.O_RDWR, 0)
	defer loop.Close()
	ctx := fsopen("extrofs")
	defer unix.Close(ctx)
	check(unix.FsconfigSetString(ctx, "source", loop.Name()))
	return mountFD(ctx, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV)
}

// Format only a new temporary file. Publish it without replacing any
// existing image, including a damaged or unrecognised filesystem. Without a
// shared runtime, the image starts with a copy of the local bootstrap tools.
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
		size = 2 << 30
	}
	check(tmp.Truncate(size))
	args := []string{"mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "nodiscard,assume_storage_prezeroed=1,lazy_itable_init=1,lazy_journal_init=1"}
	if !prebooted() {
		boot := localEROFS(bootstrapImage)
		defer boot.Close()
		args = append(args, "-d", fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), boot.Fd()))
	}
	run(nil, append(args, tmp.Name())...)
	check(tmp.Sync())
	check(os.Link(tmp.Name(), path))
	dir := must(os.Open(c.State))
	defer dir.Close()
	check(dir.Sync())
	return must(os.OpenFile(path, os.O_RDWR, 0))
}

// Local images use their own loop devices, with no PMEM extents to pin.
// The mount pins the autoclearing loop.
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

// Every mount of the volume shares one superblock. The kernel keeps its root
// inode from the first mount, so never look up names here. Keep the mount
// detached, because extrofs doesn't track files opened through it.
func (c Config) mountVolume() int {
	// Another VM may have moved the root since this one cached the superblock.
	volume := must(os.Open(c.Volume))
	defer volume.Close()
	check(unix.IoctlSetInt(int(volume.Fd()), unix.BLKFLSBUF, 0))
	return mountEROFS(c.Volume, true)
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
