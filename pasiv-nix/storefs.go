package main

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// storefs root ioctl. The kernel resolves each child relative to its
// detached mount or bootstrap directory and commits the whole batch.
const (
	storefsUpdate = 0x4010b702
	dropRoute     = -1
	assertEROFS   = -2
)

type route struct {
	FD       int32
	Reserved uint32
	Name     [256]byte
}

func storeRoute(fd int, path string) route {
	pathName(path)
	r := route{FD: int32(fd)}
	copy(r.Name[:], path[len(prefix):])
	return r
}

func updateRoutes(root int, routes []route) error {
	if len(routes) == 0 {
		return nil
	}
	batch := struct {
		Entries  uint64
		Count    uint32
		Reserved uint32
	}{Entries: uint64(uintptr(unsafe.Pointer(&routes[0]))), Count: uint32(len(routes))}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(root), storefsUpdate, uintptr(unsafe.Pointer(&batch)))
	runtime.KeepAlive(routes)
	if errno != 0 {
		return errno
	}
	return nil
}

func routed(root int, p string) bool {
	err := updateRoutes(root, []route{storeRoute(assertEROFS, p)})
	if err == unix.ENOENT {
		return false
	}
	check(err)
	return true
}

// Clone /nix without submounts so a worker inherits only the guest image.
func bootstrap() *os.File {
	base := must(unix.OpenTree(unix.AT_FDCWD, "/nix", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC))
	defer unix.Close(base)
	fd := must(unix.Openat(base, "store", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	return os.NewFile(uintptr(fd), "bootstrap")
}

func (c Config) storeRoot() int {
	if c.Role == "builder" {
		check(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	}
	original := bootstrap()
	defer original.Close()
	var st unix.Stat_t
	check(unix.Fstat(int(original.Fd()), &st))
	dir := c.State + "/store"
	check(os.MkdirAll(dir, 0755))
	backing := must(unix.Open(dir, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(backing)
	// Restore the guest store's build group and permissions even on reused
	// state. chown may clear set-ID bits, so apply the full mode last.
	check(unix.Fchown(backing, int(st.Uid), int(st.Gid)))
	check(unix.Fchmod(backing, uint32(st.Mode)&07777))
	ctx := fsopen("storefs")
	defer unix.Close(ctx)
	check(unix.FsconfigSetFd(ctx, "backing", backing))
	mount := mountFD(ctx, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV)
	defer unix.Close(mount)
	// fsmount returns an O_PATH fd. Open the root for ioctl before attaching it.
	root := must(unix.Openat(mount, ".", unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)
	var routes []route
	for _, name := range must(original.Readdirnames(-1)) {
		if storePattern.MatchString(prefix + name) {
			routes = append(routes, storeRoute(int(original.Fd()), prefix+name))
		}
	}
	check(updateRoutes(root, routes))
	id := mountID(root)
	save(c.State+"/store-root", storeMount{bootID(), id})
	check(unix.MoveMount(mount, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH))
	return must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
}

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

func (c Config) retireRoutes(original int, dead []string) []route {
	var routes []route
	for _, p := range dead {
		pathName(p)
		name := p[len(prefix):]
		check(os.RemoveAll(c.State + "/store/" + name))
		var st unix.Stat_t
		fd := original
		if err := unix.Fstatat(original, name, &st, unix.AT_SYMLINK_NOFOLLOW); err == unix.ENOENT {
			fd = dropRoute
		} else {
			check(err)
		}
		routes = append(routes, storeRoute(fd, p))
	}
	return routes
}
