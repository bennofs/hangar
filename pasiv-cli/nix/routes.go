package pasivnix

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// StoreFS root ioctl ABI. Nonnegative FDs publish a child of a detached
// EROFS mount. Bootstrap entries remain as fallbacks until unmount.
// Negative FDs operate only on normal publications.
const (
	routeUpdate   = 0x4010b704
	bootstrapFlag = 1
	dropRoute     = -1
	assertEROFS   = -2
	cleanShadow   = -3
	trash         = ".storefs-trash"
)

type route struct {
	FD         int32
	Flags      uint32
	Name       [256]byte
	DataOffset uint64 // bytes of EROFS metadata before the raw PMEM volume
}

type routeBatch struct {
	Entries  *route
	Count    uint32
	Reserved uint32
}

func storeRoute(fd int, path string) route {
	pathName(path)
	r := route{FD: int32(fd)}
	copy(r.Name[:], path[len(prefix):])
	return r
}

func managedRoute(fd int, path string, dataOffset int64) route {
	require(dataOffset > 0 && dataOffset%block == 0, "invalid EROFS data offset")
	r := storeRoute(fd, path)
	r.DataOffset = uint64(dataOffset)
	return r
}

// StoreFS validates the entire batch before changing any visible names.
func updateRoutes(root int, routes []route) error {
	if len(routes) == 0 {
		return nil
	}
	batch := routeBatch{
		Entries: unsafe.SliceData(routes),
		Count:   uint32(len(routes)),
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(root), routeUpdate, uintptr(unsafe.Pointer(&batch)))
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

// Move each hidden local tree into trash while its publication still covers
// the name. The caller commits the drops together with any new publications.
func retireRoutes(root int, dead []string) []route {
	routes := make([]route, 0, len(dead))
	for _, p := range dead {
		drop := storeRoute(dropRoute, p)
		// A crash can leave a moved tree, or the retirement may already
		// have committed and a new local object may own the name.
		dst := prefix + trash + "/" + p[len(prefix):]
		check(os.RemoveAll(dst))
		if routed(root, p) {
			check(updateRoutes(root, []route{storeRoute(cleanShadow, p)}))
			check(os.RemoveAll(dst))
		}
		routes = append(routes, drop)
	}
	return routes
}

// Restore retained paths at boot. If the previous attempt reached the
// ioctl, assert those routes instead of remounting overlapping PMEM blocks.
func privateRoutes(root int, private Trees, replay bool) (Trees, []route) {
	if !replay {
		return private, nil
	}
	missing := Trees{}
	var existing []route
	for path, node := range private {
		if routed(root, path) {
			existing = append(existing, storeRoute(assertEROFS, path))
		} else {
			missing[path] = node
		}
	}
	return missing, existing
}
