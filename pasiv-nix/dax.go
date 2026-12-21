package pasivnix

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// _IOWR(0xb7, 4, struct pasiv_dax_query). Offsets and lengths are
// raw-volume bytes. The kernel returns one complete snapshot or ENOSPC.
const storePinsIOCTL = 0xc010b704

type daxQuery struct {
	FD      int32
	Count   uint32
	Extents uint64
}

func (c Config) storePins(root int, held []Extent) []Extent {
	volume := must(os.Open(c.Volume))
	defer volume.Close()
	return scanPins(held, func(buf []Extent) (uint32, unix.Errno) {
		q := daxQuery{FD: int32(volume.Fd()), Count: uint32(len(buf)), Extents: uint64(uintptr(unsafe.Pointer(&buf[0])))}
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(root), storePinsIOCTL, uintptr(unsafe.Pointer(&q)))
		runtime.KeepAlive(buf)
		return q.Count, errno
	})
}

func scanPins(held []Extent, query func([]Extent) (uint32, unix.Errno)) []Extent {
	for capacity := 256; ; capacity *= 2 {
		require(capacity <= 1<<31, "StoreFS pin snapshot too large")
		buf := make([]Extent, capacity)
		count, errno := query(buf)
		if errno == unix.ENOSPC {
			continue
		}
		if errno != 0 {
			panic(os.NewSyscallError("StoreFS pin query", errno))
		}
		require(int(count) <= capacity, "invalid StoreFS pin count")
		for _, e := range buf[:count] {
			require(e.Offset >= 2*block && e.Length > 0 && e.Offset%block == 0 && e.Length%block == 0 && e.Offset <= 1<<44-e.Length, "invalid StoreFS pin")
		}
		return ranges(append(held, buf[:count]...))
	}
}
