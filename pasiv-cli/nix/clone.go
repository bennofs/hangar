package pasivnix

import (
	"bytes"
	"io"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Shared by coordinator sessions. Set once mapping the arena has failed.
type cloneArena struct{ broken atomic.Bool }

// The root directory names one file that aliases the whole volume. Don't keep
// it open, since the kernel only picks up a new root on the first mount.
func (s *Store) openArena() *os.File {
	mount := mountEROFS(s.Volume, true)
	defer unix.Close(mount)
	fd := must(unix.Openat(mount, arenaName, unix.O_RDONLY|unix.O_CLOEXEC, 0))
	var st unix.Statx_t
	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &st)
	if err != nil || st.Attributes&unix.STATX_ATTR_DAX == 0 || int64(st.Size) != s.capacity {
		unix.Close(fd)
		panic("clone arena requires DAX")
	}
	return os.NewFile(uintptr(fd), arenaName)
}

type mappedClone struct {
	base int64
	data []byte
}

func (m mappedClone) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(m.data).ReadAt(p, off-m.base)
}

func (m mappedClone) slice(off, n int64) []byte {
	start := off - m.base
	return m.data[start : start+n : start+n]
}

func mapClone(file *os.File, e Extent) (io.ReaderAt, func()) {
	data := must(unix.Mmap(int(file.Fd()), e.Offset, int(e.Length), unix.PROT_READ, unix.MAP_SHARED))
	return mappedClone{e.Offset, data}, func() { check(unix.Munmap(data)) }
}

// Map only the completed, revoked result. Drop its page references before
// releasing the GC lease, including on malformed input or validation failure.
func (s *Store) readClone(e Extent) (io.ReaderAt, func()) {
	require(e.Offset >= 2*block && e.Length >= 2*block && e.Offset%block == 0 && e.Length%block == 0 && e.Offset <= s.capacity-e.Length, "invalid clone extent")
	if a := s.arena; a != nil {
		// The first publication creates the filesystem.
		if s.Root.Length > 0 && !a.broken.Load() {
			var reader io.ReaderAt
			var release func()
			safe(func() {
				defer func() { a.broken.Store(reader == nil) }()
				file := s.openArena()
				defer file.Close()
				reader, release = mapClone(file, e)
			})
			if reader != nil {
				return reader, release
			}
		}
	}
	volume := s.openMetadata()
	return cloneReader{volume}, func() { volume.Close() }
}
