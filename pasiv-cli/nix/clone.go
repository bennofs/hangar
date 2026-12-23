package pasivnix

import (
	"bytes"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// Shared by coordinator sessions. Defer the detached mount until the first
// cloned result. Clients and builders never receive a route to this file.
type cloneArena struct {
	once sync.Once
	file *os.File
}

func (s *Store) arenaMetadata() (e Extent) {
	load(s.State+"/clone-arena", &e)
	return
}

// The reader holds a shared GC lease. Only the small, immutable EROFS
// metadata needs a permanent reservation. Its single file aliases PMEM.
func (s *Store) openArena() *os.File {
	defer lock(s.State + "/clone-arena.lock")()
	data := image(map[string]*Object{
		prefix + "arena": {Tree: &Node{Kind: 'f', Size: s.capacity}},
	}, s.capacity)
	e := s.arenaMetadata()
	if e.Length == 0 {
		e = s.append(data)
		check(s.f.Sync())
		save(s.State+"/clone-arena", e)
	} else {
		volume := s.openMetadata()
		defer volume.Close()
		require(e.Length == int64(len(data)) && bytes.Equal(readMetadata(volume, e), data), "invalid clone arena metadata")
	}
	mount := s.lower(Layer{Meta: e, Data: s.capacity}, s.Volume)
	defer unix.Close(mount)
	fd := must(unix.Openat(mount, "arena", unix.O_RDONLY|unix.O_CLOEXEC, 0))
	var st unix.Statx_t
	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &st)
	if err != nil || st.Attributes&unix.STATX_ATTR_DAX == 0 || int64(st.Size) != s.capacity {
		unix.Close(fd)
		panic("clone arena requires DAX")
	}
	return os.NewFile(uintptr(fd), "arena")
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

// Map only the completed, revoked result. Drop its page references before
// releasing the GC lease, including on malformed input or validation failure.
func (s *Store) readClone(e Extent) (io.ReaderAt, func()) {
	require(e.Offset >= 2*block && e.Length >= 2*block && e.Offset%block == 0 && e.Length%block == 0 && e.Offset <= s.capacity-e.Length, "invalid clone extent")
	if a := s.arena; a != nil {
		a.once.Do(func() { safe(func() { a.file = s.openArena() }) })
		if a.file != nil {
			data, err := unix.Mmap(int(a.file.Fd()), e.Offset, int(e.Length), unix.PROT_READ, unix.MAP_SHARED)
			if err == nil {
				return mappedClone{e.Offset, data}, func() { check(unix.Munmap(data)) }
			}
		}
	}
	volume := s.openMetadata()
	return cloneReader{volume}, func() { volume.Close() }
}
