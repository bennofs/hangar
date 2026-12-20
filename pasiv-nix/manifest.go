package main

import (
	"bytes"
	"crypto/sha256"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Alternate the only two mutable pages. A torn or concurrently overwritten
// record fails its checksum. The referenced layers never change.
type Manifest struct {
	Round      int
	Generation int
	Merged     Layer
	Deltas     []Layer
}

func (s *Store) announce() {
	slot := make([]byte, block)
	data := must(cbor.Marshal(Manifest{s.Round, s.Generation, s.Merged, s.Deltas}))
	require(len(data) <= block-36, "manifest overflow")
	le.PutUint32(slot[32:], uint32(len(data)))
	copy(slot[36:], data)
	sum := sha256.Sum256(slot[32:])
	copy(slot, sum[:])
	put(s.f, int64(s.Generation%2)*block, slot)
	check(s.f.Sync())
}
func (c Config) latest(since int) View {
	// Bypass guest page cache. A read of the previous publication must never
	// permanently hide a new generation posted by another VM.
	fd := must(unix.Open(c.Volume, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECT, 0))
	defer unix.Close(fd)
	buf := must(unix.Mmap(-1, 0, 2*block, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS))
	defer unix.Munmap(buf)
	require(must(unix.Pread(fd, buf, 0)) == len(buf), "short manifest read")
	var best Manifest
	for _, b := range [][]byte{buf[:block], buf[block:]} {
		sum := sha256.Sum256(b[32:])
		n := le.Uint32(b[32:])
		if !bytes.Equal(sum[:], b[:32]) || n > block-36 {
			continue
		}
		var m Manifest
		check(cbor.Unmarshal(b[36:36+n], &m))
		if m.Generation > best.Generation {
			best = m
		}
	}
	if best.Generation < since {
		return View{Generation: since}
	}
	return (&Catalog{Round: best.Round, Generation: best.Generation, Merged: best.Merged, Deltas: best.Deltas}).view(since)
}
