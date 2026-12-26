package pasivnix

import (
	"bytes"
	"crypto/sha256"
	"os"
	"unsafe"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Version of the volume layout and the views sent to clients.
const (
	volumeFormat = 2
	formatError  = "incompatible Pasiv Nix client, restart the VM to finish upgrading"
)

// Alternate two mutable slots, one on each side of the first block boundary.
// A torn or concurrently overwritten record fails its checksum. The root
// directory it references never changes.
const manifestSize = 2048

func manifestSlot(generation int) int64 { return manifestSize + int64(generation%2)*manifestSize }

type Manifest struct {
	Database   *databaseSeed `cbor:",omitempty"`
	Current    Release       `cbor:",omitempty"`
	Proposal   int           `cbor:",omitempty"`
	Round      int
	Generation int
	Root       Extent
}

func (s *Store) announce() {
	slot := make([]byte, manifestSize)
	data := must(cbor.Marshal(Manifest{s.Database, s.Current, s.Proposal, s.Round, s.Generation, s.Root}))
	require(len(data) <= manifestSize-36, "manifest overflow")
	le.PutUint32(slot[32:], uint32(len(data)))
	copy(slot[36:], data)
	sum := sha256.Sum256(slot[32:])
	copy(slot, sum[:])
	put(s.f, manifestSlot(s.Generation), slot)
	if s.Root.Length > 0 {
		// Only the aligned root inode number ever changes here, so a mount
		// sees either the previous directory or this one.
		put(s.f, superOffset, superblock(s.capacity, uint64(s.Root.Offset/inodeSlot)))
	}
	check(s.f.Sync())
}

// Other VMs can overwrite recycled blocks without invalidating our page
// cache. Stale metadata can omit live file blocks of a retained path.
// FADV_DONTNEED is advisory, so bypass the cache for all publication reads.
func (c Config) openMetadata() *os.File {
	return must(os.OpenFile(c.Volume, os.O_RDONLY|unix.O_DIRECT, 0))
}

// Garbage-collected memory with the address alignment that O_DIRECT needs.
func alignedBytes(n int64) []byte {
	buf := make([]byte, n+block-1)
	start := -uintptr(unsafe.Pointer(unsafe.SliceData(buf))) & (block - 1)
	return buf[start:][:n:n]
}

func readMetadata(volume *os.File, e Extent) []byte {
	// O_DIRECT requires aligned addresses and lengths. Only the logical
	// bytes belong to the record, even when the last block was reused.
	data := alignedBytes(align(e.Length))
	_, err := volume.ReadAt(data, e.Offset)
	check(err)
	return data[:e.Length:e.Length]
}

// A host clone can replace blocks already in the coordinator's readahead
// cache. Read the packed header, padding and payload through the same direct
// descriptor. The pack parser and NAR scanner issue unaligned reads.
type cloneReader struct{ volume *os.File }

func (r cloneReader) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	start := off &^ (block - 1)
	data := readMetadata(r.volume, Extent{start, off - start + int64(len(p))})
	return copy(p, data[off-start:]), nil
}

func (c Config) manifest() *Catalog {
	volume := c.openMetadata()
	defer volume.Close()
	buf := readMetadata(volume, Extent{0, 2 * block})
	var best Manifest
	for i := range 2 {
		b := buf[manifestSlot(i):][:manifestSize]
		sum := sha256.Sum256(b[32:])
		n := le.Uint32(b[32:])
		if !bytes.Equal(sum[:], b[:32]) || n > manifestSize-36 {
			continue
		}
		var m Manifest
		check(cbor.Unmarshal(b[36:36+n], &m))
		if m.Generation > best.Generation {
			best = m
		}
	}
	return &Catalog{Database: best.Database, Current: best.Current, Proposal: best.Proposal, Round: best.Round, Generation: best.Generation, Root: best.Root}
}
