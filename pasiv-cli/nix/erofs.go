package pasivnix

import (
	"golang.org/x/sys/unix"
	"math"
	"os"
	"sort"
)

// The whole volume is one EROFS filesystem whose block numbers are raw
// arena blocks. An inode number is its byte position divided by 32, so an
// inode can live anywhere. Everything except the first two blocks is
// immutable while published:
//
//	block 0  1024: superblock
//	         1280: arena inode, one file covering the volume
//	         2048: manifest slot
//	block 1     0: manifest slot
const (
	superOffset = 1024
	arenaOffset = 1280
	rootOffset  = superOffset + 112 // 64-bit root inode number
	arenaName   = ".arena"
	inodeSlot   = 32
	inodeSize   = 64
	// The kernel resolves ".." through its dentries. A constant keeps the
	// first directory block unchanged when the root inode moves.
	parentNID = superOffset / inodeSlot

	layoutPlain  = 1        // extended inode, flat external data
	layoutInline = 5        // extended inode, flat inline data
	layoutRoot   = 1<<4 | 9 // extended inode, block map, no "." entry
)

type entry struct {
	name string
	nid  uint64
	kind byte
}

func (e entry) size() int { return 12 + len(e.name) }

// Encode one directory block. Names must be sorted and fit.
func dirBlock(entries []entry, pad bool) []byte {
	size := 0
	for _, e := range entries {
		size += e.size()
	}
	require(len(entries) > 0 && size <= block, "invalid directory block")
	out := make([]byte, size, block)
	offset := 12 * len(entries)
	for i, e := range entries {
		d := out[12*i:]
		le.PutUint64(d, e.nid)
		le.PutUint16(d[8:], uint16(offset))
		d[10] = e.kind
		offset += copy(out[offset:], e.name)
	}
	if pad {
		out = out[:block]
	}
	return out
}

func directory(entries []entry) []byte {
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	var out []byte
	for len(entries) > 0 {
		size, count := 0, 0
		for count < len(entries) && size+entries[count].size() <= block {
			size += entries[count].size()
			count++
		}
		out = append(out, dirBlock(entries[:count], count < len(entries))...)
		entries = entries[count:]
	}
	return out
}

func parseDirBlock(b []byte) []entry {
	first := int(le.Uint16(b[8:]))
	require(first >= 12 && first%12 == 0 && first < len(b), "invalid directory block")
	entries := make([]entry, first/12)
	for i := range entries {
		d := b[12*i:]
		start, end := int(le.Uint16(d[8:])), len(b)
		if i+1 < len(entries) {
			end = int(le.Uint16(b[12*(i+1)+8:]))
		} else {
			for end > start && b[end-1] == 0 {
				end--
			}
		}
		require(start >= first && start < end && end <= len(b), "invalid directory entry")
		entries[i] = entry{string(b[start:end]), le.Uint64(d), d[10]}
	}
	return entries
}

func putInode(b []byte, layout, mode uint16, size int64, start, ino, links uint32) {
	le.PutUint16(b, layout)
	le.PutUint16(b[4:], mode)
	le.PutUint64(b[8:], uint64(size))
	le.PutUint32(b[16:], start)
	le.PutUint32(b[20:], ino)
	le.PutUint64(b[32:], 1)
	le.PutUint32(b[44:], links)
}

func superblock(capacity int64, root uint64) []byte {
	buf := make([]byte, arenaOffset+inodeSize-superOffset)
	le.PutUint32(buf, 0xe0f5e1e2)
	le.PutUint32(buf[8:], 2) // nanosecond mtimes
	buf[12] = 12
	le.PutUint64(buf[16:], 1)
	le.PutUint64(buf[24:], 1)
	le.PutUint32(buf[36:], uint32(capacity/block))
	le.PutUint32(buf[80:], 0x84) // block maps, 64-bit root inode number
	le.PutUint64(buf[rootOffset-superOffset:], root)
	putInode(buf[arenaOffset-superOffset:], layoutPlain, unix.S_IFREG|0400, capacity, 0, 1, 1)
	return buf
}

// Each path owns one page-aligned metadata extent. Its fixed header leads
// from the root inode back to the registration and data extents:
//
//	header | inodes | external directories and symlinks | registration | extents
const (
	metaMagic  = 0x31305441544d4e50 // "PNMTAT01"
	metaHeader = inodeSize
)

type objectMeta struct {
	buf []byte
	// Positions that hold metadata-relative inode or block numbers.
	nids, blocks []int
	kind         byte
}

func (m *objectMeta) pad() {
	m.buf = append(m.buf, make([]byte, align(int64(len(m.buf)))-int64(len(m.buf)))...)
}

func objectImage(path string, o *Object) objectMeta {
	m := objectMeta{buf: make([]byte, metaHeader)}
	var payload []byte
	var external []int
	var add func(*Node, int) (int, byte)
	add = func(n *Node, parent int) (int, byte) {
		// Inline short directory listings and symlink targets in metadata.
		// Regular files always use aligned external blocks for DAX.
		inline := 0
		switch n.Kind {
		case 'd':
			inline = 2*12 + 3 // . and ..
			for _, child := range n.Children {
				inline += 12 + len(child.Name)
			}
		case 's':
			inline = len(n.Target)
		}
		if inline > block-inodeSize {
			inline = 0
		}
		if len(m.buf)%block+inodeSize+inline > block {
			m.pad()
		}
		pos := len(m.buf)
		m.buf = append(m.buf, make([]byte, inodeSize+((inline+63)&^63))...)
		links := uint32(1)
		var mode uint16
		var kind byte
		var blob []byte
		switch n.Kind {
		case 'd':
			mode = unix.S_IFDIR | 0555
			kind = 2
			links = 2
			entries := []entry{{".", uint64(pos / inodeSlot), 2}, {"..", uint64(parent / inodeSlot), 2}}
			for _, child := range n.Children {
				at, t := add(child, pos)
				entries = append(entries, entry{string(child.Name), uint64(at / inodeSlot), t})
				if t == 2 {
					links++
				}
			}
			blob = directory(entries)
		case 's':
			mode = unix.S_IFLNK | 0777
			kind = 7
			blob = n.Target
		default:
			require(n.Offset%block == 0 && n.Offset >= 0 && n.Size >= 0 && n.Offset+n.Size <= math.MaxUint32*block, "invalid arena reference")
			mode = unix.S_IFREG | 0444
			if n.Kind == 'x' {
				mode |= 0111
			}
			kind = 1
		}
		b := m.buf[pos:]
		ino := uint32(pos/inodeSize) + 1
		at := pos + inodeSize
		switch {
		case blob == nil:
			putInode(b, layoutPlain, mode, n.Size, uint32(n.Offset/block), ino, links)
			return pos, kind
		case inline > 0:
			require(len(blob) == inline, "invalid inline metadata length")
			putInode(b, layoutInline, mode, int64(inline), 0, ino, links)
			copy(m.buf[at:], blob)
		default:
			putInode(b, layoutPlain, mode, int64(len(blob)), uint32(len(payload)/block), ino, links)
			external = append(external, pos+16)
			at = -1 - len(payload)
			payload = append(payload, blob...)
			payload = append(payload, make([]byte, align(int64(len(payload)))-int64(len(payload)))...)
		}
		if kind == 2 {
			// Directory blocks start with their entry table.
			for start := 0; start < len(blob); start += block {
				for i := 0; i < int(le.Uint16(blob[start+8:])); i += 12 {
					if at >= 0 {
						m.nids = append(m.nids, at+start+i)
					} else {
						m.nids = append(m.nids, at-start-i)
					}
				}
			}
		}
		return pos, kind
	}
	// A path is its own parent. Publishing never rewrites its metadata.
	root, kind := add(o.Tree, metaHeader)
	require(root == metaHeader, "misplaced root inode")
	m.kind = kind

	base := len(m.buf)
	if len(payload) > 0 {
		m.pad()
		base = len(m.buf)
		m.buf = append(m.buf, payload...)
	}
	for _, at := range external {
		le.PutUint32(m.buf[at:], le.Uint32(m.buf[at:])+uint32(base/block))
	}
	m.blocks = external
	for i, at := range m.nids {
		if at < 0 {
			m.nids[i] = base - 1 - at
		}
	}
	db := registration(map[string]*Object{path: o})
	data := Trees{path: o.Tree}.blocks()
	head := len(m.buf)
	m.buf = append(m.buf, db...)
	for _, e := range data {
		m.buf = le.AppendUint64(m.buf, uint64(e.Offset))
		m.buf = le.AppendUint64(m.buf, uint64(e.Length))
	}
	m.pad()
	for i, v := range []uint64{metaMagic, uint64(len(m.buf)), uint64(head), uint64(len(db)), uint64(len(data))} {
		le.PutUint64(m.buf[8*i:], v)
	}
	return m
}

// Move the relative inode and block numbers to the reserved position.
func (m objectMeta) place(pos int64) []byte {
	for _, at := range m.nids {
		le.PutUint64(m.buf[at:], le.Uint64(m.buf[at:])+uint64(pos/inodeSlot))
	}
	for _, at := range m.blocks {
		le.PutUint32(m.buf[at:], le.Uint32(m.buf[at:])+uint32(pos/block))
	}
	return m.buf
}

func metaNID(meta Extent) uint64 { return uint64(meta.Offset+metaHeader) / inodeSlot }

// What a client needs to keep or restore a path without the catalog.
type placed struct {
	NID     uint64
	Extents []Extent // data and metadata
}

func readObject(volume *os.File, nid uint64) (placed, []byte) {
	pos := int64(nid)*inodeSlot - metaHeader
	require(nid < 1<<40 && pos >= 2*block && pos%block == 0, "invalid store inode")
	b := readMetadata(volume, Extent{pos, block})
	size := int64(le.Uint64(b[8:]))
	require(le.Uint64(b) == metaMagic && size >= block && size%block == 0 && size <= maxMetadata*2, "invalid store metadata")
	if size > block {
		b = append(b, readMetadata(volume, Extent{pos + block, size - block})...)
	}
	head, db, count := le.Uint64(b[16:]), le.Uint64(b[24:]), le.Uint64(b[32:])
	n := uint64(size)
	require(head <= n && db <= n-head && count <= (n-head-db)/16, "invalid store metadata")
	p := placed{NID: nid, Extents: []Extent{{pos, size}}}
	list := b[head+db:]
	for i := range count {
		e := Extent{int64(le.Uint64(list[16*i:])), int64(le.Uint64(list[16*i+8:]))}
		require(e.Offset >= 2*block && e.Offset%block == 0 && e.Length > 0 && e.Length%block == 0 && e.Offset <= 1<<44-e.Length, "invalid store extent")
		p.Extents = append(p.Extents, e)
	}
	p.Extents = ranges(p.Extents)
	return p, b[head : head+db]
}
