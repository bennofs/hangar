package pasivnix

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// The root directory lists every published path. Its inode is followed by a
// map with the address of each 4 KiB directory block. An update writes the
// blocks whose names changed and a new inode with its map. All other blocks
// are shared with the previous version, so readers find the changes by
// comparing two maps.
type rootBlock struct {
	first string
	addr  int64 // zero until placed
	data  []byte
}

type rootDir struct {
	meta   Extent // inode and block map
	blocks []rootBlock
}

func newRoot() *rootDir {
	return &rootDir{blocks: splitBlocks([]entry{{"..", parentNID, 2}, {arenaName, arenaOffset / inodeSlot, 1}})}
}

// Leave room for insertions whenever a block overflows, so random names
// don't split it again right away.
func splitBlocks(entries []entry) (blocks []rootBlock) {
	total := 0
	for _, e := range entries {
		total += e.size()
	}
	limit := block
	if total > block {
		limit = total/(total/(block*3/4)+1) + 1
	}
	for len(entries) > 0 {
		size, count := 0, 0
		for count < len(entries) && size < limit && size+entries[count].size() <= block {
			size += entries[count].size()
			count++
		}
		blocks = append(blocks, rootBlock{first: entries[0].name, data: dirBlock(entries[:count], true)})
		entries = entries[count:]
	}
	return
}

// Return a copy without the removed names and with the added entries.
// Unchanged blocks keep their address.
func (r *rootDir) edit(remove map[string]bool, add []entry) *rootDir {
	type change struct {
		entry
		drop bool
	}
	var changes []change
	for name := range remove {
		changes = append(changes, change{entry{name: name}, true})
	}
	for _, e := range add {
		changes = append(changes, change{e, false})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].name < changes[j].name })
	next := &rootDir{blocks: make([]rootBlock, 0, len(r.blocks)+1)}
	for i, b := range r.blocks {
		n := len(changes)
		if i+1 < len(r.blocks) {
			n = sort.Search(n, func(j int) bool { return changes[j].name >= r.blocks[i+1].first })
		}
		if n == 0 {
			next.blocks = append(next.blocks, b)
			continue
		}
		old := parseDirBlock(b.data)
		merged := make([]entry, 0, len(old)+n)
		for _, c := range changes[:n] {
			for len(old) > 0 && old[0].name < c.name {
				merged = append(merged, old[0])
				old = old[1:]
			}
			if found := len(old) > 0 && old[0].name == c.name; found || c.drop {
				require(found && c.drop, "inconsistent root directory: "+c.name)
				old = old[1:]
				continue
			}
			merged = append(merged, c.entry)
		}
		next.blocks = append(next.blocks, splitBlocks(append(merged, old...))...)
		changes = changes[n:]
	}
	return next
}

// Collections can leave many sparse blocks behind.
func (r *rootDir) compact() *rootDir {
	var entries []entry
	used := 0
	for _, b := range r.blocks {
		entries = append(entries, parseDirBlock(b.data)...)
	}
	for _, e := range entries {
		used += e.size()
	}
	if len(r.blocks) < 4 || used*2 > len(r.blocks)*block {
		return r
	}
	return &rootDir{blocks: splitBlocks(entries)}
}

func (r *rootDir) releases() (names []string) {
	for _, b := range r.blocks {
		if !strings.HasPrefix(b.first, ".") {
			break
		}
		for _, e := range parseDirBlock(b.data) {
			if strings.HasPrefix(e.name, releasePrefix) {
				names = append(names, e.name)
			}
		}
	}
	return
}

func (r *rootDir) metaLength() int64 { return int64(inodeSize + 4*len(r.blocks)) }

// Bytes needed for the inode, the map and all new blocks.
func (r *rootDir) size() int64 {
	size := align(r.metaLength())
	for _, b := range r.blocks {
		if b.addr == 0 {
			size += block
		}
	}
	return size
}

func (r *rootDir) place(pos int64) []byte {
	out := make([]byte, r.size())
	r.meta = Extent{pos, r.metaLength()}
	putInode(out, layoutRoot, unix.S_IFDIR|0555, int64(len(r.blocks))*block, 0, 1, 1)
	next := align(r.metaLength())
	for i := range r.blocks {
		b := &r.blocks[i]
		if b.addr == 0 {
			b.addr = pos + next
			next += int64(copy(out[next:], b.data))
		}
		le.PutUint32(out[inodeSize+4*i:], uint32(b.addr/block))
	}
	return out
}

func (r *rootDir) extents() []Extent {
	xs := []Extent{{r.meta.Offset, align(r.meta.Length)}}
	for _, b := range r.blocks {
		xs = append(xs, Extent{b.addr, block})
	}
	return ranges(xs)
}

func readRootMap(volume *os.File, meta Extent) []int64 {
	require(meta.Offset >= 2*block && meta.Offset%block == 0 && meta.Length > inodeSize && meta.Length <= maxMetadata && meta.Length%4 == 0, "invalid root directory")
	b := readMetadata(volume, meta)
	count := (meta.Length - inodeSize) / 4
	require(le.Uint16(b) == layoutRoot && le.Uint64(b[8:]) == uint64(count*block), "invalid root inode")
	addrs := make([]int64, count)
	for i := range addrs {
		addrs[i] = int64(le.Uint32(b[inodeSize+4*i:])) * block
		require(addrs[i] >= 2*block, "invalid root block")
	}
	return addrs
}

// Blocks written together are adjacent. Read each run at once.
func readRootBlocks(volume *os.File, addrs []int64, visit func(addr int64, data []byte)) {
	var runs []Extent
	for _, a := range addrs {
		runs = append(runs, Extent{a, block})
	}
	for _, run := range ranges(runs) {
		data := readMetadata(volume, run)
		for off := int64(0); off < run.Length; off += block {
			visit(run.Offset+off, data[off:off+block:off+block])
		}
	}
}

func readRoot(volume *os.File, meta Extent) *rootDir {
	r := &rootDir{meta: meta}
	data := map[int64][]byte{}
	addrs := readRootMap(volume, meta)
	readRootBlocks(volume, addrs, func(addr int64, b []byte) { data[addr] = b })
	for _, a := range addrs {
		b := data[a]
		r.blocks = append(r.blocks, rootBlock{parseDirBlock(b)[0].name, a, b})
	}
	return r
}

// Published paths by full name. Dotted entries are for direct mounts only.
func (names pathNIDs) add(b []byte) {
	for _, e := range parseDirBlock(b) {
		if !strings.HasPrefix(e.name, ".") {
			pathName(prefix + e.name)
			names[prefix+e.name] = e.nid
		}
	}
}

type pathNIDs map[string]uint64

// Compare two versions. Both must still be allocated: a client holds its
// installed root until it reports a later round. Paths whose inode number
// changed appear in both results. An empty extent has no paths.
func rootChanges(volume *os.File, old, next Extent) (added, removed pathNIDs) {
	added, removed = pathNIDs{}, pathNIDs{}
	if old == next {
		return
	}
	load := func(e Extent) []int64 {
		if e.Length == 0 {
			return nil
		}
		return readRootMap(volume, e)
	}
	before, after := load(old), load(next)
	only := func(xs, ys []int64) (out []int64) {
		shared := map[int64]bool{}
		for _, y := range ys {
			shared[y] = true
		}
		for _, x := range xs {
			if !shared[x] {
				out = append(out, x)
			}
		}
		return
	}
	readRootBlocks(volume, only(after, before), func(_ int64, b []byte) { added.add(b) })
	readRootBlocks(volume, only(before, after), func(_ int64, b []byte) { removed.add(b) })
	for p, nid := range removed {
		if added[p] == nid {
			delete(added, p)
			delete(removed, p)
		}
	}
	return
}

// The publication lock or the exclusive GC lease guards the cached copy.
func (s *Store) root() *rootDir {
	if s.Root.Length == 0 {
		return newRoot()
	}
	if r := s.publisher.root; r != nil && r.meta == s.Root {
		return r
	}
	volume := s.openMetadata()
	defer volume.Close()
	s.publisher.root = readRoot(volume, s.Root)
	return s.publisher.root
}

// Write metadata for new paths, extra directories and the next root with a
// single allocation. The caller flushes the volume before committing.
func (s *Store) updateRoot(fresh map[string]*Object, remove map[string]bool, release *Release) {
	if s.Root.Length > 0 && len(fresh) == 0 && len(remove) == 0 && release == nil {
		return
	}
	paths := slices.Sorted(maps.Keys(fresh))
	images := make([]objectMeta, len(paths))
	var size int64
	for i, p := range paths {
		images[i] = objectImage(p, fresh[p])
		size += int64(len(images[i].buf))
	}
	old := s.root()
	entries := func(pos int64) []entry {
		out := make([]entry, 0, len(paths)+1)
		for i, p := range paths {
			n := int64(len(images[i].buf))
			fresh[p].Meta = Extent{pos, n}
			out = append(out, entry{p[len(prefix):], metaNID(fresh[p].Meta), images[i].kind})
			pos += n
		}
		if release != nil {
			out = append(out, entry{release.directory(), uint64(release.Meta.Offset / inodeSlot), 2})
		}
		return out
	}
	// The layout depends on names only. Size it before reserving space.
	next := func(pos int64) *rootDir {
		r := old.edit(remove, entries(pos))
		if len(remove) > 0 {
			r = r.compact()
		}
		return r
	}
	pos := s.reserve(size + next(0).size())
	buf := make([]byte, 0, size)
	for _, m := range images {
		buf = append(buf, m.place(pos+int64(len(buf)))...)
	}
	root := next(pos)
	buf = append(buf, root.place(pos+size)...)
	put(s.f, pos, buf)
	s.Root, s.publisher.root = root.meta, root
}

// Preboot shows this directory at /nix/store until the client installs a view.
const releasePrefix = ".release-"

func (r Release) directory() string { return releasePrefix + fmt.Sprint(r.Meta.Offset) }

func (s *Store) releaseDirectory(paths map[string]bool) Extent {
	var entries []entry
	for p := range paths {
		o := s.Objects[p]
		kind := map[byte]byte{'d': 2, 's': 7}[o.Tree.Kind]
		if kind == 0 {
			kind = 1
		}
		entries = append(entries, entry{p[len(prefix):], metaNID(o.Meta), kind})
	}
	entries = append(entries, entry{"..", parentNID, 2})
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	dir := &rootDir{blocks: splitBlocks(entries)}
	size := dir.size()
	pos := s.reserve(size)
	put(s.f, pos, dir.place(pos))
	return Extent{pos, size}
}
