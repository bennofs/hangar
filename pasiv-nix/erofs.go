package pasivnix

import (
	"bytes"
	"golang.org/x/sys/unix"
	"sort"
)

type entry struct {
	name string
	nid  uint64
	kind byte
}

func directory(entries []entry) []byte {
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	var out bytes.Buffer
	for len(entries) > 0 {
		size, count := 0, 0
		for _, e := range entries {
			if size+12+len(e.name) > block {
				break
			}
			size += 12 + len(e.name)
			count++
		}
		require(count > 0, "directory entry too large")
		offset := 12 * count
		for _, e := range entries[:count] {
			var d [12]byte
			le.PutUint64(d[:], e.nid)
			le.PutUint16(d[8:], uint16(offset))
			d[10] = e.kind
			out.Write(d[:])
			offset += len(e.name)
		}
		for _, e := range entries[:count] {
			out.WriteString(e.name)
		}
		entries = entries[count:]
		if len(entries) > 0 {
			out.Write(make([]byte, block-size))
		}
	}
	return out.Bytes()
}

// A dm-linear device concatenates the returned metadata and arena[0:end].
// File block numbers therefore differ by a constant between generations.
func image(objects map[string]*Object, end int64) []byte {
	var inodes, payload []byte
	var offsets []int
	var add func(*Node, uint64) (uint64, byte)
	add = func(n *Node, parent uint64) (uint64, byte) {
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
		if inline > block-64 {
			inline = 0
		}
		if len(inodes)%block+64+inline > block {
			inodes = append(inodes, make([]byte, block-len(inodes)%block)...)
		}
		offsets = append(offsets, len(inodes))
		nid := uint64(len(inodes) / 32)
		inodes = append(inodes, make([]byte, 64+((inline+63)&^63))...)
		links := uint32(1)
		var mode uint16
		var kind byte
		var blob []byte
		size, start := n.Size, n.Offset/block
		switch n.Kind {
		case 'd':
			mode = unix.S_IFDIR | 0555
			kind = 2
			links = 2
			entries := []entry{{".", nid, 2}, {"..", parent, 2}}
			for _, child := range n.Children {
				id, t := add(child, nid)
				entries = append(entries, entry{string(child.Name), id, t})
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
			require(n.Offset%block == 0 && n.Offset+n.Size <= end, "invalid arena reference")
			mode = unix.S_IFREG | 0444
			if n.Kind == 'x' {
				mode |= 0111
			}
			kind = 1
		}
		format := uint16(1)
		if inline > 0 {
			require(len(blob) == inline, "invalid inline metadata length")
			format = 5 // extended inode, flat inline data
			size = int64(inline)
			copy(inodes[nid*32+64:], blob)
		} else if blob != nil {
			size = int64(len(blob))
			start = int64(len(payload) / block)
			payload = append(payload, blob...)
			payload = append(payload, make([]byte, align(size)-size)...)
		}
		b := inodes[nid*32:]
		le.PutUint16(b, format)
		le.PutUint16(b[4:], mode)
		le.PutUint64(b[8:], uint64(size))
		le.PutUint32(b[16:], uint32(start))
		le.PutUint32(b[20:], uint32(nid/2)+1)
		le.PutUint64(b[32:], 1)
		le.PutUint32(b[44:], links)
		return nid, kind
	}
	root := &Node{Kind: 'd'}
	for path, obj := range objects {
		child := *obj.Tree
		child.Name = []byte(path[len(prefix):])
		root.Children = append(root.Children, &child)
	}
	sort.Slice(root.Children, func(i, j int) bool { return bytes.Compare(root.Children[i].Name, root.Children[j].Name) < 0 })
	add(root, 0)
	payloadBlock := 1 + align(int64(len(inodes)))/block
	dataBlock := payloadBlock + int64(len(payload)/block)
	blocks := dataBlock + end/block
	require(blocks < 1<<32, "EROFS exceeds 32-bit block limit")
	for _, off := range offsets {
		b := inodes[off:]
		if le.Uint16(b) == 5 {
			continue
		}
		base := payloadBlock
		if le.Uint16(b[4:])&unix.S_IFMT == unix.S_IFREG {
			base = dataBlock
		}
		le.PutUint32(b[16:], le.Uint32(b[16:])+uint32(base))
	}
	buf := make([]byte, dataBlock*block)
	sb := buf[1024:]
	le.PutUint32(sb, 0xe0f5e1e2)
	le.PutUint32(sb[8:], 2)
	sb[12] = 12
	le.PutUint64(sb[16:], uint64(len(offsets)))
	le.PutUint64(sb[24:], 1)
	le.PutUint32(sb[36:], uint32(blocks))
	le.PutUint32(sb[40:], 1)
	copy(buf[block:], inodes)
	copy(buf[payloadBlock*block:], payload)
	return buf
}
