package pasivnix

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
)

// Each path fills its share of the reservation for the whole closure. Block
// padding can exceed it. Then large files get their own contiguous extent and
// small ones share a spill extent across paths. No extent has two writers.
type narArena struct {
	s               *Store
	next, end       int64
	spill, spillEnd int64
	buf             []byte // block-aligned for direct I/O
}

func (a *narArena) allocate(size int64) int64 {
	n := align(size)
	if n <= a.end-a.next {
		pos := a.next
		a.next += n
		return pos
	}
	if n >= 128<<10 {
		return a.s.reserve(n)
	}
	if n > a.spillEnd-a.spill {
		a.spill = a.s.reserve(1 << 20)
		a.spillEnd = a.spill + 1<<20
	}
	pos := a.spill
	a.spill += n
	return pos
}

// Parse only canonical NAR encodings so the digest of the input is also the
// digest of the tree that will be exposed via EROFS. Never extract filenames
// into the coordinator's filesystem.
type narReader struct {
	*narArena
	out             *os.File
	in              *io.LimitedReader
	nodes, metadata int
}

func (r *narReader) length() int64 {
	var raw [8]byte
	must(io.ReadFull(r.in, raw[:]))
	n := int64(le.Uint64(raw[:]))
	require(n >= 0 && n <= r.in.N, "invalid NAR length")
	return n
}
func (r *narReader) padding(n int64) {
	var b [8]byte
	must(io.ReadFull(r.in, b[:(-n)&7]))
	require(b == [8]byte{}, "invalid NAR padding")
}
func (r *narReader) word(limit int) string {
	n := r.length()
	require(n <= int64(limit), "oversized NAR field")
	b := make([]byte, n)
	must(io.ReadFull(r.in, b))
	r.padding(n)
	return string(b)
}
func (r *narReader) expect(s string) {
	require(r.word(len(s)) == s, "unexpected NAR token")
}
func (r *narReader) node(depth int, name string) *Node {
	r.nodes++
	r.metadata += len(name) + 32
	require(depth <= 128 && r.nodes <= 1_000_000 && r.metadata <= maxMetadata, "oversized NAR tree")
	n := &Node{Name: []byte(name)}
	r.expect("(")
	r.expect("type")
	switch r.word(9) {
	case "directory":
		n.Kind = 'd'
		last := ""
		for {
			key := r.word(5)
			if key == ")" {
				return n
			}
			require(key == "entry", "invalid NAR directory")
			r.expect("(")
			r.expect("name")
			child := r.word(255)
			require(child > last && child != "." && child != ".." && !bytes.ContainsAny([]byte(child), "/\x00"), "invalid NAR entry")
			last = child
			r.expect("node")
			n.Children = append(n.Children, r.node(depth+1, child))
			r.expect(")")
		}
	case "symlink":
		n.Kind = 's'
		r.expect("target")
		n.Target = []byte(r.word(block - 1))
		r.metadata += len(n.Target)
		require(len(n.Target) > 0 && bytes.IndexByte(n.Target, 0) < 0 && r.metadata <= maxMetadata, "invalid NAR symlink")
	case "regular":
		n.Kind = 'f'
		key := r.word(10)
		if key == "executable" {
			n.Kind = 'x'
			r.expect("")
			key = r.word(8)
		}
		require(key == "contents", "invalid NAR file")
		n.Size = r.length()
		if n.Size > 0 {
			n.Offset = r.allocate(n.Size)
			if r.buf == nil {
				r.buf = alignedBytes(256 << 10)
			}
			for off := int64(0); off < n.Size; off += int64(len(r.buf)) {
				k := min(int64(len(r.buf)), n.Size-off)
				must(io.ReadFull(r.in, r.buf[:k]))
				clear(r.buf[k:align(k)])
				put(r.out, n.Offset+off, r.buf[:align(k)])
			}
		}
		r.padding(n.Size)
	default:
		panic("invalid NAR type")
	}
	r.expect(")")
	return n
}

// Bypass the page cache: publishing syncs the whole volume, so buffered
// writes would make every commit wait for unrelated transfers in progress.
func (a *narArena) read(src io.Reader, info cachePath) *Object {
	require(info.NarSize > 0 && info.NarSize <= 1<<44, "invalid NAR size")
	out, _ := openDirect(a.s.Volume, os.O_WRONLY)
	defer out.Close()
	h := sha256.New()
	r := narReader{narArena: a, out: out, in: &io.LimitedReader{R: io.TeeReader(src, h), N: info.NarSize}}
	r.expect("nix-archive-1")
	tree := r.node(0, "")
	require(r.in.N == 0, "trailing NAR bytes")
	digest := h.Sum(nil)
	require(info.NarHash == "sha256-"+base64.StdEncoding.EncodeToString(digest), "cached NAR hash mismatch")
	return &Object{Tree: tree, Hash: hex.EncodeToString(digest), Size: info.NarSize, Refs: info.References}
}
