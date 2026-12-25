package pasivnix

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/fxamacker/cbor/v2"
)

const block = 4096
const maxMetadata = 64 << 20
const magic = "PNPACK01"
const prefix = "/nix/store/"

var le = binary.LittleEndian

// Each command serves exactly one session. A failed invariant aborts the
// session and unwinds its locks and temporary resources before main exits.
func check(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, msg string) {
	if !ok {
		panic(fmt.Errorf("%s", msg))
	}
}
func must[T any](v T, err error) T { check(err); return v }
func align(n int64) int64          { return (n + block - 1) & -block }
func readAt(f io.ReaderAt, off, n int64) []byte {
	if m, ok := f.(mappedClone); ok {
		return m.slice(off, n)
	}
	b := make([]byte, n)
	_, err := f.ReadAt(b, off)
	check(err)
	return b
}
func put(f *os.File, off int64, b []byte) { _, err := f.WriteAt(b, off); check(err) }

type Node struct {
	Name     []byte  `cbor:"0,keyasint,omitempty"`
	Kind     byte    `cbor:"1,keyasint"`
	Offset   int64   `cbor:"2,keyasint,omitempty"`
	Size     int64   `cbor:"3,keyasint,omitempty"`
	Target   []byte  `cbor:"4,keyasint,omitempty"`
	Children []*Node `cbor:"5,keyasint,omitempty"`
}

// Only the order of the roots is on the wire. The coordinator assigns names.
func pack(f *os.File, paths []string) int64 {
	return packAt(f, 0, paths)
}

func packAt(f *os.File, base int64, paths []string) int64 {
	require(base >= 0 && base%block == 0, "unaligned pack base")
	pos := int64(block)
	var visit func(string, string) *Node
	visit = func(path, name string) *Node {
		n := &Node{Name: []byte(name)}
		info := must(os.Lstat(path))
		switch {
		case info.IsDir():
			n.Kind = 'd'
			for _, e := range must(os.ReadDir(path)) {
				n.Children = append(n.Children, visit(filepath.Join(path, e.Name()), e.Name()))
			}
		case info.Mode()&os.ModeSymlink != 0:
			n.Kind = 's'
			n.Target = []byte(must(os.Readlink(path)))
		default:
			require(info.Mode().IsRegular(), "unsupported special file")
			n.Kind = 'f'
			if info.Mode()&0100 != 0 {
				n.Kind = 'x'
			}
			n.Offset = pos
			n.Size = info.Size()
			src := must(os.Open(path))
			defer src.Close()
			must(io.CopyN(io.NewOffsetWriter(f, base+pos), src, n.Size))
			pos += n.Size
			put(f, base+pos, make([]byte, align(pos)-pos))
			pos = align(pos)
		}
		return n
	}
	var roots []*Node
	for _, p := range paths {
		roots = append(roots, visit(p, ""))
	}
	meta := must(cbor.Marshal(roots))
	size := int64(len(meta))
	require(size <= maxMetadata, "metadata too large")
	put(f, base+pos, meta)
	put(f, base+pos+size, make([]byte, align(size)-size))
	header := make([]byte, block)
	copy(header, magic)
	le.PutUint64(header[8:], uint64(pos))
	le.PutUint64(header[16:], uint64(size))
	total := pos + align(size)
	le.PutUint64(header[24:], uint64(total))
	put(f, base, header)
	return total
}

func packedLength(h []byte, isFetch bool, max int64) int64 {
	require(len(h) >= 56, "short packed header")
	if isFetch {
		size := int64(le.Uint64(h[0:8]))
		total := int64(le.Uint64(h[48:56]))
		require(size > 0 && size <= maxSourceNAR && total == block+align(size) && total >= 2*block && total <= max, "invalid fetch header")
		return total
	}
	end := int64(le.Uint64(h[8:16]))
	size := int64(le.Uint64(h[16:24]))
	total := int64(le.Uint64(h[24:32]))
	require(string(h[:8]) == magic && size > 0 && size <= maxMetadata && end >= block && end%block == 0 && total == end+align(size) && total >= 2*block && total <= max, "invalid packed header")
	return total
}

var decoder = must(cbor.DecOptions{
	MaxNestedLevels: 260, MaxArrayElements: 1_000_000, MaxMapPairs: 16,
	DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
	TagsMd: cbor.TagsForbidden, ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
}.DecMode())

func unpack(f io.ReaderAt, base, length int64, count int) []*Node {
	require(base >= 0 && base%block == 0 && length >= 2*block && length <= 1<<44 && base <= 1<<44-length, "invalid extent")
	h := readAt(f, base, 32)
	end := int64(le.Uint64(h[8:]))
	size := int64(le.Uint64(h[16:]))
	total := int64(le.Uint64(h[24:]))
	require(string(h[:8]) == magic && size > 0 && size <= maxMetadata && end >= block && end%block == 0 && end == length-align(size) && total == length, "invalid header")
	var roots []*Node
	check(decoder.Unmarshal(readAt(f, base+end, size), &roots))
	require(len(roots) == count, "wrong output count")
	cursor := int64(block)
	remaining := 1_000_000
	var visit func(*Node, int)
	visit = func(n *Node, depth int) {
		remaining--
		require(n != nil && depth <= 128 && remaining >= 0, "invalid tree")
		require(n.Kind == 'd' || len(n.Children) == 0, "unexpected children")
		require(n.Kind == 's' || len(n.Target) == 0, "unexpected target")
		if n.Kind != 'f' && n.Kind != 'x' {
			require(n.Offset == 0 && n.Size == 0, "unexpected data")
		}
		switch n.Kind {
		case 'd':
			var last []byte
			for _, child := range n.Children {
				require(child != nil, "null child")
				name := child.Name
				require(len(name) <= 255 && bytes.Compare(last, name) < 0 && string(name) != "." && string(name) != ".." && !bytes.ContainsAny(name, "/\x00"), "invalid entry name")
				last = name
				visit(child, depth+1)
			}
		case 's':
			require(len(n.Target) > 0 && len(n.Target) < block && bytes.IndexByte(n.Target, 0) < 0, "invalid symlink")
		case 'f', 'x':
			require(n.Offset == cursor && n.Size >= 0 && n.Size <= end-cursor, "invalid data range")
			n.Offset += base
			cursor += align(n.Size)
			pad := readAt(f, n.Offset+n.Size, align(n.Size)-n.Size)
			for _, b := range pad {
				require(b == 0, "nonzero padding")
			}
		default:
			panic("unknown entry type")
		}
	}
	for _, n := range roots {
		visit(n, 0)
		require(len(n.Name) == 0, "named output")
	}
	require(cursor == end, "unclaimed file data")
	return roots
}

const alphabet = "0123456789abcdfghijklmnpqrsvwxyz"

var base32Byte = func() (b [256]bool) {
	for _, c := range []byte(alphabet) {
		b[c] = true
	}
	return
}()

// Scan the same byte stream Nix hashes, retaining partial references across writes.
type scanner struct {
	out        io.Writer
	size       int64
	candidates map[string]string
	found      map[string]bool
	window     [64]byte
	run        int
}

func (s *scanner) Write(p []byte) (int, error) {
	s.size += int64(len(p))
	if len(s.candidates) > 0 {
		for _, c := range p {
			if !base32Byte[c] {
				s.run = 0
				continue
			}
			i := s.run % 32
			s.window[i] = c
			s.window[i+32] = c
			s.run++
			if s.run >= 32 {
				if path := s.candidates[string(s.window[i+1:i+33])]; path != "" {
					s.found[path] = true
				}
			}
		}
	}
	return s.out.Write(p)
}
func (s *scanner) word(b string) {
	check(binary.Write(s, le, uint64(len(b))))
	must(io.WriteString(s, b))
	must(s.Write(make([]byte, -len(b)&7)))
}
func writeContents(w io.Writer, f io.ReaderAt, n *Node) {
	if m, ok := f.(mappedClone); ok {
		must(w.Write(m.slice(n.Offset, n.Size)))
		return
	}
	must(io.CopyN(w, io.NewSectionReader(f, n.Offset, n.Size), n.Size))
}
func (s *scanner) node(f io.ReaderAt, n *Node) {
	w := s.word
	w("(")
	w("type")
	switch n.Kind {
	case 'd':
		w("directory")
		for _, c := range n.Children {
			w("entry")
			w("(")
			w("name")
			w(string(c.Name))
			w("node")
			s.node(f, c)
			w(")")
		}
	case 's':
		w("symlink")
		w("target")
		w(string(n.Target))
	default:
		w("regular")
		if n.Kind == 'x' {
			w("executable")
			w("")
		}
		w("contents")
		check(binary.Write(s, le, n.Size))
		writeContents(s, f, n)
		must(s.Write(make([]byte, -n.Size&7)))
	}
	w(")")
}
func inspect(f io.ReaderAt, n *Node, refs map[string]string) *Object {
	h := sha256.New()
	s := scanner{out: h, candidates: refs, found: map[string]bool{}}
	s.word("nix-archive-1")
	s.node(f, n)
	obj := &Object{Tree: n, Hash: fmt.Sprintf("%x", h.Sum(nil)), Size: s.size}
	for p := range s.found {
		obj.Refs = append(obj.Refs, p)
	}
	sort.Strings(obj.Refs)
	return obj
}
func flat(f io.ReaderAt, n *Node, h hash.Hash) []byte {
	require(n.Kind == 'f', "expected non-executable regular file")
	writeContents(h, f, n)
	return h.Sum(nil)
}
