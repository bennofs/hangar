package pasivnix

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Run only on a blank disposable guest PMEM device. Both readers scan the
// same packed bytes and include per-result open/map and teardown costs.
func BenchmarkClone(b *testing.B) {
	if os.Getenv("PN_DISPOSABLE_GUEST") != "1" || !strings.Contains(string(must(os.ReadFile("/proc/cmdline"))), "pn.clone") {
		b.Skip("needs disposable PMEM")
	}
	s := openStore(Config{State: b.TempDir(), Volume: "/dev/pmem0"})
	defer s.f.Close()
	arena := &cloneArena{}
	s.arena = arena
	s.publish(map[string]*Object{testPath("a", "first"): s.local("/etc/passwd")})
	start := time.Now()
	check(s.openArena().Close())
	b.Log("detached mount", time.Since(start))
	refs := map[string]string{strings.Repeat("a", 32): "ref"}
	for _, tc := range []struct {
		name        string
		files, size int
	}{
		{"small", 1, 1023}, {"tree", 1024, 3145}, {"large", 1, 32 << 20},
	} {
		dir := b.TempDir()
		for i := range tc.files {
			check(os.WriteFile(fmt.Sprintf("%s/%04d", dir, i), make([]byte, tc.size), 0644))
		}
		f := must(os.CreateTemp(b.TempDir(), "pack"))
		length := pack(f, []string{dir})
		e := Extent{s.reserve(length), length}
		put(s.f, e.Offset, readAt(f, 0, length))
		check(s.f.Sync())
		check(f.Close())
		var want string
		for _, method := range []string{"direct", "dax"} {
			s.arena = nil
			if method == "dax" {
				s.arena = arena
			}
			b.Run(tc.name+"/"+method, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					reader, release := s.readClone(e)
					if _, mapped := reader.(mappedClone); mapped != (method == "dax") {
						release()
						b.Fatal("unexpected reader")
					}
					tree := unpack(reader, e.Offset, e.Length, 1)[0]
					hash := inspect(reader, tree, refs).Hash
					release()
					if want == "" {
						want = hash
					}
					if hash != want {
						b.Fatal("different NAR hash")
					}
				}
			})
		}
	}
}
