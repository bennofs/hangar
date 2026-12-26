package pasivnix

import (
	"fmt"
	"maps"
	"math/rand"
	"testing"
	"time"
)

func randomPath(r *rand.Rand) string {
	name := make([]byte, 32)
	for i := range name {
		name[i] = "0123456789abcdfghijklmnpqrsvwxyz"[r.Intn(32)]
	}
	return prefix + string(name) + "-" + "package-1.2.3-with-a-long-name"[:1+r.Intn(29)]
}

// Compare random publications and collections with a plain map. Clients
// diff arbitrary pairs of versions, like after missing some of them.
func TestRootDirectory(t *testing.T) {
	s := fixture(t)
	r := rand.New(rand.NewSource(1))
	want := pathNIDs{}
	versions := []pathNIDs{{}}
	roots := []Extent{{}}
	for step := range 60 {
		fresh, dead := map[string]*Object{}, map[string]bool{}
		if step%9 == 8 {
			for p := range want {
				if r.Intn(4) > 0 {
					dead[p[len(prefix):]] = true
					delete(want, p)
				}
			}
		} else {
			for range r.Intn(200) + 1 {
				fresh[randomPath(r)] = &Object{Tree: &Node{Kind: 's', Target: []byte("target")}}
			}
		}
		before := map[int64]bool{}
		for _, b := range s.root().blocks {
			before[b.addr] = true
		}
		s.updateRoot(fresh, dead, nil)
		for p, o := range fresh {
			want[p] = metaNID(o.Meta)
		}
		// Small updates of a large directory must not rewrite the rest.
		changed := 0
		for _, b := range s.root().blocks {
			if !before[b.addr] {
				changed++
			}
		}
		if len(dead) == 0 && changed > 2*len(fresh)+1 {
			t.Fatalf("%d additions rewrote %d of %d blocks", len(fresh), changed, len(s.root().blocks))
		}
		if len(dead) > 0 && int64(len(s.root().blocks)) > 4 {
			used := 0
			for _, b := range s.root().blocks {
				for _, e := range parseDirBlock(b.data) {
					used += e.size()
				}
			}
			if used*2 < len(s.root().blocks)*block {
				t.Fatal("sparse directory after collection")
			}
		}
		roots = append(roots, s.Root)
		versions = append(versions, maps.Clone(want))
		s.publisher.root = nil // read it back from the volume
		i, j := r.Intn(len(roots)), len(roots)-1
		if step%2 == 0 {
			i = j - 1
		}
		added, removed := rootChanges(s.f, roots[i], roots[j])
		for p, nid := range versions[j] {
			if old := versions[i][p]; old == nid && added[p] == 0 {
				continue
			} else if added[p] != nid || old == nid {
				t.Fatal("wrong addition", p)
			}
			delete(added, p)
		}
		for p, nid := range versions[i] {
			if versions[j][p] != nid && removed[p] != nid {
				t.Fatal("wrong removal", p)
			}
			delete(removed, p)
		}
		if len(added)+len(removed) != 0 {
			t.Fatal("unexpected changes", added, removed)
		}
	}
	rejected(t, func() { s.root().edit(map[string]bool{"absent": true}, nil) })
}

// Volumes from before the shared filesystem have catalog entries without
// metadata. Upgrading adds it without moving any data.
func TestVolumeUpgrade(t *testing.T) {
	s := fixture(t)
	a, b := testPath("a", "a"), testPath("b", "b")
	s.publish(map[string]*Object{a: testObject(s), b: testObject(s, a)})
	s.Root = Extent{}
	for _, o := range s.Objects {
		o.Meta = Extent{}
	}
	s.commitCatalog(nil, true)
	data := s.Objects[a].Tree.Offset
	other := openStore(s.Config)
	defer other.f.Close()
	other.recoverPublication()
	names := publishedPaths(other)
	if other.Generation != 2 || len(names) != 2 || other.Objects[a].Tree.Offset != data {
		t.Fatal("incomplete upgrade", names)
	}
	if at, _ := readObject(other.f, names[b]); len(at.Extents) == 0 {
		t.Fatal("missing metadata")
	}
	other.recoverPublication()
	if other.Generation != 2 {
		t.Fatal("upgraded twice")
	}
}

func BenchmarkRootUpdate(b *testing.B) {
	for _, size := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			r := rand.New(rand.NewSource(1))
			s := fixture(b)
			add := func(n int) {
				fresh := map[string]*Object{}
				for range n {
					fresh[randomPath(r)] = &Object{Tree: &Node{Kind: 's', Target: []byte("target")}}
				}
				s.updateRoot(fresh, nil, nil)
			}
			add(size)
			b.ReportMetric(float64(len(s.root().blocks)), "blocks")
			var update, diff time.Duration
			var written int64
			for b.Loop() {
				old := s.Root
				var before, after int64
				s.catalog.load("tail", &before)
				start := time.Now()
				add(1)
				update += time.Since(start)
				s.catalog.load("tail", &after)
				written += after - before
				start = time.Now()
				volume := s.openMetadata()
				added, _ := rootChanges(volume, old, s.Root)
				volume.Close()
				diff += time.Since(start)
				require(len(added) == 1, "wrong change")
			}
			b.ReportMetric(float64(update.Microseconds())/float64(b.N), "update-µs")
			b.ReportMetric(float64(diff.Microseconds())/float64(b.N), "diff-µs")
			b.ReportMetric(float64(written)/float64(b.N)/1024, "KiB/op")
		})
	}
}
