package pasivnix

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestCatalogMigration(t *testing.T) {
	dir := t.TempDir()
	p := testPath("a", "source")
	old := Catalog{Generation: 7, Objects: map[string]*Object{p: {Published: 5, Tree: &Node{Kind: 'd'}}}, Deltas: []Layer{{}}}
	save(dir+"/catalog", old)
	save(dir+"/tail", int64(44*block))
	save(dir+"/pool", Pool{Round: 3})
	check(os.Mkdir(dir+"/reports", 0700))
	save(dir+"/reports/client", clientReport{Boot: "one"})
	c := openCatalog(dir)
	defer c.db.Close()
	v := c.snapshot()
	var tail int64
	var r clientReport
	var pool Pool
	if v.Objects[p] == nil || len(v.view(0).Layers) != 1 || !c.load("tail", &tail) || tail != 44*block || !c.load("pool", &pool) || pool.Round != 3 || !c.load("reports/client", &r) || r.Boot != "one" {
		t.Fatal("incomplete legacy conversion")
	}
	rejected(t, func() { load(dir+"/catalog", &old) })
	c.save("tail", int64(50*block))
	other := openCatalog(dir)
	defer other.db.Close()
	if !other.load("tail", &tail) || tail != 50*block {
		t.Fatal("reimported stale reservations")
	}
}

func TestCompactionDuringPublication(t *testing.T) {
	s := fixture(t)
	reader := openCatalog(s.State)
	defer reader.db.Close()
	publish := func(i int) {
		p := prefix + strings.Repeat("a", 32) + fmt.Sprintf("-p%d", i)
		s.publish(map[string]*Object{p: s.local("/etc/group")})
	}
	publish(1)
	first := s.Merged
	publish(2)
	if s.Merged != first || len(s.manifest().view(0).Layers) != 2 {
		t.Fatal("rewrote the base on publication")
	}
	var end int64
	require(s.catalog.load("tail", &end), "no tail")
	merged := s.layer(s.Objects, end)
	check(s.f.Sync())
	publish(3)
	s.installBase(2, merged)
	if s.Generation != 3 || len(s.view(0).Layers) != 2 || len(s.manifest().view(0).Layers) != 3 {
		t.Fatal("compaction advanced or dropped a generation")
	}
	publish(4)
	if s.manifest().view(0).Layers[0] != merged || len(s.latest(1).Layers) != 3 {
		t.Fatal("lost incremental history")
	}
	for i := 5; i <= 15; i++ {
		publish(i)
		v := s.manifest().view(0)
		paths := map[string]bool{}
		for _, l := range v.Layers {
			for p := range index(s.f, l) {
				if paths[p] {
					t.Fatal("duplicated path", p)
				}
				paths[p] = true
			}
		}
		if len(paths) != i || len(reader.snapshot().Objects) != i || len(v.Layers) > maxDeltas+1 {
			t.Fatal("incomplete view", i)
		}
		step := s.latest(i - 1)
		if step.Reset || len(step.Layers) != 1 || len(index(s.f, step.Layers[0])) != 1 {
			t.Fatal("lost delta at rollover", i)
		}
	}
	if !s.latest(1).Reset {
		t.Fatal("expected catch-up for lagging client")
	}
}

func TestPublishAfterEmptyCollection(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"a"}
	check(os.Mkdir(s.State+"/builders", 0700))
	s.publish(map[string]*Object{testPath("a", "old"): s.local("/etc/group")})
	s.collect(nil)
	next := testPath("b", "next")
	s.publish(map[string]*Object{next: s.local("/etc/passwd")})
	if index(s.f, s.latest(s.Round).Layers[0])[next] == nil {
		t.Fatal("empty base hid the first new output")
	}
}

func TestCatalogRollback(t *testing.T) {
	s := fixture(t)
	p := testPath("a", "first")
	s.publish(map[string]*Object{p: s.local("/etc/passwd")})
	// A duplicate INSERT fails after writing the new head in the same transaction.
	s.Generation++
	rejected(t, func() { s.commitCatalog(map[string]*Object{p: s.Objects[p]}, false) })
	other := openCatalog(s.State)
	defer other.db.Close()
	if c := other.snapshot(); c.Generation != 1 || c.Objects[p] == nil {
		t.Fatal("partial catalog commit")
	}
}
