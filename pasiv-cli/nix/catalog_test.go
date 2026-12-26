package pasivnix

import (
	"os"
	"testing"
)

func TestCatalogMigration(t *testing.T) {
	dir := t.TempDir()
	p := testPath("a", "source")
	old := Catalog{Generation: 7, Objects: map[string]*Object{p: {Published: 5, Tree: &Node{Kind: 'd'}}}}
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
	if v.Objects[p] == nil || v.Generation != 7 || v.view().Root.Length != 0 || !c.load("tail", &tail) || tail != 44*block || !c.load("pool", &pool) || pool.Round != 3 || !c.load("reports/client", &r) || r.Boot != "one" {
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

func TestPublishAfterEmptyCollection(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"a"}
	check(os.Mkdir(s.State+"/builders", 0700))
	s.publish(map[string]*Object{testPath("a", "old"): s.local("/etc/group")})
	s.collect(nil)
	next := testPath("b", "next")
	s.publish(map[string]*Object{next: s.local("/etc/passwd")})
	if names := publishedPaths(s); len(names) != 1 || names[next] == 0 {
		t.Fatal("wrong paths after an empty collection", names)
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
