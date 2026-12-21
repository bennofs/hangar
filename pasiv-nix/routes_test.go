package pasivnix

import (
	"os"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestStoreRoute(t *testing.T) {
	if unsafe.Sizeof(routeBatch{}) != 16 || updateRoutes(-1, nil) != nil {
		t.Fatal("incorrect batch ABI or empty publication")
	}
	name := strings.Repeat("a", 32) + "-" + strings.Repeat("b", 211)
	r := storeRoute(assertEROFS, prefix+name)
	if unsafe.Sizeof(r) != 272 || unsafe.Offsetof(r.DataOffset) != 264 || unsafe.Sizeof(daxQuery{}) != 16 || unsafe.Offsetof(daxQuery{}.Extents) != 8 || unsafe.Sizeof(Extent{}) != 16 {
		t.Fatal("incorrect StoreFS ABI")
	}
	if r.DataOffset != 0 || r.FD != -2 || r.Flags != 0 || string(r.Name[:len(name)]) != name || r.Name[len(name)] != 0 {
		t.Fatal("incorrect route entry")
	}
	rejected(t, func() { storeRoute(1, prefix+name+"/child") })
}

func TestManagedRoute(t *testing.T) {
	s := fixture(t)
	p := prefix + strings.Repeat("a", 32) + "-tree"
	start := s.reserve(3 * block)
	s.publish(map[string]*Object{p: {Tree: &Node{Kind: 'd', Children: []*Node{{Kind: 'f', Name: []byte("file"), Offset: start, Size: block + 1}}}}})
	l := s.Merged
	volume := s.openMetadata()
	defer volume.Close()
	if must(unix.FcntlInt(volume.Fd(), unix.F_GETFL, 0))&unix.O_DIRECT == 0 {
		t.Fatal("metadata reads must bypass the page cache")
	}
	if managedRoute(1, p, l.Meta.Length).DataOffset != uint64(l.Meta.Length) {
		t.Fatal("lost EROFS data offset")
	}
	rejected(t, func() { managedRoute(1, p, 0) })
	rejected(t, func() { managedRoute(1, p, block+1) })
	m := Mounted{Private: index(volume, l), Reused: Trees{p + "-reused": {Kind: 'f', Offset: start + 2*block, Size: block}}}
	want := ranges([]Extent{l.Meta, {start, 3 * block}})
	if got := m.publishedPins([]Extent{l.Meta}); !slices.Equal(got, want) {
		t.Fatalf("published pins %v, want %v", got, want)
	}
}

func TestActiveImages(t *testing.T) {
	dir := t.TempDir()
	c := Config{State: dir, Role: "client"}
	t.Setenv("PATH", dir)
	devices := func(names string) {
		check(os.WriteFile(dir+"/dmsetup", []byte("#!/bin/sh\necho worker-pn-builder\n"+names), 0755))
	}
	devices("")
	if busy, _ := c.activeImages(); busy {
		t.Fatal("builder counted as managed")
	}
	devices("echo pn-42-123-0-0")
	if busy, pins := c.activeImages(); !busy || len(pins) != 0 {
		t.Fatal("private loop must count as busy with no PMEM metadata")
	}
	devices("echo pn-42-124-8192-4096")
	if busy, pins := c.activeImages(); !busy || !slices.Equal(pins, []Extent{{8192, 4096}}) {
		t.Fatal("lost active EROFS metadata")
	}
	devices("echo pn-orphan")
	rejected(t, func() { c.activeImages() })
}

func TestPinSnapshotSkipsInterruptedPrune(t *testing.T) {
	c := Config{State: t.TempDir()}
	save(c.State+"/mounted", Mounted{Boot: bootID(), Round: 1, Generation: 2})
	if _, ok := c.pinSnapshot(2); ok {
		t.Fatal("scanned a different round")
	}
	save(c.State+"/pending-view", pendingView{Boot: bootID(), Prune: true})
	if _, ok := c.pinSnapshot(1); ok {
		t.Fatal("scanned during interrupted prune")
	}
}

func TestLiveResetOnlyMountsIncrement(t *testing.T) {
	merged := Layer{DB: Extent{2 * block, block}}
	delta := Layer{DB: Extent{3 * block, block}}
	v := View{Reset: true, Layers: []Layer{merged}, Increment: delta}
	if !slices.Equal(v.mountLayers(false), []Layer{merged}) || !slices.Equal(v.mountLayers(true), []Layer{delta}) {
		t.Fatal("incorrect reset images")
	}
	v.Increment = Layer{}
	if len(v.mountLayers(true)) != 0 {
		t.Fatal("mounted a catalog without an increment")
	}
	v = View{Layers: []Layer{delta}}
	if !slices.Equal(v.mountLayers(true), v.Layers) {
		t.Fatal("lost incremental update")
	}
}

func TestStoreImageReuse(t *testing.T) {
	c := Config{State: t.TempDir()}
	path := c.State + "/store.img"
	check(os.WriteFile(path, []byte("unrecognised image"), 0600))
	t.Setenv("PATH", c.State)
	file := c.storeImage()
	defer file.Close()
	require(os.SameFile(must(os.Stat(path)), must(file.Stat())) && string(must(os.ReadFile(path))) == "unrecognised image", "existing image was replaced")
}

func TestLivePublication(t *testing.T) {
	s := fixture(t)
	old := prefix + strings.Repeat("a", 32) + "-old"
	fresh := prefix + strings.Repeat("b", 32) + "-fresh"
	s.publish(map[string]*Object{old: s.local(t.TempDir())})
	s.publish(map[string]*Object{fresh: s.local(t.TempDir())})
	delta := s.Deltas[len(s.Deltas)-1]
	v := View{Reset: true, Layers: []Layer{s.Merged}, Increment: delta}
	volume := s.openMetadata()
	defer volume.Close()
	pub := readPublication(volume, v, true, true)
	if len(pub.layers) != 1 || pub.layers[0].layer != delta || !slices.Equal(pub.layers[0].paths, []string{fresh}) {
		t.Fatalf("unexpected layers: %+v", pub.layers)
	}
	if !pub.known[old] || !pub.known[fresh] || !slices.Equal(publicationOrder(pub.db), []string{fresh}) {
		t.Fatal("expected a full catalog for retention and just the increment for registration")
	}
	m := Mounted{Private: Trees{fresh: {}}}
	kept, dead := retainedPaths(m.Private, pub.known, false, false)
	if len(kept) != 0 || len(dead) != 0 || m.Private[fresh] == nil {
		t.Fatal("returning a private path to the shared catalog must preserve its existing route")
	}
	m.Layers = v.Layers
	m.Reused, m.Private = m.Private, kept
	if m.retentionCandidates(volume, true)[fresh] != m.Reused[fresh] {
		t.Fatal("reconstruction switched to the unpinned catalog copy")
	}
}
