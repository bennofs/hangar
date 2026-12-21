package main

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
	if unsafe.Sizeof(r) != 264 || r.FD != -2 || r.Flags != 0 || string(r.Name[:len(name)]) != name || r.Name[len(name)] != 0 {
		t.Fatal("incorrect route entry")
	}
	rejected(t, func() { storeRoute(1, prefix+name+"/child") })
}

func TestImageFootprints(t *testing.T) {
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
	blocks := index(volume, l).blocks()
	if !slices.Equal(blocks, []Extent{{start, 2 * block}}) {
		t.Fatalf("append-only footprint %v", blocks)
	}
	var images imageSet
	images.add(ranges(append(l.metadata(), blocks...)))
	// Both the partial last file page and every metadata extent are busy.
	for _, e := range append(l.metadata(), Extent{start + block, block}) {
		rejected(t, func() { images.add([]Extent{{e.Offset, block}}) })
	}
	// A hole in the dm-linear prefix is free. The next image sees it claimed.
	hole := []Extent{{start + 2*block, block}}
	images.add(hole)
	rejected(t, func() { images.add(hole) })
}

func TestActiveImages(t *testing.T) {
	dir := t.TempDir()
	c := Config{State: dir, Role: "client"}
	check(os.Mkdir(dir+"/devices", 0700))
	check(os.WriteFile(dir+"/dmsetup", []byte("#!/bin/sh\necho pn-orphan\necho pn-private\n"), 0755))
	t.Setenv("PATH", dir)
	for i, name := range []string{"pn-orphan", "pn-private", "pn-released"} {
		save(dir+"/devices/"+name, DeviceLease{[]Extent{{int64(i+2) * block, block}}})
	}
	images := c.activeImages()
	if !images.busy || !slices.Equal(images.pins, []Extent{{2 * block, 2 * block}}) {
		t.Fatalf("wrong active leases %v", images)
	}
	rejected(t, func() { images.add([]Extent{{3 * block, block}}) })
	images.add([]Extent{{4 * block, block}})
	if _, err := os.Stat(dir + "/devices/pn-released"); !os.IsNotExist(err) {
		t.Fatal("stale lease")
	}
	check(os.Remove(dir + "/devices/pn-orphan"))
	rejected(t, func() { c.activeImages() })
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
	kept, dead := m.retainedPaths(s.f, pub.known, false, false)
	if len(kept) != 0 || len(dead) != 0 || m.Private[fresh] == nil {
		t.Fatal("returning a private path to the shared catalog must preserve its existing route")
	}
}
