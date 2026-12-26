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
	if unsafe.Sizeof(r) != 272 || unsafe.Offsetof(r.NID) != 264 || unsafe.Sizeof(daxQuery{}) != 16 || unsafe.Offsetof(daxQuery{}.Extents) != 8 || unsafe.Sizeof(Extent{}) != 16 {
		t.Fatal("incorrect StoreFS ABI")
	}
	if r.NID != 0 || r.FD != -2 || r.Flags != 0 || string(r.Name[:len(name)]) != name || r.Name[len(name)] != 0 {
		t.Fatal("incorrect route entry")
	}
	rejected(t, func() { storeRoute(1, prefix+name+"/child") })
}

func TestInodeRoute(t *testing.T) {
	s := fixture(t)
	p := testPath("a", "tree")
	start := s.reserve(3 * block)
	s.publish(map[string]*Object{p: {Tree: &Node{Kind: 'd', Children: []*Node{{Kind: 'f', Name: []byte("file"), Offset: start, Size: block + 1}}}}})
	volume := s.openMetadata()
	defer volume.Close()
	if must(unix.FcntlInt(volume.Fd(), unix.F_GETFL, 0))&unix.O_DIRECT == 0 {
		t.Fatal("metadata reads must bypass the page cache")
	}
	nid := publishedPaths(s)[p]
	if r := inodeRoute(1, p, nid); r.NID != nid || r.Flags != nidFlag {
		t.Fatal("lost inode number")
	}
	rejected(t, func() { inodeRoute(1, p, 0) })
	at, record := readObject(volume, nid)
	if string(record) != string(registration(s.Objects)) {
		t.Fatal("wrong registration")
	}
	// Pins cover everything a client may still read through its routes.
	m := Mounted{Private: placements{p: at}, Reused: placements{p + "-reused": {NID: 1, Extents: []Extent{{start + 2*block, block}}}}}
	want := ranges([]Extent{s.Objects[p].Meta, {start, 3 * block}})
	if got := m.publishedPins(); !slices.Equal(got, want) {
		t.Fatalf("published pins %v, want %v", got, want)
	}
	// A path is only valid at its own address.
	rejected(t, func() { readRegistrations(volume, pathNIDs{testPath("b", "other"): nid}) })
	rejected(t, func() { readObject(volume, nid+block/inodeSlot) })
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

func TestStoreImageReuse(t *testing.T) {
	c := Config{State: t.TempDir()}
	path := c.State + "/store.img"
	check(os.WriteFile(path, []byte("unrecognised image"), 0600))
	t.Setenv("PATH", c.State)
	file := c.storeImage()
	defer file.Close()
	require(os.SameFile(must(os.Stat(path)), must(file.Stat())) && string(must(os.ReadFile(path))) == "unrecognised image", "existing image was replaced")
}

// Client states from before the volume-wide filesystem have private trees
// instead of inode numbers. They decode, but can't be restored.
func TestLegacyClientState(t *testing.T) {
	c := Config{State: t.TempDir(), Role: "client"}
	p := testPath("a", "private")
	save(c.State+"/mounted", map[string]any{"Round": 2, "Generation": 3, "Boot": "old",
		"Private": Trees{p: {Kind: 'f', Offset: 9 * block, Size: 1}}, "Layers": []map[string]any{{"Data": 4}}})
	m := c.mounted()
	if m.Generation != 3 || m.Private[p].NID != 0 {
		t.Fatal("wrong state", m)
	}
	rejected(t, func() { c.previousPaths(m, nil) })
	rejected(t, func() { c.retainedPaths(m, nil, nil, nil, false) })
	kept, dead := c.retainedPaths(m, nil, pathNIDs{p: 77}, nil, false)
	if len(kept) != 0 || len(dead) != 0 {
		t.Fatal("a published path does not need its private copy")
	}
}

// A republished path keeps its route. Its pins must follow the old inode,
// not the copy in the current directory.
func TestPriorPlacement(t *testing.T) {
	s := fixture(t)
	a, b := testPath("a", "a"), testPath("b", "b")
	s.publish(map[string]*Object{a: testObject(s), b: testObject(s)})
	nids := publishedPaths(s)
	m := Mounted{Reused: placements{a: {NID: 7}}, Private: placements{a: {NID: 8}}}
	if at, ok := m.prior(s.f, a, nids[a]); !ok || at.NID != 7 {
		t.Fatal("lost original inode", at)
	}
	if at, ok := m.prior(s.f, b, nids[b]); !ok || at.NID != nids[b] || len(at.Extents) == 0 {
		t.Fatal("lost published inode", at)
	}
	if _, ok := m.prior(s.f, b, 0); ok {
		t.Fatal("invented an inode for a new path")
	}
}
