package pasivnix

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseLeases(t *testing.T) {
	s := fixture(t)
	vm := "0a"
	s.Clients = []string{"peer"}
	check(os.Mkdir(s.State+"/builders", 0700))
	create := func(n string) Release {
		r := Release{ID: n, Runtime: prefix + strings.Repeat(n, 32) + "-runtime", Image: prefix + strings.Repeat(n, 32) + "-boot"}
		r.ID = r.Runtime
		s.publish(map[string]*Object{r.Runtime: s.local("/etc/passwd"), r.Image: s.local("/etc/group")})
		r.Meta = s.append(make([]byte, block))
		r.Boot = Extent{s.Objects[r.Image].Tree.Offset, block}
		return r
	}
	a, b, c := create("1"), create("2"), create("3")
	s.Current = a
	s.commitCatalog(nil, false)
	s.announce()
	if s.manifest().Current != a {
		t.Fatal("missing bootstrap descriptor")
	}
	if s.offerBoot(vm, "", "") != a {
		t.Fatal("wrong first boot")
	}
	s.Current = c
	s.Previous = b
	s.commitCatalog(nil, false)
	s.collect(nil)
	if s.Objects[a.Image] == nil || s.Objects[a.Runtime] == nil {
		t.Fatal("GC reclaimed in-flight boot")
	}
	// The client went down after writing its descriptor, before acknowledging.
	restarted := openStore(s.Config)
	defer restarted.f.Close()
	if restarted.offerBoot(vm, a.descriptor(), a.descriptor()) != c {
		t.Fatal("did not offer latest boot")
	}
	restarted.collect(nil)
	if restarted.Objects[a.Image] != nil || restarted.Objects[a.Runtime] == nil || restarted.Objects[b.Image] == nil {
		t.Fatal("wrong roots after local copy")
	}
	for _, e := range restarted.Retired {
		if e.Offset <= a.Meta.Offset && a.Meta.Offset < e.Offset+e.Length {
			t.Fatal("active runtime index retired")
		}
	}
	restarted.offerBoot(vm, a.descriptor(), c.descriptor())
	restarted.offerBoot(vm, c.descriptor(), c.descriptor())
	restarted.collect(nil)
	if restarted.Objects[a.Runtime] != nil {
		t.Fatal("stale runtime after reboot")
	}
	rejected(t, func() { restarted.offerBoot(vm, a.descriptor(), "") })
}

func TestReleaseLayerFlushesPendingMetadata(t *testing.T) {
	s := fixture(t)
	first := prefix + strings.Repeat("a", 32) + "-base"
	second := prefix + strings.Repeat("b", 32) + "-delta"
	s.publish(map[string]*Object{first: s.local("/etc/passwd")})

	origSync := syncVolume
	t.Cleanup(func() { syncVolume = origSync })
	var synced int
	syncVolume = func(f *os.File) error {
		synced++
		return f.Sync()
	}

	var before int64
	require(s.catalog.load("tail", &before), "missing tail")
	if got := s.releaseLayer(); got != s.Merged || synced != 0 {
		t.Fatalf("without pending layers: got %+v (synced=%d), want merged %+v", got, synced, s.Merged)
	}
	var after int64
	require(s.catalog.load("tail", &after), "missing tail")
	if after != before {
		t.Fatalf("advanced tail without pending layers: %d -> %d", before, after)
	}

	s.publish(map[string]*Object{second: s.local("/etc/group")})
	if len(s.pendingLayers()) == 0 {
		t.Fatal("expected pending delta layer")
	}
	synced = 0
	var tailBefore int64
	require(s.catalog.load("tail", &tailBefore), "missing tail")
	syncVolume = func(f *os.File) error {
		synced++
		if f != s.f {
			t.Fatal("synced unexpected file")
		}
		// Metadata must already be written at tailBefore before syncing.
		sb := readAt(f, tailBefore+1024, 4)
		if magic := le.Uint32(sb); magic != 0xe0f5e1e2 {
			t.Fatalf("sync before EROFS superblock write: magic %#x", magic)
		}
		return f.Sync()
	}
	layer := s.releaseLayer()
	if synced != 1 {
		t.Fatalf("expected 1 volume sync for pending release layer, got %d", synced)
	}
	if layer.Meta.Offset != tailBefore || layer.Meta.Length == 0 || layer.Data != tailBefore {
		t.Fatalf("unexpected release layer: %+v (tailBefore=%d)", layer, tailBefore)
	}
	if layer.DB != (Extent{}) || layer.Index != (Extent{}) {
		t.Fatalf("unexpected unused DB/Index extents in release layer: %+v", layer)
	}
	volume := s.openMetadata()
	defer volume.Close()
	meta := readMetadata(volume, layer.Meta)
	if magic := le.Uint32(meta[1024:]); magic != 0xe0f5e1e2 {
		t.Fatalf("invalid EROFS magic in direct read: %#x", magic)
	}
	if _, err := exec.LookPath("fsck.erofs"); err != nil {
		return
	}
	img := s.State + "/release-layer.img"
	f := must(os.Create(img))
	put(f, 0, meta)
	put(f, layer.Meta.Length, readAt(s.f, 0, layer.Data))
	check(f.Close())
	dst := s.State + "/release-extract"
	run(nil, "fsck.erofs", "--extract="+dst, img)
	defer func() {
		check(filepath.WalkDir(dst, func(path string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				return os.Chmod(path, 0755)
			}
			return err
		}))
	}()
	for path, src := range map[string]string{first: "/etc/passwd", second: "/etc/group"} {
		if !bytes.Equal(must(os.ReadFile(dst+"/"+path[len(prefix):])), must(os.ReadFile(src))) {
			t.Fatalf("extracted %s mismatch", path)
		}
	}
}
