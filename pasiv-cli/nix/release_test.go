package pasivnix

import (
	"os"
	"slices"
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

// Preboot mounts the volume and binds one release's own directory.
func TestReleaseDirectory(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"peer"}
	check(os.Mkdir(s.State+"/builders", 0700))
	runtime, other := testPath("a", "runtime"), testPath("b", "other")
	s.publish(map[string]*Object{runtime: s.local("/etc/passwd"), other: s.local("/etc/group")})
	activate := func(id string) Release {
		r := Release{ID: id, Runtime: runtime, Image: runtime, Meta: s.releaseDirectory(map[string]bool{runtime: true})}
		s.updateRoot(nil, nil, &r)
		s.Previous, s.Current = s.Current, r
		s.nextGeneration(nil)
		s.commitCatalog(nil, false)
		s.announce()
		return r
	}
	first := activate(other)
	second := activate(runtime)
	list := func() []string { return readRoot(s.f, s.manifest().Root).releases() }
	if got := list(); len(got) != 2 || !slices.Contains(got, first.directory()) || !slices.Contains(got, second.directory()) {
		t.Fatal("wrong releases", got)
	}
	all := publishedPaths(s)
	if len(all) != 2 {
		t.Fatal("release directories listed as store paths", all)
	}
	var count int64 = 1
	names, _ := rootChanges(s.f, Extent{}, Extent{first.Meta.Offset, inodeSize + 4*count})
	if len(names) != 1 || names[runtime] != all[runtime] {
		t.Fatal("wrong release closure", names)
	}
	s.Previous = Release{}
	s.commitCatalog(nil, false)
	s.collect(nil)
	if got := list(); !slices.Equal(got, []string{second.directory()}) || publishedPaths(s)[runtime] == 0 {
		t.Fatal("wrong releases after collection", got)
	}
}
