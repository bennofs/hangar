package pasivnix

import (
	"os"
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
	save(s.State+"/catalog", s.Catalog)
	s.announce()
	if s.manifest().Current != a {
		t.Fatal("missing bootstrap descriptor")
	}
	if s.offerBoot(vm, "", "") != a {
		t.Fatal("wrong first boot")
	}
	s.Current = c
	s.Previous = b
	save(s.State+"/catalog", s.Catalog)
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
