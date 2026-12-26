package pasivnix

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestPrivateDatabaseSeed(t *testing.T) {
	s := fixture(t)
	isolateNix(t, t.TempDir())
	bootstrap := []byte(prefix + strings.Repeat("a", 32) + "-bootstrap\n" + strings.Repeat("0", 64) + "\n1\n\n0\n")
	s.Generation = 4
	seed := s.buildDatabase(bootstrap, s.Objects, nil)
	if seed.Generation != 4 || seed.Data.Length == 0 {
		t.Fatal("no database snapshot")
	}
	state := t.TempDir()
	db := state + "/nix-state/db"
	broken := *seed
	broken.Digest[0] ^= 1
	rejected(t, func() { broken.install(s.f, state, bootstrap, true) })
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("damaged snapshot left a database behind")
	}
	check(os.MkdirAll(db, 0755))
	check(os.WriteFile(db+"/schema", []byte(seed.Schema), 0644))
	check(os.WriteFile(db+"/db.sqlite-wal", []byte("stale"), 0600))
	rejected(t, func() { seed.install(s.f, state, []byte("incompatible"), true) })
	seed.install(s.f, state, bootstrap, true)
	if _, err := os.Stat(db + "/db.sqlite-wal"); !os.IsNotExist(err) {
		t.Fatal("old WAL survived")
	}
	if !bytes.HasPrefix(must(os.ReadFile(db+"/db.sqlite")), []byte("SQLite format 3")) {
		t.Fatal("not SQLite")
	}
	bad := *seed
	bad.Schema += "x"
	rejected(t, func() { bad.install(s.f, state, bootstrap, true) })
	put(s.f, seed.Data.Offset, []byte("torn"))
	rejected(t, func() { seed.install(s.f, state, bootstrap, true) })
	if !bytes.HasPrefix(must(os.ReadFile(db+"/db.sqlite")), []byte("SQLite format 3")) {
		t.Fatal("invalid seed replaced private database")
	}
}

func TestDatabasePublication(t *testing.T) {
	s := fixture(t)
	isolateNix(t, t.TempDir())
	s.Role = "coordinator"
	if adapter := os.Getenv("PN_ADAPTER"); adapter != "" {
		s.adapter = adapter
		s.registrar = &registrar{}
		defer s.registrar.close()
	}
	s.Clients = []string{"a"}
	check(os.Mkdir(s.State+"/builders", 0700))
	a, b := prefix+strings.Repeat("a", 32)+"-a", prefix+strings.Repeat("b", 32)+"-b"
	verify := func(paths ...string) *databaseSeed {
		t.Helper()
		v := s.manifest().view()
		if v.Database == nil || v.Database.Generation != s.Generation || *v.Database != *s.view().Database {
			t.Fatal("missing or mismatched database", s.Generation)
		}
		dir := t.TempDir()
		// Start with no local state. Open the installed snapshot with real
		// Nix, moving it to the state path of this isolated local store.
		v.Database.install(s.f, dir, nil, true)
		check(os.MkdirAll(dir+"/nix/var", 0755))
		check(os.Rename(dir+"/nix-state", dir+"/nix/var/nix"))
		got := strings.Fields(run(nil, "nix", "path-info", "--store", dir, "--all"))
		if strings.Join(got, " ") != strings.Join(paths, " ") {
			t.Fatalf("generation %d: %v, want %v", s.Generation, got, paths)
		}
		return v.Database
	}
	s.publish(map[string]*Object{a: s.local("/etc/passwd")})
	first := verify(a)
	// A duplicate publication must require neither SQLite work nor new space.
	s.publish(map[string]*Object{a: s.Objects[a]})
	if duplicate := verify(a); *duplicate != *first {
		t.Fatal("duplicate changed database")
	}
	obj := s.local("/etc/group")
	obj.Refs = []string{a}
	s.publish(map[string]*Object{b: obj})
	second := verify(a, b)
	first.read(s.f)
	put(s.f, second.Data.Offset, []byte("torn"))
	check(s.f.Sync())
	s.recoverPublication()
	repaired := verify(a, b)
	s.collect([]string{a})
	current := verify(a)
	if len(subtract([]Extent{repaired.Data}, s.Retired)) != 0 || len(subtract([]Extent{current.Data}, s.Retired)) == 0 {
		t.Fatal("incorrect database retirement")
	}
	s.collect([]string{a})
	if unchanged := verify(a); unchanged.Data != current.Data || unchanged.Generation == current.Generation {
		t.Fatal("unchanged catalog did not reuse immutable bytes")
	}
	s.Database = nil
	s.commitCatalog(nil, false)
	put(s.f, manifestSlot(s.Generation), make([]byte, manifestSize))
	check(s.f.Sync())
	s.recoverPublication()
	verify(a)
	// A same-sized change behind the publisher's back must not be extended.
	s.publish(map[string]*Object{b: s.local("/etc/group")})
	verify(a, b)
	db := s.State + "/publication-nix/nix/var/nix/db/db.sqlite"
	check(os.WriteFile(db, make([]byte, len(must(os.ReadFile(db)))), 0644))
	c := prefix + strings.Repeat("c", 32) + "-c"
	s.publish(map[string]*Object{c: s.local("/etc/passwd")})
	verify(a, b, c)
}
