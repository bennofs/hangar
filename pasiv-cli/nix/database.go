package pasivnix

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// A snapshot is an optimization for a pristine disk. Never replace a
// returning client's database, which can contain unpublished private paths.
type databaseSeed struct {
	Generation        int
	Data              Extent
	Digest, Bootstrap [sha256.Size]byte
	Schema            string
}

func (c Config) databaseSeed() (seed databaseSeed) {
	load(c.State+"/database-seed", &seed)
	return
}

// The background publisher may reuse its extent while builders are still
// booting. Keep one verified copy for this graph under its existing GC lease.
// A later generation can then serve new clients without waiting for builds.
func (b *stagedBuild) database(s *Store) *databaseSeed {
	b.seedMu.Lock()
	defer b.seedMu.Unlock()
	if b.seed == nil {
		safe(func() {
			seed := s.databaseSeed()
			if seed.Generation != s.Generation || seed.Data.Length == 0 {
				return
			}
			volume := s.openMetadata()
			defer volume.Close()
			data := readMetadata(volume, seed.Data)
			if sha256.Sum256(data) != seed.Digest {
				return
			}
			seed.Data = s.append(data)
			check(s.f.Sync())
			b.seed = &seed
		})
	}
	return b.seed
}

func (c Config) refreshDatabases() {
	for {
		safe(func() {
			if c.manifest().Generation == c.databaseSeed().Generation {
				return
			}
			s := openStore(c)
			defer s.f.Close()
			s.publishDatabase(must(os.ReadFile("/etc/pasiv-nix-registration")))
		})
		time.Sleep(5 * time.Second)
	}
}

// Build an isolated SQLite database from the same immutable catalog as the
// merged layer. The daemon's own database contains unrelated private inputs.
func (s *Store) loadDatabase(dir string, bootstrap []byte) {
	// Nix reads each derivation while loading its output mappings. Link
	// the validated files into the temporary store before loading the DB.
	check(os.MkdirAll(dir+"/nix/store", 0755))
	for p := range s.Objects {
		if strings.HasSuffix(p, ".drv") {
			check(os.Link(s.State+"/nix"+p, dir+p))
		}
	}
	run(append(bootstrap, registration(s.Objects)...), "nix-store", "--store", dir, "--load-db")
}

func (s *Store) publishDatabase(bootstrap []byte) {
	dir := must(os.MkdirTemp(s.State, "pasiv-db-"))
	defer os.RemoveAll(dir)
	s.loadDatabase(dir, bootstrap)
	db := dir + "/nix/var/nix/db/"
	// The last connection must have checkpointed all SQLite transactions.
	if fi, err := os.Stat(db + "db.sqlite-wal"); !os.IsNotExist(err) {
		check(err)
		require(fi.Size() == 0, "uncheckpointed database")
	}
	require(must(os.Stat(db+"db.sqlite")).Size() <= maxMetadata, "database seed too large")
	data := must(os.ReadFile(db + "db.sqlite"))
	n := int64(len(data))
	require(n > 0 && n%block == 0, "invalid database size")
	seed := databaseSeed{Generation: s.Generation, Bootstrap: sha256.Sum256(bootstrap),
		Digest: sha256.Sum256(data), Schema: string(must(os.ReadFile(db + "schema")))}
	defer shared(s.State + "/gc.lock")()
	if s.manifest().Generation != s.Generation {
		return
	}
	// Readers verify their private copy. If another publication overtakes a
	// paused reader it can always fall back to the layer's registration.
	old := s.databaseSeed()
	pos := old.Data.Offset
	if old.Data.Length < n {
		pos = s.reserve(n)
	}
	seed.Data = Extent{pos, n}
	put(s.f, pos, data)
	check(s.f.Sync())
	save(s.State+"/database-seed", seed)
}

func (seed databaseSeed) install(volume *os.File, state string, bootstrap []byte) {
	e := seed.Data
	require(e.Offset >= 2*block && e.Offset%block == 0 && e.Length > 0 && e.Length <= maxMetadata && e.Length%block == 0, "invalid database seed")
	require(sha256.Sum256(bootstrap) == seed.Bootstrap, "different bootstrap")
	db := state + "/nix-state/db"
	require(string(must(os.ReadFile(db+"/schema"))) == seed.Schema, "different database schema")
	data := readMetadata(volume, e)
	require(sha256.Sum256(data) == seed.Digest, "stale database seed")
	// Swap as a directory so no old WAL or shared memory file is visible.
	tmp := must(os.MkdirTemp(state+"/nix-state", ".db-"))
	defer os.RemoveAll(tmp)
	check(os.Chmod(tmp, 0755))
	writeFile(tmp+"/schema", []byte(seed.Schema))
	writeFile(tmp+"/db.sqlite", data)
	check(unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, db, unix.RENAME_EXCHANGE))
	fmt.Fprintln(os.Stderr, "Pasiv: installed Nix database snapshot", seed.Generation)
}
