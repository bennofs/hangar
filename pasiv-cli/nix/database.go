package pasivnix

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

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

func (seed *databaseSeed) extent() Extent {
	if seed == nil {
		return Extent{}
	}
	return seed.Data
}

// Recover a catalog committed before a crash in announce, or upgrade a
// catalog that predates inline snapshots. Do this before accepting readers.
func (s *Store) recoverPublication() {
	defer shared(s.State + "/gc.lock")()
	defer lock(s.State + "/publish.lock")()
	s.refresh()
	if s.Generation == 0 {
		return
	}
	old := s.Database
	upgraded := s.upgradeVolume()
	if !upgraded {
		s.prepareDatabase(s.Generation, nil)
	}
	if upgraded || old != s.Database {
		check(s.f.Sync())
		s.commitCatalog(nil, upgraded)
	}
	s.announce()
}

// Catalogs from before the volume-wide filesystem kept separate images per
// generation. Their data stays in place. Add metadata for every path and
// leave the images to the next collection.
func (s *Store) upgradeVolume() bool {
	if s.Root.Length > 0 {
		return false
	}
	s.updateRoot(s.Objects, nil, nil)
	s.nextGeneration(nil)
	return true
}

// The publication lock (or exclusive GC lease) covers the root directory
// and this snapshot through the durable catalog commit.
func (s *Store) nextGeneration(fresh map[string]*Object) {
	previous := s.Generation
	s.Generation++
	s.prepareDatabase(previous, fresh)
}

// Never carry a stale database forward on failure. The path
// metadata always contains the registrations needed for a conventional import.
func (s *Store) prepareDatabase(previous int, fresh map[string]*Object) {
	old := s.Database
	s.Database = nil
	if s.Role != "coordinator" {
		return
	}
	safe(func() {
		// Managed activation starts in the tools initrd before NixOS
		// installs the empty bootstrap registration.
		bootstrap, err := os.ReadFile("/etc/pasiv-nix-registration")
		if !os.IsNotExist(err) {
			check(err)
		}
		if old != nil && old.Generation == previous && old.Bootstrap == sha256.Sum256(bootstrap) {
			safe(func() { s.Database = s.extendDatabase(old, bootstrap, fresh) })
		}
		if s.Database == nil {
			s.Database = s.buildDatabase(bootstrap, s.Objects, nil)
		}
	})
}

func (s *Store) extendDatabase(old *databaseSeed, bootstrap []byte, fresh map[string]*Object) *databaseSeed {
	if len(fresh) > 0 {
		return s.buildDatabase(bootstrap, fresh, old)
	}
	// Startup recovery must check the published bytes even if the private
	// working copy is intact.
	volume := s.openMetadata()
	defer volume.Close()
	old.read(volume)
	if old.Generation == s.Generation {
		return old
	}
	// Release changes and collections without removals can share the bytes.
	next := *old
	next.Generation = s.Generation
	return &next
}

func (s *Store) loadRegistrations(dir string, bootstrap []byte, objects map[string]*Object) {
	// Nix reads each derivation while loading its output mappings. Link
	// the validated files into the temporary store before loading the DB.
	check(os.MkdirAll(dir+"/nix/store", 0755))
	for p := range objects {
		if strings.HasSuffix(p, ".drv") {
			check(os.Link(s.State+"/nix"+p, dir+p))
		}
	}
	data := append(bootstrap, registration(objects)...)
	if s.registrar != nil && dir == s.State+"/publication-nix" {
		s.registrar.register(s.adapter, dir, data)
		return
	}
	run(data, "nix-store", "--store", dir, "--load-db")
}

// The working copy as this process last read it. Any later write changes its
// identity, including one by an administrative command in another process.
type workingCopy struct {
	digest       [sha256.Size]byte
	inode        uint64
	size         int64
	mtime, ctime unix.Timespec
}

func identify(path string, digest [sha256.Size]byte) workingCopy {
	var st unix.Stat_t
	check(unix.Stat(path, &st))
	return workingCopy{digest, st.Ino, st.Size, st.Mtim, st.Ctim}
}

// This writable copy is a cache, serialized by the publication lock. A
// crash can leave it ahead of SQLite's committed head. Reuse it only when
// the checkpointed bytes and schema match the previous immutable seed.
// Hashing is skipped while the file is untouched since it was last hashed.
func (seed databaseSeed) matches(db string, last workingCopy) bool {
	for _, suffix := range []string{"-journal", "-wal"} {
		if fi, err := os.Stat(db + "db.sqlite" + suffix); !os.IsNotExist(err) && (err != nil || fi.Size() != 0) {
			return false
		}
	}
	schema, err := os.ReadFile(db + "schema")
	if err != nil || string(schema) != seed.Schema {
		return false
	}
	fi, err := os.Stat(db + "db.sqlite")
	if err != nil || fi.Size() != seed.Data.Length || fi.Size() > maxMetadata {
		return false
	}
	if last == identify(db+"db.sqlite", seed.Digest) {
		return true
	}
	data, err := os.ReadFile(db + "db.sqlite")
	return err == nil && sha256.Sum256(data) == seed.Digest
}

func (s *Store) buildDatabase(bootstrap []byte, objects map[string]*Object, base *databaseSeed) *databaseSeed {
	dir := s.State + "/publication-nix"
	db := dir + "/nix/var/nix/db/"
	if base == nil || !base.matches(db, s.publisher.database) {
		check(os.RemoveAll(dir))
		if base != nil {
			volume := s.openMetadata()
			defer volume.Close()
			data := base.read(volume)
			check(os.MkdirAll(db, 0755))
			check(os.WriteFile(db+"schema", []byte(base.Schema), 0644))
			check(os.WriteFile(db+"db.sqlite", data, 0644))
		}
	}
	if base != nil {
		s.loadRegistrations(dir, nil, objects)
	} else {
		s.loadRegistrations(dir, bootstrap, objects)
	}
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
	// Keep published extents immutable until GC. An in-flight builder
	// graph can use its original view through its existing shared lease.
	seed.Data = s.append(data)
	s.publisher.database = identify(db+"db.sqlite", seed.Digest)
	return &seed
}

func (seed databaseSeed) read(volume *os.File) []byte {
	e := seed.Data
	require(e.Offset >= 2*block && e.Offset%block == 0 && e.Length > 0 && e.Length <= maxMetadata && e.Length%block == 0, "invalid database seed")
	data := readMetadata(volume, e)
	require(sha256.Sum256(data) == seed.Digest, "stale database seed")
	return data
}

func (seed databaseSeed) install(volume *os.File, state string, bootstrap []byte, sync bool) {
	require(sha256.Sum256(bootstrap) == seed.Bootstrap, "different bootstrap")
	require(seed.Schema != "", "missing database schema")
	parent := state + "/nix-state"
	db := parent + "/db"
	flags := uint(unix.RENAME_NOREPLACE)
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		check(err)
		require(string(must(os.ReadFile(db+"/schema"))) == seed.Schema, "different database schema")
		// Swap the entire directory so no old WAL or shared memory survives.
		flags = unix.RENAME_EXCHANGE
	}
	data := seed.read(volume)
	// A fresh builder may not even have a state directory. Install the
	// coordinator's schema and database together before Nix first opens it.
	check(os.MkdirAll(parent, 0755))
	tmp := must(os.MkdirTemp(parent, ".db-"))
	defer os.RemoveAll(tmp)
	check(os.Chmod(tmp, 0755))
	replaceFile(tmp+"/schema", []byte(seed.Schema), sync)
	replaceFile(tmp+"/db.sqlite", data, sync)
	check(unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, db, flags))
	if sync {
		syncDir(parent)
	}
	fmt.Fprintln(os.Stderr, "Pasiv: installed Nix database snapshot", seed.Generation)
}

// One adapter per serving coordinator. The publication lock serializes
// batches, including with standalone admin commands in other processes.
type registrar struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	output *bufio.Reader
}

func (r *registrar) close() {
	if r.cmd != nil {
		r.input.Close()
		r.cmd.Wait()
		*r = registrar{}
	}
}

func (r *registrar) register(adapter, dir string, data []byte) {
	done := false
	defer func() {
		if !done {
			r.close()
		}
	}()
	if r.cmd == nil {
		cmd := exec.Command(adapter, "--register", dir)
		cmd.Stderr = os.Stderr
		// The working copy is disposable and checked against the published
		// digest before reuse, so syncing its transactions buys nothing.
		cmd.Env = append(os.Environ(), "NIX_CONFIG="+os.Getenv("NIX_CONFIG")+"\nfsync-metadata = false")
		r.input = must(cmd.StdinPipe())
		r.output = bufio.NewReader(must(cmd.StdoutPipe()))
		check(cmd.Start())
		r.cmd = cmd
	}
	must(fmt.Fprintln(r.input, len(data)))
	must(r.input.Write(data))
	require(must(r.output.ReadString('\n')) == "ok\n", "registration failed")
	done = true
}
