package pasivnix

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fxamacker/cbor/v2"
	_ "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/embed"
)

// SQLite commits the private catalog before the PMEM manifest is announced.
// The head and path rows are read in one transaction, including by separate
// administrative processes. Session maps are private, published objects immutable.
type catalogDB struct {
	db                *sql.DB
	mu                sync.Mutex
	generation, round int
	objects           map[string]*Object
	evicted           map[string]Tombstone
	plans             sync.Map
}

func openCatalog(state string) *catalogDB {
	path := must(filepath.Abs(state + "/catalog.sqlite"))
	uri := url.URL{Scheme: "file", Path: path}
	db := must(sql.Open("sqlite3", uri.String()+"?_pragma=busy_timeout(60000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_txlock=immediate"))
	db.SetMaxOpenConns(1)
	c := &catalogDB{db: db}
	c.init(state)
	// A pre-SQLite binary must never resume using stale allocator cursors.
	// Replace the legacy CBOR file only after SQLite has durably imported it.
	const marker = "pasiv-catalog-sqlite-v1"
	var current string
	if fi, err := os.Stat(state + "/catalog"); err == nil && fi.Size() == int64(len(marker)+1) {
		load(state+"/catalog", &current)
	}
	if current != marker {
		save(state+"/catalog", marker)
	}
	return c
}

func (c *catalogDB) init(state string) {
	var version int
	check(c.db.QueryRow("PRAGMA user_version").Scan(&version))
	if version == 1 {
		return
	}
	require(version == 0, "unknown catalog format")
	tx := must(c.db.Begin())
	defer tx.Rollback()
	check(tx.QueryRow("PRAGMA user_version").Scan(&version))
	if version == 1 {
		return
	}
	must(tx.Exec("CREATE TABLE head (id INTEGER PRIMARY KEY CHECK(id=1), data BLOB NOT NULL)"))
	must(tx.Exec("CREATE TABLE objects (path TEXT PRIMARY KEY, generation INTEGER NOT NULL, data BLOB NOT NULL)"))
	must(tx.Exec("CREATE INDEX additions ON objects(generation)"))
	must(tx.Exec("CREATE TABLE evicted (path TEXT PRIMARY KEY, hash TEXT NOT NULL, source TEXT NOT NULL)"))
	must(tx.Exec("CREATE TABLE journal (name TEXT PRIMARY KEY, data BLOB NOT NULL)"))
	must(tx.Exec("CREATE TABLE access (path TEXT PRIMARY KEY, touched INTEGER NOT NULL)"))
	// Import the old files verbatim in the same transaction as the catalog.
	keys := []string{"pool", "tail", "store-size"}
	for _, name := range must(filepath.Glob(state + "/reports/*")) {
		if !strings.HasSuffix(name, ".lock") {
			keys = append(keys, "reports/"+filepath.Base(name))
		}
	}
	for _, name := range keys {
		data, err := os.ReadFile(state + "/" + name)
		if os.IsNotExist(err) {
			continue
		}
		check(err)
		must(tx.Exec("INSERT INTO journal VALUES(?,?)", name, data))
	}
	var times map[string]int64
	if load(state+"/access", &times) {
		for p, t := range times {
			must(tx.Exec("INSERT INTO access VALUES(?,?)", p, t))
		}
	}
	var old Catalog
	if load(state+"/catalog", &old) {
		writeCatalog(tx, &old, old.Objects, true)
	} else {
		writeCatalog(tx, &Catalog{}, nil, false)
	}
	must(tx.Exec("PRAGMA user_version=1"))
	check(tx.Commit())
}

func writeCatalog(tx *sql.Tx, cat *Catalog, fresh map[string]*Object, reset bool) {
	head := *cat
	head.Objects, head.Evicted = nil, nil
	must(tx.Exec("INSERT OR REPLACE INTO head VALUES(1,?)", must(cbor.Marshal(head))))
	if reset {
		must(tx.Exec("DELETE FROM objects"))
		must(tx.Exec("DELETE FROM evicted"))
		for p, e := range cat.Evicted {
			must(tx.Exec("INSERT INTO evicted VALUES(?,?,?)", p, e.Hash, e.Source))
		}
	}
	if len(fresh) > 0 {
		insert := must(tx.Prepare("INSERT INTO objects VALUES(?,?,?)"))
		defer insert.Close()
		for p, o := range fresh {
			must(insert.Exec(p, o.Published, must(cbor.Marshal(o))))
			if !reset {
				must(tx.Exec("DELETE FROM evicted WHERE path=?", p))
			}
		}
	}
}

func (s *Store) commitCatalog(fresh map[string]*Object, reset bool) {
	c := s.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	tx := must(c.db.Begin())
	defer tx.Rollback()
	if reset {
		fresh = s.Objects
	}
	writeCatalog(tx, s.Catalog, fresh, reset)
	if reset {
		must(tx.Exec("DELETE FROM access WHERE path NOT IN (SELECT path FROM objects)"))
	}
	check(tx.Commit())
	if reset {
		c.plans.Clear()
	}
	for p, o := range fresh {
		if o.Plan != nil {
			c.plans.Store(p, o.Plan)
		}
	}
	if reset || len(fresh) > 0 {
		c.generation, c.round = s.Generation, s.Round
		c.objects, c.evicted = maps.Clone(s.Objects), maps.Clone(s.Evicted)
	}
}

func (c *catalogDB) readHead() Catalog {
	var b []byte
	check(c.db.QueryRow("SELECT data FROM head").Scan(&b))
	var h Catalog
	check(stateDecoder.Unmarshal(b, &h))
	return h
}

func (c *catalogDB) snapshot() *Catalog {
	c.mu.Lock()
	defer c.mu.Unlock()
	tx := must(c.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true}))
	defer tx.Rollback()
	var b []byte
	check(tx.QueryRow("SELECT data FROM head").Scan(&b))
	var h Catalog
	check(stateDecoder.Unmarshal(b, &h))
	since := c.generation
	if c.objects == nil || c.round != h.Round || since > h.Generation {
		since = -1
	}
	if since != h.Generation {
		objects, evicted := maps.Clone(c.objects), maps.Clone(c.evicted)
		if since < 0 {
			objects = map[string]*Object{}
			evicted = map[string]Tombstone{}
			rows := must(tx.Query("SELECT path,hash,source FROM evicted"))
			defer rows.Close()
			for rows.Next() {
				var p string
				var e Tombstone
				check(rows.Scan(&p, &e.Hash, &e.Source))
				evicted[p] = e
			}
			check(rows.Err())
			c.plans.Clear()
		}
		rows := must(tx.Query("SELECT path,data FROM objects WHERE generation>?", since))
		defer rows.Close()
		for rows.Next() {
			var p string
			var o Object
			check(rows.Scan(&p, &b))
			check(stateDecoder.Unmarshal(b, &o))
			objects[p] = &o
			delete(evicted, p)
		}
		check(rows.Err())
		c.objects, c.evicted = objects, evicted
		c.generation, c.round = h.Generation, h.Round
	}
	h.Objects, h.Evicted = maps.Clone(c.objects), maps.Clone(c.evicted)
	return &h
}

// Derivations are already canonicalized in the private validation store.
// Recover their parsed plans lazily after restart.
func (s *Store) plan(path string) *Plan {
	o := s.Objects[path]
	require(o != nil && strings.HasSuffix(path, ".drv"), "unregistered derivation")
	if o.Plan != nil {
		return o.Plan
	}
	if cached, ok := s.catalog.plans.Load(path); ok {
		return cached.(*Plan)
	}
	var plan Plan
	check(json.Unmarshal(show(s.State+"/nix", path)[filepath.Base(path)], &plan))
	for name, out := range plan.Outputs {
		if out.Path == "" && out.Hash != "" {
			out.Path = fixedPath(strings.TrimSuffix(pathName(path), ".drv"), out)
		} else {
			out.Path = prefix + out.Path
		}
		pathName(out.Path)
		plan.Outputs[name] = out
	}
	p, _ := s.catalog.plans.LoadOrStore(path, &plan)
	return p.(*Plan)
}

// These journals have lifetimes independent of the current generation.
// In particular, reservations must commit before any remote clone starts.
func (c *catalogDB) load(name string, dest any) bool {
	var data []byte
	err := c.db.QueryRow("SELECT data FROM journal WHERE name=?", name).Scan(&data)
	if err == sql.ErrNoRows {
		return false
	}
	check(err)
	check(stateDecoder.Unmarshal(data, dest))
	return true
}
func (c *catalogDB) save(name string, v any) {
	must(c.db.Exec("INSERT OR REPLACE INTO journal VALUES(?,?)", name, must(cbor.Marshal(v))))
}
