package pasivnix

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	registrar                         *registrar
	compact                           chan struct{}
	catalog                           *catalogDB
	arena                             *cloneArena
	claims                            *cacheClaims
	hints                             chan fetchBatch
	FetcherCache                      bool
	Workers, Fetchers, GCHigh, GCLow  int
	poolSlots, fetchSlots             *workers
	configPath                        string
	EnrollmentAddress, WeirTokenFile  string
	ClientIP, Incarnation, VM         string
	Role                              string
	WeirwallURL, Weir, CredentialFile string
	TrustedCaches                     []string
	Clients                           []string
	peer                              string
	Socket                            string
	State, Volume, Result             string
	ResultFiles                       []string `json:",omitempty"`
	Address                           string
	AppendOnlyClients                 []string
	ResultBytes, VolumeBytes          int64
}
type Tombstone struct{ Hash, Source string }

type Object struct {
	Created   int64  `cbor:",omitempty"`
	Published int    `cbor:",omitempty"`
	Source    string `cbor:",omitempty"`
	Tree      *Node
	Hash      string
	Size      int64
	Refs      []string
	Drv       string
	Plan      *Plan `cbor:"-"`
}
type Extent struct{ Offset, Length int64 }
type Layer struct {
	Meta, DB, Index Extent
	Data            int64
}
type View struct {
	Database   *databaseSeed `json:",omitempty" cbor:",omitempty"`
	Increment  Layer
	Round      int
	Generation int
	Reset      bool
	Layers     []Layer
}
type Catalog struct {
	Database          *databaseSeed `cbor:",omitempty"`
	Current, Previous Release
	Peers             []member
	Dynamic           bool
	Round             int
	Retired           []Extent
	Evicted           map[string]Tombstone
	Members           []string
	Objects           map[string]*Object
	Generation        int
	BaseGeneration    int
	Merged            Layer
	Deltas            []Layer
}
type Store struct {
	releaseCache func()
	Config
	*Catalog
	f        *os.File
	capacity int64
	events   io.Writer
	adapter  string
	timings  bool
}

func lock(path string) func() {
	f := must(os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600))
	check(unix.Flock(int(f.Fd()), unix.LOCK_EX))
	return func() { f.Close() }
}

// Cache imports and disposable builders share the same output locks.
// A waiter may never start any download or build activities of its own.
func (s *Store) lockOutput(p string) func() {
	return s.lockOutputNotify(p, nil)
}

func (s *Store) lockOutputNotify(p string, onWait func()) func() {
	path := s.State + "/" + p[len(prefix):] + ".lock"
	f := must(os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600))
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		return func() { f.Close() }
	}
	f.Close()
	if err != unix.EWOULDBLOCK {
		check(err)
	}
	if onWait != nil {
		onWait()
	}
	status(s.events, "Pasiv: waiting for another build or download of "+p)
	return lock(path)
}
func save(path string, v any) {
	dir := filepath.Dir(path)
	tmp := must(os.CreateTemp(dir, ".pending-"))
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	check(cbor.NewEncoder(tmp).Encode(v))
	check(tmp.Sync())
	check(tmp.Close())
	check(os.Rename(tmp.Name(), path))
	d := must(os.Open(dir))
	defer d.Close()
	check(d.Sync())
}

// Every directory in a validated tree adds a map and a child array.
// Allow the same 128 levels as unpack, plus catalog and mount wrappers.
// These settings are only for coordinator-generated state and indexes.
var stateDecoder = must(cbor.DecOptions{
	MaxNestedLevels: 272, MaxArrayElements: 1_000_000, MaxMapPairs: 1_000_000,
}.DecMode())

func load(path string, v any) bool {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return false
	}
	check(err)
	defer f.Close()
	check(stateDecoder.NewDecoder(f).Decode(v))
	return true
}
func openStore(c Config) *Store {
	if c.catalog == nil {
		c.catalog = openCatalog(c.State)
	}
	if c.poolSlots == nil {
		c.poolSlots = c.workerPool()
	}
	if c.fetchSlots == nil {
		c.fetchSlots = c.fetchPool()
	}
	f := must(os.OpenFile(c.Volume, os.O_RDWR, 0))
	s := &Store{Config: c, f: f, adapter: filepath.Join(filepath.Dir(must(os.Executable())), "../libexec/pasiv-nix-adapter"), capacity: must(f.Seek(0, io.SeekEnd))}
	require(s.capacity > 0 && s.capacity < 1<<44, "invalid arena capacity")
	s.refresh()
	return s
}
func (s *Store) refresh() {
	catalog := s.catalog.snapshot()
	if s.dynamic() {
		require(catalog.Dynamic || catalog.Generation == 0 && len(catalog.Members) == 0, "cannot change membership mode")
		catalog.Dynamic = true
		require(len(catalog.Members) == len(catalog.Peers), "invalid membership")
		s.Clients = catalog.Members
	} else if catalog.Generation == 0 && !catalog.Dynamic {
		catalog.Members = s.Clients
	}
	require(catalog.Dynamic == s.dynamic() && slices.Equal(catalog.Members, s.Clients), "GC membership changed")
	s.Catalog = catalog
}
func (s *Store) reserve(size int64) int64 {
	// Commit allocation before dispatching a clone. Never reuse space after disconnect.
	defer lock(s.State + "/allocation.lock")()
	require(size > 0 && size%block == 0, "invalid reservation")
	if s.managed() {
		var pool Pool
		s.catalog.load("pool", &pool)
		for i, e := range pool.Free {
			if e.Length < size {
				continue
			}
			pool.Free[i] = Extent{e.Offset + size, e.Length - size}
			if e.Length == size {
				pool.Free = slices.Delete(pool.Free, i, i+1)
			}
			s.catalog.save("pool", pool)
			return e.Offset
		}
	}
	tail := int64(2 * block)
	s.catalog.load("tail", &tail)
	require(size > 0 && size%block == 0 && size <= s.capacity-tail, "invalid or exhausted arena allocation")
	s.catalog.save("tail", tail+size)
	return tail
}
func (s *Store) append(b []byte) Extent {
	n := int64(len(b))
	pos := s.reserve(align(n))
	put(s.f, pos, b)
	return Extent{pos, n}
}
func registration(objects map[string]*Object) []byte {
	var buf bytes.Buffer
	for p, o := range objects {
		fmt.Fprintf(&buf, "%s\n%s\n%d\n%s\n%d\n", p, o.Hash, o.Size, o.Drv, len(o.Refs))
		for _, ref := range o.Refs {
			fmt.Fprintln(&buf, ref)
		}
	}
	return buf.Bytes()
}
func (s *Store) publish(records map[string]*Object) {
	_, _ = s.publishTimed(records)
}

func (s *Store) publishTimed(records map[string]*Object) (wait, total time.Duration) {
	start := time.Now()
	unlock := lock(s.State + "/publish.lock")
	wait = time.Since(start)
	defer func() {
		unlock()
		total = time.Since(start)
	}()
	s.refresh()
	fresh := map[string]*Object{}
	for p, obj := range records {
		pathName(p)
		if old := s.Objects[p]; old != nil {
			require(old.Hash == obj.Hash, "conflicting store object")
			continue
		}
		if old, ok := s.Evicted[p]; ok {
			require(old.Hash == obj.Hash, "conflicting retained store object")
			delete(s.Evicted, p)
		}
		obj.Published = s.Generation + 1
		obj.Created = time.Now().UnixNano()
		fresh[p] = obj
		s.Objects[p] = obj
	}
	if len(fresh) == 0 {
		return
	}
	for _, obj := range fresh {
		for _, ref := range obj.Refs {
			require(s.Objects[ref] != nil, "missing reference")
		}
	}
	var end int64
	require(s.catalog.load("tail", &end), "missing allocation journal")
	// A full ring is the backstop for an offline or lagging compactor.
	if s.Generation == 0 || len(s.pendingLayers()) == maxDeltas {
		s.mergeBase(end)
	}
	delta := s.Merged
	if s.Generation != 0 {
		delta = s.layer(fresh, end)
	}
	s.nextGeneration(fresh)
	s.Deltas = append(s.Deltas, delta)
	if len(s.Deltas) > maxDeltas {
		s.Deltas = s.Deltas[1:]
	}
	check(s.f.Sync())
	s.commitCatalog(fresh, false)
	s.announce()
	s.requestCompaction()
	return
}
func (s *Catalog) view(since int) View {
	if since != 0 {
		return s.updates(since)
	}
	v := View{Generation: s.Generation, Round: s.Round}
	if s.Generation > 0 {
		v.Reset = true
		v.Database = s.Database
		v.Layers = append([]Layer{s.Merged}, s.pendingLayers()...)
	}
	return v
}

// A running client may have started with an empty store.
func (s *Catalog) updates(since int) View {
	v := View{Generation: s.Generation, Round: s.Round}
	if since == s.Generation {
		return v
	}
	if since < 0 || since > s.Generation || s.Generation-since > len(s.Deltas) {
		return s.view(0)
	} else {
		v.Layers = s.Deltas[len(s.Deltas)-(s.Generation-since):]
	}
	return v
}
func (s *Store) local(path string) *Object {
	tmp := must(os.CreateTemp("", "pack-"))
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	length := pack(tmp, []string{path})
	pos := s.reserve(length)
	must(io.CopyN(io.NewOffsetWriter(s.f, pos), io.NewSectionReader(tmp, 0, length), length))
	return inspect(s.f, unpack(s.f, pos, length, 1)[0], nil)
}
func jsonBytes(v any) []byte { return must(json.Marshal(v)) }
func config() Config {
	path := os.Getenv("PASIV_NIX_CONFIG")
	if path == "" {
		path = "/etc/pasiv-nix.json"
		if _, err := os.Stat(path); os.IsNotExist(err) {
			path = clientState + "/client.json"
		}
	}
	var c Config
	check(json.Unmarshal(must(os.ReadFile(path)), &c))
	c.configPath = path
	require(filepath.IsAbs(c.State) && !strings.HasPrefix(c.State, prefix), "invalid state directory")
	check(os.MkdirAll(c.State, 0700))
	if c.VolumeBytes != 0 {
		c.Volume = device(c.VolumeBytes)
	}
	if c.Role == "builder" && c.ResultBytes != 0 {
		// Resolve the builder result PMEM when packing completed outputs.
		c.Result = ""
	} else if c.Result != "" {
		require(c.Result != c.Volume, "overlapping PMEM devices")
	}
	return c
}

func tryReadResultHeader(path string) (*os.File, []byte) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECT, 0)
	if errors.Is(err, unix.EINVAL) {
		f, err = os.OpenFile(path, os.O_RDONLY, 0)
	}
	if err != nil {
		return nil, nil
	}
	buf, free := alignedBuf(block)
	defer free()
	for pos := 0; pos < block; {
		k, err := f.ReadAt(buf[pos:block], int64(pos))
		if err != nil {
			f.Close()
			return nil, nil
		}
		pos += k
	}
	header := make([]byte, block)
	copy(header, buf[:block])
	return f, header
}

func openResultFrom(candidates []string, nonce []byte) (*os.File, []byte, string) {
	require(len(nonce) == resultNonceSize, "invalid result nonce")
	var match *os.File
	var matchHeader []byte
	var matchPath string
	for _, path := range candidates {
		f, header := tryReadResultHeader(path)
		if f == nil {
			continue
		}
		if bytes.Equal(header[resultNonceOffset:resultNonceOffset+resultNonceSize], nonce) {
			if match != nil {
				f.Close()
				match.Close()
				panic("ambiguous builder result PMEM")
			}
			match, matchHeader, matchPath = f, header, path
		} else {
			f.Close()
		}
	}
	require(match != nil, "missing builder result PMEM")
	return match, matchHeader, matchPath
}

func (c Config) resultCandidates() []string {
	require(c.ResultBytes >= 2<<20 && c.ResultBytes%(2<<20) == 0, "invalid PMEM size")
	var paths []string
	for _, p := range must(filepath.Glob("/sys/block/pmem*/size")) {
		sectors := must(strconv.ParseInt(strings.TrimSpace(string(must(os.ReadFile(p)))), 10, 64))
		if sectors*512 != c.ResultBytes {
			continue
		}
		dev := "/dev/" + filepath.Base(filepath.Dir(p))
		if dev == c.Volume {
			continue
		}
		paths = append(paths, dev)
	}
	return paths
}

func (c Config) openResult(slot int, nonce []byte) (*os.File, []byte) {
	if slot < len(c.ResultFiles) && c.ResultFiles[slot] != "" {
		f, _ := openDirect(c.ResultFiles[slot], os.O_RDONLY)
		return f, directReadAt(f, 0, block)
	}
	if c.poolSlots != nil {
		if cached := c.poolSlots.cachedDevice(slot); cached != "" {
			if f, header := tryReadResultHeader(cached); f != nil {
				if bytes.Equal(header[resultNonceOffset:resultNonceOffset+resultNonceSize], nonce) {
					return f, header
				}
				f.Close()
			}
		}
	}
	f, header, path := openResultFrom(c.resultCandidates(), nonce)
	if c.poolSlots != nil {
		c.poolSlots.cacheDevice(slot, path)
	}
	return f, header
}

func builderResultDevice(base, volumeBytes int64) string {
	for range 3000 {
		match := ""
		for _, p := range must(filepath.Glob("/sys/block/pmem*/size")) {
			sectors := must(strconv.ParseInt(strings.TrimSpace(string(must(os.ReadFile(p)))), 10, 64))
			size := sectors * 512
			if size == base && size != volumeBytes {
				require(match == "", "ambiguous builder result PMEM")
				match = "/dev/" + filepath.Base(filepath.Dir(p))
			}
		}
		if match != "" {
			if _, err := os.Stat(match); err == nil {
				return match
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic("missing builder result PMEM")
}

func (c Config) builderResultDevice() string {
	if c.Result != "" {
		return c.Result
	}
	return builderResultDevice(c.ResultBytes, c.VolumeBytes)
}

// Linux assigns PMEM device names dynamically, including a private Pasiv
// checkpoint device. Match the configured capacity and reject ambiguity.
func device(size int64) string {
	require(size >= 2<<20 && size%(2<<20) == 0, "invalid PMEM size")
	for i := 0; i < 50; i++ {
		match := ""
		for _, p := range must(filepath.Glob("/sys/block/pmem*/size")) {
			sectors := must(strconv.ParseInt(strings.TrimSpace(string(must(os.ReadFile(p)))), 10, 64))
			if sectors*512 == size {
				require(match == "", "ambiguous PMEM capacity")
				match = "/dev/" + filepath.Base(filepath.Dir(p))
			}
		}
		if match != "" {
			return match
		}
		time.Sleep(100 * time.Millisecond)
	}
	panic("missing PMEM device")
}
