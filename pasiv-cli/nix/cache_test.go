package pasivnix

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVerifiedClosure(t *testing.T) {
	s := fixture(t)
	root := t.TempDir()
	check(os.MkdirAll(root+prefix, 0755))
	p := prefix + strings.Repeat("a", 32) + "-one"
	dep := prefix + strings.Repeat("b", 32) + "-dep"
	archives := map[string][]byte{}
	write := func(path, data string, refs ...string) cachePath {
		check(os.WriteFile(root+path, []byte(data), 0444))
		nar := must(exec.Command("nix-store", "--dump", root+path).Output())
		archives[path] = nar
		hash := sha256.Sum256(nar)
		return cachePath{NarHash: "sha256-" + base64.StdEncoding.EncodeToString(hash[:]), NarSize: int64(len(nar)), References: refs}
	}
	infos := map[string]cachePath{p: write(p, dep, p, dep), dep: write(dep, "data")}
	rejected(t, func() { s.missingCachePaths([]string{dep}, infos, nil) })
	rejected(t, func() { s.missingCachePaths([]string{p}, map[string]cachePath{p: infos[p]}, nil) })
	original := infos[dep]
	bad := original
	bad.NarHash = "sha256-mismatch"
	infos[dep] = bad
	arena := narArena{s: s}
	rejected(t, func() { arena.read(bytes.NewReader(archives[dep]), bad) })
	if len(s.Objects) != 0 || s.Generation != 0 {
		t.Fatal("failed verification published data")
	}
	infos[dep] = original
	records := map[string]*Object{}
	for _, name := range s.missingCachePaths([]string{p}, infos, nil) {
		records[name] = arena.read(bytes.NewReader(archives[name]), infos[name])
	}
	s.publish(records)
	if len(s.Objects) != 2 || s.Generation != 1 || len(s.Objects[p].Refs) != 2 {
		t.Fatal("incomplete closure")
	}
	if len(s.missingCachePaths([]string{p}, infos, nil)) != 0 {
		t.Fatal("reimported existing closure")
	}
}

func TestCachePolicy(t *testing.T) {
	if !(&Plan{}).allowSubstitutes() || (&Plan{Env: map[string]string{"allowSubstitutes": ""}}).allowSubstitutes() || (&Plan{StructuredAttrs: map[string]json.RawMessage{"allowSubstitutes": json.RawMessage("false")}}).allowSubstitutes() {
		t.Fatal("allowSubstitutes ignored")
	}
	for _, url := range []string{"http://cache.example", "https://cache.example?trusted=1", "file:///tmp/store"} {
		rejected(t, func() { available(url, nil) })
	}
}

func TestCoordinatorFailure(t *testing.T) {
	s := fixture(t)
	var out bytes.Buffer
	rejected(t, func() { s.serve(strings.NewReader("{\"Op\":\"build\",\"Path\":\"invalid\",\"Format\":3}\n"), &out) })
	var f frame
	check(json.Unmarshal(out.Bytes(), &f))
	if !strings.Contains(f.Error, "invalid store path") {
		t.Fatal("coordinator closed without explicit error")
	}
}

func TestCacheDiagnostic(t *testing.T) {
	msg := "\x1b[31;1merror:\x1b[0m write of \x1b[35;1m2944\x1b[0m bytes: \x1b[35;1mNo space left on device\x1b[0m"
	if got := cleanLog([]byte(msg)); got != "error: write of 2944 bytes: No space left on device" {
		t.Fatalf("unexpected diagnostic %q", got)
	}
}

func TestStreamCache(t *testing.T) {
	adapter := os.Getenv("PN_ADAPTER")
	if adapter == "" {
		t.Skip("requires native adapter")
	}
	s := fixture(t)
	var events bytes.Buffer
	s.events = &events
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CACHE_HOME", dir)
	cfg := "experimental-features = nix-command\nsubstituters =\ntrusted-public-keys = "
	t.Setenv("NIX_CONFIG", cfg)
	secret := run(nil, "nix", "key", "generate-secret", "--key-name", "test") + "\n"
	check(os.WriteFile(dir+"/key", []byte(secret), 0600))
	public := run([]byte(secret), "nix", "key", "convert-secret-to-public")
	cache := "file://" + dir + "/cache"
	src := dir + "/data"
	check(os.Mkdir(src, 0755))
	check(os.WriteFile(src+"/large", bytes.Repeat([]byte("abcdefg"), 200000), 0755))
	check(os.WriteFile(src+"/empty", nil, 0644))
	check(os.WriteFile(src+"/small", []byte("hello"), 0644))
	check(os.Symlink("large", src+"/link"))
	p := run(nil, "nix", "store", "add", "--store", cache+"?secret-key="+dir+"/key", src)
	paths := []string{p}
	announced := func([]string) {}
	unexpected := func(map[string]*Object) { t.Error("imported unexpected object") }
	rejected(t, func() { s.streamCache(adapter, cache, paths, nil, unexpected, announced) })
	if !strings.Contains(events.String(), "missing trusted cache signature") {
		t.Fatal(events.String())
	}
	t.Setenv("NIX_CONFIG", cfg+public)
	// More paths than sockets exercises concurrent parsing and socket reuse.
	for i := range 10 {
		file := dir + "/item-" + string(rune('a'+i))
		check(os.WriteFile(file, bytes.Repeat([]byte{byte(i)}, 200000+i), 0444))
		paths = append(paths, run(nil, "nix", "store", "add", "--store", cache+"?secret-key="+dir+"/key", file))
	}
	s.adapter = adapter
	var drvs []string
	for _, path := range paths {
		drv := path + ".drv"
		drvs = append(drvs, drv)
		s.Objects[drv] = &Object{Tree: &Node{Kind: 'd'}, Plan: &Plan{Outputs: map[string]Output{"out": {Path: path}}}}
	}
	s.reserve(block)
	s.publish(s.Objects)
	s.substitute(cache, paths, drvs)
	for i, path := range paths {
		obj := s.Objects[path]
		if obj == nil || obj.Drv != drvs[i] || inspect(s.f, obj.Tree, nil).Hash != obj.Hash {
			t.Fatalf("invalid stream for %s", path)
		}
	}
	if !strings.Contains(events.String(), "into PMEM") {
		t.Fatal("incorrect streamed tree or missing progress")
	}
	s.streamCache(adapter, cache, paths, nil, unexpected, announced)
}

func TestCacheImportOrder(t *testing.T) {
	s := fixture(t)
	a, b, c, d := testPath("a", "a"), testPath("b", "b"), testPath("c", "c"), testPath("d", "d")
	infos := map[string]cachePath{
		a: {NarSize: 1, References: []string{a, b, c}},
		b: {NarSize: 2, References: []string{c}},
		c: {NarSize: 3},
		d: {NarSize: 4},
	}
	// The urgent closure precedes a larger transfer nobody waits for.
	order := s.missingCachePaths([]string{a, d}, infos, map[string]buildPriority{a: {height: 1}})
	if !slices.Equal(order, []string{c, b, a, d}) {
		t.Fatal(order)
	}
	var published [][]string
	stream := newCacheImport(order, infos, func(records map[string]*Object) {
		published = append(published, slices.Sorted(maps.Keys(records)))
	})
	for _, p := range []string{a, d, b, c} {
		stream.add(p, &Object{})
		stream.flush()
	}
	stream.finish()
	if !slices.EqualFunc(published, [][]string{{d}, {a, b, c}}, slices.Equal[[]string]) {
		t.Fatal("published incomplete closure or nothing early", published)
	}
}

// A slow download holds up neither the publication of its siblings nor the
// builds and other sessions that need only those.
func TestStreamedPublication(t *testing.T) {
	adapter := os.Getenv("PN_ADAPTER")
	if adapter == "" {
		t.Skip("requires native adapter")
	}
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CACHE_HOME", dir)
	cfg := "experimental-features = nix-command\nsubstituters =\nbuild-users-group =\n"
	t.Setenv("NIX_CONFIG", cfg)
	secret := run(nil, "nix", "key", "generate-secret", "--key-name", "test") + "\n"
	check(os.WriteFile(dir+"/key", []byte(secret), 0600))
	add := func(expr string) string {
		p := run(nil, "nix", "eval", "--store", dir+"/root", "--raw", "--expr", expr)
		run(nil, "nix", "copy", "--store", dir+"/root", "--to", "file://"+dir+"/cache?secret-key="+dir+"/key", p)
		return p
	}
	fast := add(`builtins.toFile "fast" (builtins.toFile "library" "library")`)
	// The largest of equally urgent transfers starts first.
	slow := add(`builtins.toFile "slow" "` + strings.Repeat("slow", 1000) + `"`)
	info := string(must(os.ReadFile(dir + "/cache/" + slow[len(prefix):len(prefix)+32] + ".narinfo")))
	_, rest, _ := strings.Cut(info, "\nURL: ")
	slowNAR, _, _ := strings.Cut(rest, "\n")

	started := make(chan struct{})
	files := http.FileServer(http.Dir(dir + "/cache"))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+slowNAR {
			select {
			case <-started:
			case <-time.After(20 * time.Second):
				t.Error("dependent build waited for an unrelated download")
			}
		}
		files.ServeHTTP(w, r)
	}))
	defer server.Close()
	check(os.WriteFile(dir+"/ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	t.Setenv("NIX_SSL_CERT_FILE", dir+"/ca.pem")
	t.Setenv("NIX_CONFIG", cfg+"trusted-public-keys = "+run([]byte(secret), "nix", "key", "convert-secret-to-public"))
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = transport }()

	s := fixture(t)
	s.adapter = adapter
	s.claims = &cacheClaims{}
	// With two streams the free one must carry both other paths.
	s.fetchSlots = Config{Fetchers: 2}.fetchPool()
	s.TrustedCaches = []string{server.URL}
	objects := map[string]*Object{}
	drv := func(letter, out string, cached bool, deps ...string) string {
		p := testPath(letter, "stream.drv")
		plan := &Plan{Outputs: map[string]Output{"out": {Path: out}}}
		if !cached {
			plan.Env = map[string]string{"allowSubstitutes": ""}
		}
		plan.Inputs.Drvs = map[string]Input{}
		for _, dep := range deps {
			plan.Inputs.Drvs[filepath.Base(dep)] = Input{Outputs: []string{"out"}}
		}
		objects[p] = &Object{Tree: &Node{Kind: 'd'}, Plan: plan, Refs: deps}
		return p
	}
	early := drv("c", testPath("c", "early"), false, drv("a", fast, true))
	late := drv("f", testPath("f", "late"), false, drv("b", slow, true))
	root := drv("d", testPath("d", "root"), false, early, late)
	s.reserve(block)
	s.publish(objects)
	file := s.State + "/result"
	check(os.WriteFile(file, []byte("ok"), 0600))
	var mu sync.Mutex
	var launched []string
	s.build(root, func(j Job) Extent {
		mu.Lock()
		launched = append(launched, j.Drv)
		mu.Unlock()
		other := openStore(s.Config)
		defer other.f.Close()
		if j.Drv == early {
			require(other.Objects[slow] == nil, "slow path finished early")
			// Output locks of published paths are free before the batch ends.
			require(other.substitute("", []string{fast}, nil), "lost published path")
			close(started)
		}
		return result(t, s, file)
	})
	if !slices.Equal(launched, []string{early, late, root}) || s.Objects[slow] == nil || s.Objects[fast].Drv == "" || len(s.Objects[fast].Refs) != 1 {
		t.Fatal("incomplete graph", launched)
	}
}

func TestMalformedNAR(t *testing.T) {
	s := fixture(t)
	a := narArena{s: s}
	dir := t.TempDir()
	check(os.WriteFile(dir+"/abc", []byte("x"), 0644))
	nar := must(exec.Command("nix-store", "--dump", dir).Output())
	for _, data := range [][]byte{nar[:len(nar)-1], append(bytes.Clone(nar), 0), bytes.Replace(nar, []byte("abc"), []byte("../"), 1), bytes.Replace(nar, []byte("abc\x00"), []byte("abc!"), 1)} {
		hash := sha256.Sum256(data)
		info := cachePath{NarHash: "sha256-" + base64.StdEncoding.EncodeToString(hash[:]), NarSize: int64(len(data))}
		rejected(t, func() { a.read(bytes.NewReader(data), info) })
	}
}
