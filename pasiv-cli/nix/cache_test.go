package pasivnix

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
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
	rejected(t, func() { s.missingCachePaths([]string{dep}, infos) })
	rejected(t, func() { s.missingCachePaths([]string{p}, map[string]cachePath{p: infos[p]}) })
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
	for _, name := range s.missingCachePaths([]string{p}, infos) {
		records[name] = arena.read(bytes.NewReader(archives[name]), infos[name])
	}
	s.publish(records)
	if len(s.Objects) != 2 || s.Generation != 1 || len(s.Objects[p].Refs) != 2 {
		t.Fatal("incomplete closure")
	}
	if len(s.missingCachePaths([]string{p}, infos)) != 0 {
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
	rejected(t, func() { s.serve(strings.NewReader("{\"Op\":\"build\",\"Path\":\"invalid\"}\n"), &out) })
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
	rejected(t, func() { s.streamCache(adapter, cache, paths) })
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
	if len(s.streamCache(adapter, cache, paths)) != 0 {
		t.Fatal("downloaded existing object")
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
