package pasivnix

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func rejected(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("unexpected success")
		}
	}()
	fn()
}
func fixture(t testing.TB) *Store {
	t.Helper()
	dir := t.TempDir()
	volume := dir + "/pmem"
	f := must(os.Create(volume))
	check(f.Truncate(512 << 20))
	check(f.Close())
	s := openStore(Config{State: dir, Volume: volume})
	t.Cleanup(func() { s.f.Close(); s.catalog.db.Close() })
	return s
}
func result(t *testing.T, s *Store, files ...string) Extent {
	t.Helper()
	f := must(os.CreateTemp(t.TempDir(), "pack"))
	defer f.Close()
	size := pack(f, files)
	pos := s.reserve(size)
	must(io.CopyN(io.NewOffsetWriter(s.f, pos), io.NewSectionReader(f, 0, size), size))
	return Extent{pos, size}
}

// Every published path with its inode number, as read by a new client.
func publishedPaths(s *Store) pathNIDs {
	volume := s.openMetadata()
	defer volume.Close()
	names, _ := rootChanges(volume, Extent{}, s.manifest().Root)
	return names
}

// Unpack a copy of the volume with erofs-utils. Published objects are their
// own parents and the root has no dot entry, which only the kernel accepts.
// Give the copy a conventional root directory first.
func extractStore(t *testing.T, s *Store) string {
	t.Helper()
	if _, err := exec.LookPath("fsck.erofs"); err != nil {
		t.Skip("fsck.erofs unavailable")
	}
	var end int64
	require(s.catalog.load("tail", &end), "missing tail")
	f := must(os.Create(s.State + "/copy.img"))
	defer f.Close()
	put(f, 0, readAt(s.f, 0, end))
	root := uint64(end / inodeSlot)
	entries := []entry{{".", root, 2}, {"..", root, 2}}
	links := uint32(2)
	for _, b := range readRoot(f, s.manifest().Root).blocks {
		for _, e := range parseDirBlock(b.data) {
			if e.name[0] == '.' {
				continue
			}
			entries = append(entries, e)
			if e.kind != 2 {
				continue
			}
			links++
			pos := int64(e.nid) * inodeSlot
			inode := readAt(f, pos, inodeSize)
			at := pos + inodeSize
			if le.Uint16(inode) == layoutPlain {
				at = int64(le.Uint32(inode[16:])) * block
			}
			dir := readAt(f, at, min(block, int64(le.Uint64(inode[8:]))))
			for i, child := range parseDirBlock(dir) {
				if child.name == ".." {
					put(f, at+int64(12*i), le.AppendUint64(nil, root))
				}
			}
		}
	}
	blob := directory(entries)
	inode := make([]byte, inodeSize)
	putInode(inode, layoutPlain, unix.S_IFDIR|0555, int64(len(blob)), uint32(end/block+1), 1, links)
	put(f, end, inode)
	put(f, end+block, blob)
	check(f.Truncate(s.capacity))
	put(f, superOffset, superblock(s.capacity, root))
	dst := s.State + "/extracted"
	t.Cleanup(func() {
		filepath.WalkDir(dst, func(path string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				return os.Chmod(path, 0755)
			}
			return err
		})
	})
	run(nil, "fsck.erofs", "--extract="+dst, f.Name())
	return dst
}

func TestNativeImage(t *testing.T) {
	s := fixture(t)
	dir := t.TempDir()
	check(os.Mkdir(dir+"/bin", 0755))
	check(os.Symlink("bin/program", dir+"/link"))
	for i := 0; i < 320; i++ {
		check(os.WriteFile(fmt.Sprintf("%s/file%d", dir, i), nil, 0644))
	}
	data := bytes.Repeat([]byte("abcd"), 8191)
	ref := strings.Repeat("a", 32)
	data = append(data, []byte(ref)...)
	check(os.WriteFile(dir+"/bin/program", data, 0755))
	ext := result(t, s, dir)
	n := unpack(s.f, ext.Offset, ext.Length, 1)[0]
	obj := inspect(s.f, n, map[string]string{ref: "dependency"})
	if len(obj.Refs) != 1 {
		t.Fatal("lost reference across buffer boundary")
	}
	if _, err := exec.LookPath("nix-store"); err == nil {
		dump := must(exec.Command("nix-store", "--dump", dir).Output())
		if obj.Hash != fmt.Sprintf("%x", sha256.Sum256(dump)) || int64(len(dump)) != obj.Size {
			t.Fatal("NAR differs from Nix")
		}
	}
	obj.Refs = nil
	name := strings.Repeat("0", 32) + "-fixture"
	s.publish(map[string]*Object{prefix + name: obj})
	empty := t.TempDir()
	s.publish(map[string]*Object{prefix + strings.Repeat("1", 32) + "-new": s.local(empty)})
	dst := extractStore(t, s)
	if !bytes.Equal(must(os.ReadFile(dst+"/"+name+"/link")), data) {
		t.Fatal("wrong file bytes")
	}
	if len(must(os.ReadDir(dst+"/"+name))) != 322 {
		t.Fatal("truncated multi-block directory")
	}
}
func TestRejectMalformed(t *testing.T) {
	s := fixture(t)
	for _, n := range []*Node{
		nil, {Kind: 'f', Name: []byte("path")}, {Kind: 'f', Offset: block, Size: 1 << 60}, {Kind: 'f', Offset: -1},
		{Kind: 's', Target: []byte{'a', 0}}, {Kind: 'd', Children: []*Node{nil}},
		{Kind: 'd', Children: []*Node{{Kind: 'd', Name: []byte("..")}}},
		{Kind: 'd', Children: []*Node{{Kind: 'd', Name: []byte("a/b")}}},
		{Kind: 'd', Children: []*Node{{Kind: 'd', Name: []byte("a")}, {Kind: 'd', Name: []byte("a")}}},
	} {
		meta := must(cbor.Marshal([]*Node{n}))
		h := make([]byte, 24)
		copy(h, magic)
		le.PutUint64(h[8:], block)
		le.PutUint64(h[16:], uint64(len(meta)))
		put(s.f, 0, h)
		put(s.f, block, meta)
		rejected(t, func() { unpack(s.f, 0, 2*block, 1) })
	}
	p := s.State + "/file"
	check(os.WriteFile(p, []byte("x"), 0644))
	extent := result(t, s, p)
	put(s.f, extent.Offset+block+1, []byte{1})
	rejected(t, func() { unpack(s.f, extent.Offset, extent.Length, 1) })
}
func TestNixGraph(t *testing.T) {
	if os.Getenv("PN_ADAPTER") == "" {
		t.Skip("requires native adapter")
	}
	if _, err := exec.LookPath("nix-instantiate"); err != nil {
		t.Skip("Nix unavailable")
	}
	s := fixture(t)
	s.adapter = os.Getenv("PN_ADAPTER")
	t.Setenv("NIX_CONFIG", "experimental-features = nix-command\nsubstituters =\n")
	t.Setenv("NIX_STATE_DIR", s.State+"/state")
	t.Setenv("HOME", s.State)
	root := s.State + "/client"
	expr := `let make = name: input: derivation {inherit name input; system = "x86_64-linux"; builder = "/bin/false"; preferLocalBuild = true;}; in make "second" (make "first" [ (builtins.toFile "src" "abc") (builtins.toFile "other" "def") ])`
	drv := run(nil, "nix-instantiate", "--store", root, "-E", expr)
	all := strings.Fields(run(nil, "nix-store", "--store", root, "-qR", drv))
	if len(all) != 4 {
		t.Fatal(all)
	}
	var input bytes.Buffer
	enc := json.NewEncoder(&input)
	check(enc.Encode(Request{Format: volumeFormat, Op: "sync", Paths: all}))
	for _, p := range all {
		if strings.HasSuffix(p, ".drv") {
			check(enc.Encode(Upload{Drv: show(root, p)[filepath.Base(p)]}))
			continue
		}
		f := must(os.Create(s.State + "/source"))
		length := pack(f, []string{root + p})
		check(enc.Encode(Upload{Length: length, Text: true}))
		must(io.Copy(&input, f))
		check(f.Close())
	}
	s.serve(&input, io.Discard)
	if len(s.Objects) != 4 {
		t.Fatal("missing inputs")
	}
	// Reopen with an empty process cache. Plans are parsed on demand from
	// the validated derivations, never serialized with the path records.
	check(s.catalog.db.Close())
	s.catalog = openCatalog(s.State)
	defer s.catalog.db.Close()
	s.refresh()
	if s.Objects[drv].Plan != nil {
		t.Fatal("plan persisted across restart")
	}
	check(os.WriteFile(s.State+"/result", []byte("ok"), 0644))
	var count atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			other := openStore(s.Config)
			defer other.f.Close()
			other.build(drv, func(j Job) Extent {
				count.Add(1)
				if j.View.Root.Length == 0 || len(j.Outputs) != 1 {
					panic("bad assignment")
				}
				// Check the scheduler's dependency registrations against Nix
				// without starting a second Nix process in production workers.
				worker := must(os.MkdirTemp(s.State, "plan-"))
				check(os.MkdirAll(worker+prefix, 0755))
				for _, path := range all {
					check(os.Link(root+path, worker+path))
				}
				names, _ := rootChanges(other.f, Extent{}, j.View.Root)
				register(worker, readRegistrations(other.f, names))
				var pending []struct{ DrvPath string }
				check(json.Unmarshal([]byte(run(nil, "nix", "build", "--store", worker, "--dry-run", "--json",
					"--quiet", "--no-link", "--option", "builders", "", "--option", "substitute", "false", j.Drv+"^*")), &pending))
				if len(pending) != 1 || pending[0].DrvPath != j.Drv {
					t.Errorf("assignment %s planned %v", j.Drv, pending)
				}
				return result(t, other, s.State+"/result")
			})
		}()
	}
	wg.Wait()
	s.refresh()
	if count.Load() != 2 || len(s.Objects) != 6 {
		t.Fatal(count.Load(), len(s.Objects))
	}
	if s.Generation != 3 {
		t.Fatal("incorrect generation")
	}
	// Check that Nix can consume registrations and resolve outputs in a fresh store.
	target := s.State + "/worker"
	check(os.MkdirAll(target+prefix, 0755))
	for _, p := range all {
		check(os.Link(root+p, target+p))
	}
	register(target, registration(s.Objects))
	if run(nil, "nix-store", "--store", target, "-q", "--outputs", drv) != s.plan(drv).Outputs["out"].Path {
		t.Fatal("bad output")
	}
}

// A restarted coordinator reads the plans of stored derivations back from Nix,
// whose JSON has no paths for fixed outputs.
func TestSyncAfterRestartWithFixedInputs(t *testing.T) {
	if os.Getenv("PN_ADAPTER") == "" {
		t.Skip("requires native adapter")
	}
	if _, err := exec.LookPath("nix-instantiate"); err != nil {
		t.Skip("Nix unavailable")
	}
	s := fixture(t)
	s.adapter = os.Getenv("PN_ADAPTER")
	t.Setenv("NIX_CONFIG", "experimental-features = nix-command\nsubstituters =\n")
	t.Setenv("NIX_STATE_DIR", s.State+"/state")
	t.Setenv("HOME", s.State)
	root := s.State + "/client"
	expr := `let
  make = name: extra: derivation ({ inherit name; system = "x86_64-linux"; builder = "/bin/false"; } // extra);
  fixed = algo: mode: make "fixed-${algo}-${mode}" {
    outputHashAlgo = algo; outputHashMode = mode; outputHash = builtins.hashString algo "abc";
  };
in make "parent" { inputs = [ (fixed "sha256" "flat") (fixed "sha256" "recursive") (fixed "sha512" "flat") (fixed "sha512" "recursive") ]; }`
	parent := run(nil, "nix-instantiate", "--store", root, "-E", expr)
	var fixed []string
	for _, p := range strings.Fields(run(nil, "nix-store", "--store", root, "-qR", parent)) {
		if p != parent {
			fixed = append(fixed, p)
		}
	}
	if len(fixed) != 4 {
		t.Fatal(fixed)
	}
	sync := func(paths ...string) {
		var input bytes.Buffer
		enc := json.NewEncoder(&input)
		check(enc.Encode(Request{Format: volumeFormat, Op: "sync", Paths: paths}))
		for _, p := range paths {
			check(enc.Encode(Upload{Drv: show(root, p)[filepath.Base(p)]}))
		}
		s.serve(&input, io.Discard)
	}
	sync(fixed...)
	check(s.catalog.db.Close())
	s.catalog = openCatalog(s.State)
	s.refresh()
	sync(parent)
	for _, p := range fixed {
		want := run(nil, "nix-store", "--store", root, "-q", "--outputs", p)
		if got := s.plan(p).Outputs["out"].Path; got != want {
			t.Errorf("%s: got %s, want %s", p, got, want)
		}
	}
	if s.Objects[parent] == nil {
		t.Fatal("missing parent")
	}
}

func TestRejectFalseClaims(t *testing.T) {
	s := fixture(t)
	file := s.State + "/input"
	check(os.WriteFile(file, []byte("input"), 0644))
	packFile := must(os.Create(s.State + "/pack"))
	defer packFile.Close()
	size := pack(packFile, []string{file})
	p := prefix + strings.Repeat("0", 32) + "-not-my-output"
	rejected(t, func() { s.addSource(p, Upload{Text: true, Length: size}, packFile) })
	tree := unpack(packFile, 0, size, 1)[0]
	obj := inspect(packFile, tree, nil)
	rejected(t, func() {
		checkFixed(packFile, obj, Output{Method: "flat", Hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	})
	plan := &Plan{Env: map[string]string{"allowedReferences": ""}}
	obj.Refs = []string{p}
	rejected(t, func() { s.validateChecks(plan, "out", obj) })
	if s.manifest().Generation != 0 {
		t.Fatal("published rejected result")
	}
}

func TestTornManifest(t *testing.T) {
	s := fixture(t)
	for _, letter := range []string{"a", "b"} {
		name := prefix + strings.Repeat(letter, 32) + "-path"
		s.publish(map[string]*Object{name: s.local(t.TempDir())})
	}
	if s.manifest().Generation != 2 {
		t.Fatal("missing publication")
	}
	put(s.f, manifestSlot(2), bytes.Repeat([]byte{0xff}, 64))
	check(s.f.Sync())
	if s.manifest().Generation != 1 || len(publishedPaths(s)) != 1 {
		t.Fatal("failed to fall back to previous slot")
	}
}

func TestRegistrationGraph(t *testing.T) {
	a, b, c := testPath("a", "a"), testPath("b", "b"), testPath("c", "c")
	validateRegistrations(registration(map[string]*Object{a: {Refs: []string{b, c}}, b: {Refs: []string{b, c}}, c: {}}))
	rejected(t, func() {
		validateRegistrations(registration(map[string]*Object{a: {Refs: []string{b}}, b: {Refs: []string{a}}}))
	})
}

func TestLiveOutputWait(t *testing.T) {
	for _, op := range []string{"build", "substitute"} {
		t.Run(op, func(t *testing.T) {
			s := fixture(t)
			out := prefix + strings.Repeat("a", 32) + "-libreoffice"
			drv := prefix + strings.Repeat("b", 32) + "-libreoffice.drv"
			plan := &Plan{Outputs: map[string]Output{"out": {Path: out}}}
			input := s.local(t.TempDir())
			input.Plan = plan
			s.publish(map[string]*Object{drv: input})
			waiter := openStore(s.Config)
			defer waiter.f.Close()
			r, w, err := os.Pipe()
			check(err)
			defer r.Close()
			defer w.Close()
			check(r.SetReadDeadline(time.Now().Add(5 * time.Second)))
			waiter.events = w
			unlock := s.lockOutput(out)
			defer unlock()
			done := make(chan bool, 1)
			go func() {
				if op == "substitute" {
					done <- waiter.substitute("", []string{out}, nil)
					return
				}
				done <- len(waiter.build(drv, func(Job) Extent { panic("duplicate builder") })) == 1
			}()
			var event frame
			dec := json.NewDecoder(r)
			check(dec.Decode(&event))
			if event.ExpectedBuilds > 0 {
				event = frame{}
				check(dec.Decode(&event))
			}
			if !strings.Contains(event.Status, "waiting for another build") || !strings.Contains(event.Status, out) {
				t.Fatal(event)
			}
			s.publish(map[string]*Object{out: {Tree: &Node{Kind: 'd'}}})
			unlock()
			select {
			case ok := <-done:
				if !ok {
					t.Fatal("did not reuse winner")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("waiter did not resume")
			}
		})
	}
}

func TestChannelInputAndFixedOutputs(t *testing.T) {
	if _, err := exec.LookPath("nix-store"); err != nil {
		t.Skip("requires Nix")
	}
	s := fixture(t)
	data := []byte("channel archive")
	src := s.State + "/nixexprs.tar.xz"
	check(os.WriteFile(src, data, 0444))
	digest := sha256.Sum256(data)
	p := run(nil, "nix-store", "--store", s.State+"/oracle", "--print-fixed-path", "sha256", fmt.Sprintf("%x", digest), filepath.Base(src))
	f := must(os.CreateTemp(s.State, "pack-"))
	defer f.Close()
	u := Upload{Flat: true, Length: pack(f, []string{src})}
	upload := func(path string, u Upload) *Object { return s.addSource(path, u, io.NewSectionReader(f, 0, u.Length)) }
	obj := upload(p, u)
	if obj.Source != "flat" {
		t.Fatal("lost flat method")
	}
	rejected(t, func() { upload(p+"-wrong", u) })
	rejected(t, func() { bad := u; bad.Refs = []string{p}; upload(p, bad) })
	rejected(t, func() { bad := u; bad.Text = true; upload(p, bad) })
	for _, method := range []string{"flat", "nar"} {
		input := data
		if method == "nar" {
			input = must(exec.Command("nix-store", "--dump", src).Output())
		}
		hash := sha512.Sum512(input)
		o := Output{Method: method, Hash: "sha512-" + base64.StdEncoding.EncodeToString(hash[:])}
		checkFixed(s.f, obj, o)
		hash[0] ^= 1
		o.Hash = "sha512-" + base64.StdEncoding.EncodeToString(hash[:])
		rejected(t, func() { checkFixed(s.f, obj, o) })
	}
}

func TestDeepChannelCatalog(t *testing.T) {
	s := fixture(t)
	s.Clients = []string{"client"}
	path := prefix + strings.Repeat("a", 32) + "-channel"
	tree := &Node{Kind: 'f', Offset: s.reserve(block), Size: 1}
	for range 128 {
		tree.Name = []byte("child")
		tree = &Node{Kind: 'd', Children: []*Node{tree}}
	}
	s.publish(map[string]*Object{path: {Tree: tree}})
	s.refresh()
	if s.Objects[path] == nil || len(readRecord(s.f, publishedPaths(s)[path])) == 0 {
		t.Fatal("lost channel tree")
	}
}

func TestChannelManifest(t *testing.T) {
	if _, err := exec.LookPath("nix-store"); err != nil {
		t.Skip("requires Nix")
	}
	s := fixture(t)
	ref := prefix + strings.Repeat("b", 32) + "-nixpkgs"
	// A published builder output is absent from the private validation DB.
	s.publish(map[string]*Object{ref: s.local(t.TempDir())})
	src := s.State + "/env-manifest.nix"
	check(os.WriteFile(src, []byte(ref), 0444))
	digest := sha256.Sum256([]byte(ref))
	path := sourcePath("text", filepath.Base(src), digest[:], []string{ref})
	f := must(os.CreateTemp(s.State, "pack-"))
	defer f.Close()
	u := Upload{Text: true, Refs: []string{ref}, Length: pack(f, []string{src})}
	var input bytes.Buffer
	enc := json.NewEncoder(&input)
	req := Request{Format: volumeFormat, Op: "sync", Paths: []string{ref, path}}
	check(enc.Encode(req))
	check(enc.Encode(u))
	must(io.CopyN(&input, f, u.Length))
	s.serve(&input, io.Discard)
	// Repeating the sync must require no uploads or new publication.
	check(enc.Encode(req))
	s.serve(&input, io.Discard)
	if s.Generation != 2 {
		t.Fatal("republished unchanged inputs")
	}
	if run(nil, "nix-store", "--store", s.State+"/nix", "-q", "--references", path) != ref {
		t.Fatal("missing channel reference")
	}
}

func TestCloneReader(t *testing.T) {
	s := fixture(t)
	file := s.State + "/input"
	data := bytes.Repeat([]byte("unaligned result"), 5001)
	check(os.WriteFile(file, data, 0600))
	e := result(t, s, file)
	volume := s.openMetadata()
	defer volume.Close()
	reader := cloneReader{volume}
	tree := unpack(reader, e.Offset, e.Length, 1)[0]
	if !bytes.Equal(readAt(reader, tree.Offset+37, tree.Size-37), data[37:]) ||
		inspect(reader, tree, nil).Hash != inspect(s.f, tree, nil).Hash {
		t.Fatal("direct read changed packed payload")
	}
	put(s.f, tree.Offset+tree.Size, []byte{1})
	rejected(t, func() { unpack(reader, e.Offset, e.Length, 1) })
}

func TestMappedClone(t *testing.T) {
	s := fixture(t)
	dir := t.TempDir()
	file := dir + "/input"
	data := bytes.Repeat([]byte("unaligned result"), 5001)
	check(os.WriteFile(file, data, 0600))
	e := result(t, s, dir)
	var obj *Object
	func() {
		reader, release := mapClone(s.f, e)
		defer release()
		m, ok := reader.(mappedClone)
		if !ok {
			t.Fatal("expected mapping")
		}
		tree := unpack(m, e.Offset, e.Length, 1)[0].Children[0]
		obj = inspect(m, tree, nil)
		if got := flat(m, tree, sha256.New()); !bytes.Equal(got, flat(s.f, tree, sha256.New())) {
			t.Fatal("different flat hash")
		}
		if obj.Hash != inspect(s.f, tree, nil).Hash {
			t.Fatal("different NAR hash")
		}
		rejected(t, func() { m.slice(e.Offset-1, 1) })
		rejected(t, func() { m.slice(e.Offset+e.Length, 1) })
	}()
	// Check that no unpacked metadata points into the released mapping.
	if string(obj.Tree.Name) != "input" || !bytes.Equal(readAt(s.f, obj.Tree.Offset, obj.Tree.Size), data) {
		t.Fatal("lost file")
	}
	put(s.f, obj.Tree.Offset+obj.Tree.Size, []byte{1})
	rejected(t, func() { reader, release := s.readClone(e); defer release(); unpack(reader, e.Offset, e.Length, 1) })
}

func TestBuilderOutputs(t *testing.T) {
	dir := t.TempDir()
	const resultSize = 4 << 20
	c := Config{State: dir, Result: dir + "/result", ResultBytes: resultSize}
	// Simulate an already installed view and count calls to the local Nix CLI.
	save(dir+"/mounted", Mounted{Boot: bootID(), Generation: 1})
	f := must(os.Create(c.Result))
	check(f.Truncate(resultSize))
	check(f.Close())
	output := dir + "/out"
	check(os.WriteFile(output, []byte("value"), 0600))
	sh := must(exec.LookPath("sh"))
	check(os.WriteFile(dir+"/nix", []byte("#!"+sh+"\necho \"$@\" >> \"$CALLS\"\necho \"$OUTPUT\"\n"), 0700))
	t.Setenv("CALLS", dir+"/calls")
	t.Setenv("OUTPUT", output)
	t.Setenv("PATH", dir)
	job := Job{Drv: "/nix/store/test.drv", View: View{Generation: 1}}
	var lastHdr taskHeader
	build := func(outputs ...string) {
		job.Outputs = outputs
		input := jsonBytes(job)
		lastHdr = buildTaskHeader(resultSize, Task{Path: "/nix/store/pasiv-nix-builder", Input: input, View: job.View}, make([]byte, resultNonceSize))
		rf, direct := openDirect(c.Result, os.O_RDWR)
		writeTaskSetup(rf, direct, lastHdr, input)
		check(rf.Close())
		c.Builder(nil)
	}
	rejected(t, func() { build(dir + "/wrong") })
	rejected(t, func() { build(output, dir+"/missing") })
	rf, _ := openDirect(c.Result, os.O_RDONLY)
	if string(directReadAt(rf, lastHdr.OutputOffset, block)[:8]) == magic {
		rf.Close()
		t.Fatal("packed an unexpected result")
	}
	rf.Close()
	build(output)
	rf, _ = openDirect(c.Result, os.O_RDONLY)
	defer rf.Close()
	calls := string(must(os.ReadFile(dir + "/calls")))
	if strings.Count(calls, "\n") != 3 || strings.Contains(calls, "--dry-run") || string(directReadAt(rf, lastHdr.OutputOffset, block)[:8]) != magic {
		t.Fatalf("expected one build per assignment, got %q", calls)
	}
}
