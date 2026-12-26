package pasivnix

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// guest-test.sh runs this inside two disposable VMs with one shared device.
func TestGuest(t *testing.T) {
	if os.Getenv("PN_DISPOSABLE_GUEST") != "1" {
		t.Skip("requires disposable guest")
	}
	reader := strings.Contains(string(must(os.ReadFile("/proc/cmdline"))), "pn.reader")
	c := Config{Clients: []string{os.Getenv("PN_READER"), os.Getenv("PN_WRITER")}, State: "/state", Volume: "/dev/pmem0", Result: "/tmp/result"}
	t.Setenv("NIX_STATE_DIR", "/state/nix-state")
	extra := prefix + strings.Repeat("0", 32) + "-extra"
	dir := extra + "-dir"
	link := extra + "-link"
	covered := extra + "-boot"
	expr := `derivation {name="guest";system=builtins.currentSystem;builder="/bin/sh";args=["-c" "echo ok > $out"];preferLocalBuild=true;}`
	drv := run(nil, "nix-instantiate", "--store", "/state/eval", "-E", expr)
	if !reader {
		s := openStore(c)
		defer s.f.Close()
		s.adapter = filepath.Join(filepath.Dir(must(exec.LookPath("pasiv-nix-client"))), "../libexec/pasiv-nix-adapter")
		importer := drvImporter{s: s}
		defer importer.close()
		obj := importer.add(drv, show("/state/eval", drv)[filepath.Base(drv)])
		s.publish(map[string]*Object{drv: obj})
		time.Sleep(2 * time.Second)
		check(os.MkdirAll("/tmp/subtree/sub", 0755))
		check(os.WriteFile("/tmp/subtree/sub/file", []byte("nested"), 0444))
		check(os.Symlink("relative", "/tmp/link"))
		s.publish(map[string]*Object{extra: s.local("/etc/passwd"), dir: s.local("/tmp/subtree"), link: s.local("/tmp/link"), covered: s.local("/etc/group")})
		f := must(os.Create(c.Result))
		check(f.Truncate(4 << 20))
		check(f.Close())
		worker := Config{State: "/state/worker", Role: "builder", Volume: c.Volume, Result: c.Result}
		check(os.WriteFile("/tmp/worker.json", jsonBytes(worker), 0600))
		job := Job{Drv: drv, Outputs: []string{obj.Plan.Outputs["out"].Path}, View: s.view()}
		hdr := buildTaskHeader(4<<20, Task{Path: "/nix/store/pasiv-nix-builder", Input: jsonBytes(job), View: job.View}, make([]byte, resultNonceSize))
		rf, direct := openDirect(c.Result, os.O_RDWR)
		writeTaskSetup(rf, direct, hdr, jsonBytes(job))
		check(rf.Close())
		cmd := exec.Command("pasiv-nix-builder")
		cmd.Env = append(os.Environ(), "PASIV_NIX_CONFIG=/tmp/worker.json")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		cmd.Stderr = os.Stderr
		check(cmd.Run())
		f = must(os.Open(c.Result))
		defer f.Close()
		length := packedLength(directReadAt(f, hdr.OutputOffset, block), false, hdr.OutputLimit)
		tree := unpack(f, hdr.OutputOffset, length, 1)[0]
		require(string(readAt(f, tree.Offset, tree.Size)) == "ok\n", "incorrect build result")
		importer.close() // the test kills all adapters
		testGuestDaemon(t, c)
		return
	}
	wait := func(i int) View {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if v := c.manifest().view(); v.Generation >= i {
				require(v.Generation == i, "guest missed a generation")
				c.install(v)
				return v
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("did not observe generation %d", i)
		return View{}
	}
	// The initramfs used the prebuilt image for nix-instantiate. Detach it
	// before publication so only StoreFS can provide the bootstrap paths.
	check(unix.Unmount(target, 0))
	c.install(View{})
	t.Run("live", func(t *testing.T) {
		boot := must(os.Open(covered))
		defer boot.Close()
		require(string(must(os.ReadFile(covered))) == "bootstrap", "missing bootstrap")
		if _, err := os.Lstat(link); !os.IsNotExist(err) {
			t.Fatal("expected negative dentry")
		}
		check(os.WriteFile(extra, []byte("shadowed"), 0444))
		check(os.MkdirAll(dir+"/sub", 0755))
		check(os.WriteFile(dir+"/sub/file", []byte("nested"), 0444))
		backing := holdTree(t, dir)
		local := run(nil, "nix-instantiate", "--store", "local", "-E", strings.Replace(expr, "guest", "local", 1))
		wait(1)
		fd := must(os.Open(drv))
		defer fd.Close()
		var st unix.Statx_t
		check(unix.Statx(unix.AT_FDCWD, drv, 0, unix.STATX_BASIC_STATS, &st))
		require(st.Attributes&unix.STATX_ATTR_DAX != 0, "DAX was disabled")
		t.Log("DAX enabled on read-only guest")
		before := c.mounted()
		v := wait(2)
		testGuestRoutes(t, c, before, v, backing, extra, dir, link, covered)
		require(os.SameFile(must(boot.Stat()), must(os.Stat(covered))), "bootstrap inode changed during retirement")
		require(os.SameFile(must(fd.Stat()), must(os.Stat(drv))), "publication changed inode")

		require(string(readAt(fd, 0, 7)) == "Derive(", "old fd lost")
		require(len(must(os.ReadFile(local))) > 0, "lost pending local entry")
	})
	t.Run("reboot", func(t *testing.T) { testGuestReboot(t, c, drv, extra) })
}

// StoreFS loses its routes on reboot. Published paths come back from the
// root directory and private ones from their saved inode numbers.
func testGuestReboot(t *testing.T, c Config, drv, extra string) {
	t.Helper()
	m := c.mounted()
	volume := c.openMetadata()
	defer volume.Close()
	at, _ := readObject(volume, installedNID(c, m, drv))
	private := extra + "-private"
	m.Private = placements{private: at}
	m.Boot = "previous"
	save(c.State+"/mounted", m)
	check(unix.Unmount(target, 0))
	v := View{Round: m.Round, Generation: m.Generation + 1, Root: m.Root}
	c.install(v)
	require(string(must(os.ReadFile(private))) == string(must(os.ReadFile(drv))), "lost private path")
	require(string(must(os.ReadFile(extra))) == string(must(os.ReadFile("/etc/passwd"))), "lost published path")
	m = c.mounted()
	require(m.active() && m.Private[private].NID == at.NID && len(m.publishedPins()) > 0, "lost private pins")
	// Nix has no use for it, unlike the published paths.
	client := must(exec.LookPath("pasiv-nix-client"))
	check(os.Symlink(filepath.Join(filepath.Dir(client), "../libexec"), "/libexec"))
	c.rotate(v, true)
	_, err := os.Lstat(private)
	require(os.IsNotExist(err) && len(c.mounted().Private) == 0, "unused private path survived")
	must(os.Lstat(drv))
}

func testGuestRoutes(t *testing.T, c Config, before Mounted, v View, backing heldTree, extra, dir, link, covered string) {
	t.Helper()
	count := 0
	for _, line := range strings.Split(string(must(os.ReadFile("/proc/self/mountinfo"))), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		require(!strings.HasPrefix(fields[4], prefix) && !strings.Contains(line, " - erofs "), "attached lower mount")
		if fields[4] == target {
			count++
			require(strings.Contains(line, " - storefs "), "unexpected store mount")
		}
	}
	require(count == 1, "expected one store mount")
	if _, err := os.Lstat(c.State + "/store"); !os.IsNotExist(err) {
		t.Fatalf("unexpected second store path: %v", err)
	}
	require(guestStat(target).Dev != guestStat(c.State).Dev, "store shares state device")
	var fs unix.Statfs_t
	check(unix.Statfs(target, &fs))
	require(fs.Flags&(unix.ST_NOSUID|unix.ST_NODEV) == unix.ST_NOSUID|unix.ST_NODEV, "unsafe store mount flags")
	require(string(must(os.ReadFile(extra))) == string(must(os.ReadFile("/etc/passwd"))), "stale backing")
	require(must(os.Readlink(link)) == "relative", "changed top-level symlink")
	require(string(must(os.ReadFile(covered))) == string(must(os.ReadFile("/etc/group"))), "bootstrap not covered")
	routedTree := holdTree(t, dir)
	require(!os.SameFile(must(backing.top.Stat()), must(routedTree.top.Stat())), "local tree not promoted")
	for _, d := range []*os.File{backing.top, backing.sub} {
		require(must(os.Readlink("/proc/self/fd/"+strconv.Itoa(int(d.Fd())))) == d.Name(), "promotion unlinked an open directory")
	}
	check(unix.Close(must(unix.Openat(int(backing.sub.Fd()), "file", unix.O_RDONLY, 0))))
	// Simulate process loss after ioctl, before mounted was written.
	save(c.State+"/pending-view", pendingView{bootID(), v, false})
	save(c.State+"/mounted", before)
	c.replay()
	require(os.SameFile(must(routedTree.top.Stat()), must(os.Stat(dir))), "replay changed routed inode")
	root := must(unix.Open(target, unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	defer unix.Close(root)
	err := updateRoutes(root, []route{storeRoute(dropRoute, dir), storeRoute(assertEROFS, extra+"-absent")})
	require(err == unix.ENOENT && routed(root, dir), "partial route commit")
	require(routed(root, covered), "shared publication mistaken for bootstrap")
	// Interrupt cleanup between the rename and the recursive unlink.
	check(updateRoutes(root, []route{storeRoute(cleanShadow, dir)}))
	moved := prefix + trash + "/" + filepath.Base(dir)
	require(os.SameFile(must(os.Stat(moved)), must(backing.top.Stat())), "wrong shadow moved")
	require(os.SameFile(must(os.Stat(dir)), must(routedTree.top.Stat())), "cleanup exposed shadow")
	dead := []string{extra, dir, link, covered}
	routes := retireRoutes(root, dead)
	require(len(must(os.ReadDir(prefix+trash))) == 0, "leftover trash")
	check(updateRoutes(root, routes))
	check(os.WriteFile(extra, []byte("new local"), 0600))
	check(updateRoutes(root, retireRoutes(root, dead)))
	require(string(must(os.ReadFile(extra))) == "new local", "retirement replay removed new local file")
	check(os.Remove(extra))
	for _, p := range []string{dir, extra, link} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("route survived removal", p)
		}
	}
	require(!routed(root, covered) && string(must(os.ReadFile(covered))) == "bootstrap", "bootstrap not restored")
	backing.checkRemoved(t)
	routedTree.checkSnapshot(t)
	// Publish a different immutable subtree under exactly the same name.
	src := localEROFS("/etc/fixtures.erofs")
	defer src.Close()
	check(updateRoutes(root, []route{storeRoute(int(src.Fd()), dir)}))
	require(string(must(os.ReadFile(dir+"/sub/file"))) == "replacement", "missing replacement")
	backing.checkRemoved(t)
	routedTree.checkSnapshot(t)
	check(updateRoutes(root, []route{storeRoute(dropRoute, dir)}))
	t.Log("verified detached routes, replay, removal and bootstrap restoration")
}

type heldTree struct {
	top, sub, file *os.File
	data           []byte
}

func holdTree(t *testing.T, dir string) heldTree {
	t.Helper()
	open := func(p string) *os.File {
		f := must(os.Open(p))
		t.Cleanup(func() { check(f.Close()) })
		return f
	}
	tree := heldTree{top: open(dir), sub: open(dir + "/sub"), file: open(dir + "/sub/file")}
	tree.data = must(unix.Mmap(int(tree.file.Fd()), 0, 6, unix.PROT_READ, unix.MAP_SHARED))
	t.Cleanup(func() { check(unix.Munmap(tree.data)) })
	require(string(tree.data) == "nested", "initial mmap failed")
	return tree
}

// A retired image remains a snapshot through open descriptors. Resolve
// both a cached child and a multi-component path after the name is reused.
func (tree heldTree) checkSnapshot(t *testing.T) {
	t.Helper()
	for d, path := range map[*os.File]string{tree.top: "sub/file", tree.sub: "file"} {
		fd := must(unix.Openat(int(d.Fd()), path, unix.O_RDONLY, 0))
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		require(os.SameFile(must(f.Stat()), must(tree.file.Stat())), "dirfd switched snapshots")
		require(string(readAt(f, 0, 6)) == "nested", "lost snapshot data")
		checkDir := strings.Split(path, "/")[0]
		must(d.Seek(0, 0))
		require(slices.Equal(must(d.Readdirnames(-1)), []string{checkDir}), "lost snapshot listing")
	}
	require(string(readAt(tree.file, 0, 6)) == "nested" && string(tree.data) == "nested", "lost snapshot file or mapping")
}

// The shadowed ext4 copy was recursively unlinked after moving to the private trash directory.
func (tree heldTree) checkRemoved(t *testing.T) {
	t.Helper()
	for _, f := range []*os.File{tree.top, tree.sub, tree.file} {
		var st unix.Stat_t
		check(unix.Fstat(int(f.Fd()), &st))
		if st.Nlink != 0 {
			t.Errorf("%s still has %d links", f.Name(), st.Nlink)
		}
		path := must(os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))))
		moved := prefix + trash + "/" + strings.TrimPrefix(f.Name(), prefix)
		if path != f.Name()+" (deleted)" && path != moved+" (deleted)" {
			t.Errorf("unexpected deleted path %q", path)
		}
	}
	cwd := must(os.Open("."))
	defer cwd.Close()
	defer cwd.Chdir()
	for d, child := range map[*os.File]string{tree.top: "sub", tree.sub: "file"} {
		fd := int(d.Fd())
		childFD, err := unix.Openat(fd, child, unix.O_RDONLY, 0)
		if childFD >= 0 {
			unix.Close(childFD)
		}
		if err != unix.ENOENT {
			t.Errorf("%s lookup after removal: %v", d.Name(), err)
		}
		for _, name := range []string{".", ".."} {
			check(unix.Close(must(unix.Openat(fd, name, unix.O_DIRECTORY|unix.O_RDONLY, 0))))
		}
		must(d.Seek(0, 0))
		// iterate_dir rejects a dead ext4 directory before calling readdir.
		if entries, err := d.Readdirnames(-1); !os.IsNotExist(err) || len(entries) != 0 {
			t.Errorf("%s readdir after removal: %v, %v, want no entries and ENOENT", d.Name(), entries, err)
		}
		check(unix.Fchdir(fd))
		if wd, err := unix.Getwd(); err != unix.ENOENT {
			t.Errorf("getcwd in %s returned %q, %v", d.Name(), wd, err)
		}
		check(cwd.Chdir())
	}
	require(string(readAt(tree.file, 0, 6)) == "nested" && string(tree.data) == "nested", "lost removed file or mapping")
}

// Exercise the packaged daemon, coordinator, result ingestion and mount
// barrier together. Only the remote weir is replaced for this assignment.
func testGuestDaemon(t *testing.T, coordinator Config) {
	coordinator.Role = "coordinator"
	coordinator.ResultBytes = 4 << 20
	testWeir(t, &coordinator, func(slot int, resultPath string, enc *cbor.Encoder, dec *cbor.Decoder) {
		check(enc.Encode(buildEvent{Restored: true}))
		hdr, input := readTaskHeaderAndInput(resultPath)
		var job Job
		check(json.Unmarshal(input, &job))
		require(strings.HasSuffix(job.Drv, "-proxied.drv"), "unexpected assignment")
		check(os.WriteFile("/tmp/fixture", []byte("from-weir"), 0444))
		f := must(os.OpenFile(resultPath, os.O_RDWR, 0))
		packAt(f, hdr.OutputOffset, []string{"/tmp/fixture"})
		check(f.Sync())
		check(f.Close())
		rf, direct := openDirect(resultPath, os.O_RDWR)
		ring := newTaskRingWriter(rf, direct, hdr)
		ring.finish(0)
		ring.close()
		check(rf.Close())
		check(enc.Encode(buildEvent{Stopped: true}))
		finishTestWeir(coordinator, resultPath, enc, dec)
	})
	client := startGuestDaemon(t, coordinator)
	expr := `derivation { name="proxied";system=builtins.currentSystem;builder="/bin/false";preferLocalBuild=true;src=builtins.toFile "input" "text"; }`
	path := run(nil, "nix-build", "--no-out-link", "-E", expr)
	require(string(must(os.ReadFile(path))) == "from-weir", "unpublished result")
	drv := run(nil, "nix-instantiate", "-E", expr)
	require(run(nil, "nix", "build", "--no-link", "--print-out-paths", drv+"^*") == path, "cache hit failed")
	t.Log("stock nix-build saw coordinator publication and nix build reused it")
	before := client.mounted()
	fd := must(os.Open(path))
	defer fd.Close()
	var page Extent
	// Hold off the poller until the coordinator has overwritten both
	// manifest slots. A live client must only map the newly added files.
	func() {
		defer lock(client.State + "/client.lock")()
		s := openStore(coordinator)
		defer s.f.Close()
		for i := range 10 {
			p := prefix + strings.Repeat("0", 32) + "-gap-" + strconv.Itoa(i)
			s.publish(map[string]*Object{p: s.local("/etc/passwd")})
		}
		require(installedNID(client, before, path) == metaNID(s.Objects[path].Meta), "wrong installed root")
		page = Extent{s.Objects[path].Tree.Offset, block}
	}()
	last := prefix + strings.Repeat("0", 32) + "-gap-9"
	run(nil, "env", "PASIV_NIX_CONFIG=/tmp/client.json", "pasiv-nix-client", "refresh", last)
	run(nil, "nix-store", "--check-validity", last)
	require(string(must(os.ReadFile(last))) == string(must(os.ReadFile("/etc/passwd"))), "missing catch-up data")
	require(os.SameFile(must(fd.Stat()), must(os.Stat(path))), "catch-up replaced existing inode")
	t.Log("caught up after ten missed publications")
	testCollection(t, coordinator, client, path, last, fd, page)
}

// Collect while this client uses some paths, changes its mind about others,
// and a second client answers late.
func testCollection(t *testing.T, coordinator, client Config, path, last string, fd *os.File, page Extent) {
	t.Helper()
	catalog := func() Catalog {
		s := openStore(coordinator)
		defer s.f.Close()
		return *s.Catalog
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for range 400 {
			if ok() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("timeout: " + what)
	}
	valid := func(p string) bool {
		return exec.Command("nix-store", "--check-validity", p).Run() == nil
	}
	exists := func(p string) bool {
		_, err := os.Lstat(p)
		return err == nil
	}
	other := client
	other.ClientIP = os.Getenv("PN_READER")
	propose := func() int {
		run(nil, "env", "PASIV_NIX_CONFIG=/tmp/coordinator.json", "pasiv-nix-coordinator", "gc")
		id := catalog().Proposal
		require(id != 0, "missing proposal")
		until("answer", func() bool { return client.mounted().Answered == id })
		return id
	}
	decide := func(id int, kept ...string) {
		other.rpc(Request{Op: "release", Since: id, Paths: kept}, nil)
		until("decision", func() bool { m := client.mounted(); return m.Proposal == 0 && m.Generation > id })
	}

	// A source that both this client and the coordinator have.
	check(os.WriteFile("/tmp/source", []byte("shared source"), 0644))
	source := run(nil, "nix-store", "--add", "/tmp/source")
	run(nil, "env", "PASIV_NIX_CONFIG=/tmp/client.json", "pasiv-nix-client", "sync")
	require(exists(source) && catalog().Objects[source] != nil, "source was not published")

	gap := func(i int) string { return strings.TrimSuffix(last, "9") + strconv.Itoa(i) }
	id := propose()
	require(valid(path), "released a path with an open file")
	for _, p := range []string{source, gap(1), gap(2), last} {
		require(!valid(p) && exists(p), "expected an unregistered but visible path: "+p)
	}
	run(nil, "nix-store", "--realise", last)
	require(run(nil, "nix-store", "--add", "/tmp/source") == source && valid(source), "cannot add a released source")
	require(valid(last) && !valid(gap(1)), "reclaimed the wrong paths")
	require(catalog().Proposal == id, "decided without the second client")
	decide(id, gap(2))
	require(valid(gap(2)) && exists(gap(2)), "path kept by another client is unregistered")
	require(!valid(gap(1)) && !exists(gap(1)), "dead path still visible")
	for _, p := range []string{path, last, source} {
		require(valid(p) && catalog().Objects[p] != nil, "evicted a path in use: "+p)
	}
	require(len(client.mounted().Private) == 0, "client kept a private route")
	require(os.SameFile(must(fd.Stat()), must(os.Stat(path))), "GC replaced an inode in use")
	require(string(readAt(fd, 0, 9)) == "from-weir", "open file inaccessible")
	t.Log("evicted only paths that no client kept")

	// A pipe buffer doesn't keep the path, but its page must stay untouched.
	data := must(unix.Mmap(int(fd.Fd()), 0, block, unix.PROT_READ, unix.MAP_SHARED))
	r, w, err := os.Pipe()
	check(err)
	defer r.Close()
	defer w.Close()
	iov := unix.Iovec{Base: &data[0]}
	iov.SetLen(9)
	require(must(unix.Vmsplice(int(w.Fd()), []unix.Iovec{iov}, 0)) == 9, "short vmsplice")
	check(unix.Munmap(data))
	check(fd.Close())
	decide(propose())
	require(!exists(path), "dead path still visible")
	waitPins := func(want []Extent) {
		t.Helper()
		until("pins", func() bool {
			s := openStore(coordinator)
			defer s.f.Close()
			got, ok := s.pool().Reports[os.Getenv("PN_WRITER")]
			return ok && slices.Equal(got, want)
		})
	}
	waitPins([]Extent{page})
	buf := make([]byte, 9)
	must(io.ReadFull(r, buf))
	require(string(buf) == "from-weir", "vmsplice data changed")
	waitPins(nil)
	t.Log("released vmsplice pin after the collection")

	// A reboot loses recent database writes and registers all paths again.
	// It must take back the answer before it does.
	check(os.WriteFile("/tmp/source", []byte("another source"), 0644))
	source = run(nil, "nix-store", "--add", "/tmp/source")
	run(nil, "env", "PASIV_NIX_CONFIG=/tmp/client.json", "pasiv-nix-client", "sync")
	propose()
	require(!valid(source), "expected an unregistered path")
	answered := func() bool {
		s := openStore(coordinator)
		defer s.f.Close()
		return slices.Contains(s.proposal().Answered, os.Getenv("PN_WRITER"))
	}
	require(answered(), "missing answer")
	for _, args := range []string{"client daemon", "adapter"} {
		_ = exec.Command("busybox", "pkill", "-9", "-f", "pasiv-nix-"+args).Run()
	}
	until("unmount", func() bool { return unix.Unmount(target, 0) == nil })
	m := client.mounted()
	require(len(m.Released) > 0, "forgot the released paths")
	m.Boot = "previous"
	save(client.State+"/mounted", m)
	t.Setenv("NIX_REMOTE", "")
	t.Setenv("NIX_STATE_DIR", "/state/nix-state")
	client.refresh()
	require(!answered(), "rebooted with an old answer")
	m = client.mounted()
	require(valid(source) && len(m.Released) == 0 && m.Answered == 0, "released paths are not registered after a reboot")
	t.Log("took back the answer on reboot")
}

func installedNID(c Config, m Mounted, path string) uint64 {
	volume := c.openMetadata()
	defer volume.Close()
	names, _ := rootChanges(volume, Extent{}, m.Root)
	return names[path]
}

func startGuestDaemon(t *testing.T, coordinator Config) Config {
	coordinator.Address = "[fd42::1]:9600"
	check(os.WriteFile("/tmp/coordinator.json", jsonBytes(coordinator), 0600))
	client := Config{State: "/state/client", Role: "client", Volume: coordinator.Volume,
		Address: coordinator.Address, ClientIP: os.Getenv("PN_WRITER")}
	server := exec.Command("pasiv-nix-coordinator", "serve")
	server.Env = append(os.Environ(), "PASIV_NIX_CONFIG=/tmp/coordinator.json")
	server.Stderr = os.Stderr
	check(server.Start())
	t.Cleanup(func() { server.Process.Kill(); server.Wait() })
	// An existing catalog may take longer to open and recover than the
	// client's Unix socket takes to appear. Wait for the coordinator first.
	deadline := time.Now().Add(20 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp6", coordinator.Address, time.Second)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("coordinator did not listen: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	check(os.WriteFile("/tmp/client.json", jsonBytes(client), 0600))
	t.Setenv("PASIV_NIX_CONFIG", "/tmp/client.json")
	daemon := exec.Command("pasiv-nix-client", "daemon")
	daemon.Stderr = os.Stderr
	check(daemon.Start())
	t.Cleanup(func() { daemon.Process.Kill(); daemon.Wait() })
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(daemonSocket); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Setenv("NIX_STATE_DIR", "/nix/var/nix")
	t.Setenv("NIX_REMOTE", "daemon")
	return client
}
