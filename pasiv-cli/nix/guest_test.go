package pasivnix

import (
	"encoding/json"
	"fmt"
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
		// Boot like a VM with its own disk. The client covers this mount.
		publishRuntime(c)
		s.refresh()
		run(nil, "/preboot", s.Volume, fmt.Sprint(s.Current.Meta.Offset), fmt.Sprint(s.Current.Meta.Length), "0")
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
	// The initramfs used the prebuilt image for nix-instantiate. Detach it, so
	// that the store starts with a copy of these tools.
	check(unix.Unmount(target, 0))
	c.install(View{})
	t.Log("reader is ready")
	require(string(must(os.ReadFile(covered))) == "bootstrap", "missing bootstrap")
	require(!visible(link), "expected negative dentry")
	check(os.WriteFile(extra, []byte("local"), 0444))
	check(os.MkdirAll(dir+"/sub", 0755))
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
	checkStoreMount(t)
	require(must(os.Readlink(link)) == "relative", "changed top-level symlink")
	// Local copies stay in use until they are deleted.
	for _, p := range []string{extra, dir, covered} {
		require(isLocal(p), "publication replaced a local copy")
		check(os.RemoveAll(p))
		require(!isLocal(p), "missing published path")
	}
	require(string(must(os.ReadFile(extra))) == string(must(os.ReadFile("/etc/passwd"))), "wrong file contents")
	require(string(must(os.ReadFile(covered))) == string(must(os.ReadFile("/etc/group"))), "wrong file contents")
	require(string(must(os.ReadFile(dir+"/sub/file"))) == "nested", "wrong directory contents")

	// Simulate a crash after the view became visible, before it was saved.
	inode := guestInode(dir + "/sub")
	save(c.State+"/mounted", before)
	c.install(v)
	require(guestInode(dir+"/sub") == inode, "repeated installation changed an inode")
	require(os.SameFile(must(fd.Stat()), must(os.Stat(drv))), "publication changed inode")
	require(string(readAt(fd, 0, 7)) == "Derive(", "old fd lost")
	require(len(must(os.ReadFile(local))) > 0, "lost pending local entry")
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
	require(isLocal(source) && catalog().Objects[source] != nil, "source was not published")

	gap := func(i int) string { return strings.TrimSuffix(last, "9") + strconv.Itoa(i) }
	id := propose()
	require(registered(path), "released a path with an open file")
	for _, p := range []string{source, gap(1), gap(2), last} {
		require(!registered(p) && visible(p), "expected an unregistered but visible path: "+p)
	}
	require(!isLocal(source), "released path kept its local copy")
	run(nil, "nix-store", "--realise", last)
	require(run(nil, "nix-store", "--add", "/tmp/source") == source && registered(source), "cannot add a released source")
	require(registered(last) && !registered(gap(1)), "reclaimed the wrong paths")
	require(catalog().Proposal == id, "decided without the second client")
	decide(id, gap(2))
	require(registered(gap(2)) && visible(gap(2)), "path kept by another client is unregistered")
	require(!registered(gap(1)) && !visible(gap(1)), "dead path still visible")
	for _, p := range []string{path, last, source} {
		require(registered(p) && catalog().Objects[p] != nil, "evicted a path in use: "+p)
	}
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
	require(!visible(path), "dead path still visible")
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
	require(!registered(source), "expected an unregistered path")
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
	require(registered(source) && len(m.Released) == 0 && m.Answered == 0, "released paths are not registered after a reboot")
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
