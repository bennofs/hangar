package main

import (
	"github.com/fxamacker/cbor/v2"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// guest-test.sh runs this inside two disposable VMs with one shared device.
func TestGuest(t *testing.T) {
	if os.Getenv("PN_DISPOSABLE_GUEST") != "1" {
		t.Skip("requires disposable guest")
	}
	reader := strings.Contains(string(must(os.ReadFile("/proc/cmdline"))), "pn.reader")
	c := Config{Clients: []string{"reader", "writer"}, State: "/state", Volume: "/dev/pmem0", Result: "/tmp/result"}
	t.Setenv("NIX_STATE_DIR", "/state/nix-state")
	extra := prefix + strings.Repeat("0", 32) + "-extra"
	expr := `derivation {name="guest";system=builtins.currentSystem;builder="/bin/sh";args=["-c" "echo ok > $out"];preferLocalBuild=true;}`
	drv := run(nil, "nix-instantiate", "--store", "/state/eval", "-E", expr)
	if !reader {
		s := openStore(c)
		defer s.f.Close()
		s.adapter = filepath.Join(filepath.Dir(must(exec.LookPath("pasiv-nix"))), "../libexec/pasiv-nix-adapter")
		importer := drvImporter{s: s}
		defer importer.close()
		obj := importer.add(drv, show("/state/eval", drv)[filepath.Base(drv)])
		s.publish(map[string]*Object{drv: obj})
		time.Sleep(2 * time.Second)
		s.publish(map[string]*Object{extra: s.local("/etc/passwd")})
		check(os.WriteFile(c.Result, nil, 0600))
		c.worker(Job{Drv: drv, Outputs: []string{obj.Plan.Outputs["out"].Path}, View: s.view(0)})
		f := must(os.Open(c.Result))
		defer f.Close()
		tree := unpack(f, 0, must(f.Stat()).Size(), 1)[0]
		require(string(readAt(f, tree.Offset, tree.Size)) == "ok\n", "incorrect build result")
		testGuestDaemon(t, c)
		return
	}
	wait := func(i int) {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			v := c.latest(i - 1)
			if v.Generation >= i {
				c.install(v)
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("did not observe generation %d", i)
	}
	c.install(View{})
	local := run(nil, "nix-instantiate", "--store", "local", "-E", strings.Replace(expr, "guest", "local", 1))
	wait(1)
	fd := must(os.Open(drv))
	defer fd.Close()
	var st unix.Statx_t
	check(unix.Statx(unix.AT_FDCWD, drv, 0, unix.STATX_BASIC_STATS, &st))
	require(st.Attributes&unix.STATX_ATTR_DAX != 0, "DAX was disabled")
	t.Log("DAX enabled on read-only guest")
	wait(2)
	require(os.SameFile(must(fd.Stat()), must(os.Stat(drv))), "publication changed inode")
	require(len(must(os.ReadFile(extra))) > 0, "new path missing")
	require(string(readAt(fd, 0, 7)) == "Derive(", "old fd lost")
	require(len(must(os.ReadFile(local))) > 0, "lost pending local entry")
}

// Exercise the packaged daemon, coordinator, result ingestion and mount
// barrier together. Only the remote weir is replaced for this assignment.
func testGuestDaemon(t *testing.T, coordinator Config) {
	coordinator.Role = "coordinator"
	coordinator.ResultBytes = 1 << 20
	testWeir(t, &coordinator, func(job Job, enc *cbor.Encoder, dec *cbor.Decoder) {
		require(strings.HasSuffix(job.Drv, "-proxied.drv"), "unexpected assignment")
		check(os.WriteFile("/tmp/fixture", []byte("from-weir"), 0444))
		f := must(os.Create("/tmp/fixture.pack"))
		defer f.Close()
		length := pack(f, []string{"/tmp/fixture"})
		deliverResult(coordinator, f, length, enc, dec)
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
	// Hold off the poller until the coordinator has overwritten the whole
	// delta window. A live client must only map the newly added files.
	func() {
		defer lock(client.State + "/client.lock")()
		s := openStore(coordinator)
		defer s.f.Close()
		for i := range 10 {
			p := prefix + strings.Repeat("0", 32) + "-gap-" + strconv.Itoa(i)
			s.publish(map[string]*Object{p: s.local("/etc/passwd")})
		}
		require(client.latest(before.Generation).Reset, "expected delta overflow")
	}()
	last := prefix + strings.Repeat("0", 32) + "-gap-9"
	run(nil, "env", "PASIV_NIX_CONFIG=/tmp/client.json", "pasiv-nix", "refresh", last)
	run(nil, "nix-store", "--check-validity", last)
	require(string(must(os.ReadFile(last))) == string(must(os.ReadFile("/etc/passwd"))), "missing catch-up data")
	require(os.SameFile(must(fd.Stat()), must(os.Stat(path))), "catch-up replaced existing inode")
	t.Log("caught up after ten missed publications")
	run(nil, "env", "PASIV_NIX_CONFIG=/tmp/coordinator.json", "pasiv-nix", "gc")
	for i := 0; i < 200; i++ {
		s := openStore(coordinator)
		pool := s.pool()
		s.f.Close()
		if pins, ok := pool.Reports["writer"]; ok {
			require(len(pins) > 0 && client.mounted().Private[path] != nil, "missing runtime pin")
			protected := false
			for _, l := range before.Layers {
				if len(subtract(l.metadata(), pins)) == 0 {
					protected = true
				}
			}
			require(protected, "lost device lease")
			require(os.SameFile(must(fd.Stat()), must(os.Stat(path))), "GC replaced retained inode")
			require(string(must(os.ReadFile(path))) == "from-weir", "private layer inaccessible")
			require(string(readAt(fd, 0, 9)) == "from-weir", "detached file inaccessible")
			t.Log("runtime path retained across global collection")
			// Leave just a pipe buffer referencing the DAX page. In the
			// second round even the device journal will already be gone.
			page := Extent{client.mounted().Private[path].Offset, block}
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
			run(nil, "nix", "store", "gc")
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("dead private path still visible")
			}
			waitPins := func(round int, want []Extent) {
				t.Helper()
				for j := 0; j < 200; j++ {
					current := openStore(coordinator)
					p := current.pool()
					current.f.Close()
					if got, ok := p.Reports["writer"]; ok && p.Round == round && slices.Equal(got, want) {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
				t.Fatalf("round %d did not converge to pins %v", round, want)
			}
			waitPins(pool.Round, []Extent{page})
			run(nil, "env", "PASIV_NIX_CONFIG=/tmp/coordinator.json", "pasiv-nix", "gc")
			current := openStore(coordinator)
			round := current.Round
			current.f.Close()
			require(round > pool.Round, "missing second collection")
			waitPins(round, []Extent{page})
			buf := make([]byte, 9)
			must(io.ReadFull(r, buf))
			require(string(buf) == "from-weir", "vmsplice data changed")
			waitPins(round, nil)
			t.Log("released vmsplice pin after two collections")
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("client failed to acknowledge collection")
}

func deliverResult(coordinator Config, f *os.File, length int64, enc *cbor.Encoder, dec *cbor.Decoder) {
	_, err := f.Seek(0, 0)
	check(err)
	check(enc.Encode(buildEvent{Length: length}))
	var reply map[string]int64
	check(dec.Decode(&reply))
	volume := must(os.OpenFile(coordinator.Volume, os.O_RDWR, 0))
	defer volume.Close()
	must(io.CopyN(io.NewOffsetWriter(volume, reply["offset"]), f, length))
	check(volume.Sync())
	check(enc.Encode(buildEvent{Done: true}))
}
func startGuestDaemon(t *testing.T, coordinator Config) Config {
	check(os.WriteFile("/tmp/coordinator.json", jsonBytes(coordinator), 0600))
	client := Config{State: "/state/client", Role: "client", Volume: coordinator.Volume,
		Coordinator: []string{"env", "PASIV_NIX_CONFIG=/tmp/coordinator.json", "pasiv-nix", "serve", "writer"}}
	check(os.WriteFile("/tmp/client.json", jsonBytes(client), 0600))
	t.Setenv("PASIV_NIX_CONFIG", "/tmp/client.json")
	daemon := exec.Command("pasiv-nix", "daemon")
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
