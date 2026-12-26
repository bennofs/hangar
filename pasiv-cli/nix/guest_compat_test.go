package pasivnix

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// The test endpoint substitutes for VM provisioning and clone-range only.
// Each assignment runs the packaged worker in a fresh mount namespace and DB.
func guestWorkers(t *testing.T) *atomic.Int32 {
	c := Config{State: "/state/coordinator", Role: "coordinator", Volume: "/dev/pmem0", Clients: []string{os.Getenv("PN_WRITER")}, ResultBytes: 8 << 20}
	check(os.Mkdir(c.State, 0700))
	publishRuntime(c)
	check(os.Mkdir("/state/client", 0700))
	run(nil, "sh", "-ec", bootSeed, "sh", "/state/client")
	var jobs atomic.Int32
	testWeir(t, &c, func(slot int, resultPath string, enc *cbor.Encoder, dec *cbor.Decoder) {
		jobs.Add(1)
		check(enc.Encode(buildEvent{Restored: true}))
		hdr, _ := readTaskHeaderAndInput(resultPath)
		d := must(os.MkdirTemp("/state", "worker"))
		defer os.RemoveAll(d)
		worker := Config{State: d, Role: "builder", Volume: c.Volume, Result: resultPath}
		check(os.WriteFile(d+"/config", jsonBytes(worker), 0600))
		rf, direct := openDirect(resultPath, os.O_RDWR)
		ring := newTaskRingWriter(rf, direct, hdr)
		ring.writeStatus(taskStateRunning, 0)
		cmd := exec.Command("sh", "-ec", "umount /nix/store\n"+bootSeed+"exec pasiv-nix-builder", "sh", d)
		cmd.Env = append(os.Environ(), "PASIV_NIX_CONFIG="+d+"/config", "NIX_REMOTE=local", "NIX_LOG_DIR="+d+"/log")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
		cmd.Stdout = ring
		cmd.Stderr = ring
		err := cmd.Run()
		code := int64(0)
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = int64(exitErr.ExitCode())
			} else {
				code = -1
			}
		}
		ring.finish(code)
		ring.close()
		check(rf.Close())
		check(enc.Encode(buildEvent{Stopped: true}))
		if code != 0 {
			return
		}
		finishTestWeir(c, resultPath, enc, dec)
	})
	startGuestDaemon(t, c)
	return &jobs
}

func graph(seed int64) (string, int) {
	r := rand.New(rand.NewSource(seed))
	var expr strings.Builder
	expr.WriteString("let ")
	n := 2 + r.Intn(4)
	for i := range n {
		fmt.Fprintf(&expr, `n%d=derivation { name="graph-%d-%d"; system=builtins.currentSystem; builder="/bin/sh"; preferLocalBuild=%t; allowSubstitutes=%t; outputs=["out" "dev"]; `, i, seed, i, r.Intn(2) == 0, r.Intn(2) == 0)
		script := "echo root > $out"
		if i > 0 {
			fmt.Fprintf(&expr, "a=n%d.%s; b=n%d.%s;", i-1, []string{"out", "dev"}[r.Intn(2)], r.Intn(i), []string{"out", "dev"}[r.Intn(2)])
			script = "echo $a $b > $out; /bin/cat $a $b >> $out"
		}
		fmt.Fprintf(&expr, `args=["-ec" "%s; echo $out > $dev"]; }; `, script)
	}
	fmt.Fprintf(&expr, "in n%d", n-1)
	return expr.String(), n
}

func channelFixture() {
	f := must(os.Create("/tmp/nixexprs.tar.gz"))
	gz := gzip.NewWriter(f)
	w := tar.NewWriter(gz)
	for _, entry := range [][2]string{{"default.nix", `{}: { hello.version = "fixture"; }`}, {strings.Repeat("deep/", 20) + "file", "data"}} {
		check(w.WriteHeader(&tar.Header{Name: "nixpkgs-1/" + entry[0], Mode: 0644, Size: int64(len(entry[1]))}))
		must(w.Write([]byte(entry[1])))
	}
	check(w.Close())
	check(gz.Close())
	check(f.Close())
}

func TestGuestCompatibility(t *testing.T) {
	if os.Getenv("PN_DISPOSABLE_GUEST") != "1" || !strings.Contains(string(must(os.ReadFile("/proc/cmdline"))), "pn.compat") {
		t.Skip("requires disposable compatibility guest")
	}
	check(unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	channelFixture()
	check(os.Mkdir("/tmp/flake", 0755))
	check(os.WriteFile("/tmp/flake/flake.nix", []byte(`{outputs={self}: {packages.${builtins.currentSystem}.default=derivation {name="flake-test";system=builtins.currentSystem;builder="/bin/sh";args=["-ec" "echo flake > $out"];};};}`), 0644))
	want := map[string]string{}
	for _, mode := range []string{"stock", "pasiv"} {
		if !t.Run(mode, func(t *testing.T) {
			d := "/state/" + mode
			check(os.Mkdir(d, 0700))
			isolateNix(t, d)
			o := oracle{t, want, mode == "pasiv"}
			var jobs *atomic.Int32
			if o.pasiv {
				jobs = guestWorkers(t)
			} else {
				for _, p := range []string{"upper", "work"} {
					check(os.Mkdir(d+"/"+p, 0700))
				}
				check(unix.Mount("overlay", "/nix/store", "overlay", 0, "lowerdir=/nix/store,upperdir="+d+"/upper,workdir="+d+"/work"))
				defer func() { check(unix.Unmount("/nix/store", unix.MNT_DETACH)) }()
			}
			first, count := cases()
			for i := range count {
				seed := first + int64(i)
				label := fmt.Sprintf("seed-%d", seed)
				t.Log(label)
				expr, n := graph(seed)
				var before int32
				if jobs != nil {
					before = jobs.Load()
				}
				outputs := []string{"out", "dev"}
				if seed%2 == 0 {
					outputs = []string{"dev", "out"}
				}
				for _, output := range outputs {
					name := label + "/" + output
					p := o.query(name, "nix-build", "--no-out-link", "-E", "("+expr+")."+output)
					o.inspect(name, p)
					o.query(name+"/repeat", "nix", "build", "--impure", "--no-link", "--print-out-paths", "--expr", "("+expr+")."+output)
				}
				if jobs != nil && jobs.Load()-before != int32(n) {
					t.Fatalf("%s dispatched %d times for %d derivations", label, jobs.Load()-before, n)
				}
			}
			o.concurrentBuild(jobs)
			t.Run("ifd", func(t *testing.T) {
				sub := o
				sub.t = t
				sub.query("ifd", "nix-instantiate", "--eval", "--strict", "--read-write-mode", "-E", `import (derivation {name="ifd";system=builtins.currentSystem;builder="/bin/sh";args=["-ec" "echo 42 > $out"];})`)
			})
			tree := `derivation {name="self";system=builtins.currentSystem;builder="/bin/sh";args=["-ec" "/bin/mkdir -p $out/bin; echo $out > $out/bin/file; /bin/chmod +x $out/bin/file; /bin/ln -s bin/file $out/link"];}`
			o.inspect("self", o.query("self", "nix-build", "--no-out-link", "-E", tree))
			for _, algo := range []string{"sha256", "sha512"} {
				expr := `derivation {name="fixed";system=builtins.currentSystem;builder="/bin/sh";args=["-ec" "printf payload > $out"];outputHashMode="flat";outputHashAlgo="` + algo + `";outputHash=builtins.hashString "` + algo + `" "payload";}`
				o.inspect(algo, o.query(algo, "nix-build", "--no-out-link", "-E", expr))
				hash := o.query(algo+"/hash", "nix", "hash", "path", "--type", algo, "/tmp/flake")
				rec := `derivation {name="recursive";system=builtins.currentSystem;builder="/bin/sh";src=/tmp/flake;args=["-ec" "/bin/cp -r $src $out"];outputHashMode="recursive";outputHash="` + hash + `";}`

				o.inspect(algo+"/recursive", o.query(algo+"/recursive", "nix-build", "--no-out-link", "-E", rec))
			}
			o.inspect("flake", o.query("flake", "nix", "build", "--impure", "--no-link", "--print-out-paths", "path:/tmp/flake#default"))
			cli(t, false, "nix-channel", "--add", "file:///tmp/nixexprs.tar.gz", "nixpkgs")
			for i := range 2 {
				cli(t, false, "nix-channel", "--update")
				o.query(fmt.Sprintf("channel%d", i), "nix-instantiate", "--eval", "--strict", "-E", "(import <nixpkgs> {}).hello.version")
			}
			expr := `derivation {name="broken";system=builtins.currentSystem;builder="/bin/sh";args=["-c" "echo failure-marker >&2; exit 19"];}`
			drv := o.query("broken", "nix-instantiate", "-E", expr)
			path := o.query("broken/out", "nix-store", "-q", "--outputs", drv)
			_, log := cli(t, true, "nix-build", "--no-out-link", drv)
			if !strings.Contains(log, "failure-marker") {
				t.Fatalf("missing builder diagnostics: %s", log)
			}
			cli(t, true, "nix-store", "--check-validity", path)
		}) {
			return
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing observations: %v", want)
	}
}

// Two independent CLI connections must converge on one result. Sleeping in
// the fixture keeps the output lock held long enough for the other request.
func (o oracle) concurrentBuild(jobs *atomic.Int32) {
	t := o.t
	expr := `derivation {name="concurrent";system=builtins.currentSystem;builder="/bin/sh";args=["-ec" "/bin/sleep 2; echo shared > $out"];}`
	drv := o.query("concurrent/drv", "nix-instantiate", "-E", expr)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var before int32
	if jobs != nil {
		before = jobs.Load()
	}
	var out, logs [2]bytes.Buffer
	var cmds [2]*exec.Cmd
	for i := range cmds {
		cmd := exec.CommandContext(ctx, "nix-build", "--no-out-link", drv)
		cmd.Stdout = &out[i]
		cmd.Stderr = &logs[i]
		check(cmd.Start())
		cmds[i] = cmd
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Errorf("concurrent request %d: %v: %s", i, err, logs[i].String())
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	if out[0].String() != out[1].String() {
		t.Fatal("different concurrent results")
	}
	o.compare("concurrent/result", out[0].String())
	if jobs != nil {
		log := logs[0].String() + logs[1].String()
		if jobs.Load()-before != 1 || !strings.Contains(log, "waiting for another build or download") {
			t.Fatalf("expected one dispatch and a waiting client: %s", log)
		}
	}
}
