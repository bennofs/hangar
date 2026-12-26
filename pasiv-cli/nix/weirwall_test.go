package pasivnix

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Test the real HTTP upgrade, authorization headers, result-slot handling and
// CBOR transaction. This fixture also exercises the daemon in the guest test.
func testWeir(t *testing.T, c *Config, run func(slot int, resultPath string, enc *cbor.Encoder, dec *cbor.Decoder)) {
	t.Helper()
	if c.ResultBytes == 0 {
		c.ResultBytes = 4 << 20
	}
	slotsDir := t.TempDir()
	c.ResultFiles = make([]string, maxResultSlots)
	for i := range maxResultSlots {
		path := fmt.Sprintf("%s/result-%d", slotsDir, i)
		f := must(os.Create(path))
		check(f.Truncate(c.ResultBytes))
		check(f.Close())
		c.ResultFiles[i] = path
	}
	c.Weir = "builder"
	c.CredentialFile = c.State + "/test-credential"
	check(os.WriteFile(c.CredentialFile, []byte("static_test\n"), 0600))
	mux := http.NewServeMux()
	mux.HandleFunc("POST /session/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer static_test" || string(must(io.ReadAll(r.Body))) != `{"weir":"builder"}` {
			http.Error(w, "invalid login", 403)
			return
		}
		fmt.Fprint(w, `{"token":"access_test"}`)
	})
	var calls atomic.Int32
	var nextVM atomic.Int32
	poolVMs := map[string][]string{}
	mux.HandleFunc("GET /stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access_test" || r.Header.Get("Upgrade") != "weirwall/1" {
			http.Error(w, "invalid stream", 403)
			return
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		check(err)
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: weirwall/1\r\n\r\n")
		dec := cbor.NewDecoder(buf)
		enc := cbor.NewEncoder(conn)
		var request map[string]any
		check(dec.Decode(&request))
		if rawSlots, ok := request["slots"]; ok && rawSlots != nil {
			pool := request["pool"].(string)
			n := int(rawSlots.(uint64))
			existing := poolVMs[pool]
			vms := make([]string, n)
			for i := range n {
				if i < len(existing) && existing[i] != "" {
					vms[i] = existing[i]
				} else {
					vms[i] = fmt.Sprintf("%08x", nextVM.Add(1))
				}
			}
			poolVMs[pool] = vms
			check(enc.Encode(buildEvent{Done: true, VMs: vms, Devices: make([]string, len(vms))}))
			return
		}
		slot := int(request["slot"].(uint64))
		run(slot, c.ResultFiles[slot], enc, dec)
	})
	server := httptest.NewServer(mux)
	c.WeirwallURL = server.URL
	t.Cleanup(server.Close)
}

func finishTestWeir(c Config, resultPath string, enc *cbor.Encoder, dec *cbor.Decoder) (cloned bool) {
	var finish map[string]any
	if err := dec.Decode(&finish); err != nil {
		return false
	}
	if done, ok := finish["done"].(bool); ok && done {
		return false
	}
	var srcOffset int64
	if raw, ok := finish["source_offset"].(uint64); ok {
		srcOffset = int64(raw)
	}
	offset := int64(finish["offset"].(uint64))
	length := int64(finish["length"].(uint64))
	src := must(os.Open(resultPath))
	defer src.Close()
	dst := must(os.OpenFile(c.Volume, os.O_RDWR, 0))
	defer dst.Close()
	must(io.CopyN(io.NewOffsetWriter(dst, offset), io.NewSectionReader(src, srcOffset, length), length))
	check(dst.Sync())
	check(enc.Encode(buildEvent{Done: true}))
	return true
}

func TestInstallPolicy(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/token"
	writeFile(path, []byte("first"))
	writeFile(dir+"/release", []byte("current\n"))
	var revoked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "DELETE" || r.URL.Path != "/weir" || string(must(os.ReadFile(path))) != "second" {
			t.Error("revoked before replacement")
		}
		revoked = append(revoked, r.Header.Get("Authorization"))
		if len(revoked) == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	c := Config{State: dir, WeirTokenFile: path, WeirwallURL: server.URL}
	rejected(t, func() { c.installPolicy("stale", []byte("wrong")) })
	rejected(t, func() { c.installPolicy("current", []byte("second")) })
	c.installPolicy("current", []byte("second"))
	if strings.Join(revoked, ",") != "Bearer first,Bearer first" || string(must(os.ReadFile(path))) != "second" {
		t.Fatal("policy rotation did not retry safely")
	}
}

func TestWeir(t *testing.T) {
	for _, mode := range []string{"copy-small", "reflink-large", "failed", "nonzero-exit", "no-status", "denied", "crashed", "bad-header", "no-ack"} {
		t.Run(mode, func(t *testing.T) {
			s := fixture(t)
			s.ResultBytes = 8 << 20
			var events bytes.Buffer
			s.events = &events
			var didClone atomic.Bool
			finished := make(chan struct{})
			testWeir(t, &s.Config, func(slot int, resultPath string, enc *cbor.Encoder, dec *cbor.Decoder) {
				defer close(finished)
				if mode == "denied" {
					check(enc.Encode(map[string]any{"error": "builder denied", "code": 403}))
					return
				}
				check(enc.Encode(buildEvent{Restored: true}))
				hdr, _ := readTaskHeaderAndInput(resultPath)
				f, direct := openDirect(resultPath, os.O_RDWR)
				ring := newTaskRingWriter(f, direct, hdr)
				_, _ = ring.Write([]byte("build log\x1b\n"))
				if mode == "failed" {
					ring.flushPage()
					ring.writeStatus(taskStateRunning, 0)
					ring.close()
					check(f.Close())
					check(enc.Encode(buildEvent{Error: "worker failed", Released: true}))
					return
				}
				if mode == "crashed" {
					ring.flushPage()
					ring.writeStatus(taskStateRunning, 0)
					ring.close()
					check(f.Close())
					return
				}
				if mode == "nonzero-exit" {
					ring.finish(42)
					ring.close()
					check(f.Close())
					check(enc.Encode(buildEvent{Stopped: true}))
					return
				}
				if mode == "no-status" {
					ring.flushPage()
					ring.close()
					check(f.Close())
					check(enc.Encode(buildEvent{Stopped: true}))
					return
				}
				dir := t.TempDir()
				payload := make([]byte, 128)
				if mode == "reflink-large" || mode == "no-ack" {
					payload = make([]byte, copyThreshold+block)
				}
				check(os.WriteFile(dir+"/out", payload, 0644))
				outFile := must(os.OpenFile(resultPath, os.O_RDWR, 0))
				if mode != "bad-header" {
					packAt(outFile, hdr.OutputOffset, []string{dir + "/out"})
				} else {
					put(outFile, hdr.OutputOffset, make([]byte, block))
				}
				check(outFile.Sync())
				check(outFile.Close())
				ring.finish(0)
				ring.close()
				check(f.Close())
				check(enc.Encode(buildEvent{Stopped: true}))
				if mode == "no-ack" {
					return
				}
				didClone.Store(finishTestWeir(s.Config, resultPath, enc, dec))
			})
			check(os.MkdirAll(s.State+"/builders", 0700))
			s.resizeWorkers(4)
			launch := func() Extent {
				return s.launch(Job{Drv: "hello"})
			}
			switch mode {
			case "copy-small":
				e := launch()
				<-finished
				if didClone.Load() {
					t.Fatal("small output should copy directly, not reflink through weir")
				}
				if e.Length != 3*block {
					t.Fatalf("unexpected length: %+v", e)
				}
				trees := unpack(s.f, e.Offset, e.Length, 1)
				if trees[0].Size != 128 {
					t.Fatalf("unexpected unpacked size: %d", trees[0].Size)
				}
			case "reflink-large":
				e := launch()
				<-finished
				if !didClone.Load() {
					t.Fatal("large output should reflink through weir")
				}
				trees := unpack(s.f, e.Offset, e.Length, 1)
				if trees[0].Size != copyThreshold+block {
					t.Fatalf("unexpected unpacked size: %d", trees[0].Size)
				}
			default:
				rejected(t, func() { launch() })
			}
			free := len(must(os.ReadDir(s.State+"/builders"))) == 0
			wantFree := mode == "copy-small" || mode == "reflink-large" || mode == "failed" || mode == "nonzero-exit" || mode == "no-status" || mode == "bad-header"
			if free != wantFree {
				t.Fatalf("unexpected lease state for %s: free=%v want=%v", mode, free, wantFree)
			}
			f := must(os.Open(s.State + "/builder-grants.lock"))
			defer f.Close()
			check(unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			if mode != "denied" && mode != "bad-header" && mode != "crashed" && mode != "no-status" &&
				(!strings.Contains(events.String(), "build log") || strings.Contains(events.String(), "001b")) {
				t.Fatal(events.String())
			}
		})
	}
}

func TestResultPool(t *testing.T) {
	s := fixture(t)
	check(os.Mkdir(s.State+"/builders", 0700))
	testWeir(t, &s.Config, nil)
	s.resizeWorkers(2)
	w := s.poolSlots
	pool := w.pool
	if len(pool) != 26 || cap(w.slots) != 2 || len(w.vms) != 2 {
		t.Fatal("pool not initialized")
	}
	release := w.acquire()
	first, a := s.leaseResult(View{Round: 3})
	second, b := s.leaseResult(View{Round: 4})
	if first == second {
		t.Fatal("duplicate lease")
	}
	rejected(t, func() { s.leaseResult(View{}) })
	var view View
	if !load(a, &view) || view.Round != 3 {
		t.Fatal("lost builder view")
	}
	check(os.Remove(a))
	again, a := s.leaseResult(View{})
	if again != first {
		t.Fatal("did not reuse free slot")
	}
	check(os.Remove(a))
	check(os.Remove(b))

	// Changing the volume set waits for old workers, including the
	// verification lanes they can still borrow during a pending resize.
	done := make(chan struct{})
	go func() { s.resizeWorkers(1); close(done) }()
	n, unborrow := w.borrow(2)
	if n != 2 {
		t.Fatal("shrunk while busy")
	}
	unborrow()
	release()
	<-done
	if cap(w.slots) != 1 || w.pool != pool || len(w.vms) != 1 {
		t.Fatal("wrong size or pool replaced")
	}
	_, lease := s.leaseResult(View{})
	s.poolSlots = Config{Workers: 1}.workerPool()
	rejected(t, func() { s.resizeWorkers(1) })
	check(os.Remove(lease))
	s.resizeWorkers(3)
	if s.poolSlots.pool != pool || cap(s.poolSlots.slots) != 3 || len(s.poolSlots.vms) != 3 {
		t.Fatal("failed to grow after restart")
	}

	// Re-checking the pool keeps existing shared-seed builder VMs intact.
	oldVM0 := s.poolSlots.vms[0]
	_, nextVMs, _ := s.ensureResults()
	if nextVMs[0] != oldVM0 {
		t.Fatal("unexpectedly replaced builder VMs")
	}
}

func TestPmemAtFollowsPCIAddress(t *testing.T) {
	dir := t.TempDir()
	for name, pci := range map[string]string{"pmem0": "0000:00:07.0", "pmem1": "0000:00:06.0", "pmem2": ""} {
		device := filepath.Join(dir, "devices/pci0000:00", pci, "virtio1/ndbus0", name)
		check(os.MkdirAll(device, 0700))
		check(os.WriteFile(device+"/size", []byte("16\n"), 0600))
		check(os.MkdirAll(dir+"/block", 0700))
		check(os.Symlink(device, dir+"/block/"+name))
	}
	for pci, want := range map[string]string{"0000:00:06.0": "pmem1", "0000:00:07.0": "pmem0", "0000:00:08.0": ""} {
		if got := pmemAt(dir+"/block", pci, 8192); got != want {
			t.Errorf("%s: got %q, want %q", pci, got, want)
		}
	}
	rejected(t, func() { pmemAt(dir+"/block", "0000:00:06.0", 4096) })
}

func TestFailedSlotSetupReleasesLease(t *testing.T) {
	s := fixture(t)
	s.ResultBytes = 8 << 20
	check(os.MkdirAll(s.State+"/builders", 0700))
	testWeir(t, &s.Config, nil)
	s.resizeWorkers(1)
	s.ResultFiles = nil // The mock reports no PCI address either.
	rejected(t, func() { s.launch(Job{Drv: "hello"}) })
	if n := len(must(os.ReadDir(s.State + "/builders"))); n != 0 {
		t.Fatalf("%d leases left without starting a worker", n)
	}
}

func TestPlanFixedAndLaunchNetwork(t *testing.T) {
	regular := Plan{Outputs: map[string]Output{"out": {Path: "/nix/store/a"}}}
	if regular.fixed() {
		t.Fatal("regular derivation should not request network")
	}
	fixed := Plan{Outputs: map[string]Output{"out": {Path: "/nix/store/b", Method: "flat", Hash: "sha256-abc"}}}
	if !fixed.fixed() {
		t.Fatal("fixed-output derivation should request network")
	}

	for _, tc := range []struct {
		name    string
		job     Job
		wantNet bool
	}{
		{"regular", Job{Drv: "hello"}, false},
		{"fixed", Job{Drv: "fixed", Network: true}, true},
		{"fetch", Job{Fetch: &fetchHint{Type: "tarball", URL: "https://example.invalid/a.tar.gz"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t)
			s.ResultBytes = 8 << 20
			check(os.MkdirAll(s.State+"/builders", 0700))
			var gotNet atomic.Bool
			var sawStart atomic.Bool
			mux := http.NewServeMux()
			mux.HandleFunc("GET /stream", func(w http.ResponseWriter, r *http.Request) {
				conn, buf, err := w.(http.Hijacker).Hijack()
				check(err)
				defer conn.Close()
				fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: weirwall/1\r\n\r\n")
				dec := cbor.NewDecoder(buf)
				enc := cbor.NewEncoder(conn)
				var req map[string]any
				check(dec.Decode(&req))
				if _, ok := req["slots"]; ok {
					check(enc.Encode(buildEvent{Done: true, VMs: []string{"00001"}, Devices: []string{""}}))
					return
				}
				sawStart.Store(true)
				netFlag, _ := req["network"].(bool)
				gotNet.Store(netFlag)
				check(enc.Encode(buildEvent{Error: "stop-after-check", Released: true}))
			})
			server := httptest.NewServer(mux)
			defer server.Close()
			s.WeirwallURL = server.URL
			s.WeirTokenFile = s.State + "/token"
			check(os.WriteFile(s.WeirTokenFile, []byte("tok\n"), 0600))
			s.ResultFiles = []string{s.State + "/result-0"}
			check(os.WriteFile(s.ResultFiles[0], make([]byte, s.ResultBytes), 0600))
			s.resizeWorkers(1)
			rejected(t, func() { s.launch(tc.job) })
			if !sawStart.Load() || gotNet.Load() != tc.wantNet {
				t.Fatalf("network flag mismatch: sawStart=%v got=%v want=%v", sawStart.Load(), gotNet.Load(), tc.wantNet)
			}
		})
	}
}

func TestTaskHeaderRingBufferAndGenericTask(t *testing.T) {
	// Ring buffer streaming + wrap-around.
	path := t.TempDir() + "/pmem1"
	f := must(os.Create(path))
	check(f.Truncate(4 << 20))
	check(f.Close())

	nonce := []byte("0123456789abcdef")
	hdr := buildTaskHeader(4<<20, Task{
		Path:  "/nix/store/00000000000000000000000000000000-custom-task",
		Input: []byte("custom-user-payload"),
	}, nonce)
	hdr.LogSize = 2 * block // Small ring to force wrap-around.
	hdr.OutputOffset = hdr.LogOffset + hdr.LogSize

	rw, direct := openDirect(path, os.O_RDWR)
	defer rw.Close()
	writeTaskSetup(rw, direct, hdr, []byte("custom-user-payload"))

	gotHdr, gotInput := readTaskHeaderAndInput(path)
	if gotHdr.TaskPath != hdr.TaskPath || string(gotInput) != "custom-user-payload" {
		t.Fatalf("header/input mismatch: %+v %q", gotHdr, gotInput)
	}

	w := newTaskRingWriter(rw, direct, hdr)
	defer w.close()
	var lines []string
	r := &taskRingReader{
		f:         rw,
		logOffset: hdr.LogOffset,
		logSize:   hdr.LogSize,
		nonce:     nonce,
		emit:      func(b []byte) { lines = append(lines, string(b)) },
	}
	_, _ = w.Write([]byte("line1\npart"))
	w.writeStatus(taskStateRunning, 0)
	r.drain(false)
	if len(lines) != 1 || lines[0] != "line1" {
		t.Fatalf("unexpected live drain: %v", lines)
	}
	// Overflow the 8 KiB ring buffer before the next drain.
	_, _ = w.Write([]byte("ial\n" + strings.Repeat("x", 3*block) + "\ntail-line"))
	w.finish(0)
	st, ok := r.drain(true)
	if !ok || st.State != taskStateDone || st.ExitCode != 0 {
		t.Fatalf("unexpected final status: %+v %v", st, ok)
	}
	if len(lines) < 2 || !strings.Contains(lines[1], "wrapped") || lines[len(lines)-1] != "tail-line" {
		t.Fatalf("unexpected wrapped lines: %v", lines)
	}

	// Generic runTask with custom input and custom output format.
	s := fixture(t)
	s.ResultBytes = 4 << 20
	check(os.MkdirAll(s.State+"/builders", 0700))
	testWeir(t, &s.Config, func(slot int, resultPath string, enc *cbor.Encoder, dec *cbor.Decoder) {
		check(enc.Encode(buildEvent{Restored: true}))
		h, in := readTaskHeaderAndInput(resultPath)
		require(h.TaskPath == "/nix/store/00000000000000000000000000000000-echo", "unexpected task path")
		rf, rDirect := openDirect(resultPath, os.O_RDWR)
		rw2 := newTaskRingWriter(rf, rDirect, h)
		_, _ = rw2.Write([]byte("echoing\n"))
		out := make([]byte, block)
		copy(out, "OUT:"+string(in))
		directWriteAt(rf, rDirect, h.OutputOffset, out)
		rw2.finish(0)
		rw2.close()
		check(rf.Close())
		check(enc.Encode(buildEvent{Stopped: true}))
		finishTestWeir(s.Config, resultPath, enc, dec)
	})
	s.resizeWorkers(1)
	var gotOut string
	s.runTask(Task{
		Path:  "/nix/store/00000000000000000000000000000000-echo",
		Input: []byte("hello-task"),
	}, func(out *TaskOutput) {
		raw := directReadAt(out.File, out.Offset, block)
		gotOut = string(bytes.TrimRight(raw, "\x00"))
	})
	if gotOut != "OUT:hello-task" {
		t.Fatalf("unexpected generic task output: %q", gotOut)
	}
}

// The supervisor reports its view installation before the builder starts.
// Guest start excludes that time, so the reported phases still add up.
func TestViewTiming(t *testing.T) {
	want := viewTiming{Prepare: time.Millisecond, Mount: 2 * time.Millisecond, Database: 7 * time.Millisecond, DatabaseBytes: 40}
	var timing jobTiming
	var exec, done time.Time
	restored := time.Now().Add(-time.Second)
	handleTimingEvent("view "+want.String(), &timing, restored, &exec, &done)
	handleTimingEvent("execute", &timing, restored, &exec, &done)
	handleTimingEvent("done preboot_to_execute=1s nix_build=2s pack=3ms generation=5", &timing, restored, &exec, &done)
	if timing.ViewInstall != 10*time.Millisecond || timing.NixBuild != 2*time.Second || timing.Generation != 5 {
		t.Fatalf("unexpected timing: %+v", timing)
	}
	if got := timing.GuestStart + timing.ViewInstall; got != exec.Sub(restored) {
		t.Fatalf("phases add up to %s, want %s", got, exec.Sub(restored))
	}
	if !strings.HasPrefix(timing.ViewSteps, " view_prepare=1ms ") || !strings.Contains(timing.ViewSteps, "view_database_bytes=40") {
		t.Fatalf("missing steps: %q", timing.ViewSteps)
	}
}

// A failed write must leave the previous state intact in either mode.
func TestStateReplacement(t *testing.T) {
	for _, role := range []string{"builder", "client"} {
		c := Config{State: t.TempDir(), Role: role}
		path := c.State + "/mounted"
		c.save(path, Mounted{Generation: 1})
		rejected(t, func() { c.save(path, func() {}) })
		var m Mounted
		if !load(path, &m) || m.Generation != 1 {
			t.Fatalf("%s: lost state after a failed save", role)
		}
		if entries := must(os.ReadDir(c.State)); len(entries) != 1 {
			t.Fatalf("%s: left temporary files: %v", role, entries)
		}
	}
	if (Config{Role: "builder"}).durable() || !(Config{Role: "client"}).durable() || !(Config{}).durable() {
		t.Fatal("only disposable builders may skip syncs")
	}
}
