package pasivnix

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Test the real HTTP upgrade, authorization headers, result-slot handling and
// CBOR transaction. This fixture also exercises the daemon in the guest test.
func testWeir(t *testing.T, c *Config, run func(slot int, resultPath, job string, enc *cbor.Encoder, dec *cbor.Decoder)) {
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
			check(enc.Encode(buildEvent{Done: true, VMs: vms}))
			return
		}
		slot := int(request["slot"].(uint64))
		job, _ := request["job"].(string)
		run(slot, c.ResultFiles[slot], job, enc, dec)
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
	offset := int64(finish["offset"].(uint64))
	length := int64(finish["length"].(uint64))
	src := must(os.Open(resultPath))
	defer src.Close()
	dst := must(os.OpenFile(c.Volume, os.O_RDWR, 0))
	defer dst.Close()
	must(io.CopyN(io.NewOffsetWriter(dst, offset), src, length))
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
	for _, mode := range []string{"copy-small", "reflink-large", "failed", "denied", "crashed", "bad-header", "no-ack"} {
		t.Run(mode, func(t *testing.T) {
			s := fixture(t)
			s.ResultBytes = 8 << 20
			var events bytes.Buffer
			s.events = &events
			var didClone atomic.Bool
			finished := make(chan struct{})
			testWeir(t, &s.Config, func(slot int, resultPath, _ string, enc *cbor.Encoder, dec *cbor.Decoder) {
				defer close(finished)
				if mode == "denied" {
					check(enc.Encode(map[string]any{"error": "builder denied", "code": 403}))
					return
				}
				check(enc.Encode(buildEvent{Restored: true}))
				check(enc.Encode(buildEvent{Log: []byte("build log\x1b\n")}))
				if mode == "failed" {
					check(enc.Encode(buildEvent{Error: "worker failed", Released: true}))
					return
				}
				if mode == "crashed" {
					return
				}
				dir := t.TempDir()
				payload := make([]byte, 128)
				if mode == "reflink-large" || mode == "no-ack" {
					payload = make([]byte, copyThreshold+block)
				}
				check(os.WriteFile(dir+"/out", payload, 0644))
				f := must(os.OpenFile(resultPath, os.O_RDWR, 0))
				pack(f, []string{dir + "/out"})
				check(f.Sync())
				if mode == "bad-header" {
					check(f.Truncate(0))
				}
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
			wantFree := mode == "copy-small" || mode == "reflink-large" || mode == "failed" || mode == "bad-header"
			if free != wantFree {
				t.Fatalf("unexpected lease state for %s: free=%v want=%v", mode, free, wantFree)
			}
			f := must(os.Open(s.State + "/builder-grants.lock"))
			defer f.Close()
			check(unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			if mode != "denied" && mode != "bad-header" && (!strings.Contains(events.String(), "build log") || strings.Contains(events.String(), "001b")) {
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
	_, nextVMs := s.ensureResults()
	if nextVMs[0] != oldVM0 {
		t.Fatal("unexpectedly replaced builder VMs")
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
					check(enc.Encode(buildEvent{Done: true, VMs: []string{"00001"}}))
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

func TestOpenResultFromEqualSizedDevices(t *testing.T) {
	dir := t.TempDir()
	const size = 4 << 20
	paths := make([]string, 3)
	for i := range paths {
		paths[i] = fmt.Sprintf("%s/pmem%d", dir, i)
		f := must(os.Create(paths[i]))
		check(f.Truncate(size))
		check(f.Close())
	}

	// Write packed outputs with distinct nonces to two equal-sized devices.
	outDir := t.TempDir()
	check(os.WriteFile(outDir+"/a", []byte("alpha"), 0644))
	check(os.WriteFile(outDir+"/b", []byte("beta"), 0644))
	nonce0 := []byte("0123456789abcdef")
	nonce2 := []byte("fedcba9876543210")

	f0 := must(os.OpenFile(paths[0], os.O_RDWR, 0))
	pack(f0, []string{outDir + "/a"})
	stampResultNonce(f0, nonce0)
	check(f0.Close())

	f2 := must(os.OpenFile(paths[2], os.O_RDWR, 0))
	pack(f2, []string{outDir + "/b"})
	stampResultNonce(f2, nonce2)
	check(f2.Close())

	gotFile, gotHeader, gotPath := openResultFrom(paths, nonce2)
	gotFile.Close()
	if gotPath != paths[2] || !bytes.Equal(gotHeader[resultNonceOffset:resultNonceOffset+resultNonceSize], nonce2) {
		t.Fatalf("matched wrong device: %s", gotPath)
	}
	if packedLength(gotHeader, false, size) != 3*block {
		t.Fatalf("unexpected packed length: %d", packedLength(gotHeader, false, size))
	}

	// Missing nonce is rejected.
	rejected(t, func() { openResultFrom(paths, []byte("aaaaaaaaaaaaaaaa")) })

	// Duplicate nonce across two devices is rejected as ambiguous.
	f1 := must(os.OpenFile(paths[1], os.O_RDWR, 0))
	pack(f1, []string{outDir + "/a"})
	stampResultNonce(f1, nonce2)
	check(f1.Close())
	rejected(t, func() { openResultFrom(paths, nonce2) })
}
