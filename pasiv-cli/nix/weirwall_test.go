package pasivnix

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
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

// Test the real HTTP upgrade, authorization headers and CBOR transaction.
// This fixture also exercises the daemon in the guest test.
func testWeir(t *testing.T, c *Config, run func(Job, *cbor.Encoder, *cbor.Decoder)) {
	t.Helper()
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
		var request map[string]any
		check(dec.Decode(&request))
		if request["slots"] != nil {
			check(cbor.NewEncoder(conn).Encode(buildEvent{Done: true}))
			return
		}
		encoded, assigned := request["job"].(string)
		if !assigned {
			check(cbor.NewEncoder(conn).Encode(buildEvent{Ready: true}))
			var next *string
			check(dec.Decode(&next))
			if next == nil {
				check(cbor.NewEncoder(conn).Encode(buildEvent{Released: true, Error: "unused standby builder"}))
				return
			}
			encoded = *next
		}
		var job Job
		check(json.Unmarshal(must(base64.RawStdEncoding.DecodeString(encoded)), &job))
		run(job, cbor.NewEncoder(conn), dec)
	})
	server := httptest.NewServer(mux)
	c.WeirwallURL = server.URL
	t.Cleanup(server.Close)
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
	for _, mode := range []string{"ok", "failed", "denied", "oversize", "no-ack", "early-ack"} {
		t.Run(mode, func(t *testing.T) {
			s := fixture(t)
			s.ResultBytes = 4 * block
			var events bytes.Buffer
			s.events = &events
			testWeir(t, &s.Config, func(job Job, enc *cbor.Encoder, dec *cbor.Decoder) {
				require(job.Drv == "hello", "wrong assignment")
				// The owner is locked for the initial grant, unlocked
				// during execution, then locked again for cleanup.
				acquire := func() {
					check(enc.Encode(buildEvent{Lock: true}))
					var ok bool
					check(dec.Decode(&ok))
					require(ok, "missing owner lock")
				}
				acquire()
				check(enc.Encode(buildEvent{Unlock: true}))
				check(enc.Encode(map[string][]byte{"log": []byte("build log\x1b\n")}))
				acquire()
				switch mode {
				case "failed":
					check(enc.Encode(buildEvent{Unlock: true}))
					check(enc.Encode(buildEvent{Released: true, Error: "worker failed"}))
					return
				case "denied":
					check(enc.Encode(map[string]any{"error": "builder failed", "code": 403}))
					return
				case "oversize":
					check(enc.Encode(buildEvent{Length: 5 * block}))
					return
				case "early-ack":
					check(enc.Encode(buildEvent{Done: true}))
					return
				}
				check(enc.Encode(buildEvent{Length: 2 * block}))
				var reply map[string]int64
				check(dec.Decode(&reply))
				require(reply["offset"] == 2*block, "incorrect offset")
				if mode == "ok" {
					check(enc.Encode(buildEvent{Done: true}))
				}
			})
			check(os.MkdirAll(s.State+"/builders", 0700))
			s.resizeWorkers(8)
			launch := func() {
				e := s.launch(Job{Drv: "hello"})
				if e != (Extent{2 * block, 2 * block}) {
					t.Fatal(e)
				}
			}
			if mode == "ok" {
				launch()
			} else {
				rejected(t, launch)
			}
			free := len(must(os.ReadDir(s.State+"/builders"))) == 0
			if free != (mode == "ok" || mode == "failed") {
				t.Fatal("incorrect lease cleanup")
			}
			f := must(os.Open(s.State + "/builder-grants.lock"))
			defer f.Close()
			check(unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			if !strings.Contains(events.String(), "build log") || strings.Contains(events.String(), "001b") {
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
	if len(pool) != 26 || cap(w.slots) != 2 {
		t.Fatal("pool not initialized")
	}
	release := w.acquire()
	first, a := s.leaseResult(View{Round: 3})
	second, b := s.leaseResult(View{Round: 4})
	if first == second {
		t.Fatal("duplicate lease")
	}
	_, c := s.leaseResult(View{})
	_, d := s.leaseResult(View{})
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
	check(os.Remove(c))
	check(os.Remove(d))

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
	if cap(w.slots) != 1 || w.pool != pool {
		t.Fatal("wrong size or pool replaced")
	}
	_, lease := s.leaseResult(View{})
	s.poolSlots = Config{Workers: 1}.workerPool()
	rejected(t, func() { s.resizeWorkers(1) })
	check(os.Remove(lease))
	s.resizeWorkers(3)
	if s.poolSlots.pool != pool || cap(s.poolSlots.slots) != 3 {
		t.Fatal("failed to grow after restart")
	}
}

func TestStandbyDispatch(t *testing.T) {
	s := fixture(t)
	check(os.Mkdir(s.State+"/builders", 0700))
	s.ResultBytes = 4 * block
	s.Current.ID = "runtime"
	testWeir(t, &s.Config, func(j Job, enc *cbor.Encoder, dec *cbor.Decoder) {
		// Preboot has no job view. Dispatch must use the newly published one.
		require(j.View.Generation == 17, "stale standby assignment")
		if j.Drv == "failure" {
			check(enc.Encode(buildEvent{Released: true, Error: "worker failed"}))
			return
		}
		check(enc.Encode(buildEvent{Length: 2 * block}))
		var reply map[string]int64
		check(dec.Decode(&reply))
		check(enc.Encode(buildEvent{Done: true}))
	})
	s.resizeWorkers(2)
	w := s.poolSlots
	q := newStandbys(*s, 5)
	other := newStandbys(*s, 3)
	if other.pending != 0 || q.pending != 2 || len(w.slots) != 0 {
		t.Fatal("standby limit is not shared or consumes execution slots")
	}
	other.close()
	// Reserve all execution slots. Dispatch one VM, replace it while the
	// slot is still held, and fail the next job with unused boots queued.
	release := w.acquire()
	second := w.acquire()
	job := Job{Drv: "first", View: View{Generation: 17}}
	if q.launch(job).Length != 2*block || q.pending != 2 || q.remaining != 2 {
		t.Fatal("did not refill standby pool")
	}
	job.Drv = "failure"
	rejected(t, func() { q.launch(job) })
	release()
	second()
	if w.graphs.TryLock() {
		t.Fatal("resize could remove a standby volume")
	}
	q.close()
	if len(w.warming) != 0 || len(must(os.ReadDir(s.State+"/builders"))) != 0 {
		t.Fatal("leaked standby lease")
	}
	s.resizeWorkers(1)
	if cap(w.warming) != 1 {
		t.Fatal("standby budget failed to shrink")
	}
}
