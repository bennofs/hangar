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
	mux.HandleFunc("GET /stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access_test" || r.Header.Get("Upgrade") != "weirwall/1" {
			http.Error(w, "invalid stream", 403)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		check(err)
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: weirwall/1\r\n\r\n")
		dec := cbor.NewDecoder(buf)
		var request map[string]string
		check(dec.Decode(&request))
		var job Job
		check(json.Unmarshal(must(base64.RawStdEncoding.DecodeString(request["job"])), &job))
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
	for _, mode := range []string{"ok", "denied", "oversize", "no-ack", "early-ack"} {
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
			f := must(os.Open(s.State + "/builder-grants.lock"))
			defer f.Close()
			check(unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			if !strings.Contains(events.String(), "build log") || strings.Contains(events.String(), "001b") {
				t.Fatal(events.String())
			}
		})
	}
}
