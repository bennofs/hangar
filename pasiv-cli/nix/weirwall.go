package pasivnix

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/sys/unix"
)

// Update the delegated policy without exposing either credential in
// arguments or logs. Drain jobs using the old grant before revoking it.
func (c Config) installPolicy(release string, token []byte) {
	require(c.WeirTokenFile != "" && len(token) > 0 && len(token) < 65536 && !bytes.ContainsAny(token, " \r\n\t"), "invalid builder policy")
	defer lock(c.State + "/upgrade.lock")()
	require(strings.TrimSpace(string(must(os.ReadFile(c.State+"/release")))) == release, "store changed during policy update")
	defer lock(c.State + "/gc.lock")()
	path := c.WeirTokenFile
	pending := path + ".retired"
	revoke := func(old []byte) {
		client := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req := must(http.NewRequest("DELETE", strings.TrimRight(c.WeirwallURL, "/")+"/weir", nil))
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(old)))
		resp := must(client.Do(req))
		resp.Body.Close()
		require(resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusUnauthorized, "revoking previous builder policy: "+resp.Status)
		check(os.Remove(pending))
	}
	current := must(os.ReadFile(path))
	if old, err := os.ReadFile(pending); err == nil {
		if !bytes.Equal(old, current) {
			revoke(old)
		}
	} else if !os.IsNotExist(err) {
		panic(err)
	}
	if bytes.Equal(current, token) {
		return
	}
	writeFile(pending, current)
	writeFile(path, token)
	revoke(current)
}

// Exchange a coordinator-only credential for one named weir. Neither this
// process nor the client needs permission to invoke the Pasiv API directly.
func (c Config) weirStream() io.ReadWriteCloser {
	require(c.WeirwallURL != "", "coordinator has no configured build weir")
	base := strings.TrimRight(c.WeirwallURL, "/")
	file := c.WeirTokenFile
	if file != "" {
		require(c.Weir == "" && c.CredentialFile == "", "conflicting Weirwall credentials")
	} else {
		require(c.Weir != "" && c.CredentialFile != "", "missing Weirwall credentials")
		file = c.CredentialFile
	}
	credential := strings.TrimSpace(string(must(os.ReadFile(file))))
	require(credential != "", "empty Weirwall credential")
	// The upgraded stream can live for the duration of a build. Bound only
	// connection establishment and headers, and never redirect credentials.
	client := http.Client{
		Transport:     &http.Transport{ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	token := credential
	if c.WeirTokenFile == "" {
		req := must(http.NewRequest("POST", base+"/session/token", bytes.NewReader(jsonBytes(map[string]string{"weir": c.Weir}))))
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set("Content-Type", "application/json")
		res := must(client.Do(req))
		defer res.Body.Close()
		require(res.StatusCode == http.StatusOK, "Weirwall session: "+res.Status)
		var session struct{ Token string }
		check(json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&session))
		require(session.Token != "", "Weirwall returned an empty token")
		token = session.Token
	}
	req := must(http.NewRequest("GET", base+"/stream", nil))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "weirwall/1")
	res := must(client.Do(req))
	// Other sessions can race a refill, and the previous stream can
	// still be closing. Retry admission only, never a submitted request.
	deadline := time.Now().Add(15 * time.Second)
	for delay := 50 * time.Millisecond; res.StatusCode == http.StatusTooManyRequests && time.Now().Before(deadline); delay = min(2*delay, time.Second) {
		res.Body.Close()
		time.Sleep(delay)
		res = must(client.Do(req))
	}
	stream, ok := res.Body.(io.ReadWriteCloser)
	if res.StatusCode != http.StatusSwitchingProtocols || !ok || !strings.EqualFold(res.Header.Get("Upgrade"), "weirwall/1") {
		res.Body.Close()
		panic(fmt.Errorf("Weirwall stream: %s", res.Status))
	}
	return stream
}

type buildEvent struct {
	Ready    bool   `cbor:"ready,omitempty"`
	Released bool   `cbor:"released,omitempty"`
	Lock     bool   `cbor:"lock,omitempty"`
	Unlock   bool   `cbor:"unlock,omitempty"`
	Log      []byte `cbor:"log,omitempty"`
	Length   int64  `cbor:"length,omitempty"`
	Done     bool   `cbor:"done,omitempty"`
	Error    string `cbor:"error,omitempty"`
}

func (s *Store) launch(job Job) Extent {
	return s.runBuilder(job, nil)
}

func (s *Store) runBuilder(job Job, ready func() (Job, bool)) Extent {
	if ready == nil {
		status(s.events, "Pasiv: starting a disposable builder for "+job.Drv)
	}
	pool := s.ensureResults()
	conn := s.weirStream()
	defer conn.Close()
	if job.Fetch != nil {
		timer := time.AfterFunc(6*time.Minute, func() { conn.Close() })
		defer timer.Stop()
	}
	dec, enc := cbor.NewDecoder(conn), cbor.NewEncoder(conn)
	slot, lease := s.leaseResult(job.View)
	request := map[string]any{"pool": pool, "slot": slot}
	if ready == nil {
		request["job"] = base64.RawStdEncoding.EncodeToString(jsonBytes(job))
	}
	cancelled := false
	if s.Current.ID != "" {
		request["preboot"] = s.Current.descriptor()
	}
	check(enc.Encode(request))
	// Grants and cleanup both mutate the same owner generation. Release
	// on every exit, including a failed grant or a disconnected weir.
	var unlock func()
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	var result Extent
	for {
		var event buildEvent
		if err := dec.Decode(&event); err != nil {
			panic(fmt.Errorf("build weir disconnected for %s: %w", job.Drv, err))
		}
		if event.Error != "" {
			if event.Released && result.Length == 0 {
				check(os.Remove(lease))
				if cancelled {
					return Extent{}
				}
			}
			panic(fmt.Errorf("build weir failed for %s: %s", job.Drv, cleanLog([]byte(event.Error))))
		}
		switch {
		case event.Ready:
			require(ready != nil && unlock == nil, "unexpected builder readiness")
			var ok bool
			job, ok = ready()
			ready = nil
			if !ok {
				cancelled = true
				check(enc.Encode(nil))
				continue
			}
			save(lease, job.View)
			status(s.events, "Pasiv: assigned a prebooted builder to "+job.Drv)
			check(enc.Encode(base64.RawStdEncoding.EncodeToString(jsonBytes(job))))
		case event.Lock:
			require(unlock == nil, "nested builder grant lock")
			unlock = lock(s.State + "/builder-grants.lock")
			check(enc.Encode(true))
		case event.Unlock:
			require(unlock != nil, "unexpected builder grant unlock")
			unlock()
			unlock = nil
		case event.Log != nil:
			status(s.events, strings.TrimRight(cleanLog(event.Log), "\n"))
		case event.Done:
			require(result.Length != 0, "unexpected clone acknowledgement")
			check(unix.Fadvise(int(s.f.Fd()), result.Offset, result.Length, unix.FADV_DONTNEED))
			check(os.Remove(lease))
			return result
		default:
			require(ready == nil && !cancelled, "unassigned builder returned output")
			n := event.Length
			if job.Fetch != nil {
				require(n <= block+maxSourceNAR, "oversized fetch result")
			}
			require(result.Length == 0 && n >= 2*block && n%block == 0 && n <= s.ResultBytes, "invalid result length")
			result = Extent{s.reserve(n), n}
			check(enc.Encode(map[string]int64{"offset": result.Offset}))
		}
	}
}
