package pasivnix

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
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
	// Other sessions can race, and a previous stream can still be closing.
	// Retry admission only, never a submitted request.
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
	Restored bool     `cbor:"restored,omitempty"`
	Stopped  bool     `cbor:"stopped,omitempty"`
	Released bool     `cbor:"released,omitempty"`
	VMs      []string `cbor:"vms,omitempty"`
	Log      []byte   `cbor:"log,omitempty"`
	Done     bool     `cbor:"done,omitempty"`
	Error    string   `cbor:"error,omitempty"`
}

func handleTimingEvent(body string, timing *jobTiming, tRestored time.Time, tGuestExec, tGuestDone *time.Time) {
	if body == "execute" {
		if tGuestExec.IsZero() {
			*tGuestExec = time.Now()
			timing.GuestStart = tGuestExec.Sub(tRestored)
		}
		return
	}
	fields, ok := strings.CutPrefix(body, "done ")
	if !ok {
		return
	}
	*tGuestDone = time.Now()
	for _, token := range strings.Fields(fields) {
		k, v, ok := strings.Cut(token, "=")
		if !ok {
			continue
		}
		switch k {
		case "preboot_to_execute":
			if d, err := time.ParseDuration(v); err == nil {
				timing.PrebootToExec = d
			}
		case "view_install":
			if d, err := time.ParseDuration(v); err == nil {
				timing.ViewInstall = d
			}
		case "nix_build":
			if d, err := time.ParseDuration(v); err == nil {
				timing.NixBuild = d
			}
		case "pack":
			if d, err := time.ParseDuration(v); err == nil {
				timing.Pack = d
			}
		case "generation":
			if g, err := strconv.Atoi(v); err == nil {
				timing.Generation = g
			}
		}
	}
}

func (s *Store) launch(job Job) Extent {
	tLaunch := time.Now()
	status(s.events, "Pasiv: restoring shared-seed builder for "+job.Drv)
	preboot := ""
	if s.Current.ID != "" {
		preboot = s.Current.descriptor()
	}
	pool, vms := s.ensureResults()
	slot, lease := s.leaseResult(job.View)
	// Keep the lease on disk across disconnects or in-flight clone_range so
	// GC and slot reuse remain fenced until the host confirms release.
	canRelease := false
	defer func() {
		if canRelease {
			_ = os.Remove(lease)
		}
	}()
	vm := vms[slot]
	nonce := make([]byte, resultNonceSize)
	must(rand.Read(nonce))
	job.Nonce = nonce

	conn := s.weirStream()
	defer conn.Close()
	if job.Fetch != nil {
		timer := time.AfterFunc(6*time.Minute, func() { conn.Close() })
		defer timer.Stop()
	}
	dec, enc := cbor.NewDecoder(conn), cbor.NewEncoder(conn)
	assignment := base64.RawStdEncoding.EncodeToString(jsonBytes(job))
	tRestoreStart := time.Now()
	if job.Timing != nil {
		job.Timing.Prep = tRestoreStart.Sub(tLaunch)
	}
	check(enc.Encode(map[string]any{
		"pool": pool, "slot": slot, "vm": vm,
		"preboot": preboot, "job": assignment,
		"network": job.Network || job.Fetch != nil,
	}))

	var restored buildEvent
	if err := dec.Decode(&restored); err != nil {
		panic(fmt.Errorf("build weir disconnected for %s: %w", job.Drv, err))
	}
	if restored.Error != "" {
		canRelease = restored.Released
		panic(fmt.Errorf("build weir failed for %s: %s", job.Drv, cleanLog([]byte(restored.Error))))
	}
	require(restored.Restored, "expected builder restore acknowledgement")
	tRestored := time.Now()
	if job.Timing != nil {
		job.Timing.Restore = tRestored.Sub(tRestoreStart)
	}
	var tGuestExec, tGuestDone time.Time
	var logTail []byte
	emitLog := func(line []byte) {
		cleaned := cleanLog(line)
		if cleaned == "" {
			return
		}
		if body, ok := strings.CutPrefix(cleaned, "PASIV_TIMING_EVENT "); ok {
			if job.Timing != nil {
				handleTimingEvent(body, job.Timing, tRestored, &tGuestExec, &tGuestDone)
			}
			return
		}
		status(s.events, cleaned)
	}
	for {
		var event buildEvent
		if err := dec.Decode(&event); err != nil {
			if len(logTail) > 0 {
				emitLog(logTail)
				logTail = nil
			}
			panic(fmt.Errorf("build weir disconnected for %s: %w", job.Drv, err))
		}
		if len(event.Log) > 0 {
			logTail = append(logTail, event.Log...)
			for {
				idx := bytes.IndexByte(logTail, '\n')
				if idx < 0 {
					break
				}
				emitLog(logTail[:idx])
				logTail = logTail[idx+1:]
			}
		}
		if event.Error != "" {
			if len(logTail) > 0 {
				emitLog(logTail)
				logTail = nil
			}
			canRelease = event.Released
			panic(fmt.Errorf("build weir failed for %s: %s", job.Drv, cleanLog([]byte(event.Error))))
		}
		if event.Stopped {
			if len(logTail) > 0 {
				emitLog(logTail)
				logTail = nil
			}
			tStopped := time.Now()
			if job.Timing != nil && !tGuestDone.IsZero() {
				job.Timing.Stop = tStopped.Sub(tGuestDone)
			}
			canRelease = true
			break
		}
	}

	tTransferStart := time.Now()
	maxData := s.ResultBytes
	if job.Fetch != nil {
		maxData = min(maxData, block+maxSourceNAR)
	}
	resultFile, header := s.openResult(slot, job.Nonce)
	defer resultFile.Close()
	length := packedLength(header, job.Fetch != nil, maxData)
	offset := s.reserve(length)
	mode := "copy"
	if length <= copyThreshold {
		copyResultDirect(resultFile, s.Volume, offset, length)
		check(unix.Fadvise(int(s.f.Fd()), offset, length, unix.FADV_DONTNEED))
		check(enc.Encode(map[string]bool{"done": true}))
	} else {
		mode = "clone"
		canRelease = false
		check(enc.Encode(map[string]int64{"offset": offset, "length": length}))
		var done buildEvent
		if err := dec.Decode(&done); err != nil {
			panic(fmt.Errorf("build weir disconnected during clone for %s: %w", job.Drv, err))
		}
		if done.Error != "" {
			panic(fmt.Errorf("build weir clone failed for %s: %s", job.Drv, cleanLog([]byte(done.Error))))
		}
		require(done.Done, "unexpected clone acknowledgement")
		check(unix.Fadvise(int(s.f.Fd()), offset, length, unix.FADV_DONTNEED))
	}
	if job.Timing != nil {
		job.Timing.CopyOrClone = time.Since(tTransferStart)
		job.Timing.TransferMode = mode
		job.Timing.TransferBytes = length
	}
	check(os.Remove(lease))
	canRelease = false
	return Extent{offset, length}
}
