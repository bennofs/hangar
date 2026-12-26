package pasivnix

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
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
	Devices  []string `cbor:"devices,omitempty"`
	Owner    string   `cbor:"owner,omitempty"`
	Done     bool     `cbor:"done,omitempty"`
	Error    string   `cbor:"error,omitempty"`
}

func handleTimingEvent(body string, timing *jobTiming, tRestored time.Time, tGuestExec, tGuestDone *time.Time) {
	if body == "execute" {
		if tGuestExec.IsZero() {
			*tGuestExec = time.Now()
			// A supervisor installs a generic task's view before starting it.
			timing.GuestStart = max(0, tGuestExec.Sub(tRestored)-timing.ViewInstall)
		}
		return
	}
	if fields, ok := strings.CutPrefix(body, "view "); ok {
		total, steps, _ := strings.Cut(fields, " ")
		if d, err := time.ParseDuration(strings.TrimPrefix(total, "view_install=")); err == nil {
			timing.ViewInstall = d
			timing.ViewSteps = " " + steps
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
	timeout := time.Duration(0)
	label := job.Drv
	if job.Fetch != nil {
		timeout = 6 * time.Minute
		label = job.Fetch.ref()
	}
	var extent Extent
	var tRestoreStart, tRestored, tGuestExec, tGuestDone time.Time
	task := Task{
		Path:    s.builderTaskPath(),
		Input:   jsonBytes(job),
		View:    job.View,
		OwnView: true,
		Network: job.Network || job.Fetch != nil,
		Timings: job.Timing != nil,
		Timeout: timeout,
		Label:   label,
	}
	if timing := job.Timing; timing != nil {
		task.OnRestore = func() {
			tRestoreStart = time.Now()
			timing.Prep = tRestoreStart.Sub(tLaunch)
		}
		task.OnRestored = func() {
			tRestored = time.Now()
			timing.Restore = tRestored.Sub(tRestoreStart)
		}
		task.OnStopped = func(tStopped time.Time) {
			// The last log lines may only be drained after the VM stopped.
			if !tGuestDone.IsZero() {
				timing.Stop = max(0, tStopped.Sub(tGuestDone))
			}
		}
	}
	task.OnLog = func(line string) bool {
		body, ok := strings.CutPrefix(line, "PASIV_TIMING_EVENT ")
		if ok && job.Timing != nil {
			handleTimingEvent(body, job.Timing, tRestored, &tGuestExec, &tGuestDone)
		}
		return ok
	}
	s.runTask(task, func(out *TaskOutput) {
		tTransferStart := time.Now()
		maxData := out.Limit
		if job.Fetch != nil {
			maxData = min(maxData, block+maxSourceNAR)
		}
		header := directReadAt(out.File, out.Offset, block)
		length := packedLength(header, job.Fetch != nil, maxData)
		extent = out.CopyToStore(length)
		if job.Timing != nil {
			job.Timing.CopyOrClone = time.Since(tTransferStart)
			job.Timing.TransferMode = "copy"
			if length > copyThreshold {
				job.Timing.TransferMode = "clone"
			}
			job.Timing.TransferBytes = length
		}
	})
	return extent
}
