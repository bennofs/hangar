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

// Exchange a coordinator-only credential for one named weir. Neither this
// process nor the client needs permission to invoke the Pasiv API directly.
func (c Config) weirStream() io.ReadWriteCloser {
	require(c.WeirwallURL != "" && c.Weir != "" && c.CredentialFile != "", "coordinator has no configured build weir")
	base := strings.TrimRight(c.WeirwallURL, "/")
	credential := strings.TrimSpace(string(must(os.ReadFile(c.CredentialFile))))
	require(credential != "", "empty Weirwall credential")
	// The upgraded stream can live for the duration of a build. Bound only
	// connection establishment and headers, and never redirect credentials.
	client := http.Client{
		Transport:     &http.Transport{ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req := must(http.NewRequest("POST", base+"/session/token", bytes.NewReader(jsonBytes(map[string]string{"weir": c.Weir}))))
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Content-Type", "application/json")
	res := must(client.Do(req))
	defer res.Body.Close()
	require(res.StatusCode == http.StatusOK, "Weirwall session: "+res.Status)
	var session struct{ Token string }
	check(json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&session))
	require(session.Token != "", "Weirwall returned an empty token")
	req = must(http.NewRequest("GET", base+"/stream", nil))
	req.Header.Set("Authorization", "Bearer "+session.Token)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "weirwall/1")
	res = must(client.Do(req))
	stream, ok := res.Body.(io.ReadWriteCloser)
	if res.StatusCode != http.StatusSwitchingProtocols || !ok || !strings.EqualFold(res.Header.Get("Upgrade"), "weirwall/1") {
		res.Body.Close()
		panic(fmt.Errorf("Weirwall stream: %s", res.Status))
	}
	return stream
}

type buildEvent struct {
	Log    []byte `cbor:"log,omitempty"`
	Length int64  `cbor:"length,omitempty"`
	Done   bool   `cbor:"done,omitempty"`
	Error  string `cbor:"error,omitempty"`
}

func (s *Store) launch(job Job) Extent {
	status(s.events, "Pasiv: starting a disposable builder for "+job.Drv)
	conn := s.weirStream()
	defer conn.Close()
	dec, enc := cbor.NewDecoder(conn), cbor.NewEncoder(conn)
	var lease string
	if len(s.Clients) > 0 {
		f := must(os.CreateTemp(s.State+"/builders", "job-"))
		lease = f.Name()
		check(f.Close())
		save(lease, job.View)
	}
	check(enc.Encode(map[string]string{"job": base64.RawStdEncoding.EncodeToString(jsonBytes(job))}))
	var result Extent
	for {
		var event buildEvent
		if err := dec.Decode(&event); err != nil {
			panic(fmt.Errorf("build weir disconnected for %s: %w", job.Drv, err))
		}
		if event.Error != "" {
			panic(fmt.Errorf("build weir failed for %s: %s", job.Drv, cleanLog([]byte(event.Error))))
		}
		switch {
		case event.Log != nil:
			status(s.events, strings.TrimRight(cleanLog(event.Log), "\n"))
		case event.Done:
			require(result.Length != 0, "unexpected clone acknowledgement")
			check(unix.Fadvise(int(s.f.Fd()), result.Offset, result.Length, unix.FADV_DONTNEED))
			if lease != "" {
				check(os.Remove(lease))
			}
			return result
		default:
			n := event.Length
			require(result.Length == 0 && n >= 2*block && n%block == 0 && n <= s.ResultBytes, "invalid result length")
			result = Extent{s.reserve(n), n}
			check(enc.Encode(map[string]int64{"offset": result.Offset}))
		}
	}
}
