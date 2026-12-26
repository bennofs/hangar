package pasivnix

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Only structured descriptors cross the RPC boundary. Every field is
// untrusted, even if the guest's own Nix normally strips credentials.
type fetchHint struct {
	Type, Host, Owner, Repo, Rev, URL, NarHash string
}

var (
	forgeName   = regexp.MustCompile(`^[A-Za-z0-9_~.-]{1,128}$`)
	forgeHost   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	gitRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

func (h fetchHint) valid() bool {
	if h.NarHash != "" {
		if len(h.NarHash) != 51 || h.NarHash[:7] != "sha256-" {
			return false
		}
		digest, err := base64.StdEncoding.Strict().DecodeString(h.NarHash[7:])
		if err != nil || len(digest) != 32 {
			return false
		}
	}
	switch h.Type {
	case "github", "gitlab", "sourcehut":
		if h.URL != "" || !gitRevision.MatchString(h.Rev) || h.Host != "" && !forgeHost.MatchString(h.Host) {
			return false
		}
		for _, part := range []string{h.Owner, h.Repo} {
			if !forgeName.MatchString(part) || part == "." || part == ".." {
				return false
			}
		}
		return true
	case "git", "hg":
		if !gitRevision.MatchString(h.Rev) {
			return false
		}
	case "file", "tarball":
		if h.Rev != "" {
			return false
		}
	default:
		return false
	}
	if h.Host != "" || h.Owner != "" || h.Repo != "" || len(h.URL) > 900 || strings.ContainsAny(h.URL, "?#\\") {
		return false
	}
	u, err := url.Parse(h.URL)
	if err != nil || u.User != nil || u.Hostname() == "" || u.String() != h.URL {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" || (h.Type == "git" || h.Type == "hg") && (u.Scheme == "ssh" || u.Scheme == "git")
}

func (h fetchHint) ref() string {
	require(h.valid(), "invalid source hint")
	if h.URL != "" {
		ref := h.Type + "+" + h.URL
		if h.Rev != "" {
			ref += "?rev=" + h.Rev
		}
		return ref
	}
	ref := h.Type + ":" + h.Owner + "/" + h.Repo + "/" + h.Rev
	if h.Host != "" {
		ref += "?host=" + h.Host
	}
	return ref
}

// Only the standard forges may populate Nix's global revision namespace.
// Custom hosts and Git checkouts have independent source identities.
func (h fetchHint) key() string {
	switch h.Type {
	case "github", "gitlab", "sourcehut":
		if h.Host == "" || h.Host == map[string]string{"github": "github.com", "gitlab": "gitlab.com", "sourcehut": "git.sr.ht"}[h.Type] {
			return h.Rev
		}
	case "tarball":
		return h.URL
	}
	return h.ref()
}

// A single relay owns the socket. While the network is down the bounded
// datagram queue may fill, in which case Nix drops new reports.
func (c Config) relayFetches() {
	path := filepath.Join(filepath.Dir(c.Socket), "pasiv-fetch")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return
	}
	sock := must(net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"}))
	defer sock.Close()
	check(os.Chmod(path, 0666))
	var buf [1025]byte
	for {
		hints := make([]fetchHint, 0, 32)
		check(sock.SetReadDeadline(time.Time{}))
		for len(hints) < cap(hints) {
			n, err := sock.Read(buf[:])
			if os.IsTimeout(err) {
				break
			}
			check(err)
			var hint fetchHint
			if n > 1024 || json.Unmarshal(buf[:n], &hint) != nil || !hint.valid() {
				continue
			}
			if len(hints) == 0 {
				check(sock.SetReadDeadline(time.Now().Add(25 * time.Millisecond)))
			}
			hints = append(hints, hint)
		}
		safe(func() {
			conn := c.dialCoordinator()
			defer conn.Close()
			check(conn.SetDeadline(time.Now().Add(3 * time.Second)))
			check(json.NewEncoder(conn).Encode(Request{Op: "fetch", Hints: hints, Incarnation: c.Incarnation, Format: volumeFormat}))
			receive(bufio.NewReader(conn), func(string) {})
		})
	}
}

type fetchBatch struct {
	peer  string
	hints []fetchHint
}
