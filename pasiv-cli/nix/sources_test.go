package pasivnix

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestHintPolicy(t *testing.T) {
	h := fetchHint{Type: "github", Owner: "NixOS", Repo: "nixpkgs", Rev: strings.Repeat("a", 40)}
	url := "https://releases.nixos.org/nixpkgs/nixpkgs-27.05pre1144026.1e69be93f906/nixexprs.tar.zst"
	if !h.valid() || !(fetchHint{Type: "tarball", URL: url}).valid() {
		t.Fatal("valid pinned hint rejected")
	}
	for _, remote := range []fetchHint{
		{Type: "gitlab", Host: "git.example.org", Owner: "group", Repo: "repo", Rev: h.Rev},
		{Type: "sourcehut", Owner: "~owner", Repo: "repo", Rev: h.Rev},
		{Type: "git", URL: "https://example.net/repo.git", Rev: h.Rev},
		{Type: "tarball", URL: "https://example.net/test.zip"},
		{Type: "file", URL: "http://downloads.example.net/archive"},
	} {
		if !remote.valid() || remote.ref() == "" {
			t.Fatal("remote rejected", remote)
		}
	}
	for _, invalid := range []fetchHint{
		{Type: "file", URL: "file:///etc/hosts"},
		{Type: "github", Owner: "x", Repo: "..", Rev: h.Rev},
		{Type: "github", Owner: "x", Repo: "repo", Rev: "main"},
		{Type: "github", Owner: "x", Repo: "repo", Rev: h.Rev, NarHash: "sha256-bad"},
		{Type: "tarball", URL: url + "?secret=1"}, {Type: "tarball", URL: url, Rev: h.Rev},
		{Type: "tarball", URL: strings.Replace(url, "https://", "https://user:token@", 1)},
	} {
		if invalid.valid() {
			t.Fatal("accepted", invalid)
		}
	}
	s := fixture(t)
	s.hints = make(chan fetchBatch, 1)
	s.peer = "enrolled"
	req := append(jsonBytes(Request{Format: volumeFormat, Op: "fetch", Hints: []fetchHint{h}}), '\n')
	for range 2 {
		s.serve(bytes.NewReader(req), &bytes.Buffer{})
	}
	batch := <-s.hints
	if batch.peer != s.peer || batch.hints[0] != h {
		t.Fatal("wrong hint")
	}
}

func TestSourceLRU(t *testing.T) {
	s := fixture(t)
	list := sourceList{Latest: cachedSource{Key: "latest", Path: "pin"}, LRU: []cachedSource{{Key: "a", Path: "1"}, {Key: "b", Path: "2"}}}
	save(s.State+"/fetcher", fetcherManifest{Sources: list})
	if !s.touchSource(fetchHint{Type: "github", Rev: "b"}) || s.touchSource(fetchHint{Type: "github", Rev: "missing"}) || !s.touchSource(fetchHint{Type: "github", Rev: "latest"}) {
		t.Fatal("incorrect cache lookup")
	}
	got := s.fetcher().Sources
	if got.Latest != list.Latest || got.LRU[0].Key != "b" || got.LRU[1].Key != "a" {
		t.Fatal("wrong LRU", got)
	}
	objects := map[string]*Object{"2": {Size: 768 << 20}, "1": {Size: 512 << 20}}
	limited := got
	limited.trim(objects)
	if len(limited.LRU) != 1 || limited.LRU[0].Key != "b" || limited.Latest.Key != "latest" {
		t.Fatal("evicted wrong source")
	}
	rejected(t, func() { got.pin(cachedSource{Key: "a", Path: "conflict"}) })
	got.pin(got.LRU[0])
	if got.Latest.Key != "b" || len(got.LRU) != 1 || got.LRU[0].Key != "a" {
		t.Fatal("pinned item retained in LRU")
	}
}

func TestVerifiedFetch(t *testing.T) {
	s := fixture(t)
	dir := t.TempDir()
	check(os.WriteFile(dir+"/default.nix", []byte("42"), 0644))
	obj := s.local(dir)
	var nar bytes.Buffer
	writer := scanner{out: &nar}
	writer.word("nix-archive-1")
	writer.node(s.f, obj.Tree)
	sum := sha256.Sum256(nar.Bytes())
	h := fetchHint{Type: "github", Owner: "example", Repo: "test", Rev: strings.Repeat("a", 40), NarHash: "sha256-" + base64.StdEncoding.EncodeToString(sum[:])}
	data := make([]byte, block+align(obj.Size))
	le.PutUint64(data, uint64(obj.Size))
	le.PutUint64(data[8:], 123)
	copy(data[16:], sum[:])
	copy(data[block:], nar.Bytes())
	e := s.append(data)
	bad := h
	bad.NarHash = "sha256-" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	rejected(t, func() { s.importFetch(bad, e) })
	put(s.f, e.Offset+block, []byte{0})
	rejected(t, func() { s.importFetch(h, e) })
	if len(s.Objects) != 0 {
		t.Fatal("invalid source published")
	}
	put(s.f, e.Offset, data)
	item := s.importFetch(h, e)
	if item.Key != h.Rev || item.LastModified != 123 || item.Path != sourcePath("source", "source", sum[:], nil) || s.Objects[item.Path].Hash != obj.Hash {
		t.Fatal("unexpected verified source", item)
	}
}
