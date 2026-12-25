package pasivnix

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"time"
)

// Prefetch only the designated tree. No flake evaluation, lock traversal,
// client registry, substituters or inherited access tokens.
const maxSourceNAR = 512 << 20

type prefetched struct {
	StorePath, Hash string
	Original        struct{ URL string }
	Locked          struct {
		Rev, URL, Type string
		LastModified   uint64
	}
}

func (p prefetched) key() string {
	if p.Locked.Type == "tarball" {
		return p.Locked.URL
	}
	return p.Locked.Rev
}

// Nix makes store directories read-only. Non-root test deployments
// also need to release their temporary store after each refresh.
func removeFetch(dir string) {
	if os.Geteuid() != 0 {
		_ = exec.Command("chmod", "-R", "u+w", dir).Run()
	}
	_ = os.RemoveAll(dir)
}

func prefetch(dir, ref string) prefetched {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nix", "--store", dir+"/store", "flake", "prefetch", "--refresh", "--json", ref)
	config := "experimental-features = nix-command flakes\nsubstituters =\nallow-import-from-derivation = false"
	if ref != "nixpkgs" {
		config += "\nflake-registry ="
	}
	// The coordinator NixOS registry pins nixpkgs to its own system source.
	// Resolve the public registry used by guests, including its tarball cache.
	cmd.Env = []string{"NIX_CONF_DIR=" + dir, "PATH=" + os.Getenv("PATH"), "HOME=" + dir, "XDG_CACHE_HOME=" + dir + "/cache", "SSL_CERT_FILE=" + os.Getenv("SSL_CERT_FILE"), "NIX_CONFIG=" + config}
	cmd.Stderr = os.Stderr
	var result prefetched
	check(json.Unmarshal(must(cmd.Output()), &result))
	require(pathName(result.StorePath) == "source" && len(result.Hash) == 51 && result.Hash[:7] == "sha256-", "invalid prefetched source")
	return result
}

// The disposable VM writes a fixed header followed by one NAR. No VM
// filesystem, SQLite database or Git object is imported by the coordinator.
func (c Config) fetchWorker(h fetchHint, outputOffset, outputLimit int64) {
	dir := must(os.MkdirTemp("", "source-"))
	defer removeFetch(dir)
	result := prefetch(dir, h.ref())
	require(result.Locked.Type == h.Type && (h.Rev == "" || result.Locked.Rev == h.Rev), "unexpected resolved input")
	require(h.NarHash == "" || h.NarHash == result.Hash, "source hash mismatch")
	f := must(os.OpenFile(c.builderResultDevice(), os.O_RDWR, 0))
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nix", "nar", "pack", dir+"/store"+result.StorePath)
	cmd.Stderr = os.Stderr
	pipe := must(cmd.StdoutPipe())
	check(cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	maxNAR := min(int64(maxSourceNAR), outputLimit-block)
	require(maxNAR > 0, "insufficient result PMEM capacity for fetch")
	size := must(io.Copy(io.NewOffsetWriter(f, outputOffset+block), io.LimitReader(pipe, maxNAR+1)))
	require(size > 0 && size <= maxNAR, "oversized source")
	check(cmd.Wait())
	total := block + align(size)
	require(total <= outputLimit, "fetch output exceeds result PMEM limit")
	header := make([]byte, block)
	le.PutUint64(header, uint64(size))
	le.PutUint64(header[8:], result.Locked.LastModified)
	copy(header[16:], must(base64.StdEncoding.DecodeString(result.Hash[7:])))
	le.PutUint64(header[48:], uint64(total))
	put(f, outputOffset, header)
	put(f, outputOffset+block+size, make([]byte, align(size)-size))
	check(f.Sync())
}

type cachedSource struct {
	Key, Path    string
	LastModified uint64
}

func (s *Store) importFetch(h fetchHint, e Extent) cachedSource {
	reader, release := s.readClone(e)
	defer release()
	header := readAt(reader, e.Offset, block)
	size := int64(le.Uint64(header))
	modified := le.Uint64(header[8:])
	require(size > 0 && size <= maxSourceNAR && block+align(size) == e.Length && modified <= 1<<40, "invalid fetch result")
	hash := "sha256-" + base64.StdEncoding.EncodeToString(header[16:48])
	require(h.NarHash == "" || h.NarHash == hash, "unexpected fetch digest")
	obj := (&narArena{s: s}).read(bufio.NewReaderSize(io.NewSectionReader(reader, e.Offset+block, size), 128<<10), cachePath{NarSize: size, NarHash: hash})
	require(obj.Tree.Kind == 'd' && h.Type != "file" || obj.Tree.Kind == 'f' && h.Type == "file", "unexpected source type")
	p := sourcePath("source", "source", must(hex.DecodeString(obj.Hash)), nil)
	s.publishSource(p, obj)
	return cachedSource{Key: h.key(), Path: p, LastModified: modified}
}

// A subsequent derivation upload can reference this path without uploading
// it again. Register the source before advertising it to any client.
func (s *Store) publishSource(p string, obj *Object) {
	records := map[string]*Object{p: obj}
	if s.Objects[p] == nil {
		obj.Source = "source"
		register(s.State+"/nix", registration(records))
	}
	s.publish(records)
}
