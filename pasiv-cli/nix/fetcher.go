package pasivnix

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// The coordinator is the sole producer. Neither the flake reference nor
// any of the files in the image come from an enrollment or a client RPC.
const maxFetcherImage = 256 << 20

type fetcherImage struct {
	Data   Extent
	Digest [sha256.Size]byte
}

// Alternate two arena slots. A guest copies the image before mounting it,
// so a long-lived guest cannot pin a slot across refreshes.
type fetcherSlots struct {
	Current       fetcherImage
	Active, Spare Extent
}

func (c Config) fetcherSlots() (slots fetcherSlots) {
	load(c.State+"/fetcher-slots", &slots)
	return
}

func (s *Store) publishFetcher(data []byte) {
	n := int64(len(data))
	require(n > 0 && n <= maxFetcherImage && n%block == 0, "invalid fetcher image size")
	digest := sha256.Sum256(data)
	defer lock(s.State + "/fetcher.lock")()
	defer shared(s.State + "/gc.lock")()
	slots := s.fetcherSlots()
	dest := slots.Spare
	if dest.Length < n {
		// Leave headroom for small changes to the nixpkgs tree.
		size := (n + (16 << 20) - 1) &^ ((16 << 20) - 1)
		dest = Extent{s.reserve(size), size}
	}
	put(s.f, dest.Offset, data)
	check(s.f.Sync())
	save(s.State+"/fetcher-slots", fetcherSlots{
		Current: fetcherImage{Extent{dest.Offset, n}, digest},
		Active:  dest, Spare: slots.Active,
	})
}

func (c Config) refreshFetcher() {
	// A fresh cache both bounds growth and avoids publishing unrelated
	// fetches, settings or credentials from the coordinator's home.
	dir := must(os.MkdirTemp("", "pasiv-fetcher-"))
	defer os.RemoveAll(dir)
	cache := dir + "/cache"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nix", "--extra-experimental-features", "flakes", "--store", dir+"/store",
		"flake", "metadata", "--refresh", "--no-write-lock-file", "--json", "nixpkgs")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "XDG_CACHE_HOME=" + cache,
		"SSL_CERT_FILE=" + os.Getenv("SSL_CERT_FILE"), "NIX_CONFIG=experimental-features = nix-command flakes\nsubstituters =\nallow-import-from-derivation = false"}
	cmd.Stderr = os.Stderr
	check(cmd.Run())
	image := dir + "/cache.erofs"
	run(nil, "mkfs.erofs", "--quiet", "-b4096", image, cache)
	require(must(os.Stat(image)).Size() <= maxFetcherImage, "fetcher cache too large")
	s := openStore(c)
	defer s.f.Close()
	s.publishFetcher(must(os.ReadFile(image)))
	fmt.Fprintln(os.Stderr, "Pasiv: published nixpkgs flake fetcher cache")
}

func (c Config) refreshFetchers() {
	for {
		safe(c.refreshFetcher)
		time.Sleep(45 * time.Minute)
	}
}

func (c Config) copyFetcher(image fetcherImage, path string) {
	e := image.Data
	require(e.Offset >= 2*block && e.Offset%block == 0 && e.Length > 0 && e.Length <= maxFetcherImage && e.Length%block == 0, "invalid fetcher image")
	volume := c.openMetadata()
	defer volume.Close()
	data := readMetadata(volume, e)
	// The slot might have been recycled while this VM was paused.
	require(sha256.Sum256(data) == image.Digest, "stale fetcher image")
	check(os.WriteFile(path+".tmp", data, 0600))
	check(os.Rename(path+".tmp", path))
}
