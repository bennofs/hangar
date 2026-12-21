package pasivnix

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Run the very same command sequence twice. Keep stdout separate from
// diagnostics (including build logs), and never compare wall-clock times.
type oracle struct {
	t     *testing.T
	want  map[string]string
	pasiv bool
}

func (o oracle) compare(label, value string) {
	o.t.Helper()
	old, exists := o.want[label]
	if !o.pasiv {
		if exists {
			o.t.Fatalf("duplicate observation %s", label)
		}
		o.want[label] = value
		return
	}
	if !exists || old != value {
		o.t.Fatalf("%s differs\nstock: %.1600q\nPasiv: %.1600q", label, old, value)
	}
	delete(o.want, label)
}

func cli(t *testing.T, fail bool, args ...string) ([]byte, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil || (err != nil) != fail || (fail && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() <= 0)) {
		t.Fatalf("%q: %v, expected failure=%v\nstdout: %.1024s\nstderr: %.4096s", args, err, fail, out, stderr.String())
	}
	return out, stderr.String()
}

func (o oracle) query(label string, args ...string) string {
	o.t.Helper()
	data, _ := cli(o.t, false, args...)
	result := strings.TrimSpace(string(data))
	o.compare(label, result)
	return result
}

func (o oracle) inspect(label, path string) {
	o.t.Helper()
	nar, _ := cli(o.t, false, "nix-store", "--dump", path)
	o.compare(label+"/nar", fmt.Sprintf("%x", sha256.Sum256(nar)))
	for _, q := range []string{"--hash", "--size", "--references", "--requisites"} {
		data, _ := cli(o.t, false, "nix-store", "-q", q, path)
		lines := strings.Fields(string(data))
		slices.Sort(lines)
		o.compare(label+"/"+q, strings.Join(lines, "\n"))
	}
}

func isolateNix(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("NIX_LOG_DIR", dir+"/log")
	t.Setenv("XDG_CACHE_HOME", dir+"/cache")
	t.Setenv("XDG_CONFIG_HOME", dir+"/config")
	t.Setenv("XDG_STATE_HOME", dir+"/state")
	t.Setenv("NIX_STATE_DIR", dir+"/nix-state")
	t.Setenv("NIX_REMOTE", "local")
	t.Setenv("NIX_CONFIG", "experimental-features = nix-command flakes\nsubstituters =\nbuild-users-group =\nsandbox = false\nflake-registry =\nauto-optimise-store = false\n")
}

// No KVM or host daemon required. Reuse the logical path, but replace both
// the store directory and the database between the two runs.
func TestCLICompatibility(t *testing.T) {
	adapter := os.Getenv("PN_ADAPTER")
	if adapter == "" {
		t.Skip("requires PN_ADAPTER")
	}
	dir := t.TempDir()
	t.Cleanup(func() { run(nil, "chmod", "-R", "u+w", dir) })
	t.Setenv("NIX_STORE_DIR", dir+"/store")
	src := dir + "/fixture"
	check(os.Mkdir(src, 0755))
	check(os.WriteFile(src+"/data", []byte("fixture\x00\n"), 0644))
	check(os.WriteFile(src+"/script", []byte("#!/bin/sh\n"), 0755))
	check(os.Symlink("data", src+"/link"))
	want := map[string]string{}
	for _, mode := range []string{"stock", "pasiv"} {
		if !t.Run(mode, func(t *testing.T) {
			state := dir + "/" + mode
			check(os.Mkdir(state, 0700))
			check(os.Mkdir(dir+"/store", 0755))
			isolateNix(t, state)
			o := oracle{t, want, mode == "pasiv"}
			if o.pasiv {
				c := Config{State: state, Socket: dir + "/daemon.sock"}
				check(os.Mkdir(state+"/queue", 0700))
				listener := must(net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"}))
				done := make(chan struct{})
				go func() { c.accept(listener, adapter, "/bin/false"); close(done) }()
				defer func() { listener.Close(); <-done }()
				t.Setenv("NIX_REMOTE", "unix://"+c.Socket)
			}
			for _, tc := range []struct {
				name string
				args []string
			}{
				{"flat", []string{"--add-fixed", "sha256", src + "/data"}},
				{"recursive", []string{"--add", src}},
				{"executable", []string{"--add", src + "/script"}},
			} {
				args := append([]string{"nix-store"}, tc.args...)
				p := o.query(tc.name, args...)
				if o.query(tc.name+"/repeat", args...) != p {
					t.Fatal("unstable store identity")
				}
				o.inspect(tc.name, p)
				if o.pasiv {
					must(os.Stat(state + "/queue/" + filepath.Base(p)))
				}
			}
			for i, attrs := range []string{
				`preferLocalBuild=true;allowSubstitutes=false;`,
				`outputs=["out" "dev" "doc"];`,
				`src=builtins.toFile "text" "contents";`,
				`__structuredAttrs=true; nested={ a=[true false 4]; };`,
				`outputHashAlgo="sha512"; outputHashMode="flat";outputHash=builtins.hashString "sha512" "payload";`,
			} {
				name := fmt.Sprintf("drv%d", i)
				expr := `derivation {name="` + name + `";system=builtins.currentSystem;builder="/bin/false";` + attrs + `}`
				p := o.query(name, "nix-instantiate", "-E", expr)
				o.query(name+"/json", "nix", "derivation", "show", p)
				o.query(name+"/outputs", "nix-store", "-q", "--outputs", p)
				o.inspect(name, p)
				if o.pasiv {
					must(os.Stat(state + "/queue/" + filepath.Base(p)))
				}
			}
			cli(t, true, "nix-instantiate", "--eval", "--strict", "-E", `throw "evaluation failed"`)
		}) {
			return
		}
		check(os.Rename(dir+"/store", dir+"/"+mode+"/completed"))
	}
	if len(want) != 0 {
		t.Fatalf("missing observations: %v", want)
	}
}

func cases() (int64, int) {
	seed, count := int64(1), 6
	if v := os.Getenv("PN_SEED"); v != "" {
		seed = must(strconv.ParseInt(v, 10, 64))
	}
	if v := os.Getenv("PN_CASES"); v != "" {
		count = must(strconv.Atoi(v))
		require(count > 0, "PN_CASES must be positive")
	}
	return seed, count
}

// Compare canonical NAR bytes before packing and after independent extraction.
// Boundary sizes exercise block alignment and the directory block splitter.
func TestGeneratedTrees(t *testing.T) {
	for _, tool := range []string{"nix-store", "fsck.erofs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " required")
		}
	}
	first, count := cases()
	for i := range count {
		seed := first + int64(i)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			r := rand.New(rand.NewSource(seed))
			root := t.TempDir()
			dirs := []string{root}
			for j := range 18 {
				d := dirs[j] + "/d"
				check(os.Mkdir(d, 0755))
				dirs = append(dirs, d)
			}
			for j, size := range []int{0, 1, 7, 8, 9, 4095, 4096, 4097, 131071, 131072, 131073, r.Intn(262144)} {
				buf := make([]byte, size)
				_, err := r.Read(buf)
				check(err)
				check(os.WriteFile(fmt.Sprintf("%s/data%d", dirs[r.Intn(len(dirs))], j), buf, []os.FileMode{0644, 0755}[r.Intn(2)]))
			}
			for j := range 30 + r.Intn(300) {
				name := fmt.Sprintf("%03d", j) + strings.Repeat("x", r.Intn(253))
				check(os.WriteFile(root+"/"+name, nil, 0644))
			}
			check(os.WriteFile(root+"/a space λ", []byte("hello"), 0755))
			check(os.Link(root+"/a space λ", root+"/hardlink"))
			check(os.Symlink("a space λ", root+"/link"))
			check(os.Symlink("missing-\xff", root+"/dangling-\xfe"))
			want, _ := cli(t, false, "nix-store", "--dump", root)
			s := fixture(t)
			ext := result(t, s, root)
			obj := inspect(s.f, unpack(s.f, ext.Offset, ext.Length, 1)[0], nil)
			if obj.Hash != fmt.Sprintf("%x", sha256.Sum256(want)) || obj.Size != int64(len(want)) {
				t.Fatal("packed NAR differs from Nix")
			}
			name := strings.Repeat("0", 32) + "-tree"
			digest := sha256.Sum256(want)
			cache := (&narArena{s: s}).read(bytes.NewReader(want), cachePath{NarSize: int64(len(want)), NarHash: "sha256-" + base64.StdEncoding.EncodeToString(digest[:])})
			cached := strings.Repeat("1", 32) + "-cache"
			s.publish(map[string]*Object{prefix + name: obj, prefix + cached: cache})
			l := s.Merged
			img := s.State + "/image"
			f := must(os.Create(img))
			put(f, 0, readAt(s.f, l.Meta.Offset, l.Meta.Length))
			put(f, l.Meta.Length, readAt(s.f, 0, l.Data))
			check(f.Close())
			dst := s.State + "/extracted"
			defer filepath.WalkDir(dst, func(p string, d os.DirEntry, e error) error {
				if e == nil && d.IsDir() {
					return os.Chmod(p, 0755)
				}
				return e
			})
			cli(t, false, "fsck.erofs", "--extract="+dst, img)
			for _, entry := range []string{name, cached} {
				got, _ := cli(t, false, "nix-store", "--dump", dst+"/"+entry)
				if !bytes.Equal(want, got) {
					at := 0
					for at < min(len(want), len(got)) && want[at] == got[at] {
						at++
					}
					t.Fatalf("%s extracted NAR differs at byte %d: stock %.64q, Pasiv %.64q", entry, at, want[at:], got[at:])
				}
			}
		})
	}
}
