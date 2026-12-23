package pasivnix

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual Nix socket protocol without mounting over the test
// runner's store. This helper stands in for publication, never executing a drv.
func TestDaemon(t *testing.T) {
	adapter := os.Getenv("PN_ADAPTER")
	if adapter == "" {
		t.Skip("set PN_ADAPTER to the packaged native adapter")
	}
	state := t.TempDir()
	t.Setenv("HOME", state)
	t.Setenv("NIX_STATE_DIR", state+"/nix-state")
	t.Setenv("NIX_STORE_DIR", state+"/store")
	t.Setenv("NIX_CONFIG", "experimental-features = nix-command\nsubstituters =\nbuild-users-group =\n")
	t.Setenv("PN_TEST_STATE", state)
	c := Config{State: state, Socket: state + "/socket"}
	check(os.Mkdir(state+"/queue", 0700))
	check(os.Mkdir(state+"/store", 0755))
	helper := state + "/helper"
	check(os.WriteFile(helper, []byte(`#!/bin/sh
set -eu
echo "$@" >> "$PN_TEST_STATE/requests"
[ "$1" = realise ]
if [ -f "$PN_TEST_STATE/fail" ]; then
  echo '{"Status":"Pasiv: starting builder"}'
  printf '{"Build":"%s"}\n' "$2"
  printf '{"Failed":true,"Finished":"%s","Status":"builder failed with exit code 19"}\n' "$2"
  exit 1
fi
if [ -f "$PN_TEST_STATE/live" ]; then
  echo '{"ExpectedBuilds":5}'
  echo '{"Activity":{"action":"start","id":11,"level":3,"type":103,"text":"copying paths","parent":0}}'
  echo '{"Activity":{"action":"result","id":11,"type":105,"fields":[1,3,1,0]}}'
  echo '{"Activity":{"action":"stop","id":11}}'
  printf '{"Build":"%s"}\n' "$2"
  echo '{"Status":"Pasiv: fetching test closure"}'
  i=0
  until [ -f "$PN_TEST_STATE/received" ]; do
    i=$((i+1))
    [ "$i" -lt 100 ] || exit 23
    sleep 0.05
  done
  echo '{"Built":true}'
fi
export NIX_REMOTE=local
for output in $(nix-store -q --outputs "$2"); do
  case "$output" in
    *-expression) echo '42' > "$output" ;;
    *) echo published > "$output" ;;
  esac
  hash=$(nix-store --dump "$output" | sha256sum | cut -d' ' -f1)
  size=$(nix-store --dump "$output" | wc -c)
  printf '%s\n%s\n%s\n%s\n0\n' "$output" "$hash" "$size" "$2" | nix-store --load-db
done
`), 0700))
	t.Setenv("NIX_REMOTE", "unix://"+c.Socket)
	listener := must(net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"}))
	done := make(chan struct{})
	go func() { c.accept(listener, adapter, helper); close(done) }()
	defer func() { listener.Close(); <-done }()
	expr := `derivation { name="proxy";system=builtins.currentSystem;builder="/bin/sh";args=["-c" "echo local > $out"];preferLocalBuild=true; }`
	drv := run(nil, "nix-instantiate", "-E", expr)
	must(os.Stat(state + "/queue/" + filepath.Base(drv)))
	if _, err := os.Stat(state + "/requests"); !os.IsNotExist(err) {
		t.Fatal("evaluation waited for a build")
	}
	check(os.WriteFile(state+"/fail", nil, 0600))
	if output, err := exec.Command("nix-build", "--no-out-link", drv).CombinedOutput(); err == nil {
		t.Fatal("local fallback after coordinator failure")
	} else if !strings.Contains(string(output), "builder failed with exit code 19") || !strings.Contains(string(output), "Pasiv: starting builder") {
		t.Fatalf("missing build log: %s", output)
	}
	if output, err := exec.Command("nix", "build", "--no-link", "--log-format", "internal-json", drv+"^*").CombinedOutput(); err == nil || !strings.Contains(string(output), `"fields":[0,1,0,1]`) {
		t.Fatalf("failed builder still running: %s", output)
	}
	check(os.Remove(state + "/fail"))
	out := run(nil, "nix-build", "-o", state+"/result", drv)
	if must(os.Readlink(state+"/result")) != out {
		t.Fatal("incorrect result link")
	}
	if string(must(os.ReadFile(out))) != "published\n" {
		t.Fatal("local execution")
	}
	if got := run(nil, "nix", "build", "--no-link", "--print-out-paths", drv+"^*"); got != out {
		t.Fatal(got)
	}
	multi := strings.Replace(expr, `name="proxy";`, `name="multi";outputs=["out" "dev"];`, 1)
	multiDrv := run(nil, "nix-instantiate", "-E", multi)
	// One level below non-interactive info matches interactive nix build.
	// The helper cannot finish until the CLI actually prints the notice.
	check(os.WriteFile(state+"/live", nil, 0600))
	cmd := exec.Command("nix", "build", "--quiet", "--log-format", "internal-json", "--no-link", "--print-out-paths", multiDrv+"^dev")
	var stdout strings.Builder
	cmd.Stdout = &stdout
	lines := bufio.NewScanner(must(cmd.StderrPipe()))
	check(cmd.Start())
	var progress strings.Builder
	for lines.Scan() {
		progress.WriteString(lines.Text())
		if strings.Contains(lines.Text(), "Pasiv: fetching test closure") {
			check(os.WriteFile(state+"/received", nil, 0600))
		}
	}
	check(lines.Err())
	check(cmd.Wait())
	for _, fields := range []string{`"fields":[1,3,1,0]`, `"fields":[0,5,0,0]`, `"fields":[0,5,1,0]`, `"fields":[1,5,0,0]`, `"fields":[1,1,0,0]`} {
		if !strings.Contains(progress.String(), fields) {
			t.Fatalf("missing progress %s in %s", fields, progress.String())
		}
	}
	check(os.Remove(state + "/live"))
	selected := strings.TrimSpace(stdout.String())
	if !strings.HasSuffix(selected, "-multi-dev") {
		t.Fatal(selected)
	}
	ifd := "import (" + strings.Replace(expr, "proxy", "expression", 1) + ")"
	if got := run(nil, "nix-instantiate", "--eval", "--strict", "--read-write-mode", "-E", ifd); got != "42" {
		t.Fatal(got)
	}
	if calls := string(must(os.ReadFile(state + "/requests"))); strings.Count(calls, "realise ") != 5 {
		t.Fatal(calls)
	}
}
