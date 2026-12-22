## Run ./tests/nix-roots.sh from pasiv-cli/nix with Nix and BusyBox.
import std/algorithm
import support

const
  state = "/run/pasiv-nix/nix-state"
  roots = "/nix/var/nix/gcroots"
  profiles = "/nix/var/nix/profiles"

proc add(name: string): string =
  let path = "/run/" & name & "-input"
  writeFile(path, name)
  run("nix-store --add " & path)

proc stageTwo() =
  # NixOS marks the booted and current systems, while user tools create
  # profile generations and indirect roots. All four must survive GC.
  for name in ["booted-system", "current-system", "generation", "result"]:
    let path = add(name)
    echo path
    case name
    of "generation": createSymlink(path, profiles / "test-1-link")
    of "result": run("nix-store --realise " & path & " --add-root /run/result >/dev/null")
    else:
      createSymlink(path, "/run" / name)
      createSymlink("/run" / name, roots / name)

proc reporter() =
  echo "1. Migrate a selected system from an older private tree"
  putEnv("NIX_STATE_DIR", state)
  putEnv("NIX_STORE_DIR", "/run/store")
  putEnv("NIX_REMOTE", "local")
  putEnv("NIX_CONFIG", "build-users-group =")
  for dir in [state / "gcroots", state / "profiles", profiles]: createDir(dir)
  let selected = add("selected")
  createSymlink(selected, state / "gcroots/system")
  createSymlink(state / "gcroots/system", profiles / "system")
  # Source just the two boot functions. The rest expects a running guest.
  run("""sed -n -e '/^upgrade_nix_roots() {/,/^}/p' -e '/^share_nix_roots() {/,/^}/p' ../nix-boot.sh > /run/roots.sh
set -eu
. /run/roots.sh
state=/run/pasiv-nix
roots=/nix/var/nix/gcroots
bb=busybox
upgrade_nix_roots
share_nix_roots""")
  doAssert expandSymlink(profiles / "system") == roots / "system"
  doAssert expandFilename(profiles / "system") == selected

  echo "2. Report all stage 2 roots across the mount namespace boundary"
  let added = run("unshare -m " & quoteShell(getAppFilename()) & " stage2").splitLines
  let live = run("nix-store --quiet --store local --gc --print-live").splitLines
  doAssert live.sorted == (@[selected] & added).sorted, $live

case paramStr(1)
of "reporter": reporter()
of "stage2": stageTwo()
else: quit("Run nix-roots.sh in a private mount namespace")
