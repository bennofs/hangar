package pasivnix

import (
	"fmt"
	"os"
)

// Run sets the process-wide Nix environment before starting the selected role.
func Run(role string, start func(Config, []string)) {
	defer func() {
		if err := recover(); err != nil {
			printStatus(fmt.Sprint("pasiv-nix-", role, ": ", err))
			os.Exit(1)
		}
	}()
	if role == "client" && len(os.Args) > 1 && os.Args[1] == "enroll" {
		enroll(os.Args[2:])
		return
	}
	c := config()
	require(c.Role == role, "wrong role in configuration")
	if role == "coordinator" && len(os.Args) > 1 && (os.Args[1] == "activate" || os.Args[1] == "build-release") {
		start(c, os.Args[1:])
		return
	}
	check(os.Setenv("NIX_STATE_DIR", c.State+"/nix-state"))
	check(os.Setenv("NIX_CONFIG", "experimental-features = nix-command\nsubstituters =\nauto-optimise-store = false\nallow-import-from-derivation = false\n"))
	start(c, os.Args[1:])
}
