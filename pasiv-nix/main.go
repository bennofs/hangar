package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
)

func main() {
	defer func() {
		if err := recover(); err != nil {
			printStatus(fmt.Sprint("pasiv-nix: ", err))
			os.Exit(1)
		}
	}()
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pasiv-nix daemon|sync|serve [client]|gc [keep-path ...]|worker")
		os.Exit(2)
	}
	c := config()
	check(os.Setenv("NIX_STATE_DIR", c.State+"/nix-state"))
	check(os.Setenv("NIX_CONFIG", "experimental-features = nix-command\nsubstituters =\nauto-optimise-store = false\nallow-import-from-derivation = false\n"))
	role := map[string]string{"gc": "coordinator", "serve": "coordinator", "worker": "builder", "daemon": "client", "realise": "client", "refresh": "client", "sync": "client", "prune": "client"}[args[0]]
	require(role != "" && c.Role == role, "command not available for configured role")
	switch args[0] {
	case "serve", "gc":
		if len(c.Clients) > 0 {
			check(os.MkdirAll(c.State+"/builders", 0700))
			for i, id := range c.Clients {
				require(id != "" && !slices.Contains(c.Clients[:i], id), "invalid GC membership")
			}
			if args[0] == "serve" {
				require(len(args) == 2 && slices.Contains(c.Clients, args[1]), "expected authenticated client")
				c.peer = args[1]
			}
		}
		s := openStore(c)
		defer s.f.Close()
		if args[0] == "gc" {
			s.collect(args[1:])
			return
		}
		s.serve(os.Stdin, os.Stdout)
	case "worker":
		var job Job
		check(json.Unmarshal(must(base64.RawStdEncoding.DecodeString(args[1])), &job))
		c.worker(job)
	case "daemon", "prune", "refresh", "sync", "realise":
		c.client(args[0], args[1:])
	default:
		panic("unknown command")
	}
}
