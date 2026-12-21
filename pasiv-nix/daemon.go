package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const daemonSocket = "/nix/var/nix/daemon-socket/socket"

func (c Config) daemon() {
	helper := must(os.Executable())
	adapter := filepath.Join(filepath.Dir(helper), "../libexec/pasiv-nix-adapter")
	require(must(os.Stat(adapter)).Mode().IsRegular(), "missing native store adapter")
	if c.Socket == "" {
		c.Socket = daemonSocket
	}
	check(os.MkdirAll(filepath.Dir(c.Socket), 0755))
	// Serialize stale socket recovery and never unlink an active Nix daemon.
	guard := must(os.OpenFile(c.Socket+".lock", os.O_CREATE|os.O_RDWR, 0600))
	defer guard.Close()
	check(unix.Flock(int(guard.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	if info, err := os.Lstat(c.Socket); err == nil {
		require(info.Mode()&os.ModeSocket != 0, "expected Unix socket")
		conn, err := net.Dial("unix", c.Socket)
		if err == nil {
			conn.Close()
			panic("Nix daemon socket already in use")
		}
		require(errors.Is(err, syscall.ECONNREFUSED), "cannot verify stale Nix socket")
		check(os.Remove(c.Socket))
	} else if !os.IsNotExist(err) {
		check(err)
	}
	// An empty publication may have created no devices before the first GC.
	check(os.MkdirAll(c.State+"/devices", 0700))
	c.refresh()
	listener := must(net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"}))
	defer listener.Close()
	check(os.Chmod(c.Socket, 0666))
	go periodically(c.refresh)
	go periodically(c.acknowledge)
	go periodically(func() { c.flush(nil) })
	c.accept(listener, adapter, helper)
}

// libnixstore's connection logger and negotiated client settings are process
// global. Give each peer its own process and pass the connected socket directly.
func (c Config) accept(listener *net.UnixListener, adapter, helper string) {
	for {
		conn, err := listener.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		check(err)
		go func() {
			defer conn.Close()
			socket, err := conn.File()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return
			}
			defer socket.Close()
			cmd := exec.Command(adapter, c.State, helper)
			cmd.Stdin = socket
			cmd.Stdout = socket
			cmd.Stderr = os.Stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
			if err := cmd.Run(); err != nil {
				fmt.Fprintln(os.Stderr, "Nix session:", err)
			}
		}()
	}
}
