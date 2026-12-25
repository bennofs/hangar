package pasivnix

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

func (c Config) Builder(argv []string) {
	require(len(argv) == 1, "expected one build argument")
	switch argv[0] {
	case "--checkpoint":
		c.runPMEMBuilder(true)
	case "--pmem":
		c.runPMEMBuilder(false)
	default:
		var job Job
		check(json.Unmarshal(must(base64.RawStdEncoding.DecodeString(argv[0])), &job))
		length := c.executeJob(job, os.Stderr)
		fmt.Println(length)
	}
}

func (c Config) runPMEMBuilder(checkpoint bool) {
	ctrl, _ := openDirect(c.builderResultDevice(), os.O_RDWR)
	defer ctrl.Close()
	ctrlBase := controlBase(ctrl)
	if checkpoint {
		// Capture the full checkpoint here with store + result PMEMs already
		// attached and runtime EROFS mounted. Return immediately on 'A';
		// proceed directly into the build when restored ('B').
		if !triggerCheckpointGate() {
			return
		}
	}
	seq, job := readJobSlot(ctrl, ctrlBase)
	logs := &pmemLogWriter{f: ctrl, ctrlBase: ctrlBase, seq: seq}
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			_, _ = io.WriteString(logs, msg+"\n")
			writeStatusSlot(ctrl, ctrlBase, seq, statusError, 0, msg)
			os.Exit(1)
		}
	}()
	length := c.executeJob(job, logs)
	writeStatusSlot(ctrl, ctrlBase, seq, statusDone, uint64(length), "")
}

func (c Config) executeJob(job Job, logOut io.Writer) int64 {
	if job.Fetch != nil {
		return c.fetchWorker(*job.Fetch)
	}
	// /proc/uptime gives a monotonic measurement from the guest kernel boot.
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(raw)); len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil {
				fmt.Fprintf(logOut, "Pasiv timing: builder_kernel_boot_to_view_install=%s generation=%d\n",
					time.Duration(seconds*float64(time.Second)).Round(time.Millisecond), job.View.Generation)
			}
		}
	}
	c.install(job.View)
	// Only the assigned output paths may be packed for the coordinator.
	cmd := exec.Command("nix", "build", "--store", "local",
		"--option", "builders", "", "--option", "substitute", "false", "--option", "max-jobs", "1",
		"--no-link", "--print-out-paths", "--print-build-logs", job.Drv+"^*")
	cmd.Stderr = logOut
	out, err := cmd.Output()
	check(err)
	built := strings.Fields(string(out))
	require(len(built) == len(job.Outputs), "unexpected number of outputs")
	for _, p := range job.Outputs {
		require(slices.Contains(built, p), "unexpected output path")
	}
	f := must(os.OpenFile(c.builderResultDevice(), os.O_RDWR, 0))
	defer f.Close()
	length := pack(f, job.Outputs)
	// Flush the shared result device before handing it to the coordinator.
	check(f.Sync())
	return length
}
