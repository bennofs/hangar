package pasivnix

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

func (c Config) Builder(argv []string) {
	require(len(argv) == 1, "expected one encoded build assignment")
	var job Job
	check(json.Unmarshal(must(base64.RawStdEncoding.DecodeString(argv[0])), &job))

	if job.Fetch != nil {
		c.fetchWorker(*job.Fetch)
		return
	}
	c.install(job.View)
	// All dependencies must already be registered. No substituters or other builders.
	args := []string{"nix", "build", "--store", "local", "--option", "builders", "", "--option", "substitute", "false", "--option", "max-jobs", "1", "--no-link", job.Drv + "^*"}
	var pending []struct{ DrvPath string }
	check(json.Unmarshal([]byte(run(nil, append(args, "--dry-run", "--json", "--quiet")...)), &pending))
	require(len(pending) == 1 && pending[0].DrvPath == job.Drv, "worker must realise exactly one derivation")
	built := strings.Fields(run(nil, append(args, "--print-out-paths", "--print-build-logs")...))
	require(len(built) == len(job.Outputs), "unexpected number of outputs")
	for _, p := range job.Outputs {
		require(slices.Contains(built, p), "unexpected output path")
	}
	f := must(os.OpenFile(c.Result, os.O_RDWR, 0))
	defer f.Close()
	length := pack(f, job.Outputs)
	// Flush the shared result device before handing it to the coordinator.
	check(f.Sync())
	fmt.Println(length)
}
