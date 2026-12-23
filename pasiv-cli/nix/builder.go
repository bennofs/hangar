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
	// Only the assigned output paths may be packed for the coordinator.
	built := strings.Fields(run(nil, "nix", "build", "--store", "local",
		"--option", "builders", "", "--option", "substitute", "false", "--option", "max-jobs", "1",
		"--no-link", "--print-out-paths", "--print-build-logs", job.Drv+"^*"))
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
