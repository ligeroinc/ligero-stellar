package main

import (
	"hash/fnv"
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark/constraint/solver"
)

// Preserve the package identity used for the saved GKR setup. gnark hint IDs
// include Go function package names; a normal main executable can therefore
// serialize a different constraint system from this package's test executable.
// Route SDK commands before testing parses their flags, after all package
// init functions (including gnark hint registration) have completed.
func TestMain(m *testing.M) {
	// Existing companion artifacts were made by a normal main executable.
	// Register the same constrained identity hint under that exact saved name.
	// This only affects the runtime registry, not frontend-compiled hint IDs.
	h := fnv.New32a()
	_, _ = h.Write([]byte("main.columnIdentityHint"))
	id := solver.HintID(h.Sum32())
	if solver.GetRegisteredHint(id) == nil {
		solver.RegisterNamedHint(columnIdentityHint, id)
	}
	if len(os.Args) > 1 && (strings.HasPrefix(os.Args[1], "gkr-") || strings.HasPrefix(os.Args[1], "columns-") || strings.HasPrefix(os.Args[1], "recursive-") || os.Args[1] == "pair-verify" || os.Args[1] == "pipeline-bench") {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}
