package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func smallGKRTestRelation(t *testing.T) *RecursiveRelation {
	t.Helper()
	r := &RecursiveRelation{Schema: "ligetron.hybrid.columns.relation.v2", Packing: 8, Codeword: 32, Samples: 2, Security: 1, RelationRows: 1, Columns: 19, Layout: []int{3}, Statement: "{}", ProgramHash: strings.Repeat("0", 64), Hash: "poseidon1", MatrixDigest: strings.Repeat("1", 64), VKDigest: strings.Repeat("2", 64)}
	var err error
	r.ID, err = r.expectedID()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSmallGKRMetadataBinding(t *testing.T) {
	dir := t.TempDir()
	r := smallGKRTestRelation(t)
	relationPath := filepath.Join(dir, "relation.json")
	if err := writeJSON(relationPath, r); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_GKR_RELATION", relationPath)
	m := browserGKRMetadata{Format: "ligetron-gkr-aws-setup-v1", RelationID: r.ID, Constraints: 1, CircuitDigest: strings.Repeat("3", 64), PKDigest: strings.Repeat("4", 64), VKDigest: strings.Repeat("5", 64)}
	metaPath := filepath.Join(dir, "gkr-metadata.json")
	if err := writeJSON(metaPath, m); err != nil {
		t.Fatal(err)
	}
	if got, err := browserReadGKRMetadata(dir); err != nil || got.Relation.ID != r.ID || got.PublicInputs != r.Samples+3 {
		t.Fatalf("valid non-50x50 relation rejected: %v", err)
	}
	for name, mutate := range map[string]func(*browserGKRMetadata){
		"wrong relation":   func(m *browserGKRMetadata) { m.RelationID = strings.Repeat("6", 64) },
		"zero constraints": func(m *browserGKRMetadata) { m.Constraints = 0 },
		"invalid digest":   func(m *browserGKRMetadata) { m.PKDigest = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := m
			mutate(&bad)
			if err := writeJSON(metaPath, bad); err != nil {
				t.Fatal(err)
			}
			if _, err := browserReadGKRMetadata(dir); err == nil {
				t.Fatal("inconsistent metadata accepted")
			}
		})
	}
	if err := writeJSON(metaPath, m); err != nil {
		t.Fatal(err)
	}
	r.Columns++
	if err := writeJSON(relationPath, r); err != nil {
		t.Fatal(err)
	}
	if _, err := browserReadGKRMetadata(dir); err == nil {
		t.Fatal("invalid trusted relation accepted")
	}
}

func TestSmallGKRCompileAndSetupNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	relationPath := filepath.Join(dir, "relation.json")
	if err := writeJSON(relationPath, smallGKRTestRelation(t)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GKR_HASH", "previous")
	r, err := gkrSetup(relationPath, "", true)
	if err != nil || !r.Success || r.Metadata.Constraints <= 0 || r.PublicInputs != 5 {
		t.Fatalf("generic compile failed: %v", err)
	}
	if os.Getenv("GKR_HASH") != "previous" || vortexUseGKR || vortexGKR != nil {
		t.Fatal("GKR compile leaked configuration")
	}
	if _, err := gkrSetup(relationPath, dir, false); err == nil {
		t.Fatal("existing setup directory accepted")
	}
}

func TestGKRCommandsRequireGKRArtifacts(t *testing.T) {
	for _, command := range []string{"gkr-prove", "gkr-verify"} {
		err := recursiveCommand([]string{command, "--artifacts", t.TempDir()}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "requires a GKR setup directory") {
			t.Fatalf("%s accepted missing GKR metadata: %v", command, err)
		}
	}
}
