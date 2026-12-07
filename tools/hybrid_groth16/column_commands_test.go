package main

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/logger"
)

func TestColumnCommandsRoundTripAndBindings(t *testing.T) {
	logger.Disable()
	dir := t.TempDir()
	matrix := filepath.Join(dir, "matrix.tsv")
	if err := os.WriteFile(matrix, []byte(tinyMatrix(t)), 0644); err != nil {
		t.Fatal(err)
	}
	artifacts := filepath.Join(dir, "setup")
	setup, _, err := runColumns([]string{"columns-setup", "--matrix", matrix, "--packing", "8", "--samples", "2", "--out", artifacts})
	if err != nil {
		t.Fatal(err)
	}
	if setup.Metadata.PublicInputs != 5 || setup.Metadata.CodewordLength != 32 || setup.Metadata.PhysicalRows != 1 {
		t.Fatalf("bad metadata: %+v", setup.Metadata)
	}
	if _, _, err = runColumns([]string{"columns-setup", "--matrix", matrix, "--packing", "8", "--samples", "2", "--out", artifacts}); err == nil {
		t.Fatal("overwrote setup")
	}
	benchDir := filepath.Join(dir, "bench")
	bench, _, err := runColumns([]string{"columns-bench", "--matrix", matrix, "--artifacts", artifacts, "--r", "2", "--s", "3", "--indices", "[1,7]", "--runs", "2", "--out", benchDir})
	if err != nil {
		t.Fatal(err)
	}
	if !bench.Preloaded || !bench.Verified || !bench.DirectCheckPassed || len(bench.Runs) != 2 || len(bench.NegativeChecks) != 5 {
		t.Fatalf("bad benchmark: %+v", bench)
	}
	for _, check := range bench.NegativeChecks {
		if !check {
			t.Fatal("failed negative check")
		}
	}
	f := bench.Tuple.F
	proof := filepath.Join(dir, "proof.bin")
	prove := []string{"columns-prove", "--matrix", matrix, "--artifacts", artifacts, "--r", "2", "--s", "3", "--indices", "[1,7]", "--f", f, "--proof", proof}
	result, _, err := runColumns(prove)
	if err != nil || !result.Verified {
		t.Fatalf("prove: %+v %v", result, err)
	}
	withPublic := append(append([]string(nil), prove...), "--public-inputs", `["3","19"]`)
	if result, _, err = runColumns(withPublic); err != nil || !result.Verified || len(result.Tuple.PublicInputs) != 2 || result.Tuple.PublicInputs[1] != "19" {
		t.Fatalf("companion did not preserve application inputs: %v", err)
	}
	verify := []string{"columns-verify", "--artifacts", artifacts, "--r", "2", "--s", "3", "--indices", "[1,7]", "--f", f, "--proof", proof}
	result, _, err = runColumns(verify)
	if err != nil || !result.Verified {
		t.Fatalf("verify: %+v %v", result, err)
	}
	altered := new(big.Int)
	altered.SetString(f, 10)
	altered.Add(altered, big.NewInt(1))
	altered.Mod(altered, fr.Modulus())
	for flag, value := range map[string]string{"--r": "3", "--s": "4", "--f": altered.String(), "--indices": "[2,7]"} {
		t.Run(flag, func(t *testing.T) {
			bad := append([]string(nil), verify...)
			for i, arg := range bad {
				if arg == flag {
					bad[i+1] = value
				}
			}
			if _, _, err := runColumns(bad); err == nil {
				t.Fatal("accepted changed public input")
			}
		})
	}
	badProve := append([]string(nil), prove...)
	for i, arg := range badProve {
		if arg == "--f" {
			badProve[i+1] = altered.String()
		}
	}
	if _, _, err := runColumns(badProve); err == nil {
		t.Fatal("prover silently replaced supplied fingerprint")
	}
	otherMatrix := filepath.Join(dir, "other.tsv")
	if err := os.WriteFile(otherMatrix, []byte(strings.Replace(tinyMatrix(t), "3\t2\t5", "3\t2\t6", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	badMatrix := append([]string(nil), prove...)
	badMatrix[2] = otherMatrix
	if _, _, err := runColumns(badMatrix); err == nil {
		t.Fatal("accepted a different matrix")
	}
	otherArtifacts := filepath.Join(dir, "other-setup")
	if _, _, err := runColumns([]string{"columns-setup", "--matrix", matrix, "--packing", "8", "--samples", "2", "--out", otherArtifacts}); err != nil {
		t.Fatal(err)
	}
	wrongKey := append(append([]string(nil), verify...), "--vk", filepath.Join(otherArtifacts, "verifying.key"))
	if _, _, err := runColumns(wrongKey); err == nil {
		t.Fatal("accepted wrong trusted key")
	}
	goodBytes, err := os.ReadFile(proof)
	if err != nil {
		t.Fatal(err)
	}
	badCount := append([]byte(nil), goodBytes...)
	for i := 128; i < 132; i++ {
		badCount[i] = 255
	}
	for name, b := range map[string][]byte{"trailing": append(append([]byte(nil), goodBytes...), 0), "truncated": goodBytes[:len(goodBytes)-1], "commitment_count": badCount} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(proof, b, 0644); err != nil {
				t.Fatal(err)
			}
			if _, _, err := runColumns(verify); err == nil {
				t.Fatal("accepted malformed proof")
			}
		})
	}
	if err := os.WriteFile(proof, goodBytes, 0644); err != nil {
		t.Fatal(err)
	}
	// A verification-only deployment needs neither A, the R1CS, nor the PK.
	for _, path := range []string{matrix, filepath.Join(artifacts, "circuit.r1cs"), filepath.Join(artifacts, "proving.key")} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if result, _, err := runColumns(verify); err != nil || !result.Verified {
		t.Fatalf("verification depended on prover artifacts: %v", err)
	}
}

func TestColumnInputValidation(t *testing.T) {
	for _, input := range []string{`[]`, `["03"]`, `[3]`, `["-1"]`, `["3"] false`, `["` + fr.Modulus().String() + `"]`} {
		if _, err := readColumnPublicInputs(input); err == nil {
			t.Errorf("accepted malformed application input %q", input)
		}
	}
	for _, input := range []string{"[1,-1]", "[1,1.1]", "[1,4294967296]", "[1,2] false", "null false"} {
		if _, err := readColumnIndices(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	p := ColumnParameters{Packing: 8, Samples: 2}
	tuple := ColumnTuple{R: "2", S: "3", F: "5", Indices: []uint32{1, 31}}
	if _, _, _, err := validateColumnTuple(p, tuple); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]ColumnTuple{"zero_r": {R: "0", S: "3", F: "5", Indices: tuple.Indices}, "zero_s": {R: "2", S: "0", F: "5", Indices: tuple.Indices}, "noncanonical": {R: "02", S: "3", F: "5", Indices: tuple.Indices}, "range": {R: "2", S: "3", F: "5", Indices: []uint32{0, 32}}, "count": {R: "2", S: "3", F: "5", Indices: []uint32{0}}} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := validateColumnTuple(p, bad); err == nil {
				t.Fatal("accepted invalid tuple")
			}
		})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "indices.json")
	if err := os.WriteFile(path, []byte("[0,31]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	indices, err := readColumnIndices(path)
	if err != nil || len(indices) != 2 || indices[1] != 31 {
		t.Fatalf("file indices: %v %v", indices, err)
	}
	invalid := ColumnMetadata{Format: setupFormat, Rows: 2, RelationRows: 1, Columns: 2, Packing: 8, Samples: 2, Constraints: 1, PublicInputs: 5}
	if err := writeJSON(path, invalid); err != nil {
		t.Fatal(err)
	}
	if _, err := readColumnMetadata(path); err == nil {
		t.Fatal("accepted old statement metadata")
	}
	raw, _ := json.Marshal(map[string]any{"unknown": true})
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readColumnMetadata(path); err == nil {
		t.Fatal("accepted unknown metadata")
	}
}
