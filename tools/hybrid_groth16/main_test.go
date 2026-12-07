package main

import (
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/logger"
)

func TestCanonicalScalars(t *testing.T) {
	for _, s := range []string{"", "00", "01", "-1", "+1", " 1", "1 ", "0x1", "1e3", fr.Modulus().String()} {
		if _, err := parseScalar(s); err == nil {
			t.Errorf("accepted noncanonical scalar %q", s)
		}
	}
	for _, s := range []string{"0", "1", new(big.Int).Sub(fr.Modulus(), big.NewInt(1)).String()} {
		if _, err := parseScalar(s); err != nil {
			t.Errorf("rejected canonical scalar %q: %v", s, err)
		}
	}
}

func tinyMatrix(t *testing.T) string {
	t.Helper()
	minusOne := new(big.Int).Sub(fr.Modulus(), big.NewInt(1))
	// Includes affine column zero, repeated coordinates, and cancellation.
	return fmt.Sprintf("# ligetron-stage0-matrix-v1\n# modulus\t%s\n# columns\trow_exponent\twitness_column\tcoefficient\n3\t2\t5\n1\t0\t2\n1\t2\t%s\n1\t2\t1\n3\t2\t7\n2\t1\t0\n# complete\t5\t4\t6\n", fr.Modulus(), minusOne)
}

func TestHybridProofBindsExactPublicTuple(t *testing.T) {
	logger.Disable()
	dir := t.TempDir()
	matrixPath := filepath.Join(dir, "matrix.tsv")
	if err := os.WriteFile(matrixPath, []byte(tinyMatrix(t)), 0644); err != nil {
		t.Fatal(err)
	}
	artifacts := filepath.Join(dir, "setup")
	setupResult, _, err := run([]string{"setup", "--matrix", matrixPath, "--out", artifacts})
	if err != nil {
		t.Fatal(err)
	}
	if setupResult.Metadata.Nonzeros != 2 || setupResult.Metadata.Rows != 6 || setupResult.Metadata.Columns != 4 {
		t.Fatal("matrix coordinate aggregation is incorrect")
	}
	evaluation, _, err := run([]string{"evaluate", "--matrix", matrixPath, "--r", "2", "--s", "3"})
	if err != nil || evaluation.V != "868" {
		t.Fatalf("evaluation: %+v %v", evaluation, err)
	}
	proofPath := filepath.Join(dir, "proof.bin")
	proveArgs := []string{"prove", "--artifacts", artifacts, "--proof", proofPath, "--r", "2", "--s", "3", "--v", "868"}
	p, _, err := run(proveArgs)
	if err != nil || !p.Verified || p.ProofBytes == 0 {
		t.Fatalf("prove: %+v %v", p, err)
	}
	vk := filepath.Join(artifacts, "verifying.key")
	verifyArgs := []string{"verify", "--vk", vk, "--proof", proofPath, "--r", "2", "--s", "3", "--v", "868"}
	v, _, err := run(verifyArgs)
	if err != nil || !v.Verified {
		t.Fatalf("verify: %+v %v", v, err)
	}
	for name, change := range map[string]struct {
		index int
		value string
	}{
		"wrong_r": {6, "3"}, "wrong_s": {8, "4"}, "wrong_v": {10, "869"},
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string(nil), verifyArgs...)
			args[change.index] = change.value
			if _, _, err := run(args); err == nil {
				t.Fatal("accepted altered public tuple")
			}
		})
	}
	badProve := append([]string(nil), proveArgs...)
	badProve[10] = "869"
	if _, _, err := run(badProve); err == nil {
		t.Fatal("prover silently replaced supplied v")
	}
	otherArtifacts := filepath.Join(dir, "other-setup")
	if _, _, err := run([]string{"setup", "--matrix", matrixPath, "--out", otherArtifacts}); err != nil {
		t.Fatal(err)
	}
	wrongKey := append([]string(nil), verifyArgs...)
	wrongKey[2] = filepath.Join(otherArtifacts, "verifying.key")
	if _, _, err := run(wrongKey); err == nil {
		t.Fatal("accepted wrong verification key")
	}
	validBytes, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	badCount := append([]byte(nil), validBytes...)
	for i := 128; i < 132; i++ {
		badCount[i] = 255
	}
	for name, badBytes := range map[string][]byte{
		"trailing":         append(append([]byte(nil), validBytes...), 0),
		"truncated":        validBytes[:len(validBytes)-1],
		"empty":            {},
		"commitment_count": badCount,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(proofPath, badBytes, 0644); err != nil {
				t.Fatal(err)
			}
			if _, _, err := run(verifyArgs); err == nil {
				t.Fatal("accepted malformed proof")
			}
		})
	}
	if _, _, err := run([]string{"setup", "--matrix", matrixPath, "--out", artifacts}); err == nil {
		t.Fatal("overwrote existing setup")
	}
}

func TestMatrixImportRejectsIncompleteAndMalformed(t *testing.T) {
	raw := tinyMatrix(t)
	for name, text := range map[string]string{
		"incomplete":   raw[:strings.LastIndex(raw, "# complete")],
		"row_zero":     strings.Replace(raw, "3\t2\t5", "0\t2\t5", 1),
		"outside_rows": strings.Replace(raw, "3\t2\t5", "6\t2\t5", 1),
		"negative":     strings.Replace(raw, "3\t2\t5", "3\t2\t-1", 1),
		"noncanonical": strings.Replace(raw, "3\t2\t5", "3\t2\t"+fr.Modulus().String(), 1),
		"extra":        raw + "1\t0\t2\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := readStage0Matrix(strings.NewReader(text)); err == nil {
				t.Fatal("accepted malformed matrix")
			}
		})
	}
}
