package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRecursiveCommandsAndVKOnlyVerification(t *testing.T) {
	r, p := recursiveTestFixture(t)
	dir := t.TempDir()
	relation := filepath.Join(dir, "relation.json")
	native := filepath.Join(dir, "native.json")
	if err := writeJSON(relation, r); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(native, p); err != nil {
		t.Fatal(err)
	}
	artifacts := filepath.Join(dir, "setup")
	out := filepath.Join(dir, "proofs")
	var result bytes.Buffer
	if err := recursiveCommand([]string{"recursive-setup", "--relation", relation, "--out", artifacts}, &result); err != nil {
		t.Fatal(err)
	}
	if err := recursiveCommand([]string{"recursive-setup", "--relation", relation, "--out", artifacts}, &result); err == nil {
		t.Fatal("existing setup overwritten")
	}
	if err := recursiveCommand([]string{"recursive-bench", "--artifacts", artifacts, "--ligetron-proof", native, "--out", out, "--runs", "1"}, &result); err != nil {
		t.Fatal(err)
	}
	verify := filepath.Join(dir, "verify")
	if err := os.Mkdir(verify, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"metadata.json", "verifying.key"} {
		data, err := os.ReadFile(filepath.Join(artifacts, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(verify, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	proofPath := filepath.Join(out, "recursive-1.proof")
	tuplePath := filepath.Join(out, "public-tuple.json")
	if err := recursiveCommand([]string{"recursive-verify", "--artifacts", verify, "--proof", proofPath, "--tuple", tuplePath}, &result); err != nil {
		t.Fatal(err)
	}
	var tuple ColumnTuple
	if err := readStrictJSON(tuplePath, &tuple); err != nil {
		t.Fatal(err)
	}
	tuple.F = "123"
	if err := writeJSON(tuplePath, &tuple); err != nil {
		t.Fatal(err)
	}
	if err := recursiveCommand([]string{"recursive-verify", "--artifacts", verify, "--proof", proofPath, "--tuple", tuplePath}, &result); err == nil {
		t.Fatal("changed tuple accepted")
	}
	proofBytes, err := os.ReadFile(proofPath)
	if err != nil {
		t.Fatal(err)
	}
	proofBytes = append(proofBytes, 0)
	if err = os.WriteFile(proofPath, proofBytes, 0644); err != nil {
		t.Fatal(err)
	}
	if err := recursiveCommand([]string{"recursive-verify", "--artifacts", verify, "--proof", proofPath, "--tuple", tuplePath}, &result); err == nil {
		t.Fatal("trailing proof data accepted")
	}
}

func TestRecursiveRejectsCopiedRelationIdentity(t *testing.T) {
	relation, _ := recursiveTestFixture(t)
	relation.Statement = `{"substituted":true}`
	if err := relation.Validate(); err == nil {
		t.Fatal("changed public statement retained copied relation identity")
	}
}
