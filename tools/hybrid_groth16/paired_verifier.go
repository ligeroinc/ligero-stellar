package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"
)

type PairedVerification struct {
	Verified               bool         `json:"verified"`
	Scope                  string       `json:"scope"`
	PublicTuple            *ColumnTuple `json:"public_tuple"`
	RelationID             string       `json:"relation_id"`
	CompanionVerifySeconds float64      `json:"companion_verify_seconds"`
	RecursiveVerifySeconds float64      `json:"recursive_verify_seconds"`
	LoadSeconds            float64      `json:"load_seconds"`
	TotalSeconds           float64      `json:"total_seconds"`
}

// Both metadata/key pairs are externally trusted. In addition to checking both
// proofs on the same core tuple, with application inputs bound by recursion,
// ensure the recursive relation was compiled
// for this particular companion key, matrix and packing.
func verifyProofPair(columns, recursive, columnProof, recursiveProof string, tuple *ColumnTuple) (*PairedVerification, error) {
	start := time.Now()
	cm, err := readColumnMetadata(filepath.Join(columns, "metadata.json"))
	if err != nil {
		return nil, err
	}
	rm, err := readRecursiveMetadata(filepath.Join(recursive, "metadata.json"))
	if err != nil {
		return nil, err
	}
	r := rm.Relation
	if r.CosetShift != cm.CosetShift || r.VKDigest != cm.VKDigest || r.MatrixDigest != cm.MatrixDigest || r.Packing != cm.Packing || r.Samples != cm.Samples || r.Codeword != cm.CodewordLength || r.RelationRows != cm.RelationRows || r.Columns != cm.Columns {
		return nil, fmt.Errorf("recursive relation is not bound to the selected companion setup")
	}
	if tuple == nil {
		return nil, fmt.Errorf("paired verification requires an exact public tuple")
	}
	var cr ColumnResult
	if err = columnVerify(filepath.Join(columns, "metadata.json"), filepath.Join(columns, "verifying.key"), columnProof, *tuple, &cr); err != nil {
		return nil, fmt.Errorf("companion rejected: %w", err)
	}
	var rr RecursiveResult
	if err = recursiveVerify(recursive, recursiveProof, tuple, &rr); err != nil {
		return nil, fmt.Errorf("recursive verifier rejected: %w", err)
	}
	return &PairedVerification{Verified: cr.Verified && rr.Verified, Scope: "two Groth16 proofs; no native Ligetron proof or matrix needed for verification", PublicTuple: tuple, RelationID: r.ID,
		CompanionVerifySeconds: cr.Runs[0].IndependentVerifySeconds, RecursiveVerifySeconds: rr.Runs[0].IndependentVerifySeconds,
		LoadSeconds: cr.LoadSeconds + rr.ArtifactLoadSeconds, TotalSeconds: time.Since(start).Seconds()}, nil
}

func pairCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("pair-verify", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	c := f.String("companion-artifacts", "", "trusted companion metadata/key directory")
	r := f.String("recursive-artifacts", "", "trusted recursive metadata/key directory")
	cp := f.String("companion-proof", "", "companion Groth16 proof")
	rp := f.String("recursive-proof", "", "recursive Groth16 proof")
	t := f.String("tuple", "", "shared public tuple JSON")
	report := f.String("report", "", "optional JSON report")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *c == "" || *r == "" || *cp == "" || *rp == "" || *t == "" {
		return fmt.Errorf("pair-verify requires companion/recursive artifacts, both proofs and --tuple")
	}
	var tuple ColumnTuple
	if err := readStrictJSON(*t, &tuple); err != nil {
		return err
	}
	res, err := verifyProofPair(*c, *r, *cp, *rp, &tuple)
	if err != nil {
		return err
	}
	if *report != "" {
		if err = writeJSON(*report, res); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(res)
}
