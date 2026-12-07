package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// The test relation has A[1,1]=1 and three all-zero witness rows. Its
// coefficient row is nonzero, so both Groth16 proofs must agree on the actual
// encoded coefficient fingerprint; this is not a zero-fingerprint shortcut.
func pairedTestNativeProof(t *testing.T, r *RecursiveRelation) (*RecursiveProofJSON, *ColumnTuple) {
	t.Helper()
	tree := make([]fr.Element, 2*r.Codeword-1)
	for i := r.Codeword - 1; i < len(tree); i++ {
		tree[i] = Poseidon1HashNative(PoseidonDomainColumn, make([]fr.Element, 3))
	}
	for i := r.Codeword - 2; i >= 0; i-- {
		tree[i] = Poseidon1CompressNative(tree[2*i+1], tree[2*i+2], PoseidonDomainNode)
	}
	var zero fr.Element
	var response [3][]fr.Element
	for i := range response {
		response[i] = make([]fr.Element, r.Codeword)
	}
	b := make([]fr.Element, 3*r.Samples)
	tuple, _, err := recursiveTranscriptNative(r, tree[0], zero, response, b)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := parseScalar(tuple.R)
	if err != nil {
		t.Fatal(err)
	}
	message := make([]fr.Element, r.Packing)
	message[0].SetBigInt(challenge)
	newColumnFFTPlan(r.Packing, columnRoot(r.Packing, true), true).apply(message)
	encoded := make([]fr.Element, r.Codeword)
	copy(encoded, message)
	newColumnFFTPlan(r.Codeword, columnRoot(r.Codeword, false), false).apply(encoded)
	for i, index := range tuple.Indices {
		b[i] = encoded[index]
	}
	tuple, _, err = recursiveTranscriptNative(r, tree[0], zero, response, b)
	if err != nil {
		t.Fatal(err)
	}
	p := &RecursiveProofJSON{Schema: "ligetron.hybrid.columns.proof.v2", RelationID: r.ID, InstanceSum: recursiveTestLimbs(zero), Indices: tuple.Indices}
	claimed, err := parseScalar(tuple.F)
	if err != nil {
		t.Fatal(err)
	}
	var f fr.Element
	f.SetBigInt(claimed)
	p.V = recursiveTestLimbs(f)
	p.Stage1.Root = recursiveTestHex(tree[0])
	p.Stage1.Opening.TreeSize = len(tree)
	p.Stage1.Opening.Indices = tuple.Indices
	for _, pos := range recursiveExpectedSiblingPositions(tuple.Indices, r.Codeword) {
		position, _ := json.Marshal(pos)
		digest, _ := json.Marshal(recursiveTestHex(tree[pos]))
		p.Stage1.Opening.Nodes = append(p.Stage1.Opening.Nodes, []json.RawMessage{position, digest})
	}
	first := recursiveRowJSON{Tag: 3}
	second := recursiveRowJSON{Tag: 5}
	for _, value := range b {
		first.Limbs = append(first.Limbs, recursiveTestLimbs(zero)...)
		second.Limbs = append(second.Limbs, recursiveTestLimbs(value)...)
	}
	p.Stage1.Rows = []recursiveRowJSON{first}
	p.CoefficientRows = []recursiveRowJSON{second}
	p.Code1 = make([]uint32, 8*r.Codeword)
	p.Linear = make([]uint32, 8*r.Codeword)
	p.Quadratic = make([]uint32, 8*r.Codeword)
	return p, &tuple
}

func TestPairedVerifierBindsKeysMatrixAndSharedTuple(t *testing.T) {
	dir := t.TempDir()
	matrix := filepath.Join(dir, "matrix.tsv")
	columns := filepath.Join(dir, "columns")
	raw := fmt.Sprintf("# ligetron-stage0-matrix-v1\n# modulus\t%s\n# columns\trow_exponent\twitness_column\tcoefficient\n1\t1\t1\n# complete\t1\t19\t1\n", fr.Modulus())
	if err := os.WriteFile(matrix, []byte(raw), 0644); err != nil {
		t.Fatal(err)
	}
	var setup ColumnResult
	if err := columnSetup(matrix, columns, ColumnParameters{Packing: 8, Samples: 2}, &setup); err != nil {
		t.Fatal(err)
	}
	cm := setup.Metadata
	relation := &RecursiveRelation{Schema: "ligetron.hybrid.columns.relation.v2", Packing: 8, Codeword: 32, Samples: 2, Security: 1, RelationRows: 1, Columns: 19, Layout: []int{3}, Statement: "{}", ProgramHash: strings.Repeat("0", 64), Hash: "poseidon1", MatrixDigest: cm.MatrixDigest, VKDigest: cm.VKDigest}
	var err error
	relation.ID, err = relation.expectedID()
	if err != nil {
		t.Fatal(err)
	}
	native, tuple := pairedTestNativeProof(t, relation)
	companion, err := loadColumnResident(columns, matrix)
	if err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(dir, "companion.proof")
	if _, _, err = columnProveResident(companion, *tuple, cp); err != nil {
		t.Fatal(err)
	}
	relationPath := filepath.Join(dir, "relation.json")
	if err = writeJSON(relationPath, relation); err != nil {
		t.Fatal(err)
	}
	recursive := filepath.Join(dir, "recursive")
	var setupRecursive RecursiveResult
	if err = recursiveSetup(relationPath, recursive, &setupRecursive); err != nil {
		t.Fatal(err)
	}
	resident, err := loadRecursiveResident(recursive)
	if err != nil {
		t.Fatal(err)
	}
	rp := filepath.Join(dir, "recursive.proof")
	if _, actual, _, err := recursiveProveResident(resident, native, rp, tuple); err != nil || !recursiveTupleEqual(actual, tuple) {
		t.Fatalf("recursive proof tuple mismatch: %v", err)
	}
	verified, err := verifyProofPair(columns, recursive, cp, rp, tuple)
	if err != nil || !verified.Verified {
		t.Fatalf("valid pair failed: %v", err)
	}
	if verified.RelationID != relation.ID {
		t.Fatal("wrong relation returned")
	}

	// Independently valid companion proof on another tuple cannot be paired with
	// this recursive proof. This exercises the second verifier, not only the
	// companion's rejection of a changed claim.
	other := *tuple
	other.Indices = append([]uint32(nil), tuple.Indices...)
	s, err := parseScalar(other.S)
	if err != nil {
		t.Fatal(err)
	}
	s.Add(s, big.NewInt(1))
	s.Mod(s, fr.Modulus())
	if s.Sign() == 0 {
		s.SetInt64(1)
	}
	other.S = s.String()
	rInt, err := parseScalar(other.R)
	if err != nil {
		t.Fatal(err)
	}
	var rf, sf fr.Element
	rf.SetBigInt(rInt)
	sf.SetBigInt(s)
	_, nativeColumn, err := BuildColumnWitness(companion.a, companion.m.parameters(), rf, sf, other.Indices)
	if err != nil {
		t.Fatal(err)
	}
	other.F = nativeColumn.Fingerprint.String()
	otherProof := filepath.Join(dir, "other-companion.proof")
	if _, _, err = columnProveResident(companion, other, otherProof); err != nil {
		t.Fatal(err)
	}
	var individual ColumnResult
	if err = columnVerify(filepath.Join(columns, "metadata.json"), filepath.Join(columns, "verifying.key"), otherProof, other, &individual); err != nil || !individual.Verified {
		t.Fatalf("alternative companion proof should verify: %v", err)
	}
	if _, err = verifyProofPair(columns, recursive, otherProof, rp, &other); err == nil || !strings.Contains(err.Error(), "recursive verifier rejected") {
		t.Fatalf("different valid tuples were paired: %v", err)
	}

	for _, name := range []string{"r", "s", "f", "index"} {
		t.Run("changed "+name, func(t *testing.T) {
			bad := *tuple
			bad.Indices = append([]uint32(nil), tuple.Indices...)
			increment := func(value string) string {
				n, _ := parseScalar(value)
				n.Add(n, big.NewInt(1)).Mod(n, fr.Modulus())
				if n.Sign() == 0 {
					n.SetInt64(1)
				}
				return n.String()
			}
			switch name {
			case "r":
				bad.R = increment(bad.R)
			case "s":
				bad.S = increment(bad.S)
			case "f":
				bad.F = increment(bad.F)
			case "index":
				bad.Indices[0] = (bad.Indices[0] + 1) % 32
			}
			if _, err := verifyProofPair(columns, recursive, cp, rp, &bad); err == nil {
				t.Fatal("changed tuple accepted")
			}
		})
	}
	if _, err = verifyProofPair(columns, recursive, cp, rp, nil); err == nil {
		t.Fatal("nil public tuple accepted")
	}

	// A matrix metadata substitution is rejected even when the companion VK is
	// unchanged. A separately generated VK for the same matrix is rejected too.
	originalMetadata, err := os.ReadFile(filepath.Join(columns, "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	substituted := *cm
	substituted.MatrixDigest = strings.Repeat("0", 64)
	if err = writeJSON(filepath.Join(columns, "metadata.json"), &substituted); err != nil {
		t.Fatal(err)
	}
	if _, err = verifyProofPair(columns, recursive, cp, rp, tuple); err == nil || !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("wrong matrix binding accepted: %v", err)
	}
	if err = os.WriteFile(filepath.Join(columns, "metadata.json"), originalMetadata, 0644); err != nil {
		t.Fatal(err)
	}
	otherColumns := filepath.Join(dir, "other-columns")
	var otherSetup ColumnResult
	if err = columnSetup(matrix, otherColumns, ColumnParameters{Packing: 8, Samples: 2}, &otherSetup); err != nil {
		t.Fatal(err)
	}
	if _, err = verifyProofPair(otherColumns, recursive, cp, rp, tuple); err == nil || !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("wrong key binding accepted: %v", err)
	}

	// Verify in a deployment containing only both trusted metadata/VK pairs,
	// both 164-byte proofs, and their exact common public tuple.
	for _, path := range []string{matrix, relationPath, filepath.Join(columns, "proving.key"), filepath.Join(columns, "circuit.r1cs"), filepath.Join(recursive, "proving.key"), filepath.Join(recursive, "circuit.r1cs")} {
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for _, keyDir := range []string{columns, recursive} {
		entries, err := os.ReadDir(keyDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("verification-only directory has %d files", len(entries))
		}
	}
	verified, err = verifyProofPair(columns, recursive, cp, rp, tuple)
	if err != nil || !verified.Verified {
		t.Fatalf("pair verification required prover artifacts: %v", err)
	}
}
