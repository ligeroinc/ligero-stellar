package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// A[1,1]=1 binds the first witness lane to public X. The witness rows are
// (encode(X,0,...),0,0), so all multiplication equations hold and the linear
// check is cancelled by Instance=-r*X. This exercises the dynamic RHS and its
// fingerprint correction with a genuinely nonzero coefficient codeword.
func reusableNativeProof(t *testing.T, r *RecursiveRelation, x uint64) (*RecursiveProofJSON, *ColumnTuple) {
	return reusableNativeProofField(t, r, columnScalar(x))
}

func reusableNativeProofField(t *testing.T, r *RecursiveRelation, x fr.Element) (*RecursiveProofJSON, *ColumnTuple) {
	t.Helper()
	public := []fr.Element{x}
	encode := func(value fr.Element) []fr.Element {
		message := make([]fr.Element, r.Packing)
		message[0] = value
		newColumnFFTPlan(r.Packing, columnRoot(r.Packing, true), true).apply(message)
		encoded := make([]fr.Element, r.Codeword)
		copy(encoded, message)
		newColumnFFTPlan(r.Codeword, columnRoot(r.Codeword, false), false).apply(encoded)
		return encoded
	}
	w := encode(public[0])
	tree := make([]fr.Element, 2*r.Codeword-1)
	for i, value := range w {
		tree[r.Codeword-1+i] = Poseidon1HashNative(PoseidonDomainColumn, []fr.Element{value, {}, {}})
	}
	for i := r.Codeword - 2; i >= 0; i-- {
		tree[i] = Poseidon1CompressNative(tree[2*i+1], tree[2*i+2], PoseidonDomainNode)
	}
	var response [3][]fr.Element
	for i := range response {
		response[i] = make([]fr.Element, r.Codeword)
	}
	b := make([]fr.Element, 3*r.Samples)
	_, challenges, err := recursiveTranscriptNative(r, tree[0], fr.Element{}, response, b, public...)
	if err != nil {
		t.Fatal(err)
	}
	encodedB := encode(challenges[0])
	for i := range w {
		response[0][i].Mul(&w[i], &challenges[1])
		response[1][i].Mul(&w[i], &encodedB[i])
	}
	var instance fr.Element
	instance.Mul(&challenges[0], &public[0]).Neg(&instance)
	tuple, _, err := recursiveTranscriptNative(r, tree[0], instance, response, b, public...)
	if err != nil {
		t.Fatal(err)
	}
	for i, index := range tuple.Indices {
		b[i] = encodedB[index]
	}
	tuple, _, err = recursiveTranscriptNative(r, tree[0], instance, response, b, public...)
	if err != nil {
		t.Fatal(err)
	}
	p := &RecursiveProofJSON{Schema: "ligetron.hybrid.columns.proof.v3", RelationID: r.ID,
		InstanceSum: recursiveTestLimbs(instance), Indices: tuple.Indices,
		PublicInputs: [][]uint32{recursiveTestLimbs(public[0])}}
	var f fr.Element
	f.SetString(tuple.F)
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
	for row := 0; row < 3; row++ {
		for i, index := range tuple.Indices {
			value := fr.Element{}
			if row == 0 {
				value = w[index]
			}
			first.Limbs = append(first.Limbs, recursiveTestLimbs(value)...)
			second.Limbs = append(second.Limbs, recursiveTestLimbs(b[row*r.Samples+i])...)
		}
	}
	p.Stage1.Rows = []recursiveRowJSON{first}
	p.CoefficientRows = []recursiveRowJSON{second}
	for i, dst := range []*[]uint32{&p.Code1, &p.Linear, &p.Quadratic} {
		for _, value := range response[i] {
			*dst = append(*dst, recursiveTestLimbs(value)...)
		}
	}
	return p, &tuple
}

func TestRecursivePublicTupleCanonicalAtFrMinusOne(t *testing.T) {
	r := smallGKRTestRelation(t)
	r.Schema = "ligetron.hybrid.columns.relation.v3"
	r.PublicInputCount = 1
	r.Statement = "{\"public_input_count\":1}"
	var err error
	r.ID, err = r.expectedID()
	if err != nil {
		t.Fatal(err)
	}
	var top fr.Element
	top.SetInt64(-1)
	proof, external := reusableNativeProofField(t, r, top)
	// The native client and JSON scalar parser use [0, Fr), never signed forms.
	want := columnInteger(top).String()
	external.PublicInputs = []string{want}
	_, got, _, err := BuildRecursiveWitness(r, proof)
	if err != nil {
		t.Fatal(err)
	}
	if !recursiveTupleEqual(external, got) {
		t.Fatalf("canonical Fr-1 differs between recursive and external tuples: %v", got.PublicInputs)
	}
	if len(got.PublicInputs) != 1 || got.PublicInputs[0] != want {
		t.Fatal("Fr-1 public input was not canonically serialized")
	}
	for _, scalar := range append([]string{got.R, got.S, got.F}, got.PublicInputs...) {
		if _, err = parseScalar(scalar); err != nil {
			t.Fatalf("output tuple contains noncanonical field scalar %q: %v", scalar, err)
		}
	}
	if _, err = recursivePublic(r, *got); err != nil {
		t.Fatal("canonical tuple cannot build recursive public witness", err)
	}
}

func TestReusableGKRPairUsesSameKeysAndBindsPublicInputs(t *testing.T) {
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
	r := &RecursiveRelation{Schema: "ligetron.hybrid.columns.relation.v3", PublicInputCount: 1,
		Packing: 8, Codeword: 32, Samples: 2, Security: 1, RelationRows: 1, Columns: 19, Layout: []int{3},
		Statement: "{\"public_input_count\":1}", ProgramHash: strings.Repeat("0", 64), Hash: "poseidon1", MatrixDigest: cm.MatrixDigest, VKDigest: cm.VKDigest}
	var err error
	r.ID, err = r.expectedID()
	if err != nil {
		t.Fatal(err)
	}
	relationPath := filepath.Join(dir, "relation.json")
	if err = writeJSON(relationPath, r); err != nil {
		t.Fatal(err)
	}
	gkr := filepath.Join(dir, "gkr")
	t.Setenv("AWS_GKR_RELATION", relationPath)
	result, err := gkrSetup(relationPath, gkr, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.PublicInputs != 6 || cm.PublicInputs != 5 {
		t.Fatal("wrong distinct companion and recursive public arities")
	}
	// New setups carry their trusted relation and need no benchmark environment.
	t.Setenv("AWS_GKR_RELATION", "")
	companion, err := loadColumnResident(columns, matrix)
	if err != nil {
		t.Fatal(err)
	}
	recursive, err := loadRecursiveResident(gkr)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := loadPairedResidentVerifier(columns, gkr)
	if err != nil {
		t.Fatal(err)
	}
	var firstCompanion, firstRecursive []byte
	for index, x := range []uint64{3, 19} {
		native, tuple := reusableNativeProof(t, r, x)
		_, cp, err := columnProveResident(companion, *tuple, "")
		if err != nil {
			t.Fatal(err)
		}
		_, got, rp, err := recursiveProveResident(recursive, native, "", tuple)
		if err != nil || !recursiveTupleEqual(got, tuple) {
			t.Fatalf("reused keys rejected X=%d: %v", x, err)
		}
		var cb, rb bytes.Buffer
		if _, err = cp.WriteTo(&cb); err != nil {
			t.Fatal(err)
		}
		if _, err = rp.WriteTo(&rb); err != nil {
			t.Fatal(err)
		}
		if _, err = verifier.Verify(cb.Bytes(), rb.Bytes(), tuple); err != nil {
			t.Fatalf("independent pair verification failed: %v", err)
		}
		bad := *tuple
		bad.PublicInputs = []string{fmt.Sprint(x + 1)}
		if _, err = verifier.Verify(cb.Bytes(), rb.Bytes(), &bad); err == nil {
			t.Fatal("pair accepted changed application input")
		}
		companionProof, recursiveProof := filepath.Join(dir, "companion.proof"), filepath.Join(dir, "recursive.proof")
		if err = os.WriteFile(companionProof, cb.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(recursiveProof, rb.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err = verifyProofPair(columns, gkr, companionProof, recursiveProof, tuple); err != nil {
			t.Fatalf("saved pair verification failed: %v", err)
		}
		if _, err = verifyProofPair(columns, gkr, companionProof, recursiveProof, &bad); err == nil {
			t.Fatal("saved pair accepted changed application input")
		}
		if _, _, _, err = recursiveProveResident(recursive, native, "", &bad); err == nil {
			t.Fatal("recursive prover accepted mismatched caller input")
		}
		for _, values := range [][]string{nil, {}, {"3", "19"}, {"03"}, {fr.Modulus().String()}} {
			bad.PublicInputs = values
			if _, err = recursivePublic(r, bad); err == nil {
				t.Fatalf("accepted malformed public input %v", values)
			}
		}
		mutated, _ := json.Marshal(native)
		var corrupt RecursiveProofJSON
		json.Unmarshal(mutated, &corrupt)
		corrupt.PublicInputs[0][0]++
		if _, _, _, err = BuildRecursiveWitness(r, &corrupt); err == nil {
			t.Fatal("native witness preparation accepted changed public input")
		}
		for _, values := range [][][]uint32{nil, {}, {{3}}, {recursiveTestLimbs(columnScalar(x)), recursiveTestLimbs(columnScalar(x))}, {{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}}} {
			corrupt.PublicInputs = values
			if _, _, _, err = BuildRecursiveWitness(r, &corrupt); err == nil {
				t.Fatalf("native witness accepted invalid public limbs %v", values)
			}
		}
		if index == 0 {
			firstCompanion = append([]byte(nil), cb.Bytes()...)
			firstRecursive = append([]byte(nil), rb.Bytes()...)
		} else {
			if _, err = verifier.Verify(firstCompanion, rb.Bytes(), tuple); err == nil {
				t.Fatal("mixed companion proof accepted")
			}
			if _, err = verifier.Verify(cb.Bytes(), firstRecursive, tuple); err == nil {
				t.Fatal("mixed recursive proof accepted")
			}
		}
	}
	for path, want := range map[string]string{filepath.Join(columns, "proving.key"): cm.PKDigest,
		filepath.Join(columns, "verifying.key"): cm.VKDigest, filepath.Join(gkr, "proving.key"): result.Metadata.PKDigest,
		filepath.Join(gkr, "verifying.key"): result.Metadata.VKDigest} {
		if digest, err := fileDigest(path); err != nil || digest != want {
			t.Fatal("setup key changed during statement reuse")
		}
	}
}

func TestReusableRelationCountAndLegacyIdentity(t *testing.T) {
	legacy := smallGKRTestRelation(t)
	encoded, err := json.Marshal(legacy)
	if err != nil || bytes.Contains(encoded, []byte("public_input_count")) {
		t.Fatal("legacy manifest gained a new field")
	}
	for _, tc := range []struct {
		schema string
		count  int
		valid  bool
	}{
		{"ligetron.hybrid.columns.relation.v2", 0, true},
		{"ligetron.hybrid.columns.relation.v2", 1, false},
		{"ligetron.hybrid.columns.relation.v3", -1, false},
		{"ligetron.hybrid.columns.relation.v3", 0, false},
		{"ligetron.hybrid.columns.relation.v3", 1, true},
		{"ligetron.hybrid.columns.relation.v3", 64, true},
		{"ligetron.hybrid.columns.relation.v3", 65, false},
	} {
		r := *legacy
		r.RelationRows = 64
		r.Schema, r.PublicInputCount = tc.schema, tc.count
		r.ID, err = r.expectedID()
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Validate(); (got == nil) != tc.valid {
			t.Fatalf("schema=%s count=%d valid=%v: %v", tc.schema, tc.count, tc.valid, got)
		}
	}
	r := *legacy
	r.Schema, r.PublicInputCount = "ligetron.hybrid.columns.relation.v3", 2
	r.ID, _ = r.expectedID()
	if r.Validate() == nil {
		t.Fatal("more public bindings than relation rows accepted")
	}
}
