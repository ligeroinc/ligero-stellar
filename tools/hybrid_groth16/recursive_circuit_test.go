package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func recursiveTestLimbs(v fr.Element) []uint32 {
	bytes := v.Bytes()
	words := make([]uint32, 8)
	for i := range words {
		words[i] = binary.BigEndian.Uint32(bytes[28-4*i : 32-4*i])
	}
	return words
}
func recursiveTestHex(v fr.Element) string {
	b := v.Bytes()
	for i := 0; i < 16; i++ {
		b[i], b[31-i] = b[31-i], b[i]
	}
	return hex.EncodeToString(b[:])
}
func recursiveTestFixture(t *testing.T) (*RecursiveRelation, *RecursiveProofJSON) {
	return recursiveTestFixtureForID(t, strings.Repeat("1", 64))
}
func recursiveTestFixtureForID(t *testing.T, id string, masked ...bool) (*RecursiveRelation, *RecursiveProofJSON) {
	t.Helper()
	r := &RecursiveRelation{Schema: "ligetron.hybrid.columns.relation.v2", ID: id, ProgramHash: strings.Repeat("2", 64), MatrixDigest: strings.Repeat("3", 64), VKDigest: strings.Repeat("4", 64), Packing: 8, Codeword: 32, Samples: 2, RelationRows: 8, Columns: 25, Layout: []int{1, 3}, Statement: "{}", Hash: "poseidon1", Security: 1}
	r.Statement = fmt.Sprintf(`{"fixture":"%s"}`, id)
	var public []fr.Element
	if len(masked) > 0 && masked[0] {
		r.Schema = "ligetron.hybrid.columns.relation.v4"
		r.Masking = "coset3-v1"
		r.CosetShift = "5"
		r.PublicInputCount = 1
		public = []fr.Element{columnScalar(0)}
	}
	var digestErr error
	r.ID, digestErr = r.expectedID()
	if digestErr != nil {
		t.Fatal(digestErr)
	}
	polynomials := [][]fr.Element{
		{columnScalar(2), columnScalar(3)},
		{columnScalar(3), columnScalar(2)},
		{columnScalar(5), columnScalar(1)},
		{columnScalar(15), columnScalar(13), columnScalar(2)},
	}
	bPolynomial := []fr.Element{columnScalar(7), columnScalar(2)}
	var maskPolynomials [3][]fr.Element
	if r.Masked() {
		maskPolynomials[0] = []fr.Element{columnScalar(31), columnScalar(17), columnScalar(29)}
		maskPolynomials[1] = make([]fr.Element, 2*r.Packing)
		for i := range maskPolynomials[1] {
			maskPolynomials[1][i] = columnScalar(uint64(i + 19))
		}
		points := make([]fr.Element, r.Packing-r.Samples)
		point := columnScalar(1)
		step := columnRoot(r.Packing, true)
		var sum fr.Element
		for i := range points {
			points[i] = point
			v := columnNativeHorner(maskPolynomials[1], point)
			sum.Add(&sum, &v)
			point.Mul(&point, &step)
		}
		count := columnScalar(uint64(len(points)))
		sum.Div(&sum, &count)
		maskPolynomials[1][0].Sub(&maskPolynomials[1][0], &sum)
		// X^(2k-1-ell) * product(X-message_point) has maximal allowed degree
		// and vanishes at every logical message coordinate.
		maskPolynomials[2] = append(make([]fr.Element, 2*r.Packing-1-len(points)), columnVanishing(points)...)
	}
	rows := make([][]fr.Element, 4)
	for j := range rows {
		rows[j] = make([]fr.Element, r.Codeword)
	}
	encodedB := make([]fr.Element, r.Codeword)
	tree := make([]fr.Element, 2*r.Codeword-1)
	x := r.coset()
	omega := columnRoot(r.Codeword, false)
	for i := 0; i < r.Codeword; i++ {
		column := make([]fr.Element, r.CommittedRows())
		for j := range rows {
			rows[j][i] = columnNativeHorner(polynomials[j], x)
			column[j] = rows[j][i]
		}
		if r.Masked() {
			for j := 0; j < 3; j++ {
				column[4+j] = columnNativeHorner(maskPolynomials[j], x)
			}
		}
		encodedB[i] = columnNativeHorner(bPolynomial, x)
		tree[r.Codeword-1+i] = Poseidon1HashNative(PoseidonDomainColumn, column)
		x.Mul(&x, &omega)
	}
	for i := r.Codeword - 2; i >= 0; i-- {
		tree[i] = Poseidon1CompressNative(tree[2*i+1], tree[2*i+2], PoseidonDomainNode)
	}
	prefix := Poseidon1HashBytesNative(PoseidonDomainRelation, []byte(r.ID))
	if r.Masked() {
		prefix = Poseidon1HashNative(PoseidonDomainPublicInputs, []fr.Element{prefix, columnScalar(1), public[0]})
	}
	state1 := Poseidon1HashNative(PoseidonDomainStage1, []fr.Element{prefix, tree[0]})
	code := Poseidon1HashNative(PoseidonDomainCode, []fr.Element{state1})
	var response [3][]fr.Element
	for j := range response {
		response[j] = make([]fr.Element, r.Codeword)
	}
	for i := 0; i < r.Codeword; i++ {
		weight := code
		for j := range rows {
			var term fr.Element
			term.Mul(&rows[j][i], &weight)
			response[0][i].Add(&response[0][i], &term)
			weight.Mul(&weight, &code)
		}
		response[1][i].Mul(&rows[0][i], &encodedB[i])
		if r.Masked() {
			point := r.coset()
			step := columnRoot(r.Codeword, false)
			step.Exp(step, big.NewInt(int64(i)))
			point.Mul(&point, &step)
			for j := 0; j < 3; j++ {
				v := columnNativeHorner(maskPolynomials[j], point)
				response[j][i].Add(&response[j][i], &v)
			}
		}
	}
	var instance fr.Element
	x.SetOne()
	omega = columnRoot(r.Packing, true)
	for i := 0; i < r.Packing-r.Samples; i++ {
		w := columnNativeHorner(polynomials[0], x)
		b := columnNativeHorner(bPolynomial, x)
		w.Mul(&w, &b)
		instance.Sub(&instance, &w)
		x.Mul(&x, &omega)
	}
	b := make([]fr.Element, r.PhysicalRows()*r.Samples)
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
	p := &RecursiveProofJSON{Schema: "ligetron.hybrid.columns.proof.v2", RelationID: r.ID, InstanceSum: recursiveTestLimbs(instance), Indices: tuple.Indices}
	if r.Masked() {
		p.Schema = "ligetron.hybrid.columns.proof.v4"
		p.PublicInputs = [][]uint32{recursiveTestLimbs(public[0])}
		p.Stage1.MaskRows = make([][]uint32, 3)
		for _, index := range tuple.Indices {
			point := r.coset()
			step := columnRoot(r.Codeword, false)
			step.Exp(step, big.NewInt(int64(index)))
			point.Mul(&point, &step)
			for j := 0; j < 3; j++ {
				p.Stage1.MaskRows[j] = append(p.Stage1.MaskRows[j], recursiveTestLimbs(columnNativeHorner(maskPolynomials[j], point))...)
			}
		}
	}
	f, _ := new(big.Int).SetString(tuple.F, 10)
	var ff fr.Element
	ff.SetBigInt(f)
	p.V = recursiveTestLimbs(ff)
	p.Stage1.Root = recursiveTestHex(tree[0])
	p.Stage1.Opening.TreeSize = len(tree)
	p.Stage1.Opening.Indices = tuple.Indices
	for _, pos := range recursiveExpectedSiblingPositions(tuple.Indices, r.Codeword) {
		a, _ := json.Marshal(pos)
		b, _ := json.Marshal(recursiveTestHex(tree[pos]))
		p.Stage1.Opening.Nodes = append(p.Stage1.Opening.Nodes, []json.RawMessage{a, b})
	}
	row := 0
	for event, kind := range r.Layout {
		first := recursiveRowJSON{Tag: uint32(2 + event)}
		second := recursiveRowJSON{Tag: uint32(4 + event)}
		for j := 0; j < kind; j++ {
			for i, index := range tuple.Indices {
				first.Limbs = append(first.Limbs, recursiveTestLimbs(rows[row+j][index])...)
				second.Limbs = append(second.Limbs, recursiveTestLimbs(b[(row+j)*r.Samples+i])...)
			}
		}
		row += kind
		p.Stage1.Rows = append(p.Stage1.Rows, first)
		p.CoefficientRows = append(p.CoefficientRows, second)
	}
	for _, v := range response[0] {
		p.Code1 = append(p.Code1, recursiveTestLimbs(v)...)
	}
	for _, v := range response[1] {
		p.Linear = append(p.Linear, recursiveTestLimbs(v)...)
	}
	for _, v := range response[2] {
		p.Quadratic = append(p.Quadratic, recursiveTestLimbs(v)...)
	}
	return r, p
}

func TestRecursiveFullVerifier(t *testing.T) {
	r, p := recursiveTestFixture(t)
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewRecursiveCircuit(r))
	if err != nil {
		t.Fatal(err)
	}
	build := func() *RecursiveCircuit {
		a, _, _, err := BuildRecursiveWitness(r, p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	assignment := build()
	w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err = ccs.IsSolved(w); err != nil {
		t.Fatalf("valid recursive proof witness: %v", err)
	}
	t.Logf("full small verifier has %d constraints", ccs.GetNbConstraints())
	mutations := map[string]func(*RecursiveCircuit){
		"public r": func(a *RecursiveCircuit) { a.R = 123 }, "public s": func(a *RecursiveCircuit) { a.S = 123 }, "public fingerprint": func(a *RecursiveCircuit) { a.F = 123 },
		"public index": func(a *RecursiveCircuit) { a.Indices[0] = 31 }, "duplicate index": func(a *RecursiveCircuit) { a.Indices[0] = a.Indices[1] },
		"witness column": func(a *RecursiveCircuit) { a.WitnessColumns[0] = 123 }, "coefficient column": func(a *RecursiveCircuit) { a.CoefficientColumns[0] = 123 },
		"affine": func(a *RecursiveCircuit) { a.Instance = 123 }, "stage1 root": func(a *RecursiveCircuit) { a.Stage1Root = 123 }, "Merkle sibling": func(a *RecursiveCircuit) { a.Siblings[0][0] = 123 },
		"response": func(a *RecursiveCircuit) { a.Response[0][0] = 123 }, "polynomial coefficient": func(a *RecursiveCircuit) { a.Coefficients[0][0] = 123 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			bad := build()
			mutate(bad)
			full, err := frontend.NewWitness(bad, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err = ccs.IsSolved(full); err == nil {
				t.Fatal("tampered witness solved")
			}
		})
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(ccs, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	public, err := w.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err = groth16.Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}
	_, tuple, _, err := BuildRecursiveWitness(r, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = columnNegativeChecks(vk, ColumnParameters{Packing: r.Packing, Samples: r.Samples}, proof, *tuple); err != nil {
		t.Fatal(err)
	}
	// Changing the trusted statement/ID changes all transcript challenges. An
	// assignment generated for that other statement cannot solve this circuit.
	other, otherProof := recursiveTestFixtureForID(t, strings.Repeat("5", 64))
	a, _, _, err := BuildRecursiveWitness(other, otherProof)
	if err != nil {
		t.Fatal(err)
	}
	full, _ := frontend.NewWitness(a, ecc.BN254.ScalarField())
	if ccs.IsSolved(full) == nil {
		t.Fatal("different relation transcript accepted")
	}

}

type recursiveModuloCircuit struct {
	H, Q frontend.Variable
	M    int `gnark:"-"`
}

func (c *recursiveModuloCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(recursiveModulo(api, c.H, c.M), c.Q)
	return nil
}
func TestRecursiveIntegerSamplerModulo(t *testing.T) {
	for _, m := range []int{32, 31, 17, 16384, 16313} {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &recursiveModuloCircuit{M: m})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(int64(m)), new(big.Int).Sub(fr.Modulus(), big.NewInt(1))} {
			rem := new(big.Int).Mod(h, big.NewInt(int64(m)))
			full, err := frontend.NewWitness(&recursiveModuloCircuit{H: h, Q: rem, M: m}, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err = ccs.IsSolved(full); err != nil {
				t.Fatalf("modulo %d at %v: %v", m, h, err)
			}
			wrong := new(big.Int).Add(rem, big.NewInt(1))
			full, _ = frontend.NewWitness(&recursiveModuloCircuit{H: h, Q: wrong, M: m}, ecc.BN254.ScalarField())
			if ccs.IsSolved(full) == nil {
				t.Fatal("wrong remainder accepted")
			}
		}
	}
}
