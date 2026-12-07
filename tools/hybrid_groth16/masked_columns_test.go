package main

import (
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func TestMaskedRecursiveProofAndBinding(t *testing.T) {
	r, p := recursiveTestFixtureForID(t, strings.Repeat("7", 64), true)
	build := func() *RecursiveCircuit {
		a, _, _, err := BuildRecursiveWitness(r, p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := build()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewRecursiveCircuit(r))
	if err != nil {
		t.Fatal(err)
	}
	w, err := frontend.NewWitness(a, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err = ccs.IsSolved(w); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*RecursiveCircuit){
		"code mask":      func(a *RecursiveCircuit) { a.MaskColumns[0] = 123 },
		"linear mask":    func(a *RecursiveCircuit) { a.MaskColumns[r.Samples] = 123 },
		"quadratic mask": func(a *RecursiveCircuit) { a.MaskColumns[2*r.Samples] = 123 },
		"witness":        func(a *RecursiveCircuit) { a.WitnessColumns[0] = 123 },
		"response":       func(a *RecursiveCircuit) { a.Response[0][0] = 123 },
		"public binding": func(a *RecursiveCircuit) { a.PublicInputs[0] = 123 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := build()
			mutate(bad)
			bw, e := frontend.NewWitness(bad, ecc.BN254.ScalarField())
			if e != nil {
				t.Fatal(e)
			}
			if ccs.IsSolved(bw) == nil {
				t.Fatal("tampered masked proof accepted")
			}
		})
	}
	for _, mode := range []string{"native", "GKR"} {
		t.Run(mode, func(t *testing.T) {
			c := ccs
			if mode == "GKR" {
				var e error
				c, e = compileGKRRelation(r)
				if e != nil {
					t.Fatal(e)
				}
			}
			pk, vk, e := groth16.Setup(c)
			if e != nil {
				t.Fatal(e)
			}
			proof, e := groth16.Prove(c, pk, w)
			if e != nil {
				t.Fatal(e)
			}
			pub, e := w.Public()
			if e != nil {
				t.Fatal(e)
			}
			if e = groth16.Verify(proof, vk, pub); e != nil {
				t.Fatal(e)
			}
		})
	}
	// The relation digest and parser bind the privacy protocol, not a caller flag.
	bad := *r
	bad.CosetShift = "1"
	if bad.Validate() == nil {
		t.Fatal("systematic domain accepted")
	}
	bad = *r
	bad.Schema = "ligetron.hybrid.columns.relation.v3"
	if bad.Validate() == nil {
		t.Fatal("legacy schema accepted mask fields")
	}
	for _, row := range []int{0, 1, 2} {
		saved := p.Stage1.MaskRows[row][0]
		p.Stage1.MaskRows[row][0] ^= 1
		if _, _, _, e := BuildRecursiveWitness(r, p); e == nil {
			t.Fatal("tampered native mask opening accepted")
		}
		p.Stage1.MaskRows[row][0] = saved
	}
	rows := p.Stage1.MaskRows
	p.Stage1.MaskRows = nil
	if _, _, _, e := BuildRecursiveWitness(r, p); e == nil {
		t.Fatal("missing masks accepted")
	}
	p.Stage1.MaskRows = rows
}

// Independently evaluate the padding Lagrange basis: every pair of distinct
// disclosed columns must have full rank in the two random padding variables.
// This fails for the former systematic domain, where logical cells are exposed.
func TestMaskedCosetPaddingEntropy(t *testing.T) {
	k, n := 8, 32
	msg := make([]fr.Element, k)
	msg[0] = columnScalar(1)
	omega := columnRoot(k, true)
	for i := 1; i < k; i++ {
		msg[i].Mul(&msg[i-1], &omega)
	}
	basis := func(x fr.Element, j int) fr.Element {
		num, den := columnScalar(1), columnScalar(1)
		for i := range msg {
			if i == j {
				continue
			}
			var a, b fr.Element
			a.Sub(&x, &msg[i])
			b.Sub(&msg[j], &msg[i])
			num.Mul(&num, &a)
			den.Mul(&den, &b)
		}
		return *new(fr.Element).Div(&num, &den)
	}
	x := columnScalar(5)
	step := columnRoot(n, false)
	rows := make([][2]fr.Element, n)
	for i := range rows {
		rows[i] = [2]fr.Element{basis(x, k-2), basis(x, k-1)}
		if rows[i][0].IsZero() || rows[i][1].IsZero() {
			t.Fatal("coset point exposes a logical cell")
		}
		x.Mul(&x, &step)
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			var a, b fr.Element
			a.Mul(&rows[i][0], &rows[j][1])
			b.Mul(&rows[i][1], &rows[j][0])
			if a.Equal(&b) {
				t.Fatal("padding evaluation rank loss")
			}
		}
	}
}

func TestStellarShieldRejectsUnmaskedComposition(t *testing.T) {
	r := &RecursiveRelation{Packing: 4096, Codeword: 16384, Samples: 72, PublicInputCount: 10, Schema: "ligetron.hybrid.columns.relation.v3"}
	if _, e := stellarPairSchema(r); e == nil {
		t.Fatal("Shield accepted an unmasked relation")
	}
	r.Schema = "ligetron.hybrid.columns.relation.v4"
	r.Masking = "coset3-v1"
	r.CosetShift = "5"
	if s, e := stellarPairSchema(r); e != nil || s != stellarShieldPairSchema {
		t.Fatal("masked Shield schema rejected", e)
	}
}

func TestMaskedColumnsRejectConstantConstraintExponent(t *testing.T) {
	a, err := GenerateMatrix(4, 7, 2, 23)
	if err != nil {
		t.Fatal(err)
	}
	p := ColumnParameters{Packing: 8, Samples: 2, CosetShift: "5"}
	a.Entries[0].Row = 0
	a.Entries[0].Value.SetOne()
	if p.Validate(a) == nil {
		t.Fatal("accepted an unmasked constant constraint residual")
	}
	a.Rows++
	for i := range a.Entries {
		a.Entries[i].Row++
	}
	if err = p.Validate(a); err != nil {
		t.Fatal(err)
	}
}
