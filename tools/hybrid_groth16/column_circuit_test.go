package main

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/logger"
)

// This small oracle deliberately uses O(k^2) DFTs, individual matrix-entry
// exponentiation, and direct per-entry fingerprint exponents. It shares neither
// FFT butterflies, folded-row construction nor polynomial division with the
// production witness generator.
func columnNaiveOracle(a *Matrix, p ColumnParameters, r, s fr.Element, indices []uint32) fr.Element {
	b := make([]fr.Element, a.Cols)
	for _, e := range a.Entries {
		var term fr.Element
		term.Exp(r, new(big.Int).SetUint64(uint64(e.Row)))
		term.Mul(&term, &e.Value)
		b[e.Col].Add(&b[e.Col], &term)
	}
	ell := p.Packing - p.Samples
	rows := (a.Cols - 1 + ell - 1) / ell
	messageRoot := columnRoot(p.Packing, true)
	messageRoot.Inverse(&messageRoot)
	nInverse := columnScalar(uint64(p.Packing))
	nInverse.Inverse(&nInverse)
	codewordRoot := columnRoot(4*p.Packing, false)
	result := b[0]
	for row := 0; row < rows; row++ {
		coefficients := make([]fr.Element, p.Packing)
		for degree := range coefficients {
			for lane := 0; lane < ell; lane++ {
				col := 1 + row*ell + lane
				if col >= len(b) {
					break
				}
				var term fr.Element
				term.Exp(messageRoot, big.NewInt(int64(lane*degree)))
				term.Mul(&term, &b[col])
				coefficients[degree].Add(&coefficients[degree], &term)
			}
			coefficients[degree].Mul(&coefficients[degree], &nInverse)
		}
		for ordinal, index := range indices {
			var value fr.Element
			for degree, coefficient := range coefficients {
				var term fr.Element
				term.Exp(codewordRoot, new(big.Int).SetUint64(uint64(index)*uint64(degree)))
				var shiftPower fr.Element
				shiftPower.Exp(p.coset(), big.NewInt(int64(degree)))
				term.Mul(&term, &shiftPower)
				term.Mul(&term, &coefficient)
				value.Add(&value, &term)
			}
			var weight fr.Element
			weight.Exp(s, big.NewInt(int64(p.Samples*row+ordinal+1)))
			value.Mul(&value, &weight)
			result.Add(&result, &value)
		}
	}
	return result
}

func TestColumnFingerprintMatchesIndependentEncodings(t *testing.T) {
	logger.Disable()
	for _, p := range []ColumnParameters{{Packing: 8, Samples: 2}, {Packing: 16, Samples: 3}, {Packing: 32, Samples: 3}, {Packing: 8, Samples: 7}, {Packing: 8, Samples: 2, CosetShift: "5"}, {Packing: 16, Samples: 3, CosetShift: "5"}} {
		t.Run(new(big.Int).SetInt64(int64(p.Packing*100+p.Samples)).String(), func(t *testing.T) {
			a, err := GenerateMatrix(9, 2*(p.Packing-p.Samples)+4, 3, 29)
			if err != nil {
				t.Fatal(err)
			}
			if p.CosetShift != "" {
				a.Rows++
				for i := range a.Entries {
					a.Entries[i].Row++
				}
			}
			indices := make([]uint32, p.Samples)
			for i := range indices {
				indices[i] = uint32((i*7 + 4*p.Packing - 1) % (4 * p.Packing))
			}
			r, s := columnScalar(7), columnScalar(11)
			assignment, native, err := BuildColumnWitness(a, p, r, s, indices)
			if err != nil {
				t.Fatal(err)
			}
			direct, err := EvaluateColumnFingerprintDirect(a, p, r, s, indices)
			if err != nil || !native.Fingerprint.Equal(&direct) {
				t.Fatalf("row encoding fingerprint differs: %v", err)
			}
			naive := columnNaiveOracle(a, p, r, s, indices)
			if !native.Fingerprint.Equal(&naive) {
				t.Fatal("naive DFT fingerprint differs")
			}
			ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewColumnCircuit(a, p))
			if err != nil {
				t.Fatal(err)
			}
			w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err = ccs.IsSolved(w); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestColumnFingerprintRejectsTampering(t *testing.T) {
	logger.Disable()
	p := ColumnParameters{Packing: 16, Samples: 3}
	a, err := GenerateMatrix(9, 31, 3, 73)
	if err != nil {
		t.Fatal(err)
	}
	indices := []uint32{0, 17, 63}
	r, s := columnScalar(3), columnScalar(5)
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewColumnCircuit(a, p))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ColumnCircuit){
		"fingerprint":        func(c *ColumnCircuit) { c.F = new(big.Int).Add(c.F.(*big.Int), big.NewInt(1)) },
		"r":                  func(c *ColumnCircuit) { c.R = 4 },
		"s":                  func(c *ColumnCircuit) { c.S = 6 },
		"r_zero":             func(c *ColumnCircuit) { c.R = 0 },
		"s_zero":             func(c *ColumnCircuit) { c.S = 0 },
		"index":              func(c *ColumnCircuit) { c.Indices[1] = 18 },
		"index_out_of_range": func(c *ColumnCircuit) { c.Indices[0] = 64 },
		"index_negative":     func(c *ColumnCircuit) { c.Indices[0] = -1 },
		"index_order":        func(c *ColumnCircuit) { c.Indices[0], c.Indices[1] = c.Indices[1], c.Indices[0] },
		"quotient":           func(c *ColumnCircuit) { c.Quotient[0] = new(big.Int).Add(c.Quotient[0].(*big.Int), big.NewInt(1)) },
		"quotient_highest": func(c *ColumnCircuit) {
			i := len(c.Quotient) - 1
			c.Quotient[i] = new(big.Int).Add(c.Quotient[i].(*big.Int), big.NewInt(1))
		},
		"remainder": func(c *ColumnCircuit) { c.Remainder[0] = new(big.Int).Add(c.Remainder[0].(*big.Int), big.NewInt(1)) },
	} {
		t.Run(name, func(t *testing.T) {
			assignment, _, err := BuildColumnWitness(a, p, r, s, indices)
			if err != nil {
				t.Fatal(err)
			}
			mutate(assignment)
			w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if ccs.IsSolved(w) == nil {
				t.Fatal("accepted modified column fingerprint witness")
			}
		})
	}
	for _, column := range []uint32{0, 1, 13, 14, 30} {
		other := &Matrix{Rows: a.Rows, Cols: a.Cols, Entries: append([]Entry(nil), a.Entries...)}
		for i := range other.Entries {
			if other.Entries[i].Col == column {
				one := columnScalar(1)
				other.Entries[i].Value.Add(&other.Entries[i].Value, &one)
				break
			}
		}
		assignment, _, err := BuildColumnWitness(other, p, r, s, indices)
		if err != nil {
			t.Fatal(err)
		}
		w, _ := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
		if ccs.IsSolved(w) == nil {
			t.Fatalf("accepted different fixed matrix at column %d (zero denotes affine)", column)
		}
	}
}

func TestColumnFingerprintGroth16BindsPublicTuple(t *testing.T) {
	logger.Disable()
	p := ColumnParameters{Packing: 8, Samples: 2}
	a, _ := GenerateMatrix(6, 15, 2, 91)
	indices := []uint32{3, 31}
	r, s := columnScalar(3), columnScalar(7)
	assignment, native, err := BuildColumnWitness(a, p, r, s, indices)
	if err != nil {
		t.Fatal(err)
	}
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewColumnCircuit(a, p))
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	proof, err := groth16.Prove(ccs, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ColumnPublicWitness(p, columnInteger(r), columnInteger(s), columnInteger(native.Fingerprint), indices)
	if err != nil {
		t.Fatal(err)
	}
	if err = groth16.Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"r", "s", "f", "index"} {
		ri, si, fi := columnInteger(r), columnInteger(s), columnInteger(native.Fingerprint)
		js := append([]uint32(nil), indices...)
		switch field {
		case "r":
			ri.Add(ri, big.NewInt(1))
		case "s":
			si.Add(si, big.NewInt(1))
		case "f":
			fi.Add(fi, big.NewInt(1))
		case "index":
			js[0]++
		}
		changed, err := ColumnPublicWitness(p, ri, si, fi, js)
		if err != nil {
			t.Fatal(err)
		}
		if groth16.Verify(proof, vk, changed) == nil {
			t.Fatalf("proof accepted changed public %s", field)
		}
	}
}

func TestColumnFingerprintActualEncoderDimensions(t *testing.T) {
	logger.Disable()
	p := ColumnParameters{Packing: 4096, Samples: 72}
	a, _ := GenerateMatrix(6, 2*(p.Packing-p.Samples)+7, 2, 107)
	indices := make([]uint32, p.Samples)
	for i := range indices {
		indices[i] = uint32(i * 211)
	}
	r, s := columnScalar(13), columnScalar(17)
	assignment, native, err := BuildColumnWitness(a, p, r, s, indices)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := EvaluateColumnFingerprintDirect(a, p, r, s, indices)
	if err != nil || !native.Fingerprint.Equal(&direct) {
		t.Fatalf("actual-dimension row encoding differs: %v", err)
	}
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewColumnCircuit(a, p))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err = ccs.IsSolved(w); err != nil {
		t.Fatal(err)
	}
	t.Logf("actual encoder dimensions with tiny A: %d constraints", ccs.GetNbConstraints())
}

func TestColumnParametersAndDegenerateMatrix(t *testing.T) {
	a := &Matrix{Rows: 3, Cols: 1, Entries: []Entry{{Row: 2, Col: 0, Value: columnScalar(9)}}}
	p := ColumnParameters{Packing: 8, Samples: 2}
	for _, bad := range []ColumnParameters{{Packing: 0, Samples: 2}, {Packing: 7, Samples: 2}, {Packing: 8, Samples: 0}, {Packing: 8, Samples: 8}, {Packing: 1 << 27, Samples: 2}} {
		if bad.Validate(a) == nil {
			t.Fatal("accepted invalid packing parameters")
		}
	}
	r, s := columnScalar(3), columnScalar(7)
	for _, indices := range [][]uint32{{0}, {0, 32}} {
		if _, _, err := BuildColumnWitness(a, p, r, s, indices); err == nil {
			t.Fatal("accepted invalid index dimensions/range")
		}
	}
	// Repeated indices are legal for the companion identity itself. The outer
	// Ligetron sampler owns the distinctness condition and the public tuple.
	indices := []uint32{5, 5}
	assignment, result, err := BuildColumnWitness(a, p, r, s, indices)
	if err != nil {
		t.Fatal(err)
	}
	want := columnScalar(81)
	if !result.Fingerprint.Equal(&want) {
		t.Fatal("affine-only matrix fingerprint differs")
	}
	direct, err := EvaluateColumnFingerprintDirect(a, p, r, s, indices)
	if err != nil || !direct.Equal(&want) {
		t.Fatal("affine-only direct fingerprint differs")
	}
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewColumnCircuit(a, p))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err = ccs.IsSolved(w); err != nil {
		t.Fatal(err)
	}
	// A repeated evaluation point is also supported for a nonconstant folded
	// polynomial: P has repeated roots but exact monic division still applies.
	a, _ = GenerateMatrix(6, 17, 2, 109)
	r, s = columnScalar(1), columnScalar(1)
	indices = []uint32{0, 0}
	assignment, result, err = BuildColumnWitness(a, p, r, s, indices)
	if err != nil {
		t.Fatal(err)
	}
	naive := columnNaiveOracle(a, p, r, s, indices)
	if !result.Fingerprint.Equal(&naive) {
		t.Fatal("repeated evaluation with unit challenges differs")
	}
	ccs, err = frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewColumnCircuit(a, p))
	if err != nil {
		t.Fatal(err)
	}
	w, _ = frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err = ccs.IsSolved(w); err != nil {
		t.Fatal(err)
	}
}
