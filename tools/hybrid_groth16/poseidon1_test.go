package main

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type poseidon1VectorCircuit struct {
	Inputs            []frontend.Variable
	Hash, Compression frontend.Variable `gnark:",public"`
}

func (c *poseidon1VectorCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(Poseidon1Hash(api, PoseidonDomainColumn, c.Inputs), c.Hash)
	api.AssertIsEqual(Poseidon1Compress(api, c.Inputs[0], c.Inputs[1], PoseidonDomainNode), c.Compression)
	return nil
}

func TestPoseidon1NativeCircuitVectors(t *testing.T) {
	for _, n := range []int{2, 3, 4, 5, 8, 9} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			values := make([]fr.Element, n)
			assignment := &poseidon1VectorCircuit{Inputs: make([]frontend.Variable, n)}
			for i := range values {
				values[i].SetUint64(uint64(i + 1))
				assignment.Inputs[i] = values[i]
			}
			assignment.Hash = Poseidon1HashNative(PoseidonDomainColumn, values)
			assignment.Compression = Poseidon1CompressNative(values[0], values[1], PoseidonDomainNode)
			ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &poseidon1VectorCircuit{Inputs: make([]frontend.Variable, n)})
			if err != nil {
				t.Fatal(err)
			}
			w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ccs.Solve(w); err != nil {
				t.Fatal(err)
			}
			assignment.Inputs[0] = 99
			bad, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ccs.Solve(bad); err == nil {
				t.Fatal("changed hash input accepted")
			}
		})
	}
}

func TestPoseidon1ByteEncoding(t *testing.T) {
	for _, n := range []int{0, 1, 30, 31, 32, 62, 63, 125} {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		got := Poseidon1HashBytesNative(PoseidonDomainProgram, b)
		t.Logf("bytes %d %s", n, got.String())
		withZero := append(append([]byte{}, b...), 0)
		other := Poseidon1HashBytesNative(PoseidonDomainProgram, withZero)
		if got.Equal(&other) {
			t.Fatal("zero suffix not distinguished")
		}
		other = Poseidon1HashBytesNative(PoseidonDomainStatement, b)
		if got.Equal(&other) {
			t.Fatal("domain not distinguished")
		}
	}
	values := make([]fr.Element, 9)
	for i := range values {
		values[i].SetUint64(uint64(i + 1))
	}
	for _, n := range []int{0, 1, 2, 3, 4, 5, 8, 9} {
		h := Poseidon1HashNative(PoseidonDomainColumn, values[:n])
		t.Logf("fields %d %s", n, h.String())
	}
	h := Poseidon1CompressNative(values[0], values[1], PoseidonDomainNode)
	t.Logf("compression %s", h.String())
}

func BenchmarkPoseidon1Native(b *testing.B) {
	values := make([]fr.Element, 1324)
	for i := range values {
		values[i].SetUint64(uint64(i + 1))
	}
	for i := 0; i < b.N; i++ {
		Poseidon1HashNative(PoseidonDomainColumn, values)
	}
}

func TestPoseidon1ConstraintCost(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder,
		&poseidon1VectorCircuit{Inputs: make([]frontend.Variable, 1000)})
	if err != nil {
		t.Fatal(err)
	}
	// 251 padded-sponge permutations plus one Merkle compression, and two
	// output equalities, minus 12 constraints from initially constant lanes.
	// The pinned builder needs no extra LC materialization.
	if got, want := ccs.GetNbConstraints(), 252*300+2-12; got != want {
		t.Fatalf("Poseidon1 constraint count %d, want %d", got, want)
	}
	t.Logf("1000-field sponge plus node compression: %d constraints", ccs.GetNbConstraints())
}
