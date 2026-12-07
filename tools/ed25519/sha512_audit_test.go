package main

import (
	"crypto/sha512"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type sha512AuditCircuit struct {
	Input  [96]frontend.Variable
	Digest [64]frontend.Variable
}

func (c *sha512AuditCircuit) Define(api frontend.API) error {
	bits := make([]frontend.Variable, 0, 96*8)
	for _, v := range c.Input {
		bits = append(bits, api.ToBinary(v, 8)...)
	}
	out := sha512Fixed96(api, bits)
	for i, v := range c.Digest {
		api.AssertIsEqual(v, api.FromBinary(out[8*i:8*i+8]...))
	}
	return nil
}
func TestSHA512AgainstStandardLibrary(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &sha512AuditCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	if cs.GetCommitments() != nil && len(cs.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatal("SHA512 unexpectedly introduced commitments")
	}
	// Compile the retained implementation separately for a reproducible cost
	// baseline. Both are checked against crypto/sha512, not against each other.
	ref, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &sha512ReferenceCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SHA512 constraints before=%d after=%d", ref.GetNbConstraints(), cs.GetNbConstraints())
	if cs.GetNbConstraints() >= ref.GetNbConstraints() {
		t.Fatal("SHA512 optimization did not reduce constraints")
	}
	rng := rand.New(rand.NewSource(512))
	for variant := 0; variant < 20; variant++ {
		var msg [96]byte
		for i := range msg {
			switch variant {
			case 0:
				msg[i] = 0
			case 1:
				msg[i] = 255
			case 2:
				msg[i] = byte(i)
			case 3:
				msg[i] = byte((i*109 + 83) % 256)
			default:
				msg[i] = byte(rng.Intn(256))
			}
		}
		digest := sha512.Sum512(msg[:])
		var assignment sha512AuditCircuit
		for i, v := range msg {
			assignment.Input[i] = v
		}
		for i, v := range digest {
			assignment.Digest[i] = v
		}
		w, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cs.Solve(w); err != nil {
			t.Fatalf("variant%d: %v", variant, err)
		}
		if _, err = ref.Solve(w); err != nil {
			t.Fatalf("reference variant%d: %v", variant, err)
		}
		assignment.Digest[variant] = digest[variant] ^ 1
		w, err = frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cs.Solve(w); err == nil {
			t.Fatalf("accepted incorrect SHA512 digest%d", variant)
		}
	}
}

type sha512ReferenceCircuit sha512AuditCircuit

func (c *sha512ReferenceCircuit) Define(api frontend.API) error {
	bits := make([]frontend.Variable, 0, 96*8)
	for _, v := range c.Input {
		bits = append(bits, api.ToBinary(v, 8)...)
	}
	out := sha512Fixed96Reference(api, bits)
	for i, v := range c.Digest {
		api.AssertIsEqual(v, api.FromBinary(out[8*i:8*i+8]...))
	}
	return nil
}
