package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"math/big"
	"testing"
)

func deterministicInput(label string) (Input, error) {
	seed := sha256.Sum256([]byte("ligetron-ed25519-test-key/" + label))
	key := ed25519.NewKeyFromSeed(seed[:])
	msg := sha256.Sum256([]byte("ligetron-ed25519-test-message/" + label))
	return signatureInput(key.Public().(ed25519.PublicKey), ed25519.Sign(key, msg[:]), msg[:])
}
func TestSignatureCircuit(t *testing.T) {
	cs, e := compileCircuit()
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("constraints=%d public=%d internal=%d", cs.GetNbConstraints(), cs.GetNbPublicVariables(), cs.GetNbInternalVariables())
	if cs.GetCommitments() != nil && len(cs.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatal("unexpected commitment")
	}
	solve := func(input Input) error {
		a, _, e := input.witness()
		if e != nil {
			return e
		}
		w, e := frontend.NewWitness(a, ecc.BN254.ScalarField())
		if e != nil {
			return e
		}
		_, e = cs.Solve(w)
		return e
	}
	input, e := deterministicInput("one")
	if e != nil {
		t.Fatal(e)
	}
	if e = solve(input); e != nil {
		t.Fatal(e)
	}
	other, e := deterministicInput("two")
	if e != nil {
		t.Fatal(e)
	}
	if e = solve(other); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"M0", "S0", "R0", "Ax0"} {
		bad := Input{}
		for k, v := range input {
			bad[k] = v
		}
		v, _ := new(big.Int).SetString(bad[name], 10)
		v.Xor(v, big.NewInt(1))
		bad[name] = v.String()
		if solve(bad) == nil {
			t.Fatalf("accepted altered%s", name)
		}
	}
	bad := Input{}
	for k, v := range input {
		bad[k] = v
	}
	bad["Ax0"] = "0"
	bad["Ax1"] = "0"
	bad["Ay0"] = "1"
	bad["Ay1"] = "0"
	if solve(bad) == nil {
		t.Fatal("accepted identity key")
	}
	bad = Input{}
	for k, v := range input {
		bad[k] = v
	}
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	bad["S0"] = new(big.Int).And(scalarOrder, mask).String()
	bad["S1"] = new(big.Int).Rsh(scalarOrder, 128).String()
	if solve(bad) == nil {
		t.Fatal("accepted S=L")
	}
}
