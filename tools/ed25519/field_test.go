package main

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	csbn "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type exactFieldCircuit struct{ A, B, Sum, Difference, Product fe }

func (c *exactFieldCircuit) Define(api frontend.API) error {
	f := newField(api)
	f.bitsCanonical(c.A)
	f.bitsCanonical(c.B)
	f.assertEqual(f.add(c.A, c.B), c.Sum)
	f.assertEqual(f.sub(c.A, c.B), c.Difference)
	f.assertEqual(f.mul(c.A, c.B), c.Product)
	return nil
}
func testRawFE(v *big.Int) fe {
	x := new(big.Int).Set(v)
	mask := new(big.Int).SetUint64(fieldRadix - 1)
	var out fe
	for i := range out {
		out[i] = new(big.Int).And(x, mask)
		x.Rsh(x, 51)
	}
	return out
}
func fieldAssignment(a, b *big.Int) *exactFieldCircuit {
	s := new(big.Int).Mod(new(big.Int).Add(a, b), fieldModulus)
	d := new(big.Int).Mod(new(big.Int).Sub(a, b), fieldModulus)
	p := new(big.Int).Mod(new(big.Int).Mul(a, b), fieldModulus)
	return &exactFieldCircuit{testRawFE(a), testRawFE(b), testRawFE(s), testRawFE(d), testRawFE(p)}
}
func fieldTestCS(t *testing.T) *csbn.R1CS {
	t.Helper()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &exactFieldCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	typed := cs.(*csbn.R1CS)
	if typed.GetCommitments() != nil && len(typed.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatal("exact field unexpectedly introduced commitments")
	}
	return typed
}
func fieldSolve(cs *csbn.R1CS, c *exactFieldCircuit, opts ...solver.Option) error {
	w, err := frontend.NewWitness(c, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	_, err = cs.Solve(w, opts...)
	return err
}
func TestExactFieldBoundariesAndRandom(t *testing.T) {
	cs := fieldTestCS(t)
	values := []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(fieldModulus, big.NewInt(1)),
		new(big.Int).SetUint64(fieldRadix - 1), new(big.Int).Lsh(big.NewInt(1), 254)}
	for _, a := range values {
		for _, b := range values {
			if err := fieldSolve(cs, fieldAssignment(a, b)); err != nil {
				t.Fatalf("a=%s b=%s: %v", a, b, err)
			}
		}
	}
	rng := rand.New(rand.NewSource(19325519))
	for i := 0; i < 32; i++ {
		a := new(big.Int).Rand(rng, fieldModulus)
		b := new(big.Int).Rand(rng, fieldModulus)
		if err := fieldSolve(cs, fieldAssignment(a, b)); err != nil {
			t.Fatal(err)
		}
	}
	for offset := int64(0); offset < 19; offset++ {
		a := new(big.Int).Add(fieldModulus, big.NewInt(offset))
		if err := fieldSolve(cs, fieldAssignment(a, big.NewInt(1))); err == nil {
			t.Fatalf("accepted noncanonical p+%d", offset)
		}
	}
}
func TestExactFieldRejectsMaliciousHints(t *testing.T) {
	cs := fieldTestCS(t)
	a := new(big.Int).Sub(fieldModulus, big.NewInt(2))
	b := new(big.Int).Sub(fieldModulus, big.NewInt(4))
	for bad := 0; bad < 10; bad++ {
		assignment := fieldAssignment(a, b)
		if bad < 5 {
			// Match the advertised output to the malicious hint. The integer
			// multiplication equations must reject it independently of the
			// final equality to the advertised result.
			assignment.Product[bad] = new(big.Int).Add(assignment.Product[bad].(*big.Int), big.NewInt(1))
		}
		mutate := func(mod *big.Int, in, out []*big.Int) error {
			if err := exactFieldHint(mod, in, out); err != nil {
				return err
			}
			if in[0].Int64() == 2 {
				out[bad].Add(out[bad], big.NewInt(1))
			}
			return nil
		}
		if err := fieldSolve(cs, assignment, solver.OverrideHint(solver.GetHintID(exactFieldHint), mutate)); err == nil {
			t.Fatalf("accepted altered hint output %d", bad)
		}
	}
}

// An alias modulo BN254 can satisfy every individual native carry equation
// with coordinated unbounded carries. The bounded chunk boundary must reject
// it even though the forged Ed25519 residue is itself canonical.
func TestExactFieldRejectsNativeModulusAlias(t *testing.T) {
	cs := fieldTestCS(t)
	nativeModulus := ecc.BN254.ScalarField()
	alias := new(big.Int).Add(nativeModulus, big.NewInt(1))
	if alias.Cmp(fieldModulus) >= 0 {
		t.Fatal("test alias must be a canonical Ed25519 field value")
	}
	a := fieldAssignment(big.NewInt(1), big.NewInt(1))
	a.Product = testRawFE(alias)
	mutate := func(mod *big.Int, in, out []*big.Int) error {
		if err := exactFieldHint(mod, in, out); err != nil {
			return err
		}
		if in[0].Int64() != 2 {
			return nil
		}
		setLimbs(alias, out[:5], fieldLimbBits)
		inverseB := new(big.Int).ModInverse(new(big.Int).SetUint64(fieldRadix), mod)
		carry := new(big.Int)
		for i := 0; i < 5; i++ {
			if i == 0 {
				carry.Add(carry, big.NewInt(1))
			}
			carry.Sub(carry, out[i]).Mul(carry, inverseB).Mod(carry, mod)
			if i < 4 {
				out[6+i].Set(carry)
			}
		}
		if carry.Sign() != 0 {
			t.Fatal("test failed to construct a native-field alias")
		}
		return nil
	}
	if fieldSolve(cs, a, solver.OverrideHint(solver.GetHintID(exactFieldHint), mutate)) == nil {
		t.Fatal("accepted canonical residue alias with coordinated native carries")
	}
}

type productEqualityCircuit struct {
	A, B, Product fe
	Direct        bool `gnark:"-"`
}

func (c *productEqualityCircuit) Define(api frontend.API) error {
	f := newField(api)
	f.bitsCanonical(c.A)
	f.bitsCanonical(c.B)
	f.bitsCanonical(c.Product)
	if c.Direct {
		f.assertProductEqual(c.A, c.B, c.Product)
	} else {
		f.assertEqual(f.mul(c.A, c.B), c.Product)
	}
	return nil
}

func TestDirectProductEqualityAndHints(t *testing.T) {
	cs := auditCompile(t, &productEqualityCircuit{Direct: true})
	materialized := auditCompile(t, &productEqualityCircuit{})
	t.Logf("direct product equality: %d constraints; materialized residue: %d", cs.GetNbConstraints(), materialized.GetNbConstraints())
	if cs.GetNbConstraints() >= materialized.GetNbConstraints() {
		t.Fatal("direct product failed to remove residue checks")
	}
	values := []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(fieldModulus, big.NewInt(1)), new(big.Int).Lsh(big.NewInt(1), 254)}
	for _, a := range values {
		for _, b := range values {
			v := fieldAssignment(a, b)
			w := &productEqualityCircuit{v.A, v.B, v.Product, true}
			if err := auditSolve(cs, w); err != nil {
				t.Fatal(err)
			}
		}
	}
	v := fieldAssignment(new(big.Int).Sub(fieldModulus, big.NewInt(2)), new(big.Int).Sub(fieldModulus, big.NewInt(4)))
	a := &productEqualityCircuit{v.A, v.B, v.Product, true}
	for bad := 0; bad < 5; bad++ {
		mutate := func(mod *big.Int, in, out []*big.Int) error {
			if err := exactProductEqualHint(mod, in, out); err != nil {
				return err
			}
			out[bad].Add(out[bad], big.NewInt(1))
			return nil
		}
		if auditSolve(cs, a, solver.OverrideHint(solver.GetHintID(exactProductEqualHint), mutate)) == nil {
			t.Fatalf("accepted altered product equality hint %d", bad)
		}
	}
	a.Product = testRawFE(big.NewInt(9))
	if auditSolve(cs, a) == nil {
		t.Fatal("accepted incorrect product")
	}
}

// Raising the quotient by Fr preserves the full reduction relation modulo Fr.
// All eight native equations can then be satisfied by coordinated field-valued
// carries. The even carry boundaries must still reject the forged quotient.
func TestChallengeRejectsNativeQuotientAlias(t *testing.T) {
	cs := auditCompile(t, &challengeAuditCircuit{})
	a := new(challengeAuditCircuit)
	for i := range a.Input {
		a.Input[i] = 0
	}
	a.Result = 0
	mutate := func(mod *big.Int, in, out []*big.Int) error {
		if err := challengeReduceHint(mod, in, out); err != nil {
			return err
		}
		setLimbs(mod, out[1:6], 64)
		order := make([]*big.Int, 4)
		for i := range order {
			order[i] = new(big.Int)
		}
		setLimbs(scalarOrder, order, 64)
		inverseB := new(big.Int).ModInverse(new(big.Int).Lsh(big.NewInt(1), 64), mod)
		carry := new(big.Int)
		for i := 0; i < 8; i++ {
			for j := 0; j < 5; j++ {
				if i-j >= 0 && i-j < 4 {
					carry.Add(carry, new(big.Int).Mul(out[j+1], order[i-j]))
				}
			}
			carry.Mul(carry, inverseB).Mod(carry, mod)
			if i < 7 {
				out[6+i].Set(carry)
			}
		}
		if carry.Sign() != 0 {
			t.Fatal("test failed to construct a native-field quotient alias")
		}
		return nil
	}
	if auditSolve(cs, a, solver.OverrideHint(solver.GetHintID(challengeReduceHint), mutate)) == nil {
		t.Fatal("accepted aliased quotient with coordinated native carries")
	}
}
