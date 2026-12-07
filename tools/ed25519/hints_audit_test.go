package main

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	csbn "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func auditCompile(t *testing.T, c frontend.Circuit) *csbn.R1CS {
	t.Helper()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c)
	if err != nil {
		t.Fatal(err)
	}
	return cs.(*csbn.R1CS)
}
func auditSolve(cs *csbn.R1CS, c frontend.Circuit, opts ...solver.Option) error {
	w, err := frontend.NewWitness(c, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	_, err = cs.Solve(w, opts...)
	return err
}

type subgroupAuditCircuit struct{ X, Y fe }

func (c *subgroupAuditCircuit) Define(api frontend.API) error {
	f := newField(api)
	f.bitsCanonical(c.X)
	f.bitsCanonical(c.Y)
	A := point{c.X, c.Y}
	f.onCurve(A)
	f.assertNotZero(A.X)
	in := append(append([]frontend.Variable{}, A.X[:]...), A.Y[:]...)
	Q := f.hintedPoint(subgroupPreimageHint, in...)
	f.onCurve(Q)
	f.pointEqual(f.double(f.double(f.double(Q))), A)
	return nil
}
func TestSubgroupImageRejectsTorsionAndWrongPreimage(t *testing.T) {
	cs := auditCompile(t, &subgroupAuditCircuit{})
	base := nativePoint{baseX, baseY}
	assignment := &subgroupAuditCircuit{testRawFE(base.X), testRawFE(base.Y)}
	if err := auditSolve(cs, assignment); err != nil {
		t.Fatal(err)
	}
	wrong := func(_ *big.Int, in, out []*big.Int) error { setPoint(base, out); return nil }
	if auditSolve(cs, assignment, solver.OverrideHint(solver.GetHintID(subgroupPreimageHint), wrong)) == nil {
		t.Fatal("accepted on-curve wrong subgroup preimage")
	}
	i := new(big.Int).ModSqrt(new(big.Int).Sub(fieldModulus, big.NewInt(1)), fieldModulus)
	order4 := nativePoint{i, big.NewInt(0)}
	for _, p := range []nativePoint{nativeIdentity(), {big.NewInt(0), new(big.Int).Sub(fieldModulus, big.NewInt(1))}, order4, nativeAdd(base, order4)} {
		if auditSolve(cs, &subgroupAuditCircuit{testRawFE(p.X), testRawFE(p.Y)}) == nil {
			t.Fatal("accepted identity, torsion or mixed-torsion key")
		}
	}
}

type pointHintAuditCircuit struct {
	X, Y fe
	Enc  [2]frontend.Variable
}

func (c *pointHintAuditCircuit) Define(api frontend.API) error {
	f := newField(api)
	f.bitsCanonical(c.X)
	f.bitsCanonical(c.Y)
	A := point{c.X, c.Y}
	f.onCurve(A)
	f.pointEqual(f.double(A), f.addPoint(A, A))
	b := append(api.ToBinary(c.Enc[0], 128), api.ToBinary(c.Enc[1], 128)...)
	hy, e := api.Compiler().NewHint(decompressXHint, 5, b...)
	if e != nil {
		return e
	}
	var x fe
	copy(x[:], hy)
	xb := f.bitsCanonical(x)
	api.AssertIsEqual(xb[0], b[255])
	p := point{x, f.fromBits(b[:255])}
	f.onCurve(p)
	f.pointEqual(p, A)
	return nil
}
func TestPointHintsAreConstrained(t *testing.T) {
	cs := auditCompile(t, &pointHintAuditCircuit{})
	n := new(big.Int).Set(baseY)
	n.SetBit(n, 255, baseX.Bit(0))
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	a := &pointHintAuditCircuit{testRawFE(baseX), testRawFE(baseY), [2]frontend.Variable{new(big.Int).And(n, mask), new(big.Int).Rsh(n, 128)}}
	if err := auditSolve(cs, a); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []solver.Hint{pointDoubleHint, pointAddHint, decompressXHint} {
		bad := func(mod *big.Int, in, out []*big.Int) error {
			if err := fn(mod, in, out); err != nil {
				return err
			}
			out[0].Add(out[0], big.NewInt(1))
			return nil
		}
		if auditSolve(cs, a, solver.OverrideHint(solver.GetHintID(fn), bad)) == nil {
			t.Fatal("accepted altered point hint")
		}
	}
}

type challengeAuditCircuit struct {
	Input  [8]frontend.Variable
	Result frontend.Variable
}

func (c *challengeAuditCircuit) Define(api frontend.API) error {
	b := make([]frontend.Variable, 0, 512)
	for _, v := range c.Input {
		b = append(b, api.ToBinary(v, 64)...)
	}
	r := reduceChallenge(api, b)
	api.AssertIsEqual(api.FromBinary(r...), c.Result)
	return nil
}
func TestChallengeReductionBoundariesAndTamperedHints(t *testing.T) {
	cs := auditCompile(t, &challengeAuditCircuit{})
	values := []*big.Int{big.NewInt(0), new(big.Int).Sub(scalarOrder, big.NewInt(1)), new(big.Int).Set(scalarOrder), new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 512), big.NewInt(1))}
	var last *challengeAuditCircuit
	for _, n := range values {
		a := new(challengeAuditCircuit)
		x := new(big.Int).Set(n)
		mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(1))
		for i := range a.Input {
			a.Input[i] = new(big.Int).And(x, mask)
			x.Rsh(x, 64)
		}
		a.Result = new(big.Int).Mod(n, scalarOrder)
		if err := auditSolve(cs, a); err != nil {
			t.Fatal(err)
		}
		last = a
	}
	for bad := 0; bad < 13; bad++ {
		mutate := func(mod *big.Int, in, out []*big.Int) error {
			if err := challengeReduceHint(mod, in, out); err != nil {
				return err
			}
			out[bad].Add(out[bad], big.NewInt(1))
			return nil
		}
		if auditSolve(cs, last, solver.OverrideHint(solver.GetHintID(challengeReduceHint), mutate)) == nil {
			t.Fatalf("accepted altered reduction hint %d", bad)
		}
	}
}
