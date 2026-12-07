package main

import (
	"github.com/consensys/gnark-crypto/ecc"
	csbn "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"math/big"
	"os"
	"testing"
)

type baseWindowCircuit struct {
	S     frontend.Variable
	X, Y  [5]frontend.Variable
	Width int `gnark:"-"`
}
type variableWindowCircuit struct {
	S            frontend.Variable
	AX, AY, X, Y [5]frontend.Variable
	Width        int `gnark:"-"`
}

func (c *variableWindowCircuit) Define(api frontend.API) error {
	f := newField(api)
	a := point{fe(c.AX), fe(c.AY)}
	f.bitsCanonical(a.X)
	f.bitsCanonical(a.Y)
	f.onCurve(a)
	p := f.scalarMulWindow(a, api.ToBinary(c.S, 253), c.Width)
	f.pointEqual(p, point{fe(c.X), fe(c.Y)})
	return nil
}
func TestVariableCurveWindowCost(t *testing.T) {
	if os.Getenv("LIGETRON_ED25519_WINDOW_PROFILE") != "1" {
		t.Skip("set LIGETRON_ED25519_WINDOW_PROFILE=1 for window profiling")
	}
	for _, width := range []int{3, 4, 5, 6} {
		cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &variableWindowCircuit{Width: width})
		if err != nil {
			t.Fatal(err)
		}
		terms := 0
		for _, row := range cs.(*csbn.R1CS).GetR1Cs() {
			terms += len(row.L) + len(row.R) + len(row.O)
		}
		t.Logf("variable_window=%d constraints=%d terms=%d", width, cs.GetNbConstraints(), terms)
	}
}
func (c *baseWindowCircuit) Define(api frontend.API) error {
	f := newField(api)
	p := f.scalarBaseWindow(api.ToBinary(c.S, 253), c.Width)
	f.pointEqual(p, point{fe(c.X), fe(c.Y)})
	return nil
}
func TestCurveWindowCost(t *testing.T) {
	if os.Getenv("LIGETRON_ED25519_WINDOW_PROFILE") != "1" {
		t.Skip("set LIGETRON_ED25519_WINDOW_PROFILE=1 for window profiling")
	}
	for _, width := range []int{4, 6, 8, 9, 10, 11} {
		cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &baseWindowCircuit{Width: width})
		if err != nil {
			t.Fatal(err)
		}
		terms := 0
		for _, row := range cs.(*csbn.R1CS).GetR1Cs() {
			terms += len(row.L) + len(row.R) + len(row.O)
		}
		t.Logf("base_window=%d constraints=%d internal=%d terms=%d", width, cs.GetNbConstraints(), cs.GetNbInternalVariables(), terms)
	}
}
func TestFixedBaseWindow(t *testing.T) {
	const width = 8
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &baseWindowCircuit{Width: width})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(255), big.NewInt(256), new(big.Int).Sub(scalarOrder, big.NewInt(1))} {
		p := nativeMul(nativePoint{baseX, baseY}, s)
		a := &baseWindowCircuit{S: s, Width: width}
		x, y := make([]*big.Int, 5), make([]*big.Int, 5)
		for i := range x {
			x[i] = new(big.Int)
			y[i] = new(big.Int)
		}
		setLimbs(p.X, x, 51)
		setLimbs(p.Y, y, 51)
		for i := 0; i < 5; i++ {
			a.X[i] = x[i]
			a.Y[i] = y[i]
		}
		w, e := frontend.NewWitness(a, ecc.BN254.ScalarField())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = cs.Solve(w); e != nil {
			t.Fatalf("scalar %s: %v", s, e)
		}
		if s.Cmp(big.NewInt(1)) == 0 {
			for coordinate := 0; coordinate < 10; coordinate++ {
				badCopy := func(mod *big.Int, in, out []*big.Int) error {
					if err := copyCoordinatesHint(mod, in, out); err != nil {
						return err
					}
					out[coordinate].Add(out[coordinate], big.NewInt(1))
					return nil
				}
				if _, e = cs.Solve(w, solver.OverrideHint(solver.GetHintID(copyCoordinatesHint), badCopy)); e == nil {
					t.Fatalf("accepted altered selected coordinate %d", coordinate)
				}
			}
		}
		a.X[0] = new(big.Int).Add(x[0], big.NewInt(1))
		w, e = frontend.NewWitness(a, ecc.BN254.ScalarField())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = cs.Solve(w); e == nil {
			t.Fatalf("accepted changed point for scalar %s", s)
		}
	}
}

func TestVariableBaseWindowBoundaries(t *testing.T) {
	const width = 4
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &variableWindowCircuit{Width: width})
	if err != nil {
		t.Fatal(err)
	}
	base := nativeMul(nativePoint{baseX, baseY}, big.NewInt(7))
	for _, s := range []*big.Int{big.NewInt(0), big.NewInt(1), big.NewInt(15), big.NewInt(16), new(big.Int).Lsh(big.NewInt(1), 252), new(big.Int).Sub(scalarOrder, big.NewInt(1))} {
		want := nativeMul(base, s)
		a := &variableWindowCircuit{S: s, Width: width}
		for _, coord := range []struct {
			value *big.Int
			limbs *[5]frontend.Variable
		}{{base.X, &a.AX}, {base.Y, &a.AY}, {want.X, &a.X}, {want.Y, &a.Y}} {
			limbs := make([]*big.Int, 5)
			for i := range limbs {
				limbs[i] = new(big.Int)
			}
			setLimbs(coord.value, limbs, 51)
			for i := range limbs {
				coord.limbs[i] = limbs[i]
			}
		}
		w, err := frontend.NewWitness(a, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cs.Solve(w); err != nil {
			t.Fatalf("variable-base scalar %s: %v", s, err)
		}
		a.X[0] = new(big.Int).Add(a.X[0].(*big.Int), big.NewInt(1))
		w, err = frontend.NewWitness(a, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = cs.Solve(w); err == nil {
			t.Fatalf("accepted changed variable-base result for scalar %s", s)
		}
	}
}

type constantSelectorCircuit struct{ Bit frontend.Variable }

func (c *constantSelectorCircuit) Define(api frontend.API) error {
	f := newField(api)
	table := []point{f.identity(), {f.constant(baseX), f.constant(baseY)}}
	// The lookup itself must reject a nonboolean selector; do not introduce
	// another gadget that would independently constrain the selector here.
	f.constantTableSelect(table, []frontend.Variable{c.Bit})
	return nil
}

func TestConstantSelectorRejectsNonBoolean(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &constantSelectorCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bit := range []int{0, 1, 2} {
		w, err := frontend.NewWitness(&constantSelectorCircuit{Bit: bit}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		_, err = cs.Solve(w)
		if bit < 2 && err != nil {
			t.Fatalf("boolean selector %d rejected: %v", bit, err)
		}
		if bit == 2 && err == nil {
			t.Fatal("accepted nonboolean selector")
		}
	}
}
