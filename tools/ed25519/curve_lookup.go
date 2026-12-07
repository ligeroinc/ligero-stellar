package main

import (
	"fmt"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"math/big"
)

func copyCoordinatesHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 10 || len(out) != 10 {
		return fmt.Errorf("coordinate copy dimensions")
	}
	for i := range out {
		out[i].Set(in[i])
	}
	return nil
}
func init() { solver.RegisterHint(copyCoordinatesHint) }

// constantTableSelect shares the binary selector products across all ten
// coordinate limbs. Inductively the weights form a one-hot vector whenever
// bits are Boolean; hence the output is exactly one canonical table point.
// Callers supply bits from ToBinary and compiler-known canonical points.
func (f *field) constantTableSelect(table []point, bits []frontend.Variable) point {
	if len(table) != 1<<len(bits) {
		panic("constant table dimensions")
	}
	weights := []frontend.Variable{1}
	for _, bit := range bits {
		f.api.AssertIsBoolean(bit)
		next := make([]frontend.Variable, len(weights)*2)
		for i, weight := range weights {
			high := f.api.Mul(weight, bit)
			next[i] = f.api.Sub(weight, high)
			next[i+len(weights)] = high
		}
		weights = next
	}
	var result point
	for limb := 0; limb < 5; limb++ {
		var x, y frontend.Variable = 0, 0
		for i, p := range table {
			if _, ok := f.api.Compiler().ConstantValue(p.X[limb]); !ok {
				panic("nonconstant point table")
			}
			if _, ok := f.api.Compiler().ConstantValue(p.Y[limb]); !ok {
				panic("nonconstant point table")
			}
			x = f.api.Add(x, f.api.Mul(weights[i], p.X[limb]))
			y = f.api.Add(y, f.api.Mul(weights[i], p.Y[limb]))
		}
		result.X[limb], result.Y[limb] = x, y
	}
	// Materialize each selected coordinate once. Otherwise its large linear
	// combination is copied into every subsequent non-native product equation,
	// increasing sparse-matrix entries despite the smaller gate count.
	in := append(append([]frontend.Variable{}, result.X[:]...), result.Y[:]...)
	wires, err := f.api.Compiler().NewHint(copyCoordinatesHint, 10, in...)
	if err != nil {
		panic(err)
	}
	for i := range wires {
		f.api.AssertIsEqual(wires[i], in[i])
	}
	copy(result.X[:], wires[:5])
	copy(result.Y[:], wires[5:])
	return result
}
