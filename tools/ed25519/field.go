package main

// Exact non-native Ed25519 base-field arithmetic. Unlike gnark's emulated
// field, this gadget uses no commitment-derived challenges. Every hint output
// is checked by bounded integer equations, so the R1CS can be lowered to LCIR.

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const fieldLimbBits = 51
const fieldRadix uint64 = 1 << fieldLimbBits

var fieldModulus = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

type fe [5]frontend.Variable
type field struct{ api frontend.API }

func newField(api frontend.API) *field {
	if api.Compiler().FieldBitLen() < 220 {
		panic("Ed25519 exact arithmetic needs a large native field")
	}
	return &field{api: api}
}

func (f *field) constant(value *big.Int) fe {
	v := new(big.Int).Mod(new(big.Int).Set(value), fieldModulus)
	var out fe
	mask := new(big.Int).SetUint64(fieldRadix - 1)
	for i := range out {
		out[i] = new(big.Int).And(v, mask).Uint64()
		v.Rsh(v, fieldLimbBits)
	}
	return out
}

func (f *field) constantValue(v fe) (*big.Int, bool) {
	out := new(big.Int)
	for i := len(v) - 1; i >= 0; i-- {
		x, ok := f.api.Compiler().ConstantValue(v[i])
		if !ok {
			return nil, false
		}
		out.Lsh(out, fieldLimbBits).Add(out, x)
	}
	return out, true
}

// fromBits takes 255 little-endian bits and constrains the represented integer
// to [0,p), including the nineteen values just below 2^255 which are not in Fp.
func (f *field) fromBits(bits []frontend.Variable) fe {
	if len(bits) != 255 {
		panic("Ed25519 field input needs 255 bits")
	}
	var out fe
	for i := range out {
		out[i] = f.api.FromBinary(bits[i*51 : (i+1)*51]...)
	}
	f.canonical(out)
	return out
}

// canonical assumes each limb has already been range-checked to 51 bits.
// A value is >=p exactly when its top four limbs are B-1 and low limb >=B-19.
func (f *field) canonical(v fe) {
	if n, ok := f.constantValue(v); ok {
		if n.Sign() < 0 || n.Cmp(fieldModulus) >= 0 {
			panic("noncanonical Ed25519 field constant")
		}
		return
	}
	var high frontend.Variable = 1
	for i := 1; i < 5; i++ {
		high = f.api.Mul(high, f.api.IsZero(f.api.Sub(v[i], fieldRadix-1)))
	}
	remaining := f.api.Select(high, f.api.Sub(fieldRadix-20, v[0]), 0)
	f.api.ToBinary(remaining, 51)
}

func (f *field) bitsCanonical(v fe) []frontend.Variable {
	out := make([]frontend.Variable, 0, 255)
	for _, limb := range v {
		out = append(out, f.api.ToBinary(limb, 51)...)
	}
	f.canonical(v)
	return out
}

func (f *field) add(a, b fe) fe { return f.operation(0, a, b) }
func (f *field) sub(a, b fe) fe { return f.operation(1, a, b) }
func (f *field) mul(a, b fe) fe { return f.operation(2, a, b) }
func (f *field) neg(a fe) fe    { return f.sub(f.constant(big.NewInt(0)), a) }
func (f *field) selectFE(bit frontend.Variable, a, b fe) fe {
	var out fe
	for i := range out {
		out[i] = f.api.Select(bit, a[i], b[i])
	}
	return out
}
func (f *field) assertEqual(a, b fe) {
	for i := range a {
		f.api.AssertIsEqual(a[i], b[i])
	}
}
func (f *field) assertNotZero(a fe) {
	// Canonical nonnegative limbs have sum <5*2^51, so sum zero in the
	// native field is equivalent to a=0 (with no cancellation or wrap).
	f.api.AssertIsDifferent(f.api.Add(a[0], a[1], a[2], a[3], a[4]), 0)
}

func (f *field) operation(op int, a, b fe) fe {
	av, ac := f.constantValue(a)
	bv, bc := f.constantValue(b)
	if ac && bc {
		switch op {
		case 0:
			av.Add(av, bv)
		case 1:
			av.Sub(av, bv)
		case 2:
			av.Mul(av, bv)
		}
		return f.constant(av)
	}
	in := make([]frontend.Variable, 0, 11)
	in = append(in, op)
	in = append(in, a[:]...)
	in = append(in, b[:]...)
	h, err := f.api.Compiler().NewHint(exactFieldHint, 10, in...)
	if err != nil {
		panic(err)
	}
	var out fe
	copy(out[:], h[:5])
	for _, limb := range out {
		f.api.ToBinary(limb, 51)
	}
	f.canonical(out)
	var c [5]frontend.Variable
	for i := range c {
		c[i] = 0
	}
	switch op {
	case 0:
		for i := range c {
			c[i] = f.api.Add(a[i], b[i])
		}
	case 1:
		// Add 2p rather than p to keep every coefficient/carry nonnegative.
		for i := range c {
			pi := fieldRadix - 1
			if i == 0 {
				pi = fieldRadix - 19
			}
			c[i] = f.api.Sub(f.api.Add(a[i], 2*pi), b[i])
		}
	case 2:
		for i := range a {
			for j := range b {
				idx := i + j
				factor := 1
				if idx >= 5 {
					idx -= 5
					factor = 19
				}
				term := f.api.Mul(a[i], b[j])
				if factor != 1 {
					term = f.api.Mul(term, factor)
				}
				c[idx] = f.api.Add(c[idx], term)
			}
		}
	default:
		panic("invalid Ed25519 field operation")
	}
	f.constrainReduction(op, c, out, h[5], h[6:])
	return out
}

// constrainReduction checks a canonical residue against folded limb
// coefficients. Its five hint variables are the quotient and four carries.
func (f *field) constrainReduction(op int, c [5]frontend.Variable, out fe, q frontend.Variable, internal []frontend.Variable) {
	carry := []frontend.Variable{0, internal[0], internal[1], internal[2], internal[3], q}
	carryBits, qBits := 3, 2
	if op == 2 {
		carryBits, qBits = 58, 54
	}
	f.api.ToBinary(q, qBits)
	// Only the boundary between chunks needs an integer range proof.
	f.api.ToBinary(carry[3], carryBits)
	// Let C=sum(c_i B^i). Telescope equations 0..2 with weights 1,B,B^2,
	// and 3..4 with weights 1,B. Internal carries cancel within each chunk.
	// For mul: c_i<77 B^2, q<2^54, c3<2^58 and r_i<B. The low chunk's
	// integer residual has absolute value <2^213; the high chunk's <2^162.
	// Thus neither chunk equality wraps in the native field. Combining the
	// exact integer chunks proves C-r=q(B^5-19). Canonical r makes reduction
	// unique, and the individual equations fix all internal carries in Fr.
	for i := range c {
		left := f.api.Sub(f.api.Add(c[i], carry[i]), out[i])
		if i == 0 {
			left = f.api.Add(left, f.api.Mul(19, q))
		}
		f.api.AssertIsEqual(left, f.api.Mul(fieldRadix, carry[i+1]))
	}
}

// assertProductEqual avoids constructing a second, redundant residue when
// comparing a product with an already canonical field value. Like assertEqual,
// its operands must come from canonical field gadgets (including point hints).
func (f *field) assertProductEqual(a, b, expected fe) {
	av, ac := f.constantValue(a)
	bv, bc := f.constantValue(b)
	if ac && bc {
		f.assertEqual(f.constant(new(big.Int).Mul(av, bv)), expected)
		return
	}
	in := append(append([]frontend.Variable{}, a[:]...), b[:]...)
	h, err := f.api.Compiler().NewHint(exactProductEqualHint, 5, in...)
	if err != nil {
		panic(err)
	}
	var c [5]frontend.Variable
	for i := range c {
		c[i] = 0
	}
	for i := range a {
		for j := range b {
			idx, factor := i+j, 1
			if idx >= 5 {
				idx -= 5
				factor = 19
			}
			c[idx] = f.api.Add(c[idx], f.api.Mul(a[i], b[j], factor))
		}
	}
	f.constrainReduction(2, c, expected, h[0], h[1:])
}

func exactProductEqualHint(mod *big.Int, in, out []*big.Int) error {
	if len(in) != 10 || len(out) != 5 {
		return fmt.Errorf("product equality hint dimensions")
	}
	fullIn := append([]*big.Int{big.NewInt(2)}, in...)
	fullOut := make([]*big.Int, 10)
	for i := range fullOut {
		fullOut[i] = new(big.Int)
	}
	if err := exactFieldHint(mod, fullIn, fullOut); err != nil {
		return err
	}
	for i := range out {
		out[i].Set(fullOut[i+5])
	}
	return nil
}

func exactFieldHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 11 || len(out) != 10 {
		return fmt.Errorf("exact field hint dimensions")
	}
	op := in[0].Int64()
	c := make([]*big.Int, 5)
	for i := range c {
		c[i] = new(big.Int)
	}
	switch op {
	case 0:
		for i := range c {
			c[i].Add(in[1+i], in[6+i])
		}
	case 1:
		for i := range c {
			pi := fieldRadix - 1
			if i == 0 {
				pi = fieldRadix - 19
			}
			c[i].SetUint64(2*pi).Add(c[i], in[1+i]).Sub(c[i], in[6+i])
		}
	case 2:
		for i := 0; i < 5; i++ {
			for j := 0; j < 5; j++ {
				idx := i + j
				factor := int64(1)
				if idx >= 5 {
					idx -= 5
					factor = 19
				}
				t := new(big.Int).Mul(in[1+i], in[6+j])
				t.Mul(t, big.NewInt(factor))
				c[idx].Add(c[idx], t)
			}
		}
	default:
		return fmt.Errorf("unknown exact field operation")
	}
	C := new(big.Int)
	for i := 4; i >= 0; i-- {
		C.Lsh(C, 51).Add(C, c[i])
	}
	r := new(big.Int)
	out[5].QuoRem(C, fieldModulus, r)
	mask := new(big.Int).SetUint64(fieldRadix - 1)
	for i := 0; i < 5; i++ {
		out[i].And(r, mask)
		r.Rsh(r, 51)
	}
	carry := new(big.Int).Mul(out[5], big.NewInt(19))
	for i := 0; i < 5; i++ {
		carry.Add(carry, c[i]).Sub(carry, out[i]).Rsh(carry, 51)
		if i < 4 {
			out[6+i].Set(carry)
		}
	}
	if carry.Cmp(out[5]) != 0 {
		return fmt.Errorf("inconsistent exact field carry")
	}
	return nil
}

func init() { solver.RegisterHint(exactFieldHint, exactProductEqualHint) }
