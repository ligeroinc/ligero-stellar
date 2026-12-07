package main

import (
	"fmt"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"math/big"
)

type nativePoint struct{ X, Y *big.Int }

func nativeIdentity() nativePoint { return nativePoint{big.NewInt(0), big.NewInt(1)} }
func mod(v *big.Int) *big.Int     { return new(big.Int).Mod(v, fieldModulus) }
func nativeAdd(a, b nativePoint) nativePoint {
	xx := mod(new(big.Int).Mul(a.X, b.X))
	yy := mod(new(big.Int).Mul(a.Y, b.Y))
	xy := mod(new(big.Int).Mul(a.X, b.Y))
	yx := mod(new(big.Int).Mul(a.Y, b.X))
	v := mod(new(big.Int).Mul(curveD, mod(new(big.Int).Mul(xx, yy))))
	dx := new(big.Int).ModInverse(mod(new(big.Int).Add(big.NewInt(1), v)), fieldModulus)
	dy := new(big.Int).ModInverse(mod(new(big.Int).Sub(big.NewInt(1), v)), fieldModulus)
	if dx == nil || dy == nil {
		return nativePoint{big.NewInt(0), big.NewInt(0)}
	}
	return nativePoint{mod(new(big.Int).Mul(new(big.Int).Add(xy, yx), dx)), mod(new(big.Int).Mul(new(big.Int).Add(yy, xx), dy))}
}
func nativeMul(p nativePoint, k *big.Int) nativePoint {
	r := nativeIdentity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = nativeAdd(r, r)
		if k.Bit(i) == 1 {
			r = nativeAdd(r, p)
		}
	}
	return r
}
func limbsInteger(in []*big.Int, bits uint) *big.Int {
	v := new(big.Int)
	for i := len(in) - 1; i >= 0; i-- {
		v.Lsh(v, bits).Add(v, in[i])
	}
	return v
}
func setLimbs(v *big.Int, out []*big.Int, bits uint) {
	v = new(big.Int).Set(v)
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), bits), big.NewInt(1))
	for _, x := range out {
		x.And(v, mask)
		v.Rsh(v, bits)
	}
}
func setPoint(p nativePoint, out []*big.Int) { setLimbs(p.X, out[:5], 51); setLimbs(p.Y, out[5:], 51) }
func pointDoubleHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 10 || len(out) != 10 {
		return fmt.Errorf("doublehint shape")
	}
	p := nativePoint{limbsInteger(in[:5], 51), limbsInteger(in[5:], 51)}
	setPoint(nativeAdd(p, p), out)
	return nil
}
func pointAddHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 20 || len(out) != 10 {
		return fmt.Errorf("addhint shape")
	}
	a := nativePoint{limbsInteger(in[:5], 51), limbsInteger(in[5:10], 51)}
	b := nativePoint{limbsInteger(in[10:15], 51), limbsInteger(in[15:], 51)}
	setPoint(nativeAdd(a, b), out)
	return nil
}
func subgroupPreimageHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 10 || len(out) != 10 {
		return fmt.Errorf("subgrouphint shape")
	}
	a := nativePoint{limbsInteger(in[:5], 51), limbsInteger(in[5:], 51)}
	setPoint(nativeMul(a, new(big.Int).ModInverse(big.NewInt(8), scalarOrder)), out)
	return nil
}
func decompress(n *big.Int) (nativePoint, error) {
	n = new(big.Int).Set(n)
	sign := n.Bit(255)
	n.SetBit(n, 255, 0)
	if n.Cmp(fieldModulus) >= 0 {
		return nativePoint{}, fmt.Errorf("noncanonical encodedpoint")
	}
	yy := mod(new(big.Int).Mul(n, n))
	den := mod(new(big.Int).Add(new(big.Int).Mul(curveD, yy), big.NewInt(1)))
	inv := new(big.Int).ModInverse(den, fieldModulus)
	if inv == nil {
		return nativePoint{}, fmt.Errorf("invalid encodedpointdenominator")
	}
	xx := mod(new(big.Int).Mul(new(big.Int).Sub(yy, big.NewInt(1)), inv))
	x := new(big.Int).ModSqrt(xx, fieldModulus)
	if x == nil {
		return nativePoint{}, fmt.Errorf("encodedpoint offcurve")
	}
	if x.Bit(0) != sign {
		x.Sub(fieldModulus, x)
	}
	if x.Cmp(fieldModulus) >= 0 {
		return nativePoint{}, fmt.Errorf("invalid zero x sign")
	}
	return nativePoint{x, n}, nil
}
func decompressXHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 256 || len(out) != 5 {
		return fmt.Errorf("decompresshint shape")
	}
	p, e := decompress(limbsInteger(in, 1))
	if e != nil {
		return e
	}
	setLimbs(p.X, out, 51)
	return nil
}
func reduceChallenge(api frontend.API, bits []frontend.Variable) []frontend.Variable {
	// Besides the paired carry bounds, the canonical scalar remainder must
	// fit in one native field element without wrapping.
	if api.Compiler().FieldBitLen() < 254 {
		panic("challenge reduction requires a large native field")
	}
	if len(bits) != 512 {
		panic("challenge digest requires512bits")
	}
	limbs := make([]frontend.Variable, 8)
	for i := range limbs {
		limbs[i] = api.FromBinary(bits[i*64 : (i+1)*64]...)
	}
	h, e := api.Compiler().NewHint(challengeReduceHint, 13, limbs...)
	if e != nil {
		panic(e)
	}
	reduced := api.ToBinary(h[0], 253)
	api.AssertIsLessOrEqual(h[0], new(big.Int).Sub(scalarOrder, big.NewInt(1)))
	var r [4]frontend.Variable
	for i := 0; i < 4; i++ {
		end := (i + 1) * 64
		if end > 253 {
			end = 253
		}
		r[i] = api.FromBinary(reduced[i*64 : end]...)
	}
	q := h[1:6]
	for i, v := range q {
		n := 64
		if i == 4 {
			n = 4
		}
		api.ToBinary(v, n)
	}
	order := make([]*big.Int, 4)
	for i := range order {
		order[i] = new(big.Int)
	}
	setLimbs(scalarOrder, order, 64)
	carry := append(append([]frontend.Variable{0}, h[6:]...), 0)
	// Pair adjacent radix-2^64 equations. Carries c1,c3,c5,c7 cancel
	// within their pairs; only c2,c4,c6 need range checks (c0=c8=0).
	// Each paired integer residual is <2^200, hence cannot wrap in Fr.
	// The individual equations still uniquely constrain every hint output.
	for i := 2; i < 8; i += 2 {
		api.ToBinary(carry[i], 70)
	}
	B := new(big.Int).Lsh(big.NewInt(1), 64)
	for i := 0; i < 8; i++ {
		var value frontend.Variable = carry[i]
		if i < 4 {
			value = api.Add(value, r[i])
		}
		for j := 0; j < 5; j++ {
			if i-j >= 0 && i-j < 4 {
				value = api.Add(value, api.Mul(q[j], order[i-j]))
			}
		}
		api.AssertIsEqual(value, api.Add(limbs[i], api.Mul(B, carry[i+1])))
	}
	return reduced
}
func challengeReduceHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 8 || len(out) != 13 {
		return fmt.Errorf("reductionhint shape")
	}
	n := limbsInteger(in, 64)
	q := new(big.Int)
	q.QuoRem(n, scalarOrder, out[0])
	setLimbs(q, out[1:6], 64)
	rr := make([]*big.Int, 4)
	ll := make([]*big.Int, 4)
	for i := range rr {
		rr[i] = new(big.Int)
		ll[i] = new(big.Int)
	}
	setLimbs(out[0], rr, 64)
	setLimbs(scalarOrder, ll, 64)
	carry := new(big.Int)
	for i := 0; i < 8; i++ {
		if i < 4 {
			carry.Add(carry, rr[i])
		}
		for j := 0; j < 5; j++ {
			if i-j >= 0 && i-j < 4 {
				carry.Add(carry, new(big.Int).Mul(out[j+1], ll[i-j]))
			}
		}
		carry.Sub(carry, in[i])
		if carry.Sign() < 0 {
			return fmt.Errorf("negative reductioncarry")
		}
		carry.Rsh(carry, 64)
		if i < 7 {
			out[6+i].Set(carry)
		}
	}
	if carry.Sign() != 0 {
		return fmt.Errorf("reductioncarry overflow")
	}
	return nil
}
func init() {
	solver.RegisterHint(pointDoubleHint, pointAddHint, subgroupPreimageHint, decompressXHint, challengeReduceHint)
}
