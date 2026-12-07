package main

import (
	"fmt"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	csbn "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"math/big"
)

var publicOrder = []string{"Ax0", "Ax1", "Ay0", "Ay1", "R0", "R1", "S0", "S1", "M0", "M1"}
var scalarOrder = mustBig("7237005577332262213973186563042994240857116359379907606001950938285454250989")
var curveD = mustBig("37095705934669439343138083508754565189542113879843219016388785533085940283555")
var baseX = mustBig("15112221349535400772501151409588531511454012693041857206046113283949847762202")
var baseY = mustBig("46316835694926478169428394003475163141307993866256225615783033603165251855960")

func mustBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic(s)
	}
	return v
}
func fieldText(v fr.Element) string { return v.BigInt(new(big.Int)).String() }

type StrictCircuit struct {
	V [10]frontend.Variable `gnark:",public"`
}
type point struct{ X, Y fe }

func (f *field) identity() point { return point{f.constant(big.NewInt(0)), f.constant(big.NewInt(1))} }
func (f *field) onCurve(p point) {
	xx := f.mul(p.X, p.X)
	yy := f.mul(p.Y, p.Y)
	f.assertEqual(f.sub(yy, xx), f.add(f.constant(big.NewInt(1)), f.mul(f.constant(curveD), f.mul(xx, yy))))
}
func (f *field) pointSelect(bit frontend.Variable, a, b point) point {
	return point{f.selectFE(bit, a.X, b.X), f.selectFE(bit, a.Y, b.Y)}
}
func (f *field) pointEqual(a, b point) { f.assertEqual(a.X, b.X); f.assertEqual(a.Y, b.Y) }
func (f *field) hintedPoint(fn solver.Hint, in ...frontend.Variable) point {
	h, e := f.api.Compiler().NewHint(fn, 10, in...)
	if e != nil {
		panic(e)
	}
	var p point
	copy(p.X[:], h[:5])
	copy(p.Y[:], h[5:])
	f.bitsCanonical(p.X)
	f.bitsCanonical(p.Y)
	return p
}
func (f *field) double(p point) point {
	in := append(append([]frontend.Variable{}, p.X[:]...), p.Y[:]...)
	r := f.hintedPoint(pointDoubleHint, in...)
	xx := f.mul(p.X, p.X)
	yy := f.mul(p.Y, p.Y)
	xy := f.mul(p.X, p.Y)
	den := f.sub(yy, xx)
	f.assertProductEqual(r.X, den, f.add(xy, xy))
	f.assertProductEqual(r.Y, f.sub(f.constant(big.NewInt(2)), den), f.add(xx, yy))
	return r
}
func (f *field) addPoint(p, q point) point {
	in := append(append(append(append([]frontend.Variable{}, p.X[:]...), p.Y[:]...), q.X[:]...), q.Y[:]...)
	r := f.hintedPoint(pointAddHint, in...)
	xx := f.mul(p.X, q.X)
	yy := f.mul(p.Y, q.Y)
	v := f.mul(f.constant(curveD), f.mul(xx, yy))
	numx := f.add(f.mul(p.X, q.Y), f.mul(p.Y, q.X))
	f.assertProductEqual(r.X, f.add(f.constant(big.NewInt(1)), v), numx)
	f.assertProductEqual(r.Y, f.sub(f.constant(big.NewInt(1)), v), f.add(xx, yy))
	return r
}
func (f *field) tableSelect(t []point, bits []frontend.Variable) point {
	for _, bit := range bits {
		next := make([]point, len(t)/2)
		for i := range next {
			next[i] = f.pointSelect(bit, t[2*i+1], t[2*i])
		}
		t = next
	}
	return t[0]
}
func (f *field) scalarMul(p point, bits []frontend.Variable) point {
	return f.scalarMulWindow(p, bits, 4)
}

func (f *field) scalarMulWindow(p point, bits []frontend.Variable, width int) point {
	n := (len(bits) + width - 1) / width * width
	bs := make([]frontend.Variable, n)
	for i := range bs {
		bs[i] = 0
	}
	copy(bs, bits)
	table := make([]point, 1<<width)
	table[0] = f.identity()
	table[1] = p
	for i := 2; i < 1<<width; i++ {
		if i%2 == 0 {
			table[i] = f.double(table[i/2])
		} else {
			table[i] = f.addPoint(table[i-1], p)
		}
	}
	var r point
	for i := n - width; i >= 0; i -= width {
		v := f.tableSelect(table, bs[i:i+width])
		if i == n-width {
			r = v
		} else {
			for j := 0; j < width; j++ {
				r = f.double(r)
			}
			r = f.addPoint(r, v)
		}
	}
	return r
}
func (f *field) scalarBase(bits []frontend.Variable) point {
	return f.scalarBaseWindow(bits, 8)
}

func (f *field) scalarBaseWindow(bits []frontend.Variable, width int) point {
	n := (len(bits) + width - 1) / width * width
	bs := make([]frontend.Variable, n)
	for i := range bs {
		bs[i] = 0
	}
	copy(bs, bits)
	base := nativePoint{new(big.Int).Set(baseX), new(big.Int).Set(baseY)}
	r := f.identity()
	for i := 0; i < n; i += width {
		table := make([]point, 1<<width)
		p := nativeIdentity()
		for j := 0; j < 1<<width; j++ {
			table[j] = point{f.constant(p.X), f.constant(p.Y)}
			p = nativeAdd(p, base)
		}
		v := f.constantTableSelect(table, bs[i:i+width])
		if i == 0 {
			r = v
		} else {
			r = f.addPoint(r, v)
		}
		for j := 0; j < width; j++ {
			base = nativeAdd(base, base)
		}
	}
	return r
}
func (c *StrictCircuit) Define(api frontend.API) error {
	f := newField(api)
	var pairs [5][]frontend.Variable
	for i := 0; i < 5; i++ {
		pairs[i] = append(api.ToBinary(c.V[2*i], 128), api.ToBinary(c.V[2*i+1], 128)...)
	}
	api.AssertIsEqual(pairs[0][255], 0)
	api.AssertIsEqual(pairs[1][255], 0)
	A := point{f.fromBits(pairs[0][:255]), f.fromBits(pairs[1][:255])}
	f.onCurve(A)
	f.assertNotZero(A.X)
	// Prime-subgroup membership: A is in image [8] of the complete Edwards
	// group of order8L. Q is a constrained on-curve witness, not a subgroup hint.
	in := append(append([]frontend.Variable{}, A.X[:]...), A.Y[:]...)
	Q := f.hintedPoint(subgroupPreimageHint, in...)
	f.onCurve(Q)
	f.pointEqual(f.double(f.double(f.double(Q))), A)
	// Bind compressed R's y and sign to a canonical on-curve point.
	ry := f.fromBits(pairs[2][:255])
	rh, e := api.Compiler().NewHint(decompressXHint, 5, pairs[2]...)
	if e != nil {
		return e
	}
	var rx fe
	copy(rx[:], rh)
	rxb := f.bitsCanonical(rx)
	api.AssertIsEqual(rxb[0], pairs[2][255])
	R := point{rx, ry}
	f.onCurve(R)
	for i := 253; i < 256; i++ {
		api.AssertIsEqual(pairs[3][i], 0)
	}
	S := api.FromBinary(pairs[3][:253]...)
	api.AssertIsLessOrEqual(S, new(big.Int).Sub(scalarOrder, big.NewInt(1)))
	// Enc(A) uses canonical y and the low bit of canonical x.
	encA := append(append([]frontend.Variable{}, pairs[1][:255]...), pairs[0][0])
	hashInput := append(append(append([]frontend.Variable{}, pairs[2]...), encA...), pairs[4]...)
	digest := sha512Fixed96(api, hashInput)
	hbits := reduceChallenge(api, digest)
	// Uncofactored equation; with A and B prime-subgroup, valid R is also prime.
	f.pointEqual(f.scalarBase(pairs[3][:253]), f.addPoint(R, f.scalarMul(A, hbits)))
	return nil
}
func compileCircuit() (*csbn.R1CS, error) {
	cs, e := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &StrictCircuit{})
	if e != nil {
		return nil, e
	}
	typed, ok := cs.(*csbn.R1CS)
	if !ok {
		return nil, fmt.Errorf("expected BN254 R1CS")
	}
	if typed.GetNbPublicVariables() != 11 || typed.GetNbSecretVariables() != 0 {
		return nil, fmt.Errorf("unexpected public input shape")
	}
	return typed, nil
}
func canonicalScalar(s string) (fr.Element, error) {
	var out fr.Element
	if len(s) == 0 || len(s) > 78 || (len(s) > 1 && s[0] == '0') {
		return out, fmt.Errorf("noncanonical decimal scalar")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return out, fmt.Errorf("noncanonical decimal scalar")
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Sign() < 0 || n.Cmp(fr.Modulus()) >= 0 {
		return out, fmt.Errorf("scalar outside BN254 Fr")
	}
	out.SetBigInt(n)
	return out, nil
}

type Input map[string]string

func (i Input) values() ([]fr.Element, error) {
	if len(i) != len(publicOrder) {
		return nil, fmt.Errorf("input requires exactly %v", publicOrder)
	}
	out := make([]fr.Element, len(publicOrder))
	for n, k := range publicOrder {
		s, ok := i[k]
		if !ok {
			return nil, fmt.Errorf("missing %s", k)
		}
		v, e := canonicalScalar(s)
		if e != nil {
			return nil, e
		}
		if v.BigInt(new(big.Int)).BitLen() > 128 {
			return nil, fmt.Errorf("%s exceeds128bits", k)
		}
		out[n] = v
	}
	return out, nil
}
func (i Input) witness() (*StrictCircuit, []string, error) {
	v, e := i.values()
	if e != nil {
		return nil, nil, e
	}
	c := &StrictCircuit{}
	pub := make([]string, 10)
	for n := range v {
		c.V[n] = v[n]
		pub[n] = fieldText(v[n])
	}
	return c, pub, nil
}
func curveDescription() map[string]any {
	return map[string]any{"name": "Ed25519", "p": fieldModulus.String(), "d": curveD.String(), "subgroup_order": scalarOrder.String(), "cofactor": 8, "hash": "RFC8032 SHA512(EncR || EncA || message32)", "message": "exactly32bytes; public M0,M1 encode little-endian 128bit chunks", "acceptance": "canonical points and S<L; nonidentity prime-subgroup A; uncofactored equation implies prime-subgroup R"}
}
