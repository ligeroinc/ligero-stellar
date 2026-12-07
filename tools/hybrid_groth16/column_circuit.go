package main

import (
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// ColumnParameters fixes the encoder and the number of supplied columns. The
// logical row width is Packing-Samples and the encoded width is 4*Packing.
type ColumnParameters struct {
	Packing    int    `json:"packing"`
	Samples    int    `json:"samples"`
	CosetShift string `json:"coset_shift,omitempty"`
}

func (p ColumnParameters) coset() fr.Element {
	if p.CosetShift == "5" {
		return columnScalar(5)
	}
	return columnScalar(1)
}

func columnScalePowers(values []fr.Element, shift fr.Element) {
	power := columnScalar(1)
	for i := range values {
		values[i].Mul(&values[i], &power)
		power.Mul(&power, &shift)
	}
}

func (p ColumnParameters) Validate(a *Matrix) error {
	if p.CosetShift != "" && p.CosetShift != "5" {
		return fmt.Errorf("unsupported encoding coset")
	}
	if p.Packing < 2 || p.Packing > 1<<26 || p.Packing&(p.Packing-1) != 0 || p.Samples < 1 || p.Samples >= p.Packing {
		return fmt.Errorf("require power-of-two packing in [2,2^26] and 0 < samples < packing")
	}
	if p.CosetShift != "" {
		shift := p.coset()
		var power fr.Element
		power.Exp(shift, big.NewInt(int64(4*p.Packing)))
		if power.IsOne() {
			return fmt.Errorf("encoding coset intersects message domain")
		}
	}
	if a == nil || a.Rows < 1 || a.Cols < 1 || uint64(len(a.Entries)) >= 1<<32 {
		return fmt.Errorf("missing or invalid fixed matrix")
	}
	for _, e := range a.Entries {
		if uint64(e.Row) >= uint64(a.Rows) || uint64(e.Col) >= uint64(a.Cols) {
			return fmt.Errorf("matrix entry outside declared dimensions")
		}
		// In the masked protocol all constraint residuals must carry positive
		// powers of r. An r^0 residual could otherwise cancel a precommitted mask.
		if p.CosetShift != "" && e.Row == 0 && !e.Value.IsZero() {
			return fmt.Errorf("masked column relation requires positive constraint exponents")
		}
	}
	return nil
}

// ColumnCircuit proves F=b[0]+sum_i s^(i+1)*E(sum_j s^(q*j)M_j)[J_i],
// where b=R(r)^T A and M[j][u]=b[1+j*(k-q)+u]. All unused message lanes
// are zero. A and the packing are fixed by the verification key.
//
// The public indices are range constrained. They need not be distinct for this
// algebraic identity; the composing Ligetron sampler enforces distinctness.
type ColumnCircuit struct {
	R, S, F             frontend.Variable   `gnark:",public"`
	Indices             []frontend.Variable `gnark:",public"`
	Quotient, Remainder []frontend.Variable
	Matrix              *Matrix          `gnark:"-"`
	Params              ColumnParameters `gnark:"-"`
}

func NewColumnCircuit(a *Matrix, p ColumnParameters) *ColumnCircuit {
	c := &ColumnCircuit{Matrix: a, Params: p}
	if p.Packing > p.Samples && p.Samples > 0 {
		c.Indices = make([]frontend.Variable, p.Samples)
		c.Quotient = make([]frontend.Variable, p.Packing-p.Samples)
		c.Remainder = make([]frontend.Variable, p.Samples)
	}
	return c
}

func columnIdentityHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) != 1 || len(outputs) != 1 {
		return fmt.Errorf("invalid column identity hint arity")
	}
	outputs[0].Set(inputs[0])
	return nil
}

func init() { solver.RegisterHint(columnIdentityHint) }

// Materializing every four FFT stages bounds linear-expression growth. Every
// hinted wire is constrained equal to its source, so the hint is not trusted.
func columnWire(api frontend.API, v frontend.Variable) frontend.Variable {
	if _, ok := api.Compiler().ConstantValue(v); ok {
		return v
	}
	out, err := api.Compiler().NewHint(columnIdentityHint, 1, v)
	if err != nil {
		panic(err)
	}
	api.AssertIsEqual(out[0], v)
	return out[0]
}

func columnInteger(x fr.Element) *big.Int { return x.BigInt(new(big.Int)) }

func columnScalar(x uint64) fr.Element {
	var out fr.Element
	out.SetUint64(x)
	return out
}

// These are the exact order-2^28 roots used by Ligetron's message and codeword
// domains. They are intentionally different roots, not gnark's FFT defaults.
func columnRootUncached(n int, message bool) fr.Element {
	var root fr.Element
	if message {
		root.SetString("1748695177688661943023146337482803886740723238769601073607632802312037301404")
	} else {
		root.SetString("2037444462055058054189478067370099086220733342011840546702672064072905551290")
	}
	root.Exp(root, new(big.Int).SetUint64(uint64((1<<28)/n)))
	return root
}

func columnFFTCircuit(api frontend.API, in []frontend.Variable, omega fr.Element) []frontend.Variable {
	n := len(in)
	lg := bits.Len(uint(n)) - 1
	a := make([]frontend.Variable, n)
	for i := range a {
		a[int(bits.Reverse64(uint64(i))>>(64-lg))] = in[i]
	}
	for stage, size := 1, 2; size <= n; stage, size = stage+1, size*2 {
		var step fr.Element
		step.Exp(omega, new(big.Int).SetUint64(uint64(n/size)))
		for base := 0; base < n; base += size {
			w := columnScalar(1)
			for j := 0; j < size/2; j++ {
				u := a[base+j]
				v := api.Mul(a[base+j+size/2], columnInteger(w))
				a[base+j] = api.Add(u, v)
				a[base+j+size/2] = api.Sub(u, v)
				w.Mul(&w, &step)
			}
		}
		if stage%4 == 0 && size < n {
			for i := range a {
				a[i] = columnWire(api, a[i])
			}
		}
	}
	return a
}

func columnZeroPad(a []frontend.Variable, n int) []frontend.Variable {
	out := make([]frontend.Variable, n)
	for i := range out {
		out[i] = 0
	}
	copy(out, a)
	return out
}

func columnHorner(api frontend.API, a []frontend.Variable, x frontend.Variable) frontend.Variable {
	var out frontend.Variable = 0
	for i := len(a) - 1; i >= 0; i-- {
		out = api.Add(api.Mul(out, x), a[i])
	}
	return out
}

func columnPower(api frontend.API, x frontend.Variable, exponent int) frontend.Variable {
	var out frontend.Variable = 1
	for exponent > 0 {
		if exponent&1 != 0 {
			out = api.Mul(out, x)
		}
		exponent >>= 1
		if exponent != 0 {
			x = api.Mul(x, x)
		}
	}
	return out
}

// foldedMessage shares r powers across every matrix coefficient. Constant A
// coefficients are linear operations; only each nonempty b column multiplied
// by its row weight costs a multiplication (the first row has weight one).
func (c *ColumnCircuit) foldedMessage(api frontend.API) ([]frontend.Variable, frontend.Variable) {
	a, p := c.Matrix, c.Params
	ell := p.Packing - p.Samples
	rp := make([]frontend.Variable, a.Rows)
	rp[0] = 1
	if len(rp) > 1 {
		rp[1] = c.R
	}
	for i := 2; i < len(rp); i++ {
		rp[i] = api.Mul(rp[i-1], c.R)
	}
	rows := (a.Cols - 1 + ell - 1) / ell
	weights := make([]frontend.Variable, rows)
	if rows > 0 {
		weights[0] = 1
	}
	if rows > 1 {
		weights[1] = columnPower(api, c.S, p.Samples)
		for i := 2; i < rows; i++ {
			weights[i] = api.Mul(weights[i-1], weights[1])
		}
	}
	// A compact CSC permutation avoids a frontend expression per matrix column.
	offsets := make([]uint32, a.Cols+1)
	for _, e := range a.Entries {
		offsets[int(e.Col)+1]++
	}
	for i := 1; i < len(offsets); i++ {
		offsets[i] += offsets[i-1]
	}
	cursor := append([]uint32(nil), offsets[:a.Cols]...)
	entries := make([]uint32, len(a.Entries))
	for i, e := range a.Entries {
		entries[cursor[e.Col]] = uint32(i)
		cursor[e.Col]++
	}
	lanes := make([][]frontend.Variable, ell)
	for i := range lanes {
		lanes[i] = make([]frontend.Variable, 0, rows)
	}
	var affine frontend.Variable = 0
	for col := 0; col < a.Cols; col++ {
		start, end := offsets[col], offsets[col+1]
		if start == end {
			continue
		}
		terms := make([]frontend.Variable, 0, end-start)
		for _, index := range entries[start:end] {
			e := &a.Entries[index]
			terms = append(terms, api.Mul(columnInteger(e.Value), rp[e.Row]))
		}
		value := terms[0]
		if len(terms) > 1 {
			value = api.Add(terms[0], terms[1], terms[2:]...)
		}
		if col == 0 {
			affine = value
			continue
		}
		row, lane := (col-1)/ell, (col-1)%ell
		lanes[lane] = append(lanes[lane], api.Mul(value, weights[row]))
	}
	folded := make([]frontend.Variable, ell)
	for i, terms := range lanes {
		switch len(terms) {
		case 0:
			folded[i] = 0
		case 1:
			folded[i] = columnWire(api, terms[0])
		default:
			folded[i] = columnWire(api, api.Add(terms[0], terms[1], terms[2:]...))
		}
	}
	return folded, affine
}

func (c *ColumnCircuit) Define(api frontend.API) error {
	if err := c.Params.Validate(c.Matrix); err != nil {
		return err
	}
	p := c.Params
	if len(c.Indices) != p.Samples || len(c.Quotient) != p.Packing-p.Samples || len(c.Remainder) != p.Samples {
		return fmt.Errorf("invalid column circuit witness dimensions")
	}
	api.AssertIsDifferent(c.R, 0)
	api.AssertIsDifferent(c.S, 0)
	folded, affine := c.foldedMessage(api)
	xs := make([]frontend.Variable, p.Samples)
	omega := columnRoot(4*p.Packing, false)
	indexBits := bits.Len(uint(4*p.Packing)) - 1
	for i, index := range c.Indices {
		bs := api.ToBinary(index, indexBits)
		var x frontend.Variable = columnInteger(p.coset())
		factor := omega
		for _, b := range bs {
			one := columnScalar(1)
			var delta fr.Element
			delta.Sub(&factor, &one)
			x = api.Mul(x, api.Add(1, api.Mul(b, columnInteger(delta))))
			factor.Square(&factor)
		}
		xs[i] = x
	}
	// P(X) vanishes at precisely the supplied points (including multiplicities).
	vanishing := []frontend.Variable{1}
	for _, x := range xs {
		next := make([]frontend.Variable, len(vanishing)+1)
		next[0] = api.Neg(api.Mul(x, vanishing[0]))
		for j := 1; j < len(vanishing); j++ {
			next[j] = api.Sub(vanishing[j-1], api.Mul(x, vanishing[j]))
		}
		next[len(vanishing)] = 1
		vanishing = next
	}
	messageRoot := columnRoot(p.Packing, true)
	pe := columnFFTCircuit(api, columnZeroPad(vanishing, p.Packing), messageRoot)
	for i := range pe {
		pe[i] = columnWire(api, pe[i])
	}
	qe := columnFFTCircuit(api, columnZeroPad(c.Quotient, p.Packing), messageRoot)
	ue := columnFFTCircuit(api, columnZeroPad(c.Remainder, p.Packing), messageRoot)
	// deg(f), deg(PQ+U) < k. Equality at all k distinct message-domain
	// points is therefore an exact polynomial identity, with no random check.
	// Adding the R1C directly avoids an unnecessary product output wire.
	bp := &constraint.BlueprintGenericR1C{}
	bid := api.Compiler().AddBlueprint(bp)
	for j := 0; j < p.Packing; j++ {
		var bj frontend.Variable = 0
		if j < len(folded) {
			bj = folded[j]
		}
		row := constraint.R1C{
			L: api.Compiler().ToCanonicalVariable(pe[j]).(constraint.LinearExpression),
			R: api.Compiler().ToCanonicalVariable(qe[j]).(constraint.LinearExpression),
			O: api.Compiler().ToCanonicalVariable(api.Sub(bj, ue[j])).(constraint.LinearExpression),
		}
		var calldata []uint32
		bp.CompressR1C(&row, &calldata)
		api.Compiler().AddInstruction(bid, calldata)
	}
	evaluations := make([]frontend.Variable, len(xs))
	for i, x := range xs {
		evaluations[i] = columnHorner(api, c.Remainder, x)
	}
	api.AssertIsEqual(api.Add(affine, api.Mul(columnHorner(api, evaluations, c.S), c.S)), c.F)
	return nil
}

func ColumnPublicWitness(p ColumnParameters, r, s, f *big.Int, indices []uint32) (witness.Witness, error) {
	if len(indices) != p.Samples {
		return nil, fmt.Errorf("expected %d column indices", p.Samples)
	}
	a := &ColumnCircuit{R: r, S: s, F: f, Indices: make([]frontend.Variable, len(indices))}
	for i, index := range indices {
		if uint64(index) >= uint64(4*p.Packing) {
			return nil, fmt.Errorf("column index %d outside encoded domain", index)
		}
		a.Indices[i] = index
	}
	return frontend.NewWitness(a, ecc.BN254.ScalarField(), frontend.PublicOnly())
}
