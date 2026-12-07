package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// RecursiveRelation is fixed by the recursive verification key. In particular,
// this circuit proves the public statement in this trusted relation, not an
// arbitrary relation identifier supplied by a proof.
type RecursiveRelation struct {
	Schema           string `json:"schema"`
	ID               string `json:"id"`
	ProgramHash      string `json:"program_hash"`
	Packing          int    `json:"packing_size"`
	Codeword         int    `json:"codeword_size"`
	Samples          int    `json:"sample_size"`
	Security         int    `json:"security_level"`
	RelationRows     int    `json:"relation_rows"`
	Columns          int    `json:"columns"`
	Layout           []int  `json:"layout"`
	Statement        string `json:"statement"`
	MatrixDigest     string `json:"matrix_digest"`
	VKDigest         string `json:"vk_digest"`
	Hash             string `json:"hash"`
	PublicInputCount int    `json:"public_input_count,omitempty"`
	Masking          string `json:"masking,omitempty"`
	CosetShift       string `json:"coset_shift,omitempty"`
}

func (r *RecursiveRelation) Masked() bool { return r.Schema == "ligetron.hybrid.columns.relation.v4" }
func (r *RecursiveRelation) CommittedRows() int {
	if r.Masked() {
		return r.PhysicalRows() + 3
	}
	return r.PhysicalRows()
}
func (r *RecursiveRelation) coset() fr.Element {
	return (ColumnParameters{CosetShift: r.CosetShift}).coset()
}
func (r *RecursiveRelation) responseLengths() []int {
	degree := 2*r.Packing - 1
	if r.Masked() {
		degree++
	}
	return []int{r.Packing, degree, degree}
}

func (r *RecursiveRelation) PublicArity() int { return 3 + r.Samples + r.PublicInputCount }
func (r *RecursiveRelation) PhysicalRows() int {
	n := 0
	for _, kind := range r.Layout {
		n += kind
	}
	return n
}
func (r *RecursiveRelation) Validate() error {
	if r.Masked() {
		if r.Masking != "coset3-v1" || r.CosetShift != "5" {
			return fmt.Errorf("invalid masked column encoding")
		}
	} else if r.Masking != "" || r.CosetShift != "" {
		return fmt.Errorf("legacy relation cannot select masking or coset")
	}
	if r.Hash != "poseidon1" {
		return fmt.Errorf("recursive verifier requires Poseidon1")
	}
	if r.Schema == "ligetron.hybrid.columns.relation.v2" {
		if r.PublicInputCount != 0 {
			return fmt.Errorf("v2 relation cannot have application public inputs")
		}
	} else if r.Schema == "ligetron.hybrid.columns.relation.v3" || r.Masked() {
		if r.PublicInputCount < 1 || r.PublicInputCount > 64 || r.PublicInputCount > r.RelationRows {
			return fmt.Errorf("invalid reusable public input count")
		}
	} else {
		return fmt.Errorf("unsupported columns relation schema")
	}
	if r.Packing < 2 || r.Packing > 1<<26 || r.Packing&(r.Packing-1) != 0 || r.Codeword != 4*r.Packing || r.Samples < 1 || r.Samples >= r.Packing {
		return fmt.Errorf("invalid recursive encoder parameters")
	}
	if r.Masked() {
		var power fr.Element
		power.Exp(r.coset(), big.NewInt(int64(r.Codeword)))
		if power.IsOne() {
			return fmt.Errorf("encoding coset intersects message domain")
		}
	}
	if len(r.Layout) == 0 || r.RelationRows < 1 || r.Statement == "" {
		return fmt.Errorf("missing trusted relation data")
	}
	for _, kind := range r.Layout {
		if kind != 1 && kind != 3 {
			return fmt.Errorf("invalid witness schedule")
		}
	}
	if r.Columns != 1+r.PhysicalRows()*(r.Packing-r.Samples) {
		return fmt.Errorf("relation columns do not match witness schedule")
	}
	for _, digest := range []string{r.ID, r.ProgramHash, r.MatrixDigest, r.VKDigest} {
		if len(digest) != 64 {
			return fmt.Errorf("invalid relation digest")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return fmt.Errorf("invalid relation digest: %w", err)
		}
	}
	expected, err := r.expectedID()
	if err != nil {
		return err
	}
	if expected != r.ID {
		return fmt.Errorf("trusted relation manifest digest mismatch")
	}
	return nil
}

// RecursiveCircuit verifies only the Ligetron component. Its public tuple must
// also be verified against the separately trusted column-companion Groth16 key.
// No verification result, transcript challenge, or sampled test is delegated to
// an unconstrained host computation.
type RecursiveCircuit struct {
	R, S, F            frontend.Variable   `gnark:",public"`
	Indices            []frontend.Variable `gnark:",public"`
	PublicInputs       []frontend.Variable `gnark:",public"`
	Stage1Root         frontend.Variable
	Instance           frontend.Variable
	Response           [3][]frontend.Variable
	Coefficients       [3][]frontend.Variable
	WitnessColumns     []frontend.Variable
	MaskColumns        []frontend.Variable
	CoefficientColumns []frontend.Variable
	Siblings           [][]frontend.Variable
	Relation           *RecursiveRelation `gnark:"-"`
}

func NewRecursiveCircuit(r *RecursiveRelation) *RecursiveCircuit {
	c := &RecursiveCircuit{Relation: r}
	c.Indices = make([]frontend.Variable, r.Samples)
	c.PublicInputs = make([]frontend.Variable, r.PublicInputCount)
	c.WitnessColumns = make([]frontend.Variable, r.Samples*r.PhysicalRows())
	if r.Masked() {
		c.MaskColumns = make([]frontend.Variable, 3*r.Samples)
	}
	c.CoefficientColumns = make([]frontend.Variable, len(c.WitnessColumns))
	lengths := r.responseLengths()
	for i, n := range lengths {
		c.Coefficients[i] = make([]frontend.Variable, n)
		c.Response[i] = make([]frontend.Variable, r.Codeword)
	}
	c.Siblings = make([][]frontend.Variable, r.Samples)
	for i := range c.Siblings {
		c.Siblings[i] = make([]frontend.Variable, bits.Len(uint(r.Codeword))-1)
	}
	return c
}

func recursiveQuotientHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) != 2 || len(outputs) != 2 || inputs[1].Sign() <= 0 {
		return fmt.Errorf("invalid sampler division hint")
	}
	outputs[0].QuoRem(inputs[0], inputs[1], outputs[1])
	return nil
}
func init() { solver.RegisterHint(recursiveQuotientHint) }

// Integer reduction of a canonical field element, with an upper-end condition
// that rules out an alternative quotient whose product wraps around Fr.
func recursiveModulo(api frontend.API, h frontend.Variable, m int) frontend.Variable {
	result, err := api.Compiler().NewHint(recursiveQuotientHint, 2, h, m)
	if err != nil {
		panic(err)
	}
	quotient, remainder := result[0], result[1]
	max := new(big.Int).Sub(fr.Modulus(), big.NewInt(1))
	qmax, rmax := new(big.Int), new(big.Int)
	qmax.QuoRem(max, big.NewInt(int64(m)), rmax)
	api.ToBinary(quotient, qmax.BitLen())
	api.AssertIsLessOrEqual(quotient, qmax)
	api.ToBinary(remainder, bits.Len(uint(m-1)))
	api.AssertIsLessOrEqual(remainder, m-1)
	api.AssertIsLessOrEqual(api.Mul(api.IsZero(api.Sub(quotient, qmax)), remainder), rmax)
	api.AssertIsEqual(api.Add(api.Mul(quotient, m), remainder), h)
	return remainder
}

func recursiveSampler(api frontend.API, state frontend.Variable, n, q int, indices []frontend.Variable) [][]frontend.Variable {
	indexBits := make([][]frontend.Variable, q)
	lg := bits.Len(uint(n)) - 1
	for i := range indices {
		indexBits[i] = api.ToBinary(indices[i], lg)
		if i > 0 {
			api.ToBinary(api.Sub(indices[i], indices[i-1], 1), lg)
		}
	}
	keys := make([]frontend.Variable, 0, q)
	replacements := make([]frontend.Variable, 0, q)
	for i := 0; i < q; i++ {
		h := Poseidon1Hash(api, PoseidonDomainSample, []frontend.Variable{state, i})
		key := recursiveModulo(api, h, n-i)
		var selected frontend.Variable = key
		var last frontend.Variable = n - i - 1
		for j := range keys {
			selected = api.Select(api.IsZero(api.Sub(key, keys[j])), replacements[j], selected)
			last = api.Select(api.IsZero(api.Sub(n-i-1, keys[j])), replacements[j], last)
		}
		keys = append(keys, key)
		replacements = append(replacements, last)
		// Sparse Fisher-Yates selects q unique values. Sorted public indices
		// have q unique entries; membership therefore establishes exact equality.
		var product frontend.Variable = 1
		for _, index := range indices {
			product = api.Mul(product, api.Sub(selected, index))
		}
		api.AssertIsEqual(product, 0)
	}
	return indexBits
}

func (c *RecursiveCircuit) transcript(api frontend.API) (frontend.Variable, frontend.Variable, [][]frontend.Variable) {
	r := c.Relation
	prefix := Poseidon1HashBytesNative(PoseidonDomainRelation, []byte(r.ID))
	var boundPrefix frontend.Variable = columnInteger(prefix)
	if r.PublicInputCount > 0 {
		inputs := []frontend.Variable{boundPrefix, r.PublicInputCount}
		inputs = append(inputs, c.PublicInputs...)
		boundPrefix = Poseidon1Hash(api, PoseidonDomainPublicInputs, inputs)
	}
	state1 := Poseidon1Hash(api, PoseidonDomainStage1, []frontend.Variable{boundPrefix, c.Stage1Root})
	challengeR := Poseidon1Hash(api, PoseidonDomainR, []frontend.Variable{state1})
	code := Poseidon1Hash(api, PoseidonDomainCode, []frontend.Variable{state1})
	quadratic := Poseidon1Hash(api, PoseidonDomainQuadratic, []frontend.Variable{state1})
	api.AssertIsEqual(c.R, challengeR)
	api.AssertIsDifferent(c.R, 0)
	api.AssertIsDifferent(code, 0)
	api.AssertIsDifferent(quadratic, 0)
	inputs := make([]frontend.Variable, 0, 1+3*(1+r.Codeword))
	inputs = append(inputs, state1)
	for _, row := range c.Response {
		inputs = append(inputs, len(row))
		inputs = append(inputs, row...)
	}
	state2 := Poseidon1Hash(api, PoseidonDomainTests, inputs)
	indexBits := recursiveSampler(api, state2, r.Codeword, r.Samples, c.Indices)
	inputs = make([]frontend.Variable, 0, 3+len(c.CoefficientColumns))
	inputs = append(inputs, state2, c.Instance, len(c.CoefficientColumns))
	inputs = append(inputs, c.CoefficientColumns...)
	state3 := Poseidon1Hash(api, PoseidonDomainCoefficients, inputs)
	challengeS := Poseidon1Hash(api, PoseidonDomainS, []frontend.Variable{state3})
	api.AssertIsEqual(c.S, challengeS)
	api.AssertIsDifferent(c.S, 0)
	return code, quadratic, indexBits
}

func (c *RecursiveCircuit) openings(api frontend.API, indexBits [][]frontend.Variable) {
	q, m := c.Relation.Samples, c.Relation.PhysicalRows()
	column := make([]frontend.Variable, c.Relation.CommittedRows())
	for sample := 0; sample < q; sample++ {
		for row := 0; row < m; row++ {
			column[row] = c.WitnessColumns[row*q+sample]
		}
		if c.Relation.Masked() {
			for row := 0; row < 3; row++ {
				column[m+row] = c.MaskColumns[row*q+sample]
			}
		}
		value := Poseidon1Hash(api, PoseidonDomainColumn, column)
		for level, bit := range indexBits[sample] {
			left := api.Select(bit, c.Siblings[sample][level], value)
			right := api.Select(bit, value, c.Siblings[sample][level])
			value = Poseidon1Compress(api, left, right, PoseidonDomainNode)
		}
		api.AssertIsEqual(value, c.Stage1Root)
	}
}

func recursiveDecodeSum(api frontend.API, coeff []frontend.Variable, k, ell int) frontend.Variable {
	omega := columnRoot(k, true)
	w := columnScalar(1)
	terms := make([]frontend.Variable, len(coeff))
	for j := range coeff {
		var weight fr.Element
		if j%k == 0 {
			weight.SetUint64(uint64(ell))
		} else {
			var num, den fr.Element
			num.Exp(w, big.NewInt(int64(ell)))
			one := columnScalar(1)
			num.Sub(&num, &one)
			den.Sub(&w, &one)
			weight.Div(&num, &den)
		}
		terms[j] = api.Mul(coeff[j], columnInteger(weight))
		w.Mul(&w, &omega)
	}
	return api.Add(terms[0], terms[1], terms[2:]...)
}
func (c *RecursiveCircuit) degreeAndMessage(api frontend.API) {
	r := c.Relation
	for row := range c.Response {
		coeff := columnZeroPad(c.Coefficients[row], r.Codeword)
		if r.Masked() {
			shift, power := r.coset(), columnScalar(1)
			for i := range c.Coefficients[row] {
				coeff[i] = api.Mul(coeff[i], columnInteger(power))
				power.Mul(&power, &shift)
			}
		}
		encoded := columnFFTCircuit(api, coeff, columnRoot(r.Codeword, false))
		for i := range encoded {
			api.AssertIsEqual(encoded[i], c.Response[row][i])
		}
	}
	folded := make([]frontend.Variable, r.Packing)
	for i := range folded {
		folded[i] = c.Coefficients[2][i]
		if i+r.Packing < len(c.Coefficients[2]) {
			folded[i] = api.Add(folded[i], c.Coefficients[2][i+r.Packing])
		}
	}
	decoded := columnFFTCircuit(api, folded, columnRoot(r.Packing, true))
	for i := 0; i < r.Packing-r.Samples; i++ {
		api.AssertIsEqual(decoded[i], 0)
	}
	api.AssertIsEqual(api.Add(recursiveDecodeSum(api, c.Coefficients[1], r.Packing, r.Packing-r.Samples), c.Instance), 0)
}
func (c *RecursiveCircuit) sampledTests(api frontend.API, code, quadratic frontend.Variable, indexBits [][]frontend.Variable) {
	r := c.Relation
	q, m := r.Samples, r.PhysicalRows()
	omega := columnRoot(r.Codeword, false)
	for sample, bs := range indexBits {
		var x frontend.Variable = columnInteger(r.coset())
		factor := omega
		for _, bit := range bs {
			one := columnScalar(1)
			var diff fr.Element
			diff.Sub(&factor, &one)
			x = api.Mul(x, api.Add(1, api.Mul(bit, columnInteger(diff))))
			factor.Square(&factor)
		}
		w := make([]frontend.Variable, m)
		linearTerms := make([]frontend.Variable, m)
		for row := 0; row < m; row++ {
			w[row] = c.WitnessColumns[row*q+sample]
			linearTerms[row] = api.Mul(w[row], c.CoefficientColumns[row*q+sample])
		}
		codeValue := api.Mul(code, columnHorner(api, w, code))
		linearValue := linearTerms[0]
		if len(linearTerms) > 1 {
			linearValue = api.Add(linearTerms[0], linearTerms[1], linearTerms[2:]...)
		}
		residuals := make([]frontend.Variable, 0, len(r.Layout))
		row := 0
		for _, kind := range r.Layout {
			if kind == 3 {
				residuals = append(residuals, api.Sub(api.Mul(w[row], w[row+1]), w[row+2]))
			}
			row += kind
		}
		quadraticValue := api.Mul(quadratic, columnHorner(api, residuals, quadratic))
		values := []frontend.Variable{codeValue, linearValue, quadraticValue}
		for row := range values {
			if r.Masked() {
				values[row] = api.Add(values[row], c.MaskColumns[row*q+sample])
			}
			api.AssertIsEqual(values[row], columnHorner(api, c.Coefficients[row], x))
		}
	}
	fingerprint := api.Add(c.Instance, api.Mul(c.S, columnHorner(api, c.CoefficientColumns, c.S)))
	// The first m linear rows bind witness inputs to public X. Their changing
	// RHS is kept outside fixed A, and restored here for the companion claim.
	if r.PublicInputCount > 0 {
		fingerprint = api.Add(fingerprint, api.Mul(c.R, columnHorner(api, c.PublicInputs, c.R)))
	}
	api.AssertIsEqual(fingerprint, c.F)
}
func (c *RecursiveCircuit) Define(api frontend.API) error {
	if err := c.Relation.Validate(); err != nil {
		return err
	}
	code, quadratic, indexBits := c.transcript(api)
	c.openings(api, indexBits)
	c.degreeAndMessage(api)
	c.sampledTests(api, code, quadratic, indexBits)
	return nil
}
