package main

import (
	"fmt"
	"math/big"
	"math/bits"
	"runtime"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

type ColumnNativeResult struct {
	Fingerprint          fr.Element `json:"-"`
	InstanceSum          fr.Element `json:"-"`
	PhysicalRows         int        `json:"physical_rows"`
	MatrixSeconds        float64    `json:"matrix_seconds"`
	FoldSeconds          float64    `json:"fold_seconds"`
	InterpolationSeconds float64    `json:"interpolation_seconds"`
	DivisionSeconds      float64    `json:"division_seconds"`
	AssignmentSeconds    float64    `json:"assignment_seconds"`
	TotalSeconds         float64    `json:"total_seconds"`
}

func validateColumnInputs(a *Matrix, p ColumnParameters, r, s fr.Element, indices []uint32) error {
	if err := p.Validate(a); err != nil {
		return err
	}
	return validateColumnChangingInputs(p, r, s, indices)
}
func validateColumnChangingInputs(p ColumnParameters, r, s fr.Element, indices []uint32) error {
	if r.IsZero() || s.IsZero() {
		return fmt.Errorf("column fingerprint challenges must be nonzero")
	}
	if len(indices) != p.Samples {
		return fmt.Errorf("expected %d indices, got %d", p.Samples, len(indices))
	}
	for _, index := range indices {
		if uint64(index) >= uint64(4*p.Packing) {
			return fmt.Errorf("column index %d outside encoded domain", index)
		}
	}
	return nil
}

func columnEvaluateCoefficients(a *Matrix, r fr.Element) []fr.Element {
	rp := make([]fr.Element, a.Rows)
	rp[0].SetOne()
	for i := 1; i < len(rp); i++ {
		rp[i].Mul(&rp[i-1], &r)
	}
	b := make([]fr.Element, a.Cols)
	var term fr.Element
	for _, e := range a.Entries {
		term.Mul(&rp[e.Row], &e.Value)
		b[e.Col].Add(&b[e.Col], &term)
	}
	return b
}

type columnFFTPlan struct {
	reverse  []int
	twiddles [][]fr.Element
	scale    fr.Element
}

func buildColumnFFTPlan(n int, omega fr.Element, inverse bool) *columnFFTPlan {
	lg := bits.Len(uint(n)) - 1
	p := &columnFFTPlan{reverse: make([]int, n)}
	for i := range p.reverse {
		p.reverse[i] = int(bits.Reverse64(uint64(i)) >> (64 - lg))
	}
	p.scale.SetOne()
	if inverse {
		omega.Inverse(&omega)
		p.scale.SetUint64(uint64(n)).Inverse(&p.scale)
	}
	for size := 2; size <= n; size *= 2 {
		var step fr.Element
		step.Exp(omega, new(big.Int).SetUint64(uint64(n/size)))
		twiddles := make([]fr.Element, size/2)
		twiddles[0].SetOne()
		for j := 1; j < len(twiddles); j++ {
			twiddles[j].Mul(&twiddles[j-1], &step)
		}
		p.twiddles = append(p.twiddles, twiddles)
	}
	return p
}

// apply is an in-place FFT in natural input/output order. Plans are immutable
// and can be shared across independent row encodings.
func (p *columnFFTPlan) apply(a []fr.Element) {
	for i, j := range p.reverse {
		if i < j {
			a[i], a[j] = a[j], a[i]
		}
	}
	for _, twiddles := range p.twiddles {
		size := 2 * len(twiddles)
		for base := 0; base < len(a); base += size {
			for j, w := range twiddles {
				u := a[base+j]
				var v fr.Element
				v.Mul(&a[base+j+len(twiddles)], &w)
				a[base+j].Add(&u, &v)
				a[base+j+len(twiddles)].Sub(&u, &v)
			}
		}
	}
	if !p.scale.IsOne() {
		for i := range a {
			a[i].Mul(&a[i], &p.scale)
		}
	}
}

func columnNativeHorner(coefficients []fr.Element, x fr.Element) fr.Element {
	var out fr.Element
	for i := len(coefficients) - 1; i >= 0; i-- {
		out.Mul(&out, &x).Add(&out, &coefficients[i])
	}
	return out
}

func columnVanishing(points []fr.Element) []fr.Element {
	p := []fr.Element{columnScalar(1)}
	for _, x := range points {
		next := make([]fr.Element, len(p)+1)
		for j, coefficient := range p {
			var term fr.Element
			term.Mul(&coefficient, &x)
			next[j].Sub(&next[j], &term)
			next[j+1].Add(&next[j+1], &coefficient)
		}
		p = next
	}
	return p
}

func columnMonicDivide(coefficients, divisor []fr.Element) ([]fr.Element, []fr.Element) {
	work := append([]fr.Element(nil), coefficients...)
	quotient := make([]fr.Element, len(coefficients)-len(divisor)+1)
	for i := len(work) - 1; i >= len(divisor)-1; i-- {
		factor := work[i]
		offset := i - len(divisor) + 1
		quotient[offset] = factor
		for j := range divisor {
			var term fr.Element
			term.Mul(&factor, &divisor[j])
			work[offset+j].Sub(&work[offset+j], &term)
		}
	}
	return quotient, work[:len(divisor)-1]
}

func BuildColumnWitness(a *Matrix, p ColumnParameters, r, s fr.Element, indices []uint32) (*ColumnCircuit, ColumnNativeResult, error) {
	return buildColumnWitness(a, p, r, s, indices, false)
}

// Only resident artifacts whose fixed matrix has passed load-time validation
// may skip the O(nnz(A)) fixed matrix bounds scan.
func buildColumnWitness(a *Matrix, p ColumnParameters, r, s fr.Element, indices []uint32, trustedFixed bool) (*ColumnCircuit, ColumnNativeResult, error) {
	var result ColumnNativeResult
	var err error
	if trustedFixed {
		err = validateColumnChangingInputs(p, r, s, indices)
	} else {
		err = validateColumnInputs(a, p, r, s, indices)
	}
	if err != nil {
		return nil, result, err
	}
	totalStart := time.Now()
	start := time.Now()
	b := columnEvaluateCoefficients(a, r)
	result.MatrixSeconds = time.Since(start).Seconds()
	result.InstanceSum = b[0]
	ell := p.Packing - p.Samples
	result.PhysicalRows = (len(b) - 1 + ell - 1) / ell
	start = time.Now()
	message := make([]fr.Element, p.Packing)
	stride := s
	stride.Exp(stride, big.NewInt(int64(p.Samples)))
	weight := columnScalar(1)
	for row := 0; row < result.PhysicalRows; row++ {
		for lane := 0; lane < ell; lane++ {
			col := 1 + row*ell + lane
			if col >= len(b) {
				break
			}
			var term fr.Element
			term.Mul(&b[col], &weight)
			message[lane].Add(&message[lane], &term)
		}
		weight.Mul(&weight, &stride)
	}
	result.FoldSeconds = time.Since(start).Seconds()
	start = time.Now()
	newColumnFFTPlan(p.Packing, columnRoot(p.Packing, true), true).apply(message)
	result.InterpolationSeconds = time.Since(start).Seconds()
	start = time.Now()
	xs := make([]fr.Element, p.Samples)
	points := columnCodewordPoints(4 * p.Packing)
	result.Fingerprint = result.InstanceSum
	sp := s
	for i, index := range indices {
		xs[i] = points[index]
		shift := p.coset()
		xs[i].Mul(&xs[i], &shift)
		value := columnNativeHorner(message, xs[i])
		value.Mul(&value, &sp)
		result.Fingerprint.Add(&result.Fingerprint, &value)
		sp.Mul(&sp, &s)
	}
	quotient, remainder := columnMonicDivide(message, columnVanishing(xs))
	result.DivisionSeconds = time.Since(start).Seconds()
	start = time.Now()
	c := NewColumnCircuit(a, p)
	c.R, c.S, c.F = columnInteger(r), columnInteger(s), columnInteger(result.Fingerprint)
	for i, index := range indices {
		c.Indices[i] = index
	}
	for i := range quotient {
		c.Quotient[i] = columnInteger(quotient[i])
	}
	for i := range remainder {
		c.Remainder[i] = columnInteger(remainder[i])
	}
	result.AssignmentSeconds = time.Since(start).Seconds()
	result.TotalSeconds = time.Since(totalStart).Seconds()
	return c, result, nil
}

// EvaluateColumnFingerprintDirect independently encodes every physical row,
// reads its sampled columns, and folds their actual values. It does not form
// the folded message, vanishing polynomial, quotient or remainder. This is an
// audit oracle; benchmark proving does not need to repeat its full encodings.
func EvaluateColumnFingerprintDirect(a *Matrix, p ColumnParameters, r, s fr.Element, indices []uint32) (fr.Element, error) {
	var empty fr.Element
	if err := validateColumnInputs(a, p, r, s, indices); err != nil {
		return empty, err
	}
	b := columnEvaluateCoefficients(a, r)
	ell := p.Packing - p.Samples
	rows := (len(b) - 1 + ell - 1) / ell
	messagePlan := newColumnFFTPlan(p.Packing, columnRoot(p.Packing, true), true)
	codewordPlan := newColumnFFTPlan(4*p.Packing, columnRoot(4*p.Packing, false), false)
	sp := make([]fr.Element, p.Samples)
	sp[0] = s
	for i := 1; i < len(sp); i++ {
		sp[i].Mul(&sp[i-1], &s)
	}
	rowSums := make([]fr.Element, rows)
	jobs := make(chan int)
	var workers sync.WaitGroup
	for worker := 0; worker < min(rows, runtime.GOMAXPROCS(0)); worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			encoded := make([]fr.Element, 4*p.Packing)
			for row := range jobs {
				clear(encoded)
				start := 1 + row*ell
				copy(encoded[:ell], b[start:min(start+ell, len(b))])
				messagePlan.apply(encoded[:p.Packing])
				if p.CosetShift != "" {
					columnScalePowers(encoded[:p.Packing], p.coset())
				}
				codewordPlan.apply(encoded)
				var value fr.Element
				for i, index := range indices {
					value.Mul(&encoded[index], &sp[i])
					rowSums[row].Add(&rowSums[row], &value)
				}
			}
		}()
	}
	for row := 0; row < rows; row++ {
		jobs <- row
	}
	close(jobs)
	workers.Wait()
	result := b[0]
	weight := columnScalar(1)
	stride := s
	stride.Exp(stride, big.NewInt(int64(p.Samples)))
	for _, value := range rowSums {
		value.Mul(&value, &weight)
		result.Add(&result, &value)
		weight.Mul(&weight, &stride)
	}
	return result, nil
}
