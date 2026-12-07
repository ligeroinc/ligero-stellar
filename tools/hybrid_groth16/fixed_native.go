package main

import (
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

type columnRootKey struct {
	n       int
	message bool
}
type columnFFTKey struct {
	n       int
	omega   fr.Element
	inverse bool
}

var columnRoots sync.Map
var columnFFTPlans sync.Map
var columnPointTables sync.Map

// Field roots and read-only FFT plans depend only on the trusted encoder.
// Resident loaders populate these caches before reporting readiness.
func columnRoot(n int, message bool) fr.Element {
	key := columnRootKey{n, message}
	if value, ok := columnRoots.Load(key); ok {
		return value.(fr.Element)
	}
	root := columnRootUncached(n, message)
	value, _ := columnRoots.LoadOrStore(key, root)
	return value.(fr.Element)
}
func newColumnFFTPlan(n int, omega fr.Element, inverse bool) *columnFFTPlan {
	key := columnFFTKey{n, omega, inverse}
	if value, ok := columnFFTPlans.Load(key); ok {
		return value.(*columnFFTPlan)
	}
	plan := buildColumnFFTPlan(n, omega, inverse)
	value, _ := columnFFTPlans.LoadOrStore(key, plan)
	return value.(*columnFFTPlan)
}

// The selected indices change with the transcript; the full evaluation domain
// does not. Constructing this table offline avoids one exponentiation per
// sampled point on every companion request.
func columnCodewordPoints(n int) []fr.Element {
	if value, ok := columnPointTables.Load(n); ok {
		return value.([]fr.Element)
	}
	omega := columnRoot(n, false)
	points := make([]fr.Element, n)
	points[0].SetOne()
	for i := 1; i < n; i++ {
		points[i].Mul(&points[i-1], &omega)
	}
	value, _ := columnPointTables.LoadOrStore(n, points)
	return value.([]fr.Element)
}

// Own a private immutable copy of the validated relation so a caller cannot
// mutate the source manifest after validation. All proof-dependent fields are
// still parsed, checked, and recomputed for every request.
type recursiveNativePrecomputation struct {
	relation RecursiveRelation
	prefix   fr.Element
}

func prepareRecursiveNative(source *RecursiveRelation) (*recursiveNativePrecomputation, error) {
	r := *source
	r.Layout = append([]int(nil), source.Layout...)
	if err := r.Validate(); err != nil {
		return nil, err
	}
	newColumnFFTPlan(r.Codeword, columnRoot(r.Codeword, false), true)
	newColumnFFTPlan(r.Packing, columnRoot(r.Packing, true), false)
	return &recursiveNativePrecomputation{relation: r, prefix: Poseidon1HashBytesNative(PoseidonDomainRelation, []byte(r.ID))}, nil
}
func (p *recursiveNativePrecomputation) Build(proof *RecursiveProofJSON) (*RecursiveCircuit, *ColumnTuple, RecursiveNativeTimings, error) {
	return buildRecursiveWitness(&p.relation, proof, p)
}
