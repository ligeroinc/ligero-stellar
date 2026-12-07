package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
)

type Entry struct {
	Row, Col uint32
	Value    fr.Element
}

type Matrix struct {
	Rows, Cols int
	Entries    []Entry // sorted by row, then column; unique coordinates
}

// splitmix64 makes the synthetic fixture reproducible; it is not cryptographic randomness.
type splitmix64 uint64

func (x *splitmix64) next() uint64 {
	*x += 0x9e3779b97f4a7c15
	z := uint64(*x)
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func GenerateMatrix(rows, cols, perColumn int, seed uint64) (*Matrix, error) {
	if rows < 1 || cols < 1 || perColumn < 1 || perColumn > rows || uint64(rows) > 1<<32 || uint64(cols) > 1<<32 {
		return nil, fmt.Errorf("invalid matrix dimensions/support")
	}
	rng := splitmix64(seed)
	a := &Matrix{Rows: rows, Cols: cols, Entries: make([]Entry, 0, cols*perColumn)}
	chosen := make([]uint32, perColumn)
	for col := 0; col < cols; col++ {
		for k := 0; k < perColumn; k++ {
			var row uint32
			for {
				row = uint32(rng.next() % uint64(rows))
				if !slices.Contains(chosen[:k], row) {
					break
				}
			}
			chosen[k] = row
			var raw [32]byte
			for j := 0; j < 4; j++ {
				binary.BigEndian.PutUint64(raw[j*8:], rng.next())
			}
			var value fr.Element
			value.SetBytes(raw[:])
			if value.IsZero() {
				value.SetOne()
			}
			a.Entries = append(a.Entries, Entry{row, uint32(col), value})
		}
	}
	slices.SortFunc(a.Entries, func(a, b Entry) int {
		if a.Row != b.Row {
			return int(a.Row) - int(b.Row)
		}
		return int(a.Col) - int(b.Col)
	})
	return a, nil
}

func (a *Matrix) Digest() string {
	h := sha256.New()
	var header [16]byte
	binary.BigEndian.PutUint64(header[:8], uint64(a.Rows))
	binary.BigEndian.PutUint64(header[8:], uint64(a.Cols))
	h.Write(header[:])
	var raw [40]byte
	for _, e := range a.Entries {
		binary.BigEndian.PutUint32(raw[:4], e.Row)
		binary.BigEndian.PutUint32(raw[4:8], e.Col)
		v := e.Value.Bytes()
		copy(raw[8:], v[:])
		h.Write(raw[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (a *Matrix) SupportStats() (occupied, distinctGaps, maxGap int) {
	gaps := make(map[uint32]bool)
	var previous uint32
	for i, e := range a.Entries {
		if i > 0 && e.Row == previous {
			continue
		}
		if occupied > 0 {
			d := e.Row - previous
			gaps[d] = true
			if int(d) > maxGap {
				maxGap = int(d)
			}
		}
		previous = e.Row
		occupied++
	}
	return occupied, len(gaps), maxGap
}

// EvaluateDirect uses dense native-field power arrays and a direct sum over
// entries. It is independent of the circuit's sparse Horner recurrence.
func EvaluateDirect(a *Matrix, r, s fr.Element) fr.Element {
	rp, sp := make([]fr.Element, a.Rows), make([]fr.Element, a.Cols)
	rp[0].SetOne()
	sp[0].SetOne()
	for i := 1; i < len(rp); i++ {
		rp[i].Mul(&rp[i-1], &r)
	}
	for j := 1; j < len(sp); j++ {
		sp[j].Mul(&sp[j-1], &s)
	}
	var result, term fr.Element
	for _, e := range a.Entries {
		term.Mul(&rp[e.Row], &sp[e.Col]).Mul(&term, &e.Value)
		result.Add(&result, &term)
	}
	return result
}

type Circuit struct {
	R      frontend.Variable `gnark:",public"`
	S      frontend.Variable `gnark:",public"`
	V      frontend.Variable `gnark:",public"`
	Matrix *Matrix           `gnark:"-"`
}

func (c *Circuit) Define(api frontend.API) error {
	a := c.Matrix
	if a == nil || a.Rows < 1 || a.Cols < 1 {
		return fmt.Errorf("missing fixed matrix")
	}
	sp := make([]frontend.Variable, a.Cols)
	sp[0] = 1
	if a.Cols > 1 {
		sp[1] = c.S
	}
	for j := 2; j < a.Cols; j++ {
		sp[j] = api.Mul(sp[j-1], c.S)
	}
	// Recursive shared addition chains compute gap powers without division.
	cache := map[uint32]frontend.Variable{0: 1, 1: c.R}
	var power func(uint32) frontend.Variable
	power = func(e uint32) frontend.Variable {
		if p, ok := cache[e]; ok {
			return p
		}
		half := power(e / 2)
		p := api.Mul(half, half)
		if e%2 != 0 {
			p = api.Mul(p, c.R)
		}
		cache[e] = p
		return p
	}
	var result frontend.Variable = 0
	var previous uint32
	first := true
	for end := len(a.Entries); end > 0; {
		row := a.Entries[end-1].Row
		start := end - 1
		for start > 0 && a.Entries[start-1].Row == row {
			start--
		}
		var rowSum frontend.Variable = 0
		for k := start; k < end; k++ {
			e := &a.Entries[k]
			var coeff big.Int
			e.Value.BigInt(&coeff)
			rowSum = api.Add(rowSum, api.Mul(&coeff, sp[e.Col]))
		}
		if first {
			result = rowSum
			first = false
		} else {
			result = api.Add(api.Mul(result, power(previous-row)), rowSum)
		}
		previous = row
		end = start
	}
	if !first && previous != 0 {
		result = api.Mul(result, power(previous))
	}
	api.AssertIsEqual(result, c.V)
	return nil
}
