package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func browserPlanFixture(t *testing.T) (*generator, fr.Vector, []byte) {
	t.Helper()
	var zero, one, two, minus fr.Element
	one.SetOne()
	two.SetUint64(2)
	minus.SetInt64(-1)
	g := &generator{metadata: Metadata{SourceWires: 3, WitnessWires: 3, SourceSHA256: strings.Repeat("01", 32), CircuitSHA256: strings.Repeat("02", 32), PlanSHA256: strings.Repeat("03", 32)},
		expressions: []numericExpression{{zero, []numericTerm{{1, one}}}, {two, []numericTerm{{1, two}, {2, minus}}}, {minus, nil}}}
	var x, y fr.Element
	x.SetUint64(9)
	y.SetUint64(7)
	b, err := encodeCompactPlan(g)
	if err != nil {
		t.Fatal(err)
	}
	return g, fr.Vector{one, x, y}, b
}

func TestBrowserPlanPreservesWitnessBytes(t *testing.T) {
	g, source, encoded := browserPlanFixture(t)
	p, err := readCompactPlan(encoded, &g.metadata)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []uint64{0, 1, 9, 0xffffffffffffffff} {
		source[1].SetUint64(value)
		want, err := evaluatePlan(g.expressions, source)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.evaluate(source)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("compact plan changed LWIT bytes")
		}
	}
	source[0].SetZero()
	if _, err = p.evaluate(source); err == nil {
		t.Fatal("accepted non-one source constant")
	}
}

func TestBrowserPlanRejectsMalformedInputs(t *testing.T) {
	g, _, encoded := browserPlanFixture(t)
	mutations := map[string]func([]byte) []byte{
		"wrong field":         func(b []byte) []byte { b[8] = 5; return b },
		"wrong source":        func(b []byte) []byte { b[24] ^= 1; return b },
		"wrong circuit":       func(b []byte) []byte { b[56] ^= 1; return b },
		"wrong original plan": func(b []byte) []byte { b[88] ^= 1; return b },
		"wrong count":         func(b []byte) []byte { b[16]++; return b },
		"oversized table":     func(b []byte) []byte { binary.LittleEndian.PutUint32(b[20:24], 0xffffffff); return b },
		"noncanonical coefficient": func(b []byte) []byte {
			for i := 120; i < 152; i++ {
				b[i] = 255
			}
			return b
		},
		"invalid wire": func(b []byte) []byte {
			n := int(binary.LittleEndian.Uint32(b[20:24]))
			at := 120 + 32*n + 8
			binary.LittleEndian.PutUint32(b[at:], 3)
			return b
		},
		"trailing":  func(b []byte) []byte { return append(b, 0) },
		"truncated": func(b []byte) []byte { return b[:len(b)-1] },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := readCompactPlan(mutate(bytes.Clone(encoded)), &g.metadata); err == nil {
				t.Fatal("accepted malformed plan")
			}
		})
	}
}
