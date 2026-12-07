package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

const compactPlanMagic = "LEWP0001"

// This is a distribution encoding, not a new constraint system. Export performs
// the native source/LCIR/JSON re-lowering audit. Consumers must authenticate the
// emitted metadata against their trusted manifest; its SHA256 binds this plan.
type compactPlan struct {
	coefficients       []fr.Element
	body               []byte
	wires, sourceWires uint32
}

func encodeCompactPlan(g *generator) ([]byte, error) {
	if len(g.expressions) == 0 || len(g.expressions) != g.metadata.WitnessWires {
		return nil, fmt.Errorf("export requires the fully validated native plan")
	}
	var table []fr.Element
	ids := map[fr.Element]uint32{}
	id := func(v fr.Element) uint32 {
		if i, ok := ids[v]; ok {
			return i
		}
		i := uint32(len(table))
		ids[v] = i
		table = append(table, v)
		return i
	}
	var body bytes.Buffer
	for _, e := range g.expressions {
		put32(&body, id(e.constant))
		put32(&body, uint32(len(e.terms)))
		for _, t := range e.terms {
			put32(&body, t.wire)
			put32(&body, id(t.coefficient))
		}
	}
	var out bytes.Buffer
	out.WriteString(compactPlanMagic)
	for _, n := range []uint32{4, uint32(g.metadata.SourceWires), uint32(len(g.expressions)), uint32(len(table))} {
		put32(&out, n)
	}
	for _, hash := range []string{g.metadata.SourceSHA256, g.metadata.CircuitSHA256, g.metadata.PlanSHA256} {
		b, err := hex.DecodeString(hash)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("invalid original artifact digest")
		}
		out.Write(b)
	}
	for _, c := range table {
		putField(&out, c)
	}
	out.Write(body.Bytes())
	return out.Bytes(), nil
}

func readCompactPlan(data []byte, m *Metadata) (*compactPlan, error) {
	if len(data) < 120 || string(data[:8]) != compactPlanMagic || binary.LittleEndian.Uint32(data[8:12]) != 4 {
		return nil, fmt.Errorf("invalid browser witness plan header")
	}
	get := func(i int) uint32 { return binary.LittleEndian.Uint32(data[i : i+4]) }
	p := &compactPlan{sourceWires: get(12), wires: get(16)}
	count := get(20)
	if int(p.sourceWires) != m.SourceWires || int(p.wires) != m.WitnessWires || p.wires == 0 || p.wires > 16_000_000 || count == 0 || uint64(count)*32 > uint64(len(data)-120) {
		return nil, fmt.Errorf("invalid browser witness plan dimensions")
	}
	for i, hash := range []string{m.SourceSHA256, m.CircuitSHA256, m.PlanSHA256} {
		if hex.EncodeToString(data[24+32*i:56+32*i]) != hash {
			return nil, fmt.Errorf("browser plan differs from original artifact identity")
		}
	}
	p.coefficients = make([]fr.Element, count)
	for i := range p.coefficients {
		var raw [32]byte
		for j := range raw {
			raw[31-j] = data[120+32*i+j]
		}
		if err := p.coefficients[i].SetBytesCanonical(raw[:]); err != nil {
			return nil, fmt.Errorf("noncanonical browser plan coefficient")
		}
	}
	p.body = data[120+32*int(count):]
	at := 0
	for i := uint32(0); i < p.wires; i++ {
		if len(p.body)-at < 8 {
			return nil, fmt.Errorf("truncated browser plan expression")
		}
		constant := binary.LittleEndian.Uint32(p.body[at:])
		n := binary.LittleEndian.Uint32(p.body[at+4:])
		at += 8
		if constant >= count || uint64(n)*8 > uint64(len(p.body)-at) {
			return nil, fmt.Errorf("invalid browser plan expression")
		}
		var previous uint32
		for j := uint32(0); j < n; j++ {
			wire := binary.LittleEndian.Uint32(p.body[at:])
			coefficient := binary.LittleEndian.Uint32(p.body[at+4:])
			at += 8
			if wire == 0 || wire >= p.sourceWires || (j > 0 && wire <= previous) || coefficient >= count || p.coefficients[coefficient].IsZero() {
				return nil, fmt.Errorf("invalid browser plan term")
			}
			previous = wire
		}
	}
	if at != len(p.body) {
		return nil, fmt.Errorf("trailing browser plan data")
	}
	return p, nil
}

func (p *compactPlan) evaluate(source fr.Vector) ([]byte, error) {
	if len(source) != int(p.sourceWires) || !source[0].IsOne() {
		return nil, fmt.Errorf("invalid source witness")
	}
	var out bytes.Buffer
	out.Grow(16 + 32*int(p.wires))
	out.WriteString("LWIT0001")
	put32(&out, 4)
	put32(&out, p.wires)
	at := 0
	for i := uint32(0); i < p.wires; i++ {
		v := p.coefficients[binary.LittleEndian.Uint32(p.body[at:])]
		n := binary.LittleEndian.Uint32(p.body[at+4:])
		at += 8
		for j := uint32(0); j < n; j++ {
			wire := binary.LittleEndian.Uint32(p.body[at:])
			coefficient := binary.LittleEndian.Uint32(p.body[at+4:])
			at += 8
			var a fr.Element
			a.Mul(&source[wire], &p.coefficients[coefficient])
			v.Add(&v, &a)
		}
		putField(&out, v)
	}
	return out.Bytes(), nil
}

func exportBrowser(setup, out string, output io.Writer) error {
	if setup == "" || out == "" {
		return fmt.Errorf("export-browser requires --setup and a new --out directory")
	}
	g, err := preloadGenerator(setup)
	if err != nil {
		return err
	}
	plan, err := encodeCompactPlan(g)
	if err != nil {
		return err
	}
	metadata := g.metadata
	metadata.BrowserPlanSHA256 = digest(plan)
	// Validate the compact parser independently before publishing the export.
	if _, err = readCompactPlan(plan, &metadata); err != nil {
		return err
	}
	encoded, err := jsonBytes(metadata)
	if err != nil {
		return err
	}
	if err = os.Mkdir(out, 0700); err != nil {
		return err
	}
	if err = writeNew(filepath.Join(out, "browser-witness.plan"), plan); err != nil {
		return err
	}
	if err = writeNew(filepath.Join(out, "browser-metadata.json"), encoded); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(map[string]any{"ok": true, "circuit_sha256": metadata.CircuitSHA256,
		"plan_sha256": metadata.BrowserPlanSHA256, "plan_bytes": len(plan), "metadata_sha256": digest(encoded), "metadata_bytes": len(encoded)})
}
