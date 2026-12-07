package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	csbn "github.com/consensys/gnark/constraint/bn254"
	"sort"
)

type Term struct {
	Wire        uint32 `json:"wire"`
	Coefficient string `json:"coefficient"`
}
type Expression struct {
	Constant string `json:"constant"`
	Terms    []Term `json:"terms"`
}
type Plan struct {
	Schema      string       `json:"schema"`
	SourceWires int          `json:"source_wires"`
	PublicWires []uint32     `json:"public_wire_ids"`
	Wires       []Expression `json:"wire_expressions"`
}
type expression struct {
	constant fr.Element
	terms    map[uint32]fr.Element
}

func zeroExpression() expression { return expression{terms: make(map[uint32]fr.Element)} }
func (e expression) exported() Expression {
	x := Expression{Constant: fieldText(e.constant), Terms: make([]Term, 0, len(e.terms))}
	ids := make([]uint32, 0, len(e.terms))
	for id := range e.terms {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		v := e.terms[id]
		if !v.IsZero() {
			x.Terms = append(x.Terms, Term{id, fieldText(v)})
		}
	}
	return x
}
func expressionFrom(cs *csbn.R1CS, terms constraint.LinearExpression) (expression, error) {
	out := zeroExpression()
	bound := cs.GetNbPublicVariables() + cs.GetNbSecretVariables() + cs.GetNbInternalVariables()
	for _, t := range terms {
		if int(t.CID) >= len(cs.Coefficients) {
			return out, fmt.Errorf("coefficient index out of range")
		}
		c := cs.Coefficients[t.CID]
		if c.IsZero() {
			continue
		}
		if t.IsConstant() || t.VID == 0 {
			out.constant.Add(&out.constant, &c)
			continue
		}
		if int(t.VID) >= bound {
			return out, fmt.Errorf("source wire out of range")
		}
		v := out.terms[t.VID]
		v.Add(&v, &c)
		if v.IsZero() {
			delete(out.terms, t.VID)
		} else {
			out.terms[t.VID] = v
		}
	}
	return out, nil
}
func addScaled(a expression, b expression, scale fr.Element) expression {
	out := zeroExpression()
	out.constant = a.constant
	for id, c := range a.terms {
		out.terms[id] = c
	}
	var t fr.Element
	t.Mul(&b.constant, &scale)
	out.constant.Add(&out.constant, &t)
	for id, c := range b.terms {
		t.Mul(&c, &scale)
		v := out.terms[id]
		v.Add(&v, &t)
		if v.IsZero() {
			delete(out.terms, id)
		} else {
			out.terms[id] = v
		}
	}
	return out
}

type lowerer struct {
	plan                          Plan
	body                          bytes.Buffer
	originals                     map[uint32]uint32
	expressions                   map[string]uint32
	operations, linear, quadratic uint32
}

func put32(b *bytes.Buffer, v uint32) { _ = binary.Write(b, binary.LittleEndian, v) }
func putField(b *bytes.Buffer, v fr.Element) {
	raw := v.Bytes()
	for i := len(raw) - 1; i >= 0; i-- {
		b.WriteByte(raw[i])
	}
}
func (l *lowerer) original(id uint32) uint32 {
	if id == 0 {
		panic("constant source wire must never become a free witness")
	}
	if out, ok := l.originals[id]; ok {
		return out
	}
	out := uint32(len(l.plan.Wires))
	l.originals[id] = out
	l.plan.Wires = append(l.plan.Wires, Expression{Constant: "0", Terms: []Term{{Wire: id, Coefficient: "1"}}})
	return out
}
func (l *lowerer) emitLinear(e expression) {
	x := e.exported()
	l.body.WriteByte(1)
	put32(&l.body, uint32(len(x.Terms)))
	putField(&l.body, e.constant)
	for _, t := range x.Terms {
		put32(&l.body, t.Wire)
		v, _ := canonicalScalar(t.Coefficient)
		putField(&l.body, v)
	}
	l.operations++
	l.linear++
}
func (l *lowerer) remap(e expression) expression {
	out := zeroExpression()
	out.constant = e.constant
	for _, t := range e.exported().Terms {
		v, _ := canonicalScalar(t.Coefficient)
		out.terms[l.original(t.Wire)] = v
	}
	return out
}
func (l *lowerer) materialize(e expression) uint32 {
	x := e.exported()
	if e.constant.IsZero() && len(x.Terms) == 1 && x.Terms[0].Coefficient == "1" {
		return l.original(x.Terms[0].Wire)
	}
	encoded, _ := json.Marshal(x)
	key := string(encoded)
	if id, ok := l.expressions[key]; ok {
		return id
	}
	mapped := l.remap(e)
	out := uint32(len(l.plan.Wires))
	l.plan.Wires = append(l.plan.Wires, x)
	l.expressions[key] = out
	// expr - materialized_wire = 0. All input terms are remapped original cells.
	var minus fr.Element
	minus.SetInt64(-1)
	mapped.terms[out] = minus
	l.emitLinear(mapped)
	return out
}
func lowerR1CS(cs *csbn.R1CS) ([]byte, *Plan, uint32, uint32, error) {
	if cs.Type != constraint.SystemR1CS {
		return nil, nil, 0, 0, fmt.Errorf("only R1CS supported")
	}
	if cs.GetCommitments() != nil && len(cs.GetCommitments().CommitmentIndexes()) != 0 {
		return nil, nil, 0, 0, fmt.Errorf("commitment constraints are not supported")
	}
	rows := cs.GetR1Cs()
	if len(rows) != cs.GetNbConstraints() {
		return nil, nil, 0, 0, fmt.Errorf("unsupported constraint blueprint or incomplete R1CS export")
	}
	npublic := cs.GetNbPublicVariables() - 1
	if npublic < 1 || npublic > 64 {
		return nil, nil, 0, 0, fmt.Errorf("unsupported public arity")
	}
	l := lowerer{plan: Plan{Schema: "ligetron.bn254.r1cs-lcir-plan.v1", SourceWires: cs.GetNbPublicVariables() + cs.GetNbSecretVariables() + cs.GetNbInternalVariables()}, originals: map[uint32]uint32{}, expressions: map[string]uint32{}}
	for id := 1; id <= npublic; id++ {
		l.plan.PublicWires = append(l.plan.PublicWires, l.original(uint32(id)))
	}
	var minus fr.Element
	minus.SetInt64(-1)
	for _, row := range rows {
		a, err := expressionFrom(cs, row.L)
		if err != nil {
			return nil, nil, 0, 0, err
		}
		b, err := expressionFrom(cs, row.R)
		if err != nil {
			return nil, nil, 0, 0, err
		}
		c, err := expressionFrom(cs, row.O)
		if err != nil {
			return nil, nil, 0, 0, err
		}
		if len(a.terms) == 0 || len(b.terms) == 0 {
			factor, other := a.constant, b
			if len(b.terms) == 0 {
				factor, other = b.constant, a
			}
			sum := addScaled(zeroExpression(), other, factor)
			sum = addScaled(sum, c, minus)
			if len(sum.terms) == 0 && sum.constant.IsZero() {
				continue
			}
			l.emitLinear(l.remap(sum))
			continue
		}
		aa, bb, cc := l.materialize(a), l.materialize(b), l.materialize(c)
		l.body.WriteByte(2)
		put32(&l.body, aa)
		put32(&l.body, bb)
		put32(&l.body, cc)
		l.operations++
		l.quadratic++
	}
	if l.operations == 0 {
		return nil, nil, 0, 0, fmt.Errorf("empty lowered circuit")
	}
	var program bytes.Buffer
	program.WriteString("LCIR0002")
	put32(&program, 4)
	put32(&program, uint32(len(l.plan.Wires)))
	put32(&program, l.operations)
	put32(&program, uint32(len(l.plan.PublicWires)))
	for _, id := range l.plan.PublicWires {
		put32(&program, id)
	}
	program.Write(l.body.Bytes())
	return program.Bytes(), &l.plan, l.linear + uint32(npublic), l.quadratic, nil
}

type numericTerm struct {
	wire        uint32
	coefficient fr.Element
}
type numericExpression struct {
	constant fr.Element
	terms    []numericTerm
}

func parsePlan(p *Plan) ([]numericExpression, error) {
	if p.Schema != "ligetron.bn254.r1cs-lcir-plan.v1" || p.SourceWires < 1 || len(p.Wires) == 0 {
		return nil, fmt.Errorf("invalid lowering plan")
	}
	out := make([]numericExpression, len(p.Wires))
	for i, e := range p.Wires {
		v, err := canonicalScalar(e.Constant)
		if err != nil {
			return nil, err
		}
		out[i].constant = v
		var previous uint32
		for j, t := range e.Terms {
			if t.Wire == 0 || int(t.Wire) >= p.SourceWires || (j > 0 && t.Wire <= previous) {
				return nil, fmt.Errorf("invalid plan source wire schedule")
			}
			previous = t.Wire
			c, err := canonicalScalar(t.Coefficient)
			if err != nil || c.IsZero() {
				return nil, fmt.Errorf("invalid plan coefficient")
			}
			out[i].terms = append(out[i].terms, numericTerm{t.Wire, c})
		}
	}
	return out, nil
}
func evaluatePlan(expr []numericExpression, source fr.Vector) ([]byte, error) {
	if len(source) == 0 || !source[0].IsOne() {
		return nil, fmt.Errorf("source constant wire is not one")
	}
	var b bytes.Buffer
	b.Grow(16 + 32*len(expr))
	b.WriteString("LWIT0001")
	put32(&b, 4)
	put32(&b, uint32(len(expr)))
	for _, e := range expr {
		v := e.constant
		for _, t := range e.terms {
			if int(t.wire) >= len(source) {
				return nil, fmt.Errorf("short source witness")
			}
			var a fr.Element
			a.Mul(&source[t.wire], &t.coefficient)
			v.Add(&v, &a)
		}
		putField(&b, v)
	}
	return b.Bytes(), nil
}
