package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

type recursiveRowJSON struct {
	Tag   uint32   `json:"tag"`
	Limbs []uint32 `json:"limbs"`
}
type recursiveOpeningJSON struct {
	TreeSize int                 `json:"tree_size"`
	Indices  []uint32            `json:"indices"`
	Nodes    [][]json.RawMessage `json:"nodes"`
}
type recursiveStageJSON struct {
	Root     string               `json:"root"`
	Opening  recursiveOpeningJSON `json:"opening"`
	Rows     []recursiveRowJSON   `json:"rows"`
	MaskRows [][]uint32           `json:"mask_rows,omitempty"`
}
type RecursiveProofJSON struct {
	Schema          string             `json:"schema"`
	RelationID      string             `json:"relation_id"`
	Stage1          recursiveStageJSON `json:"stage1"`
	CoefficientRows []recursiveRowJSON `json:"coefficient_rows"`
	InstanceSum     []uint32           `json:"instance_sum"`
	V               []uint32           `json:"v"`
	Code1           []uint32           `json:"code1"`
	Linear          []uint32           `json:"linear"`
	Quadratic       []uint32           `json:"quadratic"`
	Indices         []uint32           `json:"indices"`
	Groth16         string             `json:"groth16"`
	PublicInputs    [][]uint32         `json:"public_inputs,omitempty"`
}

type RecursiveNativeTimings struct {
	ParseSeconds         float64 `json:"parse_seconds"`
	TranscriptSeconds    float64 `json:"transcript_seconds"`
	MerkleSeconds        float64 `json:"merkle_seconds"`
	InterpolationSeconds float64 `json:"interpolation_seconds"`
	AlgebraSeconds       float64 `json:"algebra_seconds"`
	AssignmentSeconds    float64 `json:"assignment_seconds"`
	TotalSeconds         float64 `json:"total_seconds"`
}

func recursiveReadJSON(path string, dst any, maximum int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return err
	}
	if stat.Size() > maximum {
		return fmt.Errorf("JSON exceeds size limit")
	}
	d := json.NewDecoder(io.LimitReader(f, maximum))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}
func ReadRecursiveRelation(path string) (*RecursiveRelation, error) {
	var r RecursiveRelation
	if err := recursiveReadJSON(path, &r, 1<<20); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}
func recursiveFieldLimbs(words []uint32) (fr.Element, error) {
	var out fr.Element
	if len(words) != 8 {
		return out, fmt.Errorf("field requires eight limbs")
	}
	var encoded [32]byte
	for i, w := range words {
		binary.BigEndian.PutUint32(encoded[28-4*i:32-4*i], w)
	}
	if err := out.SetBytesCanonical(encoded[:]); err != nil {
		return out, fmt.Errorf("noncanonical field: %w", err)
	}
	return out, nil
}
func recursiveFields(words []uint32, expected int) ([]fr.Element, error) {
	if len(words) != 8*expected {
		return nil, fmt.Errorf("expected %d field elements, got %d limbs", expected, len(words))
	}
	out := make([]fr.Element, expected)
	for i := range out {
		v, err := recursiveFieldLimbs(words[8*i : 8*i+8])
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}
func recursiveDigest(encoded string) (fr.Element, error) {
	var result fr.Element
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		return result, fmt.Errorf("invalid field digest")
	}
	if encoded != hex.EncodeToString(raw) {
		return result, fmt.Errorf("noncanonical digest hex")
	}
	for i := 0; i < 16; i++ {
		raw[i], raw[31-i] = raw[31-i], raw[i]
	}
	if err = result.SetBytesCanonical(raw); err != nil {
		return result, fmt.Errorf("noncanonical field digest: %w", err)
	}
	return result, nil
}
func recursiveFlatten(rows []recursiveRowJSON, r *RecursiveRelation, second bool) ([]fr.Element, error) {
	if len(rows) != len(r.Layout) {
		return nil, fmt.Errorf("sampled event count mismatch")
	}
	result := make([]fr.Element, 0, r.PhysicalRows()*r.Samples)
	for i, kind := range r.Layout {
		tag := uint32(2)
		if kind == 3 {
			tag = 3
		}
		if second {
			tag += 2
		}
		if rows[i].Tag != tag {
			return nil, fmt.Errorf("sampled event %d tag mismatch", i)
		}
		fields, err := recursiveFields(rows[i].Limbs, kind*r.Samples)
		if err != nil {
			return nil, err
		}
		result = append(result, fields...)
	}
	return result, nil
}
func recursiveSampleNative(state fr.Element, n, q int) []uint32 {
	replacements := make(map[int]int, q)
	result := make([]uint32, q)
	valueAt := func(i int) int {
		if value, ok := replacements[i]; ok {
			return value
		}
		return i
	}
	for i := 0; i < q; i++ {
		h := Poseidon1HashNative(PoseidonDomainSample, []fr.Element{state, columnScalar(uint64(i))})
		remainder := new(big.Int).Mod(columnInteger(h), big.NewInt(int64(n-i)))
		key := int(remainder.Int64())
		result[i] = uint32(valueAt(key))
		replacements[key] = valueAt(n - i - 1)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}
func recursiveTranscriptNative(r *RecursiveRelation, root, instance fr.Element, response [3][]fr.Element, b []fr.Element, publicInputs ...fr.Element) (ColumnTuple, [3]fr.Element, error) {
	prefix := Poseidon1HashBytesNative(PoseidonDomainRelation, []byte(r.ID))
	return recursiveTranscriptPrepared(r, prefix, root, instance, response, b, publicInputs...)
}
func recursiveTranscriptPrepared(r *RecursiveRelation, prefix, root, instance fr.Element, response [3][]fr.Element, b []fr.Element, publicInputs ...fr.Element) (ColumnTuple, [3]fr.Element, error) {
	var challenges [3]fr.Element
	if len(publicInputs) != r.PublicInputCount {
		return ColumnTuple{}, challenges, fmt.Errorf("incorrect application public input count")
	}
	if r.PublicInputCount > 0 {
		inputs := []fr.Element{prefix, columnScalar(uint64(r.PublicInputCount))}
		inputs = append(inputs, publicInputs...)
		prefix = Poseidon1HashNative(PoseidonDomainPublicInputs, inputs)
	}
	state1 := Poseidon1HashNative(PoseidonDomainStage1, []fr.Element{prefix, root})
	challenges[0] = Poseidon1HashNative(PoseidonDomainR, []fr.Element{state1})
	challenges[1] = Poseidon1HashNative(PoseidonDomainCode, []fr.Element{state1})
	challenges[2] = Poseidon1HashNative(PoseidonDomainQuadratic, []fr.Element{state1})
	inputs := []fr.Element{state1}
	for _, row := range response {
		inputs = append(inputs, columnScalar(uint64(len(row))))
		inputs = append(inputs, row...)
	}
	state2 := Poseidon1HashNative(PoseidonDomainTests, inputs)
	indices := recursiveSampleNative(state2, r.Codeword, r.Samples)
	inputs = []fr.Element{state2, instance, columnScalar(uint64(len(b)))}
	inputs = append(inputs, b...)
	state3 := Poseidon1HashNative(PoseidonDomainCoefficients, inputs)
	s := Poseidon1HashNative(PoseidonDomainS, []fr.Element{state3})
	for _, v := range append(challenges[:], s) {
		if v.IsZero() {
			return ColumnTuple{}, challenges, fmt.Errorf("zero transcript challenge")
		}
	}
	f := columnNativeHorner(b, s)
	f.Mul(&f, &s).Add(&f, &instance)
	if len(publicInputs) > 0 {
		correction := columnNativeHorner(publicInputs, challenges[0])
		correction.Mul(&correction, &challenges[0])
		f.Add(&f, &correction)
	}
	// Element.String may print small negative representatives such as "-1".
	// Public tuples require canonical nonnegative decimal field integers.
	tuple := ColumnTuple{R: columnInteger(challenges[0]).String(), S: columnInteger(s).String(), F: columnInteger(f).String(), Indices: indices}
	for _, x := range publicInputs {
		tuple.PublicInputs = append(tuple.PublicInputs, columnInteger(x).String())
	}
	return tuple, challenges, nil
}
func recursiveExpectedSiblingPositions(indices []uint32, n int) []int {
	known := make(map[int]bool, len(indices))
	for _, index := range indices {
		known[n-1+int(index)] = true
	}
	expected := make(map[int]bool)
	for n > 1 {
		upper := make(map[int]bool)
		for pos := range known {
			sibling := pos - 1
			if pos%2 == 1 {
				sibling = pos + 1
			}
			if !known[sibling] {
				expected[sibling] = true
			}
			upper[(pos-1)/2] = true
		}
		known = upper
		n /= 2
	}
	result := make([]int, 0, len(expected))
	for pos := range expected {
		result = append(result, pos)
	}
	sort.Ints(result)
	return result
}
func recursiveExpandPaths(r *RecursiveRelation, p *RecursiveProofJSON, w []fr.Element, root fr.Element) ([][]fr.Element, error) {
	opening := &p.Stage1.Opening
	if opening.TreeSize != 2*r.Codeword-1 || len(opening.Indices) != r.Samples {
		return nil, fmt.Errorf("Merkle opening dimensions mismatch")
	}
	for i, index := range p.Indices {
		if opening.Indices[i] != index || int(index) >= r.Codeword || (i > 0 && index <= p.Indices[i-1]) {
			return nil, fmt.Errorf("Merkle opening sample mismatch")
		}
	}
	expected := recursiveExpectedSiblingPositions(p.Indices, r.Codeword)
	if len(expected) != len(opening.Nodes) {
		return nil, fmt.Errorf("Merkle node count mismatch")
	}
	nodes := make(map[int]fr.Element, 2*r.Samples*(1+len(expected)))
	for i, pair := range opening.Nodes {
		if len(pair) != 2 {
			return nil, fmt.Errorf("invalid Merkle pair")
		}
		var position int
		var digest string
		if err := json.Unmarshal(pair[0], &position); err != nil {
			return nil, err
		}
		if position != expected[i] {
			return nil, fmt.Errorf("noncanonical Merkle position")
		}
		if err := json.Unmarshal(pair[1], &digest); err != nil {
			return nil, err
		}
		value, err := recursiveDigest(digest)
		if err != nil {
			return nil, err
		}
		nodes[position] = value
	}
	current := make(map[int]bool, r.Samples)
	column := make([]fr.Element, r.CommittedRows())
	for sample, index := range p.Indices {
		for row := range column {
			column[row] = w[row*r.Samples+sample]
		}
		position := r.Codeword - 1 + int(index)
		nodes[position] = Poseidon1HashNative(PoseidonDomainColumn, column)
		current[position] = true
	}
	for width := r.Codeword; width > 1; width /= 2 {
		upper := make(map[int]bool)
		for position := range current {
			parent := (position - 1) / 2
			left, ok1 := nodes[2*parent+1]
			right, ok2 := nodes[2*parent+2]
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("incomplete Merkle opening")
			}
			nodes[parent] = Poseidon1CompressNative(left, right, PoseidonDomainNode)
			upper[parent] = true
		}
		current = upper
	}
	if got, ok := nodes[0]; !ok || !got.Equal(&root) {
		return nil, fmt.Errorf("Stage1 Merkle root mismatch")
	}
	paths := make([][]fr.Element, r.Samples)
	for sample, index := range p.Indices {
		for position := r.Codeword - 1 + int(index); position > 0; position = (position - 1) / 2 {
			sibling := position - 1
			if position%2 == 1 {
				sibling = position + 1
			}
			paths[sample] = append(paths[sample], nodes[sibling])
		}
	}
	return paths, nil
}
func BuildRecursiveWitness(r *RecursiveRelation, p *RecursiveProofJSON) (*RecursiveCircuit, *ColumnTuple, RecursiveNativeTimings, error) {
	return buildRecursiveWitness(r, p, nil)
}
func buildRecursiveWitness(r *RecursiveRelation, p *RecursiveProofJSON, fixed *recursiveNativePrecomputation) (*RecursiveCircuit, *ColumnTuple, RecursiveNativeTimings, error) {
	var timing RecursiveNativeTimings
	begin := time.Now()
	if fixed == nil {
		if err := r.Validate(); err != nil {
			return nil, nil, timing, err
		}
	}
	schema := "ligetron.hybrid.columns.proof.v2"
	if r.PublicInputCount > 0 {
		schema = "ligetron.hybrid.columns.proof.v3"
	}
	if r.Masked() {
		schema = "ligetron.hybrid.columns.proof.v4"
	}
	if p.Schema != schema || p.RelationID != r.ID {
		return nil, nil, timing, fmt.Errorf("proof relation/schema mismatch")
	}
	if len(p.Indices) != r.Samples {
		return nil, nil, timing, fmt.Errorf("incorrect sample count")
	}
	if len(p.PublicInputs) != r.PublicInputCount || (r.PublicInputCount == 0 && p.PublicInputs != nil) {
		return nil, nil, timing, fmt.Errorf("incorrect application public input count")
	}
	publicInputs := make([]fr.Element, r.PublicInputCount)
	for i, words := range p.PublicInputs {
		var e error
		publicInputs[i], e = recursiveFieldLimbs(words)
		if e != nil {
			return nil, nil, timing, e
		}
	}
	root, err := recursiveDigest(p.Stage1.Root)
	if err != nil {
		return nil, nil, timing, err
	}
	instance, err := recursiveFieldLimbs(p.InstanceSum)
	if err != nil {
		return nil, nil, timing, err
	}
	claim, err := recursiveFieldLimbs(p.V)
	if err != nil {
		return nil, nil, timing, err
	}
	w, err := recursiveFlatten(p.Stage1.Rows, r, false)
	if err != nil {
		return nil, nil, timing, err
	}
	var masks []fr.Element
	if r.Masked() {
		if len(p.Stage1.MaskRows) != 3 {
			return nil, nil, timing, fmt.Errorf("masked proof requires three mask rows")
		}
		for _, words := range p.Stage1.MaskRows {
			row, e := recursiveFields(words, r.Samples)
			if e != nil {
				return nil, nil, timing, e
			}
			masks = append(masks, row...)
		}
	} else if len(p.Stage1.MaskRows) != 0 {
		return nil, nil, timing, fmt.Errorf("legacy proof cannot contain mask rows")
	}
	b, err := recursiveFlatten(p.CoefficientRows, r, true)
	if err != nil {
		return nil, nil, timing, err
	}
	var response [3][]fr.Element
	for i, words := range [][]uint32{p.Code1, p.Linear, p.Quadratic} {
		response[i], err = recursiveFields(words, r.Codeword)
		if err != nil {
			return nil, nil, timing, err
		}
	}
	timing.ParseSeconds = time.Since(begin).Seconds()
	t := time.Now()
	prefix := fr.Element{}
	if fixed != nil {
		prefix = fixed.prefix
	} else {
		prefix = Poseidon1HashBytesNative(PoseidonDomainRelation, []byte(r.ID))
	}
	tuple, challenges, err := recursiveTranscriptPrepared(r, prefix, root, instance, response, b, publicInputs...)
	if err != nil {
		return nil, nil, timing, err
	}
	if columnInteger(claim).String() != tuple.F {
		return nil, nil, timing, fmt.Errorf("fingerprint mismatch")
	}
	for i := range p.Indices {
		if p.Indices[i] != tuple.Indices[i] {
			return nil, nil, timing, fmt.Errorf("transcript sample mismatch")
		}
	}
	timing.TranscriptSeconds = time.Since(t).Seconds()
	t = time.Now()
	committed := append(append([]fr.Element{}, w...), masks...)
	paths, err := recursiveExpandPaths(r, p, committed, root)
	if err != nil {
		return nil, nil, timing, err
	}
	timing.MerkleSeconds = time.Since(t).Seconds()
	t = time.Now()
	var coefficients [3][]fr.Element
	plan := newColumnFFTPlan(r.Codeword, columnRoot(r.Codeword, false), true)
	for i := range response {
		coefficients[i] = append([]fr.Element(nil), response[i]...)
		plan.apply(coefficients[i])
		if r.Masked() {
			shift := r.coset()
			shift.Inverse(&shift)
			columnScalePowers(coefficients[i], shift)
		}
		length := r.responseLengths()[i]
		for _, coefficient := range coefficients[i][length:] {
			if !coefficient.IsZero() {
				return nil, nil, timing, fmt.Errorf("derived row %d exceeds degree bound", i)
			}
		}
		coefficients[i] = coefficients[i][:length]
	}
	timing.InterpolationSeconds = time.Since(t).Seconds()
	t = time.Now()
	if err := recursiveCheckAlgebra(r, response, coefficients, committed, b, instance, challenges, p.Indices); err != nil {
		return nil, nil, timing, err
	}
	timing.AlgebraSeconds = time.Since(t).Seconds()
	t = time.Now()
	assignment := NewRecursiveCircuit(r)
	assignment.R = tuple.R
	assignment.S = tuple.S
	assignment.F = tuple.F
	assignment.Stage1Root = columnInteger(root)
	assignment.Instance = columnInteger(instance)
	for i, x := range publicInputs {
		assignment.PublicInputs[i] = columnInteger(x)
	}
	for i, index := range tuple.Indices {
		assignment.Indices[i] = index
	}
	for i := range response {
		for j, v := range response[i] {
			assignment.Response[i][j] = columnInteger(v)
		}
		for j, v := range coefficients[i] {
			assignment.Coefficients[i][j] = columnInteger(v)
		}
	}
	for i := range w {
		assignment.WitnessColumns[i] = columnInteger(w[i])
		assignment.CoefficientColumns[i] = columnInteger(b[i])
	}
	for i := range masks {
		assignment.MaskColumns[i] = columnInteger(masks[i])
	}
	for i := range paths {
		for j, v := range paths[i] {
			assignment.Siblings[i][j] = columnInteger(v)
		}
	}
	timing.AssignmentSeconds = time.Since(t).Seconds()
	timing.TotalSeconds = time.Since(begin).Seconds()
	return assignment, &tuple, timing, nil
}
func ReadRecursiveProof(path string) (*RecursiveProofJSON, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buffered := bufio.NewReader(f)
	var source io.Reader = buffered
	magic, _ := buffered.Peek(2)
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		compressed, err := gzip.NewReader(buffered)
		if err != nil {
			return nil, err
		}
		defer compressed.Close()
		source = compressed
	}
	limited := &io.LimitedReader{R: source, N: (512 << 20) + 1}
	d := json.NewDecoder(limited)
	d.DisallowUnknownFields()
	var p RecursiveProofJSON
	if err = d.Decode(&p); err != nil {
		return nil, err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("trailing or invalid proof JSON: %v", err)
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("decoded proof JSON exceeds512MiB")
	}
	return &p, nil
}

// Keeping this comparison independent of Go struct encoding lets callers check
// an externally supplied tuple without replacing any claimed public value.
func recursiveTupleEqual(a, b *ColumnTuple) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}

func recursiveCheckAlgebra(r *RecursiveRelation, response, coeff [3][]fr.Element, w, b []fr.Element, instance fr.Element, challenges [3]fr.Element, indices []uint32) error {
	physicalRows := r.PhysicalRows()
	for _, row := range []int{1, 2} {
		message := make([]fr.Element, r.Packing)
		for i, v := range coeff[row] {
			message[i%r.Packing].Add(&message[i%r.Packing], &v)
		}
		newColumnFFTPlan(r.Packing, columnRoot(r.Packing, true), false).apply(message)
		var sum fr.Element
		for _, v := range message[:r.Packing-r.Samples] {
			if row == 2 && !v.IsZero() {
				return fmt.Errorf("quadratic decoded message is nonzero")
			}
			sum.Add(&sum, &v)
		}
		if row == 1 {
			sum.Add(&sum, &instance)
			if !sum.IsZero() {
				return fmt.Errorf("linear decoded sum plus affine is nonzero")
			}
		}
	}
	for sample, index := range indices {
		var code, linear, quadratic fr.Element
		codeWeight, quadWeight := challenges[1], challenges[2]
		for row := 0; row < physicalRows; row++ {
			v := w[row*r.Samples+sample]
			var term fr.Element
			term.Mul(&v, &codeWeight)
			code.Add(&code, &term)
			codeWeight.Mul(&codeWeight, &challenges[1])
			term.Mul(&v, &b[row*r.Samples+sample])
			linear.Add(&linear, &term)
		}
		row := 0
		for _, kind := range r.Layout {
			if kind == 3 {
				var residual fr.Element
				residual.Mul(&w[row*r.Samples+sample], &w[(row+1)*r.Samples+sample])
				residual.Sub(&residual, &w[(row+2)*r.Samples+sample])
				residual.Mul(&residual, &quadWeight)
				quadratic.Add(&quadratic, &residual)
				quadWeight.Mul(&quadWeight, &challenges[2])
			}
			row += kind
		}
		for row, actual := range []fr.Element{code, linear, quadratic} {
			if r.Masked() {
				actual.Add(&actual, &w[(physicalRows+row)*r.Samples+sample])
			}
			if !actual.Equal(&response[row][index]) {
				return fmt.Errorf("sample %d row %d test mismatch", sample, row)
			}
		}
	}
	return nil
}

// Nlohmann's canonical dump uses sorted UTF-8 keys, compact integer arrays, and
// unescaped non-ASCII strings. Implement the string encoding explicitly rather
// than depending on Go's additional HTML/U+2028 escaping conventions.
func recursiveCanonicalString(dst *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("invalid UTF-8 relation string")
	}
	dst.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			dst.WriteByte('\\')
			dst.WriteRune(r)
		case '\b':
			dst.WriteString(`\b`)
		case '\f':
			dst.WriteString(`\f`)
		case '\n':
			dst.WriteString(`\n`)
		case '\r':
			dst.WriteString(`\r`)
		case '\t':
			dst.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(dst, `\u%04x`, r)
			} else {
				dst.WriteRune(r)
			}
		}
	}
	dst.WriteByte('"')
	return nil
}
func (r *RecursiveRelation) expectedID() (string, error) {
	fields := map[string]any{
		"schema": r.Schema, "program_hash": r.ProgramHash, "packing_size": r.Packing, "codeword_size": r.Codeword, "sample_size": r.Samples, "security_level": r.Security, "relation_rows": r.RelationRows, "columns": r.Columns, "layout": r.Layout, "statement": r.Statement, "matrix_digest": r.MatrixDigest, "vk_digest": r.VKDigest, "hash": r.Hash,
	}
	if r.Schema == "ligetron.hybrid.columns.relation.v3" || r.Masked() {
		fields["public_input_count"] = r.PublicInputCount
	}
	if r.Masked() {
		fields["masking"] = r.Masking
		fields["coset_shift"] = r.CosetShift
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out bytes.Buffer
	out.WriteByte('{')
	for i, key := range keys {
		if i > 0 {
			out.WriteByte(',')
		}
		if err := recursiveCanonicalString(&out, key); err != nil {
			return "", err
		}
		out.WriteByte(':')
		switch value := fields[key].(type) {
		case string:
			if err := recursiveCanonicalString(&out, value); err != nil {
				return "", err
			}
		case int:
			out.WriteString(strconv.Itoa(value))
		case []int:
			out.WriteByte('[')
			for i, n := range value {
				if i > 0 {
					out.WriteByte(',')
				}
				out.WriteString(strconv.Itoa(n))
			}
			out.WriteByte(']')
		default:
			return "", fmt.Errorf("unsupported relation manifest type")
		}
	}
	out.WriteByte('}')
	digest := poseidon1LittleEndianBytes(Poseidon1HashBytesNative(PoseidonDomainRelation, out.Bytes()))
	return hex.EncodeToString(digest[:]), nil
}
