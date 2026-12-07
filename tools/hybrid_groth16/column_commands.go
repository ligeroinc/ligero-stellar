package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

const columnSetupFormat = "ligetron-hybrid-column-fingerprint-groth16-v1"

// ColumnMetadata is separate from the old scalar R^T A S statement. The
// externally trusted metadata and key select both A and the encoder parameters.
type ColumnMetadata struct {
	Format               string  `json:"format"`
	MatrixDigest         string  `json:"matrix_digest"`
	VKDigest             string  `json:"vk_digest"`
	CircuitDigest        string  `json:"circuit_digest"`
	PKDigest             string  `json:"pk_digest"`
	Rows                 int     `json:"rows"`
	Columns              int     `json:"columns"`
	RelationRows         int     `json:"relation_rows"`
	Nonzeros             int     `json:"nonzeros"`
	Packing              int     `json:"packing"`
	Samples              int     `json:"samples"`
	CosetShift           string  `json:"coset_shift,omitempty"`
	CodewordLength       int     `json:"codeword_length"`
	PhysicalRows         int     `json:"physical_rows"`
	Constraints          int     `json:"constraints"`
	PublicInputs         int     `json:"public_inputs"`
	MatrixSeconds        float64 `json:"matrix_seconds"`
	CompileSeconds       float64 `json:"compile_seconds"`
	SetupSeconds         float64 `json:"setup_seconds"`
	SerializationSeconds float64 `json:"serialization_seconds"`
}

func (m *ColumnMetadata) parameters() ColumnParameters {
	return ColumnParameters{Packing: m.Packing, Samples: m.Samples, CosetShift: m.CosetShift}
}

type ColumnTuple struct {
	R            string   `json:"r"`
	S            string   `json:"s"`
	F            string   `json:"f"`
	Indices      []uint32 `json:"indices"`
	PublicInputs []string `json:"public_inputs,omitempty"`
}
type ColumnRun struct {
	NativeTimings                       *ColumnNativeResult `json:"native_timings,omitempty"`
	NativeWitnessSeconds                float64             `json:"native_witness_seconds"`
	WitnessEncodingSeconds              float64             `json:"witness_encoding_seconds"`
	ProveSeconds                        float64             `json:"prove_seconds"`
	SelfVerifySeconds                   float64             `json:"self_verify_seconds"`
	ProofSerializationSeconds           float64             `json:"proof_serialization_seconds"`
	IndependentVerifySeconds            float64             `json:"independent_verify_seconds"`
	ProofBytes                          int64               `json:"proof_bytes"`
	ProofPath                           string              `json:"proof_path,omitempty"`
	OnlineSecondsExcludingSerialization float64             `json:"online_seconds_excluding_serialization"`
}
type ColumnResult struct {
	Command            string          `json:"command"`
	Success            bool            `json:"success"`
	Verified           bool            `json:"verified"`
	Preloaded          bool            `json:"preloaded"`
	Scope              string          `json:"scope"`
	Tuple              *ColumnTuple    `json:"public_tuple,omitempty"`
	Metadata           *ColumnMetadata `json:"metadata,omitempty"`
	LoadSeconds        float64         `json:"load_seconds"`
	DirectCheckSeconds float64         `json:"independent_direct_check_seconds"`
	DirectCheckPassed  bool            `json:"independent_direct_check_passed"`
	InstanceSum        string          `json:"instance_sum,omitempty"`
	Runs               []ColumnRun     `json:"runs,omitempty"`
	Medians            *ColumnRun      `json:"medians,omitempty"`
	NegativeChecks     map[string]bool `json:"negative_checks,omitempty"`
	ProcessSeconds     float64         `json:"process_seconds"`
	WorkerSeconds      float64         `json:"worker_seconds,omitempty"`
	RequestSeconds     float64         `json:"request_seconds,omitempty"`
	WorkerPeakRSSBytes uint64          `json:"worker_peak_rss_bytes,omitempty"`
	GoVersion          string          `json:"go_version"`
	GOMAXPROCS         int             `json:"gomaxprocs"`
}

func readStrictJSON(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	stat, err := f.Stat()
	if err != nil {
		return err
	}
	if stat.Size() > 1<<20 {
		return errors.New("JSON input exceeds 1 MiB")
	}
	return nil
}
func readColumnMetadata(path string) (*ColumnMetadata, error) {
	var m ColumnMetadata
	if err := readStrictJSON(path, &m); err != nil {
		return nil, err
	}
	if m.Format != columnSetupFormat || m.Rows != m.RelationRows+1 || m.Columns < 1 || m.Constraints < 1 || m.PublicInputs != m.Samples+3 {
		return nil, errors.New("incompatible column-fingerprint setup metadata")
	}
	a := &Matrix{Rows: m.Rows, Cols: m.Columns}
	if err := m.parameters().Validate(a); err != nil {
		return nil, err
	}
	ell := m.Packing - m.Samples
	if m.CodewordLength != 4*m.Packing || m.PhysicalRows != (m.Columns-1+ell-1)/ell {
		return nil, errors.New("inconsistent column-fingerprint dimensions")
	}
	for _, digest := range []string{m.MatrixDigest, m.VKDigest, m.CircuitDigest, m.PKDigest} {
		if len(digest) != 64 {
			return nil, errors.New("invalid setup digest")
		}
	}
	return &m, nil
}
func validateColumnArtifacts(dir string, m *ColumnMetadata) error {
	for name, want := range map[string]string{"circuit.r1cs": m.CircuitDigest, "proving.key": m.PKDigest, "verifying.key": m.VKDigest} {
		got, err := fileDigest(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("setup artifact digest mismatch: %s", name)
		}
	}
	return nil
}
func columnSetup(matrixPath, dir string, p ColumnParameters, res *ColumnResult) error {
	// Refuse every existing output directory, including incomplete setups.
	if err := os.MkdirAll(filepath.Dir(dir), 0755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0755); err != nil {
		return fmt.Errorf("setup requires a new output directory: %w", err)
	}
	t := time.Now()
	a, source, err := LoadStage0Matrix(matrixPath)
	if err != nil {
		return err
	}
	if err = p.Validate(a); err != nil {
		return err
	}
	ell := p.Packing - p.Samples
	m := &ColumnMetadata{Format: columnSetupFormat, MatrixDigest: a.Digest(), Rows: a.Rows, Columns: a.Cols, RelationRows: source.ConstraintRows, Nonzeros: len(a.Entries), Packing: p.Packing, Samples: p.Samples, CosetShift: p.CosetShift, CodewordLength: 4 * p.Packing, PhysicalRows: (a.Cols - 1 + ell - 1) / ell, PublicInputs: 3 + p.Samples, MatrixSeconds: time.Since(t).Seconds()}
	t = time.Now()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewColumnCircuit(a, p))
	if err != nil {
		return err
	}
	m.CompileSeconds = time.Since(t).Seconds()
	m.Constraints = ccs.GetNbConstraints()
	t = time.Now()
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return err
	}
	m.SetupSeconds = time.Since(t).Seconds()
	t = time.Now()
	for name, obj := range map[string]io.WriterTo{"circuit.r1cs": ccs, "proving.key": pk, "verifying.key": vk} {
		if _, err = writeObject(filepath.Join(dir, name), obj); err != nil {
			return err
		}
	}
	if m.VKDigest, err = fileDigest(filepath.Join(dir, "verifying.key")); err != nil {
		return err
	}
	if m.CircuitDigest, err = fileDigest(filepath.Join(dir, "circuit.r1cs")); err != nil {
		return err
	}
	if m.PKDigest, err = fileDigest(filepath.Join(dir, "proving.key")); err != nil {
		return err
	}
	m.SerializationSeconds = time.Since(t).Seconds()
	if err = writeJSON(filepath.Join(dir, "metadata.json"), m); err != nil {
		return err
	}
	res.Metadata = m
	return nil
}

type columnResident struct {
	Backend ProverBackendInfo
	a       *Matrix
	m       *ColumnMetadata
	ccs     constraint.ConstraintSystem
	pk      groth16.ProvingKey
	vk      groth16.VerifyingKey
}

func loadColumnResident(dir, matrixPath string) (*columnResident, error) {
	m, err := readColumnMetadata(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return nil, err
	}
	if err = validateColumnArtifacts(dir, m); err != nil {
		return nil, err
	}
	a, _, err := LoadStage0Matrix(matrixPath)
	if err != nil {
		return nil, err
	}
	if a.Digest() != m.MatrixDigest {
		return nil, errors.New("matrix digest does not match column setup")
	}
	if err = m.parameters().Validate(a); err != nil {
		return nil, err
	}
	pk, err := newBackendProvingKey()
	if err != nil {
		return nil, err
	}
	r := &columnResident{a: a, m: m, ccs: groth16.NewCS(ecc.BN254), pk: pk, vk: groth16.NewVerifyingKey(ecc.BN254)}
	for name, obj := range map[string]io.ReaderFrom{"circuit.r1cs": r.ccs, "proving.key": r.pk, "verifying.key": r.vk} {
		if err = readObject(filepath.Join(dir, name), obj); err != nil {
			return nil, err
		}
	}
	if r.ccs.GetNbConstraints() != m.Constraints {
		return nil, errors.New("constraint count does not match setup metadata")
	}
	if r.Backend, err = prepareBackendProver(r.ccs, r.pk); err != nil {
		return nil, err
	}
	newColumnFFTPlan(m.Packing, columnRoot(m.Packing, true), true)
	columnCodewordPoints(m.CodewordLength)
	return r, nil
}
func readColumnIndices(input string) ([]uint32, error) {
	var indices []uint32
	if strings.HasPrefix(strings.TrimSpace(input), "[") {
		if len(input) > 1<<20 {
			return nil, errors.New("indices exceed 1 MiB")
		}
		d := json.NewDecoder(strings.NewReader(input))
		if err := d.Decode(&indices); err != nil {
			return nil, err
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return nil, errors.New("trailing indices JSON")
		}
	} else {
		if input == "" {
			return nil, errors.New("--indices is required")
		}
		if err := readStrictJSON(input, &indices); err != nil {
			return nil, err
		}
	}
	return indices, nil
}

// Application values are transported with the companion result so a caller can
// join it with recursion, but only the recursive public witness constrains X.
func readColumnPublicInputs(input string) ([]string, error) {
	if input == "" {
		return nil, nil
	}
	var values []string
	if strings.HasPrefix(strings.TrimSpace(input), "[") {
		if len(input) > 1<<20 {
			return nil, errors.New("public inputs exceed 1 MiB")
		}
		d := json.NewDecoder(strings.NewReader(input))
		if err := d.Decode(&values); err != nil {
			return nil, err
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return nil, errors.New("trailing public inputs JSON")
		}
	} else if err := readStrictJSON(input, &values); err != nil {
		return nil, err
	}
	if len(values) < 1 || len(values) > 64 {
		return nil, errors.New("--public-inputs requires 1 through 64 field values")
	}
	for _, value := range values {
		if _, err := parseScalar(value); err != nil {
			return nil, fmt.Errorf("application public input: %w", err)
		}
	}
	return values, nil
}
func validateColumnTuple(p ColumnParameters, t ColumnTuple) (r, s, f *big.Int, err error) {
	if len(t.PublicInputs) > 64 {
		return nil, nil, nil, errors.New("too many application public inputs")
	}
	for _, x := range t.PublicInputs {
		if _, e := parseScalar(x); e != nil {
			return nil, nil, nil, fmt.Errorf("application public input: %w", e)
		}
	}
	if r, err = parseScalar(t.R); err != nil {
		return nil, nil, nil, fmt.Errorf("r: %w", err)
	}
	if s, err = parseScalar(t.S); err != nil {
		return nil, nil, nil, fmt.Errorf("s: %w", err)
	}
	if f, err = parseScalar(t.F); err != nil {
		return nil, nil, nil, fmt.Errorf("f: %w", err)
	}
	if r.Sign() == 0 || s.Sign() == 0 {
		return nil, nil, nil, errors.New("protocol challenges r and s must be nonzero")
	}
	if len(t.Indices) != p.Samples {
		return nil, nil, nil, errors.New("sample index count does not match trusted parameters")
	}
	for _, index := range t.Indices {
		if uint64(index) >= uint64(4*p.Packing) {
			return nil, nil, nil, errors.New("sample index outside codeword")
		}
	}
	return r, s, f, nil
}
func columnPublic(p ColumnParameters, t ColumnTuple) (witness.Witness, error) {
	r, s, f, err := validateColumnTuple(p, t)
	if err != nil {
		return nil, err
	}
	assignment := &ColumnCircuit{R: r, S: s, F: f, Indices: make([]frontend.Variable, len(t.Indices))}
	for i, j := range t.Indices {
		assignment.Indices[i] = j
	}
	return frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
}
func loadColumnVerifier(metadataPath, vkPath string) (*ColumnMetadata, groth16.VerifyingKey, error) {
	m, err := readColumnMetadata(metadataPath)
	if err != nil {
		return nil, nil, err
	}
	digest, err := fileDigest(vkPath)
	if err != nil {
		return nil, nil, err
	}
	if digest != m.VKDigest {
		return nil, nil, errors.New("trusted key does not match column metadata")
	}
	vk := groth16.NewVerifyingKey(ecc.BN254)
	if err = readObject(vkPath, vk); err != nil {
		return nil, nil, err
	}
	return m, vk, nil
}
func columnVerify(metadataPath, vkPath, proofPath string, tuple ColumnTuple, res *ColumnResult) error {
	t := time.Now()
	m, vk, err := loadColumnVerifier(metadataPath, vkPath)
	if err != nil {
		return err
	}
	public, err := columnPublic(m.parameters(), tuple)
	if err != nil {
		return err
	}
	proof := groth16.NewProof(ecc.BN254)
	if err = readProof(proofPath, proof); err != nil {
		return err
	}
	res.LoadSeconds = time.Since(t).Seconds()
	res.Metadata = m
	t = time.Now()
	if err = groth16.Verify(proof, vk, public); err != nil {
		return err
	}
	res.Runs = []ColumnRun{{IndependentVerifySeconds: time.Since(t).Seconds()}}
	res.Verified = true
	return nil
}
func columnProveResident(resident *columnResident, tuple ColumnTuple, proofPath string) (ColumnRun, groth16.Proof, error) {
	run := ColumnRun{ProofPath: proofPath}
	r, s, f, err := validateColumnTuple(resident.m.parameters(), tuple)
	if err != nil {
		return run, nil, err
	}
	var rf, sf fr.Element
	rf.SetBigInt(r)
	sf.SetBigInt(s)
	start := time.Now()
	assignment, native, err := buildColumnWitness(resident.a, resident.m.parameters(), rf, sf, tuple.Indices, true)
	if err != nil {
		return run, nil, err
	}
	run.NativeWitnessSeconds = time.Since(start).Seconds()
	run.NativeTimings = &native
	// Preserve the caller's claim; never replace it with the native calculation.
	assignment.F = f
	start = time.Now()
	full, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		return run, nil, err
	}
	public, err := full.Public()
	if err != nil {
		return run, nil, err
	}
	run.WitnessEncodingSeconds = time.Since(start).Seconds()
	start = time.Now()
	proof, err := backendProve(resident.ccs, resident.pk, full)
	run.ProveSeconds = time.Since(start).Seconds()
	if err != nil {
		return run, nil, err
	}
	start = time.Now()
	if err = groth16.Verify(proof, resident.vk, public); err != nil {
		return run, nil, fmt.Errorf("generated column proof failed self verification: %w", err)
	}
	run.SelfVerifySeconds = time.Since(start).Seconds()
	start = time.Now()
	if proofPath != "" {
		run.ProofBytes, err = writeObject(proofPath, proof)
	} else {
		var encoded bytes.Buffer
		run.ProofBytes, err = proof.WriteTo(&encoded)
	}
	run.ProofSerializationSeconds = time.Since(start).Seconds()
	if err != nil {
		return run, nil, err
	}
	run.OnlineSecondsExcludingSerialization = run.NativeWitnessSeconds + run.WitnessEncodingSeconds + run.ProveSeconds + run.SelfVerifySeconds
	return run, proof, nil
}
func columnProve(dir, matrixPath, proofPath string, tuple ColumnTuple, res *ColumnResult) error {
	t := time.Now()
	resident, err := loadColumnResident(dir, matrixPath)
	if err != nil {
		return err
	}
	runtime.GC()
	res.LoadSeconds = time.Since(t).Seconds()
	res.Metadata = resident.m
	run, _, err := columnProveResident(resident, tuple, proofPath)
	res.Runs = []ColumnRun{run}
	res.Verified = err == nil
	return err
}
func columnNegativeChecks(vk groth16.VerifyingKey, p ColumnParameters, proof groth16.Proof, tuple ColumnTuple) (map[string]bool, error) {
	checks := make(map[string]bool)
	increment := func(s string) string {
		v, _ := parseScalar(s)
		v.Add(v, big.NewInt(1))
		v.Mod(v, fr.Modulus())
		if v.Sign() == 0 {
			v.SetInt64(1)
		}
		return v.String()
	}
	for _, name := range []string{"changed_r", "changed_s", "changed_f", "changed_index"} {
		bad := tuple
		bad.Indices = append([]uint32(nil), tuple.Indices...)
		switch name {
		case "changed_r":
			bad.R = increment(bad.R)
		case "changed_s":
			bad.S = increment(bad.S)
		case "changed_f":
			bad.F = increment(bad.F)
		case "changed_index":
			bad.Indices[0] = (bad.Indices[0] + 1) % uint32(4*p.Packing)
		}
		public, err := columnPublic(p, bad)
		if err != nil {
			return nil, err
		}
		checks[name] = groth16.Verify(proof, vk, public) != nil
		if !checks[name] {
			return nil, fmt.Errorf("negative binding check accepted %s", name)
		}
	}
	var b bytes.Buffer
	if _, err := proof.WriteTo(&b); err != nil {
		return nil, err
	}
	checks["trailing_proof_bytes"] = decodeProof(append(b.Bytes(), 0), groth16.NewProof(ecc.BN254)) != nil
	if !checks["trailing_proof_bytes"] {
		return nil, errors.New("negative proof framing check failed")
	}
	return checks, nil
}
func columnMedians(runs []ColumnRun) *ColumnRun {
	median := func(get func(ColumnRun) float64) float64 {
		x := make([]float64, len(runs))
		for i, r := range runs {
			x[i] = get(r)
		}
		slices.Sort(x)
		if len(x)%2 == 1 {
			return x[len(x)/2]
		}
		return (x[len(x)/2-1] + x[len(x)/2]) / 2
	}
	return &ColumnRun{
		NativeTimings:        &ColumnNativeResult{PhysicalRows: runs[0].NativeTimings.PhysicalRows, MatrixSeconds: median(func(r ColumnRun) float64 { return r.NativeTimings.MatrixSeconds }), FoldSeconds: median(func(r ColumnRun) float64 { return r.NativeTimings.FoldSeconds }), InterpolationSeconds: median(func(r ColumnRun) float64 { return r.NativeTimings.InterpolationSeconds }), DivisionSeconds: median(func(r ColumnRun) float64 { return r.NativeTimings.DivisionSeconds }), AssignmentSeconds: median(func(r ColumnRun) float64 { return r.NativeTimings.AssignmentSeconds }), TotalSeconds: median(func(r ColumnRun) float64 { return r.NativeTimings.TotalSeconds })},
		NativeWitnessSeconds: median(func(r ColumnRun) float64 { return r.NativeWitnessSeconds }), WitnessEncodingSeconds: median(func(r ColumnRun) float64 { return r.WitnessEncodingSeconds }), ProveSeconds: median(func(r ColumnRun) float64 { return r.ProveSeconds }), SelfVerifySeconds: median(func(r ColumnRun) float64 { return r.SelfVerifySeconds }), ProofSerializationSeconds: median(func(r ColumnRun) float64 { return r.ProofSerializationSeconds }), IndependentVerifySeconds: median(func(r ColumnRun) float64 { return r.IndependentVerifySeconds }), ProofBytes: runs[0].ProofBytes, OnlineSecondsExcludingSerialization: median(func(r ColumnRun) float64 { return r.OnlineSecondsExcludingSerialization }),
	}
}
func columnBench(dir, matrixPath, out string, tuple ColumnTuple, runs int, res *ColumnResult) error {
	if runs < 1 || runs > 100 {
		return errors.New("--runs must be between 1 and 100")
	}
	if err := os.MkdirAll(filepath.Dir(out), 0755); err != nil {
		return err
	}
	if err := os.Mkdir(out, 0755); err != nil {
		return fmt.Errorf("benchmark requires a new output directory: %w", err)
	}
	t := time.Now()
	resident, err := loadColumnResident(dir, matrixPath)
	if err != nil {
		return err
	}
	_, independentVK, err := loadColumnVerifier(filepath.Join(dir, "metadata.json"), filepath.Join(dir, "verifying.key"))
	if err != nil {
		return err
	}
	runtime.GC()
	res.LoadSeconds = time.Since(t).Seconds()
	res.Metadata = resident.m
	res.Preloaded = true
	// Benchmark mode computes its valid F, then validates it independently by
	// encoding every matrix row. Prove mode always requires the caller's F.
	if tuple.F == "" {
		tuple.F = "0"
	}
	r, s, _, err := validateColumnTuple(resident.m.parameters(), tuple)
	if err != nil {
		return err
	}
	var rf, sf fr.Element
	rf.SetBigInt(r)
	sf.SetBigInt(s)
	t = time.Now()
	_, native, err := BuildColumnWitness(resident.a, resident.m.parameters(), rf, sf, tuple.Indices)
	if err != nil {
		return err
	}
	direct, err := EvaluateColumnFingerprintDirect(resident.a, resident.m.parameters(), rf, sf, tuple.Indices)
	if err != nil {
		return err
	}
	if !direct.Equal(&native.Fingerprint) {
		return errors.New("folded witness disagrees with independent direct encoded-column fingerprint")
	}
	res.DirectCheckSeconds = time.Since(t).Seconds()
	res.DirectCheckPassed = true
	res.InstanceSum = columnInteger(native.InstanceSum).String()
	tuple.F = columnInteger(native.Fingerprint).String()
	res.Tuple = &tuple
	// Release the one-time direct-check FFT and coefficient buffers before the
	// first timed proof, just as artifact loading is collected before timing.
	runtime.GC()
	if err = writeJSON(filepath.Join(out, "public.json"), tuple); err != nil {
		return err
	}
	for i := 0; i < runs; i++ {
		path := filepath.Join(out, fmt.Sprintf("proof-%d.bin", i+1))
		run, proof, err := columnProveResident(resident, tuple, path)
		if err != nil {
			return err
		}
		// Deserialize the output and create a fresh public witness; neither native
		// A evaluation nor the prover's witness participates in verification.
		decoded := groth16.NewProof(ecc.BN254)
		if err = readProof(path, decoded); err != nil {
			return err
		}
		public, err := columnPublic(resident.m.parameters(), tuple)
		if err != nil {
			return err
		}
		t = time.Now()
		if err = groth16.Verify(decoded, independentVK, public); err != nil {
			return err
		}
		run.IndependentVerifySeconds = time.Since(t).Seconds()
		res.Runs = append(res.Runs, run)
		if i == 0 {
			res.NegativeChecks, err = columnNegativeChecks(independentVK, resident.m.parameters(), proof, tuple)
			if err != nil {
				return err
			}
		}
	}
	res.Medians = columnMedians(res.Runs)
	res.Verified = true
	return nil
}

func runColumns(args []string) (res ColumnResult, report string, err error) {
	start := time.Now()
	res = ColumnResult{Scope: "companion only; late Fiat-Shamir transcript and full hybrid integration are external", GoVersion: runtime.Version(), GOMAXPROCS: runtime.GOMAXPROCS(0)}
	defer func() { res.ProcessSeconds = time.Since(start).Seconds(); res.Success = err == nil }()
	if len(args) == 0 {
		return res, "", errors.New("expected a columns command")
	}
	res.Command = args[0]
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	matrixPath := flags.String("matrix", "", "stage-0 matrix exported for the selected packing")
	out := flags.String("out", "", "new output directory")
	dir := flags.String("artifacts", "", "column setup directory")
	metadataPath := flags.String("metadata", "", "externally trusted column metadata JSON")
	vk := flags.String("vk", "", "externally trusted verification key")
	proof := flags.String("proof", "", "proof path")
	reportPath := flags.String("report", "", "optional JSON result path")
	packing := flags.Int("packing", 4096, "message-domain size")
	samples := flags.Int("samples", 72, "sampled columns")
	cosetShift := flags.String("coset-shift", "", "masked columns encoding coset (5); empty retains legacy encoding")
	runs := flags.Int("runs", 3, "benchmark repetitions")
	rstr := flags.String("r", "", "nonzero canonical Fr decimal")
	sstr := flags.String("s", "", "nonzero canonical Fr decimal")
	fstr := flags.String("f", "", "claimed canonical Fr fingerprint")
	indexInput := flags.String("indices", "", "JSON uint32 array or path to its JSON file")
	publicInput := flags.String("public-inputs", "", "optional JSON canonical decimal-string array or path to its JSON file; bound by recursion")
	if err = flags.Parse(args[1:]); err != nil {
		return res, *reportPath, err
	}
	report = *reportPath
	if flags.NArg() != 0 {
		return res, report, errors.New("unexpected positional arguments")
	}
	switch res.Command {
	case "columns-setup":
		if *matrixPath == "" || *out == "" {
			return res, report, errors.New("columns-setup requires --matrix and --out")
		}
		err = columnSetup(*matrixPath, *out, ColumnParameters{Packing: *packing, Samples: *samples, CosetShift: *cosetShift}, &res)
	case "columns-prove", "columns-verify", "columns-bench":
		var indices []uint32
		indices, err = readColumnIndices(*indexInput)
		if err != nil {
			return res, report, err
		}
		tuple := ColumnTuple{R: *rstr, S: *sstr, F: *fstr, Indices: indices}
		tuple.PublicInputs, err = readColumnPublicInputs(*publicInput)
		if err != nil {
			return res, report, err
		}
		res.Tuple = &tuple
		if res.Command == "columns-verify" {
			if *metadataPath == "" && *dir != "" {
				*metadataPath = filepath.Join(*dir, "metadata.json")
			}
			if *vk == "" && *dir != "" {
				*vk = filepath.Join(*dir, "verifying.key")
			}
			if *metadataPath == "" || *vk == "" || *proof == "" {
				return res, report, errors.New("columns-verify requires --metadata, --vk, --proof (or --artifacts for trusted metadata/key)")
			}
			if socket := os.Getenv(columnWorkerSocketEnv); socket != "" {
				err = columnRemote(socket, res.Command, *metadataPath, *vk, *proof, tuple, &res)
			} else {
				err = columnVerify(*metadataPath, *vk, *proof, tuple, &res)
			}
		} else {
			if *dir == "" || *matrixPath == "" {
				return res, report, errors.New("columns proving requires --artifacts and --matrix")
			}
			if res.Command == "columns-prove" {
				if *proof == "" || *fstr == "" {
					return res, report, errors.New("columns-prove requires --proof and --f")
				}
				if socket := os.Getenv(columnWorkerSocketEnv); socket != "" {
					err = columnRemote(socket, res.Command, filepath.Join(*dir, "metadata.json"), "", *proof, tuple, &res)
				} else {
					err = columnProve(*dir, *matrixPath, *proof, tuple, &res)
				}
			} else {
				if *out == "" {
					return res, report, errors.New("columns-bench requires --out")
				}
				if *fstr != "" {
					return res, report, errors.New("columns-bench derives F; use columns-prove to prove a caller-supplied claim")
				}
				err = columnBench(*dir, *matrixPath, *out, tuple, *runs, &res)
			}
		}
	default:
		err = errors.New("unknown columns command")
	}
	return res, report, err
}
func columnsCommand(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "columns-serve" {
		return columnServe(args[1:], out)
	}
	res, report, err := runColumns(args)
	if err != nil {
		return err
	}
	if report != "" {
		if err = writeJSON(report, res); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(res)
}
