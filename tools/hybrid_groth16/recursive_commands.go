package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

const recursiveSetupFormat = "ligetron-columns-poseidon1-recursive-groth16-v1"

type RecursiveMetadata struct {
	CompileProcessPeakRSSBytes uint64            `json:"compile_process_peak_rss_bytes"`
	SetupProcessPeakRSSBytes   uint64            `json:"setup_process_peak_rss_bytes"`
	Format                     string            `json:"format"`
	Relation                   RecursiveRelation `json:"relation"`
	Poseidon                   string            `json:"poseidon"`
	Constraints                int               `json:"constraints"`
	PublicInputs               int               `json:"public_inputs"`
	InternalVariables          int               `json:"internal_variables"`
	SecretVariables            int               `json:"secret_variables"`
	CircuitDigest              string            `json:"circuit_digest"`
	PKDigest                   string            `json:"pk_digest"`
	VKDigest                   string            `json:"vk_digest"`
	CompileSeconds             float64           `json:"compile_seconds"`
	SetupSeconds               float64           `json:"setup_seconds"`
	SerializationSeconds       float64           `json:"serialization_seconds"`
}
type RecursiveRun struct {
	PreparationProcessPeakRSSBytes uint64                 `json:"preparation_process_peak_rss_bytes"`
	ProveProcessPeakRSSBytes       uint64                 `json:"prove_process_peak_rss_bytes"`
	Native                         RecursiveNativeTimings `json:"native"`
	WitnessEncodingSeconds         float64                `json:"witness_encoding_seconds"`
	ProveSeconds                   float64                `json:"prove_seconds"`
	SelfVerifySeconds              float64                `json:"self_verify_seconds"`
	IndependentVerifySeconds       float64                `json:"independent_verify_seconds"`
	SerializationSeconds           float64                `json:"serialization_seconds"`
	OnlineSeconds                  float64                `json:"online_seconds_excluding_serialization"`
	ProofPath                      string                 `json:"proof_path"`
	ProofBytes                     int64                  `json:"proof_bytes"`
}
type RecursiveResult struct {
	ArtifactLoadProcessPeakRSSBytes uint64             `json:"artifact_load_process_peak_rss_bytes"`
	ProcessPeakRSSBytes             uint64             `json:"process_peak_rss_bytes"`
	Command                         string             `json:"command"`
	Success                         bool               `json:"success"`
	Verified                        bool               `json:"verified"`
	Preloaded                       bool               `json:"preloaded"`
	Scope                           string             `json:"scope"`
	Metadata                        *RecursiveMetadata `json:"metadata,omitempty"`
	PublicTuple                     *ColumnTuple       `json:"public_tuple,omitempty"`
	ArtifactLoadSeconds             float64            `json:"artifact_load_seconds"`
	ProofJSONReadSeconds            float64            `json:"proof_json_read_seconds"`
	Runs                            []RecursiveRun     `json:"runs,omitempty"`
	NegativeChecks                  map[string]bool    `json:"negative_checks,omitempty"`
	ProcessSeconds                  float64            `json:"process_seconds"`
	GoVersion                       string             `json:"go_version"`
	GOMAXPROCS                      int                `json:"gomaxprocs"`
	GoHeapSystemBytes               uint64             `json:"go_heap_system_bytes"`
	GoTotalSystemBytes              uint64             `json:"go_total_system_bytes"`
}

func recursiveSetup(relationPath, dir string, res *RecursiveResult) error {
	relation, err := ReadRecursiveRelation(relationPath)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(dir), 0755); err != nil {
		return err
	}
	if err = os.Mkdir(dir, 0755); err != nil {
		return fmt.Errorf("recursive setup requires a new directory: %w", err)
	}
	m := &RecursiveMetadata{Format: recursiveSetupFormat, Relation: *relation, Poseidon: "Poseidon1 BN254 t=5 rate=4 RF=8 RP=60 alpha=5", PublicInputs: relation.PublicArity()}
	res.Metadata = m
	t := time.Now()
	fmt.Fprintln(os.Stderr, "recursive: compiling full Ligetron verifier")
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewRecursiveCircuit(relation))
	if err != nil {
		return err
	}
	m.CompileSeconds = time.Since(t).Seconds()
	m.CompileProcessPeakRSSBytes = processPeakRSSBytes()
	m.Constraints = ccs.GetNbConstraints()
	m.InternalVariables = ccs.GetNbInternalVariables()
	m.SecretVariables = ccs.GetNbSecretVariables()
	fmt.Fprintf(os.Stderr, "recursive: %d constraints compiled in %.3fs; starting Groth16 setup\n", m.Constraints, m.CompileSeconds)
	runtime.GC()
	t = time.Now()
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return err
	}
	m.SetupSeconds = time.Since(t).Seconds()
	m.SetupProcessPeakRSSBytes = processPeakRSSBytes()
	fmt.Fprintf(os.Stderr, "recursive: setup completed in %.3fs; saving artifacts\n", m.SetupSeconds)
	t = time.Now()
	for name, obj := range map[string]io.WriterTo{"circuit.r1cs": ccs, "proving.key": pk, "verifying.key": vk} {
		if _, err = writeObject(filepath.Join(dir, name), obj); err != nil {
			return err
		}
	}
	if m.CircuitDigest, err = fileDigest(filepath.Join(dir, "circuit.r1cs")); err != nil {
		return err
	}
	if m.PKDigest, err = fileDigest(filepath.Join(dir, "proving.key")); err != nil {
		return err
	}
	if m.VKDigest, err = fileDigest(filepath.Join(dir, "verifying.key")); err != nil {
		return err
	}
	m.SerializationSeconds = time.Since(t).Seconds()
	return writeJSON(filepath.Join(dir, "metadata.json"), m)
}
func readRecursiveMetadata(path string) (*RecursiveMetadata, error) {
	if browserHasGKRSetup(filepath.Dir(path)) {
		return browserReadGKRMetadata(filepath.Dir(path))
	}
	var m RecursiveMetadata
	if err := recursiveReadJSON(path, &m, 1<<20); err != nil {
		return nil, err
	}
	if m.Format != recursiveSetupFormat || m.PublicInputs != m.Relation.PublicArity() || m.Constraints <= 0 || m.Poseidon != "Poseidon1 BN254 t=5 rate=4 RF=8 RP=60 alpha=5" {
		return nil, fmt.Errorf("incompatible recursive setup metadata")
	}
	if err := m.Relation.Validate(); err != nil {
		return nil, err
	}
	for _, d := range []string{m.CircuitDigest, m.PKDigest, m.VKDigest} {
		if len(d) != 64 {
			return nil, fmt.Errorf("invalid recursive artifact digest")
		}
	}
	return &m, nil
}

type recursiveResident struct {
	Backend ProverBackendInfo
	Native  *recursiveNativePrecomputation
	m       *RecursiveMetadata
	ccs     constraint.ConstraintSystem
	pk      groth16.ProvingKey
	vk      groth16.VerifyingKey
}

func loadRecursiveResident(dir string) (*recursiveResident, error) {
	if browserHasGKRSetup(dir) {
		return browserLoadGKRResident(dir)
	}
	m, err := readRecursiveMetadata(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return nil, err
	}
	for name, want := range map[string]string{"circuit.r1cs": m.CircuitDigest, "proving.key": m.PKDigest, "verifying.key": m.VKDigest} {
		got, err := fileDigest(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if got != want {
			return nil, fmt.Errorf("recursive %s digest mismatch", name)
		}
	}
	pk, err := newBackendProvingKey()
	if err != nil {
		return nil, err
	}
	r := &recursiveResident{m: m, ccs: groth16.NewCS(ecc.BN254), pk: pk, vk: groth16.NewVerifyingKey(ecc.BN254)}
	for name, obj := range map[string]io.ReaderFrom{"circuit.r1cs": r.ccs, "proving.key": r.pk, "verifying.key": r.vk} {
		if err := readObject(filepath.Join(dir, name), obj); err != nil {
			return nil, err
		}
	}
	if r.ccs.GetNbConstraints() != m.Constraints || r.ccs.GetNbPublicVariables() != m.PublicInputs+1 {
		return nil, fmt.Errorf("recursive circuit metadata mismatch")
	}
	if r.Backend, err = prepareBackendProver(r.ccs, r.pk); err != nil {
		return nil, err
	}
	if r.Native, err = prepareRecursiveNative(&m.Relation); err != nil {
		return nil, err
	}
	return r, nil
}
func recursiveProveResident(resident *recursiveResident, p *RecursiveProofJSON, proofPath string, expected *ColumnTuple) (RecursiveRun, *ColumnTuple, groth16.Proof, error) {
	var run RecursiveRun
	run.ProofPath = proofPath
	assignment, tuple, native, err := resident.Native.Build(p)
	run.Native = native
	if err != nil {
		return run, nil, nil, err
	}
	if expected != nil && !recursiveTupleEqual(expected, tuple) {
		return run, nil, nil, fmt.Errorf("recursive tuple differs from external companion tuple")
	}
	t := time.Now()
	full, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		return run, nil, nil, err
	}
	public, err := full.Public()
	if err != nil {
		return run, nil, nil, err
	}
	run.WitnessEncodingSeconds = time.Since(t).Seconds()
	run.PreparationProcessPeakRSSBytes = processPeakRSSBytes()
	t = time.Now()
	proof, err := backendProve(resident.ccs, resident.pk, full)
	run.ProveSeconds = time.Since(t).Seconds()
	run.ProveProcessPeakRSSBytes = processPeakRSSBytes()
	if err != nil {
		return run, nil, nil, err
	}
	t = time.Now()
	if err = groth16.Verify(proof, resident.vk, public); err != nil {
		return run, nil, nil, fmt.Errorf("recursive proof self verification failed: %w", err)
	}
	run.SelfVerifySeconds = time.Since(t).Seconds()
	t = time.Now()
	var encoded bytes.Buffer
	run.ProofBytes, err = proof.WriteTo(&encoded)
	if err != nil {
		return run, nil, nil, err
	}
	decoded := groth16.NewProof(ecc.BN254)
	if err = decodeProof(encoded.Bytes(), decoded); err != nil {
		return run, nil, nil, err
	}
	if proofPath != "" {
		if err = os.WriteFile(proofPath, encoded.Bytes(), 0644); err != nil {
			return run, nil, nil, err
		}
	}
	run.SerializationSeconds = time.Since(t).Seconds()
	t = time.Now()
	independentPublic, err := recursivePublic(&resident.m.Relation, *tuple)
	if err != nil {
		return run, nil, nil, err
	}
	if err = groth16.Verify(decoded, resident.vk, independentPublic); err != nil {
		return run, nil, nil, err
	}
	run.IndependentVerifySeconds = time.Since(t).Seconds()
	run.OnlineSeconds = run.Native.TotalSeconds + run.WitnessEncodingSeconds + run.ProveSeconds + run.SelfVerifySeconds
	return run, tuple, proof, nil
}
func recursiveBench(dir, proofJSON, out string, runs int, expected *ColumnTuple, res *RecursiveResult) error {
	t := time.Now()
	resident, err := loadRecursiveResident(dir)
	if err != nil {
		return err
	}
	runtime.GC()
	res.ArtifactLoadSeconds = time.Since(t).Seconds()
	res.ArtifactLoadProcessPeakRSSBytes = processPeakRSSBytes()
	res.Metadata = resident.m
	res.Preloaded = true
	t = time.Now()
	p, err := ReadRecursiveProof(proofJSON)
	if err != nil {
		return err
	}
	res.ProofJSONReadSeconds = time.Since(t).Seconds()
	if err = os.MkdirAll(out, 0755); err != nil {
		return err
	}
	var last groth16.Proof
	for i := 0; i < runs; i++ {
		path := filepath.Join(out, fmt.Sprintf("recursive-%d.proof", i+1))
		if _, err = os.Stat(path); err == nil {
			return fmt.Errorf("refusing to overwrite %s", path)
		}
		fmt.Fprintf(os.Stderr, "recursive: preloaded proving run %d/%d\n", i+1, runs)
		run, tuple, proof, err := recursiveProveResident(resident, p, path, expected)
		res.Runs = append(res.Runs, run)
		if err != nil {
			return err
		}
		res.PublicTuple = tuple
		last = proof
		fmt.Fprintf(os.Stderr, "recursive: run %d prove %.3fs, online %.3fs, verify %.6fs\n", i+1, run.ProveSeconds, run.OnlineSeconds, run.IndependentVerifySeconds)
	}
	if err = writeJSON(filepath.Join(out, "public-tuple.json"), res.PublicTuple); err != nil {
		return err
	}
	res.NegativeChecks, err = columnNegativeChecks(resident.vk, ColumnParameters{Packing: resident.m.Relation.Packing, Samples: resident.m.Relation.Samples}, last, *res.PublicTuple)
	if err != nil {
		return err
	}
	res.Verified = true
	return nil
}
func recursiveVerify(dir, proofPath string, tuple *ColumnTuple, res *RecursiveResult) error {
	if tuple == nil {
		return fmt.Errorf("recursive verification requires --tuple")
	}
	t := time.Now()
	m, err := readRecursiveMetadata(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "verifying.key")
	digest, err := fileDigest(path)
	if err != nil {
		return err
	}
	if digest != m.VKDigest {
		return fmt.Errorf("recursive verification key digest mismatch")
	}
	vk := groth16.NewVerifyingKey(ecc.BN254)
	if err = readObject(path, vk); err != nil {
		return err
	}
	proof := groth16.NewProof(ecc.BN254)
	if err = readProof(proofPath, proof); err != nil {
		return err
	}
	public, err := recursivePublic(&m.Relation, *tuple)
	if err != nil {
		return err
	}
	res.ArtifactLoadSeconds = time.Since(t).Seconds()
	res.ArtifactLoadProcessPeakRSSBytes = processPeakRSSBytes()
	t = time.Now()
	if err = groth16.Verify(proof, vk, public); err != nil {
		return err
	}
	res.Runs = []RecursiveRun{{IndependentVerifySeconds: time.Since(t).Seconds()}}
	res.Metadata = m
	res.PublicTuple = tuple
	res.Verified = true
	return nil
}

// recursiveCommand is dispatched by main alongside columnsCommand. Setup and
// artifact loading are outside the preloaded per-proof witness-dependent timer.
func recursiveCommand(args []string, output io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("missing recursive command")
	}
	begin := time.Now()
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	relation := fs.String("relation", "", "trusted Poseidon1 relation JSON")
	artifacts := fs.String("artifacts", "", "recursive setup directory")
	proofJSON := fs.String("ligetron-proof", "", "native Ligetron proof JSON")
	proof := fs.String("proof", "", "recursive Groth16 proof")
	out := fs.String("out", "", "new setup or proof output directory")
	report := fs.String("report", "", "result JSON path")
	tuplePath := fs.String("tuple", "", "expected/public companion tuple JSON")
	runs := fs.Int("runs", 1, "preloaded proving repetitions")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument")
	}
	res := &RecursiveResult{Command: args[0], Scope: "Groth16 proof of the full Poseidon1 Ligetron verifier; companion Groth16 verified separately against the identical public tuple", GoVersion: runtime.Version(), GOMAXPROCS: runtime.GOMAXPROCS(0)}
	var expected *ColumnTuple
	if *tuplePath != "" {
		expected = new(ColumnTuple)
		if err := readStrictJSON(*tuplePath, expected); err != nil {
			return err
		}
	}
	if (args[0] == "gkr-prove" || args[0] == "gkr-verify") && !browserHasGKRSetup(*artifacts) {
		return fmt.Errorf("%s requires a GKR setup directory containing gkr-metadata.json", args[0])
	}
	var err error
	switch args[0] {
	case "recursive-inspect":
		if *relation == "" || *proofJSON == "" {
			return fmt.Errorf("recursive-inspect requires --relation and --ligetron-proof")
		}
		var trusted *RecursiveRelation
		var p *RecursiveProofJSON
		trusted, err = ReadRecursiveRelation(*relation)
		if err == nil {
			p, err = ReadRecursiveProof(*proofJSON)
		}
		if err == nil {
			var native RecursiveNativeTimings
			_, res.PublicTuple, native, err = BuildRecursiveWitness(trusted, p)
			res.Runs = []RecursiveRun{{Native: native, OnlineSeconds: native.TotalSeconds}}
		}
		if err == nil && expected != nil && !recursiveTupleEqual(expected, res.PublicTuple) {
			err = fmt.Errorf("recursive tuple differs from expected companion tuple")
		}
		res.Scope = "Native preparation/check of the complete recursive-verifier witness; no Groth16 proof generated"
	case "recursive-setup":
		if *relation == "" || *out == "" {
			return fmt.Errorf("recursive-setup requires --relation and --out")
		}
		err = recursiveSetup(*relation, *out, res)
	case "recursive-bench", "recursive-prove", "gkr-prove":
		if *artifacts == "" || *proofJSON == "" || *out == "" || *runs < 1 || *runs > 100 {
			return fmt.Errorf("recursive-bench requires --artifacts, --ligetron-proof, --out, 1<=--runs<=100")
		}
		if args[0] == "recursive-prove" || args[0] == "gkr-prove" {
			*runs = 1
		}
		err = recursiveBench(*artifacts, *proofJSON, *out, *runs, expected, res)
	case "recursive-verify", "gkr-verify":
		if *artifacts == "" || *proof == "" {
			return fmt.Errorf("recursive-verify requires --artifacts, --proof and --tuple")
		}
		err = recursiveVerify(*artifacts, *proof, expected, res)
	default:
		return fmt.Errorf("unknown recursive command %q", args[0])
	}
	res.Success = err == nil
	res.ProcessSeconds = time.Since(begin).Seconds()
	res.ProcessPeakRSSBytes = processPeakRSSBytes()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	res.GoHeapSystemBytes = mem.HeapSys
	res.GoTotalSystemBytes = mem.Sys
	if *report != "" {
		if reportErr := writeJSON(*report, res); reportErr != nil && err == nil {
			err = reportErr
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(res)
}
