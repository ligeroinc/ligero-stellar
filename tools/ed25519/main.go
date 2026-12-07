package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	csbn "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"
)

type Metadata struct {
	Schema             string         `json:"schema"`
	CircuitSHA256      string         `json:"circuit_sha256"`
	SourceSHA256       string         `json:"source_r1cs_sha256"`
	PlanSHA256         string         `json:"lowering_plan_sha256"`
	PublicOrder        []string       `json:"public_order"`
	PublicBindings     int            `json:"public_bindings"`
	SourceConstraints  int            `json:"source_r1cs_constraints"`
	SourceWires        int            `json:"source_r1cs_wires"`
	WitnessWires       int            `json:"witness_wires"`
	LinearEquations    uint32         `json:"linear_equations"`
	QuadraticEquations uint32         `json:"quadratic_equations"`
	CircuitBytes       int            `json:"circuit_bytes"`
	WitnessBytes       int            `json:"witness_bytes"`
	CompileSeconds     float64        `json:"compile_seconds"`
	LowerSeconds       float64        `json:"lower_seconds"`
	Curve              map[string]any `json:"curve"`
	Gnark              string         `json:"gnark_version"`
	GnarkCrypto        string         `json:"gnark_crypto_version"`
	BrowserPlanSHA256  string         `json:"browser_witness_plan_sha256,omitempty"`
}

func digest(b []byte) string { x := sha256.Sum256(b); return hex.EncodeToString(x[:]) }
func jsonBytes(v any) ([]byte, error) {
	b, e := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), e
}
func writeNew(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		f.Close()
		os.Remove(path)
		return e
	}
	if e = f.Close(); e != nil {
		os.Remove(path)
	}
	return e
}
func prepare(out string) (*Metadata, error) {
	if out == "" {
		return nil, fmt.Errorf("--out is required")
	}
	if e := os.MkdirAll(out, 0755); e != nil {
		return nil, e
	}
	if _, e := os.Stat(filepath.Join(out, "metadata.json")); e == nil {
		return nil, fmt.Errorf("setup already exists; reuse it or choose a new directory")
	}
	start := time.Now()
	cs, e := compileCircuit()
	if e != nil {
		return nil, e
	}
	compileSeconds := time.Since(start).Seconds()
	start = time.Now()
	program, plan, linear, quad, e := lowerR1CS(cs)
	if e != nil {
		return nil, e
	}
	lowerSeconds := time.Since(start).Seconds()
	planBytes, e := jsonBytes(plan)
	if e != nil {
		return nil, e
	}
	var source bytes.Buffer
	if _, e = cs.WriteTo(&source); e != nil {
		return nil, e
	}
	m := &Metadata{Schema: "ligetron.ed25519-sha512.v1", CircuitSHA256: digest(program), SourceSHA256: digest(source.Bytes()), PlanSHA256: digest(planBytes), PublicOrder: publicOrder, PublicBindings: len(publicOrder), SourceConstraints: cs.GetNbConstraints(), SourceWires: plan.SourceWires, WitnessWires: len(plan.Wires), LinearEquations: linear, QuadraticEquations: quad, CircuitBytes: len(program), WitnessBytes: 16 + 32*len(plan.Wires), CompileSeconds: compileSeconds, LowerSeconds: lowerSeconds, Curve: curveDescription(), Gnark: "v0.16.4", GnarkCrypto: "v0.21.1-0.20260913224755-1409fe592052"}
	metadata, e := jsonBytes(m)
	if e != nil {
		return nil, e
	}
	for _, file := range []struct {
		name string
		data []byte
	}{{"source.r1cs", source.Bytes()}, {"lowering-plan.json", planBytes}, {"program.lcir", program}, {"metadata.json", metadata}} {
		if e = writeNew(filepath.Join(out, file.name), file.data); e != nil {
			return nil, e
		}
	}
	return m, nil
}

type generator struct {
	cs          *csbn.R1CS
	expressions []numericExpression
	compact     *compactPlan
	metadata    Metadata
}

// GeneratorArtifacts contains the unchanged, authenticated fixed circuit files.
// The caller may release all four buffers after loading completes.
type GeneratorArtifacts struct {
	Metadata, Source, Plan, Program []byte
}

func loadGenerator(setup string) (*generator, error) {
	var artifacts GeneratorArtifacts
	for _, file := range []struct {
		name string
		data *[]byte
	}{{"metadata.json", &artifacts.Metadata}, {"source.r1cs", &artifacts.Source},
		{"lowering-plan.json", &artifacts.Plan}, {"program.lcir", &artifacts.Program}} {
		var err error
		*file.data, err = os.ReadFile(filepath.Join(setup, file.name))
		if err != nil {
			return nil, err
		}
	}
	return loadGeneratorArtifacts(artifacts)
}

// loadGeneratorArtifacts is also used by the browser; it does not use the
// filesystem, execute subprocesses, or compile a different signature circuit.
func loadGeneratorArtifacts(artifacts GeneratorArtifacts) (*generator, error) {
	g := &generator{}
	if e := json.Unmarshal(artifacts.Metadata, &g.metadata); e != nil {
		return nil, e
	}
	if g.metadata.Schema != "ligetron.ed25519-sha512.v1" || g.metadata.PublicBindings != len(publicOrder) {
		return nil, fmt.Errorf("unsupported setup metadata")
	}
	for i, k := range publicOrder {
		if len(g.metadata.PublicOrder) != len(publicOrder) || g.metadata.PublicOrder[i] != k {
			return nil, fmt.Errorf("public input order mismatch")
		}
	}
	source, plan, program := artifacts.Source, artifacts.Plan, artifacts.Program
	isCompact := bytes.HasPrefix(plan, []byte(compactPlanMagic))
	planDigest := g.metadata.PlanSHA256
	if isCompact {
		planDigest = g.metadata.BrowserPlanSHA256
	}
	if digest(source) != g.metadata.SourceSHA256 || digest(plan) != planDigest || digest(program) != g.metadata.CircuitSHA256 {
		return nil, fmt.Errorf("setup artifact hash mismatch")
	}
	// Deserialization expects an empty system. NewR1CS initializes an interface
	// containing a non-addressable commitment slice and is for compilation only.
	g.cs = new(csbn.R1CS)
	reader := bytes.NewReader(source)
	if _, e := g.cs.ReadFrom(reader); e != nil {
		return nil, e
	}
	if reader.Len() != 0 {
		return nil, fmt.Errorf("trailing source constraint data")
	}
	if isCompact {
		if g.cs.GetNbConstraints() != g.metadata.SourceConstraints ||
			g.cs.GetNbPublicVariables()+g.cs.GetNbSecretVariables()+g.cs.GetNbInternalVariables() != g.metadata.SourceWires ||
			g.cs.GetNbPublicVariables() != len(publicOrder)+1 || g.cs.GetNbSecretVariables() != 0 {
			return nil, fmt.Errorf("source dimensions differ from trusted browser metadata")
		}
		var err error
		g.compact, err = readCompactPlan(plan, &g.metadata)
		return g, err
	}
	// Re-lowering during preload independently binds the numerical plan to the
	// exact source constraints and serialized Ligetron program. Never online.
	expected, p, l, q, e := lowerR1CS(g.cs)
	if e != nil {
		return nil, e
	}
	pbytes, e := jsonBytes(p)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(expected, program) || !bytes.Equal(pbytes, plan) || l != g.metadata.LinearEquations || q != g.metadata.QuadraticEquations || g.cs.GetNbConstraints() != g.metadata.SourceConstraints || len(p.Wires) != g.metadata.WitnessWires || p.SourceWires != g.metadata.SourceWires || g.cs.GetNbPublicVariables() != len(publicOrder)+1 || g.cs.GetNbSecretVariables() != 0 {
		return nil, fmt.Errorf("source constraints, plan, metadata, and program disagree")
	}

	// The original JSON and regenerated JSON are byte-equal above. Parse the
	// independently regenerated plan instead of retaining a second decoded copy.
	g.expressions, e = parsePlan(p)
	if e != nil {
		return nil, e
	}
	return g, nil
}

// End the preload frame before returning unused setup buffers to the OS.
// Neither the source JSON plan nor serialized program is needed online.
func preloadGenerator(setup string) (*generator, error) {
	g, e := loadGenerator(setup)
	if e == nil {
		debug.FreeOSMemory()
	}
	return g, e
}

type Metrics struct {
	WitnessGenerationSeconds float64 `json:"witness_generation_seconds"`
	WitnessWriteSeconds      float64 `json:"witness_write_seconds"`
	OnlineSeconds            float64 `json:"online_seconds"`
}

func (g *generator) build(input Input) ([]byte, []byte, error) {
	assignment, pub, e := input.witness()
	if e != nil {
		return nil, nil, e
	}
	w, e := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if e != nil {
		return nil, nil, e
	}
	solved, e := g.cs.Solve(w)
	if e != nil {
		return nil, nil, fmt.Errorf("strict EdDSA constraints rejected input: %w", e)
	}
	solution, ok := solved.(*csbn.R1CSSolution)
	if !ok || len(solution.W) != g.metadata.SourceWires {
		return nil, nil, fmt.Errorf("unexpected solved witness shape")
	}
	for i, s := range pub {
		if fieldText(solution.W[i+1]) != s {
			return nil, nil, fmt.Errorf("source public input order mismatch")
		}
	}
	var witness []byte
	if g.compact != nil {
		witness, e = g.compact.evaluate(solution.W)
	} else {
		witness, e = evaluatePlan(g.expressions, solution.W)
	}
	if e != nil {
		return nil, nil, e
	}
	public, e := jsonBytes(map[string]any{"public_inputs": pub})
	return witness, public, e
}
func (g *generator) generate(input Input, witnessPath, publicPath string) (Metrics, error) {
	start := time.Now()
	var metrics Metrics
	if witnessPath == "" || publicPath == "" || filepath.Clean(witnessPath) == filepath.Clean(publicPath) {
		return metrics, fmt.Errorf("distinct --witness and --public paths are required")
	}
	witness, public, e := g.build(input)
	metrics.WitnessGenerationSeconds = time.Since(start).Seconds()
	if e != nil {
		return metrics, e
	}
	writeStart := time.Now()
	if e = writeNew(witnessPath, witness); e != nil {
		return metrics, e
	}
	if e = writeNew(publicPath, public); e != nil {
		os.Remove(witnessPath)
		return metrics, e
	}
	metrics.WitnessWriteSeconds = time.Since(writeStart).Seconds()
	metrics.OnlineSeconds = time.Since(start).Seconds()
	return metrics, nil
}
func readInput(path string) (Input, error) {
	var input Input
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	e = json.Unmarshal(b, &input)
	return input, e
}
func littleInteger(b []byte) *big.Int {
	raw := append([]byte{}, b...)
	for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}
	return new(big.Int).SetBytes(raw)
}
func signatureInput(public, signature, message []byte) (Input, error) {
	if len(public) != 32 || len(signature) != 64 || len(message) != 32 {
		return nil, fmt.Errorf("signature input shape")
	}
	if !ed25519.Verify(public, message, signature) {
		return nil, fmt.Errorf("native Ed25519 rejected")
	}
	A, e := decompress(littleInteger(public))
	if e != nil {
		return nil, e
	}
	values := []*big.Int{A.X, A.Y, littleInteger(signature[:32]), littleInteger(signature[32:]), littleInteger(message)}
	input := Input{}
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	for i, v := range values {
		input[publicOrder[2*i]] = new(big.Int).And(v, mask).String()
		input[publicOrder[2*i+1]] = new(big.Int).Rsh(v, 128).String()
	}
	return input, nil
}
func generateInput(message *big.Int) (Input, error) {
	pk, sk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	raw := message.FillBytes(make([]byte, 32))
	sig := ed25519.Sign(sk, raw)
	return signatureInput(pk, sig, raw)
}

func fixture(out string) error {
	if out == "" {
		return fmt.Errorf("--out is required")
	}
	setup := filepath.Join(out, "setup")
	if _, e := prepare(setup); e != nil {
		return e
	}
	g, e := preloadGenerator(setup)
	if e != nil {
		return e
	}
	cases := []struct {
		name    string
		message *big.Int
	}{{"normal-1", big.NewInt(42)}, {"normal-2", big.NewInt(20261108)}, {"normal-3", big.NewInt(123456789)}, {"zero-message", big.NewInt(0)}, {"max-message", new(big.Int).Sub(fr.Modulus(), big.NewInt(1))}}
	var manifest []map[string]any
	for _, c := range cases {
		dir := filepath.Join(out, c.name)
		if e = os.MkdirAll(dir, 0755); e != nil {
			return e
		}
		input, e := generateInput(c.message)
		if e != nil {
			return e
		}
		raw, e := jsonBytes(input)
		if e != nil {
			return e
		}
		if e = writeNew(filepath.Join(dir, "input.json"), raw); e != nil {
			return e
		}
		metrics, e := g.generate(input, filepath.Join(dir, "witness.lwit"), filepath.Join(dir, "public.json"))
		if e != nil {
			return e
		}
		manifest = append(manifest, map[string]any{"name": c.name, "native_verified": true, "circuit_sha256": g.metadata.CircuitSHA256, "metrics": metrics})
	}
	raw, e := jsonBytes(map[string]any{"cases": manifest, "private_keys_stored": false})
	if e != nil {
		return e
	}
	return writeNew(filepath.Join(out, "fixtures.json"), raw)
}
func serve(g *generator, preload float64) error {
	output := json.NewEncoder(os.Stdout)
	if e := output.Encode(map[string]any{"ready": true, "preload_seconds": preload, "circuit_sha256": g.metadata.CircuitSHA256}); e != nil {
		return e
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		var request struct {
			Command string `json:"command"`
			Input   Input  `json:"input"`
			Witness string `json:"witness"`
			Public  string `json:"public"`
		}
		var metrics Metrics
		decoder := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		decoder.DisallowUnknownFields()
		e := decoder.Decode(&request)
		if e == nil {
			var extra any
			if tail := decoder.Decode(&extra); tail != io.EOF {
				e = fmt.Errorf("expected one JSON request")
			}
		}
		if e == nil && request.Command == "shutdown" {
			return output.Encode(map[string]any{"ok": true, "shutdown": true})
		}
		if e == nil && request.Command != "generate" {
			e = fmt.Errorf("unknown command %q", request.Command)
		}
		if e == nil {
			metrics, e = g.generate(request.Input, request.Witness, request.Public)
		}
		response := map[string]any{"ok": e == nil, "metrics": metrics}
		if e != nil {
			response["error"] = e.Error()
		}
		if e = output.Encode(response); e != nil {
			return e
		}
	}
	return scanner.Err()
}
func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: ed25519 prepare|generate|serve|fixture|export-browser [flags]")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	out := flags.String("out", "", "output directory")
	setup := flags.String("setup", "", "prepared setup directory")
	input := flags.String("input", "", "input JSON file")
	witness := flags.String("witness", "", "new LWIT output file")
	public := flags.String("public", "", "new public JSON output file")
	if e := flags.Parse(args[1:]); e != nil {
		return e
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	switch args[0] {
	case "export-browser":
		return exportBrowser(*setup, *out, os.Stdout)
	case "prepare":
		m, e := prepare(*out)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(m)
	case "fixture":
		if e := fixture(*out); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "out": *out})
	case "generate", "serve":
		if *setup == "" {
			return fmt.Errorf("--setup is required")
		}
		start := time.Now()
		g, e := preloadGenerator(*setup)
		if e != nil {
			return e
		}
		preload := time.Since(start).Seconds()
		if args[0] == "serve" {
			return serve(g, preload)
		}
		i, e := readInput(*input)
		if e != nil {
			return e
		}
		metrics, e := g.generate(i, *witness, *public)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "preload_seconds": preload, "metrics": metrics, "circuit_sha256": g.metadata.CircuitSHA256})
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
func nativeMain() {
	logger.SetOutput(os.Stderr)
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
