// Command hybrid_groth16 proves a fixed sparse matrix evaluation over BN254 Fr.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/logger"
)

const setupFormat = "ligetron-hybrid-groth16-setup-v1"

type Metadata struct {
	Format         string  `json:"format"`
	MatrixDigest   string  `json:"matrix_digest"`
	VKDigest       string  `json:"vk_digest"`
	CircuitDigest  string  `json:"circuit_digest"`
	PKDigest       string  `json:"pk_digest"`
	Rows           int     `json:"rows"`
	Columns        int     `json:"columns"`
	RelationRows   int     `json:"relation_rows"`
	Nonzeros       int     `json:"nonzeros"`
	Constraints    int     `json:"constraints"`
	MatrixSeconds  float64 `json:"matrix_seconds"`
	CompileSeconds float64 `json:"compile_seconds"`
	SetupSeconds   float64 `json:"setup_seconds"`
}

type Result struct {
	Command          string    `json:"command"`
	Success          bool      `json:"success"`
	R                string    `json:"r,omitempty"`
	S                string    `json:"s,omitempty"`
	V                string    `json:"v,omitempty"`
	Metadata         *Metadata `json:"metadata,omitempty"`
	LoadSeconds      float64   `json:"load_seconds"`
	OperationSeconds float64   `json:"operation_seconds"`
	ProcessSeconds   float64   `json:"process_seconds"`
	ProofBytes       int64     `json:"proof_bytes,omitempty"`
	Verified         bool      `json:"verified"`
	GoVersion        string    `json:"go_version"`
	GOMAXPROCS       int       `json:"gomaxprocs"`
	Preloaded        bool      `json:"preloaded,omitempty"`
	RequestSeconds   float64   `json:"request_seconds,omitempty"`
	WorkerSeconds    float64   `json:"worker_seconds,omitempty"`
}

// parseScalar rejects modular reduction, alternate spellings, and signs.
func parseScalar(s string) (*big.Int, error) {
	if len(s) == 0 || len(s) > 77 || (len(s) > 1 && s[0] == '0') {
		return nil, fmt.Errorf("invalid canonical scalar %q", s)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("invalid canonical scalar %q", s)
		}
	}
	v, ok := new(big.Int).SetString(s, 10)
	if !ok || v.Cmp(fr.Modulus()) >= 0 {
		return nil, fmt.Errorf("scalar is outside BN254 Fr")
	}
	return v, nil
}

func readObject(path string, obj io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	// Large recursive circuits/keys should not need a second, complete copy
	// of their serialized bytes while the decoded object is resident.
	r := bufio.NewReaderSize(f, 4<<20)
	if _, err = obj.ReadFrom(r); err != nil {
		return fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	if _, err = r.Peek(1); err == nil {
		return fmt.Errorf("trailing data in %s", filepath.Base(path))
	} else if err != io.EOF {
		return fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	return nil
}

func readProof(path string, proof groth16.Proof) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	// Accept only the two pinned proof shapes: 164-byte companion and 196-byte
	// GKR recursive proof with exactly one commitment. Bound allocation before decoding.
	b, err := io.ReadAll(io.LimitReader(f, 197))
	if err != nil {
		return err
	}
	return decodeProof(b, proof)
}

func decodeProof(b []byte, proof groth16.Proof) error {
	if (len(b) != 164 && len(b) != 196) || binary.BigEndian.Uint32(b[128:132]) != uint32((len(b)-164)/32) {
		return errors.New("invalid fixed-matrix Groth16 proof framing")
	}
	r := bytes.NewReader(b)
	if _, err := proof.ReadFrom(r); err != nil {
		return err
	}
	if r.Len() != 0 {
		return errors.New("trailing Groth16 proof data")
	}
	var canonical bytes.Buffer
	if _, err := proof.WriteTo(&canonical); err != nil {
		return err
	}
	if !bytes.Equal(b, canonical.Bytes()) {
		return errors.New("noncanonical Groth16 proof encoding")
	}
	return nil
}

func writeObject(path string, obj io.WriterTo) (int64, error) {
	f, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	// Keys contain millions of small point encodings; buffer their writes while
	// preserving the exact canonical artifact bytes and accounting for flush errors.
	buffer := bufio.NewWriterSize(f, 4*1024*1024)
	n, err := obj.WriteTo(buffer)
	if flushErr := buffer.Flush(); err == nil {
		err = flushErr
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	return n, err
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeJSON(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}

func readMetadata(path string) (*Metadata, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var m Metadata
	if err = d.Decode(&m); err != nil {
		return nil, err
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing setup metadata")
	}
	if m.Format != setupFormat || m.Rows != m.RelationRows+1 || m.Columns < 1 {
		return nil, errors.New("incompatible setup metadata")
	}
	return &m, nil
}

func validateArtifacts(dir string, m *Metadata) error {
	for name, expected := range map[string]string{
		"circuit.r1cs": m.CircuitDigest, "proving.key": m.PKDigest, "verifying.key": m.VKDigest,
	} {
		got, err := fileDigest(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if got != expected {
			return fmt.Errorf("setup artifact digest mismatch: %s", name)
		}
	}
	return nil
}

func setup(matrixPath, dir string, result *Result) error {
	// Refuse replacement of an existing setup: keys and metadata form one unit.
	if _, err := os.Stat(filepath.Join(dir, "metadata.json")); err == nil {
		return errors.New("setup already exists; use a new output directory")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	t := time.Now()
	a, source, err := LoadStage0Matrix(matrixPath)
	if err != nil {
		return err
	}
	m := &Metadata{Format: setupFormat, MatrixDigest: a.Digest(), Rows: a.Rows,
		Columns: a.Cols, RelationRows: source.ConstraintRows, Nonzeros: len(a.Entries),
		MatrixSeconds: time.Since(t).Seconds()}
	t = time.Now()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &Circuit{Matrix: a})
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
	for name, obj := range map[string]io.WriterTo{
		"circuit.r1cs": ccs, "proving.key": pk, "verifying.key": vk,
	} {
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
	if err = writeJSON(filepath.Join(dir, "metadata.json"), m); err != nil {
		return err
	}
	result.Metadata = m
	result.OperationSeconds = m.CompileSeconds + m.SetupSeconds
	return nil
}

func prove(dir, proofPath string, r, s, v *big.Int, result *Result) error {
	t := time.Now()
	m, err := readMetadata(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return err
	}
	if err = validateArtifacts(dir, m); err != nil {
		return err
	}
	ccs := groth16.NewCS(ecc.BN254)
	pk, vk := groth16.NewProvingKey(ecc.BN254), groth16.NewVerifyingKey(ecc.BN254)
	for name, obj := range map[string]io.ReaderFrom{
		"circuit.r1cs": ccs, "proving.key": pk, "verifying.key": vk,
	} {
		if err = readObject(filepath.Join(dir, name), obj); err != nil {
			return err
		}
	}
	w, err := frontend.NewWitness(&Circuit{R: r, S: s, V: v}, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	public, err := w.Public()
	if err != nil {
		return err
	}
	result.LoadSeconds = time.Since(t).Seconds()
	t = time.Now()
	p, err := groth16.Prove(ccs, pk, w)
	if err != nil {
		return err
	}
	result.OperationSeconds = time.Since(t).Seconds()
	if err = groth16.Verify(p, vk, public); err != nil {
		return fmt.Errorf("generated proof failed verification: %w", err)
	}
	result.ProofBytes, err = writeObject(proofPath, p)
	result.Verified = err == nil
	return err
}

func verify(vkPath, proofPath string, r, s, v *big.Int, result *Result) error {
	t := time.Now()
	vk := groth16.NewVerifyingKey(ecc.BN254)
	p := groth16.NewProof(ecc.BN254)
	if err := readObject(vkPath, vk); err != nil {
		return err
	}
	if err := readProof(proofPath, p); err != nil {
		return err
	}
	public, err := frontend.NewWitness(&Circuit{R: r, S: s, V: v}, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}
	result.LoadSeconds = time.Since(t).Seconds()
	t = time.Now()
	if err = groth16.Verify(p, vk, public); err != nil {
		return err
	}
	result.OperationSeconds = time.Since(t).Seconds()
	result.Verified = true
	return nil
}

func run(args []string) (Result, string, error) {
	start := time.Now()
	res := Result{GoVersion: runtime.Version(), GOMAXPROCS: runtime.GOMAXPROCS(0)}
	if len(args) == 0 {
		return res, "", errors.New("expected setup, prove, verify, or evaluate")
	}
	res.Command = args[0]
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	matrixPath := flags.String("matrix", "", "input stage-0 TSV")
	out := flags.String("out", "", "new setup directory")
	dir := flags.String("artifacts", "", "setup directory")
	vk := flags.String("vk", "", "trusted verification key")
	proofPath := flags.String("proof", "", "Groth16 proof file")
	report := flags.String("report", "", "optional result JSON path")
	rstr := flags.String("r", "", "canonical Fr decimal")
	sstr := flags.String("s", "", "canonical Fr decimal")
	vstr := flags.String("v", "", "canonical Fr decimal")
	if err := flags.Parse(args[1:]); err != nil {
		return res, *report, err
	}
	if flags.NArg() != 0 {
		return res, *report, errors.New("unexpected positional arguments")
	}
	var err error
	if res.Command == "setup" {
		if *matrixPath == "" || *out == "" {
			return res, *report, errors.New("setup requires --matrix and --out")
		}
		err = setup(*matrixPath, *out, &res)
	} else {
		r, e := parseScalar(*rstr)
		if e != nil {
			return res, *report, fmt.Errorf("r: %w", e)
		}
		s, e := parseScalar(*sstr)
		if e != nil {
			return res, *report, fmt.Errorf("s: %w", e)
		}
		res.R, res.S = *rstr, *sstr
		switch res.Command {
		case "evaluate":
			if *matrixPath == "" {
				return res, *report, errors.New("evaluate requires --matrix")
			}
			t := time.Now()
			a, _, e := LoadStage0Matrix(*matrixPath)
			if e != nil {
				return res, *report, e
			}
			res.LoadSeconds = time.Since(t).Seconds()
			var rf, sf fr.Element
			rf.SetBigInt(r)
			sf.SetBigInt(s)
			t = time.Now()
			value := EvaluateDirect(a, rf, sf)
			res.OperationSeconds = time.Since(t).Seconds()
			res.V = columnInteger(value).String()
		case "prove", "verify":
			v, e := parseScalar(*vstr)
			if e != nil {
				return res, *report, fmt.Errorf("v: %w", e)
			}
			res.V = *vstr
			if *proofPath == "" {
				return res, *report, errors.New("--proof is required")
			}
			if socket := os.Getenv(workerSocketEnv); socket != "" {
				err = remoteOperation(socket, res.Command, *dir, *vk, *proofPath, r, s, v, &res)
			} else if res.Command == "prove" {
				if *dir == "" {
					return res, *report, errors.New("prove requires --artifacts")
				}
				err = prove(*dir, *proofPath, r, s, v, &res)
			} else {
				if *vk == "" {
					return res, *report, errors.New("verify requires --vk")
				}
				err = verify(*vk, *proofPath, r, s, v, &res)
			}
		default:
			err = errors.New("unknown command")
		}
	}
	res.ProcessSeconds = time.Since(start).Seconds()
	res.Success = err == nil
	return res, *report, err
}

func main() {
	logger.Disable()
	if len(os.Args) > 1 && (os.Args[1] == "gkr-prove" || os.Args[1] == "gkr-verify") {
		if err := recursiveCommand(os.Args[1:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "gkr-") {
		if err := gkrSetupCommand(os.Args[1:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "pipeline-bench" {
		if err := pipelineCommand(os.Args[1:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "pair-verify" {
		if err := pairCommand(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "stellar-export" {
		if err := stellarExportCommand(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "recursive-") {
		if err := recursiveCommand(os.Args[1:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "columns-") {
		if err := columnsCommand(os.Args[1:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		if err := serveCommand(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
		return
	}
	res, report, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
		os.Exit(1)
	}
	if report != "" {
		if err = writeJSON(report, res); err != nil {
			fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
			os.Exit(1)
		}
	}
	if err = json.NewEncoder(os.Stdout).Encode(res); err != nil {
		fmt.Fprintln(os.Stderr, "hybrid_groth16:", err)
		os.Exit(1)
	}
}
