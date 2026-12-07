package main

import (
	"crypto/sha256"
	"encoding/hex"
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

// Use the same package identity for setup and resident workers: gnark hint IDs
// include Go package names, so normal and test executables are not interchangeable.
func compileGKRRelation(r *RecursiveRelation) (constraint.ConstraintSystem, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	previousHash, hadHash := os.LookupEnv("GKR_HASH")
	if err := os.Setenv("GKR_HASH", "POSEIDON2"); err != nil {
		return nil, err
	}
	previousUse, previousFactory := vortexUseGKR, vortexGKR
	vortexUseGKR, vortexGKR = true, nil
	defer func() {
		vortexUseGKR, vortexGKR = previousUse, previousFactory
		if hadHash {
			_ = os.Setenv("GKR_HASH", previousHash)
		} else {
			_ = os.Unsetenv("GKR_HASH")
		}
	}()
	return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewRecursiveCircuit(r))
}

type gkrSetupResult struct {
	Command                  string             `json:"command"`
	Success                  bool               `json:"success"`
	Metadata                 browserGKRMetadata `json:"metadata"`
	Packing                  int                `json:"packing_size"`
	Samples                  int                `json:"sample_size"`
	PhysicalRows             int                `json:"physical_rows"`
	PublicInputs             int                `json:"public_inputs"`
	InternalVariables        int                `json:"internal_variables"`
	SecretVariables          int                `json:"secret_variables"`
	CompileSeconds           float64            `json:"compile_seconds"`
	CircuitDigestSeconds     float64            `json:"circuit_digest_seconds"`
	SetupSeconds             float64            `json:"setup_seconds"`
	ArtifactWriteHashSeconds float64            `json:"artifact_write_and_hash_seconds"`
	ProcessSeconds           float64            `json:"process_seconds"`
	CompilePeakRSSBytes      uint64             `json:"compile_process_peak_rss_bytes"`
	ProcessPeakRSSBytes      uint64             `json:"process_peak_rss_bytes"`
	GOMAXPROCS               int                `json:"gomaxprocs"`
	GoVersion                string             `json:"go_version"`
	LigetronHash             string             `json:"ligetron_hash"`
	GKRHash                  string             `json:"gkr_fiat_shamir"`
}

func gkrSetup(relationPath, dir string, compileOnly bool) (*gkrSetupResult, error) {
	start := time.Now()
	r, err := ReadRecursiveRelation(relationPath)
	if err != nil {
		return nil, err
	}
	if !compileOnly {
		if err = os.MkdirAll(filepath.Dir(dir), 0755); err != nil {
			return nil, err
		}
		if err = os.Mkdir(dir, 0755); err != nil {
			return nil, fmt.Errorf("GKR setup requires a new directory: %w", err)
		}
	}
	res := &gkrSetupResult{Command: "gkr-setup", Packing: r.Packing, Samples: r.Samples, PhysicalRows: r.PhysicalRows(), PublicInputs: r.PublicArity(), GOMAXPROCS: runtime.GOMAXPROCS(0), GoVersion: runtime.Version(), LigetronHash: "Poseidon1 BN254 t=5 rate=4 RF=8 RP=60 alpha=5", GKRHash: "POSEIDON2"}
	t := time.Now()
	ccs, err := compileGKRRelation(r)
	if err != nil {
		return nil, err
	}
	res.CompileSeconds = time.Since(t).Seconds()
	res.CompilePeakRSSBytes = processPeakRSSBytes()
	res.InternalVariables, res.SecretVariables = ccs.GetNbInternalVariables(), ccs.GetNbSecretVariables()
	if ccs.GetNbPublicVariables() != res.PublicInputs+1 {
		return nil, fmt.Errorf("compiled GKR public input count differs from trusted relation")
	}
	t = time.Now()
	h := sha256.New()
	if _, err = ccs.WriteTo(h); err != nil {
		return nil, err
	}
	res.Metadata = browserGKRMetadata{Format: "ligetron-gkr-aws-setup-v1", RelationID: r.ID, Constraints: ccs.GetNbConstraints(), CircuitDigest: hex.EncodeToString(h.Sum(nil))}
	res.CircuitDigestSeconds = time.Since(t).Seconds()
	if compileOnly {
		res.Command = "gkr-compile"
	} else {
		fmt.Fprintf(os.Stderr, "gkr: %d constraints compiled in %.3fs; starting setup\n", ccs.GetNbConstraints(), res.CompileSeconds)
		runtime.GC()
		t = time.Now()
		pk, vk, setupErr := groth16.Setup(ccs)
		if setupErr != nil {
			return nil, setupErr
		}
		res.SetupSeconds = time.Since(t).Seconds()
		t = time.Now()
		for name, obj := range map[string]io.WriterTo{"circuit.r1cs": ccs, "proving.key": pk, "verifying.key": vk} {
			if _, err = writeObject(filepath.Join(dir, name), obj); err != nil {
				return nil, err
			}
		}
		if res.Metadata.PKDigest, err = fileDigest(filepath.Join(dir, "proving.key")); err != nil {
			return nil, err
		}
		if res.Metadata.VKDigest, err = fileDigest(filepath.Join(dir, "verifying.key")); err != nil {
			return nil, err
		}
		if err = writeJSON(filepath.Join(dir, "gkr-metadata.json"), res.Metadata); err != nil {
			return nil, err
		}
		if err = writeJSON(filepath.Join(dir, "relation.json"), r); err != nil {
			return nil, err
		}
		res.ArtifactWriteHashSeconds = time.Since(t).Seconds()
	}
	res.Success = true
	res.ProcessSeconds = time.Since(start).Seconds()
	res.ProcessPeakRSSBytes = processPeakRSSBytes()
	if !compileOnly {
		if err = writeJSON(filepath.Join(dir, "setup-metrics.json"), res); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func gkrSetupCommand(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "gkr-setup" && args[0] != "gkr-compile") {
		return fmt.Errorf("expected gkr-setup or gkr-compile")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	relation := f.String("relation", "", "trusted recursive relation manifest")
	dir := f.String("out", "", "new setup artifact directory")
	report := f.String("report", "", "optional result JSON path")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	compileOnly := args[0] == "gkr-compile"
	if f.NArg() != 0 || *relation == "" || (!compileOnly && *dir == "") || (compileOnly && *dir != "") {
		return fmt.Errorf("gkr-setup requires --relation and --out; gkr-compile requires only --relation")
	}
	res, err := gkrSetup(*relation, *dir, compileOnly)
	if err != nil {
		return err
	}
	if *report != "" {
		if err = writeJSON(*report, res); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(res)
}
