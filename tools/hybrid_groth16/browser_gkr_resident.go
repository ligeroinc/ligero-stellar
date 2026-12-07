package main

// Resident GKR integration. Compilation during preload reinstalls gnark's
// per-circuit hints and verifies the exact saved circuit identity.
import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type browserGKRMetadata struct {
	Format        string `json:"format"`
	RelationID    string `json:"relation_id"`
	Constraints   int    `json:"constraints"`
	CircuitDigest string `json:"circuit_digest"`
	PKDigest      string `json:"pk_digest"`
	VKDigest      string `json:"vk_digest"`
}

func browserHasGKRSetup(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "gkr-metadata.json"))
	return err == nil
}

func browserReadGKRMetadata(dir string) (*RecursiveMetadata, error) {
	var saved browserGKRMetadata
	if err := readStrictJSON(filepath.Join(dir, "gkr-metadata.json"), &saved); err != nil {
		return nil, err
	}
	relationPath := os.Getenv("AWS_GKR_RELATION")
	if relationPath == "" {
		relationPath = filepath.Join(dir, "relation.json")
	}
	relation, err := ReadRecursiveRelation(relationPath)
	if err != nil {
		return nil, err
	}
	if saved.Format != "ligetron-gkr-aws-setup-v1" || saved.RelationID != relation.ID || saved.Constraints <= 0 {
		return nil, fmt.Errorf("GKR setup metadata/relation mismatch")
	}
	// ReadRecursiveRelation validates the trusted manifest, including its ID,
	// encoder dimensions and witness schedule. Exact circuit identity and sizes
	// are checked against a fresh compilation in browserLoadGKRResident.
	for _, digest := range []string{saved.CircuitDigest, saved.PKDigest, saved.VKDigest} {
		decoded, err := hex.DecodeString(digest)
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("invalid GKR artifact digest")
		}
	}
	return &RecursiveMetadata{Format: recursiveSetupFormat, Relation: *relation,
		Poseidon: "Poseidon1 BN254 t=5 rate=4 RF=8 RP=60 alpha=5", Constraints: saved.Constraints,
		PublicInputs: relation.PublicArity(), CircuitDigest: saved.CircuitDigest, PKDigest: saved.PKDigest, VKDigest: saved.VKDigest}, nil
}

func browserLoadGKRResident(dir string) (*recursiveResident, error) {
	start := time.Now()
	m, err := browserReadGKRMetadata(dir)
	if err != nil {
		return nil, err
	}
	if err = os.Setenv("GKR_HASH", "POSEIDON2"); err != nil {
		return nil, err
	}
	vortexUseGKR, vortexGKR = true, nil
	defer func() { vortexUseGKR, vortexGKR = false, nil }()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, NewRecursiveCircuit(&m.Relation))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err = ccs.WriteTo(h); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != m.CircuitDigest || ccs.GetNbConstraints() != m.Constraints || ccs.GetNbPublicVariables() != m.PublicInputs+1 {
		return nil, fmt.Errorf("compiled GKR circuit differs from saved setup: digest=%s want=%s constraints=%d want=%d public_variables=%d want=%d", hex.EncodeToString(h.Sum(nil)), m.CircuitDigest, ccs.GetNbConstraints(), m.Constraints, ccs.GetNbPublicVariables(), m.PublicInputs+1)
	}
	compile := time.Since(start).Seconds()
	start = time.Now()
	for name, want := range map[string]string{"circuit.r1cs": m.CircuitDigest, "proving.key": m.PKDigest, "verifying.key": m.VKDigest} {
		got, err := fileDigest(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if got != want {
			return nil, fmt.Errorf("GKR %s digest mismatch", name)
		}
	}
	pk, err := newBackendProvingKey()
	if err != nil {
		return nil, err
	}
	r := &recursiveResident{m: m, ccs: ccs, pk: pk, vk: groth16.NewVerifyingKey(ecc.BN254)}
	for name, obj := range map[string]io.ReaderFrom{"proving.key": r.pk, "verifying.key": r.vk} {
		if err = readObject(filepath.Join(dir, name), obj); err != nil {
			return nil, err
		}
	}
	load := time.Since(start).Seconds()
	start = time.Now()
	if r.Backend, err = prepareBackendProver(r.ccs, r.pk); err != nil {
		return nil, err
	}
	preload := time.Since(start).Seconds()
	start = time.Now()
	if r.Native, err = prepareRecursiveNative(&m.Relation); err != nil {
		return nil, err
	}
	fixed := time.Since(start).Seconds()
	record := map[string]any{"event": "gkr_preload", "compile_and_digest_seconds": compile, "artifact_load_and_hash_seconds": load, "backend_preload_seconds": preload, "native_fixed_precompute_seconds": fixed, "backend": r.Backend, "circuit_digest": m.CircuitDigest, "constraints": m.Constraints}
	_ = json.NewEncoder(os.Stderr).Encode(record)
	return r, nil
}
