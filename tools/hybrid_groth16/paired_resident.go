package main

// Trusted verification-key loading shared by SDK pair verification and export.
import (
	"fmt"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"path/filepath"
	"time"
)

type pairedResidentVerifier struct {
	cm       *ColumnMetadata
	rm       *RecursiveMetadata
	cvk, rvk groth16.VerifyingKey
}

func loadPairedResidentVerifier(columns, recursive string) (*pairedResidentVerifier, error) {
	v := &pairedResidentVerifier{}
	var err error
	v.cm, v.cvk, err = loadColumnVerifier(filepath.Join(columns, "metadata.json"), filepath.Join(columns, "verifying.key"))
	if err != nil {
		return nil, err
	}
	v.rm, err = readRecursiveMetadata(filepath.Join(recursive, "metadata.json"))
	if err != nil {
		return nil, err
	}
	if err = pipelineMetadataBinding(v.cm, v.rm); err != nil {
		return nil, err
	}
	path := filepath.Join(recursive, "verifying.key")
	digest, err := fileDigest(path)
	if err != nil {
		return nil, err
	}
	if digest != v.rm.VKDigest {
		return nil, fmt.Errorf("recursive verification key digest mismatch")
	}
	v.rvk = groth16.NewVerifyingKey(ecc.BN254)
	if err = readObject(path, v.rvk); err != nil {
		return nil, err
	}
	return v, nil
}
func (v *pairedResidentVerifier) Verify(c, r []byte, tuple *ColumnTuple) (*PairedVerification, error) {
	start := time.Now()
	if tuple == nil {
		return nil, fmt.Errorf("missing public tuple")
	}
	public, err := columnPublic(v.cm.parameters(), *tuple)
	if err != nil {
		return nil, err
	}
	cp, rp := groth16.NewProof(ecc.BN254), groth16.NewProof(ecc.BN254)
	if err = decodeProof(c, cp); err != nil {
		return nil, err
	}
	if err = decodeProof(r, rp); err != nil {
		return nil, err
	}
	result := &PairedVerification{Scope: "two Groth16 proofs with matching (r,s,F,J); recursion additionally binds application public inputs; trusted keys preloaded", PublicTuple: tuple, RelationID: v.rm.Relation.ID}
	t := time.Now()
	if err = groth16.Verify(cp, v.cvk, public); err != nil {
		return nil, fmt.Errorf("companion rejected: %w", err)
	}
	result.CompanionVerifySeconds = time.Since(t).Seconds()
	t = time.Now()
	recursiveWitness, err := recursivePublic(&v.rm.Relation, *tuple)
	if err != nil {
		return nil, err
	}
	if err = groth16.Verify(rp, v.rvk, recursiveWitness); err != nil {
		return nil, fmt.Errorf("recursive rejected: %w", err)
	}
	result.RecursiveVerifySeconds = time.Since(t).Seconds()
	result.Verified = true
	result.TotalSeconds = time.Since(start).Seconds()
	return result, nil
}
