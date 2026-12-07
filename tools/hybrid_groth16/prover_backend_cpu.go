//go:build !icicle

package main

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
)

func newBackendProvingKey() (groth16.ProvingKey, error) {
	name, _, err := requestedProverBackend()
	if err != nil {
		return nil, err
	}
	if name != "cpu" {
		return nil, errors.New("ICICLE requested but executable was built without -tags=icicle")
	}
	return groth16.NewProvingKey(ecc.BN254), nil
}

func prepareBackendProver(_ constraint.ConstraintSystem, _ groth16.ProvingKey) (ProverBackendInfo, error) {
	return ProverBackendInfo{Backend: "cpu"}, nil
}

func backendProve(ccs constraint.ConstraintSystem, pk groth16.ProvingKey, full witness.Witness) (groth16.Proof, error) {
	return groth16.Prove(ccs, pk, full)
}
