package main

import (
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
)

// The companion's public witness is (r,s,F,J); the recursive public witness
// additionally contains X. The recursive circuit restores T(r,X) to F after
// checking the linear test with affine term c0(r)-T(r,X). Consequently the
// companion key stays fixed while the recursive proof authenticates each new
// application statement. Always verify recursion against caller-selected X.
func recursivePublic(relation *RecursiveRelation, tuple ColumnTuple) (witness.Witness, error) {
	if relation == nil || relation.PublicInputCount < 0 || relation.PublicInputCount > 64 || len(tuple.PublicInputs) != relation.PublicInputCount {
		return nil, fmt.Errorf("application public input count differs from trusted relation")
	}
	r, s, f, err := validateColumnTuple(ColumnParameters{Packing: relation.Packing, Samples: relation.Samples}, tuple)
	if err != nil {
		return nil, err
	}
	assignment := &RecursiveCircuit{R: r, S: s, F: f,
		Indices:      make([]frontend.Variable, len(tuple.Indices)),
		PublicInputs: make([]frontend.Variable, len(tuple.PublicInputs))}
	for i, index := range tuple.Indices {
		assignment.Indices[i] = index
	}
	for i, value := range tuple.PublicInputs {
		assignment.PublicInputs[i], err = parseScalar(value)
		if err != nil {
			return nil, err
		}
	}
	return frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
}
