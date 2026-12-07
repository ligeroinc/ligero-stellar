package main

import "errors"

const stellarBundleSchema = "ligetron.stellar.payment-bundle.v1"
const stellarShieldPairSchema = "ligetron.stellar.shield-bundle.v2"

func stellarPairSchema(r *RecursiveRelation) (string, error) {
	if r.Samples != 72 || r.Packing != 4096 || r.Codeword != 16384 {
		return "", errors.New("unsupported Stellar encoder profile")
	}
	switch r.PublicInputCount {
	case 18:
		return stellarBundleSchema, nil
	case 10:
		if !r.Masked() || r.Masking != "coset3-v1" || r.CosetShift != "5" {
			return "", errors.New("Shield composition requires masked disjoint-coset Ligetron")
		}
		return stellarShieldPairSchema, nil
	default:
		return "", errors.New("unsupported Stellar application arity")
	}
}
