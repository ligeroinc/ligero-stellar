package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"testing"
)

func strictPolicyLE32(n *big.Int) []byte {
	b := n.FillBytes(make([]byte, 32))
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

func strictPolicyEncode(p nativePoint) []byte {
	n := new(big.Int).Set(p.Y)
	n.SetBit(n, 255, p.X.Bit(0))
	return strictPolicyLE32(n)
}

// Construct signatures algebraically so that the nonce can be zero or can
// have a torsion component. Ordinary signing APIs cannot generate these cases.
func strictPolicySignature(t *testing.T, nonce *big.Int, torsion nativePoint) (Input, []byte, []byte, []byte, nativePoint, *big.Int) {
	t.Helper()
	a := big.NewInt(5)
	base := nativePoint{baseX, baseY}
	A := nativeMul(base, a)
	R := nativeAdd(nativeMul(base, nonce), torsion)
	pub := strictPolicyEncode(A)
	rawR := strictPolicyEncode(R)
	message := sha256.Sum256([]byte("ligetron/strict-ed25519-policy"))
	hashInput := append(append(append([]byte{}, rawR...), pub...), message[:]...)
	digest := sha512.Sum512(hashInput)
	h := new(big.Int).Mod(littleInteger(digest[:]), scalarOrder)
	s := new(big.Int).Mod(new(big.Int).Add(nonce, new(big.Int).Mul(h, a)), scalarOrder)
	sig := append(append([]byte{}, rawR...), strictPolicyLE32(s)...)
	input := Input{}
	values := []*big.Int{A.X, A.Y, littleInteger(rawR), s, littleInteger(message[:])}
	for i, v := range values {
		strictPolicySetPair(input, publicOrder[2*i], publicOrder[2*i+1], v)
	}
	return input, pub, sig, message[:], R, h
}

func strictPolicySetPair(input Input, low, high string, n *big.Int) {
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	input[low] = new(big.Int).And(n, mask).String()
	input[high] = new(big.Int).Rsh(n, 128).String()
}

func strictPolicyClone(input Input) Input {
	copy := Input{}
	for k, v := range input {
		copy[k] = v
	}
	return copy
}

// For an alternate encoding of identity R, recompute S using that exact
// encoding in the challenge. Rejection must therefore come from the encoding
// policy, rather than merely from having changed a hashed byte of a signature.
func strictPolicyIdentityResponse(input Input, encodedR *big.Int, pub, message []byte) {
	data := append(append(strictPolicyLE32(encodedR), pub...), message...)
	digest := sha512.Sum512(data)
	s := new(big.Int).Mod(new(big.Int).Mul(littleInteger(digest[:]), big.NewInt(5)), scalarOrder)
	strictPolicySetPair(input, "S0", "S1", s)
}

func TestStrictSignatureAcceptancePolicy(t *testing.T) {
	cs, err := compileCircuit()
	if err != nil {
		t.Fatal(err)
	}
	solve := func(input Input) error {
		assignment, _, err := input.witness()
		if err != nil {
			return err
		}
		return auditSolve(cs, assignment)
	}

	// The strict policy requires A to be a nonidentity prime-subgroup point,
	// but permits R=identity. This is a valid signature with nonce zero.
	valid, pub, sig, message, _, _ := strictPolicySignature(t, big.NewInt(0), nativeIdentity())
	if !ed25519.Verify(pub, message, sig) {
		t.Fatal("independent Ed25519 verifier rejected identity-R fixture")
	}
	t.Run("valid_identity_R", func(t *testing.T) {
		if err := solve(valid); err != nil {
			t.Fatal(err)
		}
	})

	// A cofactor-multiplied verification equation would accept this mixed-
	// torsion R. The required uncofactored equation must reject it.
	order4 := nativePoint{new(big.Int).ModSqrt(new(big.Int).Sub(fieldModulus, big.NewInt(1)), fieldModulus), big.NewInt(0)}
	mixed, mixedPub, mixedSig, mixedMsg, R, h := strictPolicySignature(t, big.NewInt(7), order4)
	base := nativePoint{baseX, baseY}
	A := nativeMul(base, big.NewInt(5))
	left := nativeMul(base, littleInteger(mixedSig[32:]))
	right := nativeAdd(R, nativeMul(A, h))
	left8, right8 := nativeMul(left, big.NewInt(8)), nativeMul(right, big.NewInt(8))
	if left8.X.Cmp(right8.X) != 0 || left8.Y.Cmp(right8.Y) != 0 {
		t.Fatal("mixed-torsion fixture does not satisfy the cofactored equation")
	}
	if ed25519.Verify(mixedPub, mixedMsg, mixedSig) {
		t.Fatal("independent verifier accepted mixed-torsion fixture")
	}
	t.Run("reject_mixed_torsion_R", func(t *testing.T) {
		if err := solve(mixed); err == nil {
			t.Fatal("accepted signature that only satisfies the cofactored equation")
		}
	})

	invalid := map[string]Input{}
	bad := strictPolicyClone(valid)
	negativeZero := new(big.Int).SetBit(big.NewInt(1), 255, 1)
	strictPolicySetPair(bad, "R0", "R1", negativeZero)
	strictPolicyIdentityResponse(bad, negativeZero, pub, message)
	invalid["negative_zero_R"] = bad
	for _, delta := range []int64{0, 1, 18} {
		bad = strictPolicyClone(valid)
		encoded := new(big.Int).Add(fieldModulus, big.NewInt(delta))
		strictPolicySetPair(bad, "R0", "R1", encoded)
		if delta == 1 {
			strictPolicyIdentityResponse(bad, encoded, pub, message)
		}
		invalid["noncanonical_R_p_plus_"+big.NewInt(delta).String()] = bad
	}
	for _, coordinate := range []struct {
		low, high string
		value     *big.Int
	}{{"Ax0", "Ax1", A.X}, {"Ay0", "Ay1", A.Y}} {
		bad = strictPolicyClone(valid)
		strictPolicySetPair(bad, coordinate.low, coordinate.high, new(big.Int).Add(coordinate.value, fieldModulus))
		invalid["noncanonical_"+coordinate.low] = bad
	}
	bad = strictPolicyClone(valid)
	strictPolicySetPair(bad, "S0", "S1", new(big.Int).Add(littleInteger(sig[32:]), scalarOrder))
	invalid["malleable_S_plus_L"] = bad
	bad = strictPolicyClone(valid)
	strictPolicySetPair(bad, "S0", "S1", new(big.Int).SetBit(littleInteger(sig[32:]), 255, 1))
	invalid["high_scalar_bit"] = bad
	for name, input := range invalid {
		t.Run("reject_"+name, func(t *testing.T) {
			if err := solve(input); err == nil {
				t.Fatal("accepted noncanonical signature input")
			}
		})
	}

	// Bypass the JSON/input parser to check that every public limb is range-
	// constrained by the proof relation itself, including message limbs.
	for i, name := range publicOrder {
		t.Run("reject_overflow_"+name, func(t *testing.T) {
			assignment, _, err := valid.witness()
			if err != nil {
				t.Fatal(err)
			}
			assignment.V[i] = new(big.Int).Lsh(big.NewInt(1), 128)
			if err := auditSolve(cs, assignment); err == nil {
				t.Fatal("accepted public limb outside 128-bit range")
			}
		})
	}
}
