package main

import (
	"encoding/binary"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

func TestBrowserProofFramingRejectsUnboundedCommitments(t *testing.T) {
	for _, n := range []int{0, 128, 163, 165, 195, 197, 1024} {
		if decodeProof(make([]byte, n), groth16.NewProof(ecc.BN254)) == nil {
			t.Fatalf("accepted invalid length %d", n)
		}
	}
	for _, n := range []int{164, 196} {
		b := make([]byte, n)
		binary.BigEndian.PutUint32(b[128:132], 0xffffffff)
		if decodeProof(b, groth16.NewProof(ecc.BN254)) == nil {
			t.Fatal("accepted unbounded commitment count")
		}
	}
}
