package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/pedersen"
	gnark "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
)

func TestStellarPointEncoding(t *testing.T) {
	_, _, g1, g2 := curve.Generators()
	var p curve.G1Affine
	var q curve.G2Affine
	p.ScalarMultiplication(&g1, big.NewInt(123456789))
	q.ScalarMultiplication(&g2, big.NewInt(987654321))
	for _, point := range []curve.G1Affine{{}, g1, p} {
		encoded := stellarG1(point)
		if !bytes.Equal(encoded, point.Marshal()) {
			t.Fatal("G1 canonical encoding differs from gnark")
		}
		var decoded curve.G1Affine
		if n, err := decoded.SetBytes(encoded); err != nil || n != 64 || !decoded.Equal(&point) {
			t.Fatalf("G1 round trip: n=%d err=%v", n, err)
		}
	}
	for _, point := range []curve.G2Affine{{}, g2, q} {
		encoded := stellarG2(point)
		if !bytes.Equal(encoded, point.Marshal()) {
			t.Fatal("G2 canonical encoding differs from gnark")
		}
		var decoded curve.G2Affine
		if n, err := decoded.SetBytes(encoded); err != nil || n != 128 || !decoded.Equal(&point) {
			t.Fatalf("G2 round trip: n=%d err=%v", n, err)
		}
	}
}

// This deliberately does not use gnark's hash-to-field helper: it is the XMD
// construction the Soroban verifier must reproduce using its SHA-256 primitive.
func stellarIndependentCommitmentHash(message []byte) fr.Element {
	dst := append([]byte(constraint.CommitmentDst), byte(len(constraint.CommitmentDst)))
	input := append(make([]byte, 64), message...)
	input = append(input, 0, 48, 0)
	input = append(input, dst...)
	b0 := sha256.Sum256(input)
	input = append(append([]byte{}, b0[:]...), 1)
	b1 := sha256.Sum256(append(input, dst...))
	input = make([]byte, 32, 33+len(dst))
	for i := range input {
		input[i] = b0[i] ^ b1[i]
	}
	input = append(input, 2)
	b2 := sha256.Sum256(append(input, dst...))
	uniform := append(append([]byte{}, b1[:]...), b2[:16]...)
	var result fr.Element
	result.SetBigInt(new(big.Int).SetBytes(uniform))
	return result
}

func TestStellarCommitmentHash(t *testing.T) {
	_, _, g1, _ := curve.Generators()
	key := &gnark.VerifyingKey{PublicAndCommitmentCommitted: [][]int{{3, 1}}}
	proof := &gnark.Proof{Commitments: []curve.G1Affine{g1}}
	public := make(fr.Vector, 3)
	for i := range public {
		public[i].SetUint64(uint64(i + 10))
	}
	got, preimage, err := stellarCommitmentHash(key, proof, public)
	if err != nil {
		t.Fatal(err)
	}
	wantPreimage := append([]byte{}, g1.Marshal()...)
	for _, i := range []int{2, 0} {
		value := public[i].Bytes()
		wantPreimage = append(wantPreimage, value[:]...)
	}
	want := stellarIndependentCommitmentHash(wantPreimage)
	if !bytes.Equal(preimage, wantPreimage) || !got.Equal(&want) {
		t.Fatal("commitment preimage/index ordering or XMD reduction differs")
	}
	for _, index := range []int{0, 4} {
		key.PublicAndCommitmentCommitted[0][0] = index
		if _, _, err = stellarCommitmentHash(key, proof, public); err == nil {
			t.Fatalf("accepted invalid committed index %d", index)
		}
	}
}

func TestStellarFixedShapes(t *testing.T) {
	c, r := new(gnark.VerifyingKey), new(gnark.VerifyingKey)
	c.G1.K, r.G1.K = make([]curve.G1Affine, 76), make([]curve.G1Affine, 95)
	r.CommitmentKeys = make([]pedersen.VerifyingKey, 1)
	r.PublicAndCommitmentCommitted = [][]int{make([]int, 18)}
	for i := range r.PublicAndCommitmentCommitted[0] {
		r.PublicAndCommitmentCommitted[0][i] = i + 76
	}
	encoded, err := stellarKeys(c, r)
	if err != nil || len(encoded) != 12188 || string(encoded[:8]) != stellarKeyMagic {
		t.Fatalf("key package: len=%d err=%v", len(encoded), err)
	}
	cp, rp := new(gnark.Proof), &gnark.Proof{Commitments: make([]curve.G1Affine, 1)}
	if encoded, err = stellarProof(cp, rp); err != nil || len(encoded) != 640 {
		t.Fatalf("proof package: len=%d err=%v", len(encoded), err)
	}
	r.G1.K = r.G1.K[:94]
	if _, err = stellarKeys(c, r); err == nil {
		t.Fatal("accepted changed key arity")
	}
	rp.Commitments = nil
	if _, err = stellarProof(cp, rp); err == nil {
		t.Fatal("accepted missing recursive commitment")
	}
}

type stellarWireReader struct {
	t *testing.T
	b []byte
}

func (r *stellarWireReader) take(n int) []byte {
	r.t.Helper()
	if len(r.b) < n {
		r.t.Fatal("truncated wire encoding")
	}
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}

func (r *stellarWireReader) u32() int { return int(binary.BigEndian.Uint32(r.take(4))) }
func (r *stellarWireReader) g1() curve.G1Affine {
	r.t.Helper()
	var p curve.G1Affine
	if n, err := p.SetBytes(r.take(64)); err != nil || n != 64 {
		r.t.Fatalf("invalid G1: %v", err)
	}
	return p
}
func (r *stellarWireReader) g2() curve.G2Affine {
	r.t.Helper()
	var p curve.G2Affine
	if n, err := p.SetBytes(r.take(128)); err != nil || n != 128 {
		r.t.Fatalf("invalid G2: %v", err)
	}
	return p
}

// Reads only exported canonical bytes, then checks all three pairing products
// independently of gnark's Groth16 verifier and serialized key implementation.
// The bundled public interoperability vectors need no proving keys or contract.
// LIGETRON_STELLAR_EXPORT_DIR can select another compatible export.
func TestStellarExportPairingVectors(t *testing.T) {
	directory := os.Getenv("LIGETRON_STELLAR_EXPORT_DIR")
	if directory == "" {
		directory = filepath.Join("testdata", "stellar")
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(directory, path))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	r := stellarWireReader{t: t, b: read("keys.bin")}
	if string(r.take(8)) != stellarKeyMagic {
		t.Fatal("wrong key magic")
	}
	keys := []*gnark.VerifyingKey{new(gnark.VerifyingKey), new(gnark.VerifyingKey)}
	for i, key := range keys {
		count := r.u32()
		if count != []int{76, 95}[i] {
			t.Fatal("wrong key arity")
		}
		key.G1.Alpha, key.G2.Beta, key.G2.Gamma, key.G2.Delta = r.g1(), r.g2(), r.g2(), r.g2()
		key.G1.K = make([]curve.G1Affine, count)
		for j := range key.G1.K {
			key.G1.K[j] = r.g1()
		}
	}
	indices := make([]int, r.u32())
	for i := range indices {
		indices[i] = r.u32()
		if indices[i] < 1 || indices[i] > 93 {
			t.Fatal("invalid committed index")
		}
	}
	g, sigmaNeg := r.g2(), r.g2()
	if len(r.b) != 0 {
		t.Fatal("trailing key bytes")
	}
	for run := 1; run <= 3; run++ {
		t.Run(fmt.Sprintf("run-%d", run), func(t *testing.T) {
			base := fmt.Sprintf("run-%d/", run)
			inputs := read(base + "inputs.bin")
			if len(inputs) != 93*32 {
				t.Fatal("wrong public input byte length")
			}
			public := make(fr.Vector, 93)
			for i := range public {
				if err := public[i].SetBytesCanonical(inputs[i*32 : (i+1)*32]); err != nil {
					t.Fatal(err)
				}
			}
			pr := stellarWireReader{t: t, b: read(base + "proof.bin")}
			proofs := []*gnark.Proof{new(gnark.Proof), new(gnark.Proof)}
			for _, p := range proofs {
				p.Ar, p.Bs, p.Krs = pr.g1(), pr.g2(), pr.g1()
			}
			commitment, pok := pr.g1(), pr.g1()
			if len(pr.b) != 0 {
				t.Fatal("trailing proof bytes")
			}
			preimage := commitment.Marshal()
			for _, index := range indices {
				preimage = append(preimage, inputs[(index-1)*32:index*32]...)
			}
			hash := stellarIndependentCommitmentHash(preimage)
			hb := hash.Bytes()
			if !bytes.Equal(hb[:], read(base+"commitment-scalar.bin")) {
				t.Fatal("commitment hash golden mismatch")
			}
			checkGroth16 := func(i int, inputs fr.Vector) (bool, curve.G1Affine) {
				key, proof := keys[i], proofs[i]
				sum := key.G1.K[0]
				for j := range inputs {
					var point curve.G1Affine
					var scalar big.Int
					inputs[j].BigInt(&scalar)
					point.ScalarMultiplication(&key.G1.K[j+1], &scalar)
					sum.Add(&sum, &point)
				}
				if i == 1 {
					sum.Add(&sum, &commitment)
				}
				var minusAlpha, minusSum, minusC curve.G1Affine
				minusAlpha.Neg(&key.G1.Alpha)
				minusSum.Neg(&sum)
				minusC.Neg(&proof.Krs)
				ok, err := curve.PairingCheck([]curve.G1Affine{proof.Ar, minusAlpha, minusSum, minusC}, []curve.G2Affine{proof.Bs, key.G2.Beta, key.G2.Gamma, key.G2.Delta})
				if err != nil {
					t.Fatal(err)
				}
				return ok, sum
			}
			for i, input := range []fr.Vector{public[:75], append(append(fr.Vector{}, public...), hash)} {
				ok, sum := checkGroth16(i, input)
				if !ok {
					t.Fatalf("pairing product %d failed", i)
				}
				// Compare the independent scalar-by-scalar sum with the SDK's
				// multiexponentiation path; the public fixtures omit this
				// derivable intermediate value.
				candidate := *proofs[i]
				if i == 1 {
					candidate.Commitments = []curve.G1Affine{commitment}
				}
				fastSum, err := stellarKSum(keys[i], &candidate, input)
				if err != nil || !sum.Equal(&fastSum) {
					t.Fatalf("Ksum implementation %d mismatch: %v", i, err)
				}
				mutated := append(fr.Vector{}, input...)
				var one fr.Element
				one.SetOne()
				mutated[0].Add(&mutated[0], &one)
				if ok, _ := checkGroth16(i, mutated); ok {
					t.Fatalf("pairing product %d accepted modified public value", i)
				}
			}
			if ok, err := curve.PairingCheck([]curve.G1Affine{commitment, pok}, []curve.G2Affine{sigmaNeg, g}); err != nil || !ok {
				t.Fatalf("commitment PoK pairing failed: %v", err)
			}
			_, _, wrongCommitment, _ := curve.Generators()
			if ok, err := curve.PairingCheck([]curve.G1Affine{wrongCommitment, pok}, []curve.G2Affine{sigmaNeg, g}); err != nil || ok {
				t.Fatalf("commitment PoK accepted modified commitment or pairing error: %v", err)
			}
		})
	}
}

func TestStellarExportInputModes(t *testing.T) {
	base := []string{"--companion-artifacts", "missing-columns", "--recursive-artifacts", "missing-recursion", "--out", t.TempDir()}
	for _, args := range [][]string{
		{},
		{"--keys-only", "--bench", "bench"},
		{"--keys-only", "--companion-proof", "c", "--recursive-proof", "r", "--tuple", "t"},
		{"--bench", "bench", "--companion-proof", "c", "--recursive-proof", "r", "--tuple", "t"},
		{"--companion-proof", "c"},
		{"--recursive-proof", "r", "--tuple", "t"},
	} {
		err := stellarExportCommand(append(append([]string{}, base...), args...), &bytes.Buffer{})
		if err == nil || (!strings.Contains(err.Error(), "requires") && !strings.Contains(err.Error(), "exactly one")) {
			t.Fatalf("ambiguous or incomplete export mode %v: %v", args, err)
		}
	}
}
