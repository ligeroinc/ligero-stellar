package main

// Canonical, uncompressed Soroban export for the fixed payment or Shield pair.
// No prover, setup, or network operation is performed by this command.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	gnark "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
)

const stellarKeyMagic = "LGSVK001"
const stellarShieldPairKeyMagic = "LGSVK002"

func stellarG1(p curve.G1Affine) []byte {
	x, y := p.X.Bytes(), p.Y.Bytes()
	out := make([]byte, 0, 64)
	out = append(out, x[:]...)
	return append(out, y[:]...)
}

func stellarG2(p curve.G2Affine) []byte {
	x1, x0, y1, y0 := p.X.A1.Bytes(), p.X.A0.Bytes(), p.Y.A1.Bytes(), p.Y.A0.Bytes()
	out := make([]byte, 0, 128)
	for _, component := range [][32]byte{x1, x0, y1, y0} {
		out = append(out, component[:]...)
	}
	return out
}

// Layout: magic8; companion(kcount32,alpha64,beta128,gamma128,delta128,K[]64);
// recursive(same); committed-index-count32; indices[]32; PedersenG128; GSigmaNeg128.
// Every integer is big-endian. Committed indices retain gnark's 1-based convention.
func stellarKeys(c, r *gnark.VerifyingKey) ([]byte, error) {
	if len(c.G1.K) != 76 || (len(r.G1.K) != 95 && len(r.G1.K) != 87) || len(c.CommitmentKeys) != 0 || len(c.PublicAndCommitmentCommitted) != 0 || len(r.CommitmentKeys) != 1 || len(r.PublicAndCommitmentCommitted) != 1 {
		return nil, fmt.Errorf("Stellar export requires the fixed payment or Shield pair with exactly one recursive commitment")
	}
	var out bytes.Buffer
	magic := stellarKeyMagic
	if len(r.G1.K) == 87 {
		magic = stellarShieldPairKeyMagic
	}
	out.WriteString(magic)
	put32 := func(x int) { _ = binary.Write(&out, binary.BigEndian, uint32(x)) }
	for _, key := range []*gnark.VerifyingKey{c, r} {
		put32(len(key.G1.K))
		out.Write(stellarG1(key.G1.Alpha))
		out.Write(stellarG2(key.G2.Beta))
		out.Write(stellarG2(key.G2.Gamma))
		out.Write(stellarG2(key.G2.Delta))
		for _, point := range key.G1.K {
			out.Write(stellarG1(point))
		}
	}
	indices := r.PublicAndCommitmentCommitted[0]
	put32(len(indices))
	for _, index := range indices {
		if index < 1 || index > len(r.G1.K)-2 {
			return nil, fmt.Errorf("unsupported committed public index %d", index)
		}
		put32(index)
	}
	out.Write(stellarG2(r.CommitmentKeys[0].G))
	out.Write(stellarG2(r.CommitmentKeys[0].GSigmaNeg))
	return out.Bytes(), nil
}

func stellarProof(c, r *gnark.Proof) ([]byte, error) {
	if len(c.Commitments) != 0 || len(r.Commitments) != 1 {
		return nil, fmt.Errorf("unexpected commitment count")
	}
	out := make([]byte, 0, 640)
	for _, p := range []*gnark.Proof{c, r} {
		out = append(out, stellarG1(p.Ar)...)
		out = append(out, stellarG2(p.Bs)...)
		out = append(out, stellarG1(p.Krs)...)
	}
	out = append(out, stellarG1(r.Commitments[0])...)
	out = append(out, stellarG1(r.CommitmentPok)...)
	return out, nil
}

func stellarCommitmentHash(key *gnark.VerifyingKey, proof *gnark.Proof, public fr.Vector) (fr.Element, []byte, error) {
	if len(key.PublicAndCommitmentCommitted) != 1 || len(proof.Commitments) != 1 {
		return fr.Element{}, nil, fmt.Errorf("expected one commitment")
	}
	preimage := proof.Commitments[0].Marshal()
	for _, index := range key.PublicAndCommitmentCommitted[0] {
		if index < 1 || index > len(public) {
			return fr.Element{}, nil, fmt.Errorf("committed public index outside vector")
		}
		v := public[index-1].Bytes()
		preimage = append(preimage, v[:]...)
	}
	hashed, err := fr.Hash(preimage, []byte(constraint.CommitmentDst), 1)
	if err != nil {
		return fr.Element{}, nil, err
	}
	return hashed[0], preimage, nil
}

func stellarKSum(key *gnark.VerifyingKey, proof *gnark.Proof, public fr.Vector) (curve.G1Affine, error) {
	if len(key.G1.K) != len(public)+1 {
		return curve.G1Affine{}, fmt.Errorf("public MSM length mismatch")
	}
	var sum curve.G1Affine
	if _, err := sum.MultiExp(key.G1.K[1:], public, ecc.MultiExpConfig{}); err != nil {
		return sum, err
	}
	sum.Add(&sum, &key.G1.K[0])
	for _, commitment := range proof.Commitments {
		sum.Add(&sum, &commitment)
	}
	return sum, nil
}

func stellarWriteBlob(dir, name string, raw []byte) error {
	for _, value := range []struct {
		extension string
		data      []byte
	}{{".bin", raw}, {".hex", []byte(hex.EncodeToString(raw) + "\n")}} {
		if err := os.WriteFile(filepath.Join(dir, name+value.extension), value.data, 0644); err != nil {
			return err
		}
	}
	return nil
}

func stellarDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func stellarExportCommand(args []string, output io.Writer) error {
	flags := flag.NewFlagSet("stellar-export", flag.ContinueOnError)
	columns := flags.String("companion-artifacts", "", "trusted companion artifact directory")
	recursive := flags.String("recursive-artifacts", "", "trusted recursive artifact directory")
	companionProof := flags.String("companion-proof", "", "companion Groth16 proof file")
	recursiveProof := flags.String("recursive-proof", "", "recursive Groth16 proof file")
	tuplePath := flags.String("tuple", "", "shared public tuple JSON")
	bench := flags.String("bench", "", "benchmark directory containing run-1, run-2, ...")
	runs := flags.Int("runs", 3, "number of consecutive benchmark runs")
	keysOnly := flags.Bool("keys-only", false, "export trusted keys before a deployment-bound payment is proven")
	directory := flags.String("out", "", "new export directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	direct := *companionProof != "" || *recursiveProof != "" || *tuplePath != ""
	modes := 0
	for _, enabled := range []bool{*keysOnly, *bench != "", direct} {
		if enabled {
			modes++
		}
	}
	if flags.NArg() != 0 || *columns == "" || *recursive == "" || *directory == "" || *runs < 1 || modes != 1 {
		return fmt.Errorf("stellar-export requires --companion-artifacts, --recursive-artifacts, --out, and exactly one of --keys-only, --bench, or --companion-proof/--recursive-proof/--tuple")
	}
	if direct && (*companionProof == "" || *recursiveProof == "" || *tuplePath == "") {
		return fmt.Errorf("direct export requires --companion-proof, --recursive-proof and --tuple together")
	}
	if *keysOnly {
		*runs = 0
	}
	if direct {
		*runs = 1
	}
	v, err := loadPairedResidentVerifier(*columns, *recursive)
	if err != nil {
		return err
	}
	if _, err = stellarPairSchema(&v.rm.Relation); err != nil {
		return err
	}
	if v.rm.Relation.Packing != 4096 || v.rm.Relation.Samples != 72 || v.rm.Relation.Codeword != 16384 {
		return fmt.Errorf("unsupported Stellar pair encoder profile")
	}
	cvk, cok := v.cvk.(*gnark.VerifyingKey)
	rvk, rok := v.rvk.(*gnark.VerifyingKey)
	if !cok || !rok {
		return fmt.Errorf("expected BN254 verification keys")
	}
	keys, err := stellarKeys(cvk, rvk)
	if err != nil {
		return err
	}
	if _, err = os.Stat(*directory); !os.IsNotExist(err) {
		return fmt.Errorf("output directory already exists or cannot be inspected")
	}
	if err = os.MkdirAll(*directory, 0755); err != nil {
		return err
	}
	if err = stellarWriteBlob(*directory, "keys", keys); err != nil {
		return err
	}
	var cases []map[string]any
	for i := 1; i <= *runs; i++ {
		name := fmt.Sprintf("run-%d", i)
		in := filepath.Join(*bench, name)
		cPath, rPath, tPath := filepath.Join(in, "companion.proof"), filepath.Join(in, "recursive.proof"), filepath.Join(in, "public-tuple.json")
		if direct {
			cPath, rPath, tPath = *companionProof, *recursiveProof, *tuplePath
		}
		var tuple ColumnTuple
		if err = readStrictJSON(tPath, &tuple); err != nil {
			return err
		}
		craw, err := os.ReadFile(cPath)
		if err != nil {
			return err
		}
		rraw, err := os.ReadFile(rPath)
		if err != nil {
			return err
		}
		verified, err := v.Verify(craw, rraw, &tuple)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if !verified.Verified {
			return fmt.Errorf("native pair verification failed")
		}
		cp, rp := new(gnark.Proof), new(gnark.Proof)
		if err = decodeProof(craw, cp); err != nil {
			return err
		}
		if err = decodeProof(rraw, rp); err != nil {
			return err
		}
		w, err := recursivePublic(&v.rm.Relation, tuple)
		if err != nil {
			return err
		}
		public := w.Vector().(fr.Vector)
		if len(public) != v.rm.Relation.PublicArity() {
			return fmt.Errorf("public arity changed")
		}
		var inputs []byte
		for _, value := range public {
			b := value.Bytes()
			inputs = append(inputs, b[:]...)
		}
		proof, err := stellarProof(cp, rp)
		if err != nil {
			return err
		}
		hash, preimage, err := stellarCommitmentHash(rvk, rp, public)
		if err != nil {
			return err
		}
		cb, err := stellarKSum(cvk, cp, public[:75])
		if err != nil {
			return err
		}
		rpub := append(append(fr.Vector{}, public...), hash)
		rb, err := stellarKSum(rvk, rp, rpub)
		if err != nil {
			return err
		}
		path := filepath.Join(*directory, name)
		if err = os.Mkdir(path, 0755); err != nil {
			return err
		}
		hashBytes := hash.Bytes()
		for _, blob := range []struct {
			name string
			raw  []byte
		}{
			{"proof", proof}, {"inputs", inputs}, {"commitment-scalar", hashBytes[:]},
			{"commitment-preimage", preimage}, {"ksum-companion", stellarG1(cb)}, {"ksum-recursive", stellarG1(rb)},
		} {
			if err = stellarWriteBlob(path, blob.name, blob.raw); err != nil {
				return err
			}
		}
		vector := map[string]any{"case": name, "native_verified": true, "relation_id": v.rm.Relation.ID,
			"proof_bytes": len(proof), "inputs_bytes": len(inputs), "proof_sha256": stellarDigest(proof),
			"inputs_sha256": stellarDigest(inputs), "commitment_scalar_hex": hex.EncodeToString(hashBytes[:]),
			"commitment_public_indices": rvk.PublicAndCommitmentCommitted[0], "tuple": tuple,
			"scope": "Stateless verification of the expected public payment statement; no payment state transition"}
		if err = writeJSON(filepath.Join(path, "vector.json"), vector); err != nil {
			return err
		}
		cases = append(cases, vector)
	}
	manifest := map[string]any{"schema": "ligetron.stellar.groth16-export.v1", "keys_magic": string(keys[:8]),
		"keys_bytes": len(keys), "keys_sha256": stellarDigest(keys), "relation_id": v.rm.Relation.ID,
		"companion_vk_digest": v.cm.VKDigest, "recursive_vk_digest": v.rm.VKDigest,
		"matrix_digest": v.cm.MatrixDigest, "public_inputs": v.rm.Relation.PublicArity(), "companion_public_inputs": 75,
		"commitment_dst": constraint.CommitmentDst, "commitment_public_indices": rvk.PublicAndCommitmentCommitted[0],
		"cases": cases, "gnark_version": "v0.16.4", "point_encoding": "G1=x||y; G2=x.c1||x.c0||y.c1||y.c0; 32-byte big-endian limbs",
		"security": "Use a trusted deployed key package and caller-selected expected inputs; successful verification alone does not spend notes or authorize pool state changes."}
	if err = writeJSON(filepath.Join(*directory, "manifest.json"), manifest); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(map[string]any{"success": true, "out": *directory, "runs": *runs, "keys_bytes": len(keys), "relation_id": v.rm.Relation.ID})
}
