package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func TestColumnWorkerResidentAndExactClaim(t *testing.T) {
	t.Setenv(columnWorkerSocketEnv, "")
	dir := t.TempDir()
	matrix := filepath.Join(dir, "matrix.tsv")
	artifacts := filepath.Join(dir, "setup")
	if err := os.WriteFile(matrix, []byte(tinyMatrix(t)), 0600); err != nil {
		t.Fatal(err)
	}
	var setup ColumnResult
	if err := columnSetup(matrix, artifacts, ColumnParameters{Packing: 8, Samples: 2}, &setup); err != nil {
		t.Fatal(err)
	}
	a, err := loadColumnResident(artifacts, matrix)
	if err != nil {
		t.Fatal(err)
	}
	var r, s fr.Element
	r.SetUint64(2)
	s.SetUint64(3)
	_, n, err := BuildColumnWitness(a.a, a.m.parameters(), r, s, []uint32{1, 7})
	if err != nil {
		t.Fatal(err)
	}
	req := columnRequest{Command: "columns-prove", Tuple: ColumnTuple{R: "2", S: "3", F: n.Fingerprint.String(), Indices: []uint32{1, 7}}, MatrixDigest: a.m.MatrixDigest, CircuitDigest: a.m.CircuitDigest, PKDigest: a.m.PKDigest, VKDigest: a.m.VKDigest}
	// Retain only decoded artifacts; repeated requests must not reread files.
	if err = os.Remove(matrix); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"circuit.r1cs", "proving.key"} {
		if err = os.Remove(filepath.Join(artifacts, name)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		resp := columnProcess(a, req)
		if resp.Error != "" || !resp.Result.Verified || !resp.Result.Preloaded || len(resp.Proof) != 164 || resp.Result.LoadSeconds != 0 {
			t.Fatalf("bad response: %+v", resp)
		}
		verify := req
		verify.Command = "columns-verify"
		verify.Proof = resp.Proof
		only := &columnResident{m: a.m, vk: a.vk}
		if got := columnProcess(only, verify); got.Error != "" || !got.Result.Verified {
			t.Fatalf("verify: %+v", got)
		}
		verify.Tuple.F = "0"
		if got := columnProcess(only, verify); got.Error == "" {
			t.Fatal("accepted wrong fingerprint")
		}
		if got := columnProcess(only, req); got.Error == "" {
			t.Fatal("verification-only worker proved")
		}
	}
	for _, mutate := range []func(*columnRequest){func(x *columnRequest) { x.Tuple.F = "0" }, func(x *columnRequest) { x.VKDigest = "wrong" }, func(x *columnRequest) { x.MatrixDigest = "wrong" }, func(x *columnRequest) { x.CircuitDigest = "wrong" }, func(x *columnRequest) { x.PKDigest = "wrong" }, func(x *columnRequest) { x.Proof = []byte{1} }} {
		bad := req
		mutate(&bad)
		if resp := columnProcess(a, bad); resp.Error == "" || resp.Result.Verified || len(resp.Proof) != 0 {
			t.Fatal("accepted bad worker request")
		}
	}
}

func TestColumnWorkerRejectsMismatchedResponse(t *testing.T) {
	dir, err := os.MkdirTemp("", "hc-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "worker.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	req := columnRequest{Command: "columns-verify", Tuple: ColumnTuple{R: "1", S: "2", F: "3", Indices: []uint32{1, 2}}, VKDigest: "wanted"}
	go func() {
		conn, e := l.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		var in columnRequest
		if readWorkerJSON(conn, &in) != nil {
			return
		}
		bad := in.Tuple
		bad.S = "9"
		_ = json.NewEncoder(conn).Encode(columnResponse{Result: ColumnResult{Command: in.Command, Tuple: &bad, Preloaded: true, Success: true, Verified: true, Metadata: &ColumnMetadata{VKDigest: in.VKDigest}, Runs: []ColumnRun{{}}}})
	}()
	if _, err = columnRequestWorker(socket, req); err == nil {
		t.Fatal("accepted mismatched public tuple from worker")
	}
}
