package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"syscall"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

const columnWorkerSocketEnv = "LIGETRON_COLUMNS_SOCKET"

type columnRequest struct {
	Command       string      `json:"command"`
	Tuple         ColumnTuple `json:"tuple"`
	MatrixDigest  string      `json:"matrix_digest"`
	CircuitDigest string      `json:"circuit_digest"`
	PKDigest      string      `json:"pk_digest"`
	VKDigest      string      `json:"vk_digest"`
	Proof         []byte      `json:"proof,omitempty"`
}
type columnResponse struct {
	Result ColumnResult `json:"result"`
	Proof  []byte       `json:"proof,omitempty"`
	Error  string       `json:"error,omitempty"`
}

func processPeakRSSBytes() uint64 {
	var r syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &r) != nil {
		return 0
	}
	x := uint64(r.Maxrss)
	if runtime.GOOS != "darwin" {
		x *= 1024
	}
	return x
}

// No request-controlled paths are read by the worker. The preloaded relation,
// circuit and keys are fixed for its lifetime and checked against every request.
func columnProcess(a *columnResident, req columnRequest) (resp columnResponse) {
	start := time.Now()
	resp.Result = ColumnResult{Command: req.Command, Preloaded: true, Tuple: &req.Tuple,
		Metadata: a.m, Scope: "sampled-column companion", GoVersion: runtime.Version(), GOMAXPROCS: runtime.GOMAXPROCS(0)}
	defer func() {
		if p := recover(); p != nil {
			resp.Error = fmt.Sprintf("column worker rejected request: %v", p)
		}
		resp.Result.WorkerSeconds = time.Since(start).Seconds()
		resp.Result.ProcessSeconds = resp.Result.WorkerSeconds
		resp.Result.WorkerPeakRSSBytes = processPeakRSSBytes()
		resp.Result.Success = resp.Error == ""
		if resp.Error != "" {
			resp.Result.Verified = false
			resp.Proof = nil
		}
	}()
	if req.VKDigest != a.m.VKDigest {
		resp.Error = "preloaded column verification key mismatch"
		return
	}
	if _, _, _, err := validateColumnTuple(a.m.parameters(), req.Tuple); err != nil {
		resp.Error = err.Error()
		return
	}
	switch req.Command {
	case "columns-prove":
		if a.a == nil || a.ccs == nil || a.pk == nil {
			resp.Error = "verification-only column worker cannot prove"
			return
		}
		if req.MatrixDigest != a.m.MatrixDigest || req.CircuitDigest != a.m.CircuitDigest || req.PKDigest != a.m.PKDigest || len(req.Proof) != 0 {
			resp.Error = "preloaded column proving artifact mismatch"
			return
		}
		run, proof, err := columnProveResident(a, req.Tuple, "")
		if err != nil {
			resp.Error = err.Error()
			return
		}
		var encoded bytes.Buffer
		if _, err = proof.WriteTo(&encoded); err != nil {
			resp.Error = err.Error()
			return
		}
		resp.Proof = encoded.Bytes()
		resp.Result.Runs = []ColumnRun{run}
	case "columns-verify":
		proof := groth16.NewProof(ecc.BN254)
		if err := decodeProof(req.Proof, proof); err != nil {
			resp.Error = err.Error()
			return
		}
		public, err := columnPublic(a.m.parameters(), req.Tuple)
		if err != nil {
			resp.Error = err.Error()
			return
		}
		t := time.Now()
		if err = groth16.Verify(proof, a.vk, public); err != nil {
			resp.Error = err.Error()
			return
		}
		resp.Result.Runs = []ColumnRun{{IndependentVerifySeconds: time.Since(t).Seconds()}}
	default:
		resp.Error = "unknown column worker command"
		return
	}
	resp.Result.Verified = true
	return
}

func columnServe(args []string, ready io.Writer) error {
	f := flag.NewFlagSet("columns-serve", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("artifacts", "", "preload column proving artifacts")
	matrix := f.String("matrix", "", "fixed matrix to preload")
	metadata := f.String("metadata", "", "verification-only trusted metadata")
	vk := f.String("vk", "", "verification-only trusted verification key")
	socket := f.String("socket", "", "new private Unix socket")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *socket == "" {
		return errors.New("columns-serve requires --socket and no positional arguments")
	}
	if _, err := os.Lstat(*socket); err == nil {
		return errors.New("column socket already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	start := time.Now()
	var a *columnResident
	var err error
	mode := "prove-and-verify"
	if *dir != "" && *matrix != "" && *metadata == "" && *vk == "" {
		a, err = loadColumnResident(*dir, *matrix)
	} else if *dir == "" && *matrix == "" && *metadata != "" && *vk != "" {
		a = &columnResident{}
		a.m, a.vk, err = loadColumnVerifier(*metadata, *vk)
		mode = "verify"
	} else {
		return errors.New("columns-serve requires artifacts+matrix OR metadata+vk")
	}
	if err != nil {
		return err
	}
	runtime.GC()
	l, err := net.Listen("unix", *socket)
	if err != nil {
		return err
	}
	defer l.Close()
	if err = os.Chmod(*socket, 0600); err != nil {
		return err
	}
	status := map[string]any{"ready": true, "mode": mode, "preload_seconds": time.Since(start).Seconds(), "metadata": a.m, "gomaxprocs": runtime.GOMAXPROCS(0), "peak_rss_bytes": processPeakRSSBytes(), "prover_backend": a.Backend}
	if err = json.NewEncoder(ready).Encode(status); err != nil {
		return err
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Minute))
			var req columnRequest
			var resp columnResponse
			if err := readWorkerJSON(conn, &req); err != nil {
				resp.Error = err.Error()
			} else {
				resp = columnProcess(a, req)
			}
			_ = json.NewEncoder(conn).Encode(resp)
		}()
	}
}

func columnRequestWorker(socket string, req columnRequest) (columnResponse, error) {
	var resp columnResponse
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return resp, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Minute))
	if err = json.NewEncoder(conn).Encode(req); err != nil {
		return resp, err
	}
	if err = conn.(*net.UnixConn).CloseWrite(); err != nil {
		return resp, err
	}
	if err = readWorkerJSON(conn, &resp); err != nil {
		return resp, err
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	r := resp.Result
	if !r.Success || !r.Verified || !r.Preloaded || r.LoadSeconds != 0 || r.Command != req.Command || r.Tuple == nil || !reflect.DeepEqual(*r.Tuple, req.Tuple) || r.Metadata == nil || r.Metadata.VKDigest != req.VKDigest || len(r.Runs) != 1 {
		return resp, errors.New("invalid or mismatched column worker response")
	}
	if req.Command == "columns-prove" && (r.Metadata.MatrixDigest != req.MatrixDigest || r.Metadata.CircuitDigest != req.CircuitDigest || r.Metadata.PKDigest != req.PKDigest) {
		return resp, errors.New("column worker proving identities mismatch")
	}
	return resp, nil
}

func columnRemote(socket, command, metadataPath, vkPath, proofPath string, tuple ColumnTuple, result *ColumnResult) error {
	m, err := readColumnMetadata(metadataPath)
	if err != nil {
		return err
	}
	if _, _, _, err = validateColumnTuple(m.parameters(), tuple); err != nil {
		return err
	}
	req := columnRequest{Command: command, Tuple: tuple, VKDigest: m.VKDigest}
	if command == "columns-prove" {
		req.MatrixDigest, req.CircuitDigest, req.PKDigest = m.MatrixDigest, m.CircuitDigest, m.PKDigest
	} else {
		if vkPath == "" {
			vkPath = filepath.Join(filepath.Dir(metadataPath), "verifying.key")
		}
		digest, err := fileDigest(vkPath)
		if err != nil {
			return err
		}
		if digest != m.VKDigest {
			return errors.New("trusted column VK mismatch")
		}
		p := groth16.NewProof(ecc.BN254)
		if err = readProof(proofPath, p); err != nil {
			return err
		}
		var encoded bytes.Buffer
		if _, err = p.WriteTo(&encoded); err != nil {
			return err
		}
		req.Proof = encoded.Bytes()
	}
	start := time.Now()
	resp, err := columnRequestWorker(socket, req)
	if err != nil {
		return err
	}
	requestSeconds := time.Since(start).Seconds()
	if command == "columns-prove" {
		p := groth16.NewProof(ecc.BN254)
		if err = decodeProof(resp.Proof, p); err != nil {
			return err
		}
		if _, err = writeObject(proofPath, p); err != nil {
			return err
		}
		resp.Result.Runs[0].ProofPath = proofPath
	}
	*result = resp.Result
	result.RequestSeconds = requestSeconds
	return nil
}
