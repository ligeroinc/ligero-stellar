package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
)

const workerSocketEnv = "LIGETRON_GROTH16_SOCKET"
const maxWorkerMessage = 16 * 1024

type loadedArtifacts struct {
	metadata *Metadata
	ccs      constraint.ConstraintSystem
	pk       groth16.ProvingKey
	vk       groth16.VerifyingKey
	vkDigest string
}

type workerRequest struct {
	Command       string `json:"command"`
	R             string `json:"r"`
	S             string `json:"s"`
	V             string `json:"v"`
	MatrixDigest  string `json:"matrix_digest,omitempty"`
	CircuitDigest string `json:"circuit_digest,omitempty"`
	PKDigest      string `json:"pk_digest,omitempty"`
	VKDigest      string `json:"vk_digest"`
	Proof         []byte `json:"proof,omitempty"`
}

type workerResponse struct {
	Result        Result `json:"result"`
	Proof         []byte `json:"proof,omitempty"`
	Error         string `json:"error,omitempty"`
	MatrixDigest  string `json:"matrix_digest,omitempty"`
	CircuitDigest string `json:"circuit_digest,omitempty"`
	PKDigest      string `json:"pk_digest,omitempty"`
	VKDigest      string `json:"vk_digest"`
}

// The worker validates and deserializes its selected artifacts once. Requests
// carry their expected identities, never paths for the worker to read or write.
func loadArtifacts(dir, vkPath string) (*loadedArtifacts, error) {
	a := &loadedArtifacts{vk: groth16.NewVerifyingKey(ecc.BN254)}
	if (dir == "") == (vkPath == "") {
		return nil, errors.New("serve requires exactly one of --artifacts or --vk")
	}
	if dir != "" {
		m, err := readMetadata(filepath.Join(dir, "metadata.json"))
		if err != nil {
			return nil, err
		}
		if err = validateArtifacts(dir, m); err != nil {
			return nil, err
		}
		a.metadata, a.vkDigest = m, m.VKDigest
		a.ccs, a.pk = groth16.NewCS(ecc.BN254), groth16.NewProvingKey(ecc.BN254)
		for name, obj := range map[string]io.ReaderFrom{
			"circuit.r1cs": a.ccs, "proving.key": a.pk, "verifying.key": a.vk,
		} {
			if err := readObject(filepath.Join(dir, name), obj); err != nil {
				return nil, err
			}
		}
	} else {
		var err error
		if a.vkDigest, err = fileDigest(vkPath); err != nil {
			return nil, err
		}
		if err = readObject(vkPath, a.vk); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (a *loadedArtifacts) process(req workerRequest) (resp workerResponse) {
	start := time.Now()
	resp.Result = Result{Command: req.Command, R: req.R, S: req.S, V: req.V,
		Preloaded: true, GoVersion: runtime.Version(), GOMAXPROCS: runtime.GOMAXPROCS(0)}
	resp.VKDigest = a.vkDigest
	if a.metadata != nil {
		resp.MatrixDigest, resp.CircuitDigest = a.metadata.MatrixDigest, a.metadata.CircuitDigest
		resp.PKDigest = a.metadata.PKDigest
	}
	defer func() {
		if problem := recover(); problem != nil {
			resp.Error = fmt.Sprintf("worker rejected request: %v", problem)
		}
		resp.Result.ProcessSeconds = time.Since(start).Seconds()
		resp.Result.Success = resp.Error == ""
		if !resp.Result.Success {
			resp.Result.Verified = false
			resp.Proof = nil
		}
	}()
	if req.VKDigest != a.vkDigest {
		resp.Error = "preloaded verification key digest mismatch"
		return
	}
	r, err := parseScalar(req.R)
	if err != nil {
		resp.Error = "r: " + err.Error()
		return
	}
	s, err := parseScalar(req.S)
	if err != nil {
		resp.Error = "s: " + err.Error()
		return
	}
	v, err := parseScalar(req.V)
	if err != nil {
		resp.Error = "v: " + err.Error()
		return
	}
	assignment := &Circuit{R: r, S: s, V: v}
	switch req.Command {
	case "prove":
		if a.metadata == nil || a.ccs == nil || a.pk == nil {
			resp.Error = "verification-only worker cannot prove"
			return
		}
		if req.MatrixDigest != a.metadata.MatrixDigest || req.CircuitDigest != a.metadata.CircuitDigest ||
			req.PKDigest != a.metadata.PKDigest || len(req.Proof) != 0 {
			resp.Error = "preloaded proving artifact identity mismatch"
			return
		}
		witness, e := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
		if e != nil {
			resp.Error = e.Error()
			return
		}
		public, e := witness.Public()
		if e != nil {
			resp.Error = e.Error()
			return
		}
		t := time.Now()
		proof, e := groth16.Prove(a.ccs, a.pk, witness)
		resp.Result.OperationSeconds = time.Since(t).Seconds()
		if e != nil {
			resp.Error = e.Error()
			return
		}
		if e = groth16.Verify(proof, a.vk, public); e != nil {
			resp.Error = "generated proof failed verification: " + e.Error()
			return
		}
		var encoded bytes.Buffer
		if _, e = proof.WriteTo(&encoded); e != nil {
			resp.Error = e.Error()
			return
		}
		resp.Proof = encoded.Bytes()
		resp.Result.ProofBytes = int64(len(resp.Proof))
	case "verify":
		proof := groth16.NewProof(ecc.BN254)
		if err = decodeProof(req.Proof, proof); err != nil {
			resp.Error = err.Error()
			return
		}
		public, e := frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
		if e != nil {
			resp.Error = e.Error()
			return
		}
		t := time.Now()
		err = groth16.Verify(proof, a.vk, public)
		resp.Result.OperationSeconds = time.Since(t).Seconds()
		if err != nil {
			resp.Error = err.Error()
			return
		}
	default:
		resp.Error = "unknown worker command"
		return
	}
	resp.Result.Verified = true
	return
}

func readWorkerJSON(r io.Reader, value any) error {
	data, err := io.ReadAll(io.LimitReader(r, maxWorkerMessage+1))
	if err != nil {
		return err
	}
	if len(data) > maxWorkerMessage {
		return errors.New("worker message exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing worker message")
	}
	return nil
}

func (a *loadedArtifacts) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Minute))
	var request workerRequest
	var response workerResponse
	if err := readWorkerJSON(conn, &request); err != nil {
		response.Error = err.Error()
	} else {
		response = a.process(request)
	}
	_ = json.NewEncoder(conn).Encode(response)
}

func serveCommand(args []string, ready io.Writer) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("artifacts", "", "preload proving artifacts")
	vk := flags.String("vk", "", "preload verification key only")
	socket := flags.String("socket", "", "new private Unix socket path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *socket == "" {
		return errors.New("serve requires --socket and no positional arguments")
	}
	if _, err := os.Lstat(*socket); err == nil {
		return errors.New("socket path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	start := time.Now()
	artifacts, err := loadArtifacts(*dir, *vk)
	if err != nil {
		return err
	}
	// Collect deserialization buffers before reporting readiness; the timed
	// requests retain the decoded keys and circuit, not pending loading garbage.
	runtime.GC()
	listener, err := net.Listen("unix", *socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(*socket, 0600); err != nil {
		return err
	}
	mode := "verify"
	if artifacts.metadata != nil {
		mode = "prove-and-verify"
	}
	status := map[string]any{"ready": true, "preload_seconds": time.Since(start).Seconds(),
		"mode": mode, "vk_digest": artifacts.vkDigest, "go_version": runtime.Version(),
		"gomaxprocs": runtime.GOMAXPROCS(0)}
	if artifacts.metadata != nil {
		status["matrix_digest"] = artifacts.metadata.MatrixDigest
		status["circuit_digest"] = artifacts.metadata.CircuitDigest
		status["pk_digest"] = artifacts.metadata.PKDigest
	}
	if err = json.NewEncoder(ready).Encode(status); err != nil {
		return err
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		artifacts.handle(conn)
	}
}

func requestWorker(socket string, request workerRequest) (workerResponse, error) {
	var response workerResponse
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return response, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Minute))
	if err = json.NewEncoder(conn).Encode(request); err != nil {
		return response, err
	}
	if err = conn.(*net.UnixConn).CloseWrite(); err != nil {
		return response, err
	}
	if err = readWorkerJSON(conn, &response); err != nil {
		return response, err
	}
	if response.Error != "" {
		return response, errors.New(response.Error)
	}
	if !response.Result.Success || !response.Result.Verified || !response.Result.Preloaded ||
		response.Result.Command != request.Command || response.Result.R != request.R ||
		response.Result.S != request.S || response.Result.V != request.V || response.Result.LoadSeconds != 0 ||
		response.VKDigest != request.VKDigest ||
		(request.Command == "prove" && (response.MatrixDigest != request.MatrixDigest ||
			response.CircuitDigest != request.CircuitDigest || response.PKDigest != request.PKDigest)) {
		return response, errors.New("invalid or mismatched worker response")
	}
	return response, nil
}

func remoteOperation(socket, command, dir, vkPath, proofPath string, r, s, v *big.Int, result *Result) error {
	request := workerRequest{Command: command, R: r.String(), S: s.String(), V: v.String()}
	if command == "prove" {
		if dir == "" {
			return errors.New("prove requires --artifacts")
		}
		metadata, err := readMetadata(filepath.Join(dir, "metadata.json"))
		if err != nil {
			return err
		}
		request.MatrixDigest, request.CircuitDigest = metadata.MatrixDigest, metadata.CircuitDigest
		request.PKDigest, request.VKDigest = metadata.PKDigest, metadata.VKDigest
	} else {
		if vkPath == "" {
			return errors.New("verify requires --vk")
		}
		var err error
		if request.VKDigest, err = fileDigest(vkPath); err != nil {
			return err
		}
		proof := groth16.NewProof(ecc.BN254)
		if err = readProof(proofPath, proof); err != nil {
			return err
		}
		var raw bytes.Buffer
		if _, err = proof.WriteTo(&raw); err != nil {
			return err
		}
		request.Proof = raw.Bytes()
	}
	start := time.Now()
	response, err := requestWorker(socket, request)
	if err != nil {
		return err
	}
	requestSeconds := time.Since(start).Seconds()
	if command == "prove" {
		proof := groth16.NewProof(ecc.BN254)
		if err = decodeProof(response.Proof, proof); err != nil {
			return err
		}
		if _, err = writeObject(proofPath, proof); err != nil {
			return err
		}
	}
	*result = response.Result
	result.WorkerSeconds = response.Result.ProcessSeconds
	result.RequestSeconds = requestSeconds
	return nil
}
