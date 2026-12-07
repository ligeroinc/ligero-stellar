package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark/logger"
)

func workerFixture(t *testing.T) (string, *loadedArtifacts, workerRequest) {
	t.Helper()
	logger.Disable()
	dir := t.TempDir()
	matrix := filepath.Join(dir, "matrix.tsv")
	if err := os.WriteFile(matrix, []byte(tinyMatrix(t)), 0600); err != nil {
		t.Fatal(err)
	}
	artifacts := filepath.Join(dir, "setup")
	if _, _, err := run([]string{"setup", "--matrix", matrix, "--out", artifacts}); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadArtifacts(artifacts, "")
	if err != nil {
		t.Fatal(err)
	}
	m := loaded.metadata
	return artifacts, loaded, workerRequest{Command: "prove", R: "2", S: "3", V: "868",
		MatrixDigest: m.MatrixDigest, CircuitDigest: m.CircuitDigest, PKDigest: m.PKDigest, VKDigest: m.VKDigest}
}

func serveTestWorker(t *testing.T, loaded *loadedArtifacts) string {
	t.Helper()
	// macOS Unix socket paths have a small length limit; use a short /tmp root.
	dir, err := os.MkdirTemp("/tmp", "hg16-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "worker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			loaded.handle(conn)
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	return socket
}

func TestPreloadedWorkerRetainsKeysAndRejectsBadRequests(t *testing.T) {
	artifacts, loaded, proveRequest := workerFixture(t)
	// Removing every source artifact after preloading proves subsequent worker
	// operations cannot silently reopen the circuit, keys, metadata, or matrix.
	if err := os.RemoveAll(artifacts); err != nil {
		t.Fatal(err)
	}
	socket := serveTestWorker(t, loaded)
	for attempt := 0; attempt < 2; attempt++ {
		response, err := requestWorker(socket, proveRequest)
		if err != nil || !response.Result.Preloaded || response.Result.LoadSeconds != 0 || len(response.Proof) != 164 {
			t.Fatalf("preloaded prove %d: %+v %v", attempt, response, err)
		}
		valid := proveRequest
		valid.Command, valid.Proof = "verify", response.Proof
		if _, err := requestWorker(socket, valid); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*workerRequest){
			"wrong_r":              func(r *workerRequest) { r.R = "3" },
			"wrong_s":              func(r *workerRequest) { r.S = "4" },
			"wrong_v":              func(r *workerRequest) { r.V = "869" },
			"noncanonical":         func(r *workerRequest) { r.R = "02" },
			"wrong_vk":             func(r *workerRequest) { r.VKDigest = strings.Repeat("0", 64) },
			"trailing_proof":       func(r *workerRequest) { r.Proof = append(append([]byte{}, r.Proof...), 0) },
			"bad_commitment_count": func(r *workerRequest) { r.Proof = append([]byte{}, r.Proof...); r.Proof[128] = 255 },
		} {
			t.Run(name, func(t *testing.T) {
				bad := valid
				change(&bad)
				if _, err := requestWorker(socket, bad); err == nil {
					t.Fatal("accepted malformed request")
				}
			})
		}
		// Failed requests leave the worker usable and retain the intended key.
		if _, err := requestWorker(socket, valid); err != nil {
			t.Fatal(err)
		}
	}
	for _, field := range []string{"matrix", "circuit", "pk", "v"} {
		bad := proveRequest
		switch field {
		case "matrix":
			bad.MatrixDigest = "wrong"
		case "circuit":
			bad.CircuitDigest = "wrong"
		case "pk":
			bad.PKDigest = "wrong"
		case "v":
			bad.V = "869"
		}
		if _, err := requestWorker(socket, bad); err == nil {
			t.Fatalf("accepted wrong proving %s", field)
		}
	}
	for _, raw := range []string{
		`{"command":"prove","path":"/tmp/untrusted"}`,
		`{}` + strings.Repeat(" ", maxWorkerMessage),
		`{} {}`,
	} {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := io.WriteString(conn, raw)
		_ = conn.(*net.UnixConn).CloseWrite()
		var response workerResponse
		readErr := readWorkerJSON(conn, &response)
		conn.Close()
		// Linux may reset a Unix connection when the bounded reader rejects
		// oversized input with unread bytes remaining. A transport rejection
		// is valid too; the next valid request still checks worker liveness.
		if writeErr == nil && readErr == nil && response.Error == "" {
			t.Fatal("accepted malformed framing")
		}
	}
	if _, err := requestWorker(socket, proveRequest); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerCLIAndVerificationOnlyMode(t *testing.T) {
	artifacts, loaded, request := workerFixture(t)
	dir := t.TempDir()
	proof := filepath.Join(dir, "proof.bin")
	t.Setenv(workerSocketEnv, serveTestWorker(t, loaded))
	p, _, err := run([]string{"prove", "--artifacts", artifacts, "--proof", proof, "--r", "2", "--s", "3", "--v", "868"})
	if err != nil || !p.Preloaded || p.LoadSeconds != 0 || p.RequestSeconds == 0 || p.WorkerSeconds == 0 {
		t.Fatalf("prove: %+v %v", p, err)
	}
	vkPath := filepath.Join(artifacts, "verifying.key")
	verifier, err := loadArtifacts("", vkPath)
	if err != nil {
		t.Fatal(err)
	}
	if verifier.ccs != nil || verifier.pk != nil {
		t.Fatal("verifier-only worker loaded proving artifacts")
	}
	verifySocket := serveTestWorker(t, verifier)
	t.Setenv(workerSocketEnv, verifySocket)
	args := []string{"verify", "--vk", vkPath, "--proof", proof, "--r", "2", "--s", "3", "--v", "868"}
	v, _, err := run(args)
	if err != nil || !v.Preloaded || !v.Verified {
		t.Fatalf("verify: %+v %v", v, err)
	}
	if _, err := requestWorker(verifySocket, request); err == nil {
		t.Fatal("verification-only worker accepted prove")
	}
	// A separately generated key for the same matrix must not be confused with
	// the resident key, and socket failure must not fall back to a cold run.
	other, _, _ := workerFixture(t)
	wrong := append([]string{}, args...)
	wrong[2] = filepath.Join(other, "verifying.key")
	if _, _, err := run(wrong); err == nil {
		t.Fatal("accepted different trusted key")
	}
	t.Setenv(workerSocketEnv, filepath.Join(dir, "missing.sock"))
	if _, _, err := run(args); err == nil {
		t.Fatal("silently fell back to cold verify")
	}
}

func TestWorkerRejectsMismatchedResponse(t *testing.T) {
	valid := workerResponse{Result: Result{Command: "verify", Success: true, Verified: true, Preloaded: true, R: "2", S: "3", V: "868"}, VKDigest: "expected"}
	for _, field := range []string{"command", "r", "s", "v", "vk", "loaded", "success"} {
		t.Run(field, func(t *testing.T) {
			changed := valid
			switch field {
			case "command":
				changed.Result.Command = "prove"
			case "r":
				changed.Result.R = "4"
			case "s":
				changed.Result.S = "4"
			case "v":
				changed.Result.V = "869"
			case "vk":
				changed.VKDigest = "wrong"
			case "loaded":
				changed.Result.Preloaded = false
			case "success":
				changed.Result.Success = false
			}
			dir, err := os.MkdirTemp("/tmp", "hg16-fake-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			socket := filepath.Join(dir, "worker.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				io.Copy(io.Discard, conn)
				json.NewEncoder(conn).Encode(changed)
			}()
			if _, err := requestWorker(socket, workerRequest{Command: "verify", R: "2", S: "3", V: "868", VKDigest: "expected"}); err == nil {
				t.Fatal("accepted mismatched response")
			}
			<-done
		})
	}
	for _, raw := range []string{`{"extra":1}`, `{} {}`, strings.Repeat(" ", maxWorkerMessage+1)} {
		var response workerResponse
		if err := readWorkerJSON(bytes.NewBufferString(raw), &response); err == nil {
			t.Fatal("accepted malformed response")
		}
	}
}
