package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

type pipelineWorkerReady struct {
	Ready          bool            `json:"ready"`
	Mode           string          `json:"mode"`
	PreloadSeconds float64         `json:"preload_seconds"`
	Metadata       *ColumnMetadata `json:"metadata"`
	GOMAXPROCS     int             `json:"gomaxprocs"`
	PeakRSSBytes   uint64          `json:"peak_rss_bytes"`
}
type pipelineReadyMessage struct {
	Status pipelineWorkerReady
	Error  error
}
type pipelineReadyWriter struct {
	file    *os.File
	mu      sync.Mutex
	pending []byte
	sent    bool
	ready   chan pipelineReadyMessage
}

func (w *pipelineReadyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.file.Write(p)
	if err != nil {
		return n, err
	}
	if !w.sent {
		w.pending = append(w.pending, p...)
		if end := bytes.IndexByte(w.pending, '\n'); end >= 0 {
			var status pipelineWorkerReady
			err := json.Unmarshal(w.pending[:end], &status)
			w.ready <- pipelineReadyMessage{status, err}
			w.sent = true
			w.pending = nil
		} else if len(w.pending) > 1<<20 {
			w.ready <- pipelineReadyMessage{Error: fmt.Errorf("worker readiness record exceeds 1MiB")}
			w.sent = true
			w.pending = nil
		}
	}
	return n, nil
}

type pipelineWorker struct {
	command           *exec.Cmd
	cancel            context.CancelFunc
	done              chan struct{}
	waitErr           error
	log               *os.File
	directory, socket string
	status            pipelineWorkerReady
}

func (w *pipelineWorker) Close() {
	if w.cancel != nil {
		w.cancel()
	}
	if w.done != nil {
		<-w.done
	}
	if w.log != nil {
		_ = w.log.Close()
	}
	if w.directory != "" {
		_ = os.RemoveAll(w.directory)
	}
}
func pipelineEnvironment(overrides map[string]string) []string {
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, changed := overrides[key]; !changed {
			env = append(env, entry)
		}
	}
	for key, value := range overrides {
		env = append(env, key+"="+value)
	}
	return env
}
func startPipelineWorker(executable, artifacts, matrix, logPath string) (*pipelineWorker, error) {
	directory, err := os.MkdirTemp("/private/tmp", "lgpipe-")
	if err != nil {
		return nil, err
	}
	w := &pipelineWorker{directory: directory, socket: filepath.Join(directory, "companion.sock")}
	failed := true
	defer func() {
		if failed {
			w.Close()
		}
	}()
	w.log, err = os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	w.cancel = cancel
	w.command = exec.CommandContext(ctx, executable, "columns-serve", "--artifacts", artifacts, "--matrix", matrix, "--socket", w.socket)
	w.command.Env = pipelineEnvironment(map[string]string{"GOMAXPROCS": "12", "GOMEMLIMIT": "12GiB", columnWorkerSocketEnv: ""})
	ready := make(chan pipelineReadyMessage, 1)
	w.command.Stdout = &pipelineReadyWriter{file: w.log, ready: ready}
	w.command.Stderr = w.log
	if err = w.command.Start(); err != nil {
		return nil, err
	}
	w.done = make(chan struct{})
	go func() { w.waitErr = w.command.Wait(); close(w.done) }()
	select {
	case message := <-ready:
		if message.Error != nil {
			return nil, fmt.Errorf("invalid companion readiness: %w", message.Error)
		}
		w.status = message.Status
		if !w.status.Ready || w.status.Mode != "prove-and-verify" || w.status.Metadata == nil || w.status.GOMAXPROCS != 12 {
			return nil, fmt.Errorf("companion worker did not confirm expected preload")
		}
	case <-w.done:
		return nil, fmt.Errorf("companion worker exited before readiness: %v; see %s", w.waitErr, logPath)
	case <-ctx.Done():
		return nil, fmt.Errorf("companion worker preload timed out: %w", ctx.Err())
	}
	failed = false
	return w, nil
}

type pipelineNativeMetrics struct {
	Groth16                     ColumnResult       `json:"groth16"`
	RelationID                  string             `json:"relation_id"`
	R                           string             `json:"r"`
	S                           string             `json:"s"`
	F                           string             `json:"f"`
	WitnessDependentSeconds     float64            `json:"witness_dependent_seconds_excluding_serialization"`
	WitnessDependentWallSeconds float64            `json:"witness_dependent_wall_seconds"`
	WitnessIndependent          map[string]float64 `json:"witness_independent"`
	SerializationSeconds        float64            `json:"serialization_seconds"`
	TotalProcessSeconds         float64            `json:"total_process_seconds"`
}
type PipelineRun struct {
	NativeProofPath                  string              `json:"native_proof_path"`
	NativeMetricsPath                string              `json:"native_metrics_path"`
	NativeMetrics                    json.RawMessage     `json:"native_metrics"`
	NativeProcessWallSeconds         float64             `json:"native_process_wall_seconds"`
	NativeWitnessDependentSeconds    float64             `json:"native_witness_dependent_seconds"`
	NativeWitnessIndependentSeconds  float64             `json:"native_witness_independent_seconds"`
	NativeSerializationSeconds       float64             `json:"native_serialization_seconds"`
	ProofJSONReadSeconds             float64             `json:"proof_json_read_seconds"`
	Recursive                        RecursiveRun        `json:"recursive"`
	Pair                             *PairedVerification `json:"pair_verification,omitempty"`
	PublicTuple                      *ColumnTuple        `json:"public_tuple,omitempty"`
	PairArtifactSerializationSeconds float64             `json:"pair_artifact_serialization_seconds"`
	WitnessDependentSeconds          float64             `json:"witness_dependent_seconds_excluding_serialization"`
	FullPipelineWallSeconds          float64             `json:"full_pipeline_wall_seconds"`
	ProcessPeakRSSBytes              uint64              `json:"process_peak_rss_bytes"`
	CompanionWorkerPeakRSSBytes      uint64              `json:"companion_worker_peak_rss_bytes"`
}
type PipelineResult struct {
	Command                         string              `json:"command"`
	Scope                           string              `json:"scope"`
	Success                         bool                `json:"success"`
	Verified                        bool                `json:"verified"`
	Error                           string              `json:"error,omitempty"`
	Preloaded                       bool                `json:"preloaded"`
	CompanionWorker                 pipelineWorkerReady `json:"companion_worker"`
	CompanionWorkerStartupSeconds   float64             `json:"companion_worker_startup_seconds"`
	RecursiveArtifactLoadSeconds    float64             `json:"recursive_artifact_load_seconds"`
	ArtifactLoadProcessPeakRSSBytes uint64              `json:"artifact_load_process_peak_rss_bytes"`
	RecursiveMetadata               *RecursiveMetadata  `json:"recursive_metadata,omitempty"`
	Runs                            []PipelineRun       `json:"runs,omitempty"`
	ProcessSeconds                  float64             `json:"process_seconds"`
	ProcessPeakRSSBytes             uint64              `json:"process_peak_rss_bytes"`
	GOMAXPROCS                      int                 `json:"gomaxprocs"`
	GoVersion                       string              `json:"go_version"`
}

func pipelineMetadataBinding(cm *ColumnMetadata, rm *RecursiveMetadata) error {
	r := rm.Relation
	if r.CosetShift != cm.CosetShift || r.VKDigest != cm.VKDigest || r.MatrixDigest != cm.MatrixDigest || r.Packing != cm.Packing || r.Samples != cm.Samples || r.Codeword != cm.CodewordLength || r.RelationRows != cm.RelationRows || r.Columns != cm.Columns {
		return fmt.Errorf("pipeline recursive relation is not bound to companion setup")
	}
	return nil
}
func pipelineNativeCommand(native, config, artifacts, proof, helper, socket, logPath string) error {
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer log.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, native, "columns-prove", config, artifacts, proof, helper)
	command.Env = pipelineEnvironment(map[string]string{columnWorkerSocketEnv: socket})
	command.Stdout = log
	command.Stderr = log
	// The C++ prover launches the small IPC client. A timeout must terminate that
	// client too, without touching the separately preloaded companion worker.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	if err = command.Run(); err != nil {
		return fmt.Errorf("native fresh-witness prover failed: %w; see %s", err, logPath)
	}
	return nil
}
func pipelineOneRun(resident *recursiveResident, worker *pipelineWorker, native, config, columns, recursive, helper, dir string) (run PipelineRun, err error) {
	begin := time.Now()
	defer func() {
		run.FullPipelineWallSeconds = time.Since(begin).Seconds()
		run.ProcessPeakRSSBytes = processPeakRSSBytes()
	}()
	if err = os.Mkdir(dir, 0755); err != nil {
		return run, err
	}
	run.NativeProofPath = filepath.Join(dir, "native-proof.json.gz")
	run.NativeMetricsPath = run.NativeProofPath + ".metrics.json"
	t := time.Now()
	if err = pipelineNativeCommand(native, config, columns, run.NativeProofPath, helper, worker.socket, filepath.Join(dir, "native.log")); err != nil {
		return run, err
	}
	run.NativeProcessWallSeconds = time.Since(t).Seconds()
	raw, err := os.ReadFile(run.NativeMetricsPath)
	if err != nil {
		return run, err
	}
	if len(raw) > 16<<20 {
		return run, fmt.Errorf("native metrics exceed16MiB")
	}
	var metrics pipelineNativeMetrics
	if err = json.Unmarshal(raw, &metrics); err != nil {
		return run, err
	}
	run.NativeMetrics = raw
	g := metrics.Groth16
	if !g.Success || !g.Verified || !g.Preloaded || g.LoadSeconds != 0 || g.Command != "columns-prove" || g.Tuple == nil || g.Metadata == nil || len(g.Runs) != 1 {
		return run, fmt.Errorf("native prover did not use the preloaded companion")
	}
	if err = pipelineMetadataBinding(g.Metadata, resident.m); err != nil {
		return run, err
	}
	loaded := worker.status.Metadata
	if g.Metadata.CircuitDigest != loaded.CircuitDigest || g.Metadata.PKDigest != loaded.PKDigest || g.Metadata.VKDigest != loaded.VKDigest || g.Metadata.MatrixDigest != loaded.MatrixDigest {
		return run, fmt.Errorf("native companion metadata differs from preloaded worker")
	}
	if metrics.RelationID != resident.m.Relation.ID || metrics.R != g.Tuple.R || metrics.S != g.Tuple.S || metrics.F != g.Tuple.F {
		return run, fmt.Errorf("native transcript and companion public tuple disagree")
	}
	if math.IsNaN(metrics.WitnessDependentSeconds) || math.IsInf(metrics.WitnessDependentSeconds, 0) || metrics.WitnessDependentSeconds <= 0 {
		return run, fmt.Errorf("invalid native witness-dependent timing")
	}
	run.NativeWitnessDependentSeconds = metrics.WitnessDependentSeconds
	run.NativeSerializationSeconds = metrics.SerializationSeconds
	for _, seconds := range metrics.WitnessIndependent {
		if seconds < 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
			return run, fmt.Errorf("invalid native fixed-cost timing")
		}
		run.NativeWitnessIndependentSeconds += seconds
	}
	run.CompanionWorkerPeakRSSBytes = g.WorkerPeakRSSBytes
	t = time.Now()
	proof, err := ReadRecursiveProof(run.NativeProofPath)
	run.ProofJSONReadSeconds = time.Since(t).Seconds()
	if err != nil {
		return run, err
	}
	recursiveProof := filepath.Join(dir, "recursive.proof")
	run.Recursive, run.PublicTuple, _, err = recursiveProveResident(resident, proof, recursiveProof, g.Tuple)
	if err != nil {
		return run, err
	}
	run.WitnessDependentSeconds = run.NativeWitnessDependentSeconds + run.Recursive.OnlineSeconds
	t = time.Now()
	companionBytes, err := hex.DecodeString(proof.Groth16)
	if err != nil || len(companionBytes) != 164 || hex.EncodeToString(companionBytes) != proof.Groth16 {
		return run, fmt.Errorf("native proof contains invalid companion proof encoding")
	}
	companionProof := filepath.Join(dir, "companion.proof")
	if err = os.WriteFile(companionProof, companionBytes, 0644); err != nil {
		return run, err
	}
	if err = writeJSON(filepath.Join(dir, "public-tuple.json"), run.PublicTuple); err != nil {
		return run, err
	}
	run.PairArtifactSerializationSeconds = time.Since(t).Seconds()
	run.Pair, err = verifyProofPair(columns, recursive, companionProof, recursiveProof, run.PublicTuple)
	if err != nil {
		return run, err
	}
	if !run.Pair.Verified {
		return run, fmt.Errorf("proof pair did not verify")
	}
	if err = writeJSON(filepath.Join(dir, "pair-verification.json"), run.Pair); err != nil {
		return run, err
	}
	return run, nil
}
func runPipeline(recursive, columns, matrix, config, native, out string, runs int, res *PipelineResult) error {
	for _, path := range []string{recursive, columns, matrix, config, native} {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("internal pipeline path must be absolute")
		}
	}
	if err := os.MkdirAll(filepath.Dir(out), 0755); err != nil {
		return err
	}
	if err := os.Mkdir(out, 0755); err != nil {
		return fmt.Errorf("pipeline requires a new output directory: %w", err)
	}
	helper, err := os.Executable()
	if err != nil {
		return err
	}
	cm, err := readColumnMetadata(filepath.Join(columns, "metadata.json"))
	if err != nil {
		return err
	}
	rm, err := readRecursiveMetadata(filepath.Join(recursive, "metadata.json"))
	if err != nil {
		return err
	}
	if err = pipelineMetadataBinding(cm, rm); err != nil {
		return err
	}
	nativeRelation, err := ReadRecursiveRelation(filepath.Join(columns, "relation.json"))
	if err != nil {
		return err
	}
	if nativeRelation.ID != rm.Relation.ID {
		return fmt.Errorf("native/recursive trusted relation identities differ")
	}
	fmt.Fprintln(os.Stderr, "pipeline: preloading companion worker")
	t := time.Now()
	worker, err := startPipelineWorker(helper, columns, matrix, filepath.Join(out, "companion-worker.log"))
	if err != nil {
		return err
	}
	defer worker.Close()
	res.CompanionWorkerStartupSeconds = time.Since(t).Seconds()
	res.CompanionWorker = worker.status
	if err = pipelineMetadataBinding(worker.status.Metadata, rm); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "companion-ready.json"), worker.status); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "pipeline: preloading recursive circuit and keys")
	t = time.Now()
	resident, err := loadRecursiveResident(recursive)
	if err != nil {
		return err
	}
	runtime.GC()
	res.RecursiveArtifactLoadSeconds = time.Since(t).Seconds()
	res.ArtifactLoadProcessPeakRSSBytes = processPeakRSSBytes()
	res.RecursiveMetadata = resident.m
	res.Preloaded = true
	for i := 0; i < runs; i++ {
		fmt.Fprintf(os.Stderr, "pipeline: fresh witness -> native Ligetron/companion -> recursive Groth16, run %d/%d\n", i+1, runs)
		run, err := pipelineOneRun(resident, worker, native, config, columns, recursive, helper, filepath.Join(out, fmt.Sprintf("run-%d", i+1)))
		res.Runs = append(res.Runs, run)
		if err != nil {
			return err
		}
		if err = writeJSON(filepath.Join(out, fmt.Sprintf("run-%d", i+1), "pipeline-run.json"), run); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "pipeline: run %d verified; native online %.3fs + recursive online %.3fs = %.3fs; wall %.3fs\n", i+1, run.NativeWitnessDependentSeconds, run.Recursive.OnlineSeconds, run.WitnessDependentSeconds, run.FullPipelineWallSeconds)
	}
	res.Verified = true
	return nil
}
func pipelineCommand(args []string, output io.Writer) error {
	if len(args) > 0 && args[0] == "pipeline-bench" {
		args = args[1:]
	}
	begin := time.Now()
	flags := flag.NewFlagSet("pipeline-bench", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	recursive := flags.String("recursive-artifacts", "", "trusted recursive setup directory")
	columns := flags.String("companion-artifacts", "", "trusted native/companion setup directory")
	matrix := flags.String("matrix", "", "fixed matrix file")
	config := flags.String("config", "", "native fresh-witness config")
	native := flags.String("native-prover", "", "native hybrid_prover executable")
	out := flags.String("out", "", "new pipeline output directory")
	runs := flags.Int("runs", 1, "number of continuous fresh-witness runs")
	report := flags.String("report", "", "pipeline report JSON path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *runs < 1 || *runs > 10 {
		return fmt.Errorf("pipeline-bench requires no positional arguments and 1<=runs<=10")
	}
	for _, path := range []*string{recursive, columns, matrix, config, native, out} {
		if *path == "" {
			return fmt.Errorf("pipeline-bench requires recursive-artifacts, companion-artifacts, matrix, config, native-prover and out")
		}
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		*path = absolute
	}
	res := &PipelineResult{Command: "pipeline-bench", Scope: "one continuous fresh-witness pipeline: native Ligetron plus companion Groth16, then recursive Groth16 and paired verification; same-run online total excludes setup/artifact loading, native fixed loads, and serialization/compression", GOMAXPROCS: runtime.GOMAXPROCS(0), GoVersion: runtime.Version()}
	err := runPipeline(*recursive, *columns, *matrix, *config, *native, *out, *runs, res)
	res.Success = err == nil
	res.ProcessSeconds = time.Since(begin).Seconds()
	res.ProcessPeakRSSBytes = processPeakRSSBytes()
	if err != nil {
		res.Error = err.Error()
	}
	if *report != "" {
		if reportErr := writeJSON(*report, res); reportErr != nil && err == nil {
			err = reportErr
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(res)
}
