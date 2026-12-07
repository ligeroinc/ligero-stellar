//go:build icicle

package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/accelerated/icicle"
	iciclebn "github.com/consensys/gnark/backend/accelerated/icicle/groth16/bn254"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	csbn "github.com/consensys/gnark/constraint/bn254"
	icore "github.com/ingonyama-zk/icicle-gnark/v3/wrappers/golang/core"
	irt "github.com/ingonyama-zk/icicle-gnark/v3/wrappers/golang/runtime"
)

// Embedding preserves gnark's exact CPU key encoding. Device state is runtime
// only and is bound to one device for the lifetime of this resident object.
type gpuProvingKey struct {
	*iciclebn.ProvingKey
	device   int
	prepared bool
}

var gpuBackendOnce sync.Once
var gpuBackendError error

func newBackendProvingKey() (groth16.ProvingKey, error) {
	name, device, err := requestedProverBackend()
	if err != nil {
		return nil, err
	}
	if name == "cpu" {
		return groth16.NewProvingKey(ecc.BN254), nil
	}
	return &gpuProvingKey{ProvingKey: &iciclebn.ProvingKey{}, device: device}, nil
}

func withGPUDevice(id int, fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	device := irt.CreateDevice("CUDA", id)
	if e := irt.SetDevice(&device); e != irt.Success {
		return fmt.Errorf("select CUDA device %d: %s", id, e.AsString())
	}
	return fn()
}

func prepareBackendProver(ccs constraint.ConstraintSystem, key groth16.ProvingKey) (info ProverBackendInfo, err error) {
	pk, ok := key.(*gpuProvingKey)
	if !ok {
		return ProverBackendInfo{Backend: "cpu"}, nil
	}
	start := time.Now()
	defer func() { info.PreloadSeconds = time.Since(start).Seconds() }()
	info = ProverBackendInfo{Backend: "icicle-cuda", Device: pk.device, CUDAVisibleDevices: os.Getenv("CUDA_VISIBLE_DEVICES"), DomainSize: pk.Domain.Cardinality}
	info.MSMChunkLog2, info.MSMMaxWindow, err = gpuMSMSettings()
	info.MSMChunkOverride = gpuMSMChunkOverrideSupported == "true"
	if err != nil {
		return info, err
	}
	if pk.prepared {
		return info, fmt.Errorf("GPU proving key was already prepared")
	}
	gpuBackendOnce.Do(func() {
		if e := irt.LoadBackendFromEnvOrDefault(); e != irt.Success {
			gpuBackendError = fmt.Errorf("load ICICLE CUDA backend: %s", e.AsString())
		}
	})
	if gpuBackendError != nil {
		return info, gpuBackendError
	}
	if err = withGPUDevice(pk.device, func() error {
		props, e := irt.GetDeviceProperties()
		if e != irt.Success {
			return fmt.Errorf("CUDA properties: %s", e.AsString())
		}
		if props.UsingHostMemory {
			return fmt.Errorf("ICICLE selected a host backend instead of CUDA device memory")
		}
		stream, e := irt.CreateStream()
		if e != irt.Success {
			return fmt.Errorf("CUDA warmup stream: %s", e.AsString())
		}
		defer irt.DestroyStream(stream)
		if e = irt.WarmUpDevice(stream); e != irt.Success {
			return fmt.Errorf("CUDA warmup: %s", e.AsString())
		}
		if e = irt.SynchronizeStream(stream); e != irt.Success {
			return fmt.Errorf("CUDA warmup synchronization: %s", e.AsString())
		}
		return nil
	}); err != nil {
		return info, err
	}
	cs, ok := ccs.(*csbn.R1CS)
	if !ok {
		return info, fmt.Errorf("GPU backend requires BN254 R1CS")
	}
	expectedSize := cs.GetNbPublicVariables() - 1 + cs.GetNbSecretVariables()
	if expectedSize <= 0 {
		return info, fmt.Errorf("GPU preload requires a circuit with witness inputs")
	}
	empty, err := witness.New(ecc.BN254.ScalarField())
	if err != nil {
		return info, err
	}
	// In pinned gnark v0.16.4 setupDevicePointers runs before newSolver's
	// witness-size check. The empty witness therefore initializes/pins the key
	// and NTT domain, then exits before any witness-dependent computation or
	// solver allocation. Require this exact rejection and inspect every pinned
	// vector so an upstream ordering change cannot silently skew measurements.
	cfg, err := icicle.NewConfig(icicle.WithDeviceID(pk.device), icicle.WithPinKeysToGPU(true))
	if err != nil {
		return info, err
	}
	proof, probeErr := iciclebn.Prove(cs, pk.ProvingKey, empty, cfg)
	wantErr := fmt.Sprintf("invalid witness size, got 0, expected %d", expectedSize)
	if proof != nil || probeErr == nil || probeErr.Error() != wantErr {
		return info, fmt.Errorf("unexpected ICICLE preload probe result: %v", probeErr)
	}
	if !pk.PinToGPU {
		return info, fmt.Errorf("ICICLE proving key was not pinned")
	}
	var vectors = []struct {
		name string
		data icore.DeviceSlice
		want int
	}{
		{"A", pk.PinnedG1Device.A, len(pk.G1.A)},
		{"B", pk.PinnedG1Device.B, len(pk.G1.B)},
		{"K", pk.PinnedG1Device.K, len(pk.G1.K)},
		{"Z", pk.PinnedG1Device.Z, len(pk.G1.Z)},
		{"G2.B", pk.PinnedG2Device.B, len(pk.G2.B)},
		{"denominator", pk.DenDevice, int(pk.Domain.Cardinality)},
	}
	for i, commitment := range pk.CommitmentKeys {
		if len(pk.CommitmentKeysDevice.Basis) <= i || len(pk.CommitmentKeysDevice.BasisExpSigma) <= i {
			return info, fmt.Errorf("ICICLE commitment key %d not pinned", i)
		}
		vectors = append(vectors, struct {
			name string
			data icore.DeviceSlice
			want int
		}{fmt.Sprintf("commitment[%d]", i), pk.CommitmentKeysDevice.Basis[i], len(commitment.Basis)}, struct {
			name string
			data icore.DeviceSlice
			want int
		}{fmt.Sprintf("commitment_sigma[%d]", i), pk.CommitmentKeysDevice.BasisExpSigma[i], len(commitment.BasisExpSigma)})
	}
	for _, v := range vectors {
		if v.data.Len() != v.want || (v.want > 0 && v.data.AsUnsafePointer() == nil) {
			return info, fmt.Errorf("ICICLE pinned vector %s has %d elements, expected %d", v.name, v.data.Len(), v.want)
		}
		info.KeyDeviceBytes += uint64(v.data.Cap())
	}
	if err = withGPUDevice(pk.device, func() error {
		if e := irt.DeviceSynchronize(); e != irt.Success {
			return fmt.Errorf("CUDA preload synchronization: %s", e.AsString())
		}
		memory, e := irt.GetAvailableMemory()
		if e != irt.Success {
			return fmt.Errorf("CUDA memory query: %s", e.AsString())
		}
		info.DeviceTotalBytes, info.DeviceFreeBytes = uint64(memory.Total), uint64(memory.Free)
		return nil
	}); err != nil {
		return info, err
	}
	pk.prepared, info.Pinned = true, true
	return info, nil
}

func backendProve(ccs constraint.ConstraintSystem, key groth16.ProvingKey, full witness.Witness) (groth16.Proof, error) {
	pk, ok := key.(*gpuProvingKey)
	if !ok {
		return groth16.Prove(ccs, key, full)
	}
	if !pk.prepared {
		return nil, fmt.Errorf("GPU proving key has not completed reusable preparation")
	}
	cs, ok := ccs.(*csbn.R1CS)
	if !ok {
		return nil, fmt.Errorf("GPU backend requires BN254 R1CS")
	}
	cfg, err := icicle.NewConfig(icicle.WithDeviceID(pk.device), icicle.WithPinKeysToGPU(true))
	if err != nil {
		return nil, err
	}
	return iciclebn.Prove(cs, pk.ProvingKey, full, cfg)
}
