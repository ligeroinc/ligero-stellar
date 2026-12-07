//go:build !icicle

package main

import "testing"

func TestGPURequestNeverFallsBackToCPU(t *testing.T) {
	t.Setenv("LIGETRON_GROTH16_BACKEND", "icicle")
	t.Setenv("LIGETRON_GPU_DEVICE", "0")
	if key, err := newBackendProvingKey(); err == nil || key != nil {
		t.Fatal("GPU request silently accepted by CPU executable")
	}
}
