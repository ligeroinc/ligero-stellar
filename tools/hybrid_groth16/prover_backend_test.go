package main

import "testing"

func TestProverBackendConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, device string
		valid        bool
	}{
		{"", "", true}, {"cpu", "0", true}, {"icicle", "3", true},
		{"other", "", false}, {"cpu", "-1", false}, {"icicle", "oops", false},
	} {
		t.Setenv("LIGETRON_GROTH16_BACKEND", tc.name)
		t.Setenv("LIGETRON_GPU_DEVICE", tc.device)
		_, _, err := requestedProverBackend()
		if (err == nil) != tc.valid {
			t.Fatalf("backend %q device %q: %v", tc.name, tc.device, err)
		}
	}
}

func TestGPUChunkSettings(t *testing.T) {
	old := gpuMSMChunkOverrideSupported
	t.Cleanup(func() { gpuMSMChunkOverrideSupported = old })
	t.Setenv("ICICLE_MSM_MAX_WINDOW", "")
	t.Setenv("LIGETRON_GPU_MSM_CHUNK_LOG2", "")
	gpuMSMChunkOverrideSupported = "false"
	if chunk, window, err := gpuMSMSettings(); err != nil || chunk != 18 || window != 16 {
		t.Fatalf("default settings: %d %d %v", chunk, window, err)
	}
	t.Setenv("LIGETRON_GPU_MSM_CHUNK_LOG2", "20")
	if _, _, err := gpuMSMSettings(); err == nil {
		t.Fatal("ordinary build silently accepted an unavailable override")
	}
	gpuMSMChunkOverrideSupported = "true"
	for _, raw := range []string{"16", "18", "20", "22", "24"} {
		t.Setenv("LIGETRON_GPU_MSM_CHUNK_LOG2", raw)
		if _, _, err := gpuMSMSettings(); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"15", "25", "invalid", "1000000000000000000000"} {
		t.Setenv("LIGETRON_GPU_MSM_CHUNK_LOG2", raw)
		if _, _, err := gpuMSMSettings(); err == nil {
			t.Fatalf("accepted invalid chunk log2 %q", raw)
		}
	}
	t.Setenv("LIGETRON_GPU_MSM_CHUNK_LOG2", "20")
	t.Setenv("ICICLE_MSM_MAX_WINDOW", "1")
	if _, window, err := gpuMSMSettings(); err != nil || window != 4 {
		t.Fatalf("minimum effective window: %d %v", window, err)
	}
	t.Setenv("ICICLE_MSM_MAX_WINDOW", "30")
	if _, _, err := gpuMSMSettings(); err == nil {
		t.Fatal("accepted invalid MSM window")
	}
}
