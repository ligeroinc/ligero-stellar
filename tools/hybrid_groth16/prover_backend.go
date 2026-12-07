package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ProverBackendInfo describes reusable preparation. It is reported before a
// worker accepts requests; no part of PreloadSeconds belongs to online proving.
type ProverBackendInfo struct {
	Backend            string  `json:"backend"`
	Device             int     `json:"device"`
	CUDAVisibleDevices string  `json:"cuda_visible_devices,omitempty"`
	Pinned             bool    `json:"pinned"`
	PreloadSeconds     float64 `json:"preload_seconds"`
	KeyDeviceBytes     uint64  `json:"key_device_bytes,omitempty"`
	DeviceTotalBytes   uint64  `json:"device_total_bytes,omitempty"`
	DeviceFreeBytes    uint64  `json:"device_free_bytes_after_preload,omitempty"`
	DomainSize         uint64  `json:"domain_size,omitempty"`
	MSMChunkLog2       int     `json:"msm_chunk_log2,omitempty"`
	MSMMaxWindow       int     `json:"msm_max_window,omitempty"`
	MSMChunkOverride   bool    `json:"msm_chunk_override_enabled,omitempty"`
}

// Set only by the documented overlay build's linker flag. Ordinary builds
// reject a chunk override so the requested setting cannot be silently ignored.
var gpuMSMChunkOverrideSupported = "false"

func gpuMSMSettings() (chunkLog2, maxWindow int, err error) {
	chunkLog2, maxWindow = 18, 16
	if raw := os.Getenv("LIGETRON_GPU_MSM_CHUNK_LOG2"); raw != "" {
		if gpuMSMChunkOverrideSupported != "true" {
			return 0, 0, fmt.Errorf("LIGETRON_GPU_MSM_CHUNK_LOG2 requires the hash-checked ICICLE overlay build")
		}
		chunkLog2, err = strconv.Atoi(raw)
		if err != nil || chunkLog2 < 16 || chunkLog2 > 24 {
			return 0, 0, fmt.Errorf("LIGETRON_GPU_MSM_CHUNK_LOG2 must be an integer in [16,24]")
		}
	}
	if raw := os.Getenv("ICICLE_MSM_MAX_WINDOW"); raw != "" {
		maxWindow, err = strconv.Atoi(raw)
		if err != nil || maxWindow < 1 || maxWindow >= 30 {
			return 0, 0, fmt.Errorf("ICICLE_MSM_MAX_WINDOW must be an integer in [1,29]")
		}
		// gnark's configureMSM clamps the effective window to at least four.
		if maxWindow < 4 {
			maxWindow = 4
		}
	}
	return chunkLog2, maxWindow, nil
}

func requestedProverBackend() (string, int, error) {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("LIGETRON_GROTH16_BACKEND")))
	if name == "" {
		name = "cpu"
	}
	if name != "cpu" && name != "icicle" {
		return "", 0, fmt.Errorf("unknown LIGETRON_GROTH16_BACKEND %q; use cpu or icicle", name)
	}
	if name == "icicle" {
		if _, _, err := gpuMSMSettings(); err != nil {
			return "", 0, err
		}
	}
	device := 0
	if raw := os.Getenv("LIGETRON_GPU_DEVICE"); raw != "" {
		var err error
		device, err = strconv.Atoi(raw)
		if err != nil || device < 0 {
			return "", 0, fmt.Errorf("invalid LIGETRON_GPU_DEVICE %q", raw)
		}
	}
	return name, device, nil
}
