//go:build icicle

package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type gpuAdapterTestCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *gpuAdapterTestCircuit) Define(api frontend.API) error {
	x := c.X
	for i := 0; i < 3; i++ {
		x = api.Mul(x, x)
	}
	api.AssertIsEqual(x, c.Y)
	return nil
}

func TestGPUBackendPinnedCPUKeyCompatibility(t *testing.T) {
	if os.Getenv("LIGETRON_GPU_TEST") != "1" {
		t.Skip("set LIGETRON_GPU_TEST=1 on a CUDA host")
	}
	t.Setenv("LIGETRON_GROTH16_BACKEND", "icicle")
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &gpuAdapterTestCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	cpu, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	if _, err = cpu.WriteTo(&encoded); err != nil {
		t.Fatal(err)
	}
	key, err := newBackendProvingKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = key.ReadFrom(&encoded); err != nil {
		t.Fatal(err)
	}
	info, err := prepareBackendProver(ccs, key)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Pinned || info.Backend != "icicle-cuda" || info.KeyDeviceBytes == 0 || info.DeviceTotalBytes == 0 {
		t.Fatalf("incomplete GPU preparation: %+v", info)
	}
	t.Logf("GPU preload: %+v", info)
	for _, x := range []int{3, 4} {
		y := x * x * x * x * x * x * x * x
		full, err := frontend.NewWitness(&gpuAdapterTestCircuit{X: x, Y: y}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		proof, err := backendProve(ccs, key, full)
		if err != nil {
			t.Fatal(err)
		}
		public, err := full.Public()
		if err != nil {
			t.Fatal(err)
		}
		if err = groth16.Verify(proof, vk, public); err != nil {
			t.Fatal(err)
		}
	}
}
