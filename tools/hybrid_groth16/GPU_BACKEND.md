# Optional CUDA Groth16 backend

The regular SDK build uses gnark's CPU prover. The `icicle` build tag enables
the pinned gnark v0.16.4 / ICICLE v3.2.2 BN254 backend. It retains the existing
R1CS, keys, proof encoding and public statement; selecting that backend does not
require a new trusted setup. The SDK release was validated on macOS with CPU
Groth16. The Linux CUDA build and full payment performance must be validated on
the target NVIDIA host before relying on GPU timings or memory estimates.

## Linux prerequisites and build

Install an NVIDIA driver compatible with your CUDA toolkit, CUDA 12 or newer,
clang, CMake, Ninja, a C++ standard library and the Go version in `go.mod`.
The native library sources are already part of the pinned Go module; use the
module cache's checksum-verified version rather than a separate checkout.
Run from the repository root:

```sh
go -C tools/hybrid_groth16 mod download
ICICLE_SOURCE="$(go -C tools/hybrid_groth16 list -mod=readonly -m -f '{{.Dir}}' github.com/ingonyama-zk/icicle-gnark/v3)"
ICICLE_PREFIX="$PWD/build/deps/icicle-install"
cmake -S "$ICICLE_SOURCE/icicle" -B build/deps/icicle-build -G Ninja \
  -DCURVE=bn254 -DMSM=ON -DNTT=ON -DG2=ON -DCUDA_BACKEND=ON \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$ICICLE_PREFIX" \
  -DCMAKE_CUDA_COMPILER=/usr/local/cuda/bin/nvcc \
  -DCMAKE_CUDA_ARCHITECTURES=89
cmake --build build/deps/icicle-build --parallel "$(nproc)"
cmake --install build/deps/icicle-build
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$ICICLE_PREFIX/lib -licicle_device -lstdc++ -lm -Wl,-rpath,$ICICLE_PREFIX/lib"
export ICICLE_BACKEND_INSTALL_DIR="$ICICLE_PREFIX/lib/backend/"
export LD_LIBRARY_PATH="$ICICLE_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
go -C tools/hybrid_groth16 build -mod=readonly -tags=icicle \
  -o "$PWD/build/hybrid_groth16_gpu" .
CUDA_VISIBLE_DEVICES=0 LIGETRON_GPU_TEST=1 \
  go -C tools/hybrid_groth16 test -mod=readonly -tags=icicle \
  -run TestGPUBackendPinnedCPUKeyCompatibility -v .
```

Architecture 89 targets L40S; select the architecture and CUDA compiler path for
your host. Only BN254 native libraries are required. ICICLE is MIT-licensed;
its source and license are retained in the downloaded module. No AWS resources,
relayer service or administrator installation path is required by these steps.

## Proving and reusable preparation

Pass the GPU helper to the SDK while selecting the backend:

```sh
CUDA_VISIBLE_DEVICES=0 LIGETRON_GPU_DEVICE=0 \
LIGETRON_GROTH16_BACKEND=icicle \
  python3 tools/sdk/main.py prove --setup build/payment \
  --input build/payment/examples/input.json --out build/payment-proof-gpu \
  --helper build/hybrid_groth16_gpu
```

`LIGETRON_GPU_DEVICE` indexes the devices visible inside that process. The default
backend is `cpu`; explicitly requesting ICICLE fails if it is unavailable and
never silently falls back to CPU. For concurrent experiments, assign each key
to a separate GPU/process when possible; otherwise account for shared device
memory and CPU contention.

The low-level companion worker can retain decoded artifacts and GPU allocations:

```sh
SDK_SOCKET_DIR="$(mktemp -d /tmp/ligetron-sdk.XXXXXX)"
CUDA_VISIBLE_DEVICES=0 LIGETRON_GPU_DEVICE=0 \
LIGETRON_GROTH16_BACKEND=icicle \
  build/hybrid_groth16_gpu columns-serve \
  --artifacts build/payment/companion --matrix build/payment/matrix/matrix.tsv \
  --socket "$SDK_SOCKET_DIR/columns.sock"
```

This foreground process opens an owner-only Unix socket. Stop it and remove the
private temporary directory after use. Resident loaders check artifact hashes,
load the CUDA backend, pin proving-key vectors, initialize NTT state and
synchronize before reporting readiness. Readiness metadata separates reusable
preparation from later witness-dependent work. One-shot SDK commands still
include their own artifact-loading overhead.

Gnark's pinned GPU implementation initializes device pointers before validating
witness length. The adapter submits an empty witness during preload, requires
the expected size rejection, and checks the pinned vectors and device status.
No application witness is precomputed by this preparation. A separate discarded
real proof can exercise lazy allocation before a benchmark, but every measured
proof must use fresh native proving randomness.

## Memory and optional tuning

Host RAM retains the R1CS, decoded keys, matrix, witness and solver workspaces.
Device memory holds uncompressed key vectors plus NTT tables and transient MSM
workspace. File sizes and fixed allocation reports do not bound peak memory.
Measure the complete payment workload on the target host; the old edit-distance
benchmarks do not establish the payment SDK's GPU requirements.

The optional overlay changes only BN254's MSM chunk cap. The default is 2^18;
`LIGETRON_GPU_MSM_CHUNK_LOG2` accepts 16 through 24. Generate it from the helper's
module directory, with the same CUDA environment used above:

```sh
SDK_ROOT="$PWD"
cd tools/hybrid_groth16
python3 gpu_overlay.py --out "$SDK_ROOT/build/gpu-overlay"
go build -tags=icicle \
  -modfile="$SDK_ROOT/build/gpu-overlay/build.mod" \
  -overlay="$SDK_ROOT/build/gpu-overlay/overlay.json" \
  -ldflags='-X main.gpuMSMChunkOverrideSupported=true' \
  -o "$SDK_ROOT/build/hybrid_groth16_gpu_tuned" .
CUDA_VISIBLE_DEVICES=0 LIGETRON_GPU_TEST=1 LIGETRON_GPU_MSM_CHUNK_LOG2=20 \
  go test -tags=icicle \
  -modfile="$SDK_ROOT/build/gpu-overlay/build.mod" \
  -overlay="$SDK_ROOT/build/gpu-overlay/overlay.json" \
  -ldflags='-X local/ligetron-hybrid-groth16.gpuMSMChunkOverrideSupported=true' \
  -run TestGPUBackendPinnedCPUKeyCompatibility -v .
```

The generator authenticates the complete pinned upstream file before replacing
one function, records original/patched hashes, and copies the module into the
ignored output directory without modifying the module cache. Ordinary builds
reject this override. Keep the baseline binary and verify full-size proofs and
peak memory before choosing a tuning value. A tiny compatibility test alone is
not a performance or memory benchmark.
