# Build the SDK

This repository contains the required Ligetron, gnark adapter, Ed25519 circuit and
small payment-source dependencies. A private Ligetron or LigeroClear checkout,
AWS account, relayer, indexer, and database are not build prerequisites.

## Native dependencies

The tested client is Apple Silicon macOS with Metal. Allow at least 32 GiB RAM
for the full payment preparation; 64 GiB is preferable when other applications
are open. The small smoke example requires much less memory. Circuit/key creation
can take several minutes and generates gigabytes of ignored artifacts.

Install Xcode command-line tools and Homebrew, then:

```sh
xcode-select --install  # only if not already installed
brew install cmake ninja llvm boost gmp openssl protobuf wabt python node
export PATH="$(brew --prefix llvm)/bin:$PATH"
```

Install **Go 1.27.3** from [the official Go downloads](https://go.dev/dl/), checking
the published checksum for your platform. Put its `bin` directory on PATH or
pass `--go /absolute/path/to/go` below. The module files pin gnark 0.16.4,
gnark-crypto and ICICLE; `-mod=readonly` prevents implicit dependency upgrades.
The validated native compiler is LLVM 23.1.4 with C++26 support. Python 3.11+
and Node 22+ are required for the orchestration and deterministic fixture oracle.

Build the pinned public Dawn dependency, then the SDK:

```sh
python3 scripts/bootstrap_dawn.py
python3 scripts/build.py
```

On macOS, Dawn's bootstrap explicitly uses Apple Clang from `/usr/bin`, while
the SDK uses the LLVM compiler selected on PATH. The pinned Dawn source rejects
some LLVM 23 extension diagnostics under its warning policy; these separate
compiler choices are intentional.

Dawn is pinned to `cec4482eccee45696a7c0019e750c77f101ced04`. Its dependency
fetcher obtains the dependencies recorded by that revision. To reuse an existing
installation of that revision, omit bootstrap and pass
`--dawn-prefix /absolute/path/to/install` to `scripts/build.py`. No binary or
library from a private Ligetron checkout is required.

Build output is under `build/`: `hybrid_prover`, `hybrid_verifier`,
`hybrid_groth16`, `ed25519/ed25519`, and generated WebGPU shaders. Groth16 runs
on the CPU in this default build. The native Ligetron prover uses WebGPU/Metal.
Build logs are in `build/sdk-build.log`.

The underlying CMake backend also supports Linux with Vulkan. Install equivalent
development packages for CMake, Ninja, LLVM/C++26, Boost, GMP, OpenSSL, zlib,
Protobuf (including protoc), WABT, pkg-config, and Vulkan, then use the same
bootstrap/build commands. Linux native hardware end-to-end execution is not part
of this release's validation; do not infer it from a successful source build.

## Checks

```sh
ctest --test-dir build --output-on-failure \
  -R 'hybrid_(verifier|extract|arithmetic|coefficients|poseidon1)_unit'
go -C tools/hybrid_groth16 test -mod=readonly ./...
go -C tools/ed25519 test -mod=readonly ./...
python3 -m unittest discover -s tools/sdk -p 'test_*.py'
python3 -m unittest discover -s tools -p 'test_soroban_verify.py'
```

Running the native prover or GPU tests requires access to the operating system's
GPU device. A sandbox that hides Metal adapters cannot run that part of the
workflow; execute the same command in a normal terminal on the test machine.

## Soroban client

Install Stellar CLI separately, using the version tested for the target network
and its BN254 host operations. The original implementation used CLI 30.0.1 and
Soroban SDK 29.0.1 on protocol 30. This SDK includes no Rust contract project and
does not need a Rust toolchain to generate proofs or invoke an existing verifier.
See [Soroban verification](SOROBAN.md) for the contract/key/identity prerequisites.

## Dependency and key compatibility

Keep source revisions, module locks, generated relation, compiler configuration
and both Groth16 key sets together. Fixed circuit compilation is deterministic
under the pinned toolchain, but the single-party key setup is randomized. Running
setup again produces different keys even for the same circuit. A verifier already
deployed with old keys will reject proofs using the new keys.

`UPSTREAM.json`, `NOTICE`, vendored dependency provenance and module lockfiles
record the source inputs. Generated proof/key manifests record artifact hashes.
Never edit those hashes to bypass a mismatch.
