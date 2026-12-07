# Groth16 compression helper

This Go command provides the two parts of the Ligetron composition:

- A sampled-column companion proves the fingerprint of the fixed sparse matrix
  A at the transcript challenges and opened column indices.
- A recursive circuit verifies Ligetron, using gnark GKR for its Poseidon
  computations and Groth16 for the final proof.

Both proofs share `(r, s, F, J)`. The recursive proof additionally binds the
application public inputs. Verification must check both proofs against the same
externally expected tuple and trusted keys. The GKR proof is a private witness
inside the recursive Groth16 proof; it is not a third proof to submit on chain.
This directory has no HTTP server, relayer, indexer or contract implementation.

## Build and tests

Use the Go version in `go.mod` (currently 1.27.3):

```sh
cd tools/hybrid_groth16
go mod download
go build -mod=readonly -o ../../build/hybrid_groth16 .
go test -mod=readonly ./...
```

The default backend is CPU. [GPU_BACKEND.md](GPU_BACKEND.md) describes optional
Linux NVIDIA/ICICLE builds. An explicit ICICLE request fails when unavailable;
there is no silent CPU fallback. Package `main`, the Go module path, dependency
versions and hint function identities are retained for reusable setup
compatibility. Do not rename hint functions in a deployment using saved keys.

Tests include fresh reusable-key GKR composition, two different application
witnesses, malformed/mixed proof rejection, masked-column arithmetic, local
worker framing and independent pairing checks of public Soroban wire vectors.
The tests need no network service or deployed contract. Local worker tests need
permission to bind owner-only Unix sockets.

## Setup once per fixed relation

The SDK workflow constructs the matrix, application relation and native config.
At the lower-level command interface, create the companion setup before binding
its key digest into the trusted recursive relation:

```sh
hybrid_groth16 columns-setup --matrix matrix.tsv --packing 4096 --samples 72 \
  --coset-shift 5 --out companion
# Produce relation.json from the native circuit/config and this companion setup.
hybrid_groth16 gkr-compile --relation relation.json --report compile.json
hybrid_groth16 gkr-setup --relation relation.json --out recursion
```

Use `--coset-shift 5` for the masked `coset3-v1` profile; omit it only for a
compatible legacy unmasked relation. Setup refuses to overwrite an existing
directory. Reuse the resulting R1CS and keys for new witnesses of the same
relation. A changed circuit, matrix, profile or public-input layout needs a new
setup. The built-in random setup is suitable for local development; it is not a
multi-party trusted-setup ceremony.

## Prove and verify

After native proving produces `native.json.gz` and `public-tuple.json`, run the
companion and recursion. All scalar values must be canonical BN254 Fr decimals.
`J` is an ordered JSON array; the companion and recursion must use the exact
same tuple. `X` is the application's public-input array.

```sh
hybrid_groth16 columns-prove --artifacts companion --matrix matrix.tsv \
  --r "$R" --s "$S" --f "$F" --indices "$J" --public-inputs "$X" \
  --proof companion.proof --report companion-report.json
hybrid_groth16 gkr-prove --artifacts recursion --ligetron-proof native.json.gz \
  --tuple public-tuple.json --out recursive-proof --report recursion-report.json
hybrid_groth16 pair-verify --companion-artifacts companion \
  --recursive-artifacts recursion --companion-proof companion.proof \
  --recursive-proof recursive-proof/recursive-1.proof --tuple public-tuple.json
```

`gkr-prove` loads artifacts, rebuilds the registered GKR hints and checks the
saved circuit digest, derives the witness from the native proof, proves and
self-verifies. It writes `recursive-1.proof` and `public-tuple.json` in the output
directory. Its optional `--tuple` checks an independently supplied expected
tuple. `gkr-verify --artifacts recursion --proof FILE --tuple FILE` checks only
the recursive proof; use `pair-verify` for the complete composition. Each command
returns a JSON report and a nonzero status on failure. Reports separate artifact
loading, witness preparation, proving, serialization and verification.

## Export for a Soroban verifier

The canonical exporter supports the fixed Stellar profiles with packing 4096,
72 openings and a 16384-point codeword: payment has 18 application public inputs;
Shield has 10 and requires masked disjoint-coset encoding. It verifies both
proofs against the expected tuple before exporting:

```sh
hybrid_groth16 stellar-export --companion-artifacts companion \
  --recursive-artifacts recursion --companion-proof companion.proof \
  --recursive-proof recursive-proof/recursive-1.proof --tuple public-tuple.json \
  --out soroban-export
```

This writes `keys.bin`, `keys.hex`, a manifest, and `run-1/proof.{bin,hex}` plus
`run-1/inputs.{bin,hex}` and diagnostic intermediates. The paired proof is 640
uncompressed bytes. Payment public inputs are 2976 bytes; Shield public inputs
are 2720 bytes. The verifier must pin the intended keys and check the expected
application statement; successful pairing verification alone does not authorize
a payment. `--keys-only` exports keys before proving. The legacy `--bench DIR
--runs N` input layout remains supported and is mutually exclusive with direct
proof inputs and `--keys-only`.

## Local resident workers and compatibility

`columns-serve --artifacts DIR --matrix FILE --socket PATH` retains companion
artifacts and fixed FFT work in memory. Set `LIGETRON_COLUMNS_SOCKET` for
`columns-prove` to use that owner-only Unix socket. Worker readiness records
report preload separately; subsequent requests retain the same keys and fail
closed if artifact identities differ. No TCP listener is included.

The legacy fixed scalar fingerprint commands `setup`, `prove`, `verify`,
`evaluate`, and their owner-only `serve` worker remain for compatible native
callers. `recursive-*` also supports the non-GKR recursion circuit and auto-loads
GKR setups. `pipeline-bench` measures the local native/companion/recursive flow.
The historical GKR metadata tag `ligetron-gkr-aws-setup-v1` and optional
`AWS_GKR_RELATION` override are retained only for artifact compatibility: no AWS
account or service is needed. New setups carry `relation.json` in the artifact
directory and require no override.
