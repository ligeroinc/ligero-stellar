# Ligero Stellar SDK

Generate Ligetron proofs, compress their verification with GKR and Groth16, and
verify the resulting proof pair against an existing Soroban verifier on Stellar
testnet. The SDK includes a fixed Ed25519 payment example and reusable Groth16
key generation.

This is an experimental research release under Apache-2.0. Read
[SECURITY.md](SECURITY.md) before using its protocol parameters or keys.

## What is included

- Native Ligetron proving and verification, with WebGPU acceleration.
- A gnark circuit for the Ligetron verifier, including GKR verification of its
  Poseidon computations, plus the sampled-column fingerprint companion circuit.
- Strict Ed25519 verification and a synthetic payment example with two input
  notes, three output notes and eligibility checks.
- Local reusable Groth16 setup, proving, verification and canonical BN254 export.
- A testnet client and public verification fixture for an existing Soroban
  verifier, including key-hash and expected-public-input checks.

Relayers, indexers, note databases, smart contract source, contract Wasm and
deployment tooling are outside this repository. Verification does not move
tokens or consume nullifiers. An application must provide those services and
policies separately.

## Build

Follow [dependency installation](docs/INSTALL.md), then:

```sh
python3 scripts/bootstrap_dawn.py
python3 scripts/build.py
```

The validated native environment is Apple Silicon macOS. The default Groth16
backend runs locally on the CPU; optional NVIDIA support is documented in
[GPU_BACKEND.md](tools/hybrid_groth16/GPU_BACKEND.md). No private repository or
AWS account is required.

## Generate and compress an Ed25519 payment proof

Run from the repository root. Preparation generates new development keys once;
reuse the resulting directory for subsequent witnesses of the same circuit.

```sh
python3 tools/sdk/main.py prepare --profile ed25519-payment --out build/payment
python3 tools/sdk/main.py prove --setup build/payment \
  --input build/payment/examples/input.json --out build/payment-proof
python3 tools/sdk/main.py verify --setup build/payment \
  --proof-dir build/payment-proof --public build/payment/examples/public.json
python3 tools/sdk/main.py export --setup build/payment \
  --proof-dir build/payment-proof --public build/payment/examples/public.json \
  --out build/payment-soroban
```

The CLI displays progress and writes a detailed `report.json` with timings.
Its measurements include cold artifact loading, serialization and verification;
preparation is reported separately. Output directories must be new. Generated
private intermediates are removed after a successful proof unless
`--keep-private` is supplied.

The example uses deterministic synthetic notes and signing keys. For an
application, supply private witness data matching the input schema and obtain
the expected public statement independently. Do not accept application values
solely because they accompanied a proof.

For a smaller local check, replace the preparation profile with `smoke` and omit
the export command. The smoke circuit and parameters are only a plumbing test;
they are not the Soroban payment profile.

## Verify on Stellar testnet

Follow [the Soroban walkthrough](docs/SOROBAN.md). It provides two paths:

1. Verify the included historical public fixture against an existing testnet
   verifier, without generating keys or exposing a witness.
2. Export a newly generated payment proof and invoke an externally provisioned
   verifier initialized with those exact verification keys.

Fresh randomized setup produces new keys. A deployed verifier holding the
historical keys will not accept a fresh SDK setup, even if the circuit is the
same. This SDK checks the selected contract's key hash before verification.
Contract deployment is deliberately external to the SDK.

## Proof composition

The final output contains two Groth16 proofs: the sampled-column fingerprint
companion and the recursive Ligetron verifier proof. Both bind the same
challenges, fingerprint and sampled positions. The recursive proof also binds
the application's public inputs. GKR is checked inside that recursive circuit;
it is not a separate proof submitted to Soroban.

See [architecture](docs/ARCHITECTURE.md),
[payment relation](tools/payment/README.md),
[Groth16 commands](tools/hybrid_groth16/README.md), and
[Soroban wire format](tools/hybrid_groth16/STELLAR_EXPORT.md).

[Release validation](docs/VALIDATION.md) records the exercised paths, circuit
sizes, timings and the distinction between fresh local proofs and the historical
Testnet fixture.

The code derives from Ligetron `feature/stellar-payment-groth16` at
`15692d84588b4e1dd035e65da1fd403715b5d4b1`. [UPSTREAM.json](UPSTREAM.json),
[NOTICE](NOTICE) and [vendored source provenance](third_party/payment/SOURCES.json)
record the origins. Source history and operational configuration were not
imported.
