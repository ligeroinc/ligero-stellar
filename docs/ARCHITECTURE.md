# Proof generation and verification

The SDK proves a fixed arithmetic relation. The payment example does not execute
a payment Wasm program in the Ligetron VM: it compiles the payment constraints
and strict Ed25519 signature circuit to LCIR, then produces a witness for that
fixed relation. The repository retains the underlying Ligetron VM code because
it is part of the native library and build.

```mermaid
flowchart LR
    W[Private payment witness] --> L[Ligetron prover]
    L --> P[Ligetron proof]
    P --> R[GKR plus recursive Groth16]
    L --> T[Transcript challenges and fingerprint]
    A[Fixed public sparse matrix A] --> C[Companion Groth16]
    T --> C
    T --> R
    C --> V[Verify both proofs and their shared statement]
    R --> V
    X[Expected application public inputs] --> V
    V --> S[Existing Soroban verifier]
```

## Preparation

Preparation compiles the fixed Ed25519 and payment relations, extracts sparse A,
creates the companion R1CS and keys, binds their identity into the recursive
relation, then creates the recursive R1CS and keys. The output includes hashes
of the source relation and artifacts. These calculations are independent of the
eventual private payment witness and are reused.

The convenience command also generates deterministic synthetic example inputs.
They are test fixtures, not required secret material for setup. The built-in
Groth16 setup is randomized and single-party; it is a development setup, not a
production trusted-setup ceremony.

## Witness-dependent proving

The witness generator computes the payment and Ed25519 intermediate values.
The Ligetron prover commits Stage 1, performs the code, linear and quadratic
tests, and opens sampled columns. The hybrid protocol omits the original
Stage 0, Stage 3 and Stage 4 and the Stage 2 commitment. It supplies the relevant
Stage 2 columns and binds them to A through the companion proof's scalar
fingerprint.

The companion proves that the sampled-column fingerprint is consistent with A,
the transcript challenges and sample positions. Its fixed circuit uses optimized
multipoint evaluation. The recursive circuit verifies the Ligetron transcript,
commitments, openings and tests. It uses gnark's GKR machinery for the Poseidon
computations and proves the resulting verifier relation using Groth16.

New SDK setups select the experimental v4 `coset3-v1` masked profile with coset
shift 5. The historical public testnet fixture is the unmasked v3 profile.
These profiles have different keys and must not be substituted for each other.
The payment profile uses packing k=4096 and 72 openings; the smoke profile uses
smaller parameters and is only suitable for local functional checks.

The SDK CLI runs the phases in separate local processes. It favors a reproducible
workflow over resident-worker benchmark performance. Native encoding and hashing
use WebGPU on the client; the default Groth16 helper uses the CPU. The report
includes artifact loading, serialization and self-verification. Setup timing is
separate from the proof report.

## What a verifier accepts

The proof package contains the companion Groth16 proof, recursive Groth16 proof
and their public tuple `(r, s, F, J, X)`. Here J is the ordered list of sampled
columns and X is the application statement. Both proofs must bind the same
`(r, s, F, J)`. The recursive circuit additionally binds X. The recursive proof
uses gnark's commitment extension, so verification also checks its commitment
proof of knowledge. The complete canonical package is 640 proof bytes.

The supplied paired verifier checks both proofs and the trusted artifact
identities. The SDK requires the caller's independently expected application
inputs. Its Soroban client also checks the contract's pinned key hash before
invoking the existing contract. The chain sees neither the payment witness nor
the original Ligetron proof or GKR transcript.

Proof verification alone does not validate the current note-tree root against a
pool, mark nullifiers spent, transfer assets, or select an eligibility authority.
Those are application responsibilities, outside this proof SDK.

## Artifacts and privacy

Keep setup outputs together and preserve `sdk.json`. Proving requires the fixed
circuit, matrix, relation metadata, R1CS files and proving keys. Verification and
export need only the manifest and companion/recursive verification metadata and
keys; the SDK does not load proving keys for these operations.

Public outputs include verification keys, proofs and the public tuple. Payment
inputs, generated witnesses and native intermediates are private. The SDK uses
owner-only output permissions and deletes private intermediates on success by
default. Failed runs can leave private diagnostic files; keep generated data
under ignored directories and remove it when no longer needed.
