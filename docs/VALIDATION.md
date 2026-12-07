# Release validation

Checked on 2026-12-07 on Apple Silicon macOS, using 12 prover threads,
LLVM 23.1.4 for Ligetron, Apple Clang 21.0.0 for Dawn and Go 1.27.3.

## Dependencies and local proofs

- Downloaded and built the pinned Dawn source in an empty SDK dependency
  directory. All 18 fetched dependency repositories matched their pinned
  revisions with clean tracked trees.
- Downloaded both Go modules' dependencies into an empty module cache from
  public sources. No private module or sibling source checkout was required.
- Built the native prover/verifier and both Go helpers from this SDK.
- Five native CPU unit tests, the masked Metal test, the Groth16 Go suite,
  Ed25519 Go suite, seven SDK tests, 14 payment tests and 17 Soroban-client tests
  passed. One optional payment suite requiring separate large fixtures skipped.
- Generated masked smoke proofs for x=7 and x=9 with the same setup. Verified
  both statements, rejected a mismatched expected result and confirmed every
  setup artifact digest remained unchanged.
- Prepared fresh masked-v4 Ed25519 payment keys, generated the complete proof,
  independently verified the pair and exported canonical Soroban bytes.
- Repeated the build from a clean staged-source checkout with no generated
  artifacts. It downloaded and verified the public JSON dependency, built all
  three executables, passed the native/Python/Metal checks, generated and verified
  a fresh masked smoke proof (20.64 seconds cold), rejected a wrong public input,
  and independently verified the full payment bundle using the clean-built helper.

The fixed payment relation measured:

| Quantity | Count |
|---|---:|
| Ligetron quadratic equations | 1,721,587 |
| Ligetron linear equations | 1,674,674 |
| Sparse A rows, including constant row | 3,554,374 |
| Sparse A columns | 5,247,297 |
| Sparse A nonzero entries after normalization | 10,524,674 |
| Companion Groth16 constraints | 8,826,287 |
| Recursive GKR/Groth16 constraints | 4,599,537 |
| Application public field elements | 18 |
| Packing / opened columns | 4096 / 72 |

The measured cold local run used previously generated keys:

| Phase | Seconds |
|---|---:|
| Witness generation | 13.43 |
| Native Ligetron and companion process | 103.27 |
| Recursive Groth16 process | 38.93 |
| Final paired verification | 0.013 |
| Total, including orchestration and manifest checks | 157.41 |

Preparation's recorded phases totaled approximately 359 seconds. The proof
timings include artifact loading, serialization and self-verification. Dependency
compilation and other validation ran concurrently, so these are functional
release-check timings, not an isolated performance benchmark or a resident-worker
latency claim. The CLI saves detailed per-run JSON reports for new measurements.

## Stellar Testnet

Stellar CLI 30.0.1 simulated the included historical unmasked-v3 public fixture
against the pinned existing verifier on protocol 30. The contract accepted the
valid pair and returned false after an application input was changed. No
transaction was signed or submitted during this release check.

The simulation estimated a minimum resource fee of 3,005,405 stroops
(0.3005405 XLM), including restoration of archived contract data. This is not a
paid transaction cost or a fresh masked-v4 measurement. The public evidence is
in [the fixture validation record](../examples/testnet-verification-v3/validation.json).

Fresh SDK setup generates different verification keys. Its payment proof was
verified locally and exported; it was not submitted to the historical verifier.
Testing that fresh proof on chain requires an externally provisioned compatible
verifier initialized with its exact exported keys. Contract deployment is outside
the requested release scope.

Linux native proving, CUDA Groth16, browser builds, a production trusted-setup
ceremony and an independent cryptographic audit are not part of this validation.
