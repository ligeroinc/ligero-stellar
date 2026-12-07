# Hybrid Ligetron with authenticated coefficient columns

The current single-instance protocol commits only Stage 1. Ligetron checks a
witness code test, the linear test, and the witness quadratic test. It opens
sampled Stage-1 columns and supplies the corresponding encoded coefficient
columns without committing a Stage-2 matrix. A Groth16 companion authenticates
these coefficient columns through a late random fingerprint. Stages 0, 2, 3,
and 4 have no online commitments in this protocol.

The `columns-*` commands use the strict v2 relation/proof schemas. The original
`setup` / `prove` commands remain available for the earlier two-commitment v1
protocol; its implementation notes and historical measurements are preserved
in [README.v1.md](README.v1.md). Those measurements do not describe the current
late-column protocol.

## Relation and fingerprint

All arithmetic uses BN254 Fr. The fixed sparse matrix A includes an affine
column zero and preserves the relation-row exponents. Duplicate entries are
added modulo Fr; occurrence counts and lookup arguments are absent. Write
`b = R(r)^T A`. For padded message width k, sample count q, logical width
`ell = k-q`, and codeword width `n = 4k`, arrange:

```text
M[j,u] = b[1+j*ell+u]    for 0 <= u < ell
M[j,u] = 0               for ell <= u < k
E(M[j]) = NTT_n(zero_pad(INTT_k(M[j])))
C[j,i] = E(M[j])[J[i]]
F = b[0] + sum_j sum_i C[j,i] * s^(q*j+i+1)
```

The message and codeword transforms use the repository's distinct BN254 roots.
The ordered sample vector J contains q unique sorted column indices. For the
current experiments, k is 4096 and q is 72.

The companion has public inputs `(r,s,F,J[0],...,J[q-1])`; A and the encoder
parameters are fixed by its verification key. It first folds the message rows
as `v = sum_j s^(q*j) M[j]`. Its optimized multipoint evaluator forms
`P(X) = product_i (X-omega_n^J[i])` and proves `f = P*Q+U`, where f interpolates
v, `deg(Q) < k-q`, and `deg(U) < q`. Checking this bounded identity at all k
fixed message-domain points is exact. It then checks
`F = b[0] + sum_i s^(i+1) U(omega_n^J[i])`.

## Transcript and Poseidon1

Set `"hash": "poseidon1"` in the native config for the recursive-verifier path.
The retained `"sha256"` mode provides a comparison path. Poseidon1 is the
original permutation over BN254 Fr with width 5, rate 4, capacity 1, exponent
5, 8 full rounds and 60 partial rounds, using the SDK
`poseidon_permx5_254bit_5` constants. It is not Poseidon2.

For a domain D, the sponge begins at `[0,0,0,0,D]`, adds four fields per
permutation, appends a field `1` after the last input, and permutes once more.
Byte hashing prefixes the byte length and then packs up to 31 bytes into each
little-endian field. Digests use 32 canonical little-endian bytes in lowercase
hex. A column hash absorbs its physical witness rows in chronological order,
without a length prefix. A Merkle parent uses one permutation starting at
`[left,right,0,0,node_domain]`, returning coordinate zero.

The exact Poseidon transcript is:

```text
state0 = HashBytes(Relation, UTF8(trusted_relation_id))
state1 = Hash(Stage1, [state0, stage1_root])
r      = Hash(R, [state1])
alpha  = Hash(Code, [state1])
gamma  = Hash(Quadratic, [state1])
state2 = Hash(Tests, [state1, n, code1..., n, linear..., n, quadratic...])
J      = SortedUniqueSamples(state2, n, q)
state3 = Hash(Coefficients, [state2, b0, physical_rows*q, C row-major...])
s      = Hash(S, [state3])
```

Zero challenges are rejected. The coefficient columns and b0 are bound before
s is known. F is then recomputed from those columns and s. The companion proof
bytes are excluded from the transcript.

For sample i, derive `h = Hash(Sample,[state2,i])`, take the canonical integer
remainder `h mod (n-i)`, and use sparse Fisher–Yates selection without
replacement. Sort the selected q indices. The recursive circuit constrains
the integer remainder, all swaps, uniqueness, and sorted output; indices are
not unconstrained host-selected values. Domain constants are defined in
[poseidon1.hpp](poseidon1.hpp) and mirrored in the Go implementation.

Stage-1 column hashing, Merkle hashing, the transcript, the program hash and
relation identity use Poseidon1 in this mode. SHA256 digests retained in the
companion artifact metadata are file integrity checks outside the proof
protocol. Stage 1 skips the old GPU SHA commitment path; it hashes the encoded
columns with parallel CPU Poseidon workers. Row encoding and the three fused
algebraic tests remain on the GPU.

## Build, setup and native proving

Use the native Release CMake build and the Go versions pinned in
`tools/hybrid_groth16/go.mod`:

```sh
cmake --build build --target hybrid_prover hybrid_verifier --parallel 16
(cd tools/hybrid_groth16 && go build -o ../../build/hybrid_groth16 . && go test ./...)
```

The config includes the existing `program`, `args`, `private-indices`,
`shader-path`, and `gpu-threads` fields. Add:

```json
{
  "packing": 4096,
  "samples": 72,
  "hash": "poseidon1",
  "encode-batch-rows": 64
}
```

Create a new extraction and companion package in one step:

```sh
build/hybrid_prover columns-setup config.json new-setup
build/hybrid_prover columns-prove config.json new-setup/companion proof.json.gz
build/hybrid_verifier new-setup/companion proof.json.gz
```

Alternatively, reuse a compatible extracted A and companion key:

```sh
build/hybrid_prover extract config.json extraction-directory 72
build/hybrid_groth16 columns-setup --matrix extraction-directory/matrix.tsv \
  --packing 4096 --samples 72 --out companion-directory
build/hybrid_prover columns-bind config.json companion-directory extraction-directory
build/hybrid_prover columns-prove config.json companion-directory proof.json.gz
build/hybrid_verifier companion-directory proof.json.gz
```

`columns-bind` writes `relation.json` and `column-source.json` into the companion
directory. Use separate relation manifests when comparing SHA256 and Poseidon;
the same compatible companion circuit/key can be reused. Setup refuses to
replace existing key directories. Native proving needs a GPU; verification
needs only the CPU and the companion. An optional final positional argument
to the native drivers selects the companion executable.

The trusted native verifier package consists of `relation.json`, companion
`metadata.json`, and `verifying.key`. It needs no A, proving key, R1CS, WASM, or
GPU. Public values and the exact event layout are fixed by the trusted relation
manifest. A matrix or public-configuration change requires compatible new
setup artifacts. An arbitrary prover-supplied manifest is not a trusted
statement.

## Resident worker and timing boundaries

Start a worker once and wait for its JSON readiness record:

```sh
build/hybrid_groth16 columns-serve --artifacts companion-directory \
  --matrix extraction-directory/matrix.tsv --socket /tmp/ligetron-columns.sock
```

In another shell, point the native clients at that worker:

```sh
export LIGETRON_COLUMNS_SOCKET=/tmp/ligetron-columns.sock
build/hybrid_prover columns-prove config.json companion-directory proof.json.gz
build/hybrid_verifier companion-directory proof.json.gz
```

The socket path must not exist when the worker starts. Requests use the exact
public tuple and artifact identities. The worker retains decoded A, R1CS, PK,
and VK; a connection or identity error does not silently fall back to a cold
run. For a verifier-only worker, replace `--artifacts` and `--matrix` with
`--metadata companion-directory/metadata.json --vk companion-directory/verifying.key`.

The full benchmark harness manages the worker and records process memory:

```sh
python3 tests/run_columns_preloaded.py --config config.json \
  --artifacts companion-directory --matrix extraction-directory/matrix.tsv \
  --out new-benchmark-directory --runs 3
```

Witness-independent work is reported separately: fixed matrix extraction,
Groth16 compilation/setup, artifact loading, native fixed-A indexing, and GPU
encoder initialization. The native online timer begins before Stage 1 and
includes witness execution, masking padding, encoding and commitment, deriving
challenges, evaluating `R(r)^T A`, encoding coefficient rows, the three tests,
openings, the late fingerprint, native self-verification, companion witness
construction, Groth16 proving, and companion self-verification.

**Evaluating b is online work:** A is fixed, but r comes from the witness
commitment. Likewise, companion witness construction depends on r, s and J.
These costs are not classified as witness-independent preprocessing.

`witness_dependent_seconds_excluding_serialization` replaces the companion
client duration with its reported online duration, excluding companion artifact
loading and serialization. Native JSON formatting, gzip compression and file
writing are separately timed. `witness_dependent_wall_seconds` retains helper
process/IPC overhead. Full process wall time and peak RSS are also reported.
Summed process RSS includes the resident worker but may count shared pages
more than once; sampling is not a measurement of Metal device allocations.

## Recursive Ligetron proof and paired verification

A separate Groth16 circuit verifies the Poseidon Ligetron component, including
the transcript, sampling, Stage-1 Merkle openings, degree bounds, message-lane
linear/quadratic checks, sampled test equalities, and the coefficient
fingerprint. Its trusted relation is fixed in its verification key. It does
not verify the companion pairing inside the circuit.

Both Groth16 proofs expose the identical `(r,s,F,J)` tuple. A final verifier
checks both keys/proofs and their common relation/companion-key binding. Thus
verification can use two succinct proofs without receiving the large native
Ligetron proof or A. Accepting only one of the two proofs is incomplete.

```sh
build/hybrid_groth16 recursive-setup --relation companion-directory/relation.json \
  --out recursive-directory
build/hybrid_groth16 recursive-bench --artifacts recursive-directory \
  --ligetron-proof proof.json.gz --out new-recursive-run --runs 1
build/hybrid_groth16 pair-verify --companion-artifacts companion-directory \
  --recursive-artifacts recursive-directory --companion-proof companion.bin \
  --recursive-proof recursive.bin --tuple tuple.json
```

The recursive benchmark writes its proof and shared tuple. The companion
binary proof is the hex-decoded `groth16` field of the native proof envelope.
Recursive compilation/setup, loading, witness preparation, proving,
verification, serialization and memory are reported separately. Inspect a
native proof without compiling the recursive circuit using
`recursive-inspect --relation ... --ligetron-proof ...`.

## Validation and experimental scope

```sh
python3 tests/run_column_protocol_tests.py --setup companion-directory \
  --proof proof.json.gz --verifier build/hybrid_verifier --companion build/hybrid_groth16
```

This checks valid independent verification and rejection of altered witness or
coefficient columns, F, b0, each derived row, root, relation, companion proof,
and sample indices. Go tests cover exact multipoint identities, transcript and
Poseidon agreement, fixed-key binding, checked proof decoding, worker lifetime,
and recursive-circuit constraints. Legacy v1 tests remain available.

This is a fixed-relation, single-instance experiment. It does not implement
batching, PCS, or GKR. The native Ligetron component retains the baseline's
unimplemented aggregate-row masking hooks; random encoding padding alone does
not establish zero knowledge. Local Groth16 setup is used for experiments.
The retained `security_level` metadata and the selected q do not by themselves
establish a complete security bound for the new composition. Deployment and
security claims require a separate protocol analysis and setup process.

## Resident native prover for distributed proving

`hybrid_prover columns-serve CONFIG SETUP_DIR SOCKET_PATH` retains the local
Ligetron prover between requests. Before creating its UNIX socket, it loads and
validates the relation, parses the WASM program, loads and indexes A, initializes
GPU/NTT and verification encoders, compiles the fused-test and sampling kernels,
allocates encoded-row caches, and performs a discarded proof and serialization
warmup. The socket is accessible only to its owner. `columns-prove` keeps its
existing behavior and still produces a full native-plus-companion proof.

The resident service accepts one newline-terminated JSON request per connection:

```json
{"command":"ping"}
{"command":"prove","output":"/absolute/new/proof.json.gz"}
{"command":"shutdown"}
```

The output directory must already exist, and output files are never overwritten.
`ping` returns `{"ok":true,"ready":{...}}`, with separate fixed-preprocessing and
discarded-warmup durations. The initial stdout line is prefixed
`LIGETRON_NATIVE_READY `. `prove` returns `ok`, `proof_path`, `native_verified`,
`metrics`, and `tuple` containing decimal `r`, `s`, `f`, and integer `indices`.
Errors return `{"ok":false,"error":"..."}` without stopping the service.

Every request executes Stage 1 again with a fresh seed, recomputes all
transcript-dependent coefficients, tests, openings and the fingerprint, and
self-verifies the native Ligetron equations. Cache reset requires every row to be
overwritten before it can be read. No witness or derived proof result from the
warmup is reused. The JSON uses the existing column-proof schema with an empty
`groth16` string: it is an input to the recursive prover, not a complete proof
accepted by the native hybrid verifier. Remote companion and recursive proofs
must both verify against exactly the returned tuple.

`witness_dependent_seconds_excluding_serialization` measures native computation
and self-verification. `serialization_seconds` includes JSON encoding, gzip and
file writing. `native_request_seconds` includes both; a distributed client should
also measure its own uninterrupted wall clock through transfer and verification
of the returned Groth16 pair. Reusable initialization is already finished before
these requests and is not subtracted from their observed time. Scratch allocation
and request-specific bookkeeping remain in the measured online time.

`tests/run_native_resident_test.py` checks repeated native proofs, independent
recursive witness inspection, socket permissions, overwrite rejection and clean
shutdown. `hybrid_cache_test` checks cache reset and updated sampling indices.

