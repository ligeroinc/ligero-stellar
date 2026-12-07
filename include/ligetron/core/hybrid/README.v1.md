# Single instance hybrid prover

The hybrid combines the Ligetron witness proof with a BN254 Groth16 proof of
the fixed sparse matrix evaluation `v = sum A[i,j] * r^i * s^j`. The online
prover performs the protocol stages 1, 2, 5, and 6. By default, only Stage 1
executes the WASM program; Stage 2 evaluates captured sparse coefficients,
and stages 5 and 6 reuse cached codewords. It does
not construct, encode, commit, test, or open the old Stage-0/3/4 matrix,
power, and lookup rows.

The linear test remains: it multiplies corresponding Stage-1 witness rows
and Stage-2 coefficient rows and checks the decoded logical sum plus
`instance_sum` is zero. The witness quadratic test still checks every
scheduled multiplication triple. Separate code aggregates cover Stage 1
and Stage 2. The fingerprint uses Stage-2 rows and independently generated
powers of s, and its decoded sum plus `instance_sum` must equal the public v
verified by Groth16.

## Build and run

Use the existing configured native Release CMake build and Go 1.27.3 with
the module versions pinned in `tools/hybrid_groth16/go.mod`. Native Unix
builds provide the hybrid targets; the existing Web build is unchanged.

```sh
cmake --build build --target hybrid_prover hybrid_verifier hybrid_verifier_test hybrid_extract_test hybrid_cache_test hybrid_coefficients_test hybrid_batched_ntt_test hybrid_batched_commitment_test hybrid_fused_tests_test --parallel 16
cd tools/hybrid_groth16
go build -o ../../build/hybrid_groth16 .
go test ./...
```

From the repository root, with the edit-distance WASM example already built:

```sh
ctest --test-dir build -R '^hybrid_.*_unit$' --output-on-failure
python3 tests/run_hybrid_tests.py --cases 3x3 10x10 --output build/my-hybrid-run
```

Use a new output directory for each integration run. The setup commands
refuse to overwrite completed keys. Proving requires an actual native GPU
adapter; the verifier uses only CPU libraries and the Go pairing verifier.

The lower-level commands are:

```sh
build/hybrid_prover setup config.json setup-directory
build/hybrid_prover prove config.json setup-directory proof.json.gz
build/hybrid_verifier setup-directory proof.json.gz
```

An optional final positional argument selects the companion executable;
otherwise both drivers use `hybrid_groth16` beside their own executable.
Configuration accepts the existing `program`, `args`, `private-indices`,
`packing`, `shader-path`, and `gpu-threads` fields. Packing 1024 was used
for the reported tests. The default packing is 1024.

Encoded Stage-1 and Stage-2 rows are retained on the GPU by default, including
the exact padding used by their commitments. Tests read those cached rows in
the trusted chronological event order; openings gather the selected columns
and read them back in large chunks. Cache buffers use bounded slabs respecting
device limits. At 30x30 and packing 1024, the two matrices occupy 599,261,184
bytes (571.5 MiB). Set `"cache-encoded-rows": false` to use the original replay
path. Set `"verify-encoded-cache": true` for a correctness run that compares all
five test rows and every sampled opening against replay using identical
randomness; those additional replays are included in its timing.

The native `proving_seconds` metric ends before proof serialization. Benchmark
harnesses additionally report complete client wall time minus serialization,
retaining process startup and cleanup. Both exclude proof formatting,
compression, and file writing; full wall time and serialization remain separate
metrics. Groth16 loading remains included unless persistent workers are used.

Direct Stage 2 is enabled by default (`"direct-stage2": true`). Stage 1 captures
the sparse relation coefficients by value in chronological column order; it
does not capture private witness values or random encoding padding. After r
is derived, independent CPU workers compute its powers once and reduce columns
to b = R^T A. The affine column b[0] becomes `instance_sum`; the remaining
columns are encoded with zero padding and committed using the existing GPU
path. Duplicate contributions are added; +/-1 coefficients use compact
representations. This needs neither a new setup artifact nor an extra load of
the matrix TSV. All capture overhead is included in Stage 1 timing.

Set `"direct-stage2": false` to retain Stage-2 WASM replay. Optional
`"coefficient-threads"` selects CPU parallelism (zero chooses automatically,
capped by hardware concurrency). The diagnostic `"verify-direct-stage2": true`
compares same-seed Stage-1 commitment leaves with capture disabled, and every
Stage-2 commitment leaf plus its affine value with the replay implementation.
Its extra replay work is included in total time and is disabled for benchmarks.

Stage 1 and direct Stage 2 encode bounded batches of physical rows by default.
`"encode-batch-rows": 64` controls the batch capacity; zero selects the original
row encoder. Nonzero capacities are at least three rows so quadratic events
stay intact, and are capped by device limits and 64 MiB of codeword storage.
The row dimension of each NTT dispatch processes independent transforms;
the per-column SHA stream, row order, and padding bytes are unchanged.

With the encoded cache enabled, `"fused-tests": true` selects fused aggregation
on the even-index half of the codeword domain. The code responses have degree
below k and the three product responses degree at most 2k-2, so 2k evaluations
determine each response. An inverse 2k transform followed by a forward 4k
transform reconstructs the original full-size rows before transcript hashing.
The fingerprint factors its common encoded s-power vector outside the row
sum. Both optimizations preserve the response values and require no setup or
verifier change. `"fused-tests": false` retains the sequential cached test
path; without caching, Stage-5 replay remains available.
If the fused working set exceeds device binding limits, the driver uses the
sequential cached path and records the reason in `optimizations` metrics.

The two integration harnesses accept `--encode-batch-rows` and `--fused-tests
on|off`. Use `--verify-encoded-cache --verify-direct-stage2` on correctness
runs to compare optimized commitments, responses, and openings against the
reference paths with the same randomness. Do not include those diagnostic
replays in performance measurements.

To repeat the 30x30 benchmark with Groth16 artifacts already deserialized in
memory, reuse its existing setup and run:

```sh
python3 tests/run_hybrid_preloaded.py
```

This starts separate persistent proving and verification workers, waits for
their readiness records, then measures three complete hybrid proofs and
verifications. The proving worker retains the circuit and proving/verification
keys; the independent verifier worker retains only its verification key.
Worker startup and artifact loading are recorded separately. The measured
clients still include Ligetron execution, process startup, self-verification,
proof serialization, and proof loading. Each request must report that it used
preloaded artifacts; connection failures never fall back to a cold run.
Use `--output` with a new directory for subsequent benchmark runs.

Use `--cache-encoded-rows on` or `off` to compare caching against replay with
the same setup. For exact cached/replayed row comparisons on small examples:

```sh
python3 tests/run_hybrid_tests.py --cases 3x3 10x10 --verify-encoded-cache --output build/my-cache-check
```

Add `--verify-direct-stage2` to also check direct coefficient construction.
The preloaded harness accepts `--direct-stage2 on` or `off` for comparisons
using identical setup artifacts and the same encoded-row cache setting.

The `hybrid_cache_gpu_unit` test additionally checks overwritten scratch
buffers, event order, and quadratic events crossing cache-slab/readback-chunk
boundaries against independently indexed CPU data. It requires a native GPU.
The batched-NTT and batched-commitment GPU tests compare exact encoded bytes,
padding and column hashes against individual rows, including batch tails and
nonzero buffer offsets. The fused-test GPU test compares all five full-size
responses against the original unfactored computation, including zero/one
challenges, random padding, tile boundaries and triples crossing cache slabs.

## Setup and statement binding

Setup runs a CPU-only extraction pass. It writes `(i,j,coefficient)` records,
sums duplicate coordinates in the Go importer, and fixes the resulting A
in the Groth16 circuit. Neither `exp_count` nor `col_count` exists in the
hybrid monomial. Relation indices, physical column allocation, affine
column zero, and logical padding retain their original meaning.

The trusted `relation.json` binds the program hash, canonical public argument
bytes, private argument positions and byte lengths, matrix digest/dimensions,
packing/security parameters, exact linear/quadratic event layout, and
verification-key digest. The public input values are fixed by this package;
different private values with the same supported shape can use the same key.
The verifier checks the package identity and the raw verification-key digest.
The caller must select a trusted package: a package supplied by the prover
alone does not establish which computation was intended.

The full setup directory contains the matrix, circuit, proving key,
verification key, companion metadata, relation manifest, and setup metrics.
For verification, copy only `relation.json` and `verifying.key`. Neither A,
the proving key, the WASM program, nor a GPU is needed by the verifier. The
integration suite explicitly exercises this reduced package.

The transcript derives nonzero r after C1; derives s and separate code and
quadratic challenges after C2 and `instance_sum`; and derives column samples
after all five derived rows and v. Scalars and transcript row words have
canonical encodings. The final verifier reconstructs the public `(r,s,v)`
itself and supplies that exact tuple to Groth16. Groth16 proof bytes are
intentionally excluded from sampling, while their verified statement is
bound through v and the trusted key.

The first version uses a distinct, strict JSON proof schema compressed with
gzip. It rejects legacy/unknown fields and malformed row or Merkle framing.
Existing preprocessing protobuf proofs and binaries remain available.

## Tests and measured results

On 2026-10-24, the final integration run passed `i32_add`, `i32_mul`, edit
distance 3x3, and edit distance 10x10. Both edit examples also passed with
different private strings under the original setup keys. Independent sparse
matrix evaluation matched the Stage-2 fingerprint and Groth16 output at the
actual transcript-derived challenges.

Single-run wall times on the Apple M4 Max, packing 1024 and GOMAXPROCS 12:

| Case | Offline setup | Prover | Verifier | Compressed hybrid proof |
| --- | ---: | ---: | ---: | ---: |
| Edit 3x3 | 0.590 s | 0.533 s | 0.122 s | 1,100,570 bytes |
| Edit 10x10 | 6.555 s | 2.871 s | 0.233 s | 4,338,918 bytes |
| Edit 30x30 (follow-up run) | 58.865 s | 22.001 s | 1.221 s | 31,834,801 bytes |

A subsequent 30x30 run kept the decoded Groth16 circuit and keys resident
in persistent workers. All three measured proofs and independent
verifications passed; no warm-up proof was discarded:

| Preloaded run | Complete prover | Complete verifier |
| --- | ---: | ---: |
| 1 | 18.460 s | 1.268 s |
| 2 | 16.981 s | 1.273 s |
| 3 | 17.246 s | 1.348 s |
| Median | 17.246 s | 1.273 s |

The median actual Groth16 proving call was 2.739 seconds; the complete
Groth16 client call was 2.744 seconds. Median Groth16 verification was
0.759 milliseconds. Artifact preloading took 4.669 seconds for the proving
worker and 1.095 milliseconds for the verifier worker, before the measured
intervals (process startup to readiness was 4.868 and 0.062 seconds).
Every request reported `preloaded: true` and zero artifact-loading time.
Ligero work, proof serialization/decompression, and native client startup
remain inside the end-to-end measurements. The verifier time is broadly
unchanged because its small verification key was already cheap to load.

The encoded-row cache was then compared against replay using the same 30x30
setup, preloaded Groth16 workers, and three runs per mode. This cache-only
comparison retained Stage-2 replay in both modes. No warm-up run was
discarded. The following medians exclude proof serialization, compression,
and file writing from the complete client prover time; self-verification,
startup, and cleanup remain included:

| Component | Replay | Cached codewords |
| --- | ---: | ---: |
| Stage 1 | 0.838 s | 0.848 s |
| Stage 2 | 2.571 s | 2.596 s |
| Tests and fingerprint | 4.057 s | 0.841 s |
| Column openings | 3.423 s | 0.074 s |
| Ligetron self-verification | 0.415 s | 0.401 s |
| Groth16 client call | 2.795 s | 2.797 s |
| Complete prover excluding serialization | 14.225 s | 7.704 s |

This is a 6.520-second (45.8%) reduction, or 1.85x speedup, with 571.5 MiB of
encoded-row cache storage. Phase medians need not sum to the median total,
which also includes startup and cleanup. All six proofs and independent
verifications passed, as did corrupted-proof rejection and ordinary verifier
compatibility. Cached and replayed rows/openings matched exactly in separate
3x3 and 10x10 runs, including private-witness variants and 22 rejection tests.
Results are in `build/hybrid-cache-comparison.json`, with full run details in
`build/hybrid-tests-30x30-cache-preloaded/results.json` and
`build/hybrid-tests-30x30-replay-comparison/results.json`. Correctness results
are in `build/hybrid-tests-cache/results.json`.

Direct Stage 2 was subsequently compared against Stage-2 replay, with encoded
row caching enabled in both modes. Three runs per mode reused the same 30x30
setup and preloaded Groth16 artifacts. All added sparse capture and temporary
allocation/cleanup remain inside the measured phases; diagnostic replays are
disabled. Median times, again excluding proof serialization/compression/write:

| Component | Stage-2 replay | Direct Stage 2 |
| --- | ---: | ---: |
| Stage 1, including coefficient capture when enabled | 0.845 s | 0.843 s |
| Stage 2 | 2.595 s | 0.910 s |
| Complete prover excluding serialization | 7.627 s | 6.044 s |

Stage 2 is 64.9% shorter; total proving time is 20.8% shorter. Within direct
Stage 2, power generation and column reduction take 0.053 s, and row preparation,
encoding, caching, and commitment take 0.837 s. Its captured sparse storage
reserves 64,521,240 bytes (61.5 MiB), released after Stage 2; temporary powers
and coefficient vectors are additional. Stage 1 shows no measurable increase
at this timing precision. No new setup keys or matrix-file preload is needed.

All six 30x30 proofs and independent verifications passed, along with corrupted
proof rejection and ordinary verifier compatibility. Separate 3x3 and 10x10
runs, including private-witness variants, matched the original Stage-1 and
Stage-2 commitment leaves and affine terms exactly, as well as all cached test
rows and openings. The no-cache/direct-Stage-2 combination also passed a 3x3
proof and verification. CPU tests cover duplicate cancellation, empty columns,
arbitrary field coefficients, parallel reduction, malformed inputs, and
r = 0, 1, and -1.

Results are in `build/hybrid-stage2-comparison.json`,
`build/hybrid-tests-30x30-direct-stage2-preloaded/results.json`,
`build/hybrid-tests-30x30-stage2-replay-comparison/results.json`, and
`build/hybrid-direct-stage2-tests/results.json`.

Row-batched encoding and fused half-domain tests were then measured against
a saved pre-change prover and its shaders, using the same 30x30 setup and
three preloaded runs per implementation. Median times on the same M4 Max:

| Component | Before batching/fusion | Batched/fused |
| --- | ---: | ---: |
| Stage 1 | 0.845 s | 0.434 s |
| Stage 2 | 0.911 s | 0.186 s |
| Tests and fingerprint | 0.841 s | 0.181 s |
| Column openings | 0.074 s | 0.087 s |
| Ligetron self-verification | 0.410 s | 0.420 s |
| Groth16 client call | 2.783 s | 2.723 s |
| Complete prover excluding serialization | 6.027 s | 4.171 s |

The three optimized phases together fall from 2.597 to 0.807 seconds (68.9%);
complete proving time falls 30.8%. Actual Groth16 proving is 2.718 seconds,
and independent verification is 1.210 seconds. These timings include all
GPU initialization, challenge preparation, temporary allocation and cleanup,
self-verification, and client startup; they exclude serialization, compression,
file writing, and worker startup/artifact loading. No warm-up proof was
discarded. Phase medians need not sum to the median total.

All six measured proofs verified, with rejection and ordinary-verifier
compatibility checks in both modes. Separate 3x3, 10x10 and 30x30 correctness
runs compared every commitment leaf, all five full responses and all sampled
openings against reference replay using identical randomness. Small cases
also passed private-witness variants and 22 corruption/input rejection tests.
No matrix, key, proof format, transcript or verifier change is required.
Results are in `build/hybrid-batched-comparison.json`,
`build/hybrid-batched-optimized-preloaded/results.json`,
`build/hybrid-batched-tests-final/results.json`, and
`build/hybrid-batched-validation-30x30/results.json`.

Preloaded proofs also passed the ordinary verifier without a worker; an
altered Groth16 proof was rejected and subsequent valid verification still
passed. Worker unit tests separately prove after deleting the original
artifact files to confirm that the decoded circuit and keys remain in memory.
Full results are in `build/hybrid-tests-30x30-preloaded/results.json`.
The reported client RSS for this benchmark excludes the separately resident
workers and must not be compared directly with the earlier total process
memory measurements.

Cold-run prover wall time includes process startup, key loading, Ligetron
self-verification, Groth16 proving/self-verification, and serialization.
Offline setup is excluded from prover time. Verifier wall time includes
loading/decompression, all Ligetron checks, and the Groth16 subprocess.
These are measurements of the composite proof, not just the 164-byte
Groth16 component. The cold runs are single measurements; the separate
preloaded table reports three runs and their medians. Neither experiment
measures sustained throughput.

The 3x3 matrix has 11,611 relation rows, 16,641 columns and 27,994 nonzero
coefficients; its Groth16 circuit has 27,961 constraints. For 10x10 these
figures are 143,141 rows, 205,505 columns, 355,592 nonzeros and 347,445
constraints. The importer additionally stores the unused exponent-zero row.

The follow-up 30x30 run verified successfully with 592,315 actual witness
multiplication constraints, counted before padding. Its fixed matrix has
1,318,141 relation rows and 1,901,953 columns (1,318,142 stored rows including
the unused exponent-zero row), with 3,304,744 nonzero entries after combining
duplicates. The raw TSV export is 179,977,889 bytes and contains 3,381,038
entries before combining duplicates. The Groth16 fingerprint circuit has
3,216,293 R1CS constraints; this is separate from the Ligetron witness
multiplication count.
The 30x30 suite also passed all 11 rejection cases, independent matrix
evaluation, verification with only the manifest and verification key, and
a different private witness using the original setup key. Its prover and
verifier peak resident memory were 3,225,534,464 and 376,700,928 bytes.

The previous full preprocessing proofs were 5,319,076 and 53,038,178 bytes,
respectively. Their recorded prover wall times were 1.379 and 14.140 seconds.
The baseline uses protobuf/gzip and the hybrid uses JSON/gzip; this is a
comparison of complete current implementations, not a serialization-neutral
protocol estimate.

The integration suite passed 42 negative cases across its four examples,
covering altered v, affine terms, linear/quadratic/code/fingerprint rows,
Groth16 proof corruption, unexpected legacy fields, missing rows, truncated
gzip, and changed public inputs. Unit tests additionally cover incorrect
multiplication witnesses, unsampled high-degree corruption, trusted row
framing, canonical field encodings, extraction/padding, and transcript
ordering/domain separation. Go tests reject wrong r/s/v, wrong keys,
incorrect claimed values during proving, and malformed proof encodings.
The existing five-case preprocessing regression suite also passed.

Detailed outputs are in `build/hybrid-tests-final/results.json`, with
per-case stdout/stderr, setup artifacts, proofs, private-witness variants,
and phase metrics. Baseline regression results are in
`build/hybrid-baseline-regression/results.json`.
The 30x30 follow-up results and witness counts are in
`build/hybrid-tests-30x30/results.json`; reproduce them with
`python3 tests/run_hybrid_tests.py --cases 30x30 --output build/my-hybrid-30-run`.

## Experimental scope

This is a fixed-relation, single-instance composite proof. It does not
recursively compress the entire Ligetron verifier into Groth16, and it does
not use PCS, GKR, or batching. The prototype retains the baseline's no-op
code/linear/quadratic masking hooks. Random encoding padding is present,
but the transmitted aggregate rows expose witness-dependent combinations,
so this implementation is not zero knowledge. Local random Groth16 setup
is used for these experiments;
production setup and a complete protocol security review remain separate.
