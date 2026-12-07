# Single-instance hybrid: late coefficient columns and recursive verification

The current implementation on `feature/hybrid-ligetron-groth16` uses the
late-column protocol below. It replaces the original plan's Stage-2 commitment
and fingerprint product row. The original two-commitment version remains
available under the v1 commands; its documentation and measurements are in
[the archived hybrid README](../hybrid/README.v1.md). Current commands and
benchmark boundaries are in [the hybrid README](../hybrid/README.md).

## Fixed relation

Use BN254 Fr and a fixed sparse matrix A. Relation-row exponent i and witness
column j contribute `A[i,j] * r^i`; the importer retains an unused exponent-zero
row without shifting exponents. Column zero is affine. Each extracted
`(exponent, column, coefficient)` contributes additively to A. Sum duplicates
modulo Fr and remove zero sums. Occurrence counts, lookup accumulators and
power-row arguments are absent.

Known public values enter the coefficients. For example, `x = c` gives
`A[i,j_x] = 1`, `A[i,0] = -c`. Witness values are not multiplied into A. The
trusted relation package therefore fixes the public configuration, program,
private-input shapes, exact chronological event schedule, matrix dimensions,
and matrix/companion-key identities. A changed matrix or public configuration
needs compatible setup artifacts. Reuse across private values requires that
the fixed relation and schedule remain appropriate for those values.

Let k be the padded message width, q the sample count, `ell = k-q`, and
`n = 4k`. Physical witness rows follow the trusted event schedule, with one
row for a linear event and three ordered rows for a quadratic event. Padding
of logical rows advances witness-column indices; random encoding-mask lanes
do not occupy A columns. Hence:

```text
A.columns = 1 + physical_rows * ell
b[j] = sum_i A[i,j] * r^i
M[row,lane] = b[1+row*ell+lane] for lane < ell, else 0
```

The RS encoder is `E = NTT_n * zero_pad * INTT_k`, using the repository's
message and codeword roots. These are distinct roots; replacing one with the
other changes the statement.

## Online protocol

1. Execute the witness once and commit its encoded Stage-1 columns. Preserve
   the existing random encoding padding and chronological row order.
2. Derive nonzero r and independent witness-code and quadratic-aggregation
   challenges alpha and gamma from this commitment and the trusted relation.
3. Compute b from fixed A and r. Encode M with zero padding. Retain these
   coefficient codewords for the linear test and selected openings, but do
   not hash or Merkle-commit them.
4. Compute only three full derived rows: the Stage-1 code aggregate, the
   linear product aggregate, and the witness quadratic aggregate. Bind all
   three rows before sampling.
5. Derive q distinct codeword indices J, sorted into canonical order. Open
   Stage-1 columns with their Merkle proof. Supply the coefficient values
   `C[row,i] = E(M[row])[J[i]]` at the same positions, without Stage-2 paths.
6. Bind all coefficient values and affine b0 before deriving fresh nonzero s.
   Compute `F = b0 + sum_row sum_i C[row,i] s^(q*row+i+1)`.
7. Generate the companion Groth16 proof of F for exactly `(r,s,F,J)` under the
   trusted fixed-A key. Verify the Ligetron equations and this proof jointly.

Stages 0, 2, 3 and 4 have no online commitments. There is no coefficient code
aggregate, Stage-2 Merkle tree, or fingerprint product row. Encoding M remains
necessary for the linear test and supplied columns; removing the Stage-2
commitment does not remove this challenge-dependent arithmetic.

## Ligetron checks retained

The verifier checks canonical fields, exact layout/tags, row lengths, trusted
relation identity, unique sorted sample indices, and the exact Stage-1 Merkle
opening structure. It rejects missing, reordered or relabeled event records.
It checks:

- The witness code aggregate has degree less than k and agrees with the
  alpha-weighted witness columns at every sampled index.
- The linear and quadratic aggregate rows have degree less than `2k-1` before
  decoding. The decoder must not silently discard a high-degree residual.
- The sampled linear row equals the sum of corresponding witness/coefficient
  products. Its decoded logical-lane sum plus b0 is zero.
- The sampled quadratic row equals the gamma-weighted sum of each scheduled
  witness triple `left*right-product`. Every decoded logical lane is zero.
- The late fingerprint recomputed from b0 and coefficient columns is F.

Code weights advance across every physical row without restarting at event
boundaries. Quadratic weights advance once per triple. The Groth16 companion
checks the coefficient columns' relationship to A; it does not replace the
witness quadratic or linear checks.

The coefficient-vector fingerprint has degree at most
`q * physical_rows` in s. Binding the coefficient columns and b0 before s is
essential: otherwise a prover could adapt the claimed columns to the single
fingerprint. Commitment binding, sampling/proximity error, the linear and
quadratic tests, Groth16 soundness, and the Fiat–Shamir composition must all
be included in a complete security analysis. The sample count and legacy
`security_level` metadata alone are not such an analysis.

## Companion circuit with multipoint evaluation

The companion has `q+3` public field inputs: r, s, F, and the q indices. The
matrix and encoder parameters are constants fixed by the Groth16 key.
Compute shared r powers and fixed sparse linear combinations for b, then fold
message rows as `v = sum_row s^(q*row) M[row]`. Let f be the degree-less-than-k
polynomial whose message-domain evaluations are v, and let
`x_i = omega_n^J[i]`.

The optimized evaluator constructs `P(X) = product_i (X-x_i)`. Private
polynomials Q and U satisfy:

```text
f(X) = P(X) Q(X) + U(X)
deg(Q) < k-q
deg(U) < q
F = b0 + sum_i s^(i+1) U(x_i)
```

The circuit constrains the identity at all k fixed message-domain points.
The enforced degree bounds make this an exact polynomial identity, without an
additional random evaluation challenge. Quotient/remainder hints provide
witness values only; the identity and final fingerprint are constrained.
Indices are range checked. The companion algebra itself permits repeated
indices, while the composed Ligetron verifier enforces its unique sampler.

Native preparation independently evaluates the relevant field expressions;
proving preserves a caller's claimed F, so a wrong claim fails rather than
being replaced with the computed result. The public tuple is always
reconstructed by the verifier from its transcript, not accepted from an
untrusted public-witness file.

## Poseidon1 transcript and commitments

The recursive path uses original Poseidon1 over BN254 Fr, width 5, rate 4,
capacity 1, exponent 5, 8 full rounds and 60 partial rounds. The constants are
those of SDK `poseidon_permx5_254bit_5`. Hash state starts at `[0,0,0,0,D]`,
absorbs rate-four field blocks, appends one field element 1, and performs a
final permutation. Byte hashes include the byte length and 31-byte
little-endian field chunks. Digest serialization is 32 canonical little-endian
bytes. It is not Poseidon2.

Column hashes absorb physical rows in chronological order. A Merkle parent
is one permutation of `[left,right,0,0,node_domain]`, returning lane zero.
The program hash and canonical relation identity also use Poseidon1. Companion
artifact-file SHA256 checksums remain integrity checks outside the protocol.

Use the distinct domains in `hybrid/poseidon1.hpp`, mirrored in Go:

```text
state0 = HashBytes(Relation, UTF8(relation_id))
state1 = Hash(Stage1, [state0, stage1_root])
r, alpha, gamma = Hash(R/Code/Quadratic, [state1])
state2 = Hash(Tests, [state1, n, code1..., n, linear..., n, quadratic...])
state3 = Hash(Coefficients, [state2, b0, physical_rows*q, C row-major...])
s = Hash(S, [state3])
```

Sampling uses `h_i = Hash(Sample,[state2,i])`, canonical integer remainder
`h_i mod (n-i)`, and sparse Fisher–Yates swap/remove steps. Sort the q resulting
indices. Native and recursive implementations use exactly the same schedule;
zero challenges are rejected. The circuit bounds quotient and remainder so
integer division cannot be satisfied by a different field-wrapped product.

## Recursive proof and final composition

The recursive Groth16 circuit fixes the intended relation manifest in its
verification key. Its private witness contains the Stage-1 root and sampled
witness columns, coefficient columns and affine term, the three aggregate
rows, bounded-degree polynomial coefficients, and Merkle siblings. It
constrains the complete Poseidon transcript, unique sampling, Stage-1 hashes
and paths, degree bounds, message-lane tests, sampled equalities, and F.
No native verification result, challenge or index is accepted as an
unconstrained hint.

Its public tuple is the same `(r,s,F,J)` as the companion. The final verifier
checks both Groth16 proofs and requires that the recursive relation's matrix,
companion-key digest, dimensions and encoder parameters match the selected
companion metadata. Both metadata/key pairs come from the verifier's trusted
configuration. The recursive circuit does not verify the companion pairing;
the final result is two linked Groth16 proofs, not one proof recursively
containing both systems. Their verification does not need A or the large native
Ligetron proof.

## Implementation and measurement boundaries

The fixed relation extraction, circuit compilation/setup and persistent
artifact loading are witness-independent. Native A indexing and GPU encoder
initialization happen before the online timer. All work beginning with Stage 1
is online, including its commitment, deriving r, evaluating `R(r)^T A`,
coefficient encoding, tests, sampling, opening/fingerprinting, self-checks,
companion witness construction, and Groth16 proving. Fixed A does not make b
an offline computation because r depends on the witness commitment.

The companion worker retains decoded A/R1CS/PK/VK across requests. The native
benchmark reports witness-dependent time excluding serialization/compression,
actual client/process wall time, separately timed setup/loading, and process
memory. Recursive measurements separately report circuit compile/setup,
artifact loading, native witness preparation, Groth16 proof generation and
verification. Memory checks include resident worker processes and identify
sampled combined RSS separately from per-process high-water marks. No claim
of GPU allocation accounting is implied by OS RSS.

The native prover executes only one WASM pass. Bounded GPU row caches preserve
exact witness padding; coefficient encoding skips hashing entirely. Three
fused test accumulations run on the half-size codeword subdomain and extend
back to full n before transcript hashing. Poseidon columns are hashed with
parallel CPU workers after GPU readback. SHA comparison mode remains separate.

The native aggregate masking hooks inherited from the baseline are still
unimplemented. Native aggregate rows can expose witness-dependent linear
combinations; random encoding padding alone does not establish zero knowledge.
Local Groth16 setup is experimental. Full security and deployment setup remain
separate work from functional integration and benchmarking.

## Source and validation map

| Area | Implementation |
| --- | --- |
| Extraction, Stage-1 execution | `hybrid/backend.hpp`, `src/hybrid_prover.cpp` |
| Fixed A load/evaluation | `hybrid/detail/coefficient_matrix.hpp` |
| Coefficient encoding and sampled cache access | `hybrid/detail/column_encoding.hpp` |
| Three fused derived tests | `hybrid/detail/fused_tests.hpp`, `shader/hybrid_tests.wgsl.in` |
| Transcript and native equations | `hybrid/columns.hpp` |
| Poseidon permutation, sampler and Merkle support | `hybrid/poseidon1.hpp`, `hybrid/poseidon_protocol.hpp` |
| Strict relation/proof framing | `hybrid/common.hpp`, `hybrid/serialization.hpp` |
| Native application and verification | `src/hybrid_app.hpp`, `src/hybrid_verifier.cpp` |
| Companion circuit/native evaluator | `tools/hybrid_groth16/column_circuit.go`, `column_native.go` |
| Resident companion worker | `tools/hybrid_groth16/column_worker.go` |
| Recursive verifier and native preparation | `tools/hybrid_groth16/recursive_circuit.go`, `recursive_native.go` |
| Final paired verifier | `tools/hybrid_groth16/paired_verifier.go` |

Header paths beginning `hybrid/` are relative to `include/ligetron/core/`;
other paths are relative to the repository root. Validation includes native
independent verification, altered coefficient/witness/F/b0/derived/root/index
rejection, cross-language Poseidon/transcript fixtures, actual native proof
import into the recursive witness, constrained quotient/remainder tests,
checked Groth16 proof decoding, and separate paired verification. Legacy v1
checks are retained. Larger-instance performance and memory measurements are
recorded in benchmark artifacts rather than inferred from circuit estimates.
