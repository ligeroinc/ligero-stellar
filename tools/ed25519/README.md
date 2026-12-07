# Ed25519 signature component for reusable payment recursion

This component compiles actual Ed25519 verification into a commitment-free BN254
R1CS and lowers every equation into a fixed Ligetron `LCIR0002` program. It uses
SHA-512, not Baby Jubjub or Poseidon signatures. Its message is exactly 32 bytes;
the Stellar payment adapter separately constrains the signed-message SHA-256
prehash and binds those bytes into this component.

The fixed public interface is ten unsigned decimal integers, each below 2^128:

```text
Ax0, Ax1, Ay0, Ay1, R0, R1, S0, S1, M0, M1
```

Each pair represents a little-endian radix-2^128 integer. Ax/Ay are canonical
Ed25519 owner coordinates. R is the integer represented by the 32 compressed R
bytes in little-endian order; S is the usual little-endian signature scalar.
M is the raw 32-byte message interpreted little-endian. These component inputs
become private, constrained links when composed into the payment circuit; they
are not additional public payment inputs.

## Verification relation

The circuit establishes:

- Canonical Ed25519 coordinates over p=2^255-19, curve equation
  `-x²+y²=1+d*x²*y²`, and nonidentity owner A.
- Prime-subgroup owner membership, proved by a canonical on-curve preimage Q
  satisfying `[8]Q=A`. The complete curve group has order 8L, so this image is
  precisely the order-L subgroup. The numerical Q hint is not trusted.
- Canonical compressed R with its y-coordinate and x parity constrained, and
  `0 <= S < L`, including the upper bits of its original 32-byte encoding.
- `h = LE(SHA512(Enc(R) || Enc(A) || message32)) mod L`.
- The uncofactored equation `[S]B = R + [h]A`. A and B are prime subgroup points,
  so this equation also establishes prime-subgroup membership of R.

The point operations use complete Edwards affine formulas. Their denominators
are nonzero for on-curve points over this field; canonical input checks and the
complete formulas propagate validity through each intermediate. Identity R is
permitted if the equation holds; identity A is rejected. S=0 is not artificially
excluded. This is a strict subgroup acceptance policy and can reject unusual
mixed-torsion signatures accepted by more permissive Ed25519 verifiers. Ordinary
Stellar wallet-generated Ed25519 signatures satisfy this policy.

The signature equation and encoding follow
[RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.7).
This component checks a payment signed message; it does not verify a Stellar
transaction envelope or establish authorization/replay policy by itself.

## Constraint soundness and reuse

`field.go` uses five 51-bit limbs and exact bounded integer carry equations for
all non-native arithmetic. It does not use gnark's commitment-dependent emulated
multiplication checks. Field operation hints produce residues, quotients and
carries; every output is constrained. Adjacent limb equations are grouped by
telescoping their internal carries. Only the carry between groups needs a range
check: the resulting integer residuals are below 2^213, well below BN254 Fr.
All original limb equations remain; boundary carry bounds and canonical residues
exclude native-field aliases. A direct product-equality check reuses an already
canonical expected residue instead of allocating and range-checking an identical
second residue.

`sha512.go` expands all 80 SHA-512 rounds using Boolean equations and constrained
64-bit additions. The round's temporary sums remain exact native-field integers
until the new state words are reduced; the largest sum is below 2^67. This avoids
decomposing temporary words that are immediately added again. The fixed 96-byte
challenge preimage fits one SHA-512 block.
No hash result is accepted as an unconstrained hint. `native.go` similarly
constrains the 512-bit challenge reduction with bounded integer equations;
two-limb groups have residuals below 2^200.

Fixed-base scalar multiplication uses eight-bit positional tables. Boolean
selector products are shared across the ten coordinate limbs, then each selected
coordinate is materialized with an equality constraint to keep the sparse matrix
small. Every scalar bit, including bit 252, participates. These are circuit
optimizations; signature encoding, subgroup policy and the ten-value interface
are unchanged.

The lowerer preserves source equations, folds only the constant-one wire into
affine constants, and rejects commitment-bearing or unsupported systems. The
numerical lowering plan is bound to the serialized source R1CS and program by
hashes and independent re-lowering during preload. New messages, keys and
signatures reuse the same program and matrix. Circuit/protocol changes require
new companion and recursive Groth16 setup artifacts.

## Commands

Use the Go version and pinned modules in `go.mod`. From the repository root:

```sh
go -C tools/ed25519 test ./...
go -C tools/ed25519 build -o "$PWD/build/ed25519/ed25519" .
build/ed25519/ed25519 prepare --out /absolute/new/component-setup
build/ed25519/ed25519 generate --setup /absolute/component-setup \
  --input /absolute/input.json --witness /absolute/new/witness.lwit \
  --public /absolute/new/public.json
build/ed25519/ed25519 serve --setup /absolute/component-setup
```

Use the pinned Go toolchain described in [installation](../../docs/INSTALL.md).
No repository-local historical toolchain is required.

`serve` preloads the R1CS and lowering plan once and accepts newline-delimited
JSON requests of the form:

```json
{"command":"generate","input":{"Ax0":"...","Ax1":"...","Ay0":"...","Ay1":"...","R0":"...","R1":"...","S0":"...","S1":"...","M0":"...","M1":"..."},"witness":"/absolute/new/witness.lwit","public":"/absolute/new/public.json"}
```

It reports numerical witness-generation and file-writing times separately.
Existing output files are never overwritten. `fixture --out /absolute/new/dir`
creates a setup and synthetic signatures with fresh keys for component testing;
use `tools/payment` for actual payment composition and reusable Groth16 proofs.

The optimized source circuit has **1,590,961 R1CS constraints**, down from
2,464,269, with the same ten public inputs and no commitment extension. Its
lowered signature component has 1,543,309 quadratic and 1,536,770 affine
equations. The SDK setup reports the composed payment constraints and matrix dimensions. Source R1CS counts are
not interchangeable with Ligetron multiplication constraints or recursive
Groth16 constraints.

The regression suite includes independent Go Ed25519/SHA-512 vectors, zero and
high-bit scalar windows, every coordinate-copy hint output, coordinated
native-field aliases in reduction hints, and strict encoding/subgroup cases.
Set `LIGETRON_ED25519_WINDOW_PROFILE=1` to repeat the optional window-size cost
comparison. Existing setup artifacts still describe their original circuit;
prepare fresh artifacts to use the optimized circuit, then reuse those keys
across payments of the same shape.
