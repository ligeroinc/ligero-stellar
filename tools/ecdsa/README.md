# Reusable secp256k1 arithmetic input for Ligetron

This directory adapts the fused affine, GLV and fixed-point convolution circuit
from `ligero-prover/benchmarks/ecdsa`. `sources.json` records the original local
file hashes and pinned OpenVM/Plonky2 references. `evaluate.py` and `lowering.py`
retain the original arithmetic implementation. `reusable.py` provides the new
topology-only program format and preloaded numerical witness generator.

The statement is one prehashed secp256k1 signature. Its changing public values
are `digest,r,s,Qx,Qy`, encoded externally as fifteen BN254 field elements:
three little-endian radix-2^86 limbs per value, in that order. Each JSON input
value is a 64-digit lowercase hexadecimal string. The digest is 256 bits;
signature scalars are in `[1,n-1]`; key coordinates are canonical and on-curve.
Both high and low S signatures are accepted. Message hashing and any application
authorization/low-S policy must be added by the caller's relation.

## Fixed program and witness format

`LCIR0002` contains:

1. Eight magic bytes, followed by four little-endian u32 values: field ID 4,
   wire count, operation count, public-wire count.
2. Public wire IDs as u32 values. **No public input values occur here.**
3. The existing affine/quadratic operations: tag 1, term count, canonical
   constant and `(wire ID, coefficient)` records; or tag 2 and the three wire
   IDs for `a*b=c`. BN254 scalars use 32 canonical little-endian bytes.

`LWIT0001` remains eight magic bytes, u32 field ID and wire count, then the
canonical value of every wire. Public JSON is `{"public_inputs":["...",...]}`
with canonical unsigned decimal field values. The C++ adapter and proof verifier
must bind this separate public statement; the Python generator is untrusted.

## Preprocessing and fresh witnesses

Prepare the fixed program and allocation plan once:

```sh
python3 tools/ecdsa/emit.py prepare --input input.json --out setup
```

This emits `program.lcir`, `witness.plan`, metadata and a reference witness. The
metadata records program/plan/source hashes, the public wire schedule and exact
constraint counts. The allocation plan records only fixed wire allocation and
alias decisions. It contains no private witness values and never reaches a
verifier.

Generate a new witness using that program:

```sh
python3 tools/ecdsa/emit.py generate --setup setup --input another-input.json \
  --witness fresh.lwit --public fresh-public.json --report generation.json
```

For repeated measurements, keep plan validation outside the timer:

```sh
python3 tools/ecdsa/emit.py serve --setup setup
```

The process prints one readiness JSON object including `preload_seconds`. Each
following line is `{"command":"generate","input":{...},"witness":"...",
"public":"..."}`. A result contains numerical witness generation/encoding time,
file-write time, and their combined online duration. `{"command":"shutdown"}`
ends the process.

The numerical generator evaluates the same field arithmetic, modular quotient
and carry hints, GLV hints, point branches and range bits as the compiler. Fixed
symbolic coefficient maps, constraint serialization and plan/circuit validation
are excluded from generation. It checks wire counts and allocation-plan
consumption, but **only verification against the fixed circuit establishes
soundness**. Malformed or incorrect hints cannot bypass those constraints.

## Tests and fixtures

```sh
python3 tools/ecdsa/fixtures.py --out build/ecdsa-hybrid-20261107/fixtures
python3 -m unittest discover -s tools/ecdsa -p 'test_*.py' -v
```

Fixtures include three distinct keys/messages/signatures, a zero digest, and a
constructed valid signature with `R.x >= n`. OpenSSL independently verifies all
five. Each is also fully re-emitted: all program bytes and allocation plans must
match exactly, while the optimized and full-emitter witness bytes must match.

`check_serialized.py` independently parses circuit/witness bytes and checks
every equation with external public inputs. Tests cover all finite/equal/inverse/
infinity addition combinations, doubling, signed GLV decomposition, canonical
ranges, public rebinding, quotient/carry/convolution tampering, malformed encodings,
invalid ECDSA statements and altered internal witnesses. These checks complement
the Ligetron and Groth16 end-to-end tests; they are not cryptographic proofs.
# Batched numerical witness generation

The default generator batches Boolean range decompositions while emitting the
same canonical witness bytes, wire order and constraints. Use
`--implementation reference` with `emit.py generate` or `emit.py serve` to select
the retained original numerical implementation. Both use the same circuit and
Groth16 keys.

Existing v1 setups deliberately fail closed until their generator attestation
is migrated explicitly:

```sh
python3 tools/ecdsa/emit.py migrate-generator-v2 --setup SETUP_DIR --check-only
python3 tools/ecdsa/emit.py migrate-generator-v2 --setup SETUP_DIR
```

Migration accepts only the reviewed v1 source, LCIR and allocation-plan
identities pinned in the code and the reviewed v2 target source hashes in
`reviewed_generator_v2.json`. It checks the original and batched generators
against the complete saved reference witness/public files and stage counts,
then backs up `metadata.json` as `metadata.v1-backup.json` and atomically updates
only the metadata schema/source attestation. It does not regenerate or modify
the circuit, witness plan, A matrix, proving key or verification key. New
`prepare` output already uses the v2 schema.

The target digest manifest is a reviewed release artifact, not a runtime
auto-update mechanism. Do not regenerate it merely to silence a mismatch:
changes to the attested implementation require review and differential
validation. Unknown legacy revisions are intentionally unsupported.

Regression tests:

```sh
python3 tools/ecdsa/test_batched.py -v
python3 tools/ecdsa/test_reusable.py -v
```

