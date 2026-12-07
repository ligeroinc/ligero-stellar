# Ed25519 payment example

This directory contains the fixed payment relation, its private witness generator,
and independent circuit checks used by `tools/sdk/main.py`. It includes no
relayer, note database, indexer, or contract.

The example has two input notes, three output notes (including change), depth-7
membership paths, eight Baby Jubjub eligibility signatures, and one Ed25519
owner signature. Amounts have 64-bit bounds. Its 18 public field elements bind the
operation, eligibility keys, note tree root, nullifiers, withdrawal value, output
commitments, signature scheme, network identifier, and pool identifier.

Run from the repository root after building the SDK:

```sh
python3 tools/sdk/main.py prepare --profile ed25519-payment --out artifacts/payment
python3 tools/sdk/main.py prove --setup artifacts/payment \
  --input artifacts/payment/examples/input.json --out artifacts/payment-proof
python3 tools/sdk/main.py verify --setup artifacts/payment \
  --proof-dir artifacts/payment-proof --public artifacts/payment/examples/public.json
python3 tools/sdk/main.py export --setup artifacts/payment \
  --proof-dir artifacts/payment-proof --public artifacts/payment/examples/public.json \
  --out artifacts/payment-soroban
```

`prepare` explicitly creates new development Groth16 keys and refuses an existing
directory. Further proofs use those same keys with different witnesses. The
fixture uses deterministic synthetic notes and keys; it does not represent a
funded payment or deployed pool. Integrators must supply their own valid input
and independently check the 18 application public values.

Sources required by the fixture oracle and hash gadgets are vendored under
`third_party/payment/`, with exact commits, paths, hashes and licenses in
`third_party/payment/SOURCES.json`. No sibling checkout or JavaScript packages
are needed; the fixture oracle uses Node.js built-ins.

The SDK defaults to the v4 `coset3-v1` masked protocol. The explicit
`--masking legacy-unmasked` option exists for compatibility testing and is not
zero knowledge. Existing verifier contracts require the exact verification keys
and profile with which they were initialized; fresh setup keys cannot replace
those keys automatically.

Independent tests:

```sh
python3 -m unittest discover -s tools/payment -p 'test_*.py'
```

Tests requiring large precomputed signature fixtures are skipped unless the
documented environment variables in each test are supplied. `check_ed25519.py`
and `check_ed25519_splice.py` audit serialized constraints and reject modified
witnesses independently of the proving system.
