# Stellar verification export

`stellar-export` converts an existing, verified Ed25519 payment proof pair to
uncompressed BN254 points for the Soroban verifier. It does no setup or proving,
and loads no proving key. It checks the trusted artifact metadata/key bindings
and verifies both proofs with gnark before writing each vector.

From the repository root, after the SDK payment setup and proving workflow:

```sh
build/hybrid_groth16 stellar-export \
  --companion-artifacts build/payment/companion \
  --recursive-artifacts build/payment/recursive \
  --companion-proof build/payment-proof/companion.proof \
  --recursive-proof build/payment-proof/recursive.proof \
  --tuple build/payment-proof/public-tuple.json \
  --out build/payment-soroban
```

For the SDK-managed directory layout, prefer `tools/sdk/main.py export`, which
also compares the caller's independently selected application public inputs.
The lower-level command above expects those checks to be made by its caller.
Paths identify the actual proof files and tuple produced by the proving step.

The output directory must not exist. Direct input produces `run-1` in the export directory. The legacy `--bench DIR
--runs N` input format also accepts `DIR/run-N/{companion.proof,recursive.proof,
public-tuple.json}`. The fixed payment profile has
`k=4096`, 72 sampled columns, codeword size 16384, and 18 application fields.
Exporting another circuit requires reviewing the contract profile and key
selection; matching dimensions alone do not identify the payment relation.

To deploy the verifier before generating a payment bound to the new pool
address, use `--keys-only` instead of the proof/tuple inputs. This checks the trusted
artifact/key bindings and exports the same key package with no proof cases;
it does not claim that any proof was verified.

Every binary output has a corresponding lowercase `.hex` file. `manifest.json`
records the selected relation ID, original VK digests, matrix digest, exported
key digest, point encoding, and per-vector proof/input digests. These records
describe the selected local artifacts; the deploying application must trust
that selection and pin the resulting contract/key package.

## Wire format

All integers and field elements are big-endian. G1 is `x || y` (64 bytes).
G2 is `x.A1 || x.A0 || y.A1 || y.A0` (128 bytes), where every coordinate is
32 bytes. Gamma and delta are exported without negation. Infinity uses zero
coordinates.

`keys.bin` is the concatenation of:

1. ASCII `LGSVK001`.
2. Companion K count (u32, 76); alpha G1; beta, gamma, delta G2; K points G1.
3. Recursive K count (u32, 95); alpha G1; beta, gamma, delta G2; K points G1.
4. Committed public index count (u32), then that many u32 indexes using gnark's
   1-based public-input convention. This profile commits indexes 76 through 93.
5. The recursive Pedersen G and GSigmaNeg G2 points.

The current key package is 12,188 bytes. It includes the full pairing inputs,
not gnark's cached target-group pairing value.

`proof.bin` is 640 bytes: companion `(A G1, B G2, C G1)`, recursive
`(A G1, B G2, C G1)`, then the recursive commitment G1 and commitment PoK G1.

`inputs.bin` is 2,976 bytes, containing 93 canonical Fr scalars:
`r,s,F,J[0..71],X[0..17]`. Both proofs use the same first 75 scalars. The
application fields X have this order:

```text
operation,
whitelist_x, whitelist_y, blacklist_x, blacklist_y,
n_inputs, depth, root, nullifier_0, nullifier_1,
withdraw, n_outputs, commitment_0, commitment_1, commitment_2,
sig_scheme, chain_id, pool_id
```

The verifier must receive the caller's expected application fields. Accepting
fields merely because they accompanied a proof does not establish that they
match the intended payment. The stateless verifier proves this statement; it
does not check a live pool root, consume nullifiers, transfer assets, or bind
the existing synthetic pool ID to its deployment address.

## Commitment extension and test vectors

The recursive proof uses gnark's commitment extension. The scalar added to
the recursive public vector is SHA-256 `expand_message_xmd` with domain
`bsb22-commitment`, 48 output bytes reduced modulo BN254 Fr. Its message is
the uncompressed commitment followed by the selected public scalars. The
recursive K sum includes the commitment point as well as K0 and the public
MSM. The contract must also check the commitment PoK pairing product.

Each exported case includes `commitment-scalar`, `commitment-preimage`,
`ksum-companion`, and `ksum-recursive` goldens for cross-language checks.
Portable tests cover point encoding, fixed shapes, and an independent XMD
implementation. The bundled public fixtures decode exported bytes and check
both Groth16 pairing products and the commitment PoK, including rejection of
modified inputs and commitments:

```sh
go -C tools/hybrid_groth16 test -mod=readonly -run '^TestStellar' -v .
```

These tests do not invoke the Groth16 verifier on the exported encoding: they
reconstruct the K sums and evaluate the pairing products directly.
