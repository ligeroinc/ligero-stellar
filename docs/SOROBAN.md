# Verify on Stellar Testnet

The SDK exports a canonical BN254 Groth16 proof pair and calls an **existing**
Soroban verifier. It includes no contract source, contract Wasm, deployment tool,
relayer or indexer. Verification is stateless: a successful call does not transfer
tokens, consume nullifiers, or authorize a pool state transition.

The verifier must expose this ABI:

```text
key_hash() -> BytesN<32>                  # SHA-256 of its installed keys.bin
verify(proof: Bytes, inputs: Bytes) -> bool
```

The proof is 640 bytes. Payment public inputs are 2,976 bytes: 75 shared fields
(`r`, `s`, fingerprint, 72 column indices), followed by 18 application fields.
The verifier checks both Groth16 proofs, their shared inputs and the recursive
proof's gnark commitment. See [STELLAR_EXPORT.md](../tools/hybrid_groth16/STELLAR_EXPORT.md)
for the exact point, key and input encodings.

## Matching your proving keys to a contract

Fresh SDK setup generates new keys for the default masked-v4 relation. Reusing
those keys for further proofs does not require setup again. However, they **do
not** match a previously deployed contract, even if its application circuit has
the same shape. An external verifier operator must install that setup's exported
`keys.bin` into a compatible verifier and provide its contract address and key
digest. Contract implementation and deployment are outside this SDK's scope.

Obtain the contract address and expected SHA-256 digest through a trusted channel.
Do not accept those values merely because an untrusted proof bundle supplied
them. The client compares the supplied digest with both local `keys.bin` and the
contract's `key_hash()` before attempting proof verification.

The historical fixture in
[`examples/testnet-verification-v3`](../examples/testnet-verification-v3/README.md)
has different, unmasked-v3 keys. It can demonstrate public Testnet verification
without preparing a new verifier. It is not evidence of fresh masked-v4 proof
generation and must not be used for confidential application witnesses.

## Prerequisites

Use Python 3.10 or later and Stellar CLI **30.0.1**, the version exercised by this
client. Install the CLI using the [official Stellar CLI instructions](https://developers.stellar.org/docs/tools/cli/stellar-cli).
The RPC must expose protocol 30 or later and the exact Testnet network passphrase
`Test SDF Network ; September 2015`. Mainnet is deliberately unsupported here.

Configure a funded Testnet identity in your Stellar CLI before submitting a
transaction. Pass its alias with `--source`; never put a secret key or seed in
this SDK, its arguments or Git. For simulation, an existing funded public account
address is sufficient and no signing key is needed. `--config DIRECTORY` selects
an existing CLI configuration directory; `--cli PATH` selects the CLI executable.

## Export a newly generated proof

After completing the setup and proof-generation steps in the main README:

```sh
python3 tools/sdk/main.py export \
  --setup build/payment \
  --proof-dir build/payment-proof \
  --public build/payment/examples/public.json \
  --out build/payment-soroban
```

Export verifies the proof pair locally and writes `manifest.json`, `keys.bin`,
`run-1/proof.bin`, `run-1/inputs.bin` and their supporting metadata. A compatible
external contract must have the **same exported keys** installed.

Keep the application's expected public statement separately from received proof
data. `--expected-public-inputs` accepts either an array of canonical decimal
strings or an object containing only `public_inputs` with that array. Use the
inputs your application intended to prove, rather than copying a received
bundle's claimed inputs. The included synthetic fixture has an independently
recorded public statement for this purpose.

## Simulate first

Set these values to your externally deployed verifier's authenticated profile:

```sh
VERIFIER_CONTRACT='C...'
VERIFIER_KEY_SHA256='...'
TESTNET_IDENTITY='your-testnet-identity'

python3 tools/soroban_verify.py \
  --source "$TESTNET_IDENTITY" \
  --contract "$VERIFIER_CONTRACT" \
  --key-sha256 "$VERIFIER_KEY_SHA256" \
  --exports build/payment-soroban \
  --expected-public-inputs build/payment/examples/public.json \
  --negative-check \
  --out build/payment-simulation
```

The default RPC is `https://soroban-testnet.stellar.org`. Supply `--rpc-url` only
for another trusted HTTPS Testnet RPC. The client checks the network through
[`getNetwork`](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getNetwork).

This command does not sign or submit a transaction. It checks local file hashes,
key shape, canonical fields, the independently expected application statement and
the deployed key hash, then simulates `verify`. With `--negative-check`, it also
changes an application field and requires the contract to return `false`; an RPC
error is not treated as proof rejection.

`results.json` records `mode: simulation` and `submitted: false`. The minimum
resource fee is an estimate, not a paid transaction cost. Decoded resource limits
are saved in `proof-resources.json`. Archived contract data may add restoration
resources, so a new simulation can differ from an earlier result.

## Submit and record the actual cost

Repeat the command with `--submit` and a **new** output directory:

```sh
python3 tools/soroban_verify.py \
  --source "$TESTNET_IDENTITY" \
  --contract "$VERIFIER_CONTRACT" \
  --key-sha256 "$VERIFIER_KEY_SHA256" \
  --exports build/payment-soroban \
  --expected-public-inputs build/payment/examples/public.json \
  --negative-check --submit \
  --out build/payment-confirmed
```

Only the valid proof is submitted. This explicitly authorizes the CLI to sign
with the configured identity and pay a Testnet transaction fee. The client saves
the transaction hash and checks the confirmed receipt, exact contract invocation,
proof/input bytes and boolean return value. Confirmed results include ledger,
actual fee in stroops, resource fee components, declared resources and any
available core metrics. One XLM is 10,000,000 stroops.

The client does not automatically resend a transaction. If submission times out
or receipt parsing fails, inspect `submission-intent.json`, `submitted.json` and
the CLI logs, then reconcile the hash with
[`getTransaction`](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getTransaction)
before retrying. A confirmed result is distinguished from simulation in
`results.json`; an old simulation result does not establish submission success.

Testnet resets, contract archival, or unavailable RPC endpoints may prevent a
historical profile from remaining usable. The tool does not deploy or substitute
a verifier to work around a key mismatch.

## Offline client checks

```sh
python3 -m unittest discover -s tools -p test_soroban_verify.py -v
```

These tests exercise statement/key mismatches, altered exports, canonical field
encodings, network checks, simulation-only behavior and receipt binding without
contacting Testnet.
