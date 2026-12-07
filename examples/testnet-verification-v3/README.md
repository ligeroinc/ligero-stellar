# Historical public verification fixture

This is a synthetic, verification-only **unmasked-v3** payment proof recorded on
2026-11-20. It lets SDK users exercise an existing Soroban Testnet verifier without
generating or installing new proving keys. It is not a newly generated SDK proof
and does not match the SDK's default masked-v4 setup.

The files contain only public verification keys, the proof, public inputs and
transport metadata. No private witness, signature secret, account secret or
Groth16 proving key is included. The statement represents a synthetic transfer,
not spendable on-chain notes. `expected-public.json` came from the independent
synthetic `normal-1` application fixture and was checked against the encoded
application fields. The saved proof's original shared fields were retained.
`profile.json` records provenance.

The recorded Testnet verifier is
`CCZTS7M33GZURWTDUSGZ4IFYDXIS4QFQ5SFELXTAMNL5P4IEODXA4DJC`, with key-package SHA-256
`9e15445ae428297f15c73d1cf6a7ed92af2f90f26fccc124c47af693fbb22bb4`.

With Stellar CLI 30.0.1 on your PATH and an existing funded Testnet public account:

```sh
python3 tools/soroban_verify.py \
  --source YOUR_TESTNET_PUBLIC_ACCOUNT \
  --contract CCZTS7M33GZURWTDUSGZ4IFYDXIS4QFQ5SFELXTAMNL5P4IEODXA4DJC \
  --key-sha256 9e15445ae428297f15c73d1cf6a7ed92af2f90f26fccc124c47af693fbb22bb4 \
  --exports examples/testnet-verification-v3 \
  --expected-public-inputs examples/testnet-verification-v3/expected-public.json \
  --negative-check --out artifacts/historical-testnet-simulation
```

On 2026-12-07, the official Testnet RPC (protocol 30) returned the expected deployed
key hash, accepted this proof and explicitly rejected a changed application
field. No transaction was signed or submitted. The estimated minimum resource
fee was 3,005,405 stroops (0.3005405 XLM), including resources for archived contract
data restoration; this is not an actual paid fee or a stable benchmark.
`validation.json` records that check.

See [Soroban instructions](../../docs/SOROBAN.md) for fresh-proof exports,
independent statement validation and optional explicit transaction submission.
