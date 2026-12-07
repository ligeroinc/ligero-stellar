# Public interoperability vectors

These fixed public bytes were exported from three native-verified Ed25519
payment proof pairs by `stellar-export` on 2026-11-19. They contain verification
keys, proofs and public inputs only; no proving keys or private witnesses.
They are interoperability fixtures, not application transactions to submit.

Provenance: `ligeroinc/ligetron`, commit
`15692d84588b4e1dd035e65da1fd403715b5d4b1`,
`contracts/stellar/payment-verifier/test-vectors/`. The original `manifest.json`
records each file's size and SHA-256. No contract source or compiled contract is
included. The tests reconstruct the two Groth16 pairing products and commitment
proof-of-knowledge directly from these wire bytes.
