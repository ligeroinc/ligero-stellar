# Experimental proof SDK

This is a research implementation for development and Stellar testnet evaluation.
It has not completed an independent cryptographic security audit. Do not use the
example keys, deterministic fixture wallets, or local trusted setup for real funds.

The source snapshot includes the v3 sampled-column protocol and the v4 masked
`coset3-v1` protocol. They have different relations and verification keys. Legacy
v3 payment measurements did not establish witness hiding: its masking hooks were
no-ops. A claim that a v3 proof verifies is not a claim that it hides the witness.
Use the explicit masked profile for new SDK examples; never reinterpret an old
relation or silently replace keys to make a mismatch pass.

The experimental 72-opening parameter is retained for compatibility. It is not
a claim of 128-bit security for the complete protocol. Protocol soundness,
Fiat-Shamir transcript composition, masking, GKR composition, and trusted setup
all require review before production use.

The final result consists of a coefficient-fingerprint Groth16 proof and a
Groth16 proof of the Ligetron verifier, with GKR verified inside that circuit.
Acceptance requires both proofs, the same shared challenges/fingerprint/sample
positions, the expected application inputs, and trusted verification keys. A
standalone proof that verifies under a key supplied by its producer does not
authenticate an application statement.

The Soroban client is a verifier invocation tool, not a payment submission
service. Stateless verification does not consume nullifiers, transfer tokens,
enforce eligibility policy, or prevent replay. The example payment witnesses are
synthetic and do not represent funded notes in a real privacy pool.

Local Groth16 setup is an experimental single-party setup. Reuse generated keys
for a fixed circuit; a circuit change needs new keys and a matching external
verifier. A production deployment needs an appropriate trusted-setup process.

Do not publish witnesses, signing seeds, real recipient note openings, or Stellar
CLI identity files. Generated artifacts belong under ignored build directories;
keep credentials outside the repository. Proving keys and verification keys are
public cryptographic parameters, but application witnesses are private data.
