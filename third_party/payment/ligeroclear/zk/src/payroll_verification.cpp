/*
 * Copyright (C) 2023-2026 Ligero, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* LigeroClear (v2) Payroll Verification Circuit
------------------------------------------------------------------------------------------
 * Operation modes:
 *   0 = FUND      (employer disburses / third-party receive — ZK-identical, one path)
 *   1 = SEND  (spend own notes; funds exit to the owned or external wallet)
 *   2 = VAULT     (spend own notes into a vault; change settled post-tx)
 *   3 = TRANSFER  (spend own notes -> output notes for receivers + change to self)
 *
 * THE MAIN IDENTITY IS THE WALLET PUBLIC KEY W (no private key is a circuit input):
 *   W = the user's connected-wallet public key (secp256k1 on EVM/TRON, ed25519 on Stellar/Solana).
 *       The note commitment binds W.
 *       W is hashed as opaque coordinate limbs;
 *
 * Note commitment (two secret nonces per note):
 *   npk        = Poseidon1( Wx_hi,Wx_lo,Wy_hi,Wy_lo,  nonce1, nonce2 )
 *   commitment = Poseidon1( npk, token, value )
 *   note hash  = Poseidon1( commitment )               // single hash (was double pre-height)
 *   tree leaf  = Poseidon1( note hash, blockHeight )   // blockHeight replaces the old zero-padding
 *
 * Nullifier (no signature — just the second nonce + the leaf position):
 *   nullifier  = Poseidon1( nonce2, leafIndex )
 *
 * Eligibility (whitelist Baby-Jubjub EdDSA over H(W) + blacklist sorted-list non-membership, adjacency
 *   signed as Poseidon1(blLeft, blRight, blTimestamp)):
 *     - SPEND (op1/2/3): the OWNER (spender W) is verified — uniform across send, vault AND transfer.
 *       Transfer additionally verifies each RECEIVER.
 *     - FUND (op0): only RECEIVERS are verified; the funder is not checked in-circuit (funder sig is
 *       on-chain).
 *
 * AUTHORIZATION (native wallet signature, moved in-circuit from the contracts):
 *   Every SPEND op (op1/2/3) verifies the owner's connected-wallet signature over a Poseidon
 *   `authDigest` — secp256k1 on EVM/TRON, ed25519 on Stellar/Solana — replacing the on-chain
 *   authorizer check. The relayer's own signature stays on-chain; the proof (this circuit) is
 *   verified off-chain by the VK-pinned relayer, which is therefore the enforcement point for user
 *   authorization. FUND (op0) has no in-circuit wallet signature (the funder sig is verified on-chain).
 *
 * SEND receiver-address binding (op 1 only): the send/send payout destination is the receiver ADDRESS.
 *   In the case when we wihtdraw to the EXTERNAL wallet ("Send" operation on site),
 *   receiver wallet is not the same as the owner's public adress,
 *   and therefore can not be corelated to it's public key.
 *   It is passed BOTH as a public arg and as a private witness (the same
 *   canonical 32-byte address), and the circuit asserts the two are identical.
 *   This lets the relayer  verify that the receiver address it decrypted off-chain
 *   equals the address the client committed to as a witness —
 *   the public copy is what the relayer reads and cross-checks. The address is hashed
 *   as two opaque 128-bit limbs; the circuit never does curve/address arithmetic over it.
 *
------------------------------------------------------------------------------------------
 * Argument layout: Common (public then private) -> Mode-specific (public then private).
 *
 *  == Common public [1-5] ==
 *   [1] <int> operationType  (0=fund, 1=send, 2=vault, 3=transfer)
 *   [2..5] <hex> whitelistVkX/Y, blacklistVkX/Y  (Baby-Jubjub service pubkeys)
 *  == Common private [6] ==
 *   [6] <hex> token
 *
 *  == FUND (op 0) ==
 *   public:  [7] nOutputs, [8] fundAmount, [9] outputCommitments[]
 *   private: [10] receiverWx[], [11] receiverWy[],
 *            [12] valueOutputs[], [13] random1Outputs[], [14] random2Outputs[],
 *            [15] receiverWlSigs[], [16] receiverBlSigs[],
 *            [17] receiverBlLeft[], [18] receiverBlRight[], [19] receiverBlTimestamp[]
 *
 *  == SPEND: SEND (op 1) | VAULT (op 2) | TRANSFER (op 3) — one unified layout ==
 *   The change note (if any) is just the LAST entry of the output arrays. send/vault mint no receiver notes, so their only output is the
 *   change note (nOutputs==1, or 0 on an exact-amount spend); transfer carries withdrawAmount==0. An
 *   exact spend (no change) simply has one fewer output.
 *   public:  [7] nInputs, [8] merkleTreeDepth, [9] merkleRoot, [10] nullifiers[], [11] withdrawAmount,
 *            [12] nOutputs, [13] outputCommitments[]   (includes the change note as the last element)
 *   private: [14] ownerWx (W), [15] ownerWy (W), [16] valueInputs[], [17] random1Inputs[],
 *            [18] random2Inputs[], [19] pathElements[], [20] leavesIndices[], [21] insertionHeights[],
 *            [22] ownerWlSig, [23] ownerBlSig, [24] ownerBlLeft, [25] ownerBlRight, [26] ownerBlTimestamp,
 *            [27] receiverWx[], [28] receiverWy[], [29] valueOutputs[], [30] random1Outputs[],
 *            [31] random2Outputs[], [32] receiverWlSigs[], [33] receiverBlSigs[], [34] receiverBlLeft[],
 *            [35] receiverBlRight[], [36] receiverBlTimestamp[]   (the change note is the last output slot)
 *   owner authorization (op 1/2/3; ownerW [14,15] is reused as the wallet pubkey):
 *   public:  [37] sigScheme (0=EVM/1=TRON secp256k1, 2=Stellar/3=Solana ed25519), [38] chainId,
 *            [39] poolId
 *   private: [40] ownerSigR, [41] ownerSigS  (ed25519: Enc(R)||S little-endian)
 *   Destination binding tail (op-specific):
 *   SEND (op 1): public [42] receiverAddrPublic (32-byte payout address; folded into authDigest),
 *                    private [43] receiverAddrPrivate (same address; asserted equal to [42])
 *   VAULT    (op 2): public [42] vaultAddr           (32-byte ERC4626 vault address; folded into authDigest)
 *   TRANSFER (op 3): no tail — the destination is the public output commitments at [13].
 *
 * authDigest (Poseidon1 left-fold, signed by the owner wallet; the circuit reproduces the wallet's
 *   EIP-191/TIP-191/SEP-53 wrap and verifies the signature against W). Owner auth only —
 *   FUND has no in-circuit authDigest (funder sig is on-chain):
 *     send     = P1(chainId, poolId, token, withdrawAmount, receiverAddr, outputCommitments…, nullifiers…)  (op 1)
 *     vault    = P1(chainId, poolId, token, withdrawAmount, vaultAddr,                        nullifiers…)  (op 2)
 *     transfer = P1(chainId, poolId, token,              0,               outputCommitments…, nullifiers…)  (op 3)
------------------------------------------------------------------------------------------
*/

#include <ligetron/api.h>
#include <ligetron/poseidon.h>
#include <ligetron/eddsa.h>
#include <ligetron/bn254fr.h>
#include <ligetron/bn254fr_bigint.hpp>
#include <ligetron/keccak256.h>
#include <ligetron/sha2.h>
#include <ligetron/ecc/curves/secp256k1.hpp>
#include <ligetron/ecc/curves/ed25519.hpp>
#include <ligetron/ecc/ecdsa.hpp>
#include <ligetron/ecc/eddsa.hpp>
#include <array>
#include <vector>
#include <span>

using namespace ligetron;

using poseidon1_t3 = poseidon_context<poseidon_permx5_254bit_3>;

// ============================================================================
// WALLET PUBKEY W — stored as the four 128-bit coordinate limbs (Wx_hi, Wx_lo,
// Wy_hi, Wy_lo). The circuit only HASHES W (npk + eligibility H(W)); it never
// does curve arithmetic, so W's curve (secp256k1 / ed25519) is irrelevant here.
// ============================================================================
struct PubLimbs { bn254fr_class l[4]; };

// ============================================================================
// WALLET ADDRESS — two 128-bit limbs (addr_hi, addr_lo) of a canonical 32-byte
// address. Only used by the send receiver-address binding (op 1); the note
// identity is W, not the address.
// ============================================================================
struct AddrLimbs { bn254fr_class l[2]; };

// ============================================================================
// GLOBAL INPUTS
// ============================================================================

// Common public
size_t          operationType;
jubjub_point    whitelistVk;
jubjub_point    blacklistVk;

// Common private
bn254fr_class   token;

// Spend side (send / vault / transfer). `ownerPub` is the spender's wallet pubkey W (the sender
// for transfer). The payout destination is deriveAddress(W), computed off-chain by the relayer.
size_t                              nInputs;
size_t                              merkleTreeDepth;
bn254fr_class                       merkleRoot;
std::vector<bn254fr_class>          nullifiers;
PubLimbs                            ownerPub;        // W
std::vector<bn254fr_class>          valueInputs;
std::vector<bn254fr_class>          random1Inputs;
std::vector<bn254fr_class>          random2Inputs;
std::vector<std::vector<bn254fr_class>> pathElements;
std::vector<bn254fr_class>          leavesIndices;
// Per-input-note insertion block height (block.number / Clock::slot / ledger sequence at the time
// the note's commitment was inserted on-chain). Folded into the merkle leaf exactly as the contract
// does: leaf = hashPair(hashSingle(hashSingle(nc)), blockHeight). A private witness — the prover must
// supply the true insertion height or the recomputed leaf won't match the on-chain tree.
std::vector<bn254fr_class>          insertionHeights;
eddsa_signature                     ownerWhitelistSig;
eddsa_signature                     ownerBlacklistSig;
bn254fr_class                       ownerBlLeft;
bn254fr_class                       ownerBlRight;
bn254fr_class                       ownerBlTimestamp;

// ---- Native wallet-signature authorization (send/vault) ----
// The owner (send,vault) authorizes the op by signing a Poseidon `authDigest`
// with their connected wallet.
//   sigScheme: 0 = EVM secp256k1 (EIP-191), 1 = TRON secp256k1 (TIP-191),
//              2 = Stellar ed25519 (SEP-53), 3 = Solana ed25519 (raw).
int                                 sigScheme;
bn254fr_class                       authChainId;   // EVM/TRON block.chainid (bound into authDigest)
bn254fr_class                       authPoolId;    // pool address (bound into authDigest)
// Raw witness byte pointers (32 bytes each) captured in main(); the pubkey bytes are the SAME
// witness bytes hashed into W, so the signing key and the note-owning key are one value.
const unsigned char*                ownerSigR_b;
const unsigned char*                ownerSigS_b;
const unsigned char*                ownerPubX_b;   // = argv for ownerWx (send/vault)
const unsigned char*                ownerPubY_b;   // = argv for ownerWy
const unsigned char*                addr_b;        // for send (op 1): receiverAddr - payout address,
                                                   // for vault (op 2): vaultAddr - ERC4626 vault address,
                                                   // 32-byte big-endian

// Send/Vault public
bn254fr_class                       withdrawAmount; // amount withdrawn from the owner's pool to be
                                                    // sent to recipient's wallet or moved to the vault

// Send (op 1) receiver-address binding — the payout address, supplied twice (public + private).
AddrLimbs                           receiverAddrPublic;
AddrLimbs                           receiverAddrPrivate;

// Output side (fund / transfer)
size_t                              nOutputs;
bn254fr_class                       fundAmount;      // fund only
std::vector<bn254fr_class>          outputCommitments;
std::vector<PubLimbs>               receiverPubs;    // W per output
std::vector<bn254fr_class>          valueOutputs;
std::vector<bn254fr_class>          random1Outputs;
std::vector<bn254fr_class>          random2Outputs;
std::vector<eddsa_signature>        receiverWhitelistSigs;
std::vector<eddsa_signature>        receiverBlacklistSigs;
std::vector<bn254fr_class>          receiverBlLeft;
std::vector<bn254fr_class>          receiverBlRight;
std::vector<bn254fr_class>          receiverBlTimestamp;

// ============================================================================
// HASH HELPERS — Poseidon v1 (poseidon_context t3, 2-to-1), left-folded for multi-input
// ============================================================================

static bn254fr_class p1_hash(bn254fr_class &a, bn254fr_class &b) {
    poseidon1_t3 ctx;
    ctx.digest_update(a);
    ctx.digest_update(b);
    ctx.digest_final();
    return ctx.state[0];
}

static bn254fr_class poseidon1_of(std::initializer_list<bn254fr_class*> xs) {
    bn254fr_class* const* p = xs.begin();
    size_t n = xs.size();
    if (n == 1) {
        bn254fr_class zero; zero.set_u32(0);
        return p1_hash(*p[0], zero);
    }
    bn254fr_class acc = p1_hash(*p[0], *p[1]);
    for (size_t i = 2; i < n; i++) acc = p1_hash(acc, *p[i]);
    return acc;
}

static void split_128(const unsigned char *be32, bn254fr_class &hi, bn254fr_class &lo) {
    hi.set_bytes_big(be32, 16);
    lo.set_bytes_big(be32 + 16, 16);
}

// Read a wallet pubkey W's four limbs from its big-endian x/y coordinate bytes (32 each).
static void read_pub_limbs(const unsigned char *xb, const unsigned char *yb, PubLimbs &out) {
    split_128(xb, out.l[0], out.l[1]);
    split_128(yb, out.l[2], out.l[3]);
}

// Read a canonical 32-byte big-endian address into its two 128-bit limbs.
static void read_address_limbs(const unsigned char *addr32, AddrLimbs &out) {
    split_128(addr32, out.l[0], out.l[1]);
}

// H(W) = Poseidon1(Wx_hi, Wx_lo, Wy_hi, Wy_lo) — whitelist message / blacklist sandwich (over W).
static bn254fr_class hash_pubkey(PubLimbs &w) {
    return poseidon1_of({&w.l[0], &w.l[1], &w.l[2], &w.l[3]});
}

// npk = Poseidon1(Wx/Wy limbs, nonce1, nonce2). The note is owned by whoever controls W.
static bn254fr_class compute_npk(PubLimbs &w, bn254fr_class &nonce1, bn254fr_class &nonce2) {
    return poseidon1_of({&w.l[0], &w.l[1], &w.l[2], &w.l[3], &nonce1, &nonce2});
}

// commitment = Poseidon1(npk, token, value)
static bn254fr_class compute_commitment(PubLimbs &w, bn254fr_class &nonce1, bn254fr_class &nonce2,
                                        bn254fr_class &value) {
    bn254fr_class npk = compute_npk(w, nonce1, nonce2);
    return poseidon1_of({&npk, &token, &value});
}

// nullifier = Poseidon1(nonce2, leafIndex). No signature: nonce2 is a secret known only to the note
// owner (served encrypted), and leafIndex pins it to one tree position, so it is unique per spend.
static bn254fr_class compute_nullifier(bn254fr_class &nonce2, bn254fr_class &leafIndex) {
    return poseidon1_of({&nonce2, &leafIndex});
}

// ============================================================================
// ELIGIBILITY
// ============================================================================

static bn254fr_class eddsa_challenge(eddsa_signature &sig, jubjub_point &vk, bn254fr_class &msgHash) {
    return poseidon1_of({&sig.R.x, &sig.R.y, &vk.x, &vk.y, &msgHash});
}

static void verify_eligibility(PubLimbs &pub,
                               eddsa_signature &wlSig,
                               eddsa_signature &blSig,
                               bn254fr_class &blLeft,
                               bn254fr_class &blRight,
                               bn254fr_class &blTimestamp) {
    bn254fr_class h = hash_pubkey(pub);

    bn254fr_class wlChallenge = eddsa_challenge(wlSig, whitelistVk, h);
    eddsa_verify(wlSig, whitelistVk, wlChallenge);

    assert_one(blLeft < h);
    assert_one(h < blRight);
    // Blacklist adjacency is signed as Poseidon1(blLeft, blRight, blTimestamp) — the timestamp is
    // bound into the signed message (not range-checked here).
    bn254fr_class blMsg = poseidon1_of({&blLeft, &blRight, &blTimestamp});
    bn254fr_class blChallenge = eddsa_challenge(blSig, blacklistVk, blMsg);
    eddsa_verify(blSig, blacklistVk, blChallenge);
}

// ============================================================================
// NATIVE WALLET-SIGNATURE AUTHORIZATION (secp256k1 — EVM/TRON; Phase 1)
//
// The owner authorizes the operation by signing a Poseidon `authDigest` (built below) with
// their connected wallet, wrapped with EIP-191 (EVM) or TIP-191 (TRON). MetaMask personal_sign wraps
// the 32 RAW authDigest bytes; TronLink signMessageV2 wraps the 64-char HEX STRING of authDigest
// (TronWeb UTF-8-encodes the string and folds its byte length into the prefix). We reproduce the exact
// wrap (one keccak256) and verify the ECDSA signature against W in-circuit, replacing the on-chain
// authorizer signature check. The relayer (which verifies this proof off-chain, VK-pinned) is
// the enforcement point.
// ============================================================================

// EIP-191 personal_sign prefix for a 32-byte message: "\x19Ethereum Signed Message:\n32"
static const unsigned char EIP191_PREFIX_32[28] = {
    0x19,'E','t','h','e','r','e','u','m',' ','S','i','g','n','e','d',' ',
    'M','e','s','s','a','g','e',':','\n','3','2'
};
// TIP-191 (TRON) prefix for a 66-byte message: "\x19TRON Signed Message:\n66". TronLink signMessageV2
// treats a bytes32 hash as the string "0x"+64hex (66 chars) and UTF-8-encodes it with the DECIMAL byte
// length in the prefix — matching the deployed contract's verifyHash (`\n66` || "0x"+hex). So the
// owner signs keccak("\x19TRON Signed Message:\n66" || "0x" || 64 hex ASCII bytes of authDigest).
static const unsigned char TIP191_PREFIX_66[24] = {
    0x19,'T','R','O','N',' ','S','i','g','n','e','d',' ',
    'M','e','s','s','a','g','e',':','\n','6','6'
};
// SEP-53 (Stellar) message-signing prefix: "Stellar Signed Message:\n" (24 bytes, ends 0x0A). The
// Stellar wallet signs ed25519 over SHA-256(prefix || <message bytes>); we reproduce that pre-hash.
static const unsigned char SEP53_PREFIX[24] = {
    'S','t','e','l','l','a','r',' ','S','i','g','n','e','d',' ',
    'M','e','s','s','a','g','e',':','\n'
};

// Poseidon1 left-fold over a value list (matches poseidon1_of / the worker's poseidon1HashElements).
static bn254fr_class p1_fold(std::vector<bn254fr_class> &xs) {
    if (xs.size() == 1) { bn254fr_class z; z.set_u32(0); return p1_hash(xs[0], z); }
    bn254fr_class acc = p1_hash(xs[0], xs[1]);
    for (size_t i = 2; i < xs.size(); i++) acc = p1_hash(acc, xs[i]);
    return acc;
}

// The 64 ASCII bytes of lowercase hex of `authDigest` (32 big-endian bytes -> 2 hex chars each) — the
// exact message string the wallet signs (matches the worker's toHex64(authDigest), no "0x" prefix).
// Shared by the TRON (TIP-191) and ed25519 (Stellar/Solana) message reconstructions.
static void authdigest_hex_ascii(bn254fr_class &authDigest, unsigned char ascii[64]) {
    unsigned char db[32];
    bn254fr_to_bytes_checked(db, authDigest.data(), 32, 1);     // big-endian, matches toHex64
    for (int i = 0; i < 32; i++) {
        unsigned char hi = (db[i] >> 4) & 0x0f;
        unsigned char lo = db[i] & 0x0f;
        ascii[2 * i]     = (hi < 10) ? (unsigned char)('0' + hi) : (unsigned char)('a' + hi - 10);
        ascii[2 * i + 1] = (lo < 10) ? (unsigned char)('0' + lo) : (unsigned char)('a' + lo - 10);
    }
}

// keccak256( prefix || message ) — the 32-byte value the wallet's ECDSA signature covers. EVM
// (scheme 0): MetaMask personal_sign of the 32 RAW authDigest bytes → EIP191_PREFIX_32 || 32 bytes.
// TRON (scheme 1): TronLink signMessageV2 of the "0x"+64hex STRING (66 chars, UTF-8) → TIP191_PREFIX_66
// || "0x" || 64 hex ASCII bytes (TronWeb never hex-decodes; byte length folded into the prefix). This
// matches the deployed contract's verifyHash so the relayer TRON signing conventions are identical.
static void auth_wallet_digest(bn254fr_class &authDigest, int scheme, unsigned char out[32]) {
    if (scheme == 1) {
        // TRON: keccak("\x19TRON Signed Message:\n66" || "0x" || 64 hex ASCII bytes of authDigest).
        unsigned char buf[24 + 66];
        for (int i = 0; i < 24; i++) buf[i] = TIP191_PREFIX_66[i];
        buf[24] = '0'; buf[25] = 'x';
        unsigned char ascii[64];
        authdigest_hex_ascii(authDigest, ascii);
        for (int i = 0; i < 64; i++) buf[26 + i] = ascii[i];
        ligetron_keccak256(out, buf, 24 + 66);
    } else {
        // EVM: keccak("\x19Ethereum Signed Message:\n32" || 32 raw authDigest bytes).
        unsigned char buf[28 + 32];
        for (int i = 0; i < 28; i++) buf[i] = EIP191_PREFIX_32[i];
        unsigned char db[32];
        bn254fr_to_bytes_checked(db, authDigest.data(), 32, 1);  // big-endian, matches toHex64(authDigest)
        for (int i = 0; i < 32; i++) buf[28 + i] = db[i];
        ligetron_keccak256(out, buf, 28 + 32);
    }
}

using ecdsa_secp256k1 = ecc::ecdsa_context<ecc::curves::secp256k1>;

// Verify a native wallet signature over `authDigest` by pubkey (pubX,pubY). Aborts the proof on
// failure. The pubkey is W's raw X||Y (32 bytes each, the same witness bytes hashed into the note);
// the signature is r||s, 32 bytes each, big-endian.
static void assert_native_auth_ecdsa(const unsigned char *pubX, const unsigned char *pubY,
                               const unsigned char *sigR, const unsigned char *sigS,
                               bn254fr_class &authDigest, int scheme) {
    unsigned char digest[32];
    auth_wallet_digest(authDigest, scheme, digest);

    unsigned char sig64[64];
    for (int i = 0; i < 32; i++) { sig64[i] = sigR[i]; sig64[32 + i] = sigS[i]; }  // r || s (big-endian)

    ecdsa_secp256k1 ctx{std::as_bytes(std::span<const unsigned char, 32>{pubX, 32}),
                        std::as_bytes(std::span<const unsigned char, 32>{pubY, 32})};

    // ECDSA fixes no message hash — here it is the keccak256 EIP-191/TIP-191 wrap
    // computed by auth_wallet_digest above.
    // `verify_digest` takes that digest directly.
    bn254fr_class ok = ctx.verify_digest(
        std::as_bytes(std::span<const unsigned char, 64>{sig64, 64}),
        std::as_bytes(std::span<const unsigned char, 32>{digest, 32}));
    bn254fr_assert_equal_u32(ok.data(), 1u);
}

// ============================================================================
// NATIVE WALLET-SIGNATURE AUTHORIZATION (ed25519 — Stellar/Solana; Phase 2)
//
// Stellar/Solana wallets sign an ed25519 signature over a message we choose: the 64-char lowercase
// hex of the same Poseidon `authDigest`. The circuit rebuilds those ASCII bytes and verifies the
// signature against W (the note-owning ed25519 key). Solana signs the raw hex bytes; Stellar (SWK /
// SEP-53) signs SHA-256("Stellar Signed Message:\n" || hex), so we add that one pre-hash for Stellar.
//   sigScheme: 2 = Stellar (SEP-53 sha256 wrap), 3 = Solana (raw). ed25519 SHA-512 is internal.
// The 64-byte wallet signature is Enc(R)[32] || S[32], little-endian; the 32-byte pubkey is the
// compressed encoding rebuilt here from W's decoded (Wx, Wy) coords (the note commits the decoded
// point, but eddsa_context wants the compressed encoding).
// ============================================================================

using eddsa_ed25519 = ecc::eddsa_context<ecc::curves::ed25519>;

// Rebuild the 32-byte ed25519 compressed encoding from W's decoded coords (big-endian 32 bytes each).
static std::array<std::byte, eddsa_ed25519::pubkey_bytes>
ed25519_compress(const unsigned char *Wx_be, const unsigned char *Wy_be) {
    ecc::curves::ed25519::point_type W;
    W.x.import_bytes_big(std::span<const unsigned char>{Wx_be, 32});
    W.y.import_bytes_big(std::span<const unsigned char>{Wy_be, 32});
    return eddsa_ed25519::point_encode(W);
}

// Verify an ed25519 wallet signature over `authDigest` by the compressed pubkey. Aborts on failure.
// scheme 2 = Stellar (message = SHA-256(SEP53_PREFIX || hex)); scheme 3 = Solana (message = hex).
static void assert_native_auth_ed25519(std::span<const std::byte, eddsa_ed25519::pubkey_bytes> pubComp,
                                       const unsigned char *sigR_b, const unsigned char *sigS_b,
                                       bn254fr_class &authDigest, int scheme) {
    unsigned char ascii[64];
    authdigest_hex_ascii(authDigest, ascii);

    unsigned char sig64[64];
    for (int i = 0; i < 32; i++) { sig64[i] = sigR_b[i]; sig64[32 + i] = sigS_b[i]; }  // Enc(R) || S (LE)

    eddsa_ed25519 ctx{pubComp};

    bn254fr_class ok;
    if (scheme == 2) {
        // Stellar SEP-53: ed25519 over SHA-256("Stellar Signed Message:\n" || hex).
        unsigned char buf[24 + 64];
        for (int i = 0; i < 24; i++) buf[i] = SEP53_PREFIX[i];
        for (int i = 0; i < 64; i++) buf[24 + i] = ascii[i];
        unsigned char msg32[32];
        ligetron_sha2_256(msg32, buf, 24 + 64);
        ok = ctx.verify(std::as_bytes(std::span<const unsigned char, 64>{sig64, 64}),
                        std::as_bytes(std::span<const unsigned char>{msg32, 32}));
    } else {
        // Solana: ed25519 over the raw hex bytes (no prefix, no pre-hash).
        ok = ctx.verify(std::as_bytes(std::span<const unsigned char, 64>{sig64, 64}),
                        std::as_bytes(std::span<const unsigned char>{ascii, 64}));
    }
    bn254fr_assert_equal_u32(ok.data(), 1u);
}

// ============================================================================
// MERKLE TREE
// ============================================================================

static bn254fr_class merkle_hash_single(bn254fr_class &x) {
    bn254fr_class zero; zero.set_u32(0);
    return p1_hash(x, zero);
}

static bn254fr_class merkle_hash_pair(bn254fr_class &a, bn254fr_class &b) {
    return p1_hash(a, b);
}

static void verifyMerkleProof(bn254fr_class &leaf, bn254fr_class &leafIndex,
                              std::vector<bn254fr_class> &path, bn254fr_class &root) {
    if (merkleTreeDepth > 0) {
        bn254fr_class bits[merkleTreeDepth];
        leafIndex.to_bits(bits, merkleTreeDepth);

        for (size_t i = 0; i < merkleTreeDepth; i++) {
            bn254fr_class left, right;
            mux(left, bits[i], leaf, path[i]);
            mux(right, bits[i], path[i], leaf);
            leaf = merkle_hash_pair(left, right);
        }
    }
    bn254fr_class::assert_equal(leaf, root);
}

// Full merkle leaf = hashPair(merkle_hash_single(nc), blockHeight). Byte-identical to the on-chain
// insertLeafInt / insert_leaves across EVM, Soroban, and Solana. The old height-less leaf was
// hashPair(hashSingle(nc), 0), so blockHeight just replaces the zero-padding — one Poseidon op, not two.
static bn254fr_class commitment_to_leaf(bn254fr_class &commitment, bn254fr_class &blockHeight) {
    bn254fr_class nch = merkle_hash_single(commitment);
    return merkle_hash_pair(nch, blockHeight);
}

// ============================================================================
// Each input note belongs to W; prove membership + nullifier. Returns sum.
// ============================================================================
static bn254fr_class verify_inputs(PubLimbs &spenderW) {
    bn254fr_class sumInputs; sumInputs.set_u32(0);
    for (size_t i = 0; i < nInputs; i++) {
        bn254fr_class commitment = compute_commitment(spenderW, random1Inputs[i], random2Inputs[i],
                                                       valueInputs[i]);

        bn254fr_class leaf = commitment_to_leaf(commitment, insertionHeights[i]);
        verifyMerkleProof(leaf, leavesIndices[i], pathElements[i], merkleRoot);

        bn254fr_class nf = compute_nullifier(random2Inputs[i], leavesIndices[i]);
        bn254fr_class::assert_equal(nf, nullifiers[i]);

        if (i == 0) sumInputs = valueInputs[0];
        else addmod(sumInputs, sumInputs, valueInputs[i]);
    }
    return sumInputs;
}

// ============================================================================
// OPERATIONS
// ============================================================================

// op 1,2,3 — unified SPEND. Spend the owner's own input notes and settle them as, in any combination:
//   (a) a `withdrawAmount` payout to a destination — op1 an external/own wallet ADDRESS, op2 an ERC4626
//       vault ADDRESS (withdrawAmount==0 for op3 transfer, which has no address payout);
//   (b) output NOTES: receiver notes (op3 transfer) and/or a change note back to self. The change note
//       is NOT special-cased — it is just the last output slot, owned by the spender W. An exact-amount
//       spend simply has one fewer output (op1/op2 with no change ⇒ nOutputs==0).
// Value conservation:  sumInputs == withdrawAmount + sumOutputs   (sumOutputs includes the change note).
// The owner (spender W) proves eligibility AND signs the operation with their connected wallet — both
// uniform across all three ops. Every output note's owner also proves eligibility; for the change note
// that owner is the spender (a redundant re-check — the price of not branching on which output is change).
static void verifySpend() {
    // Owner (spender) eligibility — whitelist membership + blacklist non-membership over W. Uniform:
    // send, vault AND transfer all prove the sender/owner is eligible.
    verify_eligibility(ownerPub, ownerWhitelistSig, ownerBlacklistSig, ownerBlLeft, ownerBlRight, ownerBlTimestamp);

    bn254fr_class sumInputs = verify_inputs(ownerPub);

    // Output notes: receiver notes (op3) and/or the self-change note (any op), all in one loop. Each is
    // committed with its owner W and proves eligibility. The change note (when present) is the last slot,
    // owned by the spender — the client supplies the owner W + owner eligibility witnesses for it.
    bn254fr_class sumOutputs; sumOutputs.set_u32(0);
    for (size_t i = 0; i < nOutputs; i++) {
        bn254fr_class expected = compute_commitment(receiverPubs[i], random1Outputs[i],
                                                    random2Outputs[i], valueOutputs[i]);
        bn254fr_class::assert_equal(expected, outputCommitments[i]);

        verify_eligibility(receiverPubs[i],
                           receiverWhitelistSigs[i], receiverBlacklistSigs[i],
                           receiverBlLeft[i], receiverBlRight[i], receiverBlTimestamp[i]);

        if (i == 0) sumOutputs = valueOutputs[0];
        else addmod(sumOutputs, sumOutputs, valueOutputs[i]);
    }

    // op1 receiver-address binding: the public payout address (relayer-visible, cross-checked against its
    // off-chain decryption) must equal the private witness the client committed to.
    if (operationType == 1) {
        bn254fr_class::assert_equal(receiverAddrPublic.l[0], receiverAddrPrivate.l[0]);
        bn254fr_class::assert_equal(receiverAddrPublic.l[1], receiverAddrPrivate.l[1]);
    }

    // Value conservation: sumInputs == withdrawAmount + sumOutputs (the change note is one of the outputs).
    bn254fr_class total;
    addmod(total, withdrawAmount, sumOutputs);
    bn254fr_class::assert_equal(sumInputs, total);

    // Owner authorization (uniform across op1/2/3): the owner (W) signs `authDigest` with their connected
    // wallet. authDigest binds chain + pool + token + withdrawAmount + <destination> + nullifiers:
    //
    //   op1 send      chainId, poolId, token, withdrawAmount, payoutAddr, outputCommitments…, nullifiers…
    //   op2 vault     chainId, poolId, token, withdrawAmount, vaultAddr,                      nullifiers…
    //   op3 transfer  chainId, poolId, token,              0,             outputCommitments…, nullifiers…
    //
    // op1 folds as <destination> both: the payout address (so the relayer cannot redirect the external payout)
    // and the output commitments (so the owner authorizes the change note too). On an exact-amount send
    // there are no outputs at all, and the fold degenerates to address-only.
    // For op3 <destination> consists of the output commitments only.
    //
    // sigScheme selects the wallet curve: secp256k1 (EVM/TRON) or ed25519 (Stellar/Solana); the fold
    // is identical.
    {
        std::vector<bn254fr_class> a;
        a.push_back(authChainId); a.push_back(authPoolId); a.push_back(token); a.push_back(withdrawAmount);
        if (operationType == 1 || operationType == 2) {
            // op1 - same witness bytes as receiverAddrPublic,
            // op2 - ERC4626 vault destination the owner authorizes
            bn254fr_class addrFe;
            addrFe.set_bytes_big(addr_b, 32);
            a.push_back(addrFe);
        }
        if (operationType == 1 || operationType == 3) {
            for (size_t i = 0; i < nOutputs; i++) a.push_back(outputCommitments[i]);  // op3: bind the receiver notes
        }
        for (size_t i = 0; i < nInputs; i++) a.push_back(nullifiers[i]);
        bn254fr_class authDigest = p1_fold(a);
        if (sigScheme <= 1) {
            assert_native_auth_ecdsa(ownerPubX_b, ownerPubY_b, ownerSigR_b, ownerSigS_b, authDigest, sigScheme);
        } else {
            auto enc = ed25519_compress(ownerPubX_b, ownerPubY_b);  // W's coords -> compressed pubkey
            assert_native_auth_ed25519(enc, ownerSigR_b, ownerSigS_b, authDigest, sigScheme);
        }
    }
}

// op 0 — fund: create output notes for eligible receivers (each committed with receiver W). The
// funder (sender) is NOT checked in-circuit: the funder's WALLET SIGNATURE is verified ON-CHAIN in
// each contract's fund() (index-1 secp256k1/ed25519, bound to the on-chain sender), so the proof
// only attests that the output notes are well-formed and their receivers are eligible. Only
// receivers prove eligibility here.
static void verifyFund() {
    bn254fr_class sumOutputs; sumOutputs.set_u32(0);
    for (size_t i = 0; i < nOutputs; i++) {
        bn254fr_class expected = compute_commitment(receiverPubs[i], random1Outputs[i],
                                                    random2Outputs[i], valueOutputs[i]);
        bn254fr_class::assert_equal(expected, outputCommitments[i]);

        verify_eligibility(receiverPubs[i],
                           receiverWhitelistSigs[i], receiverBlacklistSigs[i],
                           receiverBlLeft[i], receiverBlRight[i], receiverBlTimestamp[i]);

        if (i == 0) sumOutputs = valueOutputs[0];
        else addmod(sumOutputs, sumOutputs, valueOutputs[i]);
    }
    bn254fr_class::assert_equal(sumOutputs, fundAmount);
}

// ============================================================================
// ARG PARSING HELPERS
// ============================================================================

static eddsa_signature read_eddsa_sig(const unsigned char *buf) {
    eddsa_signature sig;
    sig.R.x.set_bytes_big(buf, 32);
    sig.R.y.set_bytes_big(buf + 32, 32);
    sig.s.set_bytes_big(buf + 64, 32);
    return sig;
}

// Parse the common spend-input arrays (two nonces per note; no signature witnesses).
static void read_inputs(char *argv[], int iValues, int iRandoms1, int iRandoms2, int iPaths,
                        int iLeaves, int iHeights) {
    valueInputs.resize(nInputs);
    {
        auto in = (const unsigned char *)argv[iValues];
        for (size_t i = 0; i < nInputs; i++) valueInputs[i].set_bytes_big(&in[32 * i], 32);
    }
    random1Inputs.resize(nInputs);
    {
        auto in = (const unsigned char *)argv[iRandoms1];
        for (size_t i = 0; i < nInputs; i++) random1Inputs[i].set_bytes_big(&in[32 * i], 32);
    }
    random2Inputs.resize(nInputs);
    {
        auto in = (const unsigned char *)argv[iRandoms2];
        for (size_t i = 0; i < nInputs; i++) random2Inputs[i].set_bytes_big(&in[32 * i], 32);
    }
    if (merkleTreeDepth > 0) {
        pathElements.resize(nInputs);
        auto in = (const unsigned char *)argv[iPaths];
        for (size_t i = 0; i < nInputs; i++) {
            pathElements[i].resize(merkleTreeDepth);
            for (size_t j = 0; j < merkleTreeDepth; j++)
                pathElements[i][j].set_bytes_big(&in[32 * (i * merkleTreeDepth + j)], 32);
        }
    }
    leavesIndices.resize(nInputs);
    {
        auto in = (const unsigned char *)argv[iLeaves];
        for (size_t i = 0; i < nInputs; i++) leavesIndices[i].set_bytes_big(&in[32 * i], 32);
    }
    insertionHeights.resize(nInputs);
    {
        auto in = (const unsigned char *)argv[iHeights];
        for (size_t i = 0; i < nInputs; i++) insertionHeights[i].set_bytes_big(&in[32 * i], 32);
    }
}

// Parse the common output arrays (receiver W, values, two nonces, eligibility).
static void read_outputs(char *argv[], int iWx, int iWy, int iVal, int iRnd1, int iRnd2,
                         int iWl, int iBl, int iBlL, int iBlR, int iBlTs) {
    receiverPubs.resize(nOutputs);
    {
        auto xs = (const unsigned char *)argv[iWx]; auto ys = (const unsigned char *)argv[iWy];
        for (size_t i = 0; i < nOutputs; i++) read_pub_limbs(&xs[32 * i], &ys[32 * i], receiverPubs[i]);
    }
    valueOutputs.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iVal];
        for (size_t i = 0; i < nOutputs; i++) valueOutputs[i].set_bytes_big(&in[32 * i], 32);
    }
    random1Outputs.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iRnd1];
        for (size_t i = 0; i < nOutputs; i++) random1Outputs[i].set_bytes_big(&in[32 * i], 32);
    }
    random2Outputs.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iRnd2];
        for (size_t i = 0; i < nOutputs; i++) random2Outputs[i].set_bytes_big(&in[32 * i], 32);
    }
    receiverWhitelistSigs.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iWl];
        for (size_t i = 0; i < nOutputs; i++) receiverWhitelistSigs[i] = read_eddsa_sig(&in[96 * i]);
    }
    receiverBlacklistSigs.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iBl];
        for (size_t i = 0; i < nOutputs; i++) receiverBlacklistSigs[i] = read_eddsa_sig(&in[96 * i]);
    }
    receiverBlLeft.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iBlL];
        for (size_t i = 0; i < nOutputs; i++) receiverBlLeft[i].set_bytes_big(&in[32 * i], 32);
    }
    receiverBlRight.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iBlR];
        for (size_t i = 0; i < nOutputs; i++) receiverBlRight[i].set_bytes_big(&in[32 * i], 32);
    }
    receiverBlTimestamp.resize(nOutputs);
    {
        auto in = (const unsigned char *)argv[iBlTs];
        for (size_t i = 0; i < nOutputs; i++) receiverBlTimestamp[i].set_bytes_big(&in[32 * i], 32);
    }
}

// ============================================================================
// MAIN
// ============================================================================

int main(int argc, char *argv[]) {
    std::vector<int> args_len(argc);
    args_len_get(argv, args_len.data());

    poseidon1_t3::global_init();

    // ---- Common public [1-5] ----
    operationType = *reinterpret_cast<int *>(argv[1]);
    whitelistVk.x.set_bytes_big((const unsigned char *)argv[2], args_len[2]);
    whitelistVk.y.set_bytes_big((const unsigned char *)argv[3], args_len[3]);
    blacklistVk.x.set_bytes_big((const unsigned char *)argv[4], args_len[4]);
    blacklistVk.y.set_bytes_big((const unsigned char *)argv[5], args_len[5]);

    // ---- Common private [6] ----
    token.set_bytes_big((const unsigned char *)argv[6], args_len[6]);

    if (operationType == 1 || operationType == 2 || operationType == 3) {
        // ================= SPEND (send op1 / vault op2 / transfer op3) =================
        // One unified layout. send/vault mint no receiver notes; their only output is the self-change
        // note (nOutputs==1, or 0 on an exact-amount spend). transfer carries withdrawAmount==0. The
        // change note is not special-cased — it is the last entry of the output arrays. Owner eligibility
        // + owner signature are present for all three ops. Op-specific destination tail at argv[42..]:
        // op1 receiver address (public+private), op2 vault address (public); op3 has no tail (destination
        // = the public output commitments at [13]).
        nInputs         = *reinterpret_cast<int *>(argv[7]);
        merkleTreeDepth = *reinterpret_cast<int *>(argv[8]);
        merkleRoot.set_bytes_big((const unsigned char *)argv[9], args_len[9]);

        nullifiers.resize(nInputs);
        {
            auto in = (const unsigned char *)argv[10];
            for (size_t i = 0; i < nInputs; i++) nullifiers[i].set_bytes_big(&in[32 * i], 32);
        }
        withdrawAmount.set_bytes_big((const unsigned char *)argv[11], args_len[11]);  // 0 for transfer

        nOutputs = *reinterpret_cast<int *>(argv[12]);  // receivers (+ change last); 0 on an exact spend
        outputCommitments.resize(nOutputs);
        {
            auto in = (const unsigned char *)argv[13];
            for (size_t i = 0; i < nOutputs; i++) outputCommitments[i].set_bytes_big(&in[32 * i], 32);
        }

        ownerPubX_b = (const unsigned char *)argv[14];   // owner W bytes reused as the ECDSA/ed25519 pubkey
        ownerPubY_b = (const unsigned char *)argv[15];
        read_pub_limbs(ownerPubX_b, ownerPubY_b, ownerPub); // W (private)

        // values[16], random1[17], random2[18], paths[19], leaves[20], insertionHeights[21]
        read_inputs(argv, 16, 17, 18, 19, 20, 21);

        // Owner eligibility witnesses (uniform, all ops).
        ownerWhitelistSig = read_eddsa_sig((const unsigned char *)argv[22]);
        ownerBlacklistSig = read_eddsa_sig((const unsigned char *)argv[23]);
        ownerBlLeft.set_bytes_big((const unsigned char *)argv[24], args_len[24]);
        ownerBlRight.set_bytes_big((const unsigned char *)argv[25], args_len[25]);
        ownerBlTimestamp.set_bytes_big((const unsigned char *)argv[26], args_len[26]);

        // Output-note witnesses (receivers + change). read_outputs handles nOutputs==0 as empty; for the
        // change slot the client supplies the owner W + owner eligibility witnesses (last output entry).
        read_outputs(argv, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36);

        // Native owner-authorization args (uniform, all ops).
        sigScheme = *reinterpret_cast<int *>(argv[37]);
        authChainId.set_bytes_big((const unsigned char *)argv[38], args_len[38]);
        authPoolId.set_bytes_big((const unsigned char *)argv[39], args_len[39]);
        ownerSigR_b = (const unsigned char *)argv[40];
        ownerSigS_b = (const unsigned char *)argv[41];

        // Op-specific destination binding tail:
        //   op1 — receiver payout address, supplied twice (public [42] + private [43]).
        //   op2 — ERC4626 vault address, public [42] only (folded into the owner authDigest).
        //   op3 — no tail (the destination is the public output commitments at [13]).
        if (operationType == 1) {
            addr_b = (const unsigned char *)argv[42];
            read_address_limbs(addr_b, receiverAddrPublic);                            // public
            read_address_limbs((const unsigned char *)argv[43], receiverAddrPrivate);  // private
        } else if (operationType == 2) {
            addr_b = (const unsigned char *)argv[42];                                  // public
        }

        verifySpend();

    } else if (operationType == 0) {
        // ================= FUND =================
        nOutputs = *reinterpret_cast<int *>(argv[7]);
        fundAmount.set_bytes_big((const unsigned char *)argv[8], args_len[8]);

        outputCommitments.resize(nOutputs);
        {
            auto in = (const unsigned char *)argv[9];
            for (size_t i = 0; i < nOutputs; i++) outputCommitments[i].set_bytes_big(&in[32 * i], 32);
        }

        read_outputs(argv, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19);

        verifyFund();

    } else {
        println_str("Invalid operation type", 22);
        assert_one(0);
        return 1;
    }

    return 0;
}
