#!/usr/bin/env node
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

/*
 * Test-vector generator for payroll_verification.cpp (LigeroClear v2).
 *
 * Emits 8 vectors: FUND (op 0), SEND (op 1) in all four wallet schemes, an
 * exact-amount SEND with no change note, VAULT (op 2) and TRANSFER (op 3).
 * Every value is derived, not copied: note commitments, nullifiers, the Merkle
 * root/paths, the BabyJubjub EdDSA whitelist/blacklist signatures and the
 * owner's wallet authorization signature all satisfy the circuit's assertions.
 *
 * Ops 1/2/3 share ONE layout (the circuit's unified verifySpend), so they share
 * one builder and one read-back verifier here too. The change note is not a
 * separate argument — it is the last entry of the output arrays.
 *
 * Poseidon-S round constants and the MDS matrix are parsed out of
 * ../../src/poseidon_constant.cpp so this cannot drift from the SDK. The
 * EIP-191/TIP-191/SEP-53 prefixes are parsed out of payroll_verification.cpp
 * for the same reason.
 *
 * All randomness is seeded (SEED below) so reruns are byte-identical.
 *
 *   node make_test_inputs.mjs           # writes all JSON files
 *   node make_test_inputs.mjs --check   # self-checks only, writes nothing
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, sign as edSign,
         verify as edVerify } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const HERE = dirname(fileURLToPath(import.meta.url));
const SEED = 'ligeroclear-v2-payroll-test-vectors';

// ============================================================================
// BN254 Fr
// ============================================================================

const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const fadd = (a, b) => (a + b) % P;
const fmul = (a, b) => (a * b) % P;

// ============================================================================
// Poseidon-S (t = 3, x^5, R_F = 8, R_P = 57) — constants read from the SDK
// ============================================================================

function loadPoseidonConstants() {
    const src = readFileSync(join(HERE, '..', 'src', 'poseidon_constant.cpp'), 'utf8');

    const grab = (decl) => {
        const at = src.indexOf(decl);
        if (at < 0) throw new Error(`not found in poseidon_constant.cpp: ${decl}`);
        const end = src.indexOf('};', at);
        return [...src.slice(at, end).matchAll(/"(0x[0-9a-fA-F]+)"/g)].map((m) => BigInt(m[1]));
    };

    const ARC = grab('char const *poseidon_permx5_254bit_3::ARC_literal');
    const MDS = grab('char const * poseidon_permx5_254bit_3::MDS_literal');
    if (ARC.length !== (8 + 57) * 3) throw new Error(`ARC length ${ARC.length}`);
    if (MDS.length !== 9) throw new Error(`MDS length ${MDS.length}`);
    return { ARC, MDS };
}

const { ARC, MDS } = loadPoseidonConstants();
const T = 3, R_F = 8, R_P = 57;

function permutation(state) {
    let arc = 0;
    const round = (full) => {
        for (let i = 0; i < T; i++) state[i] = fadd(state[i], ARC[arc++]);
        const nsbox = full ? T : 1;
        for (let i = 0; i < nsbox; i++) {
            const sq = fmul(state[i], state[i]);
            state[i] = fmul(fmul(sq, sq), state[i]);
        }
        const out = [0n, 0n, 0n];
        for (let row = 0; row < T; row++)
            for (let col = 0; col < T; col++)
                out[row] = fadd(out[row], fmul(state[col], MDS[row * T + col]));
        for (let i = 0; i < T; i++) state[i] = out[i];
    };
    for (let i = 0; i < R_F / 2; i++) round(true);
    for (let i = 0; i < R_P; i++) round(false);
    for (let i = 0; i < R_F / 2; i++) round(true);
}

// poseidon_context<poseidon_permx5_254bit_3>: state = [domain_tag=0, a, b] -> state[0]
function p1(a, b) {
    const state = [0n, a % P, b % P];
    permutation(state);
    return state[0];
}

// poseidon1_of / p1_fold: left fold; a single element is hashed against zero.
function p1fold(xs) {
    if (xs.length === 1) return p1(xs[0], 0n);
    let acc = p1(xs[0], xs[1]);
    for (let i = 2; i < xs.length; i++) acc = p1(acc, xs[i]);
    return acc;
}

// ============================================================================
// BabyJubjub (twisted Edwards) — matches sdk/cpp/src/{babyjubjub,eddsa}.cpp
// ============================================================================

const JJ_A = 168700n;
const JJ_D = 168696n;
// jubjub_generator_str[] in eddsa.cpp — the point eddsa_verify multiplies s by.
const JJ_G = {
    x: 995203441582195749578291179787384436505546430278305826713579947235728471134n,
    y: 5472060717959818805561601436314318772137091100104008585924551046643952123905n,
};
// BabyJubjub group order (8 * l). Reducing scalars mod this is exact for any
// point on the curve, so signatures verify regardless of G's exact order.
const JJ_N = 21888242871839275222246405745257275088614511777268538073601725287587578984328n;

const finv = (a) => {
    let [old_r, r] = [((a % P) + P) % P, P];
    let [old_s, s] = [1n, 0n];
    while (r !== 0n) {
        const q = old_r / r;
        [old_r, r] = [r, old_r - q * r];
        [old_s, s] = [s, old_s - q * s];
    }
    return ((old_s % P) + P) % P;
};

function jjAdd(p, q) {
    const x1y2 = fmul(p.x, q.y), y1x2 = fmul(p.y, q.x);
    const y1y2 = fmul(p.y, q.y), x1x2 = fmul(p.x, q.x);
    const k = fmul(JJ_D, fmul(x1x2, y1y2));
    const x = fmul(fadd(x1y2, y1x2), finv(fadd(1n, k)));
    const y = fmul(fadd(y1y2, P - fmul(JJ_A, x1x2) % P), finv(fadd(1n, P - k)));
    return { x, y };
}

function jjMul(pt, k) {
    let acc = { x: 0n, y: 1n }, base = pt, n = k % JJ_N;
    while (n > 0n) {
        if (n & 1n) acc = jjAdd(acc, base);
        base = jjAdd(base, base);
        n >>= 1n;
    }
    return acc;
}

const jjOnCurve = (p) =>
    (JJ_A * p.x * p.x + p.y * p.y) % P === (1n + JJ_D * p.x * p.x % P * (p.y * p.y % P)) % P;

// EdDSA over BabyJubjub as eddsa_verify checks it: s*G == R + hash*A.
// The challenge is built by the circuit, so signing is a two-step Schnorr:
// commit to R first, then hash, then close with s = r + c*a.
function eddsaSign(secret, msgHash, vk) {
    // JJ_N is slightly larger than the BN254 modulus, so a reduced s can land
    // outside the field the circuit stores it in. Reroll the nonce if it does.
    for (let attempt = 0; ; attempt++) {
        const r = hashToScalar('eddsa-nonce', secret, msgHash, BigInt(attempt)) % JJ_N;
        const R = jjMul(JJ_G, r);
        const c = p1fold([R.x, R.y, vk.x, vk.y, msgHash]);   // eddsa_challenge()
        const s = (r + c * secret) % JJ_N;
        if (s < P) return { R, s };
    }
}

function eddsaVerify(sig, vk, msgHash) {
    const c = p1fold([sig.R.x, sig.R.y, vk.x, vk.y, msgHash]);
    const lhs = jjMul(JJ_G, sig.s);
    const rhs = jjAdd(sig.R, jjMul(vk, c));
    return lhs.x === rhs.x && lhs.y === rhs.y;
}

// ============================================================================
// keccak256
// ============================================================================

const KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const M64 = (1n << 64n) - 1n;
const rotl = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;

function keccakF(A) {
    for (let round = 0; round < 24; round++) {
        const C = [];
        for (let x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
        for (let x = 0; x < 5; x++) {
            const D = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1);
            for (let y = 0; y < 5; y++) A[x + 5 * y] ^= D;
        }
        const B = new Array(25).fill(0n);
        for (let x = 0; x < 5; x++)
            for (let y = 0; y < 5; y++)
                B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(A[x + 5 * y], KECCAK_ROT[x + 5 * y]);
        for (let x = 0; x < 5; x++)
            for (let y = 0; y < 5; y++)
                A[x + 5 * y] = B[x + 5 * y] ^ (~B[(x + 1) % 5 + 5 * y] & B[(x + 2) % 5 + 5 * y] & M64);
        A[0] ^= KECCAK_RC[round];
    }
}

function keccak256(bytes) {
    const RATE = 136;
    const padded = new Uint8Array(Math.ceil((bytes.length + 1) / RATE) * RATE);
    padded.set(bytes);
    padded[bytes.length] |= 0x01;
    padded[padded.length - 1] |= 0x80;

    const A = new Array(25).fill(0n);
    for (let off = 0; off < padded.length; off += RATE) {
        for (let i = 0; i < RATE / 8; i++) {
            let lane = 0n;
            for (let b = 7; b >= 0; b--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + b]);
            A[i] ^= lane;
        }
        keccakF(A);
    }

    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) {
        let lane = A[i];
        for (let b = 0; b < 8; b++) { out[i * 8 + b] = Number(lane & 0xffn); lane >>= 8n; }
    }
    return out;
}

// ============================================================================
// secp256k1 ECDSA (EIP-191 personal_sign)
// ============================================================================

const K1_P = 2n ** 256n - 2n ** 32n - 977n;
const K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const K1_G = {
    x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
    y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};

const modp = (a, m) => ((a % m) + m) % m;
function invmod(a, m) {
    let [old_r, r] = [modp(a, m), m], [old_s, s] = [1n, 0n];
    while (r !== 0n) {
        const q = old_r / r;
        [old_r, r] = [r, old_r - q * r];
        [old_s, s] = [s, old_s - q * s];
    }
    return modp(old_s, m);
}

function k1Add(p, q) {
    if (p === null) return q;
    if (q === null) return p;
    if (p.x === q.x && modp(p.y + q.y, K1_P) === 0n) return null;
    const lam = p.x === q.x && p.y === q.y
        ? modp(3n * p.x * p.x * invmod(2n * p.y, K1_P), K1_P)
        : modp((q.y - p.y) * invmod(q.x - p.x, K1_P), K1_P);
    const x = modp(lam * lam - p.x - q.x, K1_P);
    return { x, y: modp(lam * (p.x - x) - p.y, K1_P) };
}

function k1Mul(pt, k) {
    let acc = null, base = pt, n = modp(k, K1_N);
    while (n > 0n) {
        if (n & 1n) acc = k1Add(acc, base);
        base = k1Add(base, base);
        n >>= 1n;
    }
    return acc;
}

const k1OnCurve = (p) => modp(p.y * p.y - p.x * p.x * p.x - 7n, K1_P) === 0n;

function ecdsaSign(priv, digest32, tag) {
    const z = modp(bytesToBig(digest32), K1_N);
    for (let attempt = 0; ; attempt++) {
        const k = modp(hashToScalar('ecdsa-k', priv, BigInt(attempt), tag), K1_N);
        if (k === 0n) continue;
        const R = k1Mul(K1_G, k);
        const r = modp(R.x, K1_N);
        if (r === 0n) continue;
        const s = modp(invmod(k, K1_N) * (z + r * priv), K1_N);
        if (s === 0n) continue;
        return { r, s };
    }
}

function ecdsaVerify(pub, digest32, sig) {
    const z = modp(bytesToBig(digest32), K1_N);
    const w = invmod(sig.s, K1_N);
    const X = k1Add(k1Mul(K1_G, modp(z * w, K1_N)), k1Mul(pub, modp(sig.r * w, K1_N)));
    return X !== null && modp(X.x, K1_N) === sig.r;
}

// ============================================================================
// ed25519 (Stellar / Solana wallets)
//
// Signing and verification come from Node's native ed25519 (OpenSSL), so the
// signatures are produced by an implementation entirely independent of this
// file. What we do have to do by hand is DECOMPRESS the public key: the circuit
// stores W as decoded (x, y) coordinates and rebuilds the compressed encoding
// itself in ed25519_compress(), so we must hand it coordinates that re-compress
// to exactly the wallet's 32-byte pubkey.
// ============================================================================

const ED_Q = (1n << 255n) - 19n;
const ED_D = modp(-121665n * invmod(121666n, ED_Q), ED_Q);

const edPow = (b, e, m) => {
    let r = 1n, x = modp(b, m), n = e;
    while (n > 0n) { if (n & 1n) r = r * x % m; x = x * x % m; n >>= 1n; }
    return r;
};

// Decompress a 32-byte little-endian ed25519 public key to (x, y).
function ed25519Decompress(pub32) {
    const yBytes = Buffer.from(pub32);
    const sign = (yBytes[31] >> 7) & 1;
    yBytes[31] &= 0x7f;
    const y = bytesToBig(Buffer.from(yBytes).reverse());          // stored little-endian
    if (y >= ED_Q) throw new Error('ed25519: y out of range');

    const y2 = y * y % ED_Q;
    const u = modp(y2 - 1n, ED_Q);
    const v = modp(ED_D * y2 + 1n, ED_Q);
    // x = u*v^3 * (u*v^7)^((q-5)/8), corrected by sqrt(-1) if needed.
    const v3 = v * v % ED_Q * v % ED_Q;
    const v7 = v3 * v3 % ED_Q * v % ED_Q;
    let x = u * v3 % ED_Q * edPow(u * v7 % ED_Q, (ED_Q - 5n) / 8n, ED_Q) % ED_Q;
    if (modp(v * x % ED_Q * x - u, ED_Q) !== 0n) {
        const sqrtM1 = edPow(2n, (ED_Q - 1n) / 4n, ED_Q);
        x = x * sqrtM1 % ED_Q;
    }
    if (modp(v * x % ED_Q * x - u, ED_Q) !== 0n) throw new Error('ed25519: no square root for y');
    if (x === 0n && sign === 1) throw new Error('ed25519: invalid sign for x = 0');
    if (Number(x & 1n) !== sign) x = ED_Q - x;
    return { x, y };
}

// ed25519_compress() in the circuit: little-endian y with bit 255 set to x's parity.
function ed25519Compress(x, y) {
    const enc = Buffer.from(bigToBytes(y, 32)).reverse();
    enc[31] = (enc[31] & 0x7f) | (Number(x & 1n) << 7);
    return enc;
}

// A deterministic ed25519 wallet. Node takes the raw 32-byte seed wrapped in a
// minimal PKCS#8 / SPKI DER envelope.
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

function ed25519Wallet(label) {
    const seed = bigToBytes(hashToScalar('ed25519-wallet', label) % (1n << 256n), 32);
    const key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]),
                                   format: 'der', type: 'pkcs8' });
    const pubKey = createPublicKey(key);
    const spki = pubKey.export({ format: 'der', type: 'spki' });
    const pub32 = spki.subarray(spki.length - 32);

    const { x, y } = ed25519Decompress(pub32);
    // The circuit rebuilds the compressed key from these coordinates; if that
    // round trip is not exact, the signature check inside the circuit fails.
    if (!ed25519Compress(x, y).equals(pub32))
        throw new Error(`ed25519 decompress/compress round trip failed for ${label}`);

    return {
        pub: { x, y },
        pub32,
        xHex: raw32(x),
        yHex: raw32(y),
        sign: (msg) => edSign(null, Buffer.from(msg), key),          // 64 bytes: Enc(R) || S
        verify: (msg, sig) => edVerify(null, Buffer.from(msg), pubKey, Buffer.from(sig)),
    };
}

// ============================================================================
// Byte helpers / seeded values
// ============================================================================

// A BN254 field element as 32 big-endian bytes. Never reduces: anything that
// reaches set_bytes_big() on a bn254fr_class must already be canonical, so an
// out-of-range value is a generator bug, not something to paper over.
function be32(v) {
    if (v < 0n || v >= P) throw new Error(`value not in BN254 Fr: 0x${v.toString(16)}`);
    return v.toString(16).padStart(64, '0');
}

// A raw 256-bit value as 32 big-endian bytes, NOT reduced. Used for the args the
// circuit reads as wide integers rather than field elements: the secp256k1 pubkey
// coordinates (import_bytes_big into the curve's base field, then split into
// 128-bit limbs) and the ECDSA r/s (set_bytes_big into bn254fr_bigint). Both
// moduli exceed BN254's, so reducing these would corrupt them.
function raw32(v) {
    if (v < 0n || v >= 1n << 256n) throw new Error(`value not 256-bit: ${v}`);
    return v.toString(16).padStart(64, '0');
}

const bytesToBig = (b) => BigInt('0x' + Buffer.from(b).toString('hex'));
const bigToBytes = (v, n) => Buffer.from(v.toString(16).padStart(n * 2, '0'), 'hex');

// Deterministic "randomness": every witness nonce/key traces back to SEED.
function hashToScalar(...parts) {
    const h = createHash('sha512');
    h.update(SEED);
    for (const p of parts) h.update('|' + p.toString());
    return BigInt('0x' + h.digest('hex')) % P;
}

// A secp256k1 keypair whose public point doubles as the wallet identity W.
function wallet(label) {
    for (let i = 0; ; i++) {
        const priv = modp(hashToScalar('wallet', label, BigInt(i)), K1_N);
        if (priv === 0n) continue;
        const pub = k1Mul(K1_G, priv);
        if (!k1OnCurve(pub)) continue;
        return { priv, pub, xHex: raw32(pub.x), yHex: raw32(pub.y) };
    }
}

// PubLimbs: (Wx_hi, Wx_lo, Wy_hi, Wy_lo), each 128 bits of the big-endian coord.
const limbs = (w) => [w.pub.x >> 128n, w.pub.x & ((1n << 128n) - 1n),
                      w.pub.y >> 128n, w.pub.y & ((1n << 128n) - 1n)];

const hashPubkey = (w) => p1fold(limbs(w));
const computeNpk = (w, n1, n2) => p1fold([...limbs(w), n1, n2]);
const computeCommitment = (w, n1, n2, token, value) => p1fold([computeNpk(w, n1, n2), token, value]);
const computeNullifier = (n2, leafIndex) => p1fold([n2, leafIndex]);
const commitmentToLeaf = (nc, height) => p1(p1(nc, 0n), height);

// ============================================================================
// Eligibility service keys + witness bundle
// ============================================================================

function serviceKey(label) {
    const secret = hashToScalar('service', label) % JJ_N;
    const vk = jjMul(JJ_G, secret);
    if (!jjOnCurve(vk)) throw new Error(`service vk off curve: ${label}`);
    return { secret, vk };
}

const whitelist = serviceKey('whitelist');
const blacklist = serviceKey('blacklist');
const BL_TIMESTAMP = 1771000000n;   // 2026-02-13T…, the adjacency-list snapshot time

// verify_eligibility(): whitelist signature over H(W), plus a blacklist
// adjacency pair straddling H(W) (blLeft < H(W) < blRight) signed as
// Poseidon1(blLeft, blRight, blTimestamp).
function eligibility(w) {
    const h = hashPubkey(w);
    const wlSig = eddsaSign(whitelist.secret, h, whitelist.vk);

    const blLeft = h - 1000n;
    const blRight = h + 1000n;
    if (blLeft < 0n || blRight >= P) throw new Error('blacklist bounds outside the field');
    const blMsg = p1fold([blLeft, blRight, BL_TIMESTAMP]);
    const blSig = eddsaSign(blacklist.secret, blMsg, blacklist.vk);

    check(eddsaVerify(wlSig, whitelist.vk, h), 'whitelist signature');
    check(eddsaVerify(blSig, blacklist.vk, blMsg), 'blacklist signature');
    check(blLeft < h && h < blRight, 'blacklist non-membership bounds');

    return { h, wlSig, blSig, blLeft, blRight, blTimestamp: BL_TIMESTAMP };
}

const sigHex = (sig) => be32(sig.R.x) + be32(sig.R.y) + be32(sig.s);

// ============================================================================
// Shared scenario constants
// ============================================================================

const TOKEN = 0x55534443n;   // "USDC"
const hex = (s) => ({ hex: s });
const i64 = (n) => ({ i64: n });

let failures = 0;
function check(cond, what) {
    if (!cond) { console.error(`  FAIL  ${what}`); failures++; }
}

// ============================================================================
// FUND (op 0) — test_disburse.json
// ============================================================================

function buildFund() {
    const receivers = [wallet('employee-a'), wallet('employee-b')];
    const values = [6000n, 4000n];
    const fundAmount = values.reduce((a, b) => a + b, 0n);

    const notes = receivers.map((w, i) => {
        const n1 = hashToScalar('fund-random1', i);
        const n2 = hashToScalar('fund-random2', i);
        return { w, n1, n2, value: values[i],
                 commitment: computeCommitment(w, n1, n2, TOKEN, values[i]) };
    });
    const elig = receivers.map(eligibility);

    const cat = (f) => notes.map(f).join('');

    const args = [
        i64(0),                                              // [1]  operationType = FUND
        hex(be32(whitelist.vk.x)),                           // [2]  whitelistVkX
        hex(be32(whitelist.vk.y)),                           // [3]  whitelistVkY
        hex(be32(blacklist.vk.x)),                           // [4]  blacklistVkX
        hex(be32(blacklist.vk.y)),                           // [5]  blacklistVkY
        hex(be32(TOKEN)),                                    // [6]  token            (private)
        i64(notes.length),                                   // [7]  nOutputs
        hex(be32(fundAmount)),                               // [8]  fundAmount
        hex(cat((n) => be32(n.commitment))),                 // [9]  outputCommitments
        hex(cat((n) => n.w.xHex)),                           // [10] receiverWx        (private)
        hex(cat((n) => n.w.yHex)),                           // [11] receiverWy        (private)
        hex(cat((n) => be32(n.value))),                      // [12] valueOutputs      (private)
        hex(cat((n) => be32(n.n1))),                         // [13] random1Outputs    (private)
        hex(cat((n) => be32(n.n2))),                         // [14] random2Outputs    (private)
        hex(elig.map((e) => sigHex(e.wlSig)).join('')),      // [15] receiverWlSigs    (private)
        hex(elig.map((e) => sigHex(e.blSig)).join('')),      // [16] receiverBlSigs    (private)
        hex(elig.map((e) => be32(e.blLeft)).join('')),       // [17] receiverBlLeft    (private)
        hex(elig.map((e) => be32(e.blRight)).join('')),      // [18] receiverBlRight   (private)
        hex(elig.map((e) => be32(e.blTimestamp)).join('')),  // [19] receiverBlTimestamp (private)
    ];

    // verifyFund(): sum(valueOutputs) == fundAmount, commitments well-formed.
    check(values.reduce((a, b) => a + b, 0n) === fundAmount, 'fund: sum(outputs) == fundAmount');
    for (const n of notes)
        check(computeCommitment(n.w, n.n1, n.n2, TOKEN, n.value) === n.commitment,
              'fund: output commitment');

    // "private-indices" is argv-numbered: the prover pushes argv[0] ("Ligero") as input_args[0] and
    // then tests `private-indices contains i` against that same array, so index i IS argv[i], i.e.
    // args[i - 1] in the emitted JSON. No shift here.
    const privateIndices = [6, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19];
    return { args, privateIndices };
}

// ============================================================================
// SPEND (op 1 SEND / op 2 VAULT / op 3 TRANSFER) — shared machinery
// ============================================================================

const MERKLE_DEPTH = 7;

// Sparse tree over 2^depth leaves, empty slots = 0 (matches the contract's
// zero-initialised incremental tree). Returns root + a sibling path per index.
function merkleTree(depth, placed) {
    let level = new Array(1 << depth).fill(0n);
    for (const [idx, leaf] of placed) level[idx] = leaf;

    const paths = new Map([...placed.keys()].map((i) => [i, []]));
    for (let d = 0; d < depth; d++) {
        for (const [idx, path] of paths) path.push(level[(idx >> d) ^ 1]);
        const next = new Array(level.length / 2);
        for (let i = 0; i < next.length; i++) next[i] = p1(level[2 * i], level[2 * i + 1]);
        level = next;
    }
    return { root: level[0], paths };
}

function verifyMerklePath(leaf, index, path, root) {
    let node = leaf;
    for (let d = 0; d < path.length; d++) {
        const bit = (index >> BigInt(d)) & 1n;
        node = bit === 0n ? p1(node, path[d]) : p1(path[d], node);
    }
    return node === root;
}

// The 64 lowercase hex ASCII bytes of authDigest — the message string the TRON
// and ed25519 wallets sign (authdigest_hex_ascii() in the circuit).
const authDigestHexAscii = (authDigest) =>
    Buffer.from(bigToBytes(authDigest, 32).toString('hex'), 'ascii');

const EIP191_PREFIX_32 = Buffer.from('\x19Ethereum Signed Message:\n32', 'binary');
const TIP191_PREFIX_66 = Buffer.from('\x19TRON Signed Message:\n66', 'binary');
const SEP53_PREFIX = Buffer.from('Stellar Signed Message:\n', 'binary');

// The message wraps are the one place where the generator and its own read-back
// check share code, so a wrong prefix would be self-consistent and invisible.
// Pin them to the circuit source instead: parse the C++ byte-array literals and
// require an exact match.
function assertPrefixesMatchCircuit() {
    const src = readFileSync(join(HERE, 'payroll_verification.cpp'), 'utf8');
    const ESCAPES = { n: 0x0a, r: 0x0d, t: 0x09, '0': 0x00, '\\': 0x5c, "'": 0x27 };

    const parseArray = (name) => {
        const m = new RegExp(`${name}\\s*\\[\\s*\\d*\\s*\\]\\s*=\\s*\\{([^}]*)\\}`).exec(src);
        if (!m) throw new Error(`prefix array not found in circuit source: ${name}`);
        return Buffer.from(m[1].split(',').map((tok) => {
            const t = tok.trim();
            if (t.startsWith('0x')) return parseInt(t, 16);
            const ch = /^'(\\?)(.)'$/.exec(t);
            if (!ch) throw new Error(`cannot parse byte literal ${t} in ${name}`);
            return ch[1] ? ESCAPES[ch[2]] : ch[2].charCodeAt(0);
        }));
    };

    for (const [name, ours] of [['EIP191_PREFIX_32', EIP191_PREFIX_32],
                                ['TIP191_PREFIX_66', TIP191_PREFIX_66],
                                ['SEP53_PREFIX', SEP53_PREFIX]]) {
        const theirs = parseArray(name);
        check(theirs.equals(ours),
              `${name} matches the circuit (circuit ${theirs.toString('hex')}, ours ${ours.toString('hex')})`);
    }
}

const SCHEMES = {
    0: { name: 'evm', curve: 'secp256k1' },
    1: { name: 'tron', curve: 'secp256k1' },
    2: { name: 'stellar', curve: 'ed25519' },
    3: { name: 'solana', curve: 'ed25519' },
};

// Reproduce exactly what the wallet signs, per scheme. secp256k1 schemes return
// the 32-byte keccak digest the ECDSA covers (auth_wallet_digest()); ed25519
// schemes return the message bytes handed to eddsa_context::verify().
function authWalletMessage(authDigest, scheme) {
    switch (scheme) {
        case 0:   // EVM: keccak("\x19Ethereum Signed Message:\n32" || 32 raw bytes)
            return keccak256(Buffer.concat([EIP191_PREFIX_32, bigToBytes(authDigest, 32)]));
        case 1:   // TRON: keccak("\x19TRON Signed Message:\n66" || "0x" || 64 hex ASCII)
            return keccak256(Buffer.concat([TIP191_PREFIX_66, Buffer.from('0x', 'ascii'),
                                            authDigestHexAscii(authDigest)]));
        case 2:   // Stellar SEP-53: ed25519 over SHA-256(prefix || 64 hex ASCII)
            return createHash('sha256')
                .update(Buffer.concat([SEP53_PREFIX, authDigestHexAscii(authDigest)]))
                .digest();
        case 3:   // Solana: ed25519 over the raw 64 hex ASCII bytes
            return authDigestHexAscii(authDigest);
        default:
            throw new Error(`unknown sigScheme ${scheme}`);
    }
}

// SEND (op 1), VAULT (op 2) and TRANSFER (op 3) share ONE layout — the circuit's
// unified verifySpend(). The change note is not a distinct argument: it is simply
// the LAST entry of the output arrays, owned by the spender W. send/vault mint no
// receiver notes, so their only output is that change note (nOutputs == 1), and an
// exact-amount spend that leaves no change just has one fewer output (nOutputs == 0
// for send/vault). Transfer carries withdrawAmount == 0.
//
// Owner eligibility and the owner's wallet signature are present for all three ops.
// Only the destination tail at [42] differs: op 1 the payout address (public +
// private), op 2 the vault address (public), op 3 nothing.
//
// `receivers` (op 3 only) is a list of {seed, value}; `changeValue` is derived so
// that sumInputs == withdrawAmount + sumOutputs, which the circuit now enforces for
// every op — including vault, which previously had no value-conservation check.
function buildSpend({ op, scheme, label, walletSeed = `owner-${label}`,
                      authTag = `${label}-auth`, receivers = [],
                      values, leafIndices, insertionHeights, withdrawAmount }) {
    const isVault = op === 2;
    const isTransfer = op === 3;
    const curve = SCHEMES[scheme].curve;
    const owner = curve === 'ed25519' ? ed25519Wallet(walletSeed) : wallet(walletSeed);

    const inputs = values.map((value, i) => {
        const n1 = hashToScalar(`${label}-random1`, i);
        const n2 = hashToScalar(`${label}-random2`, i);
        const commitment = computeCommitment(owner, n1, n2, TOKEN, value);
        return {
            value, n1, n2, commitment,
            leafIndex: leafIndices[i],
            height: insertionHeights[i],
            leaf: commitmentToLeaf(commitment, insertionHeights[i]),
            nullifier: computeNullifier(n2, leafIndices[i]),
        };
    });

    const tree = merkleTree(MERKLE_DEPTH,
                            new Map(inputs.map((n) => [Number(n.leafIndex), n.leaf])));
    for (const n of inputs) {
        n.path = tree.paths.get(Number(n.leafIndex));
        check(verifyMerklePath(n.leaf, n.leafIndex, n.path, tree.root),
              `${label}: merkle path for leaf ${n.leafIndex}`);
    }

    const sumInputs = values.reduce((a, b) => a + b, 0n);

    // Output notes: receiver notes first (op 3 only), then the change note LAST.
    // An exact spend leaves changeValue == 0 and emits no change slot at all.
    const outputs = receivers.map(({ seed, value }, i) => {
        const w = wallet(seed);
        const n1 = hashToScalar(`${label}-out-random1`, i);
        const n2 = hashToScalar(`${label}-out-random2`, i);
        return { w, n1, n2, value, commitment: computeCommitment(w, n1, n2, TOKEN, value) };
    });

    const sumReceivers = outputs.reduce((a, o) => a + o.value, 0n);
    const changeValue = sumInputs - withdrawAmount - sumReceivers;
    check(changeValue >= 0n, `${label}: non-negative change`);

    if (changeValue > 0n) {
        const n1 = hashToScalar(`${label}-change-random1`);
        const n2 = hashToScalar(`${label}-change-random2`);
        outputs.push({ w: owner, n1, n2, value: changeValue, isChange: true,
                       commitment: computeCommitment(owner, n1, n2, TOKEN, changeValue) });
    }

    // Every output note's owner proves eligibility — including the change slot,
    // whose owner is the spender (the circuit re-checks it rather than branching).
    const elig = eligibility(owner);
    const outElig = outputs.map((o) => (o.isChange ? elig : eligibility(o.w)));

    const chainId = scheme === 1 ? 728126428n : 1n;   // TRON mainnet : Ethereum mainnet
    const poolId = 0x8f2a55949038a9610f50fb23b5883af3b4ecb3c3n;
    // op 1: the payout address; op 2: the ERC4626 vault address; op 3: no address.
    const destAddr = isVault ? 0x9c4f10ab27de6031b8e5a04f7d2c98115ae3670bn
                             : 0x1d3f2c7a94b6e05f83c1d7a2e9b4406f5c8a1e33n;

    // op 1 folds the payout ADDRESS *and* the output COMMITMENTS (the change note, so the
    // owner authorizes that too — empty on an exact-amount spend); op 2 folds the vault
    // address alone; op 3 has no address and folds the commitments alone.
    const authDest = isTransfer ? outputs.map((o) => o.commitment)
                   : isVault    ? [destAddr]
                                : [destAddr, ...outputs.map((o) => o.commitment)];
    const authDigest = p1fold([chainId, poolId, TOKEN, withdrawAmount, ...authDest,
                               ...inputs.map((n) => n.nullifier)]);
    const message = authWalletMessage(authDigest, scheme);

    let sigR, sigS;
    if (curve === 'secp256k1') {
        const sig = ecdsaSign(owner.priv, message, authTag);
        check(ecdsaVerify(owner.pub, message, sig), `${label}: owner secp256k1 authorization`);
        check(k1OnCurve(owner.pub), `${label}: owner W on secp256k1`);
        sigR = raw32(sig.r);
        sigS = raw32(sig.s);
    } else {
        // The 64-byte ed25519 signature is Enc(R) || S, little-endian, split
        // across two 32-byte args and rejoined by the circuit.
        const sig = owner.sign(message);
        check(owner.verify(message, sig), `${label}: owner ed25519 authorization`);
        sigR = sig.subarray(0, 32).toString('hex');
        sigS = sig.subarray(32, 64).toString('hex');
    }

    for (const o of outputs)
        check(computeCommitment(o.w, o.n1, o.n2, TOKEN, o.value) === o.commitment,
              `${label}: output commitment`);
    for (const n of inputs)
        check(computeNullifier(n.n2, n.leafIndex) === n.nullifier, `${label}: nullifier`);
    check(sumInputs === withdrawAmount + outputs.reduce((a, o) => a + o.value, 0n),
          `${label}: sum(inputs) == withdrawAmount + sum(outputs)`);

    const cat = (f) => inputs.map(f).join('');
    const catOut = (f) => outputs.map(f).join('');
    const catElig = (f) => outElig.map(f).join('');
    const destHex = be32(destAddr);

    const args = [
        i64(op),                                                 // [1]  operationType
        hex(be32(whitelist.vk.x)),                               // [2]  whitelistVkX
        hex(be32(whitelist.vk.y)),                               // [3]  whitelistVkY
        hex(be32(blacklist.vk.x)),                               // [4]  blacklistVkX
        hex(be32(blacklist.vk.y)),                               // [5]  blacklistVkY
        hex(be32(TOKEN)),                                        // [6]  token            (private)
        i64(inputs.length),                                      // [7]  nInputs
        i64(MERKLE_DEPTH),                                       // [8]  merkleTreeDepth
        hex(be32(tree.root)),                                    // [9]  merkleRoot
        hex(cat((n) => be32(n.nullifier))),                      // [10] nullifiers
        hex(be32(withdrawAmount)),                               // [11] withdrawAmount
        i64(outputs.length),                                     // [12] nOutputs
        hex(catOut((o) => be32(o.commitment))),                  // [13] outputCommitments
        hex(owner.xHex),                                         // [14] ownerWx          (private)
        hex(owner.yHex),                                         // [15] ownerWy          (private)
        hex(cat((n) => be32(n.value))),                          // [16] valueInputs      (private)
        hex(cat((n) => be32(n.n1))),                             // [17] random1Inputs    (private)
        hex(cat((n) => be32(n.n2))),                             // [18] random2Inputs    (private)
        hex(cat((n) => n.path.map(be32).join(''))),              // [19] pathElements     (private)
        hex(cat((n) => be32(n.leafIndex))),                      // [20] leavesIndices    (private)
        hex(cat((n) => be32(n.height))),                         // [21] insertionHeights (private)
        hex(sigHex(elig.wlSig)),                                 // [22] ownerWlSig       (private)
        hex(sigHex(elig.blSig)),                                 // [23] ownerBlSig       (private)
        hex(be32(elig.blLeft)),                                  // [24] ownerBlLeft      (private)
        hex(be32(elig.blRight)),                                 // [25] ownerBlRight     (private)
        hex(be32(elig.blTimestamp)),                             // [26] ownerBlTimestamp (private)
        hex(catOut((o) => o.w.xHex)),                            // [27] receiverWx       (private)
        hex(catOut((o) => o.w.yHex)),                            // [28] receiverWy       (private)
        hex(catOut((o) => be32(o.value))),                       // [29] valueOutputs     (private)
        hex(catOut((o) => be32(o.n1))),                          // [30] random1Outputs   (private)
        hex(catOut((o) => be32(o.n2))),                          // [31] random2Outputs   (private)
        hex(catElig((e) => sigHex(e.wlSig))),                    // [32] receiverWlSigs   (private)
        hex(catElig((e) => sigHex(e.blSig))),                    // [33] receiverBlSigs   (private)
        hex(catElig((e) => be32(e.blLeft))),                     // [34] receiverBlLeft   (private)
        hex(catElig((e) => be32(e.blRight))),                    // [35] receiverBlRight  (private)
        hex(catElig((e) => be32(e.blTimestamp))),                // [36] receiverBlTimestamp (private)
        i64(scheme),                                             // [37] sigScheme
        hex(be32(chainId)),                                      // [38] chainId
        hex(be32(poolId)),                                       // [39] poolId
        hex(sigR),                                               // [40] ownerSigR        (private)
        hex(sigS),                                               // [41] ownerSigS        (private)
    ];
    // Destination tail: op 1 public + private address, op 2 public address, op 3 none.
    if (!isTransfer) args.push(hex(destHex));                    // [42] receiverAddrPublic / vaultAddr
    if (op === 1) args.push(hex(destHex));                       // [43] receiverAddrPrivate

    const privateArgv = [6, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
                         27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 40, 41];
    if (op === 1) privateArgv.push(43);
    return { args, privateIndices: privateArgv, privateArgv, op, scheme };
}


// ============================================================================
// READ-BACK VERIFICATION
//
// Re-walk the circuit's own logic against the serialised args — parsing bytes
// back out of the JSON exactly as main() does — so that an arg-ordering,
// concatenation or limb-split mistake cannot slip through just because the
// in-memory scenario was self-consistent.
// ============================================================================

// argv[k] -> the bytes of that arg (args[] is 0-based, argv is 1-based).
function argBytes(args, k) {
    const a = args[k - 1];
    if (a === undefined) throw new Error(`missing argv[${k}]`);
    if ('i64' in a) return Buffer.from(BigInt(a.i64).toString(16).padStart(16, '0'), 'hex').reverse();
    return Buffer.from(a.hex, 'hex');
}
const argInt = (args, k) => Number(argBytes(args, k).readUInt32LE(0));      // reinterpret_cast<int*>
const argFe = (args, k) => bytesToBig(argBytes(args, k));                   // set_bytes_big(argv, len)
// A 32-byte-per-element array arg.
function argArray(args, k, count, stride = 32) {
    const b = argBytes(args, k);
    if (b.length !== count * stride)
        throw new Error(`argv[${k}]: expected ${count * stride} bytes, got ${b.length}`);
    return Array.from({ length: count }, (_, i) => b.subarray(i * stride, (i + 1) * stride));
}
// read_pub_limbs: two 128-bit halves of each big-endian coordinate.
const limbsOf = (xb, yb) => [
    bytesToBig(xb.subarray(0, 16)), bytesToBig(xb.subarray(16, 32)),
    bytesToBig(yb.subarray(0, 16)), bytesToBig(yb.subarray(16, 32)),
];
const readSig = (b) => ({
    R: { x: bytesToBig(b.subarray(0, 32)), y: bytesToBig(b.subarray(32, 64)) },
    s: bytesToBig(b.subarray(64, 96)),
});

// verify_eligibility() against the serialised witnesses.
function checkEligibilityArgs(label, wlVk, blVk, hPub, wlSig, blSig, blLeft, blRight, blTs) {
    check(eddsaVerify(wlSig, wlVk, hPub), `${label}: whitelist eddsa_verify`);
    check(blLeft < hPub && hPub < blRight, `${label}: blLeft < H(W) < blRight`);
    const blMsg = p1fold([blLeft, blRight, blTs]);
    check(eddsaVerify(blSig, blVk, blMsg), `${label}: blacklist eddsa_verify`);
}

function verifyFundArgs(args) {
    check(argInt(args, 1) === 0, 'readback fund: operationType == 0');
    const wlVk = { x: argFe(args, 2), y: argFe(args, 3) };
    const blVk = { x: argFe(args, 4), y: argFe(args, 5) };
    const token = argFe(args, 6);
    const n = argInt(args, 7);
    const fundAmount = argFe(args, 8);

    const commitments = argArray(args, 9, n).map(bytesToBig);
    const wx = argArray(args, 10, n), wy = argArray(args, 11, n);
    const values = argArray(args, 12, n).map(bytesToBig);
    const r1 = argArray(args, 13, n).map(bytesToBig);
    const r2 = argArray(args, 14, n).map(bytesToBig);
    const wlSigs = argArray(args, 15, n, 96).map(readSig);
    const blSigs = argArray(args, 16, n, 96).map(readSig);
    const blL = argArray(args, 17, n).map(bytesToBig);
    const blR = argArray(args, 18, n).map(bytesToBig);
    const blT = argArray(args, 19, n).map(bytesToBig);

    let sum = 0n;
    for (let i = 0; i < n; i++) {
        const l = limbsOf(wx[i], wy[i]);
        const npk = p1fold([...l, r1[i], r2[i]]);
        check(p1fold([npk, token, values[i]]) === commitments[i],
              `readback fund: output ${i} commitment`);
        checkEligibilityArgs(`readback fund: receiver ${i}`, wlVk, blVk, p1fold(l),
                             wlSigs[i], blSigs[i], blL[i], blR[i], blT[i]);
        sum += values[i];
    }
    check(sum === fundAmount, 'readback fund: sum(valueOutputs) == fundAmount');
}

// SEND (op 1), VAULT (op 2) and TRANSFER (op 3) — one unified readback, mirroring
// the circuit's verifySpend(). The change note is the last output slot, not a
// separate argument, so there is nothing op-specific here except the [42]/[43]
// destination tail and what gets folded into authDigest.
function verifySpendArgs(args, label) {
    const op = argInt(args, 1);
    check(op === 1 || op === 2 || op === 3, `readback ${label}: operationType is 1, 2 or 3`);
    const isTransfer = op === 3;
    const wlVk = { x: argFe(args, 2), y: argFe(args, 3) };
    const blVk = { x: argFe(args, 4), y: argFe(args, 5) };
    const token = argFe(args, 6);
    const nIn = argInt(args, 7);
    const depth = argInt(args, 8);
    const root = argFe(args, 9);
    const nullifiers = argArray(args, 10, nIn).map(bytesToBig);
    const withdrawAmount = argFe(args, 11);
    const nOut = argInt(args, 12);
    const outCommitments = argArray(args, 13, nOut).map(bytesToBig);

    const wxB = argBytes(args, 14), wyB = argBytes(args, 15);
    const l = limbsOf(wxB, wyB);

    const values = argArray(args, 16, nIn).map(bytesToBig);
    const r1 = argArray(args, 17, nIn).map(bytesToBig);
    const r2 = argArray(args, 18, nIn).map(bytesToBig);
    const paths = argArray(args, 19, nIn, 32 * depth)
        .map((p) => Array.from({ length: depth }, (_, j) => bytesToBig(p.subarray(j * 32, j * 32 + 32))));
    const leafIdx = argArray(args, 20, nIn).map(bytesToBig);
    const heights = argArray(args, 21, nIn).map(bytesToBig);

    // Owner eligibility — uniform across send, vault AND transfer.
    checkEligibilityArgs(`readback ${label}: owner`, wlVk, blVk, p1fold(l),
                         readSig(argBytes(args, 22)), readSig(argBytes(args, 23)),
                         argFe(args, 24), argFe(args, 25), argFe(args, 26));

    // verify_inputs(): commitment -> leaf -> merkle membership -> nullifier.
    let sumInputs = 0n;
    for (let i = 0; i < nIn; i++) {
        const npk = p1fold([...l, r1[i], r2[i]]);
        const leaf = commitmentToLeaf(p1fold([npk, token, values[i]]), heights[i]);
        check(verifyMerklePath(leaf, leafIdx[i], paths[i], root),
              `readback ${label}: input ${i} merkle membership`);
        check(p1fold([r2[i], leafIdx[i]]) === nullifiers[i],
              `readback ${label}: input ${i} nullifier`);
        sumInputs += values[i];
    }

    // Output notes: receivers (op 3) and/or the change note, all in one array.
    const wx = argArray(args, 27, nOut), wy = argArray(args, 28, nOut);
    const outValues = argArray(args, 29, nOut).map(bytesToBig);
    const or1 = argArray(args, 30, nOut).map(bytesToBig);
    const or2 = argArray(args, 31, nOut).map(bytesToBig);
    const wlSigs = argArray(args, 32, nOut, 96).map(readSig);
    const blSigs = argArray(args, 33, nOut, 96).map(readSig);
    const blL = argArray(args, 34, nOut).map(bytesToBig);
    const blR = argArray(args, 35, nOut).map(bytesToBig);
    const blT = argArray(args, 36, nOut).map(bytesToBig);

    let sumOutputs = 0n;
    for (let i = 0; i < nOut; i++) {
        const ol = limbsOf(wx[i], wy[i]);
        const npk = p1fold([...ol, or1[i], or2[i]]);
        check(p1fold([npk, token, outValues[i]]) === outCommitments[i],
              `readback ${label}: output ${i} commitment`);
        checkEligibilityArgs(`readback ${label}: output ${i} owner`, wlVk, blVk, p1fold(ol),
                             wlSigs[i], blSigs[i], blL[i], blR[i], blT[i]);
        sumOutputs += outValues[i];
    }

    // Value conservation now applies to EVERY spend op, vault included.
    check(sumInputs === withdrawAmount + sumOutputs,
          `readback ${label}: sum(inputs) == withdrawAmount + sum(outputs)`);

    // The change note, when present, is the last output slot and is owned by the
    // spender — so its W limbs must equal the owner's.
    if (nOut > 0 && !isTransfer)
        check(limbsOf(wx[nOut - 1], wy[nOut - 1]).join(',') === l.join(','),
              `readback ${label}: change note owned by the spender`);

    // Destination tail and authDigest fold.
    let authDest;
    if (isTransfer) {
        check(args.length === 41, `readback ${label}: transfer ends at argv[41]`);
        authDest = outCommitments;                 // op 3 binds the output notes
    } else if (op === 2) {
        check(args.length === 42, `readback ${label}: vault ends at argv[42]`);
        authDest = [argFe(args, 42)];              // vault address
    } else {
        check(args.length === 43, `readback ${label}: send ends at argv[43]`);
        check(argBytes(args, 42).equals(argBytes(args, 43)),
              `readback ${label}: receiverAddrPublic == receiverAddrPrivate`);
        authDest = [argFe(args, 42), ...outCommitments];   // payout address, then the change note
    }

    // Owner authorization over the wrapped authDigest — uniform across all 3 ops.
    const scheme = argInt(args, 37);
    check(SCHEMES[scheme] !== undefined, `readback ${label}: known sigScheme`);
    const authDigest = p1fold([argFe(args, 38), argFe(args, 39), token, withdrawAmount,
                               ...authDest, ...nullifiers]);
    const message = authWalletMessage(authDigest, scheme);
    const sigR = argBytes(args, 40), sigS = argBytes(args, 41);

    if (SCHEMES[scheme].curve === 'secp256k1') {
        const pub = { x: bytesToBig(wxB), y: bytesToBig(wyB) };
        check(k1OnCurve(pub), `readback ${label}: ownerW on secp256k1`);
        check(ecdsaVerify(pub, message, { r: bytesToBig(sigR), s: bytesToBig(sigS) }),
              `readback ${label}: owner secp256k1 authorization (${SCHEMES[scheme].name})`);
    } else {
        // Rebuild the compressed pubkey exactly as ed25519_compress() does, then
        // verify with Node's ed25519 — an implementation independent of ours.
        const enc = ed25519Compress(bytesToBig(wxB), bytesToBig(wyB));
        const spki = Buffer.concat([SPKI_ED25519, enc]);
        const pubKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
        check(edVerify(null, Buffer.from(message), pubKey, Buffer.concat([sigR, sigS])),
              `readback ${label}: owner ed25519 authorization (${SCHEMES[scheme].name})`);
    }
}

// Every private witness must be marked private, and nothing public may be.
function verifyPrivateIndices({ args, privateIndices }, expectedPrivate, label) {
    const got = [...privateIndices].sort((a, b) => a - b).join(',');
    const want = [...expectedPrivate].sort((a, b) => a - b).join(',');
    check(got === want, `${label}: private-indices (got [${got}] want [${want}])`);
    // argv-numbered, so 1..args.length
    check(privateIndices.every((i) => i >= 1 && i <= args.length),
          `${label}: private-indices in range`);
}

// ============================================================================
// Emit
// ============================================================================

function render({ args, privateIndices }) {
    const lines = args.map((a) => '  ' + JSON.stringify(a));
    return [
        '{',
        '  "program": "payroll_verification.wasm",',
        '  "shader-path": "shader",',
        '  "packing": 16384,',
        `  "private-indices": [${privateIndices.join(', ')}],`,
        '  "args": [',
        lines.join(',\n'),
        '  ]',
        '}',
        '',
    ].join('\n');
}

const checkOnly = process.argv.includes('--check');

// Each vector: build it, then re-verify it from its own serialised args.
const VECTORS = [
    {
        file: 'test_disburse.json',
        describe: 'FUND (op 0), 2 outputs',
        build: () => buildFund(),
        verify: (v) => {
            verifyFundArgs(v.args);
            verifyPrivateIndices(v, [6, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19], 'fund');
        },
    },
    // SEND (op 1) across all four wallet schemes: 3 inputs, one change output.
    ...[
        ['test_send.json', 0, 'EVM secp256k1', 'send', 'owner', 'owner-auth'],
        ['test_send_tron.json', 1, 'TRON secp256k1', 'send-tron'],
        ['test_send_stellar.json', 2, 'Stellar ed25519', 'send-stellar'],
        ['test_send_solana.json', 3, 'Solana ed25519', 'send-solana'],
    ].map(([file, scheme, schemeName, label, walletSeed, authTag]) => ({
        file,
        describe: `SEND (op 1, ${schemeName}), 3 inputs -> change`,
        build: () => buildSpend({
            op: 1, scheme, label, walletSeed, authTag,
            values: [20000n, 20000n, 20000n],
            leafIndices: [107n, 105n, 109n],
            insertionHeights: [8123456n, 8123460n, 8123512n],
            withdrawAmount: 10000n,
        }),
        verify: (v) => {
            verifySpendArgs(v.args, label);
            verifyPrivateIndices(v, v.privateArgv, label);
        },
    })),
    // Exact-amount send: the whole balance leaves the pool, so there is no change
    // note and nOutputs == 0 — the unified layout's degenerate case.
    {
        file: 'test_send_exact.json',
        describe: 'SEND (op 1, EVM secp256k1), exact spend -> 0 outputs',
        build: () => buildSpend({
            op: 1, scheme: 0, label: 'send-exact',
            values: [12500n, 7500n],
            leafIndices: [31n, 64n],
            insertionHeights: [8140100n, 8140180n],
            withdrawAmount: 20000n,
        }),
        verify: (v) => {
            verifySpendArgs(v.args, 'send-exact');
            verifyPrivateIndices(v, v.privateArgv, 'send-exact');
        },
    },
    {
        file: 'test_vault.json',
        describe: 'VAULT (op 2, EVM secp256k1), 2 inputs -> change',
        build: () => buildSpend({
            op: 2, scheme: 0, label: 'vault',
            values: [25000n, 15000n],
            leafIndices: [42n, 77n],
            insertionHeights: [8200100n, 8200140n],
            withdrawAmount: 30000n,
        }),
        verify: (v) => {
            verifySpendArgs(v.args, 'vault');
            verifyPrivateIndices(v, v.privateArgv, 'vault');
        },
    },
    // TRANSFER (op 3): withdrawAmount == 0; outputs are the receiver notes plus
    // the change note appended last.
    {
        file: 'test_transfer.json',
        describe: 'TRANSFER (op 3), 2 inputs -> 2 receivers + change',
        build: () => buildSpend({
            op: 3, scheme: 0, label: 'transfer',
            values: [30000n, 30000n],
            leafIndices: [12n, 96n],
            insertionHeights: [8301000n, 8301044n],
            withdrawAmount: 0n,
            receivers: [{ seed: 'transfer-recv-a', value: 25000n },
                        { seed: 'transfer-recv-b', value: 20000n }],
        }),
        verify: (v) => {
            verifySpendArgs(v.args, 'transfer');
            verifyPrivateIndices(v, v.privateArgv, 'transfer');
        },
    },
];

assertPrefixesMatchCircuit();

const built = VECTORS.map((v) => {
    const result = v.build();
    console.log(`${v.describe.padEnd(46)} -> ${v.file} (${result.args.length} args)`);
    v.verify(result);
    return { ...v, result };
});

if (failures > 0) {
    console.error(`\n${failures} self-check failure(s); nothing written.`);
    process.exit(1);
}
console.log(`\nall self-checks passed (${built.length} vectors)`);

if (!checkOnly) {
    for (const v of built) writeFileSync(join(HERE, v.file), render(v.result));
    console.log(`wrote ${built.length} files`);
}
