package main

import "github.com/consensys/gnark/frontend"

// FIPS 180-4 SHA-512 round constants, also used by Go crypto/sha512.
var sha512K = [...]uint64{
	0x428a2f98d728ae22,
	0x7137449123ef65cd,
	0xb5c0fbcfec4d3b2f,
	0xe9b5dba58189dbbc,
	0x3956c25bf348b538,
	0x59f111f1b605d019,
	0x923f82a4af194f9b,
	0xab1c5ed5da6d8118,
	0xd807aa98a3030242,
	0x12835b0145706fbe,
	0x243185be4ee4b28c,
	0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f,
	0x80deb1fe3b1696b1,
	0x9bdc06a725c71235,
	0xc19bf174cf692694,
	0xe49b69c19ef14ad2,
	0xefbe4786384f25e3,
	0x0fc19dc68b8cd5b5,
	0x240ca1cc77ac9c65,
	0x2de92c6f592b0275,
	0x4a7484aa6ea6e483,
	0x5cb0a9dcbd41fbd4,
	0x76f988da831153b5,
	0x983e5152ee66dfab,
	0xa831c66d2db43210,
	0xb00327c898fb213f,
	0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2,
	0xd5a79147930aa725,
	0x06ca6351e003826f,
	0x142929670a0e6e70,
	0x27b70a8546d22ffc,
	0x2e1b21385c26c926,
	0x4d2c6dfc5ac42aed,
	0x53380d139d95b3df,
	0x650a73548baf63de,
	0x766a0abb3c77b2a8,
	0x81c2c92e47edaee6,
	0x92722c851482353b,
	0xa2bfe8a14cf10364,
	0xa81a664bbc423001,
	0xc24b8b70d0f89791,
	0xc76c51a30654be30,
	0xd192e819d6ef5218,
	0xd69906245565a910,
	0xf40e35855771202a,
	0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8,
	0x1e376c085141ab53,
	0x2748774cdf8eeb99,
	0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63,
	0x4ed8aa4ae3418acb,
	0x5b9cca4f7763e373,
	0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc,
	0x78a5636f43172f60,
	0x84c87814a1f0ab72,
	0x8cc702081a6439ec,
	0x90befffa23631e28,
	0xa4506cebde82bde9,
	0xbef9a3f7b2c67915,
	0xc67178f2e372532b,
	0xca273eceea26619c,
	0xd186b8c721c0c207,
	0xeada7dd6cde0eb1e,
	0xf57d4f7fee6ed178,
	0x06f067aa72176fba,
	0x0a637dc5a2c898a6,
	0x113f9804bef90dae,
	0x1b710b35131c471b,
	0x28db77f523047d84,
	0x32caab7b40c72493,
	0x3c9ebe0a15c9bebc,
	0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6,
	0x597f299cfc657e2a,
	0x5fcb6fab3ad6faec,
	0x6c44198c4a475817,
}

type word64 [64]frontend.Variable

func wordConst(v uint64) (w word64) {
	for i := range w {
		w[i] = (v >> i) & 1
	}
	return
}
func xorWord(api frontend.API, a, b word64) (w word64) {
	for i := range w {
		w[i] = api.Xor(a[i], b[i])
	}
	return
}
func xor3Word(api frontend.API, a, b, c word64) word64 { return xorWord(api, xorWord(api, a, b), c) }
func rorWord(a word64, n int) (w word64) {
	for i := range w {
		w[i] = a[(i+n)%64]
	}
	return
}
func shrWord(a word64, n int) (w word64) {
	for i := range w {
		if i+n < 64 {
			w[i] = a[i+n]
		} else {
			w[i] = 0
		}
	}
	return
}
func sumWords(api frontend.API, ws ...word64) frontend.Variable {
	var sum frontend.Variable = 0
	for _, w := range ws {
		sum = api.Add(sum, api.FromBinary(w[:]...))
	}
	return sum
}

// A sum of at most count 64-bit words is below count*2^64, far below Fr.
func reduceWord(api frontend.API, sum frontend.Variable, count int) (out word64) {
	n := 64
	for x := count - 1; x > 0; x >>= 1 {
		n++
	}
	bits := api.ToBinary(sum, n)
	copy(out[:], bits[:64])
	return
}
func addWord(api frontend.API, ws ...word64) word64 {
	return reduceWord(api, sumWords(api, ws...), len(ws))
}

func chWord(api frontend.API, e, f, g word64) (out word64) {
	for i := range out {
		out[i] = api.Select(e[i], f[i], g[i])
	}
	return
}
func majWord(api frontend.API, a, b, c word64) (out word64) {
	for i := range out {
		ab := api.Mul(a[i], b[i])
		out[i] = api.Add(ab, api.Mul(c[i], api.Sub(api.Add(a[i], b[i]), api.Mul(2, ab))))
	}
	return
}

// sha512Fixed96 receives 96 bytes as byte-local little-endian bits. The digest
// is returned as 64 bytes in normal SHA order, each byte again little-endian bits.
// All input bits are already Boolean. No lookup, commitment or unconstrained
// hash hint is used: every Boolean round and modular word addition is constrained.
func sha512Fixed96(api frontend.API, input []frontend.Variable) []frontend.Variable {
	if len(input) != 96*8 {
		panic("SHA512 input must be exactly 96 bytes")
	}
	padded := make([]frontend.Variable, 128*8)
	for i := range padded {
		padded[i] = 0
	}
	copy(padded, input)
	padded[96*8+7] = 1
	// 768-bit message length, encoded as 128-bit big-endian integer at the tail.
	padded[126*8] = 1
	padded[126*8+1] = 1
	var w [80]word64
	for i := 0; i < 16; i++ {
		for b := 0; b < 8; b++ {
			for j := 0; j < 8; j++ {
				w[i][8*b+j] = padded[(8*i+7-b)*8+j]
			}
		}
	}
	for i := 16; i < 80; i++ {
		s0 := xor3Word(api, rorWord(w[i-15], 1), rorWord(w[i-15], 8), shrWord(w[i-15], 7))
		s1 := xor3Word(api, rorWord(w[i-2], 19), rorWord(w[i-2], 61), shrWord(w[i-2], 6))
		w[i] = addWord(api, w[i-16], s0, w[i-7], s1)
	}
	iv := [8]uint64{0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179}
	var initial [8]word64
	for i := range iv {
		initial[i] = wordConst(iv[i])
	}
	h := initial
	for i := 0; i < 80; i++ {
		s1 := xor3Word(api, rorWord(h[4], 14), rorWord(h[4], 18), rorWord(h[4], 41))
		t1 := sumWords(api, h[7], s1, chWord(api, h[4], h[5], h[6]), wordConst(sha512K[i]), w[i])
		s0 := xor3Word(api, rorWord(h[0], 28), rorWord(h[0], 34), rorWord(h[0], 39))
		t2 := sumWords(api, s0, majWord(api, h[0], h[1], h[2]))
		// T1 and T2 only feed additions. Retain their integer sums and
		// decompose the two output words once; reduction mod2^64 commutes
		// with addition. The largest sum has seven 64-bit terms (<2^67).
		h = [8]word64{reduceWord(api, api.Add(t1, t2), 7), h[0], h[1], h[2], reduceWord(api, api.Add(api.FromBinary(h[3][:]...), t1), 6), h[4], h[5], h[6]}
	}
	out := make([]frontend.Variable, 512)
	for i := 0; i < 8; i++ {
		v := addWord(api, initial[i], h[i])
		for b := 0; b < 8; b++ {
			for j := 0; j < 8; j++ {
				out[(8*i+b)*8+j] = v[(7-b)*8+j]
			}
		}
	}
	return out
}
