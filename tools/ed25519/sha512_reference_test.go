package main

import "github.com/consensys/gnark/frontend"

// Retained pre-optimization implementation for differential constraint tests.
func sha512Fixed96Reference(api frontend.API, input []frontend.Variable) []frontend.Variable {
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
		t1 := addWord(api, h[7], s1, chWord(api, h[4], h[5], h[6]), wordConst(sha512K[i]), w[i])
		s0 := xor3Word(api, rorWord(h[0], 28), rorWord(h[0], 34), rorWord(h[0], 39))
		t2 := addWord(api, s0, majWord(api, h[0], h[1], h[2]))
		h = [8]word64{addWord(api, t1, t2), h[0], h[1], h[2], addWord(api, h[3], t1), h[4], h[5], h[6]}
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
