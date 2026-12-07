// Copyright (C) 2023-2026 Ligero, Inc. Licensed under Apache-2.0.
package main

import (
	"encoding/binary"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
)

const PoseidonDomainPublicInputs uint64 = 0x4c475031494e50

// Original Poseidon (Poseidon1): BN254 Fr, t=5, rate=4, alpha=5,
// RF=8, RP=60. These are the existing Ligetron SDK parameters.
var poseidon1RoundConstants [340]fr.Element
var poseidon1MDS [25]fr.Element
var poseidon1RoundConstantIntegers [340]*big.Int
var poseidon1MDSIntegers [25]*big.Int

func init() {
	for i, s := range poseidon1RoundConstantStrings {
		if _, err := poseidon1RoundConstants[i].SetString(s); err != nil {
			panic(err)
		}
		poseidon1RoundConstantIntegers[i] = new(big.Int)
		poseidon1RoundConstants[i].BigInt(poseidon1RoundConstantIntegers[i])
	}
	for i, s := range poseidon1MDSStrings {
		if _, err := poseidon1MDS[i].SetString(s); err != nil {
			panic(err)
		}
		poseidon1MDSIntegers[i] = new(big.Int)
		poseidon1MDS[i].BigInt(poseidon1MDSIntegers[i])
	}
}

func Poseidon1PermuteNative(state *[5]fr.Element) {
	for round := 0; round < 68; round++ {
		for i := range state {
			state[i].Add(&state[i], &poseidon1RoundConstants[5*round+i])
		}
		active := 1
		if round < 4 || round >= 64 {
			active = 5
		}
		for i := 0; i < active; i++ {
			var sq, fourth fr.Element
			sq.Square(&state[i])
			fourth.Square(&sq)
			state[i].Mul(&state[i], &fourth)
		}
		var next [5]fr.Element
		for i := range next {
			for j := range state {
				var term fr.Element
				term.Mul(&state[j], &poseidon1MDS[5*i+j])
				next[i].Add(&next[i], &term)
			}
		}
		*state = next
	}
}

// Poseidon1Permute is the exact unoptimized round specification. Linear MDS
// expressions are compressed by gnark's R1CS builder when advantageous.
func Poseidon1Permute(api frontend.API, state *[5]frontend.Variable) {
	if vortexUseGKR {
		vortexPermute(api, state)
		return
	}
	for round := 0; round < 68; round++ {
		for i := range state {
			state[i] = api.Add(state[i], poseidon1RoundConstantIntegers[5*round+i])
		}
		active := 1
		if round < 4 || round >= 64 {
			active = 5
		}
		for i := 0; i < active; i++ {
			sq := api.Mul(state[i], state[i])
			fourth := api.Mul(sq, sq)
			state[i] = api.Mul(fourth, state[i])
		}
		var next [5]frontend.Variable
		for i := range next {
			next[i] = 0
			for j := range state {
				next[i] = api.Add(next[i], api.Mul(state[j], poseidon1MDSIntegers[5*i+j]))
			}
		}
		*state = next
	}
}

// Domain-separated padded rate-four sponge. Padding always appends a field 1,
// followed by zero fields to complete a block. Capacity is initialized to domain.
func Poseidon1HashNative(domain uint64, inputs []fr.Element) fr.Element {
	var state [5]fr.Element
	state[4].SetUint64(domain)
	position := 0
	for i := range inputs {
		state[position].Add(&state[position], &inputs[i])
		position++
		if position == 4 {
			Poseidon1PermuteNative(&state)
			position = 0
		}
	}
	var one fr.Element
	one.SetOne()
	state[position].Add(&state[position], &one)
	Poseidon1PermuteNative(&state)
	return state[0]
}

func Poseidon1Hash(api frontend.API, domain uint64, inputs []frontend.Variable) frontend.Variable {
	state := [5]frontend.Variable{0, 0, 0, 0, domain}
	position := 0
	for _, value := range inputs {
		state[position] = api.Add(state[position], value)
		position++
		if position == 4 {
			Poseidon1Permute(api, &state)
			position = 0
		}
	}
	state[position] = api.Add(state[position], 1)
	Poseidon1Permute(api, &state)
	return state[0]
}

// Byte encoding is injective: byte length, then 31-byte little-endian chunks.
// Every chunk is <2^248<Fr; no field reduction is used to encode bytes.
func Poseidon1HashBytesNative(domain uint64, data []byte) fr.Element {
	fields := make([]fr.Element, 1, 1+(len(data)+30)/31)
	fields[0].SetUint64(uint64(len(data)))
	for offset := 0; offset < len(data); offset += 31 {
		end := offset + 31
		if end > len(data) {
			end = len(data)
		}
		var canonical [32]byte
		for j, b := range data[offset:end] {
			canonical[31-j] = b
		}
		var v fr.Element
		if err := v.SetBytesCanonical(canonical[:]); err != nil {
			panic(err)
		}
		fields = append(fields, v)
	}
	return Poseidon1HashNative(domain, fields)
}

// Dedicated two-to-one Merkle compression uses one permutation and a separate
// domain. It is deliberately distinct from the padded variable-length sponge.
func Poseidon1CompressNative(left, right fr.Element, domain uint64) fr.Element {
	state := [5]fr.Element{left, right, {}, {}, {}}
	state[4].SetUint64(domain)
	Poseidon1PermuteNative(&state)
	return state[0]
}

func Poseidon1Compress(api frontend.API, left, right frontend.Variable, domain uint64) frontend.Variable {
	state := [5]frontend.Variable{left, right, 0, 0, domain}
	Poseidon1Permute(api, &state)
	return state[0]
}

// Canonical little-endian field bytes are useful for protocol artifact fixtures.
func poseidon1LittleEndianBytes(v fr.Element) [32]byte {
	be := v.Bytes()
	var le [32]byte
	for i := range be {
		le[i] = be[31-i]
	}
	return le
}

// Keep binary and big.Int imports local to this primitive for users that need
// exactly the native canonical low-word/modulo interpretation of a digest.
func Poseidon1DigestMod(v fr.Element, modulus uint64) uint64 {
	if modulus == 0 {
		panic("zero Poseidon digest modulus")
	}
	var integer, divisor big.Int
	v.BigInt(&integer)
	divisor.SetUint64(modulus)
	integer.Mod(&integer, &divisor)
	return integer.Uint64()
}

func Poseidon1DigestLow64(v fr.Element) uint64 {
	b := v.Bytes()
	return binary.BigEndian.Uint64(b[24:])
}
