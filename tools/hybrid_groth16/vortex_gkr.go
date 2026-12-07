package main

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/gkr"
	"github.com/consensys/gnark/std/gkrapi"
	"os"
)

var vortexUseGKR bool
var vortexGKR *gkrapi.Circuit
var vortexIns, vortexOuts [5]gkr.Variable

func vortexPermute(api frontend.API, state *[5]frontend.Variable) {
	if vortexGKR == nil {
		var err error
		vortexGKR, vortexIns, vortexOuts, err = makeGKR(api)
		if err != nil {
			panic(err)
		}
	}
	in := make(map[gkr.Variable]frontend.Variable, 5)
	for j := range state {
		in[vortexIns[j]] = state[j]
	}
	out, err := vortexGKR.AddInstance(in)
	if err != nil {
		panic(err)
	}
	for j := range state {
		state[j] = out[vortexOuts[j]]
	}
}
func makeGKR(api frontend.API) (*gkrapi.Circuit, [5]gkr.Variable, [5]gkr.Variable, error) {
	ga, err := gkrapi.New(api)
	if err != nil {
		return nil, [5]gkr.Variable{}, [5]gkr.Variable{}, err
	}
	var ins, state [5]gkr.Variable
	for j := range state {
		state[j] = ga.NewInput()
		ins[j] = state[j]
	}
	for r := 0; r < 68; r++ {
		active := 1
		if r < 4 || r >= 64 {
			active = 5
		}
		for j := 0; j < active; j++ {
			rc := poseidon1RoundConstantIntegers[5*r+j]
			state[j] = ga.Gate(func(a gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
				v := a.Add(x[0], rc)
				vv := a.Mul(v, v)
				return a.Mul(a.Mul(vv, vv), v)
			}, state[j])
		}
		var next [5]gkr.Variable
		for j := 0; j < 5; j++ {
			row := j
			round := r
			count := active
			next[j] = ga.Gate(func(a gkr.GateAPI, x ...frontend.Variable) frontend.Variable {
				var sum frontend.Variable = 0
				for k := 0; k < 5; k++ {
					v := x[k]
					if k >= count {
						v = a.Add(v, poseidon1RoundConstantIntegers[5*round+k])
					}
					sum = a.Add(sum, a.Mul(v, poseidon1MDSIntegers[5*row+k]))
				}
				return sum
			}, state[:]...)
		}
		state = next
	}
	ga.Export(state[:]...)
	hashName := os.Getenv("GKR_HASH")
	if hashName == "" {
		hashName = "MIMC"
	}
	gc, err := ga.Compile(hashName) // default binds every I/O via gnark multicommit
	return gc, ins, state, err
}
