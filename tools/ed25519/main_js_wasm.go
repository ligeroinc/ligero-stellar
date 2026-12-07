//go:build js && wasm

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"syscall/js"
	"time"

	"github.com/consensys/gnark/logger"
)

var browserGenerator *generator
var browserBusy bool
var browserFunctions []js.Func

func browserJSON(value js.Value) ([]byte, error) {
	if value.Type() == js.TypeString {
		return []byte(value.String()), nil
	}
	if value.InstanceOf(js.Global().Get("Uint8Array")) {
		return browserBytes(value)
	}
	if value.Type() != js.TypeObject || value.IsNull() {
		return nil, fmt.Errorf("expected a JSON object, string, or Uint8Array")
	}
	return []byte(js.Global().Get("JSON").Call("stringify", value).String()), nil
}

func browserBytes(value js.Value) ([]byte, error) {
	if value.Type() != js.TypeObject || value.IsNull() || !value.InstanceOf(js.Global().Get("Uint8Array")) {
		return nil, fmt.Errorf("artifact must be a Uint8Array")
	}
	n := value.Get("byteLength").Int()
	if n <= 0 || n > 1<<30 {
		return nil, fmt.Errorf("empty or oversized artifact")
	}
	b := make([]byte, n)
	if js.CopyBytesToGo(b, value) != n {
		return nil, fmt.Errorf("incomplete artifact copy")
	}
	return b, nil
}

// Every public operation returns a Promise. Run the Go module in a dedicated
// Web Worker: Wasm arithmetic itself still runs on that worker's CPU thread.
func browserOperation(fn func(js.Value) (any, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		var input js.Value
		if len(args) == 1 {
			input = args[0]
		}
		executor := js.FuncOf(func(_ js.Value, callbacks []js.Value) any {
			resolve, reject := callbacks[0], callbacks[1]
			if len(args) != 1 || browserBusy {
				reject.Invoke(js.Global().Get("Error").New("expected one argument and no concurrent witness operation"))
				return nil
			}
			browserBusy = true
			go func() {
				defer func() {
					browserBusy = false
					if p := recover(); p != nil {
						reject.Invoke(js.Global().Get("Error").New(fmt.Sprint(p)))
					}
				}()
				result, err := fn(input)
				if err != nil {
					reject.Invoke(js.Global().Get("Error").New(err.Error()))
					return
				}
				resolve.Invoke(result)
			}()
			return nil
		})
		promise := js.Global().Get("Promise").New(executor)
		executor.Release()
		return promise
	})
}

func browserPreload(value js.Value) (any, error) {
	if browserGenerator != nil {
		return nil, fmt.Errorf("Ed25519 witness generator is already preloaded")
	}
	started := time.Now()
	var a GeneratorArtifacts
	var err error
	if a.Metadata, err = browserJSON(value.Get("metadata")); err != nil {
		return nil, err
	}
	for _, item := range []struct {
		name string
		data *[]byte
	}{
		{"source", &a.Source}, {"plan", &a.Plan}, {"program", &a.Program},
	} {
		if *item.data, err = browserBytes(value.Get(item.name)); err != nil {
			return nil, fmt.Errorf("%s: %w", item.name, err)
		}
	}
	copySeconds := time.Since(started).Seconds()
	g, err := loadGeneratorArtifacts(a)
	if err != nil {
		return nil, err
	}
	a = GeneratorArtifacts{}
	debug.FreeOSMemory()
	browserGenerator = g
	order := make([]any, len(publicOrder))
	for i, key := range publicOrder {
		order[i] = key
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	return map[string]any{"ready": true, "circuitSha256": g.metadata.CircuitSHA256,
		"witnessWires": g.metadata.WitnessWires, "publicOrder": order,
		"timings": map[string]any{"preload_seconds": time.Since(started).Seconds(), "artifact_copy_seconds": copySeconds,
			"go_heap_bytes": float64(memory.HeapAlloc), "go_heap_sys_bytes": float64(memory.HeapSys)}}, nil
}

func browserGenerate(value js.Value) (any, error) {
	if browserGenerator == nil {
		return nil, fmt.Errorf("preload the fixed Ed25519 circuit first")
	}
	started := time.Now()
	b, err := browserJSON(value)
	if err != nil {
		return nil, err
	}
	var input Input
	if err = json.Unmarshal(b, &input); err != nil {
		return nil, err
	}
	witness, public, err := browserGenerator.build(input)
	if err != nil {
		return nil, err
	}
	buildSeconds := time.Since(started).Seconds()
	var p struct {
		Values []string `json:"public_inputs"`
	}
	if err = json.Unmarshal(public, &p); err != nil {
		return nil, err
	}
	out := js.Global().Get("Uint8Array").New(len(witness))
	if js.CopyBytesToJS(out, witness) != len(witness) {
		return nil, fmt.Errorf("incomplete witness copy")
	}
	values := make([]any, len(p.Values))
	for i, value := range p.Values {
		values[i] = value
	}
	return map[string]any{"witness": out, "publicInputs": values,
		"timings": map[string]any{"witness_generation_seconds": buildSeconds,
			"witness_copy_seconds": time.Since(started).Seconds() - buildSeconds,
			"online_seconds":       time.Since(started).Seconds()}}, nil
}

func main() {
	logger.SetOutput(io.Discard)
	browserFunctions = []js.Func{browserOperation(browserPreload), browserOperation(browserGenerate)}
	js.Global().Set("LigetronEd25519Witness", map[string]any{
		"preload": browserFunctions[0], "generate": browserFunctions[1], "apiVersion": "1"})
	select {}
}
