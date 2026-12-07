# Browser witness generation

The browser module generates the same strict Ed25519 module witness as the
native CLI. It does not perform signing, generate a payment prefix, change the
fixed circuit, or run Groth16. Use it from a dedicated browser Worker.

This is a lower-level integration API. The released SDK command-line workflow
uses the native witness generator; this directory does not include a browser
frontend, worker loader or end-to-end browser demo.

From the repository root, with the Go version pinned in `go.mod`:

```sh
mkdir -p build/browser-ed25519
GOOS=js GOARCH=wasm go -C tools/ed25519 build -mod=readonly \
  -o "$PWD/build/browser-ed25519/ed25519-witness.wasm" .
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" build/browser-ed25519/
go -C tools/ed25519 build -mod=readonly -o "$PWD/build/ed25519-export" .
build/ed25519-export export-browser --setup build/payment/signature \
  --out build/browser-ed25519/plan
```

The setup path above refers to a signature component already produced by the
SDK's payment preparation. The output plan directory must be new. Use matching
Go Wasm support files from the same toolchain that built the module.

The export first runs the native exact source/LCIR/JSON re-lowering validation.
It emits `browser-witness.plan` and `browser-metadata.json`. The compact plan
deduplicates field coefficients and stores numeric wire references. Its header
binds the original source, circuit and JSON-plan digests; the exported metadata
pins its whole-file SHA256. Authenticate that metadata through the application's
trusted artifact manifest. The browser checks every file hash, source dimensions,
canonical coefficients, sorted wire references and exact plan length. It does
not repeat the memory-heavy re-lowering operation. Native CLI validation remains
unchanged, and circuit/proving/verifying key artifacts are unchanged.

Load the matching `wasm_exec.js`, construct `new Go()`, instantiate
`ed25519-witness.wasm` with `go.importObject`, and call `go.run(instance)`.
That call stays pending; wait for `globalThis.LigetronEd25519Witness` instead.

```js
const ready = await LigetronEd25519Witness.preload({
  metadata, // exported browser-metadata.json: object, JSON string or Uint8Array
  source,   // original source.r1cs Uint8Array
  plan,     // exported browser-witness.plan Uint8Array
  program,  // original signature component program.lcir Uint8Array
});
const { witness, publicInputs, timings } =
  await LigetronEd25519Witness.generate(input);
```

`input` has exactly `Ax0, Ax1, Ay0, Ay1, R0, R1, S0, S1, M0, M1`, each a
canonical decimal string of at most128bits. The result contains a complete
`LWIT0001` Uint8Array and ten public-input strings in `ready.publicOrder`.
These module inputs are private inside the composed payment circuit; do not
replace the payment's18 public inputs with this list.

Both APIs return Promises and reject overlapping operations. Preload succeeds
once; a failed preload may be retried. Release fetched source/program/metadata
buffers after preload. The module retains the source R1CS and compact numeric
plan, and creates a fresh witness for each generation call. No filesystem,
subprocess, native bridge or network request is used by these APIs.

`go -C tools/ed25519 test -mod=readonly ./...` checks browser-plan framing,
digest bindings and witness equivalence at the Go API level. It does not launch
a browser or measure browser/WebGPU performance. Integrators must separately
validate their Worker loading, resource limits and application statement binding.
