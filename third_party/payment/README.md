# Pinned payment dependencies

Only five source files are included from the repositories in `SOURCES.json`.
The circuit and independent fixture oracle originate from LigeroClear. Poseidon
constants and the reference Baby Jubjub signature equations originate from
ligero-prover. Every file retains its original Apache-2.0 header. The repository
Apache-2.0 license applies to these files as well.

`tools/payment/source.py` verifies each file's SHA-256 before use. The fixture
adapter runs the original JavaScript generator in a temporary file with only its
filesystem lookup redirected to these vendored dependencies. It adds fixture
calls after the original definitions; it does not replace their arithmetic.

No relayer, indexer, database implementation, or smart contract is vendored.
