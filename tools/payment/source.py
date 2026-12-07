"""Pinned LigeroClear source and its independent JavaScript fixture oracle.

Only the generator's filesystem lookup is repaired in a temporary copy. The
upstream repositories and their shipped programs are never modified.
"""
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CLEAR = ROOT / 'third_party/payment/ligeroclear'
SDK = ROOT / 'third_party/payment/ligero-prover/sdk/cpp'
SOURCE_REVISION = '97bfd2e692a9a8bfdb167a08dec563e2ea61f732'
PINNED = {
    CLEAR/'zk/src/payroll_verification.cpp': 'c8f9b8991ef7548e6a04157d0d43e2218b5a33d32489eb098cb991cfd8fbfd32',
    CLEAR/'zk/src/make_test_inputs.mjs': 'a260fe9d770d3ee638a71294622ca6356eba37da7bbf44619931fc56ecb12922',
    SDK/'src/poseidon_constant.cpp': 'c0479e790cb037419ca0797a174f37354b75c6c14b39acd58e06e63ecba7d938',
    SDK/'src/eddsa.cpp': 'b72702398e2dd1ace8a155b51c5889ed719ed72ba0d35e366e6b29f30831326e',
    SDK/'src/babyjubjub.cpp': '85c39b03d51c59f9fb61a37c0ad0b893fd20ada54f4f6d67f47030547af1652b',
}


def validate_sources():
    found = {}
    for path, expected in PINNED.items():
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f'Unreviewed payment source: {path}')
        found[str(path.relative_to(ROOT))] = actual
    return {'ligeroclear_circuit_revision': SOURCE_REVISION, 'sha256': found}


@lru_cache(maxsize=1)
def poseidon1_constants():
    validate_sources()
    text = (SDK/'src/poseidon_constant.cpp').read_text()
    def extract(declaration, count):
        start = text.index(declaration)
        end = text.index('};', start)
        values = tuple(int(x, 16) for x in re.findall(r'"(0x[0-9a-fA-F]+)"', text[start:end]))
        if len(values) != count:
            raise ValueError('Unexpected pinned Poseidon1 constants shape')
        return values
    return (extract('char const *poseidon_permx5_254bit_3::ARC_literal', 195),
            extract('char const * poseidon_permx5_254bit_3::MDS_literal', 9))


def run_oracle(javascript, data=None):
    """Run extra fixture code in the original generator's lexical scope."""
    validate_sources()
    script = (CLEAR/'zk/src/make_test_inputs.mjs').read_text()
    script = script[:script.index('const built = VECTORS.map')]
    script = script.replace('const HERE = dirname(fileURLToPath(import.meta.url));',
                            'const HERE = '+json.dumps(str(CLEAR/'zk/src'))+';')
    lookup = "join(HERE, '..', 'src', 'poseidon_constant.cpp')"
    if script.count(lookup) != 1:
        raise ValueError('Unexpected upstream generator constants lookup')
    script = script.replace(lookup, json.dumps(str(SDK/'src/poseidon_constant.cpp')))
    script += '\nconst adapterInput = '+json.dumps(data)+';\n'+javascript
    script += "\nif (failures) throw new Error(`${failures} upstream self-check failures`);\n"
    with tempfile.TemporaryDirectory(prefix='ligeroclear-oracle-') as temp:
        path = Path(temp)/'oracle.mjs'
        path.write_text(script)
        result = subprocess.run(['node', str(path)], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def upstream_transfers(count=3, scheme=0):
    if count < 1:
        raise ValueError('Need at least one transfer')
    if scheme not in (0, 2):
        raise ValueError('Fixture adapter supports EVM or Stellar signatures')
    return run_oracle('''
const results = [];
for (let i = 0; i < adapterInput.count; i++) {
    const label = i === 0 ? 'transfer' : `transfer-fresh-${i + 1}`;
    const result = buildSpend({op:3, scheme:adapterInput.scheme, label,
        values:[30000n,30000n], leafIndices:[12n,96n],
        insertionHeights:[8301000n,8301044n], withdrawAmount:0n,
        receivers:[{seed:`${label}-recv-a`,value:25000n},
                   {seed:`${label}-recv-b`,value:20000n}]});
    verifySpendArgs(result.args, label);
    verifyPrivateIndices(result, result.privateArgv, label);
    results.push(JSON.parse(render(result)));
}
console.log(JSON.stringify(results));
''', {'count': count, 'scheme': scheme})
