#!/usr/bin/env python3
"""Check independently serialized late-column proofs and adversarial mutations."""
import argparse
import copy
import gzip
import json
import pathlib
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('--setup', type=pathlib.Path, required=True)
p.add_argument('--proof', type=pathlib.Path, required=True)
p.add_argument('--verifier', type=pathlib.Path, required=True)
p.add_argument('--companion', type=pathlib.Path, required=True)
a = p.parse_args()
original = json.loads(gzip.decompress(a.proof.read_bytes()))
assert original['schema'] == 'ligetron.hybrid.columns.proof.v2'
assert 'stage2' not in original and 'code2' not in original and 'fingerprint' not in original


def increment(words):
    modulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617
    value = (sum(word << (32*i) for i, word in enumerate(words[:8])) + 1) % modulus
    words[:8] = [(value >> (32*i)) & 0xffffffff for i in range(8)]


def check(proof, expect, name, directory):
    file = directory / (name + '.json.gz')
    file.write_bytes(gzip.compress(json.dumps(proof).encode()))
    run = subprocess.run([str(a.verifier.resolve()), str(a.setup.resolve()), str(file),
                          str(a.companion.resolve())], capture_output=True, text=True)
    if (run.returncode == 0) != expect:
        raise RuntimeError(f'{name}: unexpected verifier result {run.returncode}\n{run.stdout}\n{run.stderr}')


with tempfile.TemporaryDirectory(prefix='ligetron-column-adversarial-') as temporary:
    directory = pathlib.Path(temporary)
    check(original, True, 'valid', directory)
    mutations = {
        'coefficient': lambda proof: increment(proof['coefficient_rows'][0]['limbs']),
        'witness': lambda proof: increment(proof['stage1']['rows'][0]['limbs']),
        'fingerprint': lambda proof: increment(proof['v']),
        'affine': lambda proof: increment(proof['instance_sum']),
        'derived_linear': lambda proof: increment(proof['linear']),
        'derived_code': lambda proof: increment(proof['code1']),
        'derived_quadratic': lambda proof: increment(proof['quadratic']),
        'root': lambda proof: proof['stage1'].__setitem__('root', '00'*32),
        'public_relation': lambda proof: proof.__setitem__('relation_id', '00'*32),
        'companion': lambda proof: proof.__setitem__('groth16', f"{int(proof['groth16'][:2], 16) ^ 1:02x}"+proof['groth16'][2:]),
        'sample': lambda proof: proof['indices'].__setitem__(0, proof['indices'][0] ^ 1),
    }
    for name, mutate in mutations.items():
        proof = copy.deepcopy(original)
        mutate(proof)
        check(proof, False, name, directory)
print(json.dumps({'valid': True, 'rejected_mutations': list(mutations)}))
