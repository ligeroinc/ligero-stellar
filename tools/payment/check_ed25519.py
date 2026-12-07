#!/usr/bin/env python3
"""Memory-mapped independent audit of a prepared Ed25519 payment witness.

Checks the serialized equations without using the signature generator or its
hints. Mutation checks change witness cells in the parser, never on disk.
This audits the arithmetic relation; it is not a Groth16 verifier.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'ecdsa'))
from check_serialized import check_files, UnsatisfiedConstraint

FR=21888242871839275222246405745257275088548364400416034343698204186575808495617
ORDER=['operation','whitelist_x','whitelist_y','blacklist_x','blacklist_y',
       'n_inputs','depth','root','nullifier_0','nullifier_1','withdraw','n_outputs',
       'commitment_0','commitment_1','commitment_2','sig_scheme','chain_id','pool_id']


def digest(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def expected_public(data):
    p=data['public']
    return [int(v) for v in [p['operation'],*p['whitelist_key'],*p['blacklist_key'],
        p['n_inputs'],p['depth'],p['root'],*p['nullifiers'],p['withdraw'],p['n_outputs'],
        *p['commitments'],p['sig_scheme'],p['chain_id'],p['pool_id']]]


def audit(setup, fixture, out):
    started=time.perf_counter()
    setup,fixture,out=map(lambda x:Path(x).resolve(),(setup,fixture,out))
    if out.exists():raise FileExistsError(out)
    metadata=json.loads((setup/'metadata.json').read_text())
    composition=json.loads((setup/'composition.json').read_text())
    data=json.loads((fixture/'input.json').read_text())
    if metadata['variant']!='ed25519' or data['variant']!='ed25519':
        raise ValueError('Expected Ed25519 payment fixtures')
    if metadata['public_order']!=ORDER:raise ValueError('Unexpected public ordering')
    expected=expected_public(data)
    if expected[15]!=2:raise ValueError('Expected Stellar signature scheme 2')
    program,witness=setup/'program.lcir',fixture/'witness.lwit'
    original={'program':digest(program),'witness':digest(witness)}
    if original['program']!=metadata['circuit_sha256']:raise ValueError('Circuit identity mismatch')
    public=json.loads((fixture/'public.json').read_text())['public_inputs']
    if public!=list(map(str,expected)):raise ValueError('Published public values differ from requested payment')
    counts=check_files(program,witness,expected)
    if counts['quadratic']!=metadata['quadratic_equations'] or counts['linear']+18!=metadata['linear_equations']:
        raise ValueError('Independent binary constraint counts differ')
    print('Complete serialized Ed25519 payment witness accepted.',flush=True)
    rejected=[]
    def must_reject(label,statement,overrides=None):
        try:check_files(program,witness,statement,overrides)
        except UnsatisfiedConstraint as error:
            rejected.append({'mutation':label,'rejection':str(error)})
        else:raise AssertionError('Accepted mutation: '+label)
    # Caller-selected expected public data must be bound even without altering
    # the generated proof tuple or circuit. Check every application field.
    for i,name in enumerate(ORDER):
        changed=list(expected);changed[i]=(changed[i]+1)%FR
        must_reject('expected-public/'+name,changed)
    # Every private owner coordinate, signature encoding/scalar and message limb
    # is constrained. Read exact cells, independently of generation-plan values.
    with witness.open('rb') as stream:
        for link in composition['links']:
            index=link['combined_wire'];stream.seek(16+32*index)
            value=int.from_bytes(stream.read(32),'little')
            must_reject('signature-module/'+link['name'],expected,{index:(value+1)%FR})
    if len(composition['links'])!=10:raise ValueError('Missing signature module bindings')
    fixed_unchanged=original=={'program':digest(program),'witness':digest(witness)}
    if not fixed_unchanged:raise ValueError('Audit modified its source artifacts')
    result={'success':True,'scope':'independent serialized LCIR equation and binding audit',
        'setup':str(setup),'fixture':str(fixture),'counts':counts,'sha256':original,
        'rejected_mutations':rejected,'source_artifacts_unchanged':True,
        'seconds':time.perf_counter()-started}
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('x') as stream:json.dump(result,stream,indent=2);stream.write('\n')
    print(f'Rejected {len(rejected)} public/owner/signature/message mutations. Audit: {out}',flush=True)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--setup',type=Path,required=True)
    p.add_argument('--fixture',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();audit(a.setup,a.fixture,a.out)


if __name__=='__main__':main()
