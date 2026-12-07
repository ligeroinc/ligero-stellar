#!/usr/bin/env python3
"""Prepare and replay fixed LigeroClear payment circuits with private signatures."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT/'tools/ecdsa'))
import reusable
from authorization import eip191_digest, owner_signature_links, stellar_digest
from compose import compose_circuits, WitnessComposer
from relation import build_payment
from source import validate_sources

SCHEMA = 'ligetron.payment.witness-plan.v1'
DEFAULT_MODULES = {
    'ecdsa': ROOT/'build/ecdsa-hybrid-20261107/fixtures/setup',
    'eddsa': ROOT/'build/babyjub-hybrid-20261108/fixtures/setup',
    'ed25519': ROOT/'build/ed25519/setup',
}
ED_BINARY = ROOT/'build/babyjub-hybrid-20261108/bin/babyjub_eddsa'
ED25519_BINARY = ROOT/'build/ed25519/ed25519'


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2)+'\n')


def identities():
    sources = {'payment/'+p.name: reusable.digest(p) for p in
               [HERE/name for name in ('main.py','relation.py','gadgets.py','authorization.py','compose.py','source.py')]}
    # Both variants replay the shared compiler/field-expression implementation.
    # In particular, EdDSA does not instantiate the ECDSA Generator that would
    # otherwise authenticate these dependencies as part of its own preload.
    sources.update({'ecdsa/'+name: digest for name, digest in reusable.source_digests().items()})
    return sources


def build(c, data, variant):
    result = build_payment(c, data, variant)
    before = c.snapshot()
    if variant == 'ecdsa':
        digest = eip191_digest(c, result['auth_digest'])
        coordinates = owner_signature_links(c, result['owner_limbs'])
        bindings = [*digest.limbs, *result['signature_limbs']['r'], *result['signature_limbs']['s'],
                    *coordinates['Qx'], *coordinates['Qy']]
        names = [name+str(i) for name in ('digest','r','s','Qx','Qy') for i in range(3)]
        inputs = dict(zip(('digest','r','s','Qx','Qy'),
                         [f'{v:064x}' for v in (digest.v, int(result['owner_signature']['r']),
                          int(result['owner_signature']['s']), *result['owner_coords'])]))
    elif variant == 'eddsa':
        sig = result['signature_fields']
        bindings = [*result['owner_fields'], sig['Rx'], sig['Ry'], sig['S'], result['auth_digest']]
        names = ['Ax','Ay','Rx','Ry','S','M']
        inputs = {name: str(c.value(value)) for name, value in zip(names, bindings)}
    else:
        digest=stellar_digest(c,result['auth_digest'])
        owner=result['owner_limbs']
        bindings=[owner[1],owner[0],owner[3],owner[2],
                  *result['signature_limbs']['R'],*result['signature_limbs']['S'],*digest.limbs]
        names=[name+str(i) for name in ('Ax','Ay','R','S','M') for i in range(2)]
        inputs={name:str(c.value(value)) for name,value in zip(names,bindings)}
    result['bindings'] = [c.as_wire(value) for value in bindings]
    result['module_order'] = names
    result['module_input'] = inputs
    c.mark('payment_owner_auth_binding', before)
    if 'reference_auth_digest' in data and str(c.value(result['auth_digest'])) != data['reference_auth_digest']:
        raise ValueError('Independent source payment digest differs')
    return result


def prepare(data, directory, module=None, signature_generator=None):
    start = time.perf_counter()
    variant = data['variant']
    module = Path(module or DEFAULT_MODULES[variant]).resolve()
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    prefix = directory/'prefix'; prefix.mkdir()
    provenance = validate_sources()
    c = reusable.CompileCircuit()
    try:
        result = build(c, data, variant)
        compile_seconds = time.perf_counter()-start
        c.write_program(prefix/'program.lcir'); c.write_plan(prefix/'witness.plan')
        pmeta = {'wire_count':c.wire_count, 'operations':c.operation_count,
            'quadratic_equations':c.quadratic_count, 'linear_equations':c.linear_count+len(c.public),
            'public_wire_ids':[i for i,_ in c.public], 'public_bindings':len(c.public),
            'circuit_sha256':reusable.digest(prefix/'program.lcir'),
            'plan_sha256':reusable.digest(prefix/'witness.plan'), 'stages':c.stage_counts}
        write_json(prefix/'metadata.json', pmeta)
        composition = compose_circuits(prefix/'program.lcir', module/'program.lcir', directory/'program.lcir',
            result['bindings'], module_public_order=result['module_order'], metadata_path=directory/'composition.json')
        metadata = {'schema':SCHEMA, 'variant':variant, 'module_setup':str(module),
            'module_metadata_sha256':reusable.digest(module/'metadata.json'),
            'circuit_sha256':composition['program_sha256'], 'source_sha256':identities(),
            'source_provenance':provenance, 'prefix_metadata_sha256':reusable.digest(prefix/'metadata.json'),
            'composition_sha256':reusable.digest(directory/'composition.json'),
            'wire_count':composition['wires'], 'operations':composition['operations'],
            'quadratic_equations':composition['quadratic_equations'], 'linear_equations':composition['linear_equations'],
            'public_bindings':composition['public_bindings'], 'public_order':result['public_order'],
            'public_wire_ids':composition['public_wire_ids'], 'prefix_compile_seconds':compile_seconds,
            'prepare_seconds':time.perf_counter()-start, 'prefix_stages':c.stage_counts,
            'profile':{'operation':'TRANSFER','inputs':2,'outputs':3,'depth':7,
                'owner_signature':variant,'eligibility_signatures':'8 original BabyJubjub/Poseidon1',
                'application_hash':'Poseidon1 t=3', 'canonical_integer_decomposition':True}}
        if variant=='ed25519':
            metadata['profile']['note_amount_bits']=64
        if variant!='ecdsa':
            binary=signature_generator or (ED_BINARY if variant=='eddsa' else ED25519_BINARY)
            metadata['signature_generator']=str(Path(binary).resolve())
        write_json(directory/'metadata.json', metadata)
        write_json(directory/'reference-input.json', data)
        return metadata
    finally:
        c.close()


class Generator:
    def __init__(self, directory, signature_generator=None):
        started=time.perf_counter();self.root=Path(directory).resolve()
        self.metadata=json.loads((self.root/'metadata.json').read_text());m=self.metadata
        if m.get('schema')!=SCHEMA or m['source_sha256']!=identities():
            raise ValueError('Payment setup/source identity mismatch')
        validate_sources()
        # SDK bundles keep the signature module relative to the payment setup;
        # the executable is selected on the machine that generates the witness.
        module = Path(m['module_setup'])
        if not module.is_absolute(): module = self.root / module
        m['module_setup'] = str(module.resolve())
        for path,key in ((self.root/'program.lcir','circuit_sha256'),
                         (self.root/'prefix/metadata.json','prefix_metadata_sha256'),
                         (self.root/'composition.json','composition_sha256'),
                         (Path(m['module_setup'])/'metadata.json','module_metadata_sha256')):
            if reusable.digest(path)!=m[key]:raise ValueError(f'Payment artifact mismatch: {path}')
        self.prefix=json.loads((self.root/'prefix/metadata.json').read_text())
        self.plan=reusable.load_plan(self.root/'prefix',self.prefix)
        self.runs=reusable.BooleanRuns(self.plan)
        composition=json.loads((self.root/'composition.json').read_text())
        if reusable.digest(Path(m['module_setup'])/'program.lcir')!=composition['module']['sha256']:
            raise ValueError('Signature module identity mismatch')
        self.composer=WitnessComposer(composition)
        self.child=None;self.child_pids=[]
        if m['variant']=='ecdsa':self.signature=reusable.Generator(m['module_setup'])
        else:
            default=ED_BINARY if m['variant']=='eddsa' else ED25519_BINARY
            self.child=subprocess.Popen([str(signature_generator or m.get('signature_generator',str(default))),'serve','--setup',m['module_setup']],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
            ready=json.loads(self.child.stdout.readline())
            if not ready.get('ready'):raise RuntimeError('Signature generator did not become ready')
            self.child_pids=[self.child.pid]
        self.preload_seconds=time.perf_counter()-started

    def close(self):
        if self.child is not None:
            self.child.stdin.close();self.child.wait(timeout=10)

    def generate(self,data,witness,public):
        started=time.perf_counter()
        c=reusable.BatchedWitnessCircuit(self.plan,self.prefix['wire_count'],self.runs)
        try:
            result=build(c,data,self.metadata['variant']);c.finish(self.prefix)
            prefix_seconds=time.perf_counter()-started
            with tempfile.TemporaryDirectory(prefix='payment-witness-') as temp:
                temp=Path(temp);before=time.perf_counter()
                with (temp/'prefix.lwit').open('xb') as output:
                    output.write(b'LWIT0001'+struct.pack('<II',4,c.wire_count));output.write(c.wbody.getbuffer())
                prefix_write=time.perf_counter()-before
                if self.child is None:
                    metrics=self.signature.generate(result['module_input'],temp/'module.lwit',temp/'module-public.json')
                else:
                    request={'command':'generate','input':result['module_input'],
                             'witness':str(temp/'module.lwit'),'public':str(temp/'module-public.json')}
                    self.child.stdin.write(json.dumps(request)+'\n');self.child.stdin.flush()
                    response=json.loads(self.child.stdout.readline())
                    if not response.get('ok'):raise RuntimeError(response)
                    metrics=response['metrics']
                joined=self.composer.concatenate(temp/'prefix.lwit',temp/'module.lwit',witness,public_path=public)
                if joined['public_inputs']!=result['public_values']:
                    raise ValueError('Payment public ordering mismatch')
            return {'witness_generation_seconds':prefix_seconds+metrics['witness_generation_seconds']+joined['validation_seconds'],
                'witness_write_seconds':prefix_write+metrics['witness_write_seconds']+joined['witness_write_seconds'],
                'prefix_arithmetic_seconds':prefix_seconds,'signature':metrics,'composition':joined,
                'online_seconds':time.perf_counter()-started,'wire_count':self.metadata['wire_count']}
        finally:c.wbody.close()


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    setup=sub.add_parser('prepare');setup.add_argument('--input',type=Path,required=True)
    setup.add_argument('--out',type=Path,required=True);setup.add_argument('--module',type=Path)
    setup.add_argument('--signature-generator',type=Path,
                       help='Resident Go EdDSA/Ed25519 signature witness generator')
    gen=sub.add_parser('generate');gen.add_argument('--setup',type=Path,required=True)
    gen.add_argument('--input',type=Path,required=True);gen.add_argument('--witness',type=Path,required=True)
    gen.add_argument('--public',type=Path,required=True)
    serve=sub.add_parser('serve');serve.add_argument('--setup',type=Path,required=True)
    args=p.parse_args()
    if args.command=='prepare':
        print(json.dumps(prepare(json.loads(args.input.read_text()),args.out,args.module,args.signature_generator)));return
    g=Generator(args.setup)
    try:
        if args.command=='generate':
            print(json.dumps({'ok':True,'metrics':g.generate(json.loads(args.input.read_text()),args.witness,args.public)}));return
        print(json.dumps({'ready':True,'preload_seconds':g.preload_seconds,
            'circuit_sha256':g.metadata['circuit_sha256'],'child_pids':g.child_pids}),flush=True)
        for line in sys.stdin:
            try:
                request=json.loads(line)
                if request.get('command')=='shutdown':break
                if request.get('command')!='generate':raise ValueError('Unknown request')
                response={'ok':True,'metrics':g.generate(request['input'],request['witness'],request['public'])}
            except Exception as error:response={'ok':False,'error':str(error)}
            print(json.dumps(response),flush=True)
    finally:g.close()


if __name__=='__main__':main()
