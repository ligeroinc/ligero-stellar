#!/usr/bin/env python3
"""Build and independently check reusable BN254 secp256k1 fixture witnesses."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from evaluate import P,N,G,add,mul,vector
from reusable import CompileCircuit,Generator,encode_input,public_values,prepare,digest,WINDOW
from lowering import SerializedECDSA


def vectors():
    out={}
    for name,d,k,message in [
        ('normal-1',7,11,b'Ligero secp256k1 evaluation'),
        ('normal-2',19,23,b'Ligetron reusable keys second independent message'),
        ('normal-3',int('14ad7434abdc19e87abc1234431',16),int('a5e91266ab321344567abc891',16),b'Ligetron reusable keys third independent message')]:
        z=int.from_bytes(hashlib.sha256(message).digest(),'big')
        out[name]=(vector(d=d,k=k,z=z),message)
    out['zero-digest']=(vector(d=29,k=37,z=0),None)
    x=N+1
    while pow((x*x*x+7)%P,(P-1)//2,P)!=1: x+=1
    R=(x,pow((x*x*x+7)%P,(P+1)//4,P)); r=x-N; z=42; s=17
    zg=mul(z); Q=mul(pow(r,-1,N),add(mul(s,R),(zg[0],-zg[1]%P)))
    out['x-ge-n']=((z,r,s,Q),None)
    return out


def openssl_verify(vec,message=None):
    z,r,s,q=vec
    spki=bytes.fromhex('3056301006072a8648ce3d020106052b8104000a03420004')+q[0].to_bytes(32,'big')+q[1].to_bytes(32,'big')
    pem=b'-----BEGIN PUBLIC KEY-----\n'+base64.encodebytes(spki)+b'-----END PUBLIC KEY-----\n'
    def integer(x):
        data=x.to_bytes(max(1,(x.bit_length()+7)//8),'big')
        if data[0]&128:data=b'\0'+data
        return bytes([2,len(data)])+data
    body=integer(r)+integer(s); sig=bytes([0x30,len(body)])+body
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp); (root/'key.pem').write_bytes(pem); (root/'sig.der').write_bytes(sig)
        if message is not None:
            (root/'message').write_bytes(message)
            command=['openssl','dgst','-sha256','-verify',str(root/'key.pem'),'-signature',str(root/'sig.der'),str(root/'message')]
        else:
            (root/'digest').write_bytes(z.to_bytes(32,'big'))
            command=['openssl','pkeyutl','-verify','-pubin','-inkey',str(root/'key.pem'),'-sigfile',str(root/'sig.der'),'-in',str(root/'digest'),'-pkeyopt','digest:sha256']
        result=subprocess.run(command,capture_output=True,text=True)
        if result.returncode: raise RuntimeError('OpenSSL rejected fixture: '+result.stdout+result.stderr)
        return {'verified':True,'mode':'sha256-message' if message is not None else 'prehashed-digest','output':result.stdout.strip()}


def build(root):
    root=Path(root); root.mkdir(parents=True,exist_ok=True)
    all_vectors=vectors(); first=all_vectors['normal-1'][0]
    setup=root/'setup'; metadata=prepare(encode_input(first),setup)
    generator=Generator(setup); report={'setup':metadata,'witness_generator_preload_seconds':generator.preload_seconds,'cases':{}}
    for name,(vec,message) in all_vectors.items():
        case=root/name; case.mkdir(exist_ok=False)
        inputs=encode_input(vec); (case/'input.json').write_text(json.dumps(inputs,indent=2)+'\n')
        native=openssl_verify(vec,message)
        metrics=generator.generate(inputs,case/'witness.lwit',case/'public.json')
        # Full independent emission confirms the allocation plan's optimization
        # yields precisely the same witness and one identical program for all inputs.
        c=CompileCircuit(); before=time.perf_counter()
        try:
            SerializedECDSA(c).verify(*vec,w=WINDOW,glv=True)
            with tempfile.TemporaryDirectory() as temp:
                program=Path(temp)/'program.lcir'; witness=Path(temp)/'witness.lwit'; plan=Path(temp)/'witness.plan'
                c.write_program(program); c.write_witness(witness); c.write_plan(plan)
                if digest(program)!=metadata['circuit_sha256']: raise RuntimeError(name+': public inputs changed topology')
                if digest(plan)!=metadata['plan_sha256']: raise RuntimeError(name+': public inputs changed allocation plan')
                if digest(witness)!=digest(case/'witness.lwit'): raise RuntimeError(name+': optimized witness differs from full emitter')
        finally: c.close()
        metrics.update(openssl=native,fixed_circuit_reused=True,witness_matches_full_emitter=True,
            independent_reemission_seconds=time.perf_counter()-before,witness_sha256=digest(case/'witness.lwit'))
        (case/'metrics.json').write_text(json.dumps(metrics,indent=2)+'\n'); report['cases'][name]=metrics
        print(json.dumps({'case':name,**metrics}),flush=True)
    (root/'manifest.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args(); build(args.out)
