#!/usr/bin/env python3
"""Prepare a reusable secp256k1 topology or generate fresh witnesses from it."""
import argparse
import json
from pathlib import Path
import sys

from reusable import Generator, prepare, migrate_generator_v2


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('prepare'); p.add_argument('--input',type=Path,required=True); p.add_argument('--out',type=Path,required=True)
    p=sub.add_parser('generate'); p.add_argument('--setup',type=Path,required=True); p.add_argument('--input',type=Path,required=True)
    p.add_argument('--witness',type=Path,required=True); p.add_argument('--public',type=Path,required=True); p.add_argument('--report',type=Path)
    p.add_argument('--implementation',choices=('batched','reference'),default='batched')
    p=sub.add_parser('serve'); p.add_argument('--setup',type=Path,required=True)
    p.add_argument('--implementation',choices=('batched','reference'),default='batched')
    p=sub.add_parser('migrate-generator-v2');p.add_argument('--setup',type=Path,required=True)
    p.add_argument('--check-only',action='store_true')
    args=parser.parse_args()
    if args.command=='prepare':
        print(json.dumps(prepare(json.loads(args.input.read_text()),args.out))); return
    if args.command=='migrate-generator-v2':
        print(json.dumps(migrate_generator_v2(args.setup,args.check_only)));return
    generator=Generator(args.setup,args.implementation)
    if args.command=='generate':
        result=generator.generate(json.loads(args.input.read_text()),args.witness,args.public)
        result['preload_seconds']=generator.preload_seconds
        if args.report: args.report.write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result)); return
    print(json.dumps({'ready':True,'preload_seconds':generator.preload_seconds,
        'circuit_sha256':generator.metadata['circuit_sha256'],
        'implementation':generator.implementation}),flush=True)
    for line in sys.stdin:
        try:
            request=json.loads(line)
            if request.get('command')=='shutdown':
                print(json.dumps({'ok':True}),flush=True); break
            if request.get('command')!='generate': raise ValueError('Unknown request command')
            result=generator.generate(request['input'],request['witness'],request['public'])
            print(json.dumps({'ok':True,'metrics':result}),flush=True)
        except Exception as error:
            print(json.dumps({'ok':False,'error':str(error)}),flush=True)


if __name__=='__main__': main()
