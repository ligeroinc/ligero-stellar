#!/usr/bin/env python3
"""Reject a virtual splice of two independently valid Ed25519 payment witnesses.

Uses mmap-backed slices so the multi-million-cell witnesses are not copied into
Python buffers. The first witness must have a successful check_ed25519.py audit;
the second is fully checked here. Only the private module links may reject the
virtual splice, since each component's own constraints independently hold.
"""
import argparse
import json
import mmap
from pathlib import Path
import re
import time

from check_ed25519 import digest, expected_public
from check_serialized import check_bytes, UnsatisfiedConstraint


class SplicedWitness:
    def __init__(self,first,second,boundary):
        if len(first)!=len(second):raise ValueError('Witness shape mismatch')
        self.first,self.second,self.boundary=first,second,boundary
    def __len__(self):return len(self.first)
    def __getitem__(self,key):
        if not isinstance(key,slice) or key.step not in (None,1):
            raise ValueError('Parser must use contiguous witness slices')
        start,stop,_=key.indices(len(self))
        if stop<=self.boundary:return self.first[start:stop]
        if start>=self.boundary:return self.second[start:stop]
        return self.first[start:self.boundary]+self.second[self.boundary:stop]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--setup',type=Path,required=True)
    p.add_argument('--first-audit',type=Path,required=True)
    p.add_argument('--second-witness',type=Path,required=True)
    p.add_argument('--second-input',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();started=time.perf_counter()
    if a.out.exists():raise FileExistsError(a.out)
    old=json.loads(a.first_audit.read_text())
    if old.get('success') is not True:raise ValueError('First witness lacks a successful audit')
    fixture=Path(old['fixture']);first=fixture/'witness.lwit'
    program=a.setup/'program.lcir'
    if digest(program)!=old['sha256']['program'] or digest(first)!=old['sha256']['witness']:
        raise ValueError('First audited circuit/witness changed')
    composition=json.loads((a.setup/'composition.json').read_text())
    first_public=expected_public(json.loads((fixture/'input.json').read_text()))
    second_public=expected_public(json.loads(a.second_input.read_text()))
    if first_public==second_public:raise ValueError('Need a different valid payment')
    second_hash=digest(a.second_witness)
    boundary=16+32*composition['prefix']['wires']
    link_start=composition['prefix']['operations']+composition['module']['operations']
    with program.open('rb') as cp,first.open('rb') as wp,a.second_witness.open('rb') as sp:
        with mmap.mmap(cp.fileno(),0,access=mmap.ACCESS_READ) as circuit, \
             mmap.mmap(wp.fileno(),0,access=mmap.ACCESS_READ) as one, \
             mmap.mmap(sp.fileno(),0,access=mmap.ACCESS_READ) as two:
            counts=check_bytes(circuit,two,second_public)
            try:check_bytes(circuit,SplicedWitness(one,two,boundary),first_public)
            except UnsatisfiedConstraint as error:
                rejection=str(error)
                match=re.fullmatch(r'Linear operation (\d+) is unsatisfied',rejection)
                if not match or not link_start<=int(match[1])<link_start+len(composition['links']):
                    raise AssertionError('Splice failed before the binding equations: '+rejection)
            else:raise AssertionError('Accepted foreign valid signature module')
    if digest(a.second_witness)!=second_hash:raise ValueError('Second witness changed')
    result={'success':True,'scope':'two valid payment witnesses; cross-module binding rejection',
        'first_audit':str(a.first_audit.resolve()),'second_witness':str(a.second_witness.resolve()),
        'second_sha256':second_hash,'second_counts':counts,'rejection':rejection,
        'binding_operation_start':link_start,'no_witness_files_modified':True,
        'seconds':time.perf_counter()-started}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    with a.out.open('x') as stream:json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(result),flush=True)


if __name__=='__main__':main()
