#!/usr/bin/env python3
"""Audit uint64 amount constraints in serialized Ed25519 payment equations.

The attack bypasses the witness generator: directly replace each note value
and its 64 decomposition bits in LWIT. A field-negative or oversized amount
must fail at the amount's serialized range equation before downstream hashes.
"""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'tools/ecdsa'))
import reusable
from check_serialized import Reader, check_bytes, UnsatisfiedConstraint
from gadgets import FR
from relation import build_payment


class StellarAmountTests(unittest.TestCase):
    def test_serialized_ranges_reject_modular_inflation(self):
        path = os.environ.get('STELLAR_PAYMENT_INPUT')
        if path:
            data = json.loads(Path(path).read_text())
        else:
            import importlib.util
            spec = importlib.util.spec_from_file_location('stellar_amount_fixtures', HERE/'fixtures.py')
            fixtures = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fixtures)
            from source import upstream_transfers
            data = fixtures.stellar_fixtures(upstream_transfers(1, scheme=2))[0]['payment']
        c = reusable.CompileCircuit()
        try:
            public = build_payment(c, data, 'ed25519')['public_values']
            labels = [f'input_{i}_value' for i in range(2)]+[f'output_{i}_value' for i in range(3)]
            ids = {name: c.labels[name][0] for name in labels}
            with tempfile.TemporaryDirectory() as directory:
                directory = Path(directory)
                c.write_program(directory/'program.lcir'); c.write_witness(directory/'witness.lwit')
                program = (directory/'program.lcir').read_bytes()
                witness = (directory/'witness.lwit').read_bytes()
            check_bytes(program, witness, list(map(int,public)))
            r = Reader(program)
            r.take(8); self.assertEqual(r.u32(),4)
            r.u32(); operations = r.u32(); publics = r.u32(); r.take(4*publics)
            ranges = {}
            booleans = set()
            for operation in range(operations):
                tag = r.byte()
                if tag==1:
                    count=r.u32(); constant=r.scalar(FR,32)
                    terms={r.u32():r.scalar(FR,32) for _ in range(count)}
                    for name, wire in ids.items():
                        expected={wire:1, **{wire+1+i:(-(1<<i))%FR for i in range(64)}}
                        if constant==0 and terms==expected:
                            ranges[name]=operation
                elif tag==2:
                    a,b,d=r.u32(),r.u32(),r.u32()
                    if a==b==d: booleans.add(a)
                else:
                    self.fail('Unexpected serialized operation')
            r.done()
            self.assertEqual(set(ranges),set(labels))
            for name, wire in ids.items():
                self.assertTrue(set(range(wire+1,wire+65)) <= booleans)
                for attack in (1<<64,FR-1):
                    overrides={wire:attack, **{wire+1+i:(attack>>i)&1 for i in range(64)}}
                    with self.subTest(amount=name,attack=attack):
                        with self.assertRaisesRegex(UnsatisfiedConstraint,
                                f'^Linear operation {ranges[name]} is unsatisfied$'):
                            check_bytes(program,witness,list(map(int,public)),overrides)
        finally:
            c.close()


if __name__=='__main__':
    unittest.main()
