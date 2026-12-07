#!/usr/bin/env python3
"""Exact output and fail-closed attestation tests for numerical batching."""
from array import array
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

from reusable import (BatchedWitnessCircuit,BatchedBooleanCircuit,BooleanRuns,
    BYTE_BITS,FIELD,Generator,PLAN_SCHEMA,WitnessCircuit,digest,migrate_generator_v2)

ROOT=Path(__file__).resolve().parents[2]
FIXTURES=ROOT/'build/ecdsa-hybrid-20261107/fixtures'


class BatchedPrimitives(unittest.TestCase):
    def test_bit_table_and_boundaries(self):
        for byte,payload in enumerate(BYTE_BITS):
            self.assertEqual(len(payload),256)
            for bit in range(8):
                self.assertEqual(int.from_bytes(payload[32*bit:32*bit+32],'little'),(byte>>bit)&1)
        rng=random.Random(20261108)
        for bits in (0,1,7,8,9,31,32,85,86,87,128,255,256):
            count=(bits+85)//86
            plan=array('I',(wire for wire in range(count,count+bits) for _ in range(3)))
            runs=BooleanRuns(plan)
            for value in {0,(1<<bits)-1,rng.randrange(1<<bits)}:
                a=WitnessCircuit(plan,count+bits)
                b=BatchedWitnessCircuit(plan,count+bits,runs)
                aa=a.bounded(value,bits);bb=b.bounded(value,bits)
                self.assertEqual(a.wbody.getvalue(),b.wbody.getvalue())
                self.assertEqual(a.snapshot(),b.snapshot());self.assertEqual(a.plan_at,b.plan_at)
                self.assertEqual((aa.v,aa.bound,[x.v for x in aa.limbs]),
                                 (bb.v,bb.bound,[x.v for x in bb.limbs]))
                a.wbody.close();b.wbody.close()
            for value in (-1,1<<bits):
                c=BatchedWitnessCircuit(plan,count+bits,runs)
                with self.assertRaisesRegex(ValueError,'Out-of-range'):c.bounded(value,bits)
                self.assertEqual(c.wire_count,0);c.wbody.close()

    def test_boolean_and_plan_failures(self):
        plan=array('I',[0,0,0]);runs=BooleanRuns(plan)
        c=BatchedBooleanCircuit(plan,1,runs)
        for bad in (-1,2,FIELD-1):
            with self.assertRaisesRegex(ValueError,'Non-Boolean'):c.boolean(bad)
        self.assertEqual(c.plan_at,0);self.assertEqual(c.wire_count,0)
        with self.assertRaises(TypeError):runs.starts[0]=1
        c.boolean(1)
        with self.assertRaises(RuntimeError):c.boolean(0)
        c.wbody.close()
        for malformed in ([0,0,1],[1,1,1],[0,0]):
            plan=array('I',malformed);c=BatchedBooleanCircuit(plan,1,BooleanRuns(plan))
            with self.assertRaises(RuntimeError):c.boolean(1)
            self.assertEqual(c.wire_count,0);self.assertEqual(c.plan_at,0)
            c.wbody.close()


class ReviewedMigration(unittest.TestCase):
    def setUp(self):
        if not (FIXTURES/'setup/metadata.json').exists():self.skipTest('Reusable ECDSA fixtures unavailable')
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        setup=FIXTURES/'setup'
        metadata=(setup/'metadata.json').read_bytes()
        if json.loads(metadata)['schema']==PLAN_SCHEMA:
            metadata=(setup/'metadata.v1-backup.json').read_bytes()
        (self.root/'metadata.json').write_bytes(metadata)
        for name in ('program.lcir','witness.plan','reference.lwit','reference-public.json','reference-input.json'):
            (self.root/name).symlink_to((setup/name).resolve())
        self.before=metadata
        for name in ('proving.key','verifying.key'):(self.root/name).write_bytes(b'untouched key sentinel')

    def tearDown(self):
        if hasattr(self,'temp'):self.temp.cleanup()

    def test_explicit_migration_and_exact_fixture_outputs(self):
        with self.assertRaisesRegex(ValueError,'explicit migrate'):Generator(self.root)
        circuit=digest(self.root/'program.lcir');plan=digest(self.root/'witness.plan')
        result=migrate_generator_v2(self.root)
        self.assertTrue(result['metadata_written'])
        self.assertEqual((self.root/'metadata.v1-backup.json').read_bytes(),self.before)
        self.assertEqual(digest(self.root/'program.lcir'),circuit)
        self.assertEqual(digest(self.root/'witness.plan'),plan)
        for name in ('proving.key','verifying.key'):
            self.assertEqual((self.root/name).read_bytes(),b'untouched key sentinel')
        self.assertTrue(migrate_generator_v2(self.root)['already_current'])
        generators={name:Generator(self.root,name) for name in ('reference','batched')}
        with self.assertRaises(TypeError):generators['batched'].plan[0]=123
        for fixture in ('normal-1','normal-2','normal-3','zero-digest','x-ge-n'):
            inputs=json.loads((FIXTURES/fixture/'input.json').read_text())
            actual=[]
            for variant,g in generators.items():
                wp=self.root/f'{fixture}-{variant}.lwit';pp=self.root/f'{fixture}-{variant}.json'
                metrics=g.generate(inputs,wp,pp)
                self.assertEqual(wp.read_bytes(),(FIXTURES/fixture/'witness.lwit').read_bytes())
                self.assertEqual(pp.read_bytes(),(FIXTURES/fixture/'public.json').read_bytes())
                actual.append({k:metrics[k] for k in ('wire_count','quadratic_equations','linear_equations')})
            self.assertEqual(actual[0],actual[1])

    def test_check_only_does_not_attest(self):
        self.assertFalse(migrate_generator_v2(self.root,check_only=True)['metadata_written'])
        self.assertEqual((self.root/'metadata.json').read_bytes(),self.before)
        self.assertFalse((self.root/'metadata.v1-backup.json').exists())
        with self.assertRaisesRegex(ValueError,'explicit migrate'):Generator(self.root)

    def test_unknown_source_or_topology_is_not_blessed(self):
        for change in ('source','circuit','plan'):
            metadata=json.loads(self.before)
            if change=='source':metadata['source_sha256']['reusable.py']='0'*64
            else:metadata[change+'_sha256']='0'*64
            encoded=json.dumps(metadata).encode();(self.root/'metadata.json').write_bytes(encoded)
            with self.assertRaisesRegex(ValueError,'Unreviewed'):migrate_generator_v2(self.root)
            self.assertEqual((self.root/'metadata.json').read_bytes(),encoded)
            self.assertFalse((self.root/'metadata.v1-backup.json').exists())

    def test_artifact_tampering_rejected_without_metadata_change(self):
        target=self.root/'witness.plan';original=target.read_bytes();target.unlink()
        damaged=bytearray(original);damaged[-1]^=1;target.write_bytes(damaged)
        with self.assertRaisesRegex(ValueError,'digest mismatch'):migrate_generator_v2(self.root)
        self.assertEqual((self.root/'metadata.json').read_bytes(),self.before)
        self.assertFalse((self.root/'metadata.v1-backup.json').exists())

    def test_unreviewed_current_runtime_is_not_attested(self):
        tools=self.root/'changed-runtime'
        shutil.copytree(ROOT/'tools/ecdsa',tools,ignore=shutil.ignore_patterns('__pycache__'))
        with (tools/'reusable.py').open('a') as stream:
            stream.write('\n# Deliberate unreviewed source alteration for regression test.\n')
        result=subprocess.run([sys.executable,str(tools/'emit.py'),'migrate-generator-v2',
            '--setup',str(self.root),'--check-only'],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('differ from reviewed v2 target',result.stderr)
        self.assertEqual((self.root/'metadata.json').read_bytes(),self.before)
        self.assertFalse((self.root/'metadata.v1-backup.json').exists())


if __name__=='__main__':unittest.main()
