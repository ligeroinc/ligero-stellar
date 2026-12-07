#!/usr/bin/env python3
"""BN254 arithmetic and hostile-witness checks, independent of proof backends."""
import json
from pathlib import Path
import random
import struct
import tempfile
import unittest

from check_serialized import check_bytes, check_files, InvalidCircuit, UnsatisfiedConstraint
from evaluate import P,N,G,BETA,LAM,add,mul,split,Num,UnsafeWidth
from lowering import SerializedECDSA
from reusable import CompileCircuit,Generator,FIELD,WINDOW,parse_input,encode_input
from fixtures import vectors,openssl_verify

ROOT=Path(__file__).resolve().parents[2]
FIXTURES=ROOT/'build/ecdsa-hybrid-20261107/fixtures'


class BN254Gadgets(unittest.TestCase):
    def setUp(self):
        self.owned=[]; self.temp=tempfile.TemporaryDirectory()
    def tearDown(self):
        for c in self.owned:c.close()
        self.temp.cleanup()
    def circuit(self):
        c=CompileCircuit(); self.owned.append(c); return c
    def emitted(self,c):
        root=Path(self.temp.name); cp=root/'program.lcir';wp=root/'witness.lwit'
        c.write_program(cp);c.write_witness(wp)
        publics=[value for _,value in c.public]
        result=check_files(cp,wp,publics)
        return cp,wp,publics,result
    def mutate(self,c,files,wire):
        c.wbody.seek(32*wire); old=int.from_bytes(c.wbody.read(32),'little')
        with self.assertRaises(UnsatisfiedConstraint):
            check_files(files[0],files[1],files[2],{wire:(old+1)%FIELD})

    def test_range_canonical_public_and_booleans(self):
        c=self.circuit(); a=c.canonical(P-17); c.bind_public(a,'input')
        files=self.emitted(c)
        for wire in (c.labels['input'][0],c.labels['boolean'][0],c.labels['boolean'][-1],c.labels['range_limb'][-1]):
            self.mutate(c,files,wire)
        bad=files[2].copy(); bad[0]+=1
        with self.assertRaises(UnsatisfiedConstraint):check_files(files[0],files[1],bad)
        with self.assertRaises(InvalidCircuit):check_files(files[0],files[1],bad[:-1])

    def test_quotient_carry_and_convolution_attacks(self):
        c=self.circuit(); a=c.canonical(P-17);b=c.canonical(P-29);r=c.canonical(a.v*b.v%P)
        calls=[]; original=c.bounded
        def track(v,bits):
            out=original(v,bits);calls.append([next(iter(x.terms)) for x in out.limbs]);return out
        c.bounded=track;c.relation([(1,a,b)],[(-1,r)])
        files=self.emitted(c)
        for wire in (calls[0][0],calls[1][0],calls[-1][0],c.labels['convolution'][0],c.labels['convolution'][-1]):
            self.mutate(c,files,wire)
        self.assertLess(c.max_residual,FIELD)

    def test_glv_sign_magnitude_and_recomposition(self):
        self.assertEqual(pow(BETA,3,P),1);self.assertNotEqual(BETA,1)
        self.assertEqual(pow(LAM,3,N),1);self.assertEqual(mul(LAM),(G[0]*BETA%P,G[1]))
        rng=random.Random(90210)
        scalars=[0,1,N-1]+[rng.randrange(N) for _ in range(20)]
        for scalar in scalars:
            a,b=split(scalar)
            self.assertLess(abs(a),2**128);self.assertLess(abs(b),2**128)
            self.assertEqual((a+LAM*b)%N,scalar)
        # Exercise both signed branches with serialized constraints.
        for scalar in (N-1,int('71e992a7be4434566624313234433413234abcdef12345989134892343128a8f0b7',16)%N):
            c=self.circuit(); ec=SerializedECDSA(c); k=c.canonical(scalar,N)
            before=len(c.labels.get('boolean',[])); parts=ec.decompose(k)
            files=self.emitted(c)
            # Every sign and bit is constrained; select representative signs/magnitudes.
            for wire in (c.labels['boolean'][before],c.labels['boolean'][-1],next(iter(parts[0][0].limbs[0].terms)),next(iter(parts[1][1].terms))):
                self.mutate(c,files,wire)

    def test_all_complete_group_cases_and_doubling(self):
        points=[None,G,(G[0],-G[1]%P),mul(2)]
        shapes=[]
        for a in points:
            for b in points:
                c=self.circuit();ec=SerializedECDSA(c); aa=ec.point(a);bb=ec.point(b)
                before=c.snapshot();out=ec.add(aa,bb)
                self.assertEqual(out.value,add(a,b))
                shapes.append({key:c.snapshot()[key]-before[key] for key in before})
                self.emitted(c)
                # Point selectors and infinity flags must remain algebraically bound.
                self.mutate(c,self.emitted(c),c.labels['boolean'][-1])
        self.assertTrue(all(shape==shapes[0] for shape in shapes))
        for point in points:
            c=self.circuit();ec=SerializedECDSA(c);out=ec.double(ec.point(point))
            self.assertEqual(out.value,add(point,point));self.emitted(c)

    def test_parser_rejects_corruption(self):
        root=FIXTURES/'tiny'; cp=(root/'program.lcir').read_bytes();wp=(root/'witness-7.lwit').read_bytes()
        self.assertEqual(check_bytes(cp,wp,[7])['quadratic'],1)
        for bad in (cp[:-1],cp+b'\0',b'LCIR0001'+cp[8:],cp[:28]+b'\3'+cp[29:]):
            with self.assertRaises(InvalidCircuit):check_bytes(bad,wp,[7])
        noncanonical=bytearray(wp);noncanonical[16:48]=FIELD.to_bytes(32,'little')
        with self.assertRaises(InvalidCircuit):check_bytes(cp,noncanonical,[7])
        with self.assertRaises(InvalidCircuit):check_bytes(cp,wp[:-1],[7])


class FullReusableECDSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (FIXTURES/'manifest.json').is_file():raise unittest.SkipTest('Run fixtures.py first')
        cls.generator=Generator(FIXTURES/'setup')

    def test_five_inputs_same_program_all_constraints_and_openssl(self):
        metadata=self.generator.metadata
        for name,(vec,message) in vectors().items():
            root=FIXTURES/name; publics=[int(v) for v in json.loads((root/'public.json').read_text())['public_inputs']]
            result=check_files(FIXTURES/'setup/program.lcir',root/'witness.lwit',publics)
            self.assertEqual(result['quadratic'],1_209_677)
            self.assertEqual(result['linear']+result['public_inputs'],94_994)
            self.assertEqual(result['wires'],metadata['wire_count'])
            self.assertTrue(openssl_verify(vec,message)['verified'])

    def test_invalid_statement_and_public_rebinding(self):
        vec=vectors()['normal-1'][0];z,r,s,q=vec
        bad=[(z,0,s,q),(z,N,s,q),(z,r,0,q),(z,r,N,q),(z,r,s,(P,q[1])),(z,r,s,(q[0],(q[1]+1)%P))]
        for item in bad:
            with self.assertRaises(ValueError):parse_input(encode_input(item))
        with tempfile.TemporaryDirectory() as temp:
            for i,item in enumerate([(z+1,r,s,q),(z,r,(s+1)%N,q)]):
                with self.assertRaises((ValueError,AssertionError)):
                    self.generator.generate(encode_input(item),Path(temp)/f'{i}.lwit',Path(temp)/f'{i}.json')
        public=json.loads((FIXTURES/'normal-2/public.json').read_text())['public_inputs']
        with self.assertRaises(UnsatisfiedConstraint):
            check_files(FIXTURES/'setup/program.lcir',FIXTURES/'normal-1/witness.lwit',[int(x) for x in public])

    def test_changed_internal_witness_rejected(self):
        metadata=self.generator.metadata
        public=[int(x) for x in json.loads((FIXTURES/'normal-1/public.json').read_text())['public_inputs']]
        wp=FIXTURES/'normal-1/witness.lwit'
        for wire in [metadata['public_wire_ids'][0]+1,metadata['wire_count']-1]:
            with wp.open('rb') as f:f.seek(16+32*wire);old=int.from_bytes(f.read(32),'little')
            with self.assertRaises(UnsatisfiedConstraint):
                check_files(FIXTURES/'setup/program.lcir',wp,public,{wire:(old+1)%FIELD})


if __name__=='__main__':unittest.main()
