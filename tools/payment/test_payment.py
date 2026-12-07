#!/usr/bin/env python3
"""Full fixed-payment replay and adversarial checks against serialized LCIR.

Requires already prepared application fixtures; no AWS or Groth16 calls occur.
Run with PAYMENT_TEST_ROOT pointing at a study containing the selected variants.
PAYMENT_TEST_VARIANTS defaults to ecdsa,eddsa; use ed25519 for Stellar.
PAYMENT_TEST_SETUP defaults to setup-v2. Output witnesses and an audit summary
are retained under PAYMENT_TEST_OUTPUT, or a fresh local build audit directory.
"""
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO/'tools/ecdsa'))
import main as payment
from check_serialized import check_files, UnsatisfiedConstraint

FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617
ORDER = ['operation','whitelist_x','whitelist_y','blacklist_x','blacklist_y',
         'n_inputs','depth','root','nullifier_0','nullifier_1','withdraw','n_outputs',
         'commitment_0','commitment_1','commitment_2','sig_scheme','chain_id','pool_id']


def expected_public(data):
    """Independent fixture mapping; no generator-produced tuple is trusted."""
    p = data['public']
    return [int(x) for x in [p['operation'],*p['whitelist_key'],*p['blacklist_key'],
        p['n_inputs'],p['depth'],p['root'],*p['nullifiers'],p['withdraw'],p['n_outputs'],
        *p['commitments'],p['sig_scheme'],p['chain_id'],p['pool_id']]]


def sha(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def artifact_hashes(setup):
    m=json.loads((setup/'metadata.json').read_text())
    paths=[setup/name for name in ('metadata.json','program.lcir','composition.json',
                                  'prefix/metadata.json','prefix/program.lcir','prefix/witness.plan')]
    module=Path(m['module_setup'])
    if not module.is_absolute():module=setup/module
    paths += [module/'metadata.json',module/'program.lcir']
    paths += [module/name for name in ('witness.plan','source.r1cs','lowering-plan.json') if (module/name).exists()]
    return {str(path):sha(path) for path in paths}


class FullPaymentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.study=Path(os.environ.get('PAYMENT_TEST_ROOT',str(REPO/'build/payment-hybrid-20261109')))
        cls.setup_name=os.environ.get('PAYMENT_TEST_SETUP','setup-v2')
        cls.variants=os.environ.get('PAYMENT_TEST_VARIANTS','ecdsa,eddsa').split(',')
        if not cls.variants or any(v not in ('ecdsa','eddsa','ed25519') for v in cls.variants):
            raise ValueError('Invalid PAYMENT_TEST_VARIANTS')
        if any(not (cls.study/v/'fixtures'/cls.setup_name/'metadata.json').exists() for v in cls.variants):
            raise unittest.SkipTest('Prepare selected payment fixture setups before this integration suite')
        stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        cls.output=Path(os.environ.get('PAYMENT_TEST_OUTPUT',str(REPO/'build'/('payment-audit-'+stamp))))
        cls.output.mkdir(parents=True,exist_ok=False)
        cls.audit={'study':str(cls.study),'setup_name':cls.setup_name,'variants':{},'checks':{}}
        cls.generators={};cls.cases={};cls.hashes={}
        try:
            for variant in cls.variants:
                setup=cls.study/variant/'fixtures'/cls.setup_name
                cls.hashes[variant]=artifact_hashes(setup)
                generator=payment.Generator(setup);cls.generators[variant]=generator
                if generator.metadata['public_order']!=ORDER or generator.metadata['public_bindings']!=18:
                    raise AssertionError('Unexpected payment statement shape or leaked module public inputs')
                cls.cases[variant]=[];records=[]
                for index in (1,2,3):
                    data=json.loads((cls.study/variant/'fixtures'/f'normal-{index}'/'input.json').read_text())
                    out=cls.output/variant/f'normal-{index}';out.mkdir(parents=True)
                    witness,public=out/'witness.lwit',out/'public.json'
                    metrics=generator.generate(data,witness,public)
                    expected=expected_public(data)
                    if json.loads(public.read_text())['public_inputs'] != list(map(str,expected)):
                        raise AssertionError('Fresh generated public values differ from requested fixture')
                    counts=check_files(setup/'program.lcir',witness,expected)
                    if counts['quadratic']!=generator.metadata['quadratic_equations'] or counts['linear']+18!=generator.metadata['linear_equations']:
                        raise AssertionError('Independent binary count mismatch')
                    cls.cases[variant].append({'input':data,'witness':witness,'public':expected})
                    records.append({'case':index,'witness_sha256':sha(witness),'counts':counts,'metrics':metrics})
                    print(f'{variant} normal-{index}: fresh witness passes independent binary audit',flush=True)
                cls.audit['variants'][variant]={'records':records,'program_sha256':sha(setup/'program.lcir')}
        except BaseException:
            for generator in cls.generators.values():generator.close()
            raise

    @classmethod
    def tearDownClass(cls):
        for variant,generator in cls.generators.items():
            generator.close()
            after=artifact_hashes(generator.root)
            cls.audit['variants'][variant]['fixed_artifacts_unchanged']=after==cls.hashes[variant]
            if after!=cls.hashes[variant]:raise AssertionError('Fixed payment/module artifacts changed during replay')
        (cls.output/'audit.json').write_text(json.dumps(cls.audit,indent=2)+'\n')
        print('Payment audit artifacts: '+str(cls.output),flush=True)

    def test_six_distinct_fixed_key_statements(self):
        for variant,cases in self.cases.items():
            self.assertEqual(len({tuple(case['public']) for case in cases}),3)
            self.assertEqual(len({sha(case['witness']) for case in cases}),3)
            m=self.generators[variant].metadata
            self.assertEqual(m['public_wire_ids'],list(range(18)))
            self.assertTrue(all(name.startswith(('payment/','ecdsa/')) for name in m['source_sha256']))
            self.assertTrue({'ecdsa/evaluate.py','ecdsa/lowering.py','ecdsa/reusable.py'}<=set(m['source_sha256']))
        self.audit['checks']['fresh_statements_verified']=3*len(self.variants)

    def test_all_expected_public_fields_are_bound(self):
        rejected=0
        for variant,cases in self.cases.items():
            case=cases[0];program=self.generators[variant].root/'program.lcir'
            for index in range(18):
                expected=list(case['public']);expected[index]=(expected[index]+1)%FR
                with self.subTest(variant=variant,public_field=ORDER[index]):
                    with self.assertRaises(UnsatisfiedConstraint):
                        check_files(program,case['witness'],expected)
                    rejected+=1
        self.audit['checks']['altered_expected_public_fields_rejected']=rejected

    def test_valid_private_signature_modules_cannot_be_spliced(self):
        for variant,cases in self.cases.items():
            generator=self.generators[variant]
            meta=json.loads((generator.root/'composition.json').read_text())
            first,second=cases[:2]
            offset=16+32*meta['prefix']['wires']
            target=self.output/variant/'spliced-invalid.lwit'
            # Both component witnesses are independently valid (checked above).
            # Retain all first-payment prefix cells and all second-payment
            # signature cells. Only the cross-module binding makes it invalid.
            with target.open('xb') as out,first['witness'].open('rb') as a,second['witness'].open('rb') as b:
                remaining=offset
                while remaining:
                    part=a.read(min(1<<20,remaining));out.write(part);remaining-=len(part)
                b.seek(offset);shutil.copyfileobj(b,out,1<<20)
            with self.assertRaises(UnsatisfiedConstraint):
                check_files(generator.root/'program.lcir',target,first['public'])
            self.assertEqual(len(meta['links']),{'ecdsa':15,'eddsa':6,'ed25519':10}[variant])
            self.assertTrue(all(link['combined_wire']>=meta['prefix']['wires'] for link in meta['links']))
        self.audit['checks']['valid_foreign_signature_modules_rejected']=len(self.variants)

    def test_payment_and_authorization_input_mutations(self):
        mutations=[('chain',('public','chain_id')),('pool',('public','pool_id')),
                   ('root',('public','root')),('nullifier',('public','nullifiers',0)),
                   ('commitment',('public','commitments',0)),('value',('private','inputs',0,'value')),
                   ('merkle-path',('private','inputs',0,'path',0)),
                   ('whitelist-signature',('private','owner_eligibility','whitelist',2)),
                   ('blacklist-timestamp',('private','owner_eligibility','timestamp'))]
        rejected=0
        for variant,cases in self.cases.items():
            selected=mutations+[('owner-signature',('private','owner_signature','s' if variant=='ecdsa' else 'S'))]
            for name,path in selected:
                data=copy.deepcopy(cases[0]['input'])
                # Do not let the fixture oracle hint provide the rejection:
                # changed auth domains must reach the actual signature module.
                data.pop('reference_auth_digest',None)
                parent=data
                for key in path[:-1]:parent=parent[key]
                parent[path[-1]]=str((int(parent[path[-1]])+1)%FR)
                stem=self.output/variant/('invalid-'+name)
                with self.subTest(variant=variant,mutation=name):
                    with self.assertRaises((ValueError,RuntimeError)):
                        self.generators[variant].generate(data,stem.with_suffix('.lwit'),stem.with_suffix('.json'))
                    self.assertFalse(stem.with_suffix('.lwit').exists())
                    rejected+=1
        self.audit['checks']['mutated_payment_or_authorization_inputs_rejected']=rejected

    def test_shared_source_attestation_rejects_changes(self):
        for variant,generator in self.generators.items():
            metadata=copy.deepcopy(generator.metadata)
            metadata['source_sha256']['ecdsa/reusable.py']='0'*64
            with tempfile.TemporaryDirectory(prefix='payment-attestation-test-') as temp:
                root=Path(temp);(root/'metadata.json').write_text(json.dumps(metadata))
                with self.assertRaisesRegex(ValueError,'setup/source identity mismatch'):
                    payment.Generator(root)
        self.audit['checks']['altered_shared_source_attestation_rejected']=len(self.variants)


if __name__=='__main__':unittest.main()
