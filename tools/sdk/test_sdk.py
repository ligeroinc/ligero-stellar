"""Security and portability checks for the SDK's artifact orchestration."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('stellar_sdk', HERE/'main.py')
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)
sys.path.insert(0,str(HERE.parent/'ecdsa'))
from check_serialized import check_bytes, UnsatisfiedConstraint


class SDKTests(unittest.TestCase):
    def test_same_smoke_program_accepts_distinct_witnesses_and_rejects_splice(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sdk.smoke_circuit(root/'circuit',7,root/'first.lwit',root/'first.json')
            program = (root/'circuit/program.lcir').read_bytes()
            sdk.smoke_circuit(None,11,root/'second.lwit',root/'second.json')
            for name, public in [('first',49),('second',121)]:
                result = check_bytes(program,(root/(name+'.lwit')).read_bytes(),[public])
                self.assertEqual(result['quadratic'],32)
            with self.assertRaises(UnsatisfiedConstraint):
                check_bytes(program,(root/'second.lwit').read_bytes(),[49])
            with self.assertRaises(UnsatisfiedConstraint):
                check_bytes(program,(root/'first.lwit').read_bytes(),[49],overrides={0:8})

    def test_existing_key_directory_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            key = root/'pk.bin';key.write_bytes(b'existing key')
            with self.assertRaises(FileExistsError):sdk.fresh_directory(root)
            self.assertEqual(key.read_bytes(),b'existing key')

    def test_expected_application_inputs_are_required_and_independent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sdk.write_json(root/'tuple.json',{'r':'1','s':'2','f':'3','indices':[0],'public_inputs':['49']})
            sdk.write_json(root/'good.json',['49']);sdk.write_json(root/'bad.json',['121'])
            sdk.check_public(root/'tuple.json',root/'good.json')
            with self.assertRaisesRegex(ValueError,'independently supplied'):
                sdk.check_public(root/'tuple.json',root/'bad.json')
            args = type('Args',(),{'public':root/'bad.json','helper':'unreachable','threads':1})()
            (root/'public-tuple.json').write_bytes((root/'tuple.json').read_bytes())
            with patch.object(sdk,'run') as invoke:
                with self.assertRaises(ValueError):sdk.pair_verify(args,root,root,root,{})
                invoke.assert_not_called()

    def test_noncanonical_and_ambiguous_public_json_are_rejected(self):
        for value in (True,1,-1,'01','-1','+1','1.0',' 1',str(sdk.FIELD)):
            with self.subTest(value=value),self.assertRaises(ValueError):sdk.scalar(value)
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'input.json'
            path.write_text('{"public_inputs":["1"],"public_inputs":["2"]}')
            with self.assertRaisesRegex(ValueError,'Duplicate'):sdk.public_values(path)
            sdk.write_json(path,{'public_inputs':['1']})
            self.assertEqual(sdk.public_values(path),['1'])

    def test_changed_setup_fails_before_proving(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);program=root/'program.lcir';program.write_bytes(b'program')
            sdk.write_json(root/'sdk.json',{'schema':sdk.SCHEMA,'profile':'smoke','masking':'coset3-v1',
                'sha256':{'program.lcir':sdk.digest(program)}})
            sdk.load_setup(root)
            program.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'integrity'):sdk.load_setup(root)

    def test_vendored_dependencies_need_no_sibling_checkout(self):
        sys.path.insert(0,str(HERE.parent/'payment'))
        import source
        pins=source.validate_sources()
        self.assertEqual(len(pins['sha256']),5)
        self.assertTrue(all(str(path).startswith('third_party/payment/') for path in pins['sha256']))
        self.assertEqual(tuple(map(len,source.poseidon1_constants())),(195,9))

    def test_verification_does_not_require_proving_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'companion').mkdir()
            key=root/'companion/verifying.key';key.write_bytes(b'verification key')
            sdk.write_json(root/'sdk.json',{'schema':sdk.SCHEMA,'profile':'smoke','masking':'coset3-v1',
                'sha256':{'companion/verifying.key':sdk.digest(key),
                          'companion/proving.key':'00'*32}})
            sdk.load_setup(root,proving=False)
            with self.assertRaises(FileNotFoundError):sdk.load_setup(root)


if __name__ == '__main__':unittest.main()
