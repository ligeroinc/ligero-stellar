"""Independent binary checks of private signature-module composition."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

import compose

_spec = importlib.util.spec_from_file_location(
    'composition_independent_checker', Path(__file__).resolve().parents[1] / 'ecdsa' / 'check_serialized.py')
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)
P = compose.FIELDS[4][0]


def scalar(value, width=32):
    return value.to_bytes(width, 'little')


def linear(terms, constant=0, prime=P, width=32):
    return (b'\x01' + struct.pack('<I', len(terms)) + scalar(constant % prime, width)
            + b''.join(struct.pack('<I', wire) + scalar(coefficient % prime, width)
                       for wire, coefficient in terms))


def quadratic(a, b, c):
    return b'\x02' + struct.pack('<III', a, b, c)


def program(wires, publics, operations, field=4):
    return (b'LCIR0002' + struct.pack('<IIII', field, wires, len(operations), len(publics))
            + b''.join(struct.pack('<I', index) for index in publics) + b''.join(operations))


def witness(values, field=4):
    width = compose.FIELDS[field][1]
    return b'LWIT0001' + struct.pack('<II', field, len(values)) + b''.join(scalar(x, width) for x in values)


class CompositionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.prefix = self.write('prefix.lcir', program(3, [0], [quadratic(1, 1, 2), linear([(0, 1), (2, -1)])]))
        self.module = self.write('module.lcir', program(2, [0, 1], [quadratic(0, 0, 1)]))
        self.pw = self.write('prefix.lwit', witness([9, 3, 9]))
        self.mw = self.write('module.lwit', witness([3, 9]))

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def build(self, name='combined.lcir', **kwargs):
        return compose.compose_circuits(self.prefix, self.module, self.root / name, [1, 2],
                                        module_public_order=['private-x', 'private-square'], **kwargs)

    def test_private_public_header_and_exact_counts(self):
        meta_path = self.root / 'composition.json'
        metadata = self.build(metadata_path=meta_path)
        self.assertEqual(json.loads(meta_path.read_text()), metadata)
        self.assertEqual(metadata['wires'], 5)
        self.assertEqual(metadata['operations'], 5)
        self.assertEqual(metadata['linear_operations'], 3)
        self.assertEqual(metadata['linear_equations'], 4)  # Three explicit + one header binding.
        self.assertEqual(metadata['quadratic_equations'], 2)
        self.assertEqual(metadata['public_wire_ids'], [0])
        self.assertEqual([x['combined_wire'] for x in metadata['links']], [3, 4])
        out, public = self.root / 'combined.lwit', self.root / 'public.json'
        result = compose.WitnessComposer(metadata).concatenate(self.pw, self.mw, out, public_path=public)
        self.assertEqual(result['public_inputs'], ['9'])
        self.assertEqual(json.loads(public.read_text()), {'public_inputs': ['9']})
        actual = checker.check_files(self.root / 'combined.lcir', out, [9])
        self.assertEqual(actual['public_wire_ids'], [0])
        self.assertEqual(actual['linear'], 3)
        self.assertEqual(actual['quadratic'], 2)
        self.assertEqual(out.read_bytes(), witness([9, 3, 9, 3, 9]))

    def test_valid_module_under_another_input_cannot_be_spliced(self):
        metadata = self.build()
        different = self.write('different-module.lwit', witness([4, 16]))
        checker.check_files(self.module, different, [4, 16])  # Independently valid module.
        with self.assertRaisesRegex(ValueError, 'differs from prefix binding'):
            compose.concatenate_witnesses(self.pw, different, self.root / 'rejected.lwit', metadata)
        self.assertFalse((self.root / 'rejected.lwit').exists())
        # A malicious prover can bypass the concatenator, so verify the actual
        # binary linking equations reject a manually forged concatenation too.
        forged = self.write('forged.lwit', witness([9, 3, 9, 4, 16]))
        with self.assertRaisesRegex(checker.UnsatisfiedConstraint, 'Linear operation 3'):
            checker.check_files(self.root / 'combined.lcir', forged, [9])

    def test_fresh_witness_reuses_identical_fixed_program(self):
        metadata = self.build()
        original = (self.root / 'combined.lcir').read_bytes()
        composer = compose.WitnessComposer(metadata)
        # Caller-owned metadata cannot alter the preloaded wire layout.
        metadata['links'][0]['prefix_wire'] = 0
        self.pw.write_bytes(witness([16, 4, 16]))
        self.mw.write_bytes(witness([4, 16]))
        result = composer.concatenate(self.pw, self.mw, self.root / 'fresh.lwit')
        self.assertEqual(result['public_inputs'], ['16'])
        checker.check_files(self.root / 'combined.lcir', self.root / 'fresh.lwit', [16])
        self.assertEqual((self.root / 'combined.lcir').read_bytes(), original)
        with self.assertRaises(checker.UnsatisfiedConstraint):
            checker.check_files(self.root / 'combined.lcir', self.root / 'fresh.lwit', [9])

    def test_boundary_wires_only_referenced_by_links(self):
        self.prefix.write_bytes(program(2, [0], [linear([(0, 1)], -9)]))
        self.module.write_bytes(program(3, [0], [quadratic(1, 1, 2)]))
        metadata = compose.compose_circuits(self.prefix, self.module, self.root / 'combined.lcir', [1])
        self.pw.write_bytes(witness([9, 3]))
        self.mw.write_bytes(witness([3, 2, 4]))
        compose.concatenate_witnesses(self.pw, self.mw, self.root / 'combined.lwit', metadata)
        checker.check_files(self.root / 'combined.lcir', self.root / 'combined.lwit', [9])

    def test_malformed_circuits_and_binding_plans(self):
        good_module = self.module.read_bytes()
        invalid = {
            'magic': b'LCIR9999' + good_module[8:],
            'truncated': good_module[:-1],
            'trailing': good_module + b'\0',
            'duplicate-public': program(2, [0, 0], [quadratic(0, 0, 1)]),
            'bad-public': program(2, [0, 2], [quadratic(0, 0, 1)]),
            'bad-reference': program(2, [0, 1], [quadratic(0, 0, 2)]),
            'noncanonical-coefficient': program(2, [0, 1], [b'\x01' + struct.pack('<I', 1) + scalar(0) + struct.pack('<I', 0) + scalar(P)]),
            'noncanonical-constant': program(2, [0, 1], [b'\x01' + struct.pack('<I', 0) + scalar(P)]),
            'bad-tag': program(2, [0, 1], [b'\x03']),
            'unreferenced': program(3, [0, 1], [quadratic(0, 0, 1)]),
            'oversized-terms': program(2, [0, 1], [b'\x01' + struct.pack('<I', 0xffffffff) + scalar(0)]),
            'oversized-wires': b'LCIR0002' + struct.pack('<IIII', 4, 0xffffffff, 1, 0),
            'zero-operations': program(2, [0, 1], []),
        }
        for name, encoded in invalid.items():
            with self.subTest(name=name):
                self.module.write_bytes(encoded)
                with self.assertRaises(ValueError):
                    self.build()
                self.assertFalse((self.root / 'combined.lcir').exists())
        self.module.write_bytes(good_module)
        for bindings in ([], [1], [1, 3], [True, 2], [1, 2, 2], [-1, 2]):
            with self.subTest(bindings=bindings), self.assertRaises(ValueError):
                compose.compose_circuits(self.prefix, self.module, self.root / 'combined.lcir', bindings)
        self.module.write_bytes(program(2, [0, 1], [quadratic(0, 0, 1)], field=1))
        with self.assertRaisesRegex(ValueError, 'field mismatch'):
            self.build()

    def test_noncanonical_or_mismatched_witness_rejected_before_output(self):
        metadata = self.build()
        good = self.mw.read_bytes()
        malformed = [good[:-1], good + b'\0', b'LWIT9999' + good[8:],
                     b'LWIT0001' + struct.pack('<II', 1, 2) + good[16:],
                     b'LWIT0001' + struct.pack('<II', 4, 3) + good[16:],
                     witness([P, 9])]
        for data in malformed:
            with self.subTest(data=data[:16]):
                self.mw.write_bytes(data)
                with self.assertRaises(ValueError):
                    compose.concatenate_witnesses(self.pw, self.mw, self.root / 'bad.lwit', metadata)
                self.assertFalse((self.root / 'bad.lwit').exists())

    def test_tampered_metadata_rejected(self):
        metadata = self.build()
        changes = [lambda m: m['links'][0].__setitem__('combined_wire', 2),
                   lambda m: m['links'][0].__setitem__('module_wire', 1),
                   lambda m: m.__setitem__('public_wire_ids', [0, 3]),
                   lambda m: m.__setitem__('linear_equations', 6),
                   lambda m: m.__setitem__('operations', 4),
                   lambda m: m.__setitem__('wires', 4)]
        for change in changes:
            bad = copy.deepcopy(metadata)
            change(bad)
            with self.assertRaises(ValueError):
                compose.WitnessComposer(bad)

    def test_output_collision_does_not_modify_sources(self):
        original = self.prefix.read_bytes()
        with self.assertRaises(ValueError):
            compose.compose_circuits(self.prefix, self.module, self.prefix, [1, 2])
        self.assertEqual(self.prefix.read_bytes(), original)
        metadata = self.build()
        original = self.pw.read_bytes()
        with self.assertRaises(ValueError):
            compose.concatenate_witnesses(self.pw, self.mw, self.pw, metadata)
        self.assertEqual(self.pw.read_bytes(), original)
        with self.assertRaises(FileExistsError):
            self.build()


if __name__ == '__main__':
    unittest.main()
