#!/usr/bin/env python3
"""Independent serialized checks for payment/signature authorization links."""
import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools/ecdsa'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import authorization as auth
import reusable
from check_serialized import check_bytes, UnsatisfiedConstraint


def export(c):
    c.body.seek(0)
    program = b'LCIR0002'+struct.pack('<IIII', 4, c.wire_count, c.operation_count, 0)+c.body.read()
    c.wbody.seek(0)
    witness = b'LWIT0001'+struct.pack('<II', 4, c.wire_count)+c.wbody.read()
    return program, witness


def metadata(c):
    return dict(operations=c.operation_count, quadratic_equations=c.quadratic_count,
                linear_equations=c.linear_count, public_wire_ids=[])


def changed(c, files, wire):
    idx = next(iter(wire.terms))
    with unittest.TestCase().assertRaises(UnsatisfiedConstraint):
        check_bytes(*files, [], overrides={idx: (c.value(wire)+1) % c.p})


class AuthorizationTests(unittest.TestCase):
    def test_stellar_sha256_and_fixed_plan_replay(self):
        for length in (0,3,55,56,64,88):
            raw=bytes(range(length))
            c=reusable.CompileCircuit()
            try:
                self.assertEqual(auth.bytes_value(c,auth.sha256(c,auth.constant_bytes(raw))),
                                 hashlib.sha256(raw).digest())
            finally:c.close()
        c=reusable.CompileCircuit()
        try:
            source=c.wire(0)
            digest=auth.stellar_digest(c,source)
            self.assertEqual(digest.digest,auth.stellar_reference(0))
            self.assertEqual(sum(c.value(v)<<(128*i) for i,v in enumerate(digest.limbs)),
                             int.from_bytes(digest.digest,'little'))
            files=export(c);check_bytes(*files,[])
            changed(c,files,source)
            for limb in digest.limbs:changed(c,files,limb)
            for value in (1,auth.BN254_FR-1,
                          int.from_bytes(hashlib.sha256(b'Stellar fixture').digest(),'big')%auth.BN254_FR):
                w=reusable.WitnessCircuit(c.plan,c.wire_count)
                try:
                    out=auth.stellar_digest(w,w.wire(value));w.finish(metadata(c))
                    self.assertEqual(out.digest,auth.stellar_reference(value))
                    witness=b'LWIT0001'+struct.pack('<II',4,w.wire_count)+w.wbody.getvalue()
                    check_bytes(files[0],witness,[])
                finally:w.wbody.close()
        finally:c.close()

    def test_reference_vectors(self):
        self.assertEqual(auth.keccak256_reference(b'').hex(),
                         'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(auth.keccak256_reference(b'abc').hex(),
                         '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45')
        self.assertNotEqual(auth.keccak256_reference(b'abc'), hashlib.sha3_256(b'abc').digest())
        # Cross-checked against the separately implemented, pinned LigeroClear
        # JavaScript authWalletMessage oracle (not this Python permutation).
        self.assertEqual(auth.eip191_reference(0).hex(),
                         '5e4106618209740b9f773a94c5667b9659a7a4e2691c7c8a78336e9889a6be07')
        self.assertEqual(auth.eip191_reference(auth.BN254_FR-1).hex(),
                         '0e3910a9c150edc9084f9feedb1ef719688112f59d12a0f8c063c460b21aba6c')
        for x in (-1, auth.BN254_FR, 1.0):
            with self.assertRaises(ValueError):
                auth.eip191_reference(x)

    def test_canonical_field_binding_rejects_alias(self):
        c = reusable.CompileCircuit()
        try:
            source = c.wire(0)
            bits = auth.canonical_field_bits(c, source)
            files = export(c)
            check_bytes(*files, [])
            # x+p has the same field reconstruction as x but is not the same
            # canonical message. Override every input bit to this alias.
            overrides = {next(iter(bit.terms)): (auth.BN254_FR >> i) & 1
                         for i, bit in enumerate(bits[:254])}
            with self.assertRaises(UnsatisfiedConstraint):
                check_bytes(*files, [], overrides=overrides)
            changed(c, files, source)
        finally:
            c.close()

    def test_coordinate_links_preserve_full_integer(self):
        c = reusable.CompileCircuit()
        try:
            # Values above Fr explicitly exercise the distinction between a
            # 256-bit coordinate and its residue in the native field.
            values = [auth.BN254_FR+7, (1 << 256)-1]
            owner = [c.wire(part) for x in values for part in (x >> 128, x % (1 << 128))]
            linked = auth.owner_signature_links(c, owner)
            for key, number in zip(('Qx', 'Qy'), values):
                self.assertEqual(sum(c.value(v) << (86*i) for i, v in enumerate(linked[key])), number)
            files = export(c)
            check_bytes(*files, [])
            for wire in owner+list(linked['Qx'])+list(linked['Qy']):
                changed(c, files, wire)
        finally:
            c.close()

    def test_full_keccak_and_fixed_plan_replay(self):
        c = reusable.CompileCircuit()
        try:
            source = c.wire(0)
            digest = auth.eip191_digest(c, source)
            self.assertEqual(digest.digest, auth.eip191_reference(0))
            self.assertEqual(sum(c.value(v) << (86*i) for i, v in enumerate(digest.limbs)), digest.v)
            files = export(c)
            check_bytes(*files, [])
            changed(c, files, source)
            changed(c, files, digest.limbs[0])
            changed(c, files, digest.limbs[-1])
            for value in (1, auth.BN254_FR-1,
                          int.from_bytes(hashlib.sha256(b'payment-authorization').digest(), 'big') % auth.BN254_FR):
                w = reusable.WitnessCircuit(c.plan, c.wire_count)
                try:
                    out = auth.eip191_digest(w, w.wire(value))
                    w.finish(metadata(c))
                    self.assertEqual(out.digest, auth.eip191_reference(value))
                    self.assertEqual(sum(w.value(v) << (86*i) for i, v in enumerate(out.limbs)), out.v)
                    witness = b'LWIT0001'+struct.pack('<II', 4, w.wire_count)+w.wbody.getvalue()
                    check_bytes(files[0], witness, [])
                finally:
                    w.wbody.close()
            print(f'authorization Keccak: {c.quadratic_count} quadratic, {c.linear_count} linear, {c.wire_count} wires', flush=True)
        finally:
            c.close()


if __name__ == '__main__':
    unittest.main()
