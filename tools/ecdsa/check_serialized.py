#!/usr/bin/env python3
"""Independent LCIR0002/LWIT parser and constraint checker.

Uses only the documented binary format, not emitter expression evaluation or the
C++ loader. A zero exit code means all public bindings, linear equations, and
quadratic equations hold on the supplied witness. This is not a proof verifier.
"""
import argparse
import json
import mmap
import struct
import tempfile
import unittest
from pathlib import Path

FIELDS = {
    1: (2013265921, 4),
    2: (2130706433, 4),
    3: (2**64 - 2**32 + 1, 8),
    4: (21888242871839275222246405745257275088548364400416034343698204186575808495617, 32),
}


class InvalidCircuit(ValueError):
    pass


class UnsatisfiedConstraint(ValueError):
    pass


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        if size < 0 or size > len(self.data) - self.pos:
            raise InvalidCircuit("Truncated binary record")
        result = self.data[self.pos:self.pos + size]
        self.pos += size
        return result

    def u32(self):
        return int.from_bytes(self.take(4), 'little')

    def byte(self):
        return self.take(1)[0]

    def scalar(self, prime, width):
        value = int.from_bytes(self.take(width), 'little')
        if value >= prime:
            raise InvalidCircuit("Noncanonical field scalar")
        return value

    def done(self):
        if self.pos != len(self.data):
            raise InvalidCircuit("Unexpected trailing binary data")


def check_bytes(circuit, witness, expected_public, overrides=None):
    """Verify records from bytes or mmap, optionally mutating selected witnesses.

    Overrides support adversarial tests without creating another very large
    witness file. They are canonical field values, not an alternative circuit.
    """
    c = Reader(circuit)
    w = Reader(witness)
    if c.take(8) != b'LCIR0002' or w.take(8) != b'LWIT0001':
        raise InvalidCircuit("Invalid circuit or witness magic")
    field = c.u32()
    if field not in FIELDS:
        raise InvalidCircuit("Unknown field ID")
    prime, width = FIELDS[field]
    wires, operations, publics = c.u32(), c.u32(), c.u32()
    if not 0 < wires <= 16_000_000 or not 0 < operations <= 32_000_000 or publics > wires:
        raise InvalidCircuit('Invalid circuit dimensions')
    if w.u32() != field or w.u32() != wires:
        raise InvalidCircuit("Circuit/witness header mismatch")
    witness_offset = w.pos
    if len(witness) - witness_offset != wires * width:
        raise InvalidCircuit("Witness length mismatch")
    # Validate all witness elements, including any otherwise unused wire.
    for _ in range(wires):
        w.scalar(prime, width)
    w.done()
    overrides = overrides or {}
    for key, value in overrides.items():
        if not 0 <= key < wires or not 0 <= value < prime:
            raise InvalidCircuit("Invalid witness override")

    def wire_id():
        idx = c.u32()
        if idx >= wires:
            raise InvalidCircuit("Wire index out of range")
        return idx

    def value(idx):
        if idx in overrides:
            return overrides[idx]
        start = witness_offset + idx * width
        return int.from_bytes(witness[start:start + width], 'little')

    if len(expected_public) != publics or any(type(x) is not int or x < 0 or x >= prime for x in expected_public):
        raise InvalidCircuit('Wrong or noncanonical expected public inputs')
    public_ids = []
    seen_public = set()
    for public_index in range(publics):
        idx = wire_id()
        if idx in seen_public:
            raise InvalidCircuit('Duplicate public wire')
        seen_public.add(idx)
        expected = expected_public[public_index]
        if value(idx) != expected:
            raise UnsatisfiedConstraint(f"Public binding differs at wire {idx}")
        public_ids.append(idx)
    linear = quadratic = terms = 0
    for operation in range(operations):
        tag = c.byte()
        if tag == 1:
            linear += 1
            count = c.u32()
            if count > wires:
                raise InvalidCircuit('Oversized linear equation')
            # Prevent a hostile term count from causing a huge loop before EOF.
            if count > (len(c.data) - c.pos - width) // (4 + width):
                raise InvalidCircuit("Linear term count exceeds remaining bytes")
            residual = c.scalar(prime, width)
            for _ in range(count):
                idx = wire_id()
                coefficient = c.scalar(prime, width)
                residual += coefficient * value(idx)
            terms += count
            if residual % prime:
                raise UnsatisfiedConstraint(f"Linear operation {operation} is unsatisfied")
        elif tag == 2:
            quadratic += 1
            a, b, z = wire_id(), wire_id(), wire_id()
            if (value(a) * value(b) - value(z)) % prime:
                raise UnsatisfiedConstraint(f"Quadratic operation {operation} is unsatisfied")
        else:
            raise InvalidCircuit(f"Unknown operation tag {tag}")
    c.done()
    return dict(field_id=field, wires=wires, operations=operations,
                public_inputs=publics, linear=linear, quadratic=quadratic,
                linear_terms=terms, public_wire_ids=public_ids)


def check_files(circuit, witness, expected_public, overrides=None):
    with open(circuit, 'rb') as cf, open(witness, 'rb') as wf:
        # Empty/malformed files receive the same checked parser error.
        if cf.seek(0, 2) == 0 or wf.seek(0, 2) == 0:
            raise InvalidCircuit("Empty circuit or witness")
        cf.seek(0); wf.seek(0)
        with mmap.mmap(cf.fileno(), 0, access=mmap.ACCESS_READ) as cm:
            with mmap.mmap(wf.fileno(), 0, access=mmap.ACCESS_READ) as wm:
                return check_bytes(cm, wm, expected_public, overrides)

