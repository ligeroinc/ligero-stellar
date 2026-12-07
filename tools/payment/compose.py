"""Privately link a fixed LCIR module to a payment prefix.

Composition changes topology once, offline. A module's former public inputs
become private cells constrained equal to ordered prefix wires. Only the
prefix public header survives. Online witness composition performs no circuit
construction and does not infer a new statement from witness values.

Metadata is part of the trusted, authenticated setup, just like the LCIR and
the witness-generation plans. Numeric checks here catch bad concatenation;
the appended LCIR equations enforce the links against malicious witnesses.
"""
from contextlib import contextmanager
import hashlib
import json
import mmap
from pathlib import Path
import shutil
import struct
import time


SCHEMA = 'ligetron.payment.private-composition.v1'
FIELDS = {
    1: (2013265921, 4),
    2: (2130706433, 4),
    3: (2**64 - 2**32 + 1, 8),
    4: (21888242871839275222246405745257275088548364400416034343698204186575808495617, 32),
}
MAX_BYTES = 1 << 30
MAX_WIRES = 16_000_000
MAX_OPERATIONS = 32_000_000
MAX_PUBLIC = 1024
U32 = struct.Struct('<I')


def _integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'Invalid {label}')
    return value


@contextmanager
def _mapped(path):
    with open(path, 'rb') as source:
        size = source.seek(0, 2)
        if not 0 < size <= MAX_BYTES:
            raise ValueError('Empty or oversized arithmetic input')
        source.seek(0)
        with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
            yield data


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        if size < 0 or size > len(self.data) - self.pos:
            raise ValueError('Truncated arithmetic record')
        start = self.pos
        self.pos += size
        return self.data[start:self.pos]

    def u32(self):
        return U32.unpack(self.take(4))[0]

    def scalar(self, prime, width):
        encoded = self.take(width)
        if int.from_bytes(encoded, 'little') >= prime:
            raise ValueError('Noncanonical arithmetic scalar')
        return encoded


def _inspect_circuit(path, *, extra_references=(), offset=0, output=None):
    """Validate a complete program; optionally emit only its remapped body."""
    with _mapped(path) as data:
        rd = _Reader(data)
        if rd.take(8) != b'LCIR0002':
            raise ValueError('Wrong circuit format/version')
        field = rd.u32()
        if field not in FIELDS:
            raise ValueError('Unknown arithmetic field')
        prime, width = FIELDS[field]
        wires = _integer(rd.u32(), 1, MAX_WIRES, 'wire count')
        operations = _integer(rd.u32(), 1, MAX_OPERATIONS, 'operation count')
        count = _integer(rd.u32(), 0, min(MAX_PUBLIC, wires), 'public count')
        _integer(offset, 0, MAX_WIRES - wires, 'wire offset')
        referenced = bytearray(wires)

        def wire():
            index = rd.u32()
            if index >= wires:
                raise ValueError('Wire index out of range')
            referenced[index] = 1
            return index

        public_ids = [wire() for _ in range(count)]
        if len(set(public_ids)) != count:
            raise ValueError('Duplicate public wire')
        for index in extra_references:
            referenced[_integer(index, 0, wires - 1, 'binding wire')] = 1
        body_offset = rd.pos
        linear = quadratic = terms = 0
        for _ in range(operations):
            tag = rd.take(1)
            if tag == b'\x01':
                linear += 1
                term_count = rd.u32()
                if len(data) - rd.pos < width or term_count > (len(data) - rd.pos - width) // (4 + width):
                    raise ValueError('Linear term count exceeds remaining bytes')
                constant = rd.scalar(prime, width)
                if output is not None:
                    output.write(tag + U32.pack(term_count) + constant)
                for _ in range(term_count):
                    index, coefficient = wire(), rd.scalar(prime, width)
                    if output is not None:
                        output.write(U32.pack(index + offset) + coefficient)
                terms += term_count
            elif tag == b'\x02':
                quadratic += 1
                ids = (wire(), wire(), wire())
                if output is not None:
                    output.write(tag + struct.pack('<III', *(x + offset for x in ids)))
            else:
                raise ValueError('Unknown arithmetic operation')
        if rd.pos != len(data):
            raise ValueError('Trailing arithmetic circuit data')
        if 0 in referenced:
            raise ValueError('Unreferenced arithmetic wire')
        return {
            'path': str(Path(path).resolve()),
            'sha256': hashlib.sha256(data).hexdigest(),
            'bytes': len(data), 'field_id': field,
            'wires': wires, 'operations': operations,
            'linear_operations': linear, 'quadratic_equations': quadratic,
            'linear_terms': terms, 'public_wire_ids': public_ids,
            'public_bindings': count, 'linear_equations': linear + count,
            'body_offset': body_offset,
        }


def _safe_output(path, sources):
    target = Path(path)
    if target.resolve() in {Path(x).resolve() for x in sources}:
        raise ValueError('Output must not replace a source artifact')
    if target.exists():
        raise FileExistsError(target)
    return target


def compose_circuits(prefix_program, module_program, output_program, bindings,
                     *, module_public_order=None, metadata_path=None):
    """Compose once; ``bindings[i]`` links module public i to a prefix wire.

    ``module_public_order`` optionally supplies one descriptive name per wire
    (15 ECDSA limbs or 6 EdDSA elements), in the module header's exact order.
    Existing output files are never overwritten. The returned JSON-compatible
    metadata may be preloaded into :class:`WitnessComposer`.
    """
    bindings = list(bindings)
    prefix = _inspect_circuit(prefix_program, extra_references=bindings)
    module = _inspect_circuit(module_program)
    if prefix['field_id'] != module['field_id']:
        raise ValueError('Composition field mismatch')
    if not prefix['public_wire_ids']:
        raise ValueError('Combined circuit requires prefix public bindings')
    if not bindings or len(bindings) != module['public_bindings']:
        raise ValueError('Bindings must cover every module public input in order')
    for index in bindings:
        _integer(index, 0, prefix['wires'] - 1, 'binding wire')
    names = list(module_public_order) if module_public_order is not None else [str(i) for i in range(len(bindings))]
    if len(names) != len(bindings) or any(type(x) is not str or not x for x in names) or len(set(names)) != len(names):
        raise ValueError('Invalid module public ordering labels')
    wires = _integer(prefix['wires'] + module['wires'], 1, MAX_WIRES, 'combined wire count')
    operations = _integer(prefix['operations'] + module['operations'] + len(bindings),
                          1, MAX_OPERATIONS, 'combined operation count')
    field = prefix['field_id']
    prime, width = FIELDS[field]
    links = [dict(name=name, prefix_wire=p, module_wire=m,
                  combined_wire=prefix['wires'] + m)
             for name, p, m in zip(names, bindings, module['public_wire_ids'])]
    encoded_size = (24 + 4 * prefix['public_bindings']
                    + prefix['bytes'] - prefix['body_offset']
                    + module['bytes'] - module['body_offset']
                    + len(links) * (5 + width + 2 * (4 + width)))
    if encoded_size > MAX_BYTES or 16 + wires * width > MAX_BYTES:
        raise ValueError('Combined artifact exceeds loader size limit')
    target = _safe_output(output_program, (prefix_program, module_program))
    meta_target = None
    if metadata_path is not None:
        meta_target = _safe_output(metadata_path, (prefix_program, module_program, output_program))
    created = meta_created = False
    try:
        with target.open('xb') as output:
            created = True
            output.write(b'LCIR0002' + struct.pack('<IIII', field, wires, operations, prefix['public_bindings']))
            for index in prefix['public_wire_ids']:
                output.write(U32.pack(index))
            with open(prefix_program, 'rb') as source:
                source.seek(prefix['body_offset'])
                shutil.copyfileobj(source, output, 1 << 20)
            rechecked_module = _inspect_circuit(module_program, offset=prefix['wires'], output=output)
            if rechecked_module['sha256'] != module['sha256']:
                raise ValueError('Module program changed during composition')
            for link in links:
                output.write(b'\x01' + U32.pack(2) + bytes(width)
                             + U32.pack(link['combined_wire']) + (1).to_bytes(width, 'little')
                             + U32.pack(link['prefix_wire']) + (prime - 1).to_bytes(width, 'little'))
        if target.stat().st_size != encoded_size:
            raise ValueError('Unexpected composed program length')
        # Ensure the prefix copied above was the one inspected before opening output.
        with open(prefix_program, 'rb') as source:
            if hashlib.file_digest(source, 'sha256').hexdigest() != prefix['sha256']:
                raise ValueError('Prefix program changed during composition')
        with target.open('rb') as source:
            combined_hash = hashlib.file_digest(source, 'sha256').hexdigest()
        linear_operations = prefix['linear_operations'] + module['linear_operations'] + len(links)
        metadata = {
            'schema': SCHEMA, 'field_id': field, 'scalar_bytes': width,
            'prefix': prefix, 'module': module, 'links': links,
            'program': str(target.resolve()), 'program_sha256': combined_hash,
            'program_bytes': encoded_size, 'wires': wires, 'operations': operations,
            'linear_operations': linear_operations,
            'linear_equations': linear_operations + prefix['public_bindings'],
            'quadratic_equations': prefix['quadratic_equations'] + module['quadratic_equations'],
            'linear_terms': prefix['linear_terms'] + module['linear_terms'] + 2 * len(links),
            'public_bindings': prefix['public_bindings'],
            'public_wire_ids': list(prefix['public_wire_ids']),
            'module_public_order': names,
        }
        WitnessComposer(metadata)  # Check the stored plan independently of emission.
        if meta_target is not None:
            with meta_target.open('x') as output:
                meta_created = True
                json.dump(metadata, output, indent=2)
                output.write('\n')
        return metadata
    except BaseException:
        if created:
            target.unlink(missing_ok=True)
        if meta_created:
            meta_target.unlink(missing_ok=True)
        raise


class WitnessComposer:
    """Prevalidated fixed layout; no LCIR parsing occurs per proof request."""
    def __init__(self, metadata):
        # Copy so caller mutation cannot change a preloaded layout mid-session.
        meta = json.loads(json.dumps(metadata))
        if meta.get('schema') != SCHEMA or meta.get('field_id') not in FIELDS:
            raise ValueError('Unsupported composition metadata')
        self.field = meta['field_id']
        self.prime, self.width = FIELDS[self.field]
        if meta.get('scalar_bytes') != self.width:
            raise ValueError('Composition scalar width mismatch')
        self.prefix_wires = _integer(meta['prefix']['wires'], 1, MAX_WIRES, 'prefix wires')
        self.module_wires = _integer(meta['module']['wires'], 1, MAX_WIRES, 'module wires')
        for name in ('prefix', 'module'):
            source = meta[name]
            if source['field_id'] != self.field:
                raise ValueError('Composition source field mismatch')
            _integer(source['operations'], 1, MAX_OPERATIONS, 'source operations')
            _integer(source['linear_operations'], 0, source['operations'], 'source linears')
            _integer(source['quadratic_equations'], 0, source['operations'], 'source quadratics')
            if source['linear_operations'] + source['quadratic_equations'] != source['operations']:
                raise ValueError('Composition source equation counts disagree')
        self.wires = _integer(meta['wires'], 1, MAX_WIRES, 'combined wires')
        if self.wires != self.prefix_wires + self.module_wires:
            raise ValueError('Composition wire counts disagree')
        if 16 + self.width * self.wires > MAX_BYTES:
            raise ValueError('Combined witness exceeds loader size limit')
        self.public_ids = tuple(meta['public_wire_ids'])
        if not 0 < len(self.public_ids) <= MAX_PUBLIC or len(set(self.public_ids)) != len(self.public_ids):
            raise ValueError('Invalid composition public bindings')
        for index in self.public_ids:
            _integer(index, 0, self.prefix_wires - 1, 'prefix public wire')
        if list(self.public_ids) != meta['prefix']['public_wire_ids'] or len(self.public_ids) != meta['public_bindings']:
            raise ValueError('Composition changed prefix public bindings')
        module_public = meta['module']['public_wire_ids']
        if not module_public or len(set(module_public)) != len(module_public) or len(module_public) > MAX_PUBLIC:
            raise ValueError('Invalid module public bindings')
        self.links = []
        if len(meta['links']) != len(module_public) or len(meta['module_public_order']) != len(module_public):
            raise ValueError('Incomplete composition links')
        for n, (link, module_id) in enumerate(zip(meta['links'], module_public)):
            _integer(module_id, 0, self.module_wires - 1, 'module public wire')
            prefix_id = _integer(link['prefix_wire'], 0, self.prefix_wires - 1, 'prefix link wire')
            if (link['module_wire'] != module_id or link['combined_wire'] != self.prefix_wires + module_id
                    or link['name'] != meta['module_public_order'][n]):
                raise ValueError('Composition link order or offset mismatch')
            self.links.append((prefix_id, module_id))
        self.links = tuple(self.links)
        if (meta['operations'] != meta['prefix']['operations'] + meta['module']['operations'] + len(self.links)
                or meta['linear_operations'] != meta['prefix']['linear_operations'] + meta['module']['linear_operations'] + len(self.links)
                or meta['linear_equations'] != meta['linear_operations'] + len(self.public_ids)
                or meta['quadratic_equations'] != meta['prefix']['quadratic_equations'] + meta['module']['quadratic_equations']):
            raise ValueError('Composition equation counts disagree')
        _integer(meta['operations'], 1, MAX_OPERATIONS, 'combined operations')
        self.metadata = meta

    def _validate_witness(self, data, expected_wires):
        if len(data) != 16 + expected_wires * self.width or data[:8] != b'LWIT0001':
            raise ValueError('Wrong witness format or length')
        if struct.unpack_from('<II', data, 8) != (self.field, expected_wires):
            raise ValueError('Witness field or wire count mismatch')
        for start in range(16, len(data), self.width):
            if int.from_bytes(data[start:start + self.width], 'little') >= self.prime:
                raise ValueError('Noncanonical witness scalar')

    def concatenate(self, prefix_witness, module_witness, output_witness, *, public_path=None):
        """Validate canonical inputs, enforce link equality, and concatenate."""
        started = time.perf_counter()
        target = _safe_output(output_witness, (prefix_witness, module_witness))
        public_target = None
        if public_path is not None:
            public_target = _safe_output(public_path, (prefix_witness, module_witness, output_witness))
        with _mapped(prefix_witness) as prefix, _mapped(module_witness) as module:
            self._validate_witness(prefix, self.prefix_wires)
            self._validate_witness(module, self.module_wires)

            def encoded(data, index):
                start = 16 + index * self.width
                return data[start:start + self.width]

            for n, (p, m) in enumerate(self.links):
                if encoded(prefix, p) != encoded(module, m):
                    raise ValueError(f'Module input differs from prefix binding {n}')
            public = [str(int.from_bytes(encoded(prefix, i), 'little')) for i in self.public_ids]
            validated = time.perf_counter()
            created = public_created = False
            try:
                with target.open('xb') as output:
                    created = True
                    output.write(b'LWIT0001' + struct.pack('<II', self.field, self.wires))
                    for data in (prefix, module):
                        for start in range(16, len(data), 1 << 20):
                            output.write(data[start:min(start + (1 << 20), len(data))])
                if public_target is not None:
                    with public_target.open('x') as output:
                        public_created = True
                        json.dump({'public_inputs': public}, output, indent=2)
                        output.write('\n')
            except BaseException:
                if created:
                    target.unlink(missing_ok=True)
                if public_created:
                    public_target.unlink(missing_ok=True)
                raise
        finished = time.perf_counter()
        return {'public_inputs': public, 'wires': self.wires,
                'witness_bytes': 16 + self.wires * self.width,
                'validation_seconds': validated - started,
                'witness_write_seconds': finished - validated,
                'online_seconds': finished - started}


def concatenate_witnesses(prefix_witness, module_witness, output_witness, metadata, *, public_path=None):
    """Convenience wrapper; reuse WitnessComposer for a preloaded server."""
    return WitnessComposer(metadata).concatenate(prefix_witness, module_witness,
                                                output_witness, public_path=public_path)
