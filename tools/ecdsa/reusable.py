#!/usr/bin/env python3
"""Topology-only secp256k1 circuit and a preloaded value-only witness generator.

The allocation plan is a witness-generation hint, never a verifier input.
All generated values must satisfy the separately trusted LCIR0002 circuit.
"""
from array import array
from bisect import bisect_right
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import time

import lowering
from evaluate import P, N, digits

FIELD = lowering.BN254
LIMB_BITS = 86
WINDOW = 5
PUBLIC_NAMES = ('digest', 'r', 's', 'Qx', 'Qy')
PLAN_SCHEMA = 'ligetron.secp256k1.witness-plan.v2'
# Explicit reviewed migration identity, not a wildcard legacy-source exception.
REVIEWED_V1_SOURCE = {
    'evaluate.py': '24f6710f5912e5daa5cc3c6b7750b4f00c5c7fcc171d5de9988fab1daf17729e',
    'lowering.py': 'dba846950bf8f18a6d683de178c2036b83e6c27fdef50d68849d09e61ae04988',
    'reusable.py': 'a12c500b62a9be73651ab28fbf447b864730f0ae26d429f1635c3fc252a344c0',
}
REVIEWED_V1_CIRCUIT = '08dc3c0dfa20a695254c42d97604b15ef6843871d6a47c83017d3021d3f9262b'
REVIEWED_V1_PLAN = '449ac51fa575017fbb8d6c28d311b1d3a5263df1c3960eee35f0b31815b7e110'

# Eight canonical Boolean field elements for each byte; immutable and shared.
BYTE_BITS = tuple(b''.join(((byte >> bit) & 1).to_bytes(32, 'little')
                          for bit in range(8)) for byte in range(256))



def digest(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def source_digests():
    root = Path(__file__).resolve().parent
    return {name: digest(root/name) for name in ('evaluate.py', 'lowering.py', 'reusable.py')}


def parse_input(obj):
    if set(obj) != set(PUBLIC_NAMES):
        raise ValueError('Input requires exactly digest,r,s,Qx,Qy')
    out = []
    for key in PUBLIC_NAMES:
        value = obj[key]
        if not isinstance(value, str) or len(value) != 64 or value != value.lower():
            raise ValueError(f'{key} must be exactly 64 lowercase hexadecimal digits')
        try:
            number = int(value, 16)
        except ValueError:
            raise ValueError(f'Invalid hexadecimal {key}') from None
        if number.to_bytes(32, 'big').hex() != value:
            raise ValueError(f'Noncanonical hexadecimal {key}')
        out.append(number)
    z, r, s, x, y = out
    if not (1 <= r < N and 1 <= s < N and 0 <= x < P and 0 <= y < P):
        raise ValueError('Noncanonical or zero ECDSA input')
    if (y*y-x*x*x-7) % P:
        raise ValueError('Public key is not on secp256k1')
    return z, r, s, (x, y)


def encode_input(vec):
    z, r, s, q = vec
    return {key: f'{value:064x}' for key, value in zip(PUBLIC_NAMES, (z, r, s, *q))}


def public_values(vec):
    z, r, s, q = vec
    return [str(limb) for value in (z, r, s, *q) for limb in digits(value, LIMB_BITS, 3)]


class CompileCircuit(lowering.SerializedCircuit):
    def __init__(self):
        super().__init__('bn254', LIMB_BITS)
        self.plan = array('I')
        self._as_wire_depth = 0

    def as_wire(self, expression):
        outer = self._as_wire_depth == 0
        before = self.wire_count
        self._as_wire_depth += 1
        try:
            result = super().as_wire(expression)
        finally:
            self._as_wire_depth -= 1
        if outer:
            if self.wire_count-before not in (0, 1):
                raise RuntimeError('Unexpected as_wire allocation pattern')
            if self.wire_count-before == 1 and result != before:
                raise RuntimeError('Unexpected newly materialized wire')
            self.plan.append(result)
        return result

    def write_program(self, path):
        self.body.flush(); self.body.seek(0)
        import shutil
        with open(path, 'wb') as f:
            f.write(b'LCIR0002'+struct.pack('<IIII', 4, self.wire_count, self.operation_count, len(self.public)))
            for wire, _ in self.public:
                f.write(struct.pack('<I', wire))
            shutil.copyfileobj(self.body, f)

    def write_witness(self, path):
        self.wbody.flush(); self.wbody.seek(0)
        import shutil
        with open(path, 'wb') as f:
            f.write(b'LWIT0001'+struct.pack('<II', 4, self.wire_count))
            shutil.copyfileobj(self.wbody, f)

    def write_plan(self, path):
        values = array('I', self.plan)
        if sys.byteorder != 'little': values.byteswap()
        with open(path, 'wb') as f:
            f.write(b'LCWP0001'+struct.pack('<II', len(values), self.wire_count))
            values.tofile(f)

    def close(self):
        self.body.close(); self.wbody.close()


class Value:
    """Online field values; symbolic coefficient maps were fixed offline."""
    __slots__ = ('v',)
    def __init__(self, v): self.v = v % FIELD
    @staticmethod
    def get(x): return x.v if isinstance(x, Value) else x
    def __add__(self, x): return Value(self.v+self.get(x))
    __radd__ = __add__
    def __sub__(self, x): return Value(self.v-self.get(x))
    def __rsub__(self, x): return Value(self.get(x)-self.v)
    def __neg__(self): return Value(-self.v)
    def __mul__(self, x): return Value(self.v*self.get(x))
    __rmul__ = __mul__
    def __mod__(self, p):
        if p != FIELD: raise ValueError('Wrong native field')
        return self
    def __bool__(self): return bool(self.v)
    def __int__(self): return self.v
    def __eq__(self, x): return self.v == self.get(x)
    def __lshift__(self, n): return self*(1 << n)


class WitnessCircuit(lowering.SerializedCircuit):
    def __init__(self, plan, expected_wires):
        # Initialize only the numerical model and invocation-local witness.
        lowering.model.Circuit.__init__(self, 'bn254', LIMB_BITS)
        self.field='bn254'; self.field_id=4; self.size=32
        self.wbody=io.BytesIO()
        self.wire_count=0; self.operation_count=0; self.linear_count=0; self.quadratic_count=0
        self.public=[]; self.labels={}; self.stage_counts={}
        self.plan=plan; self.plan_at=0; self.expected_wires=expected_wires

    def value(self, x): return Value.get(x)

    def wire(self, v, label=None):
        value=self.value(v)
        if self.wire_count >= self.expected_wires:
            raise RuntimeError('Witness allocation exceeds fixed plan')
        self.wbody.write((value % FIELD).to_bytes(32, 'little'))
        self.wire_count += 1
        return Value(value)

    def eqlin(self, e):
        if self.value(e) % FIELD: raise ValueError('Unsatisfied linear equation')
        self.operation_count += 1; self.linear_count += 1

    def as_wire(self, e):
        if self.plan_at >= len(self.plan): raise RuntimeError('Witness exhausted fixed allocation plan')
        result=self.plan[self.plan_at]; self.plan_at += 1
        if result == self.wire_count:
            self.linear(e)
        elif result > self.wire_count:
            raise RuntimeError('Invalid witness allocation hint')
        return result

    def eqprod(self, a, b, c=0):
        if (self.value(a)*self.value(b)-self.value(c)) % FIELD:
            raise ValueError('Unsatisfied quadratic equation')
        self.as_wire(a); self.as_wire(b); self.as_wire(c)
        self.operation_count += 1; self.quadratic_count += 1

    def finish(self, metadata):
        if self.plan_at != len(self.plan) or self.wire_count != self.expected_wires:
            raise RuntimeError('Witness did not consume fixed allocation plan')
        if self.operation_count != metadata['operations'] or self.quadratic_count != metadata['quadratic_equations']:
            raise RuntimeError('Witness operation shape differs from setup')
        if self.linear_count+len(self.public) != metadata['linear_equations']:
            raise RuntimeError('Witness affine shape differs from setup')
        if [i for i, _ in self.public] != metadata['public_wire_ids']:
            raise RuntimeError('Witness public-wire shape differs from setup')


class BooleanRuns:
    """Index exact [wire,wire,wire] plan runs, with consecutive wire IDs."""
    def __init__(self,plan):
        started=time.perf_counter()
        starts=[]; ends=[]; wires=[]
        i=0
        while i+2<len(plan):
            wire=plan[i]
            if wire==plan[i+1] and wire==plan[i+2]:
                begin=i; first=wire
                i+=3
                while i+2<len(plan) and plan[i]==wire+1 and plan[i+1]==wire+1 and plan[i+2]==wire+1:
                    wire+=1; i+=3
                starts.append(begin); ends.append(i); wires.append(first)
            else:i+=1
        self.starts=memoryview(array('I',starts).tobytes()).cast('I')
        self.ends=memoryview(array('I',ends).tobytes()).cast('I')
        self.wires=memoryview(array('I',wires).tobytes()).cast('I')
        self.preload_seconds=time.perf_counter()-started

    def require(self,position,wire,count):
        index=bisect_right(self.starts,position)-1
        if index<0:raise RuntimeError('Boolean plan run is missing')
        offset=position-self.starts[index]
        if offset%3 or position+3*count>self.ends[index] or self.wires[index]+offset//3!=wire:
            raise RuntimeError('Boolean plan run differs from witness allocation')


class BatchedBooleanCircuit(WitnessCircuit):
    def __init__(self,plan,expected_wires,runs):
        super().__init__(plan,expected_wires)
        self.boolean_runs=runs
        self.fast_boolean_count=0
        self.fast_range_count=0

    def append_boolean_block(self,payload,count):
        if len(payload)!=32*count:raise RuntimeError('Incorrect Boolean payload size')
        if self.wire_count+count>self.expected_wires:
            raise RuntimeError('Witness allocation exceeds fixed plan')
        self.boolean_runs.require(self.plan_at,self.wire_count,count)
        self.wbody.write(payload)
        self.wire_count+=count
        self.plan_at+=3*count
        self.operation_count+=count
        self.quadratic_count+=count
        self.fast_boolean_count+=count

    def boolean(self,x):
        value=self.value(x)
        if value not in (0,1):raise ValueError('Non-Boolean witness')
        self.append_boolean_block((1 if value else 0).to_bytes(32,'little'),1)
        return Value(value)


class BatchedWitnessCircuit(BatchedBooleanCircuit):
    def bounded(self,value,bits):
        if not 0<=value<1<<bits:raise ValueError('Out-of-range witness')
        # Preserve the original allocation order: ALL radix limbs first, then
        # each limb's Boolean decomposition and one reconstruction equation.
        limbs=[self.wire(limb,'range_limb') for limb in digits(value,self.b,(bits+self.b-1)//self.b)]
        for index,limb in enumerate(limbs):
            width=min(self.b,bits-index*self.b)
            number=limb.v
            raw=number.to_bytes((width+7)//8,'little')
            payload=b''.join(BYTE_BITS[byte] for byte in raw)[:32*width]
            # Constructed bits are Boolean by definition. This exact integer
            # reconstruction check replaces the equivalent Value sum, while
            # retaining the same linear equation count and fixed LCIR checks.
            reconstructed=int.from_bytes(raw,'little') & ((1<<width)-1)
            self.append_boolean_block(payload,width)
            self.eqlin(number-reconstructed)
        self.fast_range_count+=1
        return lowering.Num(value,limbs,(1<<bits)-1)


def load_plan(directory,metadata):
    """Validate fixed artifacts and return an immutable native-endian plan."""
    root=Path(directory)
    for name,key in [('program.lcir','circuit_sha256'),('witness.plan','plan_sha256')]:
        if digest(root/name)!=metadata[key]:raise ValueError(f'Witness plan {name} digest mismatch')
    with (root/'witness.plan').open('rb') as stream:
        head=stream.read(16)
        if len(head)!=16 or head[:8]!=b'LCWP0001':raise ValueError('Invalid witness plan header')
        count,wires=struct.unpack('<II',head[8:])
        if count>64_000_000 or wires!=metadata['wire_count']:raise ValueError('Invalid witness plan dimensions')
        body=stream.read()
        if len(body)!=4*count:raise ValueError('Invalid witness plan size')
    if sys.byteorder!='little':
        values=array('I');values.frombytes(body);values.byteswap();body=values.tobytes()
    return memoryview(body).cast('I')


class Generator:
    """Immutable fixed-plan preload, with a fresh numerical circuit per witness."""
    def __init__(self, directory, implementation='batched'):
        start=time.perf_counter();self.root=Path(directory)
        if implementation not in ('batched','reference'):raise ValueError('Unknown witness implementation')
        self.implementation=implementation
        self.metadata=json.loads((self.root/'metadata.json').read_text())
        m=self.metadata
        if m['schema']!=PLAN_SCHEMA:
            raise ValueError('Legacy witness plan requires explicit migrate-generator-v2 attestation')
        if m['source_sha256']!=source_digests():
            raise ValueError('Witness plan source identity differs from compiled program')
        self.plan=load_plan(self.root,m)
        self.boolean_runs=BooleanRuns(self.plan) if implementation=='batched' else None
        self.preload_seconds=time.perf_counter()-start

    def generate(self, inputs, witness_path, public_path):
        start=time.perf_counter(); vec=parse_input(inputs)
        c=(BatchedWitnessCircuit(self.plan,self.metadata['wire_count'],self.boolean_runs)
           if self.implementation=='batched' else WitnessCircuit(self.plan,self.metadata['wire_count']))
        lowering.SerializedECDSA(c).verify(*vec,w=WINDOW,glv=True)
        c.finish(self.metadata)
        calculated=[str(value) for _,value in c.public]
        if calculated != public_values(vec): raise RuntimeError('Public limb ordering mismatch')
        arithmetic_seconds=time.perf_counter()-start
        write_start=time.perf_counter()
        with open(witness_path,'xb') as f:
            f.write(b'LWIT0001'+struct.pack('<II',4,c.wire_count)); f.write(c.wbody.getbuffer())
        Path(public_path).write_text(json.dumps({'public_inputs':calculated},indent=2)+'\n')
        write_seconds=time.perf_counter()-write_start
        c.wbody.close()
        return {'witness_generation_seconds':arithmetic_seconds,'witness_write_seconds':write_seconds,
                'online_seconds':time.perf_counter()-start,'wire_count':c.wire_count,
                'quadratic_equations':c.quadratic_count,'linear_equations':c.linear_count+len(c.public),
                'scope':'Preloaded value-only arithmetic/hints and witness encoding; excludes fixed circuit construction and plan validation.'}


def migrate_generator_v2(directory, check_only=False):
    """Explicitly attest this reviewed generator without rebuilding the circuit.

    Only the pinned v1 topology/source revision is eligible. Unknown legacy
    sources or changed current v2 sources are rejected, never auto-blessed.
    """
    root=Path(directory);path=root/'metadata.json';before=path.read_bytes()
    metadata=json.loads(before);current_source=source_digests()
    manifest_path=Path(__file__).with_name('reviewed_generator_v2.json')
    reviewed=json.loads(manifest_path.read_text())
    if (reviewed.get('schema')!='ligetron.secp256k1.reviewed-generator.v2' or
            reviewed.get('source_sha256')!=current_source):
        raise ValueError('Current generator sources differ from reviewed v2 target')
    if metadata.get('schema')==PLAN_SCHEMA:
        Generator(root) # Still require the current source and artifact checks.
        return {'success':True,'already_current':True,'metadata_written':False}
    if metadata.get('schema')!='ligetron.secp256k1.witness-plan.v1' or metadata.get('source_sha256')!=REVIEWED_V1_SOURCE:
        raise ValueError('Unreviewed legacy witness-generator identity')
    if (metadata.get('circuit_sha256')!=REVIEWED_V1_CIRCUIT or
            metadata.get('plan_sha256')!=REVIEWED_V1_PLAN or
            metadata.get('field')!='bn254' or metadata.get('limb_bits')!=LIMB_BITS or
            metadata.get('window')!=WINDOW):
        raise ValueError('Unreviewed legacy witness topology')
    for name in ('evaluate.py','lowering.py'):
        if current_source[name]!=REVIEWED_V1_SOURCE[name]:
            raise ValueError('Migration requires unchanged reviewed circuit sources')
    plan=load_plan(root,metadata)
    inputs=json.loads((root/'reference-input.json').read_text());vec=parse_input(inputs)
    expected=(root/'reference.lwit').read_bytes()
    expected_public=(root/'reference-public.json').read_bytes()
    runs=BooleanRuns(plan)
    for circuit in (WitnessCircuit(plan,metadata['wire_count']),
                    BatchedWitnessCircuit(plan,metadata['wire_count'],runs)):
        try:
            lowering.SerializedECDSA(circuit).verify(*vec,w=WINDOW,glv=True)
            circuit.finish(metadata)
            actual=b'LWIT0001'+struct.pack('<II',4,circuit.wire_count)+circuit.wbody.getvalue()
            public=[str(value) for _,value in circuit.public]
            public_bytes=(json.dumps({'public_inputs':public},indent=2)+'\n').encode()
            if actual!=expected or public_bytes!=expected_public or public!=public_values(vec):
                raise ValueError('Migration reference witness/public bytes differ')
            if circuit.stage_counts!=metadata['stages']:
                raise ValueError('Migration constraint stage counts differ')
        finally:circuit.wbody.close()
    updated=dict(metadata)
    updated['schema']=PLAN_SCHEMA;updated['source_sha256']=current_source
    updated['generator_migration']={'from_schema':metadata['schema'],
        'from_source_sha256':metadata['source_sha256'],
        'reviewed_target_manifest_sha256':digest(manifest_path),
        'reference_witness_sha256':hashlib.sha256(expected).hexdigest(),
        'circuit_sha256':REVIEWED_V1_CIRCUIT,'plan_sha256':REVIEWED_V1_PLAN,
        'reference_and_batched_witnesses_identical':True}
    if (path.read_bytes()!=before or source_digests()!=current_source or
            json.loads(manifest_path.read_text())!=reviewed):
        raise ValueError('Migration inputs changed during validation')
    for name,key in [('program.lcir','circuit_sha256'),('witness.plan','plan_sha256')]:
        if digest(root/name)!=metadata[key]:raise ValueError('Migration artifact changed during validation')
    if not check_only:
        backup=root/'metadata.v1-backup.json'
        if backup.exists():
            if backup.read_bytes()!=before:raise ValueError('Existing migration backup differs')
        else:
            with backup.open('xb') as stream:stream.write(before)
        partial=root/'metadata.v2.partial.json'
        with partial.open('x') as stream:stream.write(json.dumps(updated,indent=2)+'\n')
        partial.replace(path)
    return {'success':True,'already_current':False,'metadata_written':not check_only,
        'circuit_sha256':REVIEWED_V1_CIRCUIT,'plan_sha256':REVIEWED_V1_PLAN,
        'reference_witness_sha256':hashlib.sha256(expected).hexdigest(),
        'source_sha256':current_source,'reference_and_batched_witnesses_identical':True}


def prepare(inputs, directory):
    root=Path(directory); root.mkdir(parents=True,exist_ok=False)
    vec=parse_input(inputs); start=time.perf_counter(); c=CompileCircuit()
    try:
        lowering.SerializedECDSA(c).verify(*vec,w=WINDOW,glv=True)
        arithmetic_seconds=time.perf_counter()-start
        c.write_program(root/'program.lcir'); c.write_plan(root/'witness.plan')
        c.write_witness(root/'reference.lwit')
        metadata={'schema':PLAN_SCHEMA,'field':'bn254','limb_bits':LIMB_BITS,'window':WINDOW,
            'wire_count':c.wire_count,'operations':c.operation_count,'quadratic_equations':c.quadratic_count,
            'linear_equations':c.linear_count+len(c.public),'public_bindings':len(c.public),
            'public_wire_ids':[i for i,_ in c.public],'public_order':list(PUBLIC_NAMES),
            'circuit_sha256':digest(root/'program.lcir'),'plan_sha256':digest(root/'witness.plan'),
            'source_sha256':source_digests(),'max_integer_residual':c.max_residual,
            'arithmetic_compile_seconds':arithmetic_seconds,'prepare_seconds':time.perf_counter()-start,
            'stages':c.stage_counts}
        (root/'metadata.json').write_text(json.dumps(metadata,indent=2)+'\n')
        (root/'reference-public.json').write_text(json.dumps({'public_inputs':public_values(vec)},indent=2)+'\n')
        (root/'reference-input.json').write_text(json.dumps(inputs,indent=2)+'\n')
        return metadata
    finally:
        c.close()
