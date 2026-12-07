#!/usr/bin/env python3
"""Generate Ligetron proofs, compress with reusable Groth16 keys, and export Soroban inputs.

All setup is explicit. Proof verification requires application public inputs
provided separately by the caller. This CLI never submits a transaction.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617
SCHEMA = 'ligero-stellar.sdk.setup.v1'


def read_json(path):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out: raise ValueError(f'Duplicate JSON key: {key}')
            out[key] = value
        return out
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2)+'\n')


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fresh_directory(path):
    path = Path(path).resolve()
    path.mkdir(parents=True, exist_ok=False, mode=0o700)
    return path


def scalar(value):
    if not isinstance(value, str) or not re.fullmatch(r'0|[1-9][0-9]*', value):
        raise ValueError('Field elements must be canonical decimal strings')
    if int(value) >= FIELD: raise ValueError('Field element exceeds BN254 scalar field')
    return value


def public_values(path):
    value = read_json(path)
    if isinstance(value, dict) and set(value) == {'public_inputs'}:
        value = value['public_inputs']
    if not isinstance(value, list): raise ValueError('Expected a JSON array of public field elements')
    return [scalar(x) for x in value]


def check_public(tuple_path, expected_path):
    expected = public_values(expected_path)
    actual = read_json(tuple_path)
    if actual.get('public_inputs', []) != expected:
        raise ValueError('Proof application inputs differ from the independently supplied public inputs')
    for key in ('r', 's', 'f'): scalar(actual[key])
    return actual


def executable(path):
    path = Path(path).resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f'Missing executable: {path}; run scripts/build.py first')
    return path


def run(command, logs, label, times, threads):
    """Keep progress succinct, preserve detailed tool diagnostics in a log."""
    print(f'{label}…', flush=True)
    start = time.perf_counter()
    env = os.environ.copy()
    for key in ('AWS_GKR_RELATION', 'LIGETRON_COLUMNS_SOCKET', 'LIGETRON_COLUMN_WORKER_SOCKET', 'LIGETRON_GROTH16_SOCKET'):
        env.pop(key, None)
    env['GOMAXPROCS'] = str(threads)
    logfile = logs/(re.sub('[^a-z0-9]+', '-', label.lower()).strip('-')+'.log')
    with logfile.open('wb') as output:
        result = subprocess.run(list(map(str, command)), cwd=ROOT, env=env, stdout=output, stderr=subprocess.STDOUT)
    elapsed = time.perf_counter()-start
    times[label] = elapsed
    if result.returncode:
        # Include the final diagnostic even when the caller uses temporary logs.
        tail = logfile.read_text(errors='replace').strip().splitlines()[-1:]
        detail = tail[0][-1000:] if tail else 'No subprocess diagnostic'
        raise RuntimeError(f'{label} failed (exit {result.returncode}): {detail}; log: {logfile}')
    print(f'  {elapsed:.2f}s', flush=True)


def configuration(setup, manifest, native, witness=None, public=None):
    result = {'circuit':str(setup/'circuit/program.lcir'), 'matrix':str(setup/'matrix/matrix.tsv'),
              'packing':manifest['packing'], 'samples':manifest['samples'], 'hash':'poseidon1',
              'gpu-threads':4096, 'encode-batch-rows':64, 'coefficient-threads':manifest['threads'],
              'shader-path':str(native.parent/'shader')}
    if manifest['masking'] == 'coset3-v1': result.update({'masking':'coset3-v1', 'coset-shift':'5'})
    if witness: result['witness'] = str(witness)
    if public: result['public-inputs'] = str(public)
    return result


def smoke_circuit(directory, value=7, witness=None, public=None):
    """A reusable LCIR0002 relation y=x^2, with 32 intermediate squarings.

    The extra squarings exercise multiple quadratic rows in the native tests;
    only y is public. The witness values never appear in the LCIR program.
    """
    x = int(scalar(str(value)))
    values = [x]
    operations = []
    for i in range(32):
        values.append(values[-1]*values[-1] % FIELD)
        operations.append(b'\x02'+struct.pack('<III', i, i, i+1))
    if directory is not None:
        directory.mkdir()
        (directory/'program.lcir').write_bytes(b'LCIR0002'+struct.pack('<IIII',4,len(values),len(operations),1)+struct.pack('<I',1)+b''.join(operations))
        write_json(directory/'metadata.json', {'wire_count':len(values),'quadratic_equations':32,
                   'linear_equations':1,'public_bindings':1,'public_order':['x_squared']})
    if witness:
        Path(witness).write_bytes(b'LWIT0001'+struct.pack('<II',4,len(values))+b''.join(v.to_bytes(32,'little') for v in values))
    if public: write_json(public, [str(values[1])])


def payment_module():
    sys.path.insert(0, str(ROOT/'tools/payment'))
    # Import by path: this file and tools/payment/main.py share a basename.
    import importlib.util
    spec = importlib.util.spec_from_file_location('sdk_payment', ROOT/'tools/payment/main.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare(args):
    native, helper = executable(args.native), executable(args.helper)
    signer = executable(args.ed25519) if args.profile == 'ed25519-payment' else None
    setup = fresh_directory(args.out)
    logs = setup/'logs'; logs.mkdir()
    times = {}
    manifest = {'schema':SCHEMA, 'profile':args.profile, 'masking':args.masking,
                'packing':4096 if args.profile == 'ed25519-payment' else 1024,
                'samples':72 if args.profile == 'ed25519-payment' else 8,
                'threads':args.threads, 'setup_mode':'fresh local Groth16 setup; development only'}
    if args.profile == 'smoke':
        smoke_circuit(setup/'circuit')
        examples = setup/'examples'; examples.mkdir()
        write_json(examples/'input.json', {'x':'7'})
        write_json(examples/'public.json', ['49'])
    else:
        if not shutil.which('node'): raise ValueError('Node.js is required for the Ed25519 fixture oracle')
        run([signer, 'prepare', '--out', setup/'signature'], logs, 'Prepare signature circuit', times, args.threads)
        run([sys.executable, ROOT/'tools/payment/fixtures.py', '--variant', 'ed25519', '--count','2','--out',setup/'fixtures'], logs, 'Create payment examples', times, args.threads)
        start = time.perf_counter()
        print('Prepare payment circuit…', flush=True)
        module = payment_module()
        data = read_json(setup/'fixtures/normal-1/input.json')
        module.prepare(data, setup/'circuit', setup/'signature', signer)
        # The reusable setup can be moved; an executable is supplied per run.
        metadata = read_json(setup/'circuit/metadata.json')
        metadata['module_setup'] = '../signature'
        metadata.pop('signature_generator', None)
        write_json(setup/'circuit/metadata.json', metadata)
        times['Prepare payment circuit'] = time.perf_counter()-start
        examples = setup/'examples'; examples.mkdir()
        shutil.copyfile(setup/'fixtures/normal-1/input.json', examples/'input.json')
        # Public values come from the application relation, independently of proofs.
        c = module.reusable.CompileCircuit()
        try: result = module.build(c, data, 'ed25519')
        finally: c.close()
        write_json(examples/'public.json', result['public_values'])
        print(f"  {times['Prepare payment circuit']:.2f}s", flush=True)
    config = setup/'prepare-config.json'
    write_json(config, configuration(setup, manifest, native))
    run([native,'extract',config,setup/'matrix',manifest['samples']],logs,'Extract public matrix',times,args.threads)
    command = [helper,'columns-setup','--matrix',setup/'matrix/matrix.tsv','--packing',manifest['packing'],'--samples',manifest['samples'],'--out',setup/'companion']
    if args.masking == 'coset3-v1': command += ['--coset-shift','5']
    run(command,logs,'Prepare companion keys',times,args.threads)
    run([native,'columns-bind',config,setup/'companion',setup/'matrix'],logs,'Bind circuit relation',times,args.threads)
    run([helper,'gkr-setup','--relation',setup/'companion/relation.json','--out',setup/'recursive','--report',setup/'recursive-setup.json'],logs,'Prepare recursive keys',times,args.threads)
    manifest['sha256'] = {str(path.relative_to(setup)):digest(path) for folder in ('circuit','signature','matrix','companion','recursive') for path in sorted((setup/folder).rglob('*')) if path.is_file() and path.name != 'column-source.json'}
    manifest['timings_seconds'] = times
    write_json(setup/'sdk.json', manifest)
    print(f'Ready: {setup}\nExample input: {examples / "input.json"}\nExpected public inputs: {examples / "public.json"}')


def load_setup(path, *, proving=True):
    setup = Path(path).resolve()
    manifest = read_json(setup/'sdk.json')
    if manifest.get('schema') != SCHEMA: raise ValueError('Unsupported SDK setup manifest')
    if manifest.get('profile') not in ('smoke','ed25519-payment'): raise ValueError('Unsupported circuit profile')
    if manifest.get('masking') not in ('coset3-v1','legacy-unmasked'): raise ValueError('Unsupported masking profile')
    verification_files = {'companion/metadata.json', 'companion/verifying.key',
                          'recursive/gkr-metadata.json', 'recursive/relation.json',
                          'recursive/verifying.key'}
    for rel, expected in manifest['sha256'].items():
        if not proving and rel not in verification_files: continue
        target = (setup/rel).resolve()
        if not target.is_relative_to(setup) or digest(target) != expected:
            raise ValueError(f'Setup integrity mismatch: {rel}')
    return setup, manifest


def pair_verify(args, setup, proof, logs, times):
    check_public(proof/'public-tuple.json', args.public)
    run([executable(args.helper),'pair-verify','--companion-artifacts',setup/'companion',
         '--recursive-artifacts',setup/'recursive','--companion-proof',proof/'companion.proof',
         '--recursive-proof',proof/'recursive.proof','--tuple',proof/'public-tuple.json',
         '--report',logs/'pair-verification.json'],logs,'Verify recursive proof',times,args.threads)


def prove(args):
    started = time.perf_counter()
    setup, manifest = load_setup(args.setup)
    native, helper = executable(args.native), executable(args.helper)
    out = fresh_directory(args.out)
    logs = out/'logs'; logs.mkdir()
    proof = out/'run-1'; proof.mkdir()
    private = out/'private'; private.mkdir(mode=0o700)
    times = {}
    witness, public = private/'witness.lwit', out/'public.json'
    start = time.perf_counter()
    print('Generate witness…', flush=True)
    data = read_json(args.input)
    if manifest['profile'] == 'smoke':
        if set(data) != {'x'}: raise ValueError('Smoke input must contain only x')
        smoke_circuit(None, scalar(data['x']), witness, public)
    else:
        module = payment_module()
        generator = module.Generator(setup/'circuit', executable(args.ed25519))
        try: write_json(logs/'witness-metrics.json',generator.generate(data,witness,public))
        finally: generator.close()
    times['Generate witness'] = time.perf_counter()-start
    print(f"  {times['Generate witness']:.2f}s", flush=True)
    config = private/'prove-config.json'
    write_json(config,configuration(setup,{**manifest,'threads':args.threads},native,witness,public))
    native_proof = private/'ligetron.json.gz'
    run([native,'columns-prove',config,setup/'companion',native_proof,helper],logs,'Generate Ligetron and companion proof',times,args.threads)
    metrics = read_json(str(native_proof)+'.metrics.json')
    with gzip.open(native_proof,'rt') as stream: ligetron = json.load(stream)
    (proof/'companion.proof').write_bytes(bytes.fromhex(ligetron['groth16']))
    public_tuple = metrics['groth16']['public_tuple']
    write_json(proof/'public-tuple.json', public_tuple)
    check_public(proof/'public-tuple.json', public)
    run([helper,'gkr-prove','--artifacts',setup/'recursive','--ligetron-proof',native_proof,
         '--tuple',proof/'public-tuple.json','--out',private/'recursive','--report',logs/'recursive-metrics.json'],
         logs,'Generate recursive proof',times,args.threads)
    shutil.copyfile(private/'recursive/recursive-1.proof',proof/'recursive.proof')
    if read_json(private/'recursive/public-tuple.json') != public_tuple:
        raise ValueError('Recursive and companion public tuples differ')
    args.public = public
    pair_verify(args, setup, proof, logs, times)
    report = {'schema':'ligero-stellar.sdk.proof.v1','profile':manifest['profile'],
              'verified':True,'execution':'local cold processes; reusable setup; artifact loading and serialization included',
              'timings_seconds':times,'total_seconds':time.perf_counter()-started,
              'relation_id':metrics['relation_id'],'native':metrics,
              'recursive':read_json(logs/'recursive-metrics.json')}
    write_json(out/'report.json',report)
    print(f"Verified. Total: {report['total_seconds']:.2f}s\nProof: {proof}\nTiming report: {out/'report.json'}")
    if not args.keep_private:
        shutil.rmtree(private)


def verify(args):
    setup, _ = load_setup(args.setup, proving=False)
    proof = Path(args.proof_dir).resolve()/'run-1'
    # Verification does not write into the supplied proof or setup bundle.
    import tempfile
    with tempfile.TemporaryDirectory(prefix='ligero-stellar-verify-') as temp:
        pair_verify(args,setup,proof,Path(temp),{})
    print('Recursive proof verified against the expected application inputs.')


def export(args):
    setup, manifest = load_setup(args.setup, proving=False)
    if manifest['profile'] != 'ed25519-payment':
        raise ValueError('Soroban export requires the k=4096, q=72 Ed25519 payment profile; smoke is local only')
    proof = Path(args.proof_dir).resolve()/'run-1'
    check_public(proof/'public-tuple.json', args.public)
    # stellar-export independently verifies the pair before producing the payload.
    out = Path(args.out).resolve()
    if out.exists(): raise FileExistsError(f'Refusing to overwrite export: {out}')
    import tempfile
    with tempfile.TemporaryDirectory(prefix='ligero-stellar-export-') as temp:
        run([executable(args.helper),'stellar-export','--companion-artifacts',setup/'companion',
             '--recursive-artifacts',setup/'recursive','--companion-proof',proof/'companion.proof',
             '--recursive-proof',proof/'recursive.proof','--tuple',proof/'public-tuple.json',
             '--out',out],Path(temp),'Export Soroban payload',{},args.threads)
    print(f'Exported: {out}\nUse an existing verifier whose pinned key hash matches keys.bin.')


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command',required=True)
    def common(q):
        q.add_argument('--helper',type=Path,default=ROOT/'build/hybrid_groth16')
        q.add_argument('--threads',type=int,default=min(16,os.cpu_count() or 1))
    def binaries(q):
        q.add_argument('--native',type=Path,default=ROOT/'build/hybrid_prover')
        q.add_argument('--ed25519',type=Path,default=ROOT/'build/ed25519/ed25519')
    q=sub.add_parser('prepare',help='Explicit fresh circuit/key setup; refuses an existing directory')
    common(q); binaries(q)
    q.add_argument('--profile',choices=['smoke','ed25519-payment'],default='smoke')
    q.add_argument('--masking',choices=['coset3-v1','legacy-unmasked'],default='coset3-v1',help='Legacy compatibility is unmasked and is not zero knowledge')
    q.add_argument('--out',type=Path,required=True)
    q=sub.add_parser('prove',help='Generate and locally verify using existing keys')
    common(q);binaries(q)
    q.add_argument('--setup',type=Path,required=True);q.add_argument('--input',type=Path,required=True)
    q.add_argument('--out',type=Path,required=True)
    q.add_argument('--keep-private',action='store_true',help='Keep witness and native intermediate artifacts for debugging')
    for name in ('verify','export'):
        q=sub.add_parser(name,help='Verify with independent public inputs'+(' and export Soroban bytes' if name=='export' else ''))
        common(q);q.add_argument('--setup',type=Path,required=True);q.add_argument('--proof-dir',type=Path,required=True)
        q.add_argument('--public',type=Path,required=True,help='Independently expected application public inputs, canonical decimal JSON array')
        if name=='export':q.add_argument('--out',type=Path,required=True)
    return p


def main():
    os.umask(0o077)
    args=parser().parse_args()
    if args.threads < 1: raise ValueError('--threads must be positive')
    {'prepare':prepare,'prove':prove,'verify':verify,'export':export}[args.command](args)


if __name__ == '__main__':
    try: main()
    except (ValueError, OSError, RuntimeError, KeyError) as error:
        print(f'Error: {error}',file=sys.stderr)
        sys.exit(1)
