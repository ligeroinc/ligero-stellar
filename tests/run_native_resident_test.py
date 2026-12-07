#!/usr/bin/env python3
"""Exercise a resident native-only prover and independent recursive parsing."""
import argparse
import gzip
import json
import pathlib
import socket
import subprocess
import tempfile
import time


def request(path, value):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(180)
        stream.connect(str(path))
        stream.sendall(json.dumps(value).encode() + b'\n')
        return json.load(stream.makefile('r'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prover', type=pathlib.Path, required=True)
    parser.add_argument('--helper', type=pathlib.Path, required=True)
    parser.add_argument('--config', type=pathlib.Path, required=True)
    parser.add_argument('--setup', type=pathlib.Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='lg-native-', dir='/private/tmp') as temporary:
        directory = pathlib.Path(temporary)
        sock = directory / 'worker.sock'
        with (directory / 'worker.log').open('w') as log:
            worker = subprocess.Popen([str(args.prover.resolve()), 'columns-serve',
                str(args.config.resolve()), str(args.setup.resolve()), str(sock)],
                stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 180
                while not sock.exists():
                    if worker.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError((directory / 'worker.log').read_text())
                    time.sleep(.05)
                ready = request(sock, {'command': 'ping'})
                assert ready['ok'] and ready['ready']['preloaded']
                assert ready['ready']['warmup_native_verified']
                assert sock.stat().st_mode & 0o777 == 0o600
                assert not request(sock, {'command': 'invalid'})['ok']
                for index in range(2):
                    output = directory / f'proof-{index}.json.gz'
                    result = request(sock, {'command': 'prove', 'output': str(output)})
                    assert result['ok'] and result['native_verified'], result
                    assert result['metrics']['preloaded']
                    assert 'witness_independent' not in result['metrics']
                    proof = json.loads(gzip.decompress(output.read_bytes()))
                    assert proof['groth16'] == ''
                    assert proof['indices'] == result['tuple']['indices']
                    tuple_path = directory / f'tuple-{index}.json'
                    tuple_path.write_text(json.dumps(result['tuple']))
                    check = subprocess.run([str(args.helper.resolve()), 'recursive-inspect',
                        '--relation', str(args.setup.resolve() / 'relation.json'),
                        '--ligetron-proof', str(output), '--tuple', str(tuple_path),
                        '--report', str(directory / f'inspect-{index}.json')],
                        capture_output=True, text=True)
                    if check.returncode:
                        raise RuntimeError(check.stdout + check.stderr)
                    assert not request(sock, {'command': 'prove', 'output': str(output)})['ok']
                assert request(sock, {'command': 'ping'})['ready'] == ready['ready']
                assert request(sock, {'command': 'shutdown'})['ok']
                assert worker.wait(timeout=15) == 0
                assert not sock.exists()
                print(json.dumps({'passed': True, 'native_proofs': 2,
                    'independent_recursive_inspections': 2, 'preloaded': ready['ready']}))
            finally:
                if worker.poll() is None:
                    worker.terminate()
                    worker.wait(timeout=15)


if __name__ == '__main__':
    main()
