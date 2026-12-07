#!/usr/bin/env python3
"""Build the native Ligetron prover and local Groth16/Ed25519 helpers."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dawn-prefix', type=Path, default=ROOT/'build/deps/install')
    p.add_argument('--go', default='go', help='Go 1.27.3 executable')
    p.add_argument('--cc', default='clang')
    p.add_argument('--cxx', default='clang++')
    p.add_argument('--jobs', type=int, default=os.cpu_count() or 8)
    p.add_argument('--native-only', action='store_true')
    p.add_argument('--go-only', action='store_true')
    p.add_argument('--json-source', type=Path, help='Optional existing nlohmann/json 3.12.0 source cache')
    a = p.parse_args()
    if a.jobs < 1 or (a.native_only and a.go_only):
        p.error('positive --jobs and at most one of --native-only/--go-only required')
    build = ROOT/'build'; build.mkdir(exist_ok=True)
    log_path = build/'sdk-build.log'
    env = os.environ.copy()
    env.update(GOTOOLCHAIN='local', GOCACHE=str(build/'go-cache'))
    commands = []
    if not a.go_only:
        if not (a.dawn_prefix/'lib/cmake/Dawn').is_dir():
            p.error('Dawn installation missing; run scripts/bootstrap_dawn.py or supply --dawn-prefix')
        for name in ['cmake', 'ninja', a.cc, a.cxx]:
            if not shutil.which(name): p.error(f'Missing executable: {name}')
        configure = ['cmake', '-S', str(ROOT), '-B', str(build), '-G', 'Ninja',
                     '-DCMAKE_BUILD_TYPE=Release', f'-DCMAKE_C_COMPILER={a.cc}',
                     f'-DCMAKE_CXX_COMPILER={a.cxx}', f'-DCMAKE_PREFIX_PATH={a.dawn_prefix.resolve()}']
        if a.json_source: configure.append(f'-DFETCHCONTENT_SOURCE_DIR_JSON={a.json_source.resolve()}')
        commands.extend([('Configure native prover', configure),
            ('Compile native prover', ['cmake', '--build', str(build), '--target', 'hybrid_prover',
             'hybrid_verifier', 'hybrid_verifier_test', 'hybrid_extract_test', 'hybrid_arithmetic_test',
             'hybrid_coefficients_test', 'hybrid_poseidon1_test', 'hybrid_masked_columns_test',
             '--parallel', str(a.jobs)])])
    if not a.native_only:
        go = shutil.which(a.go)
        if not go: p.error('Go 1.27.3 is required; use --go /absolute/path/to/go')
        version = subprocess.check_output([go, 'version'], text=True, env=env).strip()
        if version.split()[2] != 'go1.27.3': p.error('This release pins Go 1.27.3; found '+version)
        (build/'ed25519').mkdir(exist_ok=True)
        for module, output in [('hybrid_groth16', build/'hybrid_groth16'),
                               ('ed25519', build/'ed25519/ed25519')]:
            commands.append((f'Build {module}', [go, '-C', str(ROOT/'tools'/module),
                            'build', '-mod=readonly', '-o', str(output), '.']))
    with log_path.open('a') as log:
        for label, cmd in commands:
            print(label+'...', flush=True)
            log.write(json.dumps(cmd)+'\n'); log.flush()
            try: subprocess.run(cmd, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
            except subprocess.CalledProcessError:
                print(f'Build failed. See {log_path}', file=sys.stderr); return 1
    print(f'Build complete. Log: {log_path}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
