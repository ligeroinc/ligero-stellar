#!/usr/bin/env python3
"""Generate a reproducible Go source overlay; never modify the module cache."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

SOURCE_HASH = '76cd1318523f748c5ca515ea6fb34853692e0fde0c19421efd0d4ba11b7848f9'
OLD = '''func getConfiguredMSMChunkCap() int {
	msmChunkCapOnce.Do(func() {
		// Hardcoded safe upper bound for MSM chunk size to prevent backend crashes on large curves (e.g. BLS12-377 G2)
		// This value (2^18) is empirically verified to be stable.
		msmChunkCap = 1 << 18
	})
	return msmChunkCap
}'''
NEW = '''func getConfiguredMSMChunkCap() int {
	msmChunkCapOnce.Do(func() {
		// Ligetron BN254-only optional tuning; preserve the upstream default.
		log2 := 18
		if raw := os.Getenv("LIGETRON_GPU_MSM_CHUNK_LOG2"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 16 || parsed > 24 {
				panic("LIGETRON_GPU_MSM_CHUNK_LOG2 must be an integer in [16,24]")
			}
			log2 = parsed
		}
		msmChunkCap = 1 << uint(log2)
	})
	return msmChunkCap
}'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    parser.add_argument('--go', default='go')
    args = parser.parse_args()
    module = json.loads(subprocess.check_output([args.go, 'list', '-m', '-json', 'github.com/consensys/gnark'], text=True))
    if module.get('Version') != 'v0.16.4' or module.get('Replace'):
        raise RuntimeError('Only the unmodified pinned gnark v0.16.4 dependency is supported')
    source = Path(module['Dir']) / 'backend/accelerated/icicle/groth16/bn254/icicle.go'
    original = source.read_bytes()
    if hashlib.sha256(original).hexdigest() != SOURCE_HASH:
        raise RuntimeError('Pinned gnark BN254 ICICLE source hash mismatch')
    contents = original.decode()
    if contents.count(OLD) != 1:
        raise RuntimeError('Expected exactly one pinned MSM chunk-cap function')
    patched = contents.replace(OLD, NEW).encode()
    output = Path(args.out).resolve()
    output.mkdir(parents=True, exist_ok=True)
    # Go 1.27 rejects overlays targeting GOMODCACHE. Use an isolated copy and
    # modfile; the original module cache and application's go.mod stay intact.
    module_copy = output / 'gnark-v0.16.4'
    if not module_copy.exists():
        shutil.copytree(module['Dir'], module_copy)
    copied_source = module_copy / source.relative_to(module['Dir'])
    if hashlib.sha256(copied_source.read_bytes()).hexdigest() != SOURCE_HASH:
        raise RuntimeError('Copied pinned gnark source hash mismatch')
    main_module = Path(subprocess.check_output([args.go, 'env', 'GOMOD'], text=True).strip())
    modfile = output / 'build.mod'
    modfile.write_text(main_module.read_text() + '\nreplace github.com/consensys/gnark => '
                       + json.dumps(str(module_copy)) + '\n')
    shutil.copyfile(main_module.with_suffix('.sum'), modfile.with_suffix('.sum'))
    patched_path = output / 'icicle_bn254.go'
    patched_path.write_bytes(patched)
    overlay = output / 'overlay.json'
    overlay.write_text(json.dumps({'Replace': {str(copied_source): str(patched_path)}}, indent=2) + '\n')
    manifest = {'scope': 'BN254 MSM chunk-size cap only; fixed circuit and keys unchanged',
                'gnark_version': module['Version'], 'original_path': str(source),
                'original_sha256': SOURCE_HASH,
                'patched_sha256': hashlib.sha256(patched).hexdigest(),
                'isolated_module_copy': str(module_copy), 'modfile': str(modfile),
                'environment': 'LIGETRON_GPU_MSM_CHUNK_LOG2', 'default_log2': 18,
                'allowed_log2': [16, 24], 'overlay': str(overlay),
                'required_linker_flag': '-X main.gpuMSMChunkOverrideSupported=true'}
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
