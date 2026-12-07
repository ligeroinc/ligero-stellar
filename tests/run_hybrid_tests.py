#!/usr/bin/env python3
"""Exercise real hybrid setup/prove/verify, matrix agreement, and rejection paths."""

import argparse
import copy
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def run(argv, directory, name, expect=True):
    start = time.perf_counter()
    env = dict(os.environ, GOMAXPROCS="12", GOMEMLIMIT="12GiB")
    with (directory / (name + ".stdout.log")).open("w") as out, (directory / (name + ".stderr.log")).open("w") as err:
        command = [str(x) for x in argv]
        if sys.platform == "darwin":
            command = ["/usr/bin/time", "-l", *command]
        done = subprocess.run(command, cwd=directory, stdout=out,
                              stderr=err, env=env, timeout=900)
    result = {"returncode": done.returncode, "seconds": time.perf_counter() - start}
    match = re.search(r"(\d+)\s+maximum resident set size", (directory / (name + ".stderr.log")).read_text())
    if match:
        result["peak_rss_bytes"] = int(match.group(1))
    if (done.returncode == 0) != expect:
        raise RuntimeError(f"Unexpected result for {name}: {result}; see {directory}")
    return result


def matrix_value(path, r, s):
    # Independent column reduction: b = R^T A, then v = b*S. No lookup counts.
    rp, b = [1], {}
    for line in path.read_text().splitlines():
        if line.startswith("#"):
            continue
        i, j, c = map(int, line.split())
        while len(rp) <= i:
            rp.append(rp[-1] * r % P)
        b[j] = (b.get(j, 0) + c * rp[i]) % P
    sp, v = 1, b.get(0, 0)
    for j in range(1, max(b, default=0) + 1):
        sp = sp * s % P
        v = (v + b.get(j, 0) * sp) % P
    return v


def record_proving_times(run_report, metrics):
    run_report["seconds_excluding_serialization"] = (
        run_report["seconds"] - metrics["serialization_seconds"])
    run_report["native_proving_seconds"] = metrics.get(
        "proving_seconds", metrics["total_seconds"] - metrics["serialization_seconds"])


def check_cache_metrics(metrics, config):
    cache = metrics.get("encoded_cache", {})
    if "cache-encoded-rows" in config and cache.get("enabled") != config["cache-encoded-rows"]:
        raise RuntimeError("Prover did not honor the requested encoded-row cache setting")
    if config.get("verify-encoded-cache") and cache.get("replay_verified") is not True:
        raise RuntimeError("Cached tests/openings were not checked against the replayed rows")


def check_direct_stage2_metrics(metrics, config):
    direct = metrics.get("direct_stage2", {})
    if direct.get("enabled") != config["direct-stage2"]:
        raise RuntimeError("Prover did not honor the requested direct Stage-2 setting")
    if config.get("verify-direct-stage2") and direct.get("replay_verified") is not True:
        raise RuntimeError("Direct Stage-2 commitment and affine sum were not checked against replay")
    optimizations = metrics.get("optimizations", {})
    if optimizations.get("encode_batch_rows") != config["encode-batch-rows"]:
        raise RuntimeError("Prover did not honor the requested encoding batch size")
    expected_fused = config.get("cache-encoded-rows", True) and config["fused-tests"]
    if optimizations.get("fused_tests") != expected_fused:
        raise RuntimeError("Prover did not honor the requested fused test setting")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path(__file__).resolve().parents[1] / "build")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--cases", nargs="+", default=["i32_add", "i32_mul", "3x3", "10x10"])
    parser.add_argument("--cache-encoded-rows", choices=("on", "off"),
                        help="Override encoded-row caching in the prover")
    parser.add_argument("--verify-encoded-cache", action="store_true",
                        help="Check cached responses and openings against replay with identical challenges")
    parser.add_argument("--direct-stage2", choices=("on", "off"), default="on",
                        help="Build Stage 2 directly from captured coefficients (default: on)")
    parser.add_argument("--verify-direct-stage2", action="store_true",
                        help="Check the direct Stage-2 commitment and affine sum against replay")
    parser.add_argument("--encode-batch-rows", type=int, default=64,
                        help="Rows per encoding batch; 0 selects the reference encoder")
    parser.add_argument("--fused-tests", choices=("on", "off"), default="on",
                        help="Use fused test aggregation on the half-sized domain")
    options = parser.parse_args()
    if options.verify_encoded_cache and options.cache_encoded_rows == "off":
        parser.error("--verify-encoded-cache requires caching")
    if options.verify_direct_stage2 and options.direct_stage2 == "off":
        parser.error("--verify-direct-stage2 requires direct Stage 2")
    if not 0 <= options.encode_batch_rows <= 512:
        parser.error("--encode-batch-rows must be between 0 and 512")
    build = options.build.resolve()
    repo = build.parent
    output = (options.output or build / "hybrid-tests").resolve()
    output.mkdir(parents=True, exist_ok=True)
    results = {
        "passed": False, "cases": [],
        "timing_scope": "Proving time excluding serialization removes proof formatting, compression, "
                        "and write; full client wall time is retained separately. "
                        "Cache or Stage-2 replay validation, when requested, is included "
                        "and is not a performance run.",
        "verify_encoded_cache": options.verify_encoded_cache,
        "direct_stage2_requested": options.direct_stage2 == "on",
        "verify_direct_stage2": options.verify_direct_stage2,
    }
    for name in options.cases:
        folder = output / name
        folder.mkdir(parents=True, exist_ok=True)
        setup = folder / "setup"
        config = {"packing": 1024, "shader-path": str(build / "shader"),
                  "direct-stage2": options.direct_stage2 == "on",
                  "encode-batch-rows": options.encode_batch_rows,
                  "fused-tests": options.fused_tests == "on"}
        if options.cache_encoded_rows is not None:
            config["cache-encoded-rows"] = options.cache_encoded_rows == "on"
        if options.verify_encoded_cache:
            config["cache-encoded-rows"] = True
            config["verify-encoded-cache"] = True
        if options.verify_direct_stage2:
            config["verify-direct-stage2"] = True
        edit_cases = {
            "3x3": ("abc", "bcd"),
            "10x10": ("abcdeabcde", "bcdefabcde"),
            "30x30": ("abcde" * 6, "bcdef" + "abcde" * 5),
            "50x50": ("abcde" * 10, "bcdef" + "abcde" * 9),
        }
        if name in edit_cases:
            left, right = edit_cases[name]
            config.update(program=str(repo / "sdk/cpp/build/examples/edit.wasm"),
                          **{"private-indices": [1], "args": [{"str": left}, {"str": right},
                              {"i64": len(left)}, {"i64": len(right)}]})
        else:
            config["program"] = str(repo / "tests" / (name + ".wat"))
        save(folder / "config.json", config)
        print(f"Hybrid {name}: setup", flush=True)
        result = {"name": name, "passed": False}
        result["setup"] = run([build / "hybrid_prover", "setup", folder / "config.json", setup], folder, "setup")
        proof = folder / "proof.json.gz"
        print(f"Hybrid {name}: prove", flush=True)
        result["prover"] = run([build / "hybrid_prover", "prove", folder / "config.json", setup, proof], folder, "prover")
        print(f"Hybrid {name}: verify", flush=True)
        result["verifier"] = run([build / "hybrid_verifier", setup, proof], folder, "verifier")
        metrics = json.loads(Path(str(proof) + ".metrics.json").read_text())
        check_cache_metrics(metrics, config)
        check_direct_stage2_metrics(metrics, config)
        record_proving_times(result["prover"], metrics)
        result["metrics"] = metrics
        result["setup_metrics"] = json.loads((setup / "setup-metrics.json").read_text())
        # Backend counters are incremented before row padding. A quadratic
        # witness is one multiplication triple, rather than three wires.
        counts = {}
        for kind in ("linear", "quadratic"):
            observed = []
            for phase in ("setup", "prover"):
                observed.extend(map(int, re.findall(
                    rf"hybrid {kind} witnesses: (\d+)",
                    (folder / (phase + ".stdout.log")).read_text())))
            if not observed or len(set(observed)) != 1:
                raise RuntimeError(f"Missing or inconsistent {kind} witness counts: {observed}")
            counts[kind + "_witnesses"] = observed[0]
        result["witness_counts"] = counts
        expected = matrix_value(setup / "matrix.tsv", int(metrics["r"]), int(metrics["s"]))
        if expected != int(metrics["v"]):
            raise RuntimeError("Matrix evaluation disagrees with Stage-2 fingerprint/Groth16")
        result["independent_matrix_matches"] = True

        # Verification must not read the matrix, PK, circuit, WASM, or GPU.
        verifier_only = folder / "verifier-only"
        verifier_only.mkdir(exist_ok=True)
        for filename in ("relation.json", "verifying.key"):
            shutil.copy2(setup / filename, verifier_only / filename)
        run([build / "hybrid_verifier", verifier_only, proof], folder, "verifier_only")
        result["verifier_only_package_passed"] = True

        data = json.loads(gzip.decompress(proof.read_bytes()))
        mutations = {}
        bad = copy.deepcopy(data)
        bad["v"][0] ^= 1
        mutations["wrong_v"] = bad
        bad = copy.deepcopy(data)
        bad["instance_sum"][0] ^= 1
        mutations["wrong_affine"] = bad
        bad = copy.deepcopy(data)
        bad["linear"][0] ^= 1
        mutations["wrong_linear"] = bad
        bad = copy.deepcopy(data)
        bad["quadratic"][0] ^= 1
        mutations["wrong_quadratic"] = bad
        bad = copy.deepcopy(data)
        bad["code2"][0] ^= 1
        mutations["wrong_stage2_code"] = bad
        bad = copy.deepcopy(data)
        bad["fingerprint"][0] ^= 1
        mutations["wrong_fingerprint"] = bad
        bad = copy.deepcopy(data)
        raw = bytearray.fromhex(bad["groth16"])
        raw[4] ^= 1
        bad["groth16"] = raw.hex()
        mutations["wrong_groth16"] = bad
        bad = copy.deepcopy(data)
        bad["stage0"] = {}
        mutations["legacy_stage"] = bad
        bad = copy.deepcopy(data)
        bad["stage1"]["rows"] = bad["stage1"]["rows"][:-1]
        mutations["missing_row"] = bad
        result["negative_tests"] = {}
        for label, altered in mutations.items():
            candidate = folder / (label + ".json.gz")
            candidate.write_bytes(gzip.compress(json.dumps(altered).encode()))
            result["negative_tests"][label] = run([build / "hybrid_verifier", setup, candidate], folder, label, False)
            candidate.unlink()
        truncated = folder / "truncated.gz"
        truncated.write_bytes(proof.read_bytes()[:100])
        result["negative_tests"]["truncated"] = run([build / "hybrid_verifier", setup, truncated], folder, "truncated", False)
        truncated.unlink()

        if name in edit_cases:
            # Same public values and input lengths, a different private string.
            variant = copy.deepcopy(config)
            variant["args"][0]["str"] = left[:-1] + ("d" if name == "3x3" else "f")
            save(folder / "private-variant.json", variant)
            variant_proof = folder / "private-variant.json.gz"
            result["private_variant_prover"] = run([build / "hybrid_prover", "prove", folder / "private-variant.json", setup, variant_proof], folder, "private_variant_prover")
            result["private_variant_verifier"] = run([build / "hybrid_verifier", setup, variant_proof], folder, "private_variant_verifier")
            variant_metrics = json.loads(Path(str(variant_proof) + ".metrics.json").read_text())
            check_cache_metrics(variant_metrics, variant)
            check_direct_stage2_metrics(variant_metrics, variant)
            record_proving_times(result["private_variant_prover"], variant_metrics)
            result["private_variant_metrics"] = variant_metrics
            wrong_public = copy.deepcopy(config)
            wrong_public["args"][1]["str"] = "x" + right[1:]
            save(folder / "wrong-public.json", wrong_public)
            result["negative_tests"]["wrong_public"] = run([build / "hybrid_prover", "prove", folder / "wrong-public.json", setup, folder / "wrong-public.gz"], folder, "wrong_public", False)
        result["passed"] = True
        results["cases"].append(result)
        save(folder / "result.json", result)
        save(output / "results.json", results)
        print(f"Hybrid {name}: PASS ({metrics['proof_bytes']} bytes); prover excluding serialization "
              f"{result['prover']['seconds_excluding_serialization']:.3f} s", flush=True)
    results["passed"] = True
    save(output / "results.json", results)
    print(f"Results: {output / 'results.json'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
