#!/usr/bin/env python3
"""Measure full hybrid proofs with Groth16 artifacts resident in worker memory."""

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def environment(socket=None):
    env = dict(os.environ, GOMAXPROCS="12", GOMEMLIMIT="12GiB")
    env.pop("LIGETRON_GROTH16_SOCKET", None)
    if socket is not None:
        env["LIGETRON_GROTH16_SOCKET"] = str(socket)
    return env


class Worker:
    def __init__(self, executable, arguments, socket, output, name):
        self.socket = socket
        self.output = output
        self.name = name
        self.stdout = (output / (name + ".stdout.log")).open("w")
        self.stderr = (output / (name + ".stderr.log")).open("w")
        self.process = None
        try:
            started = time.perf_counter()
            self.process = subprocess.Popen(
                [str(executable), "serve", *map(str, arguments), "--socket", str(socket)],
                stdout=self.stdout, stderr=self.stderr, cwd=output, env=environment())
            # The worker writes a single readiness record after loading the
            # artifacts. Read only a complete line; startup is outside timing.
            deadline = started + 180
            while time.perf_counter() < deadline:
                text = (output / (name + ".stdout.log")).read_text()
                if "\n" in text:
                    self.ready = json.loads(text.splitlines()[0])
                    if self.ready.get("ready") is not True:
                        raise RuntimeError(f"Invalid readiness record from {name}: {self.ready}")
                    self.ready["startup_wall_seconds"] = time.perf_counter() - started
                    return
                if self.process.poll() is not None:
                    raise RuntimeError(f"{name} exited before readiness; see {output}")
                time.sleep(0.05)
            raise RuntimeError(f"{name} did not preload within 180 seconds")
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.stdout.close()
        self.stderr.close()


def run(argv, directory, name, socket=None, expect=True):
    command = list(map(str, argv))
    if sys.platform == "darwin":
        command = ["/usr/bin/time", "-l", *command]
    with (directory / (name + ".stdout.log")).open("w") as out, \
            (directory / (name + ".stderr.log")).open("w") as err:
        started = time.perf_counter()
        done = subprocess.run(command, cwd=directory, stdout=out, stderr=err,
                              env=environment(socket), timeout=900)
        elapsed = time.perf_counter() - started
    result = {"returncode": done.returncode, "seconds": elapsed}
    match = re.search(r"(\d+)\s+maximum resident set size",
                      (directory / (name + ".stderr.log")).read_text())
    if match:
        # /usr/bin/time measures the client process tree, not the workers that
        # already existed when timing started. Do not present this as total RSS.
        result["client_peak_rss_bytes"] = int(match.group(1))
    if (done.returncode == 0) != expect:
        raise RuntimeError(f"Unexpected result for {name}: {result}; see {directory}")
    return result


def json_lines(path):
    values = []
    for line in path.read_text().splitlines():
        if line.startswith("{"):
            values.append(json.loads(line))
    return values


def require_preloaded(report):
    if report.get("preloaded") is not True or report.get("load_seconds") != 0:
        raise RuntimeError(f"Groth16 request did not use preloaded artifacts: {report}")
    if report.get("success") is not True or report.get("verified") is not True:
        raise RuntimeError(f"Groth16 request was not successfully verified: {report}")


def record_proving_times(run_report, metrics):
    # Keep process wall time available, but exclude the separately timed proof
    # serialization/compression/write when reporting the proving benchmark.
    run_report["seconds_excluding_serialization"] = (
        run_report["seconds"] - metrics["serialization_seconds"])
    run_report["native_proving_seconds"] = metrics.get(
        "proving_seconds", metrics["total_seconds"] - metrics["serialization_seconds"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path,
                        default=Path(__file__).resolve().parents[1] / "build")
    parser.add_argument("--case-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--cache-encoded-rows", choices=("on", "off"),
                        help="Override the case configuration for same-setup cache comparisons")
    parser.add_argument("--direct-stage2", choices=("on", "off"), default="on",
                        help="Select direct Stage 2 for same-setup comparisons (default: on)")
    parser.add_argument("--encode-batch-rows", type=int, default=64,
                        help="Rows per encoding batch; 0 selects the reference encoder")
    parser.add_argument("--fused-tests", choices=("on", "off"), default="on",
                        help="Use fused test aggregation on the half-sized domain")
    parser.add_argument("--prover", type=Path,
                        help="Optional saved prover executable for baseline comparisons")
    parser.add_argument("--shader-path", type=Path,
                        help="Optional matching shader directory for a saved prover")
    options = parser.parse_args()
    if options.repetitions < 1:
        parser.error("--repetitions must be positive")
    if not 0 <= options.encode_batch_rows <= 512:
        parser.error("--encode-batch-rows must be between 0 and 512")
    build = options.build.resolve()
    prover = (options.prover or build / "hybrid_prover").resolve()
    source = (options.case_dir or build / "hybrid-tests-30x30/30x30").resolve()
    output = (options.output or build / "hybrid-tests-30x30-preloaded").resolve()
    setup = source / "setup"
    for path in (source / "config.json", setup / "relation.json", setup / "verifying.key",
                 setup / "metadata.json", setup / "circuit.r1cs", setup / "proving.key"):
        if not path.is_file():
            raise RuntimeError(f"Missing existing case artifact: {path}")
    output.mkdir(parents=True, exist_ok=False)
    config = json.loads((source / "config.json").read_text())
    if options.cache_encoded_rows is not None:
        config["cache-encoded-rows"] = options.cache_encoded_rows == "on"
    config["direct-stage2"] = options.direct_stage2 == "on"
    config["encode-batch-rows"] = options.encode_batch_rows
    config["fused-tests"] = options.fused_tests == "on"
    if options.shader_path is not None:
        config["shader-path"] = str(options.shader_path.resolve())
    # Correctness runs may enable expensive replay checks in their case file.
    # Performance runs measure the actual selected path without that replay.
    config["verify-encoded-cache"] = False
    config["verify-direct-stage2"] = False
    save(output / "config.json", config)
    verifier_only = output / "verifier-only"
    verifier_only.mkdir()
    for name in ("relation.json", "verifying.key"):
        shutil.copy2(setup / name, verifier_only / name)
    results = {
        "passed": False, "source_case": str(source), "setup": str(setup),
        "repetitions": options.repetitions, "runs": [],
        "timing_scope": "Reported proving time excludes proof serialization, compression, and write. "
                        "Full client wall time is retained separately. Self-verification is included; "
                        "persistent Groth16 worker startup and artifact preload are excluded.",
        "cache_encoded_rows_requested": config.get("cache-encoded-rows", True),
        "direct_stage2_requested": config["direct-stage2"],
        "encode_batch_rows_requested": config["encode-batch-rows"],
        "fused_tests_requested": config["fused-tests"],
        "prover_executable": str(prover),
        "memory_scope": "Client peak RSS excludes the separately resident Groth16 workers.",
        "warmup_runs_discarded": 0,
    }
    save(output / "results.json", results)
    workers = []
    try:
        # Short paths avoid the Unix-domain socket pathname limit on macOS.
        temporary_parent = "/private/tmp" if sys.platform == "darwin" else None
        with tempfile.TemporaryDirectory(prefix="lg-preload-", dir=temporary_parent) as temporary:
            sockets = Path(temporary)
            print("Preloading Groth16 proving artifacts", flush=True)
            prover_worker = Worker(build / "hybrid_groth16", ["--artifacts", setup],
                                   sockets / "p.sock", output, "prover_worker")
            workers.append(prover_worker)
            print("Preloading the independent verifier's verification key", flush=True)
            verifier_worker = Worker(build / "hybrid_groth16",
                                     ["--vk", verifier_only / "verifying.key"],
                                     sockets / "v.sock", output, "verifier_worker")
            workers.append(verifier_worker)
            results["preload"] = {"prover": prover_worker.ready, "verifier": verifier_worker.ready}
            save(output / "results.json", results)

            for number in range(1, options.repetitions + 1):
                folder = output / f"run-{number}"
                folder.mkdir()
                proof = folder / "proof.json.gz"
                entry = {"run": number, "passed": False}
                print(f"Preloaded run {number}/{options.repetitions}: prove", flush=True)
                entry["prover"] = run([prover, "prove", output / "config.json",
                                       setup, proof, build / "hybrid_groth16"],
                                      folder, "prover", prover_worker.socket)
                metrics = json.loads(Path(str(proof) + ".metrics.json").read_text())
                require_preloaded(metrics["groth16"])
                if options.cache_encoded_rows is not None and metrics.get(
                        "encoded_cache", {}).get("enabled") != config["cache-encoded-rows"]:
                    raise RuntimeError("Prover did not honor the requested encoded-row cache setting")
                direct = metrics.get("direct_stage2", {})
                if direct.get("enabled") != config["direct-stage2"]:
                    raise RuntimeError("Prover did not honor the requested direct Stage-2 setting")
                if direct.get("replay_verified") is True:
                    raise RuntimeError("Stage-2 replay validation was enabled during a performance run")
                optimizations = metrics.get("optimizations", {})
                # Old saved baseline binaries predate these switches. Current
                # builds must report and honor the requested implementation.
                if options.prover is None or optimizations:
                    expected_fused = config.get("cache-encoded-rows", True) and config["fused-tests"]
                    if (optimizations.get("encode_batch_rows") != config["encode-batch-rows"] or
                            optimizations.get("fused_tests") != expected_fused):
                        raise RuntimeError("Prover did not honor the requested GPU optimizations")
                entry["metrics"] = metrics
                record_proving_times(entry["prover"], metrics)
                print(f"Preloaded run {number}/{options.repetitions}: verify", flush=True)
                entry["verifier"] = run([build / "hybrid_verifier", verifier_only, proof],
                                         folder, "verifier", verifier_worker.socket)
                records = json_lines(folder / "verifier.stdout.log")
                groth16_reports = [r for r in records if r.get("command") == "verify"]
                hybrid_reports = [r for r in records if "ligetron_rows_seconds" in r]
                if len(groth16_reports) != 1 or len(hybrid_reports) != 1:
                    raise RuntimeError("Missing unique Groth16/hybrid verification reports")
                require_preloaded(groth16_reports[0])
                for report in (groth16_reports[0], hybrid_reports[0]):
                    if report.get("verified") is not True or any(
                            report.get(key) != metrics[key] for key in ("r", "s", "v")):
                        raise RuntimeError("Verifier did not verify the prover's exact public tuple")
                entry["groth16_verifier"] = groth16_reports[0]
                entry["hybrid_verifier"] = hybrid_reports[0]
                entry["proof_bytes"] = proof.stat().st_size
                entry["passed"] = True
                results["runs"].append(entry)
                save(folder / "result.json", entry)
                save(output / "results.json", results)
                print(f"Run {number}: PASS; prover excluding serialization "
                      f"{entry['prover']['seconds_excluding_serialization']:.3f} s "
                      f"(full wall {entry['prover']['seconds']:.3f} s), "
                      f"verifier {entry['verifier']['seconds']:.3f} s", flush=True)

            print("Checking rejection and cold-verifier compatibility", flush=True)
            last_folder = output / f"run-{options.repetitions}"
            last_proof = last_folder / "proof.json.gz"
            altered = json.loads(gzip.decompress(last_proof.read_bytes()))
            raw = bytearray.fromhex(altered["groth16"])
            raw[4] ^= 1
            altered["groth16"] = raw.hex()
            bad_proof = output / "wrong-groth16.json.gz"
            bad_proof.write_bytes(gzip.compress(json.dumps(altered).encode(), compresslevel=1))
            del altered
            results["wrong_groth16_rejected"] = run(
                [build / "hybrid_verifier", verifier_only, bad_proof], output,
                "wrong_groth16", verifier_worker.socket, expect=False)
            bad_proof.unlink()
            results["worker_survived_rejection"] = run(
                [build / "hybrid_verifier", verifier_only, last_proof], output,
                "after_rejection", verifier_worker.socket)
            results["cold_verifier_compatibility"] = run(
                [build / "hybrid_verifier", verifier_only, last_proof], output,
                "cold_verifier")

            def median(select):
                return statistics.median(select(entry) for entry in results["runs"])

            results["medians"] = {
                "prover_seconds": median(lambda r: r["prover"]["seconds"]),
                "prover_without_serialization_seconds": median(
                    lambda r: r["prover"]["seconds_excluding_serialization"]),
                "native_proving_seconds": median(lambda r: r["prover"]["native_proving_seconds"]),
                "verifier_seconds": median(lambda r: r["verifier"]["seconds"]),
                "groth16_prove_seconds": median(lambda r: r["metrics"]["groth16"]["operation_seconds"]),
                "groth16_prove_client_seconds": median(lambda r: r["metrics"]["groth16_process_seconds"]),
                "groth16_verify_seconds": median(lambda r: r["groth16_verifier"]["operation_seconds"]),
                "ligetron_proving_seconds": median(lambda r: sum(r["metrics"][k] for k in (
                    "stage1_seconds", "stage2_seconds", "derived_rows_seconds", "openings_seconds"))),
                "ligetron_self_verify_seconds": median(lambda r: r["metrics"]["ligetron_self_verify_seconds"]),
                "serialization_seconds": median(lambda r: r["metrics"]["serialization_seconds"]),
                "proof_bytes": median(lambda r: r["proof_bytes"]),
            }
            for phase in ("stage1", "stage2", "derived_rows", "openings"):
                key = phase + "_seconds"
                results["medians"][key] = median(lambda r: r["metrics"][key])
            for key in ("evaluate_seconds", "encode_commit_seconds"):
                if all(key in entry["metrics"].get("direct_stage2", {})
                       for entry in results["runs"]):
                    results["medians"]["direct_stage2_" + key] = median(
                        lambda r: r["metrics"]["direct_stage2"][key])
            results["passed"] = True
            save(output / "results.json", results)
    except BaseException as error:
        results["error"] = str(error)
        save(output / "results.json", results)
        raise
    finally:
        for worker in reversed(workers):
            worker.close()
    print(f"Results: {output / 'results.json'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
