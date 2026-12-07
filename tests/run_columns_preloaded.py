#!/usr/bin/env python3
"""Benchmark the complete late-column hybrid with a resident Groth16 worker."""
import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def rss_tree(roots):
    data = subprocess.check_output(["/bin/ps", "-axo", "pid=,ppid=,rss="], text=True)
    rows = [tuple(map(int, row.split())) for row in data.splitlines() if row.strip()]
    selected = set(roots)
    for _ in range(8):
        before = len(selected)
        selected.update(pid for pid, parent, _ in rows if parent in selected)
        if len(selected) == before:
            break
    return sum(rss * 1024 for pid, _, rss in rows if pid in selected)


def run(command, out, name, env, worker=None):
    start = time.monotonic()
    peak = 0
    with (out / (name + ".stdout.log")).open("w") as stdout, (out / (name + ".stderr.log")).open("w") as stderr:
        p = subprocess.Popen(["/usr/bin/time", "-l", *map(str, command)], env=env, stdout=stdout, stderr=stderr)
        while p.poll() is None:
            peak = max(peak, rss_tree([p.pid] + ([worker.pid] if worker else [])))
            time.sleep(.2)
        elapsed = time.monotonic() - start
    text = (out / (name + ".stderr.log")).read_text()
    match = re.search(r"(\d+)\s+maximum resident set size", text)
    result = {"returncode": p.returncode, "wall_seconds": elapsed,
              "sampled_combined_peak_rss_bytes": peak, "rss_sampling_interval_seconds": .2}
    if match:
        result["client_process_peak_rss_bytes"] = int(match.group(1))
    if p.returncode:
        raise RuntimeError(f"{name} failed: {result}; see {out / (name + '.stderr.log')}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--matrix", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--build", type=Path, default=Path(__file__).resolve().parents[1] / "build")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    out = args.out.resolve(); out.mkdir(parents=True, exist_ok=False)
    build = args.build.resolve(); artifacts = args.artifacts.resolve()
    env = dict(os.environ, GOMAXPROCS="12", GOMEMLIMIT="12GiB")
    env.pop("LIGETRON_GROTH16_SOCKET", None)
    result = {"scope": "complete native Ligetron plus sampled-column Groth16 companion", "passed": False,
              "timing_scope": "Witness-dependent includes all work after Stage1 begins, including challenge-dependent A evaluation and Groth16. Fixed matrix loading, GPU initialization, Groth16 artifact preload, setup, serialization and compression are separate.",
              "runs": []}
    with tempfile.TemporaryDirectory(prefix="lig-columns-") as temp:
        socket = Path(temp) / "worker.sock"
        env["LIGETRON_COLUMNS_SOCKET"] = str(socket)
        with (out / "worker.stdout.log").open("w") as stdout, (out / "worker.stderr.log").open("w") as stderr:
            worker = subprocess.Popen([str(build / "hybrid_groth16"), "columns-serve", "--artifacts", str(artifacts),
                "--matrix", str(args.matrix.resolve()), "--socket", str(socket)], env=env, stdout=stdout, stderr=stderr)
            try:
                start = time.monotonic()
                while True:
                    text = (out / "worker.stdout.log").read_text()
                    if "\n" in text:
                        result["worker_preload"] = json.loads(text.splitlines()[0]); break
                    if worker.poll() is not None or time.monotonic() - start > 300:
                        raise RuntimeError("column worker failed to preload")
                    time.sleep(.1)
                for i in range(args.runs):
                    d = out / f"run-{i+1}"; d.mkdir(); proof = d / "proof.json.gz"
                    measured = run([build / "hybrid_prover", "columns-prove", args.config.resolve(), artifacts, proof, build / "hybrid_groth16"], d, "prover", env, worker)
                    metrics = json.loads(Path(str(proof) + ".metrics.json").read_text())
                    g = metrics["groth16"]
                    assert g["preloaded"] and g["verified"] and g["load_seconds"] == 0
                    verified = run([build / "hybrid_verifier", artifacts, proof, build / "hybrid_groth16"], d, "verifier", env, worker)
                    item = {"prover": measured, "metrics": metrics, "verifier": verified}
                    result["runs"].append(item)
                    save(d / "result.json", item); save(out / "results.json", result)
                result["passed"] = True
                keys = ["witness_dependent_seconds_excluding_serialization", "witness_dependent_wall_seconds", "stage1_seconds", "coefficient_evaluate_seconds", "coefficient_encode_seconds", "derived_rows_seconds", "openings_and_fingerprint_seconds", "ligetron_self_verify_seconds", "groth16_process_seconds", "serialization_seconds"]
                result["medians"] = {key: statistics.median(x["metrics"][key] for x in result["runs"]) for key in keys}
                result["medians"]["groth16_prove_seconds"] = statistics.median(x["metrics"]["groth16"]["runs"][0]["prove_seconds"] for x in result["runs"])
                result["medians"]["companion_online_seconds"] = statistics.median(x["metrics"]["groth16"]["runs"][0]["online_seconds_excluding_serialization"] for x in result["runs"])
                result["peak_combined_prover_rss_bytes"] = max(x["prover"]["sampled_combined_peak_rss_bytes"] for x in result["runs"])
                save(out / "results.json", result)
                print(json.dumps({"passed":True,"results":str(out/"results.json"),"medians":result["medians"],"peak_combined_prover_rss_bytes":result["peak_combined_prover_rss_bytes"]}))
            finally:
                worker.terminate()
                try: worker.wait(timeout=10)
                except subprocess.TimeoutExpired: worker.kill(); worker.wait()


if __name__ == "__main__":
    main()
