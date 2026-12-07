#!/usr/bin/env python3
"""Verify an exported proof using an existing, independently trusted Testnet verifier.

No deployment, relayer, indexer or contract implementation is included. Simulation
is the default; --submit explicitly authorizes a signed Testnet transaction.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import time
import urllib.request
from urllib.parse import urlsplit

PASSPHRASE = "Test SDF Network ; September 2015"
RPC = "https://soroban-testnet.stellar.org"
FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617
SCHEMA = "ligetron.stellar.groth16-export.v1"
PROFILES = {b"LGSVK001": (93, 95), b"LGSVK002": (85, 87)}


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    if path.stat().st_size > 2 << 20:
        raise ValueError("JSON input exceeds 2 MiB")
    return json.loads(path.read_text(), object_pairs_hook=strict_object)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def scalar(value):
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,76}", value):
        raise ValueError("Public fields must be canonical decimal strings")
    number = int(value)
    if number >= FR:
        raise ValueError("Public field is outside BN254 Fr")
    return number


def contract_address(address):
    if not re.fullmatch(r"C[A-Z2-7]{55}", address):
        raise ValueError("Expected a Stellar contract address")
    raw = base64.b32decode(address)
    if raw[0] != 16 or binascii.crc_hqx(raw[:-2], 0).to_bytes(2, "little") != raw[-2:]:
        raise ValueError("Invalid Stellar contract address checksum")
    return address


def rpc_endpoint(endpoint):
    url = urlsplit(endpoint)
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.fragment or url.query):
        raise ValueError("Use an HTTPS RPC URL without credentials, query or fragment")
    return endpoint


def read_blob(root, name, size=None):
    path = root / (name + ".bin")
    if path.stat().st_size > 16384:
        raise ValueError(f"{name} exceeds the supported fixed profile")
    data = path.read_bytes()
    if size is not None and len(data) != size:
        raise ValueError(f"Incorrect {name} byte length")
    hex_path = root / (name + ".hex")
    if hex_path.exists() and hex_path.read_text().strip() != data.hex():
        raise ValueError(f"{name}.hex does not match its canonical binary")
    return data


def key_shape(keys):
    profile = PROFILES.get(keys[:8])
    if profile is None:
        raise ValueError("Unsupported Soroban key package")
    public_arity, recursive_k = profile
    offset = 8
    for count in (76, recursive_k):
        if len(keys) < offset + 4 or struct.unpack_from(">I", keys, offset)[0] != count:
            raise ValueError("Unexpected verification-key public arity")
        offset += 4 + 64 + 3 * 128 + count * 64
    application_arity = public_arity - 75
    if len(keys) != offset + 4 + application_arity * 4 + 256:
        raise ValueError("Invalid verification-key package length")
    count = struct.unpack_from(">I", keys, offset)[0]
    indices = list(struct.unpack_from(">" + "I" * application_arity, keys, offset + 4))
    if count != application_arity or indices != list(range(76, public_arity + 1)):
        raise ValueError("Unexpected committed application fields")
    return public_arity


def load_export(directory, case, key_sha256, expected_public):
    """Check transport integrity AND bind the proof to the caller's statement.

    Manifest hashes alone are not a trust anchor. key_sha256 must come from an
    authenticated verifier profile, and expected_public from the application.
    Actual proof/curve validity is checked by the pinned Soroban verifier.
    """
    if not re.fullmatch(r"run-[1-9][0-9]*", case):
        raise ValueError("Case must be run-N with a positive integer")
    if not re.fullmatch(r"[0-9a-f]{64}", key_sha256):
        raise ValueError("Expected a trusted lowercase SHA-256 key-package digest")
    manifest = read_json(directory / "manifest.json")
    keys = read_blob(directory, "keys")
    arity = key_shape(keys)
    if manifest.get("schema") != SCHEMA:
        raise ValueError("Unsupported export manifest schema")
    expected = {"keys_magic": keys[:8].decode(), "keys_bytes": len(keys),
                "keys_sha256": key_sha256, "public_inputs": arity,
                "companion_public_inputs": 75}
    if digest(keys) != key_sha256 or any(manifest.get(k) != v for k, v in expected.items()):
        raise ValueError("Export does not match the trusted keys or fixed profile")
    relation = manifest.get("relation_id", "")
    if not isinstance(relation, str) or not re.fullmatch(r"[0-9a-f]{64}", relation):
        raise ValueError("Invalid relation identity")
    cases = manifest.get("cases")
    if not isinstance(cases, list):
        raise ValueError("Export has no proof cases")
    matches = [v for v in cases if isinstance(v, dict) and v.get("case") == case]
    if len(matches) != 1:
        raise ValueError("Selected case is missing or duplicated")
    vector = matches[0]
    proof = read_blob(directory / case, "proof", 640)
    inputs = read_blob(directory / case, "inputs", arity * 32)
    checks = {"native_verified": True, "relation_id": relation,
              "proof_bytes": len(proof), "inputs_bytes": len(inputs),
              "proof_sha256": digest(proof), "inputs_sha256": digest(inputs)}
    if any(vector.get(k) != v for k, v in checks.items()):
        raise ValueError("Proof case integrity or relation mismatch")
    # The exporter writes two copies of the case metadata; require agreement.
    if read_json(directory / case / "vector.json") != vector:
        raise ValueError("Case metadata differs from the export manifest")
    fields = [int.from_bytes(inputs[i:i+32], "big") for i in range(0, len(inputs), 32)]
    if any(x >= FR for x in fields) or not fields[0] or not fields[1]:
        raise ValueError("Noncanonical public scalar or zero transcript challenge")
    indices = fields[3:75]
    if indices != sorted(set(indices)) or any(x >= 16384 for x in indices):
        raise ValueError("Invalid sampled-column indices")
    if isinstance(expected_public, dict):
        if set(expected_public) != {"public_inputs"}:
            raise ValueError("Expected public JSON must contain only public_inputs")
        expected_public = expected_public["public_inputs"]
    if not isinstance(expected_public, list) or len(expected_public) != arity - 75:
        raise ValueError("Incorrect expected application public-input count")
    application = [scalar(x) for x in expected_public]
    if fields[75:] != application:
        raise ValueError("Proof does not match the caller's expected application statement")
    tuple_data = vector.get("tuple", {})
    if (not isinstance(tuple_data, dict) or
            [scalar(tuple_data.get(k)) for k in ("r", "s", "f")] != fields[:3] or
            tuple_data.get("indices") != indices or
            tuple_data.get("public_inputs") != [str(x) for x in application]):
        raise ValueError("Export tuple differs from encoded public inputs")
    return {"proof": proof, "inputs": inputs, "key_sha256": key_sha256,
            "relation_id": relation, "case": case, "application_fields": len(application)}


class Client:
    def __init__(self, cli, config, source, endpoint, contract, out):
        self.cli = [str(cli), "--no-cache"]
        if config:
            self.cli += ["--config-dir", str(config.resolve())]
        self.source, self.endpoint, self.contract, self.out = source, endpoint, contract, out
        self.base = ["contract", "invoke", "--id", contract, "--source", source,
                     "--rpc-url", endpoint, "--network-passphrase", PASSPHRASE]

    def save(self, name, value):
        (self.out / (name + ".json")).write_text(json.dumps(value, indent=2) + "\n")

    def command(self, name, args, stdin=None):
        start = time.monotonic()
        result = subprocess.run(self.cli + args, input=stdin, capture_output=True,
                                text=True, timeout=180)
        (self.out / (name + ".stdout")).write_text(result.stdout)
        (self.out / (name + ".stderr")).write_text(result.stderr)
        self.save(name + "-timing", {"seconds": time.monotonic()-start,
                                     "returncode": result.returncode})
        if result.returncode:
            raise RuntimeError(f"{name} failed; inspect {self.out / (name + '.stderr')}")
        return result

    def rpc(self, method, params=None):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                           "params": params or {}}).encode()
        req = urllib.request.Request(self.endpoint, body,
                                     {"Content-Type": "application/json",
                                      "User-Agent": "ligero-stellar-sdk/0.1"})
        with urllib.request.urlopen(req, timeout=120) as response:
            value = json.load(response)
        if "error" in value:
            raise RuntimeError(f"RPC {method} failed: {value['error']}")
        return value["result"]

    def decode(self, name, kind, xdr):
        raw = self.command(name, ["xdr", "decode", "--type", kind,
                                 "--input", "single-base64"], xdr)
        value = json.loads(raw.stdout)
        self.save(name, value)
        return value

    def simulate(self, name, proof, inputs):
        raw = self.command(name + "-build", self.base + ["--build-only", "--", "verify",
                           "--proof", proof.hex(), "--inputs", inputs.hex()]).stdout.strip()
        base64.b64decode(raw, validate=True)
        result = self.rpc("simulateTransaction", {"transaction": raw})
        self.save(name + "-simulation", result)
        if "error" in result:
            raise RuntimeError(f"{name} simulation failed: {result['error']}")
        returned = self.decode(name + "-return", "ScVal", result["results"][0]["xdr"])
        if "transactionData" in result:
            self.decode(name + "-resources", "SorobanTransactionData", result["transactionData"])
        return returned, result


def receipt_hash(stderr):
    hashes = set(re.findall(r"Signing transaction:\s*([0-9a-f]{64})", stderr))
    hashes.update(re.findall(r"https://stellar\.expert/explorer/testnet/tx/([0-9a-f]{64})", stderr))
    if len(hashes) != 1:
        raise RuntimeError("Cannot identify a unique submitted transaction; reconcile CLI logs before retrying")
    return hashes.pop()


def confirmed_metrics(meta, envelope, result, contract, proof, inputs):
    # These JSON layouts are pinned to Stellar CLI/XDR 30; fail closed on change.
    body = meta["v4"]
    soroban = body["soroban_meta"]
    tx = envelope["tx"]["tx"]
    if soroban["return_value"] != {"bool": True} or "tx_success" not in result["result"]:
        raise RuntimeError("Confirmed transaction did not successfully return true")
    operations = tx["operations"]
    if len(operations) != 1:
        raise RuntimeError("Unexpected confirmed transaction operations")
    invocation = operations[0]["body"]["invoke_host_function"]["host_function"]["invoke_contract"]
    if (invocation["contract_address"] != contract or invocation["function_name"] != "verify"
            or invocation["args"] != [{"bytes": proof.hex()}, {"bytes": inputs.hex()}]):
        raise RuntimeError("Confirmed transaction does not match this verification request")
    fees = soroban["ext"]["v1"]
    metrics = {}
    for diagnostic in body.get("diagnostic_events", []):
        event = diagnostic["event"]["body"]["v0"]
        topics = event["topics"]
        if len(topics) == 2 and topics[0].get("symbol") == "core_metrics":
            metrics[topics[1]["symbol"]] = int(next(iter(event["data"].values())))
    return {"actual_fee_stroops": int(result["fee_charged"]),
            "actual_core_metrics": metrics, "declared_resources": tx["ext"]["v1"]["resources"],
            "rent_fee_stroops": int(fees["rent_fee_charged"]),
            "non_refundable_resource_fee_stroops": int(fees["total_non_refundable_resource_fee_charged"]),
            "refundable_resource_fee_stroops": int(fees["total_refundable_resource_fee_charged"])}


def verify(client, bundle, submit=False, negative_check=False):
    network = client.rpc("getNetwork")
    if network.get("passphrase") != PASSPHRASE or network.get("protocolVersion", 0) < 30:
        raise ValueError("Expected Stellar Testnet protocol 30 or later")
    client.save("network", network)
    pinned = client.command("key-hash", client.base + ["--send=no", "--", "key_hash"])
    if json.loads(pinned.stdout).removeprefix("0x").lower() != bundle["key_sha256"]:
        raise ValueError("Deployed verifier keys differ from the independently trusted key package")
    returned, simulation = client.simulate("proof", bundle["proof"], bundle["inputs"])
    if returned != {"bool": True}:
        raise RuntimeError("Soroban rejected the proof")
    result = {"success": True, "mode": "simulation", "contract": client.contract,
              "network_passphrase": PASSPHRASE, "key_sha256": bundle["key_sha256"],
              "relation_id": bundle["relation_id"], "case": bundle["case"],
              "simulation_verified": True, "submitted": False,
              "minimum_resource_fee_stroops": int(simulation["minResourceFee"]),
              "simulation_cost": simulation.get("cost"),
              "scope": "Stateless proof verification; no transfer, nullifier consumption or pool transition."}
    if negative_check:
        changed = bytearray(bundle["inputs"])
        start = 75 * 32
        value = (int.from_bytes(changed[start:start+32], "big") + 1) % FR
        changed[start:start+32] = value.to_bytes(32, "big")
        returned, _ = client.simulate("altered-statement", bundle["proof"], bytes(changed))
        if returned != {"bool": False}:
            raise RuntimeError("Altered statement did not explicitly return false")
        result["altered_statement_rejected"] = True
    client.save("results", result)
    if not submit:
        return result
    # Record intent before the only potentially state-changing operation. Never retry it.
    client.save("submission-intent", {"contract": client.contract,
                "proof_sha256": digest(bundle["proof"]), "inputs_sha256": digest(bundle["inputs"])})
    submitted = client.command("submit", client.base + ["--send=yes", "--cost", "--", "verify",
                              "--proof", bundle["proof"].hex(), "--inputs", bundle["inputs"].hex()])
    transaction = receipt_hash(submitted.stderr)
    client.save("submitted", {"transaction_hash": transaction})
    if submitted.stdout.strip() != "true":
        raise RuntimeError("Submission did not return true; reconcile saved transaction before retrying")
    deadline = time.monotonic() + 90
    while True:
        receipt = client.rpc("getTransaction", {"hash": transaction})
        client.save("receipt", receipt)
        if receipt["status"] == "SUCCESS":
            break
        if receipt["status"] == "FAILED" or time.monotonic() >= deadline:
            raise RuntimeError("Transaction failed or confirmation is pending; reconcile the saved hash before retrying")
        time.sleep(2)
    envelope = client.decode("confirmed-envelope", "TransactionEnvelope", receipt["envelopeXdr"])
    tx_result = client.decode("confirmed-result", "TransactionResult", receipt["resultXdr"])
    meta = client.decode("confirmed-meta", "TransactionMeta", receipt["resultMetaXdr"])
    measured = confirmed_metrics(meta, envelope, tx_result, client.contract, bundle["proof"], bundle["inputs"])
    result.update(mode="confirmed_transaction", submitted=True, transaction_hash=transaction,
                  ledger=receipt["ledger"], confirmed_verified=True, **measured)
    client.save("results", result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", default="stellar", help="Stellar CLI 30.0.1 executable")
    parser.add_argument("--config", type=Path, help="Existing CLI configuration directory; never a seed")
    parser.add_argument("--source", required=True, help="Funded Testnet identity alias or public account")
    parser.add_argument("--contract", required=True, help="Existing trusted verifier; no deployment is performed")
    parser.add_argument("--key-sha256", required=True, help="Key-package digest from a trusted verifier profile")
    parser.add_argument("--exports", type=Path, required=True)
    parser.add_argument("--case", default="run-1")
    parser.add_argument("--expected-public-inputs", type=Path, required=True)
    parser.add_argument("--rpc-url", default=RPC)
    parser.add_argument("--out", type=Path, required=True, help="New directory for verification evidence")
    parser.add_argument("--negative-check", action="store_true", help="Also simulate a changed statement (never submitted)")
    parser.add_argument("--submit", action="store_true", help="Sign and submit the valid Testnet verification, paying its fee")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.source) or re.fullmatch(r"S[A-Z2-7]{55}", args.source):
        parser.error("--source must be an identity alias or public account, never a secret key or seed phrase")
    contract_address(args.contract)
    rpc_endpoint(args.rpc_url)
    cli = shutil.which(args.cli)
    if not cli:
        parser.error("Stellar CLI not found; install CLI 30.0.1 or pass --cli")
    bundle = load_export(args.exports.resolve(), args.case, args.key_sha256,
                         read_json(args.expected_public_inputs))
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    client = Client(cli, args.config, args.source, args.rpc_url, args.contract, out)
    try:
        result = verify(client, bundle, args.submit, args.negative_check)
    except Exception as error:
        client.save("failure", {"success": False, "error": str(error),
                     "action": "Inspect logs; reconcile any submission before running again."})
        raise
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
