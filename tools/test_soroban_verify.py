"""Offline adversarial checks for the public Soroban verification client."""
import copy
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest

import soroban_verify as sdk


CONTRACT = "CCZTS7M33GZURWTDUSGZ4IFYDXIS4QFQ5SFELXTAMNL5P4IEODXA4DJC"


def make_export(root):
    keys = bytearray(b"LGSVK001")
    for count in (76, 95):
        keys.extend(struct.pack(">I", count))
        keys.extend(bytes(64 + 3 * 128 + count * 64))
    keys.extend(struct.pack(">I", 18))
    keys.extend(struct.pack(">" + "I" * 18, *range(76, 94)))
    keys.extend(bytes(256))
    (root / "keys.bin").write_bytes(keys)
    expected = [str(x) for x in range(18)]
    fields = [2, 3, 4, *range(72), *range(18)]
    raw = b"".join(x.to_bytes(32, "big") for x in fields)
    proof = bytes(640)
    case = root / "run-1"
    case.mkdir()
    (case / "proof.bin").write_bytes(proof)
    (case / "inputs.bin").write_bytes(raw)
    vector = {"case": "run-1", "native_verified": True, "relation_id": "a" * 64,
              "proof_bytes": 640, "inputs_bytes": len(raw), "proof_sha256": sdk.digest(proof),
              "inputs_sha256": sdk.digest(raw), "tuple": {"r": "2", "s": "3", "f": "4",
              "indices": list(range(72)), "public_inputs": expected}}
    manifest = {"schema": sdk.SCHEMA, "keys_magic": "LGSVK001", "keys_bytes": len(keys),
                "keys_sha256": sdk.digest(keys), "public_inputs": 93, "companion_public_inputs": 75,
                "relation_id": "a" * 64, "cases": [vector]}
    (root / "manifest.json").write_text(json.dumps(manifest))
    (case / "vector.json").write_text(json.dumps(vector))
    return manifest, expected


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest, self.expected = make_export(self.root)
        self.key_hash = self.manifest["keys_sha256"]

    def load(self, expected=None):
        return sdk.load_export(self.root, "run-1", self.key_hash,
                               self.expected if expected is None else expected)

    def test_accepts_transport_with_independently_expected_statement(self):
        value = self.load({"public_inputs": self.expected})
        self.assertEqual(value["application_fields"], 18)
        self.assertEqual(len(value["inputs"]), 2976)

    def test_public_historical_fixture_is_complete_and_consistent(self):
        root = Path(__file__).resolve().parents[1] / "examples/testnet-verification-v3"
        value = sdk.load_export(root, "run-1",
            "9e15445ae428297f15c73d1cf6a7ed92af2f90f26fccc124c47af693fbb22bb4",
            sdk.read_json(root / "expected-public.json"))
        self.assertEqual(value["application_fields"], 18)
        self.assertEqual(value["relation_id"],
            "fc7250b70afdcaa14af361bfbe408ad78f68f013bcb045783f93ad504b2cd51d")

    def test_rejects_another_validly_encoded_statement(self):
        other = self.expected.copy()
        other[12] = "99"
        with self.assertRaisesRegex(ValueError, "caller's expected"):
            self.load(other)

    def test_manifest_is_not_its_own_trust_anchor(self):
        with self.assertRaisesRegex(ValueError, "trusted keys"):
            sdk.load_export(self.root, "run-1", "b" * 64, self.expected)

    def test_rejects_changed_proof_and_inconsistent_hex(self):
        (self.root / "run-1/proof.bin").write_bytes(b"x" + bytes(639))
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.load()
        (self.root / "run-1/proof.bin").write_bytes(bytes(640))
        (self.root / "run-1/inputs.hex").write_text("00")
        with self.assertRaisesRegex(ValueError, "canonical binary"):
            self.load()

    def test_rejects_duplicate_case_and_inconsistent_metadata(self):
        self.manifest["cases"].append(self.manifest["cases"][0])
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "duplicated"):
            self.load()
        self.manifest["cases"].pop()
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        (self.root / "run-1/vector.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "metadata differs"):
            self.load()

    def test_rejects_scalar_reduction_even_with_matching_file_hashes(self):
        raw = bytearray((self.root / "run-1/inputs.bin").read_bytes())
        raw[:32] = sdk.FR.to_bytes(32, "big")
        (self.root / "run-1/inputs.bin").write_bytes(raw)
        vector = self.manifest["cases"][0]
        vector["inputs_sha256"] = sdk.digest(raw)
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        (self.root / "run-1/vector.json").write_text(json.dumps(vector))
        with self.assertRaisesRegex(ValueError, "Noncanonical"):
            self.load()

    def test_expected_public_encoding_is_strict(self):
        for bad in ("01", "-1", str(sdk.FR), 1, True):
            values = self.expected.copy()
            values[0] = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.load(values)

    def test_no_path_traversal(self):
        with self.assertRaisesRegex(ValueError, "Case must"):
            sdk.load_export(self.root, "../run-1", self.key_hash, self.expected)

    def test_duplicate_json_keys_rejected(self):
        (self.root / "manifest.json").write_text('{"cases": [], "cases": []}')
        with self.assertRaisesRegex(ValueError, "Duplicate JSON"):
            self.load()

    def test_addresses_and_endpoint_fail_closed(self):
        self.assertEqual(sdk.contract_address(CONTRACT), CONTRACT)
        with self.assertRaises(ValueError):
            sdk.contract_address(CONTRACT[:-1] + "A")
        for endpoint in ("http://example.com", "https://user:pass@example.com", "https://example.com?secret=x"):
            with self.assertRaises(ValueError):
                sdk.rpc_endpoint(endpoint)


class FakeClient:
    def __init__(self):
        self.contract = CONTRACT
        self.base = ["contract", "invoke"]
        self.network = {"passphrase": sdk.PASSPHRASE, "protocolVersion": 30}
        self.key = "a" * 64
        self.calls = []
        self.records = {}
        self.negative = {"bool": False}

    def rpc(self, method, params=None):
        self.calls.append((method, params))
        return self.network

    def save(self, name, value):
        self.records[name] = value

    def command(self, name, arguments, stdin=None):
        self.calls.append((name, arguments))
        if name != "key-hash":
            raise AssertionError("Unexpected submission")
        return SimpleNamespace(stdout=json.dumps(self.key))

    def simulate(self, name, proof, inputs):
        self.calls.append((name, inputs))
        value = self.negative if name == "altered-statement" else {"bool": True}
        return value, {"minResourceFee": "50000"}


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.client = FakeClient()
        self.bundle = {"proof": bytes(640), "inputs": bytes(2976), "key_sha256": "a" * 64,
                       "relation_id": "b" * 64, "case": "run-1"}

    def test_default_is_simulation_and_explicit_negative(self):
        result = sdk.verify(self.client, self.bundle, negative_check=True)
        self.assertFalse(result["submitted"])
        self.assertTrue(result["altered_statement_rejected"])
        commands = [c for n, c in self.client.calls if n == "key-hash"]
        self.assertIn("--send=no", commands[0])
        self.assertNotIn("actual_fee_stroops", result)

    def test_network_checked_before_cli_or_submission(self):
        self.client.network["passphrase"] = "Public Global Stellar Network ; September 2015"
        with self.assertRaisesRegex(ValueError, "Testnet"):
            sdk.verify(self.client, self.bundle, submit=True)
        self.assertEqual(len(self.client.calls), 1)

    def test_wrong_onchain_key_stops_before_verify(self):
        self.client.key = "c" * 64
        with self.assertRaisesRegex(ValueError, "Deployed verifier keys"):
            sdk.verify(self.client, self.bundle, submit=True)
        self.assertNotIn("proof", [n for n, _ in self.client.calls])

    def test_invalid_negative_does_not_count_as_rejection(self):
        self.client.negative = {"bool": True}
        with self.assertRaisesRegex(RuntimeError, "explicitly return false"):
            sdk.verify(self.client, self.bundle, submit=True, negative_check=True)
        self.assertNotIn("submit", [n for n, _ in self.client.calls])

    def test_transaction_hash_requires_unique_submission_evidence(self):
        h = "a" * 64
        self.assertEqual(sdk.receipt_hash("Signing transaction: " + h), h)
        for text in ("key hash " + h, "Signing transaction: " + h + "\nSigning transaction: " + "b" * 64):
            with self.assertRaises(RuntimeError):
                sdk.receipt_hash(text)

    def test_confirmed_receipt_binds_exact_contract_and_arguments(self):
        proof, inputs = b"test-proof", b"test-inputs"
        invocation = {"contract_address": CONTRACT, "function_name": "verify",
                      "args": [{"bytes": proof.hex()}, {"bytes": inputs.hex()}]}
        envelope = {"tx": {"tx": {"operations": [{"body": {"invoke_host_function": {
            "host_function": {"invoke_contract": invocation}}}}], "ext": {"v1": {"resources": {}}}}}}
        meta = {"v4": {"soroban_meta": {"return_value": {"bool": True}, "ext": {"v1": {
            "rent_fee_charged": "0", "total_non_refundable_resource_fee_charged": "10",
            "total_refundable_resource_fee_charged": "1"}}}}}
        result = {"fee_charged": "111", "result": {"tx_success": []}}
        measured = sdk.confirmed_metrics(meta, envelope, result, CONTRACT, proof, inputs)
        self.assertEqual(measured["actual_fee_stroops"], 111)
        bad = copy.deepcopy(envelope)
        bad["tx"]["tx"]["operations"][0]["body"]["invoke_host_function"]["host_function"]["invoke_contract"]["args"][0]["bytes"] = "00"
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            sdk.confirmed_metrics(meta, bad, result, CONTRACT, proof, inputs)


if __name__ == "__main__":
    unittest.main()
