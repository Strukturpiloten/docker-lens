"""Mandatory named-capability revalidation before finite raw projection."""
from hashlib import sha256
import importlib.util
import inspect
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
import test_native_evidence as legacy
import test_native_external_network_evidence as canonical
from test_native_capabilities_proof import mutations

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_FILENAME = "named-capabilities-v2.json"
LEGACY_FILENAME = "named-capabilities-v1.json"


class CapabilitiesEvidenceTests(unittest.TestCase):
    run_emit = legacy.NativeEvidenceTests.run_emit
    emit = canonical.ExternalNetworkEvidenceTests.emit

    def rerun(self, result, path, backend):
        return subprocess.run(result.args, env={**os.environ, "NATIVE_FIXTURE_IMAGE": legacy.HEALTH_FIXTURE_IMAGE,
                              "NATIVE_OUTER_CONTAINER_ID": "f" * 64,
                              "NATIVE_BIND_RELABEL_DAEMON_UID": "1000" if path.stem.endswith("-rootless") else "0",
                              "NATIVE_OUTER_ENGINE": backend}, capture_output=True, text=True, timeout=10, check=False)

    def test_all_lanes_and_backends_require_private_proof_without_public_admission(self):
        for lane in ("upstream-rootful", "upstream-rootless"):
            for backend in ("podman", "docker"):
                with self.subTest(lane=lane, backend=backend):
                    result, path = self.emit(lane, outer_backend=backend, data_only=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    record = json.loads(path.read_text())
                    legacy.assert_canonical_raw_maps(self, record)
                    self.assertEqual(len(result.args) - 2, 19)
                    self.assertEqual(record["finite_identity_security_source"]["named_capabilities"], {
                        "contract": "named-capabilities-v1",
                        "add": "NET_BIND_SERVICE", "drop": "SYS_ADMIN",
                        "rendered_cases": ["add_only", "drop_only", "add_and_drop"],
                        "outcome": "configured_retention_namespace_local_pid1_matches_default",
                        "causal_comparison": "independent_cli_only_controls",
                    })
                    self.assertEqual(record["admitted_shapes"]["LinuxCapabilities"], ["LinuxCapAdd", "LinuxCapDrop"])
                    self.assertEqual(record["admitted_shapes"]["CapAddNetBindService"], ["CapAddNetBindService"])
                    self.assertEqual(record["admitted_shapes"]["CapDropSysAdmin"], ["CapDropSysAdmin"])
                    for private in ('"ALL"', "dl-cap-", "CapEff", "ordinary_calls", "drop-all-cli",
                                    "all-minus-sysadmin-cli", "named-capabilities-v2", "retirement_calls",
                                    "retirements", "absence_rounds"):
                        self.assertNotIn(private, path.read_text())
                    result, path = self.emit(lane, outer_backend=backend, capabilities_missing=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(path.exists())
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, "native evidence rejected\n")

    def test_false_semantics_and_rebound_transcript_refuse_before_output(self):
        for name in ("swapped-roles", "missing-role", "wire", "default-as-causal-zero", "default-as-addback", "sysadmin-not-dropped", "extra-addback-bit", "other-bit-dropped", "ordinary-calls", "cleanup-uncertain", "borrowed-delete", "private-extra"):
            with self.subTest(name=name):
                result, path = self.emit(data_only=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                source = path.parent.parent / PRIVATE_FILENAME
                proof = json.loads(source.read_text())
                mutations()[name](proof)
                source.write_text(json.dumps(proof))
                path.unlink()
                rejected = self.rerun(result, path, "podman")
                self.assertNotEqual(rejected.returncode, 0)
                self.assertFalse(path.exists())
                self.assertEqual(rejected.stderr, "native evidence rejected\n")
                self.assertEqual(rejected.stdout, "")
        result, path = self.emit(outer_backend="docker")
        source = path.parent.parent / PRIVATE_FILENAME
        proof = json.loads(source.read_text())
        effect = proof["containers"][8]["effect"]
        effect["raw"] = effect["raw"].replace("0000000000000400", "0000000000000401")
        effect["sha256"] = sha256(effect["raw"].encode()).hexdigest()
        source.write_text(json.dumps(proof)); path.unlink()
        self.assertNotEqual(self.rerun(result, path, "docker").returncode, 0)
        self.assertFalse(path.exists())

    def test_reread_refuses_wrong_private_version_or_retirement_custody(self):
        result, path = self.emit("upstream-rootless", outer_backend="docker", data_only=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        source = path.parent.parent / PRIVATE_FILENAME
        private_bytes = source.read_bytes()
        path.unlink()
        legacy_path = source.with_name(LEGACY_FILENAME)
        source.rename(legacy_path)
        rejected = self.rerun(result, path, "docker")
        self.assertEqual((rejected.returncode, rejected.stdout, rejected.stderr),
                         (1, "", "native evidence rejected\n"))
        self.assertFalse(path.exists())
        legacy_path.rename(source)

        for case in ("legacy-contract", "legacy-schema", "late-retirement", "wrong-terminal-id"):
            with self.subTest(case=case):
                proof = json.loads(private_bytes)
                if case == "legacy-contract":
                    proof["contract"] = "named-capabilities-v1"
                elif case == "legacy-schema":
                    proof["schema_version"] = 1
                elif case == "late-retirement":
                    proof["containers"][7]["work_started_ns"] = proof["retirements"][3]["finished_ns"] - 1
                else:
                    rows = proof["cleanup"]["absence_rounds"][1]["rows"]
                    rows[1][1] = rows[0][1]
                source.write_text(json.dumps(proof))
                rejected = self.rerun(result, path, "docker")
                self.assertEqual((rejected.returncode, rejected.stdout, rejected.stderr),
                                 (1, "", "native evidence rejected\n"))
                self.assertFalse(path.exists())

    def test_reader_result_has_exact_closed_typed_shape(self):
        spec = importlib.util.spec_from_file_location("capabilities_emitter_control", ROOT / "scripts/native-evidence.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(len(inspect.signature(module.emit).parameters), 19)
        empty = {"contract": "named-capabilities-v2", "capability_admission": [], "catalogue_admission": False}
        for backend in ("podman", "docker"):
            result, path = self.emit("upstream-rootless", outer_backend=backend)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.unlink(); path.parent.rmdir()
            arguments = [Path(value) for value in result.args[2:15]] + result.args[15:]
            proof_path = path.parent.parent / PRIVATE_FILENAME
            expected = json.loads(proof_path.read_text())["context"]
            environment = {"NATIVE_FIXTURE_IMAGE": legacy.HEALTH_FIXTURE_IMAGE, "NATIVE_OUTER_CONTAINER_ID": "f" * 64,
                           "NATIVE_BIND_RELABEL_DAEMON_UID": "1000", "NATIVE_OUTER_ENGINE": backend}
            for invalid in (None, [], {}, {**empty, "extra": "PRIVATE_CAPABILITIES_CANARY"}, {**empty, "contract": 1},
                            {**empty, "contract": "named-capabilities-v1"},
                            {**empty, "contract": "wrong"}, {**empty, "capability_admission": ()},
                            {**empty, "capability_admission": ["MemoryLimit"]},
                            {**empty, "catalogue_admission": True}, {**empty, "catalogue_admission": 0}):
                with (self.subTest(backend=backend, result=invalid), patch.dict(os.environ, environment, clear=True),
                      patch.object(module, "read_capabilities_proof", return_value=invalid) as reader,
                      self.assertRaises(ValueError)):
                    module.emit(*arguments)
                self.assertFalse(path.parent.exists())
                reader.assert_called_once_with(proof_path, path.parent.parent, expected, outer_backend=backend)
            with (patch.dict(os.environ, environment, clear=True),
                  patch.object(module, "read_capabilities_proof", wraps=module.read_capabilities_proof) as reader):
                module.emit(*arguments)
            self.assertTrue(path.exists())
            reader.assert_called_once_with(proof_path, path.parent.parent, expected, outer_backend=backend)


if __name__ == "__main__":
    unittest.main()
