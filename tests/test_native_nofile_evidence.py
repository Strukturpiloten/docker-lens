"""Mandatory nofile re-reading permits only closed fixture dispositions."""
from copy import deepcopy
from itertools import product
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
from test_native_nofile_proof import refuse_case, unreference_slots

ROOT = Path(__file__).resolve().parents[1]
LANES = ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless")
SECRET = "PRIVATE_NOFILE_EMITTER_CANARY"
EXACT_UNLIMITED = {"soft64_hard_unlimited": "exact_hard_unlimited_finite_soft_emfile",
                   "both_unlimited": "exact_both_unlimited_bounded_success"}
EXACT_RESULT = {"contract": "nofile-v1", "capability_admission": [], "catalogue_admission": False,
                "schema_version": 2, "unlimited_outcomes": EXACT_UNLIMITED}
EXPECTED_RESOURCE_SOURCE = {
    "contract": "resource-logging-native-source-v2",
    "source_admission": "raw_source_only",
    "catalogue_admission": "unadmitted",
    "memory": {
        "contract": "memory-limits-v1", "omitted": "no_leaf_cap_and_write_completed",
        "finite_64mib": "leaf_oom_child_and_engine_oom_verified", "explicit_zero": "no_leaf_cap_and_write_completed",
    },
    "pids": {
        "contract": "pids-v2", "finite_16": "leaf_limit_attributed_eagain_and_reuse",
        "finite_64": "higher_capacity_and_reuse", "explicit_unlimited_create": "observed_null_higher_capacity_and_reuse",
    },
    "nofile": {
        "contract": "nofile-v1", "private_schema_version": 2, "soft64_hard128": "exact_finite_emfile",
        "soft128_hard128": "exact_finite_emfile", **EXACT_UNLIMITED,
    },
    "logging": {
        "json_file_omitted": "default_configured_and_canary_read",
        "json_file_empty": "configured_and_canary_read",
        "json_file_max_size_64k": "configured_and_canary_read",
        "json_file_max_size_1g": "configured_and_canary_read",
        "contract": "logging-v2", "json_file_max_size_1m": "configured_and_canary_read",
        "local": "configured_and_canary_read", "none": "configured_and_read_refused",
    },
}
DISPOSITIONS = {"normalized": "finite_kernel_normalization", "refused": "specific_nofile_start_refusal"}


def emitter_module():
    spec = importlib.util.spec_from_file_location("nofile_evidence_control", ROOT / "scripts/native-evidence.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NofileEvidenceTests(unittest.TestCase):
    run_emit = legacy.NativeEvidenceTests.run_emit
    emit = canonical.ExternalNetworkEvidenceTests.emit

    def environment(self, lane, backend):
        return {"NATIVE_FIXTURE_IMAGE": legacy.HEALTH_FIXTURE_IMAGE, "NATIVE_OUTER_CONTAINER_ID": "f" * 64,
                "NATIVE_BIND_RELABEL_DAEMON_UID": "1000" if lane.endswith("-rootless") else "0",
                "NATIVE_OUTER_ENGINE": backend}

    def rerun(self, result, path, backend):
        return subprocess.run(result.args, env={**os.environ, **self.environment(path.stem, backend)},
                              capture_output=True, text=True, timeout=10, check=False)

    def assert_nofile_emission(self, result, path, original, dispositions):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
        expected = json.loads(original)
        unlimited = {case: EXACT_UNLIMITED[case] if disposition == "exact" else DISPOSITIONS[disposition]
                     for case, disposition in zip(EXACT_UNLIMITED, dispositions, strict=True)}
        expected["resource_logging_source"]["nofile"].update(unlimited)
        self.assertEqual(path.read_bytes(), (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode())
        self.assertNotIn(SECRET, path.read_text())

    def test_four_lanes_and_both_backends_require_closed_resource_dispositions(self):
        for lane in LANES:
            for backend in ("podman", "docker"):
                with self.subTest(lane=lane, backend=backend):
                    result, path = self.emit(lane, outer_backend=backend, data_only=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(result.args) - 2, 19)
                    record = json.loads(path.read_text())
                    legacy.assert_canonical_raw_maps(self, record)
                    self.assertEqual(record["pids_contract"], "pids-v2")
                    self.assertEqual(record["resource_logging_source"], EXPECTED_RESOURCE_SOURCE)
                    for withheld in ("Ulimits", "UlimitNofile", "PidsLimit", "MemoryLimit",
                                     "DeviceMappings", "LogConfig", "LogOptionMaxSize"):
                        self.assertNotIn(withheld, record["capability_outcome"])
                        self.assertNotIn(withheld, record["admitted_shapes"])
                    self.assertNotIn("nofile_contract", record)
                    self.assertNotIn("nofile_outcomes", record)
                    for private in ("owned_files", "descriptors", "retained_count", "dl-nf-", "ordinary_calls", "daemon_uid",
                                    "network_topology", "active_selected_ids", "active_unselected_count", "network_setup_calls"):
                        self.assertNotIn(private, path.read_text())
                    result, path = self.emit(lane, outer_backend=backend, nofile_missing=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(path.exists())
                    self.assertFalse(path.parent.exists())
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, "native evidence rejected\n")

    def test_truthful_unlimited_dispositions_change_only_the_two_case_labels(self):
        for backend in ("podman", "docker"):
            result, path = self.emit(outer_backend=backend)
            self.assertEqual(result.returncode, 0, result.stderr)
            original = path.read_bytes()
            source = path.parent.parent / "nofile-v1.json"
            exact = json.loads(source.read_text())
            normalized = deepcopy(exact)
            for index in (2, 3):
                for item in normalized["cases"][index]["containers"]:
                    witness = item["effect"]["witness"]
                    witness["outcome"] = "finite_kernel_normalization"
                    witness["kernel"]["hard"] = 1048576
                    if index == 3:
                        witness["kernel"]["soft"] = 1048576
                    for sample in witness["samples"].values():
                        sample.update(witness["kernel"])
            refused = deepcopy(exact)
            refuse_case(refused, 2)
            refuse_case(refused, 3)
            for case in refused["cases"][2:]:
                for item in case["containers"]:
                    effect = item["effect"]
                    effect["diagnostic"] = SECRET + ": " + effect["diagnostic"]
            for disposition, value in (("exact", exact), ("normalized", normalized), ("refused", refused)):
                with self.subTest(backend=backend, disposition=disposition):
                    path.unlink()
                    source.write_text(json.dumps(value))
                    rerun = self.rerun(result, path, backend)
                    self.assert_nofile_emission(rerun, path, original, (disposition, disposition))

    def test_context_effect_accounting_and_partial_or_private_packets_refuse_all_output(self):
        changes = {
            "stale-schema": lambda value: value.update(schema_version=1),
            "borrowed-network-adopted": lambda value: value["network_topology"]["default"].update(ownership="owned"),
            "network-alias": lambda value: value["network_topology"]["owned"][0].update(id=value["network_topology"]["default"]["id"]),
            "foreign-owned-member": lambda value: value["acquisition"]["networks"][1].update(active_unselected_count=1),
            "wrong-network-cost": lambda value: value["accounting"].update(network_setup_calls=0),
            "impossible-capture-bytes": lambda value: value["acquisition"].update(actual_response_bytes=1),
            "unverified-network-teardown": lambda value: value["cleanup"].update(networks="unknown"),
            "missing-network-exchange": lambda value: value["acquisition"]["networks"].pop(),
            "invented-peer-lookup": lambda value: value["acquisition"]["container_networks"][4].update(endpoint_map_availability="empty"),
            "partial": lambda value: value["cases"].pop(),
            "candidate": lambda value: value["context"].update(candidate_sha="f" * 40),
            "run": lambda value: value["context"].update(run_id="Wrong145"),
            "lane": lambda value: value["context"].update(lane="debian11-rootful"),
            "engine-release": lambda value: value["context"].update(engine_release="29.8.2"),
            "rendering-api": lambda value: value["context"].update(rendering_api="1.55"),
            "acquisition-api": lambda value: value["context"].update(acquisition_api="1.48"),
            "mode": lambda value: value["context"].update(mode="rootless"),
            "uid": lambda value: value["context"].update(daemon_uid=1),
            "outer": lambda value: value["context"]["outer"].update(id="a" * 64),
            "backend-self-selection": lambda value: value["context"].update(outer_backend="docker"),
            "boolean-accounting": lambda value: value["accounting"].update(ordinary_calls=True),
            "cleanup": lambda value: value["cleanup"].update(uncertain=True),
            "errno": lambda value: value["cases"][0]["containers"][0]["effect"]["witness"]["failure"].update(errno=23),
            "unknown-start": lambda value: value["cases"][2]["containers"][0]["effect"].update(stage="create_refused"),
            "admission": lambda value: value.update(capability_admission=["UlimitNofile"]),
            "private-extra": lambda value: value.update({SECRET: SECRET}),
        }
        for label, change in changes.items():
            with self.subTest(label=label):
                result, path = self.emit(outer_backend="docker", data_only=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                source = path.parent.parent / "nofile-v1.json"
                value = json.loads(source.read_text())
                change(value)
                source.write_text(json.dumps(value))
                path.unlink()
                path.parent.rmdir()
                rerun = self.rerun(result, path, "docker")
                self.assertNotEqual(rerun.returncode, 0)
                self.assertFalse(path.exists())
                self.assertFalse(path.parent.exists())
                self.assertEqual(rerun.stdout, "")
                self.assertEqual(rerun.stderr, "native evidence rejected\n")
                self.assertNotIn(SECRET, rerun.stdout + rerun.stderr)

    def test_all_cross_case_dispositions_ignore_optional_membership(self):
        for backend in ("podman", "docker"):
            result, path = self.emit(outer_backend=backend)
            self.assertEqual(result.returncode, 0, result.stderr)
            original = path.read_bytes()
            source = path.parent.parent / "nofile-v1.json"
            exact = json.loads(source.read_text())
            self.assertEqual(exact["schema_version"], 2)
            for dispositions in product(("exact", "normalized", "refused"), repeat=2):
                with self.subTest(backend=backend, dispositions=dispositions):
                    proof = deepcopy(exact)
                    for index, disposition in zip((2, 3), dispositions):
                        if disposition == "refused":
                            refuse_case(proof, index)
                        elif disposition == "normalized":
                            for item in proof["cases"][index]["containers"]:
                                witness = item["effect"]["witness"]
                                witness["outcome"] = "finite_kernel_normalization"
                                witness["kernel"]["hard"] = 1048576
                                if index == 3:
                                    witness["kernel"]["soft"] = 1048576
                                for sample in witness["samples"].values():
                                    sample.update(witness["kernel"])
                    for network in proof["acquisition"]["networks"]:
                        network.update(active_membership_availability="missing", active_selected_ids=[],
                                       active_unselected_count=None)
                    path.unlink()
                    source.write_text(json.dumps(proof))
                    rerun = self.rerun(result, path, backend)
                    self.assert_nofile_emission(rerun, path, original, dispositions)

    def test_actual_partial_network_capture_does_not_change_case_dispositions(self):
        for backend in ("podman", "docker"):
            result, path = self.emit(outer_backend=backend)
            self.assertEqual(result.returncode, 0, result.stderr)
            original = path.read_bytes()
            source = path.parent.parent / "nofile-v1.json"
            complete = json.loads(source.read_text())
            peer_missing = deepcopy(complete)
            unreference_slots(peer_missing, [5])
            refused_pair_missing = deepcopy(complete)
            refuse_case(refused_pair_missing, 2)
            unreference_slots(refused_pair_missing, [4, 5])
            all_unavailable = deepcopy(complete)
            unreference_slots(all_unavailable, range(8), "missing")
            for proof, dispositions in ((peer_missing, ("exact", "exact")),
                                        (refused_pair_missing, ("refused", "exact")),
                                        (all_unavailable, ("exact", "exact"))):
                path.unlink()
                source.write_text(json.dumps(proof))
                rerun = self.rerun(result, path, backend)
                self.assert_nofile_emission(rerun, path, original, dispositions)

    def test_custody_size_and_duplicate_keys_are_mandatory_at_emitter_seam(self):
        for fault in ("symlink", "hardlink", "mode", "duplicate", "oversize"):
            with self.subTest(fault=fault):
                result, path = self.emit()
                self.assertEqual(result.returncode, 0, result.stderr)
                source = path.parent.parent / "nofile-v1.json"
                path.unlink()
                path.parent.rmdir()
                if fault == "mode":
                    source.chmod(0o644)
                elif fault == "symlink":
                    original = source.with_name("held-nofile-original")
                    source.rename(original)
                    source.symlink_to(original)
                elif fault == "hardlink":
                    os.link(source, source.with_name("linked-nofile-original"))
                elif fault == "duplicate":
                    source.write_text(source.read_text()[:-1] + ',"schema_version":1}')
                else:
                    source.write_bytes(b"x" * (524288 + 1))
                rerun = self.rerun(result, path, "podman")
                self.assertNotEqual(rerun.returncode, 0)
                self.assertFalse(path.parent.exists())
                self.assertEqual(rerun.stdout, "")
                self.assertEqual(rerun.stderr, "native evidence rejected\n")

    def test_exact_typed_reader_return_and_independent_context_backend_precede_publication(self):
        module = emitter_module()
        self.assertEqual(len(inspect.signature(module.emit).parameters), 19)
        for backend in ("podman", "docker"):
            result, path = self.emit("upstream-rootless", outer_backend=backend)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.unlink()
            path.parent.rmdir()
            arguments = [Path(value) for value in result.args[2:15]] + result.args[15:]
            expected_context = json.loads((path.parent.parent / "nofile-v1.json").read_text())["context"]
            invalid_results = [None, [], {}, {**EXACT_RESULT, "extra": SECRET},
                {**EXACT_RESULT, "contract": "wrong"}, {**EXACT_RESULT, "contract": 1},
                {**EXACT_RESULT, "capability_admission": ()}, {**EXACT_RESULT, "capability_admission": ["Ulimits"]},
                {**EXACT_RESULT, "catalogue_admission": True}, {**EXACT_RESULT, "catalogue_admission": 0},
                {key: value for key, value in EXACT_RESULT.items() if key != "unlimited_outcomes"},
                {**EXACT_RESULT, "schema_version": 1}, {**EXACT_RESULT, "schema_version": True},
                {**EXACT_RESULT, "unlimited_outcomes": {**EXACT_UNLIMITED, "private": SECRET}},
                {**EXACT_RESULT, "unlimited_outcomes": {**EXACT_UNLIMITED, "both_unlimited": SECRET}},
                {**EXACT_RESULT, "unlimited_outcomes": {**EXACT_UNLIMITED, "both_unlimited": True}},
                {**EXACT_RESULT, "unlimited_outcomes": dict(zip(EXACT_UNLIMITED, reversed(EXACT_UNLIMITED.values())))},
            ]
            for invalid in invalid_results:
                with (self.subTest(backend=backend, result=invalid),
                      patch.dict(os.environ, self.environment(path.stem, backend), clear=True),
                      patch.object(module, "read_nofile_proof", return_value=invalid) as reader,
                      self.assertRaises(ValueError)):
                    module.emit(*arguments)
                self.assertFalse(path.parent.exists())
                reader.assert_called_once_with(path.parent.parent / "nofile-v1.json", path.parent.parent,
                                               expected_context, outer_backend=backend, include_unlimited_outcomes=True)
            with (patch.dict(os.environ, self.environment(path.stem, backend), clear=True),
                  patch.object(module, "read_nofile_proof", wraps=module.read_nofile_proof) as reader):
                module.emit(*arguments)
            self.assertTrue(path.exists())
            reader.assert_called_once_with(path.parent.parent / "nofile-v1.json", path.parent.parent,
                                           expected_context, outer_backend=backend, include_unlimited_outcomes=True)


if __name__ == "__main__":
    unittest.main()
