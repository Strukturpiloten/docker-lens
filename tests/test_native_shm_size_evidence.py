"""Project complete finite source proofs while preserving the catalogue boundary."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import test_native_evidence as legacy
import test_native_external_network_evidence as canonical

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = ("shm_size", "supplementary_groups", "kernel_settings")
KERNEL_PRIVATE_FILENAME = "kernel-settings-v4.json"
LANES = ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless")
SECRET = "PRIVATE_NEW_FAMILY_CANARY"
PROJECTION_KEY = "shm_size_supplementary_groups_projection_contract"
PROJECTION_CONTRACT = "shm-size-supplementary-groups-native-source-v2"
PUBLIC_OUTCOMES = {
    "shm_size": ("ShmSize", "explicit_1MiB_2MiB_and_1MiB_plus_byte_private_ipc",
                 "tmpfs_effect_and_ipc_isolation_verified"),
    "supplementary_groups": ("SupplementaryGroups", "numeric_named_mixed_nonroot_dac_and_unknown_start_refusal",
                             "kernel_groups_and_dac_verified"),
}


class SourceFamilyEvidenceTests(unittest.TestCase):
    run_emit = legacy.NativeEvidenceTests.run_emit
    emit = canonical.ExternalNetworkEvidenceTests.emit

    def rerun(self, result, destination, backend):
        environment = {**os.environ, "NATIVE_FIXTURE_IMAGE": legacy.HEALTH_FIXTURE_IMAGE,
                       "NATIVE_OUTER_CONTAINER_ID": "f" * 64,
                       "NATIVE_BIND_RELABEL_DAEMON_UID": "1000" if destination.stem.endswith("-rootless") else "0"}
        environment.pop("NATIVE_OUTER_ENGINE", None)
        if backend is not None:
            environment["NATIVE_OUTER_ENGINE"] = backend
        return subprocess.run(result.args, env=environment, capture_output=True, text=True, timeout=5, check=False)

    def test_all_four_lanes_and_both_backends_project_only_complete_finite_groups(self):
        for lane in LANES:
            for backend in ("podman", "docker"):
                with self.subTest(lane=lane, backend=backend):
                    result, path = self.emit(lane, outer_backend=backend)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(result.args) - 2, 19)
                    record = json.loads(path.read_text())
                    legacy.assert_canonical_raw_maps(self, record)
                    self.assertEqual(record[PROJECTION_KEY], PROJECTION_CONTRACT)
                    for family, (shape, scope, outcome) in PUBLIC_OUTCOMES.items():
                        self.assertEqual(record[family + "_contract"], family.replace("_", "-") + "-v2")
                        self.assertEqual(record[family + "_outcomes"], {
                            "source_admission": "raw_source_only", "catalogue_admission": "unadmitted",
                            "scope": scope, "outcome": outcome,
                        })
                        self.assertEqual(record["capability_outcome"][shape], "available")
                        self.assertEqual(record["admitted_shapes"][shape], [shape])
                    self.assertEqual(record["kernel_settings_contract"], "kernel-settings-v4")
                    self.assertEqual(record["kernel_settings_outcomes"], {
                        "admission": "unadmitted", "scope": "diagonal_and_independently_authored_fields",
                        "outcome": "pid1_and_bound_child_kernel_effects_verified",
                    })
                    self.assertEqual(record["pids_contract"], "pids-v2")
                    self.assertEqual(record["pids_outcomes"]["qualification"], "requires_complete_lane_exit_and_fresh_aggregate")
                    self.assertEqual(record["finite_identity_security_source"]["kernel_settings"], {
                        "omitted": "observed_unconfigured_baseline",
                        "authored_cells": [
                            {"no_new_privileges": False, "net.ipv4.ip_forward": "0"},
                            {"no_new_privileges": True, "net.ipv4.ip_forward": "1"},
                            {"no_new_privileges": False, "net.ipv4.ip_forward": None},
                            {"no_new_privileges": True, "net.ipv4.ip_forward": None},
                            {"no_new_privileges": None, "net.ipv4.ip_forward": "0"},
                            {"no_new_privileges": None, "net.ipv4.ip_forward": "1"},
                        ],
                        "outcome": "pid1_and_bound_exec_child_nnp_and_owned_namespace_forwarding",
                    })
                    for capability in ("PidsLimit", "UlimitNofile"):
                        self.assertNotIn(capability, record["capability_outcome"])
                        self.assertNotIn(capability, record["admitted_shapes"])
                    for protected in ("daemon_uid", "ordinary_calls", "ordinary_bytes", "dl-shm-", "dl-sg-", "dl-ks-",
                                      "ipc_namespace", "writer_pid", "authored_groups", "kernel_groups\"",
                                      "configured_size_bytes", "23456", "34567", "continuity", "acquisition_limits",
                                      "joined_ids_sha256", "started_at"):
                        self.assertNotIn(protected, path.read_text())

    def test_schema_requires_projection_version_and_both_singletons(self):
        root = json.loads((ROOT / "docs/native-evidence.schema.json").read_text())
        schema = root["$defs"]["current_native_lane_manifest"]
        keys = root["$defs"]["current_native_lane_group_names"]
        self.assertIn(PROJECTION_KEY, schema["required"])
        self.assertEqual(schema["properties"][PROJECTION_KEY], {"const": PROJECTION_CONTRACT})
        self.assertNotIn(PROJECTION_KEY, root["properties"])
        self.assertIn("kernel_settings_contract", schema["required"])
        self.assertEqual(schema["properties"]["kernel_settings_contract"], {"const": "kernel-settings-v4"})
        self.assertNotIn("kernel_settings_contract", root["properties"])
        for field in ("continuity", "acquisition_limits", "retirement"):
            self.assertNotIn(field, schema["properties"])
        for family, (shape, scope, outcome) in PUBLIC_OUTCOMES.items():
            self.assertIn(shape, keys["required"])
            self.assertEqual(schema["properties"]["admitted_shapes"]["properties"][shape], {"const": [shape]})
            self.assertEqual(schema["properties"][family + "_outcomes"], {"const": {
                "source_admission": "raw_source_only", "catalogue_admission": "unadmitted",
                "scope": scope, "outcome": outcome,
            }})

    def test_invalid_private_reader_results_fail_before_writing_raw_maps(self):
        result, destination = self.emit()
        self.assertEqual(result.returncode, 0, result.stderr)
        destination.unlink()
        environment = {**os.environ, "NATIVE_FIXTURE_IMAGE": legacy.HEALTH_FIXTURE_IMAGE,
                       "NATIVE_OUTER_CONTAINER_ID": "f" * 64, "NATIVE_BIND_RELABEL_DAEMON_UID": "0",
                       "NATIVE_OUTER_ENGINE": "podman"}
        state = legacy.emitter_main().__globals__["emit"].__globals__
        for family, contract in (("shm_size", "shm-size-v2"), ("supplementary_groups", "supplementary-groups-v2"),
                                 ("kernel_settings", "kernel-settings-v4")):
            closed = {"contract": contract, "capability_admission": [], "catalogue_admission": False}
            rejected_values = (None, {**closed, "contract": "foreign"}, {**closed, "catalogue_admission": 0},
                               {**closed, "capability_admission": [SECRET]}, {**closed, "extra": SECRET})
            if family == "kernel_settings":
                rejected_values += tuple({**closed, "contract": f"kernel-settings-v{version}"}
                                         for version in (2, 3))
            for value in rejected_values:
                with self.subTest(family=family, value=value), patch.dict(
                        state, {"read_" + family + "_proof": lambda *_args, **_kwargs: value}):
                    refusal = legacy.run_emitter_main(result.args, environment)
                    self.assertEqual((refusal.returncode, refusal.stdout, refusal.stderr),
                                     (1, "", "native evidence rejected\n"))
                    self.assertFalse(destination.exists())

    def test_each_fixed_proof_is_mandatory_before_any_manifest(self):
        for family in (*FAMILIES, "pids"):
            for backend in ("podman", "docker"):
                result, path = self.emit(outer_backend=backend, **{family + "_missing": True})
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(path.exists())
                self.assertEqual(result.stderr.strip(), "native evidence rejected")

    def test_stale_or_partial_family_refuses_the_whole_manifest(self):
        for family in FAMILIES:
            result, destination = self.emit()
            self.assertEqual(result.returncode, 0, result.stderr)
            filename = (KERNEL_PRIVATE_FILENAME if family == "kernel_settings"
                        else family.replace("_", "-") + "-v2.json")
            path = destination.parent.parent / filename
            original = json.loads(path.read_text())
            destination.unlink()
            for mutation in ("scope", "partial", "calls", "byte_floor", "cleanup", "private",
                             "contract", "schema_version"):
                proof = deepcopy(original)
                if mutation == "scope":
                    proof["context"]["outer"]["id"] = "e" * 64
                elif mutation == "partial":
                    proof["cases"].pop()
                elif mutation == "calls":
                    proof["accounting"]["ordinary_calls"] += 2
                elif mutation == "byte_floor":
                    proof["accounting"]["ordinary_bytes"] = 524288
                elif mutation == "cleanup":
                    proof["cleanup"]["uncertain"] = True
                elif mutation == "private":
                    proof[SECRET] = SECRET
                elif mutation == "contract":
                    version = 3 if family == "kernel_settings" else 1
                    proof["contract"] = family.replace("_", "-") + f"-v{version}"
                else:
                    proof["schema_version"] = 3 if family == "kernel_settings" else 1
                path.write_text(json.dumps(proof, separators=(",", ":")))
                rejected = self.rerun(result, destination, "podman")
                self.assertNotEqual(rejected.returncode, 0)
                self.assertFalse(destination.exists())
                self.assertEqual(rejected.stderr.strip(), "native evidence rejected")
                self.assertNotIn(SECRET, rejected.stdout + rejected.stderr)

    def test_off_diagonal_kernel_evidence_cannot_author_either_public_group(self):
        for case_index, forwarding in ((1, 1), (2, 0)):
            with self.subTest(case=case_index):
                result, destination = self.emit()
                self.assertEqual(result.returncode, 0, result.stderr)
                path = destination.parent.parent / KERNEL_PRIVATE_FILENAME
                proof = json.loads(path.read_text())
                case = proof["cases"][case_index]
                case["authored_forwarding"] = forwarding
                for container in case["containers"]:
                    container["effect"]["forwarding"] = forwarding
                path.write_text(json.dumps(proof, separators=(",", ":")))
                destination.unlink()
                rejected = self.rerun(result, destination, "podman")
                self.assertEqual((rejected.returncode, rejected.stdout, rejected.stderr),
                                 (1, "", "native evidence rejected\n"))
                self.assertFalse(destination.exists())

    def test_emitter_rereads_only_the_fixed_v4_receipt_and_reports_v4_provenance(self):
        result, destination = self.emit()
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
        current = destination.parent.parent / KERNEL_PRIVATE_FILENAME
        proof = json.loads(current.read_text())
        public = destination.read_text()
        record = json.loads(public)
        self.assertEqual(record["kernel_settings_contract"], "kernel-settings-v4")
        for row in proof["continuity"]["rows"]:
            self.assertNotIn(row[2], public)
        destination.unlink()

        for version in (2, 3):
            with self.subTest(old_filename=version):
                old = current.with_name(f"kernel-settings-v{version}.json")
                current.rename(old)
                refused = self.rerun(result, destination, "podman")
                self.assertEqual((refused.returncode, refused.stdout, refused.stderr),
                                 (1, "", "native evidence rejected\n"))
                self.assertFalse(destination.exists())
                old.rename(current)

        for index in (0, 5):
            with self.subTest(continuity_row=index):
                mutated = deepcopy(proof)
                mutated["continuity"]["rows"][index][3] += 1
                current.write_text(json.dumps(mutated, separators=(",", ":")))
                refused = self.rerun(result, destination, "podman")
                self.assertEqual((refused.returncode, refused.stdout, refused.stderr),
                                 (1, "", "native evidence rejected\n"))
                self.assertFalse(destination.exists())

    def test_emitter_backend_is_independent_required_and_not_a_podman_fallback(self):
        result, path = self.emit()
        self.assertEqual(result.returncode, 0, result.stderr)
        path.unlink()
        for backend in (None, "", "Docker", "unknown", "docker"):
            # Docker is canonical but these private counters are Podman-authored.
            rejected = self.rerun(result, path, backend)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse(path.exists())
            self.assertEqual(rejected.stderr.strip(), "native evidence rejected")

    def test_every_new_reader_runs_immediately_and_before_apparmor_nonacceptance(self):
        source = (ROOT / "scripts/native-conformance.sh").read_text()
        self.assertIn('export NATIVE_KERNEL_SETTINGS_PROOF_PATH="$run_dir/kernel-settings-v4.json"', source)
        self.assertEqual(source.count('python3 "$script_dir/native_kernel_settings_proof.py"'), 1)
        for family, test in (("shm_size", "live_shm_size_effects_match_engine"),
                             ("supplementary_groups", "live_supplementary_groups_match_engine"),
                             ("kernel_settings", "live_kernel_settings_match_engine")):
            child = source.index('"$(dirname "$0")/run-exact-native-test.sh" native_' + family + " " + test)
            reader = source.index('python3 "$script_dir/native_' + family + '_proof.py"', child)
            between = source[child:reader]
            self.assertNotIn("run-exact-native-test.sh", between.split("\n", 1)[1])
            self.assertNotIn("DOCKERLENS_NATIVE_EVIDENCE_DIR", between)
            self.assertIn("\n)\n", between)
            self.assertLess(reader, source.index('if [[ -n ${apparmor_profile:-} ]]; then', reader))


if __name__ == "__main__":
    unittest.main()
