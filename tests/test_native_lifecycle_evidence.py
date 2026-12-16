"""Whole-manifest lifecycle source projection and refusal controls."""

import copy
import json
import re
import unittest
from pathlib import Path

import test_native_evidence as legacy
import test_native_external_network_evidence as external
from test_native_lifecycle_proof import reader


class LifecycleEvidenceTests(unittest.TestCase):
    run_emit = external.ExternalNetworkEvidenceTests.run_emit
    emit = external.ExternalNetworkEvidenceTests.emit
    rerun = external.ExternalNetworkEvidenceTests.rerun

    def test_four_lanes_publish_exact_closed_source_groups(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            with self.subTest(lane=lane):
                result, path = self.emit(lane)
                self.assertEqual(result.returncode, 0, result.stderr)
                raw = path.read_text()
                record = json.loads(raw)
                debian = lane.startswith("debian11-")
                self.assertEqual(record["lifecycle_contract"], "lifecycle-v1")
                self.assertEqual(record["lifecycle_source_projection_contract"], "lifecycle-native-source-v1")
                self.assertEqual(record["lifecycle_outcomes"], {
                    "admission": "raw_source_only", "catalogue_admission": "unadmitted",
                    "probes": ["stop_timeout_effective", "health_start_interval_" + (
                        "not_effective_on_selected_api" if debian else "effective")],
                })
                legacy.assert_canonical_raw_maps(self, record)
                for private in ("lifecycle-term", "lifecycle-health-failure", "StartedAt", "FinishedAt",
                                "outer_before", "image_before", "cleanup", "owner",
                                "a" * 64, "f" * 64):
                    self.assertNotIn(private, raw)
                self.assertNotIn('"stop_timeout":', raw)

    def test_raw_schema_only_describes_complete_lifecycle_groups(self):
        root = Path(__file__).resolve().parents[1]
        schema = json.loads((root / "docs/native-evidence.schema.json").read_text())
        version = (root / "src/version.rs").read_text()
        catalogue = (root / "src/reviewed_catalog.rs").read_text()
        family = schema["$defs"]["lifecycle_source_projection"]
        self.assertNotIn("lifecycle_source_projection_contract", schema["properties"])
        self.assertFalse(schema["$defs"]["current_native_lane_manifest"]["unevaluatedProperties"])
        self.assertEqual(set(family["required"]), set(family["properties"]))
        expected = legacy.expected_lifecycle_shapes("upstream-rootful")
        for group, shapes in expected.items():
            with self.subTest(group=group):
                match = re.search(
                    rf"Capability::{group}\s*=>\s*(?:\{{\s*)?Some\(&\[(.*?)\]\)", version, re.DOTALL)
                self.assertIsNotNone(match)
                self.assertEqual(re.findall(r"Self::(\w+)", match.group(1)), shapes)
                self.assertEqual(family["properties"]["admitted_shapes"]["properties"][group], {"const": shapes})
                self.assertEqual(family["properties"]["capability_outcome"]["properties"][group],
                                 {"const": "available"})
                active = catalogue.split("fn expected_admission", 1)[0]
                self.assertNotIn(f"Capability::{group},", active)
        for key in ("admitted_shapes", "capability_outcome"):
            self.assertEqual(family["then"]["properties"][key], {"not": {"required": ["HealthStartInterval"]}})
            self.assertEqual(family["else"]["properties"][key], {"required": ["HealthStartInterval"]})

    def test_debian_effective_marker_refuses_instead_of_granting_or_silently_discarding_it(self):
        result, path = self.emit("debian11-rootful")
        self.assertEqual(result.returncode, 0, result.stderr)
        proof = path.parent.parent / "lifecycle-v1.json"
        # This is a valid effective fixture from the private reader's point of
        # view when supplied the same Debian lane. The raw projection requires
        # the independently prescribed negative alongside both other readers.
        value = json.loads(proof.read_text())
        effective = legacy.lifecycle_fixture("debian11-rootful", negative=False, control_age=8)
        value["health_start_interval"] = effective["health_start_interval"]
        for record in value["health_start_interval"]["containers"]:
            record["image"] = value["context"]["fixture_image"]
        self.assertEqual(reader.validate_lifecycle_proof(value, value["context"]),
                         ("stop_timeout_effective", "health_start_interval_effective"))
        proof.write_text(json.dumps(value))
        path.unlink()
        self.rerun(result, path)

    def test_missing_proof_refuses_every_lane(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            with self.subTest(lane=lane):
                result, path = self.emit(lane, lifecycle_missing=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(path.exists())
                self.assertEqual(result.stderr.strip(), "native evidence rejected")

    def test_partial_stale_wrong_context_and_private_fields_refuse_manifest(self):
        result, path = self.emit()
        self.assertEqual(result.returncode, 0, result.stderr)
        proof_path = path.parent.parent / "lifecycle-v1.json"
        original = json.loads(proof_path.read_text())
        path.unlink()
        for mutation in ("partial", "candidate", "run", "lane", "api", "outer", "private"):
            with self.subTest(mutation=mutation):
                proof = copy.deepcopy(original)
                if mutation == "partial":
                    proof["stop_timeout"].pop()
                elif mutation == "private":
                    proof["private"] = "PRIVATE_LIFECYCLE_CANARY"
                elif mutation == "outer":
                    proof["context"]["outer"]["id"] = "e" * 64
                else:
                    key = {"candidate": "candidate_sha", "run": "run_id", "lane": "lane",
                           "api": "acquisition_api"}[mutation]
                    proof["context"][key] = {"candidate": "b" * 40, "run": "Stale001",
                                             "lane": "upstream-rootless", "api": "1.55"}[mutation]
                proof_path.write_text(json.dumps(proof))
                self.rerun(result, path)


if __name__ == "__main__":
    unittest.main()
