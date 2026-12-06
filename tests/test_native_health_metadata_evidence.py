"""Emitter admission requires the entire independent health protocol."""

import copy
import json
import unittest

import test_native_evidence as legacy
import test_native_external_network_evidence as canonical
from test_native_command_clear_projection import ports, record as command_clear_record
from test_native_health_metadata_proof import proof
from native_command_clear_projection import validate_command_clear_projection


class HealthMetadataEvidenceTests(unittest.TestCase):
    run_emit = legacy.NativeEvidenceTests.run_emit

    def version(self, lane):
        return {"Version": "20.10.5+dfsg1" if lane.startswith("debian") else "29.8.1",
                "ApiVersion": "1.41" if lane.startswith("debian") else "1.56",
                "MinAPIVersion": "1.12" if lane.startswith("debian") else "1.44"}

    def emit(self, lane="upstream-rootful", health=None):
        mode = lane.rsplit("-", 1)[1]
        image = (f"ghcr.io/strukturpiloten/docker-debian-11-{mode}:v1.0.0" if lane.startswith("debian") else
                 f"ghcr.io/strukturpiloten/docker-29-{mode}:v29.8.1") + "@sha256:" + "b" * 64
        return self.run_emit(self.version(lane), lane=lane, mode=lane.rsplit("-", 1)[1],
                             image=image,
                             package="20.10.5+dfsg1-1+deb11u2" if lane.startswith("debian") else "",
                             health_metadata=health)

    def test_complete_groups_and_only_closed_projection_for_all_lanes(self):
        schema = json.loads((legacy.ROOT / "docs/native-evidence.schema.json").read_text())
        fields = schema["$defs"]["current_native_lane_manifest"]["properties"]
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            with self.subTest(lane=lane):
                result, destination = canonical.ExternalNetworkEvidenceTests.emit(self, lane)
                self.assertEqual(result.returncode, 0, result.stderr)
                record = json.loads(destination.read_text())
                self.assertEqual(record["candidate_sha"], legacy.SHA)
                self.assertEqual(record["health_metadata_contract"], "health-metadata-v2")
                self.assertEqual(record["health_metadata_probes"], ["ContainerCreateLabels", "ShellHealthcheck",
                                                                   "HealthStartPeriodPositive", "HealthStartPeriodZero",
                                                                   "DisabledHealthcheck"])
                for capability, shapes in (("ContainerLabels", ["ContainerCreateLabels"]),
                                            ("HealthShell", ["ShellHealthcheck"]),
                                            ("HealthStartPeriod", ["HealthStartPeriodZero", "HealthStartPeriodPositive"]),
                                            ("HealthDisabled", ["DisabledHealthcheck"])):
                    self.assertEqual(record["admitted_shapes"][capability], shapes)
                    self.assertEqual(record["capability_outcome"][capability], "available")
                self.assertEqual(record["health_disabled_projection_contract"], "health-disabled-native-source-v1")
                self.assertEqual(record["health_disabled_outcomes"], {
                    "source_admission": "raw_source_only", "catalogue_admission": "unadmitted",
                    "capability": "HealthDisabled", "shapes": ["DisabledHealthcheck"],
                    "outcome": "explicit_none_without_health_state_or_sentinel",
                })
                self.assertEqual("HealthStartInterval" in record["admitted_shapes"], lane.startswith("upstream-"))
                legacy.assert_canonical_raw_maps(self, record)
                totals = len(record["capability_outcome"]), sum(map(len, record["admitted_shapes"].values()))
                self.assertEqual(totals, (47, 73) if lane.startswith("debian11-") else (49, 77))
                for key in ("source_probes", "network_probes", "volume_probes", "volume_label_probes",
                            "network_attachment_probes", "bind_relabel_probes", "hostname_outcomes",
                            "shm_size_outcomes", "supplementary_groups_outcomes", "kernel_settings_outcomes",
                            "finite_identity_security_source"):
                    self.assertEqual(fields[key], {"const": record[key]}, key)
                for private in ("StartedAt", "started_at", "regression_observed_at", "dl-health-",
                                "inherited_failure", "disabled_gap_ns", "disabled_test", '"NONE"',
                                "initial_attempts", "Ab12Cd34"):
                    self.assertNotIn(private, destination.read_text())

    def test_current_schema_uses_canonical_complete_maps_and_leaves_the_reviewed_root_separate(self):
        schema = json.loads((legacy.ROOT / "docs/native-evidence.schema.json").read_text())
        defs = schema["$defs"]
        current = defs["current_native_lane_manifest"]
        groups = {**legacy.EXPECTED_FUTURE_RAW_SHAPES, **legacy.expected_lifecycle_shapes("upstream-rootful"),
                  "ContainerUser": ["ContainerUser"], "ContainerWorkdir": ["ContainerWorkdir"]}
        self.assertEqual(current["properties"]["admitted_shapes"]["properties"],
                         {name: {"const": shapes} for name, shapes in groups.items()})
        self.assertEqual(set(defs["current_native_lane_group_names"]["propertyNames"]["enum"]), set(groups))
        self.assertEqual(set(defs["current_native_lane_group_names"]["required"]),
                         set(groups) - {"PortHostIpv6", "HealthStartInterval"})
        self.assertEqual(current["properties"]["health_metadata_contract"], {"const": "health-metadata-v2"})
        self.assertEqual(current["properties"]["health_disabled_outcomes"]["const"]["shapes"], ["DisabledHealthcheck"])
        self.assertNotIn("health_disabled_outcomes", schema["properties"])

    def test_partial_foreign_or_late_only_health_proof_refuses_entire_manifest(self):
        original = proof()
        invalid = [{}, {**original, "private-canary": "PRIVATE_HEALTH_CANARY"}]
        foreign = copy.deepcopy(original)
        foreign["candidate_sha"] = "c" * 40
        invalid.append(foreign)
        partial = copy.deepcopy(original)
        partial["shapes"].pop()
        invalid.append(partial)
        late = copy.deepcopy(original)
        late["cases"][0]["containers"][0]["regression_observed_at"] = "2026-10-07T00:00:21.000000000Z"
        invalid.append(late)
        for key, wrong in (("disabled_test", ["NONE", "PRIVATE_HEALTH_CANARY"]),
                           ("initial_state", "healthy"), ("health_sentinel", "present"),
                           ("cleanup", "retained"), ("disabled_gap_ns", 1_999_999_999)):
            bad_control = copy.deepcopy(original)
            bad_control["cases"][3]["containers"][1][key] = wrong
            invalid.append(bad_control)
        old = copy.deepcopy(original)
        old.update(schema_version=1, contract="health-metadata-v1", shapes=original["shapes"][:-1])
        for row in old["cases"][3]["containers"]:
            del row["disabled_test"]
        invalid.append(old)
        for value in invalid:
            with self.subTest():
                result, destination = self.emit(health=value)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(destination.exists())
                self.assertNotIn("PRIVATE_HEALTH_CANARY", result.stderr + result.stdout)
                self.assertIn("native evidence rejected", result.stderr)

    def test_raw_validation_requires_explicit_version_and_closed_health_family(self):
        lane = "upstream-rootful"
        old = command_clear_record(lane)
        old["health_metadata_contract"] = "health-metadata-v1"

        def validate(value, health=None, *, command="command-clear-native-source-v1"):
            return validate_command_clear_projection(
                value, expected_lane=lane, identity_version=2, port_outcomes=ports(lane),
                expected_projection_contract=command, expected_health_disabled_contract=health)

        contract = "health-disabled-native-source-v1"
        self.assertEqual(validate(old), "raw_source_only")
        with self.assertRaises(ValueError):
            validate(old, contract)
        value = copy.deepcopy(old)
        value.update(health_metadata_contract="health-metadata-v2", health_disabled_projection_contract=contract,
                     health_metadata_probes=["ContainerCreateLabels", "ShellHealthcheck",
                                             "HealthStartPeriodPositive", "HealthStartPeriodZero",
                                             "DisabledHealthcheck"],
                     health_disabled_outcomes={"source_admission": "raw_source_only",
                                               "catalogue_admission": "unadmitted",
                                               "capability": "HealthDisabled", "shapes": ["DisabledHealthcheck"],
                                               "outcome": "explicit_none_without_health_state_or_sentinel"})
        value["admitted_shapes"]["HealthDisabled"] = ["DisabledHealthcheck"]
        value["capability_outcome"]["HealthDisabled"] = "available"
        self.assertEqual(validate(value, contract), "raw_source_only")
        for requested in (None, True, "health-disabled-native-source-v2"):
            with self.subTest(requested=requested), self.assertRaises(ValueError):
                validate(value, requested)
        for key in ("health_disabled_projection_contract", "health_disabled_outcomes", "health_metadata_probes"):
            missing = copy.deepcopy(value)
            del missing[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(missing, contract)
        wrong = copy.deepcopy(value)
        wrong["health_disabled_outcomes"]["catalogue_admission"] = "admitted"
        with self.assertRaises(ValueError):
            validate(wrong, contract)
        value["admitted_shapes"]["HealthDisabled"] += ["HealthStartIntervalPositive"]
        with self.assertRaises(ValueError):
            validate(value, contract)

    def test_omitted_mandatory_file_refuses_whole_manifest(self):
        result, destination = self.run_emit(self.version("upstream-rootful"), health_metadata_missing=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(destination.exists())

    def test_other_api_profile_cannot_borrow_health_qualification(self):
        version = self.version("upstream-rootful")
        version["ApiVersion"] = "1.52"
        result, destination = self.run_emit(version)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(destination.exists())
