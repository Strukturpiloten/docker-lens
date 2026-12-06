"""Mandatory hostname selection, private diagnostics and inert registration."""

import json
import os
import re
import shlex
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import test_native_external_network_evidence as external

ROOT = Path(__file__).resolve().parents[1]
TARGET = "native_hostname"
TEST = "live_hostname_matches_engine"
SELECTED = f"native_health_metadata_tests::lifecycle::hostname::{TEST}"
SUCCESS = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
FAILED = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 100 filtered out;"
SECRET = "PRIVATE_HOSTNAME_CANARY"
HANDOFF = "DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required"


def native_calls(source):
    return re.findall(r'^[ \t]*"\$\(dirname "\$0"\)/run-exact-native-test.sh" (\w+) (\w+)$', source, re.M)


ORIGINAL_CALLS = [('native_capture', 'live_engine_capture_decodes'),
 ('acquisition', 'live_read_only_acquisition_matches_oracle'),
 ('native_selection', 'live_native_selection_and_source_observations'),
 ('native_selection', 'live_network_membership_matches_engine'),
 ('native_target', 'live_target_render_matches_engine'),
 ('native_network', 'live_network_render_matches_engine'),
 ('native_network', 'live_internal_network_blocks_external_egress'),
 ('native_volume', 'live_existing_volume_prerequisite_matches_engine'),
 ('native_volume_label', 'live_created_volume_labels_match_engine'),
 ('native_identity', 'live_container_process_identity_matches_engine'),
 ('native_port', 'live_port_publications_match_engine'),
 ('native_health_metadata', 'live_health_metadata_matches_engine'),
 ('native_network_attachment', 'live_network_attachments_match_engine'),
 ('native_bind_relabel', 'live_bind_relabel_configuration_matches_engine'),
 ('native_external_network', 'live_external_network_internal_matches_engine'),
 ('native_stop_signal', 'live_stop_signal_matches_engine'),
 ('native_lifecycle', 'live_lifecycle_matches_engine'),
 ('native_runtime_filesystem', 'live_runtime_filesystem_matches_engine'),
 ('native_tmpfs_effect', 'live_tmpfs_effects_match_engine'),
 ('native_health_start_interval_boundary', 'live_health_start_interval_boundary_matches_engine'),
 ('native_lifecycle_default_effect', 'live_lifecycle_default_effects_match_engine'),
 ('native_hostname', 'live_hostname_matches_engine'),
 ('native_command_clear', 'live_command_clear_matches_engine'),
 ('native_shm_size', 'live_shm_size_effects_match_engine'),
 ('native_supplementary_groups', 'live_supplementary_groups_match_engine'),
 ('native_kernel_settings', 'live_kernel_settings_match_engine')]


def assert_current_cohort(test, source):
    """Preserve the original ordered 26; require PIDs27 then the controlled nofile28 tail."""
    calls = native_calls(source)
    test.assertEqual(calls[:26], ORIGINAL_CALLS)
    test.assertEqual(calls[26:], [("native_pids", "live_pids_limits_and_effects_match_engine"),
                                 ("native_nofile", "live_nofile_limits_and_effects_match_engine"),
                                 ("native_device_mapping", "live_device_mapping_matches_engine"),
                                 ("native_memory", "live_memory_limits_and_effects_match_engine"), ("native_capabilities", "live_named_capabilities_match_engine"), ("native_logging", "live_logging_matches_engine")])
    test.assertEqual(source.count("export NATIVE_LIFECYCLE_CLEANUP_OWNER="), 11)
    return calls


class HostnameWiringTests(unittest.TestCase):
    def wrapper(self, output=SUCCESS, status=0, listing=None, list_status=0):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cargo = root / "cargo"
            trace = root / "trace"
            cargo.write_text('''#!/usr/bin/env python3
import json, os, sys
with open(os.environ["TRACE"], "a") as output:
    output.write(json.dumps({"args":sys.argv[1:],
        "deadline":os.environ.get("NATIVE_HOSTNAME_DEADLINE_EPOCH"),
        "owner":os.environ.get("NATIVE_LIFECYCLE_CLEANUP_OWNER"),
        "shared_deadline":os.environ.get("NATIVE_HEALTH_METADATA_DEADLINE_EPOCH")}) + "\\n")
if "--list" in sys.argv:
    print(os.environ["LISTING"])
    sys.exit(int(os.environ["LIST_STATUS"]))
else:
    print(os.environ["OUTPUT"])
    sys.exit(int(os.environ["STATUS"]))
''')
            cargo.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", TRACE=str(trace),
                       LISTING=f"{SELECTED}: test" if listing is None else listing,
                       OUTPUT=output, STATUS=str(status), LIST_STATUS=str(list_status),
                       NATIVE_HOSTNAME_DEADLINE_EPOCH="1", NATIVE_LIFECYCLE_CLEANUP_OWNER="native_conformance_outer_v1")
            began = int(time.time())
            result = subprocess.run([str(ROOT / "scripts/run-exact-native-test.sh"), TARGET, TEST],
                                    env=env, capture_output=True, text=True, timeout=10, check=False)
            ended = int(time.time())
            calls = [json.loads(line) for line in trace.read_text().splitlines()]
            return result, calls, began, ended

    def test_twenty_second_registration_preserves_existing_protocol_and_private_reader(self):
        harness = (ROOT / "scripts/native-conformance.sh").read_text()
        calls = assert_current_cohort(self, harness)
        self.assertEqual(len(calls), 32)
        self.assertEqual(calls[21], (TARGET, TEST))
        self.assertEqual(calls.count((TARGET, TEST)), 1)
        owner_marker = '(\n  export NATIVE_LIFECYCLE_CLEANUP_OWNER=native_conformance_outer_v1\n'
        original_owner = harness.index(owner_marker)
        original_end = harness.index('\n)\n', original_owner)
        self.assertEqual(native_calls(harness[original_owner:original_end]), calls[16:21])
        self.assertEqual(len(native_calls(harness[original_owner:original_end])), 5)
        owner = harness.index(owner_marker, original_end)
        end = harness.index('\n)\n', owner)
        self.assertEqual(native_calls(harness[owner:end]), [(TARGET, TEST)])
        self.assertEqual(harness.count(owner_marker), 11)
        reader = harness.index('python3 "$script_dir/native_hostname_proof.py"')
        emitter = harness.index('python3 "$script_dir/native-evidence.py"')
        self.assertLess(end, reader)
        self.assertLess(reader, harness.index('if [[ -n ${DOCKERLENS_NATIVE_EVIDENCE_DIR:-} ]]', end))
        self.assertLess(reader, emitter)
        self.assertLess(reader, harness.index('if [[ -n ${apparmor_profile:-} ]]; then', end))
        self.assertIn('export NATIVE_HOSTNAME_PROOF_PATH="$run_dir/hostname-v2.json"', harness)
        self.assertIn('export NATIVE_HOSTNAME_CANDIDATE_SHA=$NATIVE_IDENTITY_CANDIDATE_SHA', harness)
        invocation = harness[reader:harness.index('\n\n', reader)]
        self.assertEqual(len(shlex.split(invocation.replace('\\\n', ' '))) - 2, 12)
        for independent in ('"$run_dir"', '"$NATIVE_HOSTNAME_CANDIDATE_SHA"', '"$run_id"', '"$lane"',
                            '"$server_version"', '"$api_version"', '"$expected_mode"', '"$installed_docker_package"',
                            '"$NATIVE_FIXTURE_IMAGE"', '"$image"', '"$NATIVE_OUTER_CONTAINER_ID"', '"$NATIVE_BIND_RELABEL_DAEMON_UID"'):
            self.assertIn(independent, invocation)
        self.assertNotIn('"$NATIVE_HOSTNAME_PROOF_PATH"', invocation)
        self.assertIn('#[path = "native_hostname_tests.rs"]\nmod hostname;',
                      (ROOT / "src/native_lifecycle_tests.rs").read_text())
        emitter_source = (ROOT / "scripts/native-evidence.py").read_text()
        self.assertIn("resolver_shapes = read_resolver_source_shapes(", emitter_source)
        self.assertIn("capture_dir / HOSTNAME_FILENAME, capture_dir, external_context", emitter_source)
        self.assertLess(emitter_source.index("resolver_shapes = read_resolver_source_shapes("),
                        emitter_source.index('"ContainerHostname": ["ContainerHostname"]'))
        protocol = harness[emitter:harness.index('\n  fi\n}', emitter)].replace('\\\n', ' ')
        self.assertEqual(len(shlex.split(protocol)) - 2, 19)
        self.assertNotIn('"$NATIVE_HOSTNAME_PROOF_PATH"', protocol)
        self.assertIn('len(argv) != 19', emitter_source)

    def test_exact_selection_one_deadline_and_no_silent_skip(self):
        result, calls, began, ended = self.wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertIn("--lib", calls[0]["args"])
        self.assertIn("--list", calls[0]["args"])
        self.assertIn(SELECTED, calls[1]["args"])
        self.assertIn("--exact", calls[1]["args"])
        self.assertLessEqual(began + 179, int(calls[1]["deadline"]))
        self.assertLessEqual(int(calls[1]["deadline"]), ended + 180)
        self.assertEqual(calls[1]["owner"], "native_conformance_outer_v1")
        self.assertEqual(calls[1]["deadline"], calls[1]["shared_deadline"])
        wrapper = (ROOT / "scripts/run-exact-native-test.sh").read_text()
        self.assertEqual(wrapper.count('run_deadline_epoch=$(( $(date +%s) + 180 ))'), 1)
        for listing in ("", f"foreign::{TEST}: test", f"{SELECTED}: test\n{SELECTED}: test"):
            result, calls, _, _ = self.wrapper(listing=listing)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(calls), 1)
        result, calls, _, _ = self.wrapper(listing=SECRET, list_status=17)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(calls), 1)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        for output, status in ((SUCCESS.replace("1 passed", "0 passed"), 0),
                               (SUCCESS.replace("1 passed", "2 passed"), 0), (FAILED, 1), (SUCCESS, 17),
                               (HANDOFF + "\n" + SUCCESS, 0),
                               ("DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n" + SUCCESS, 0),
                               (SUCCESS.replace("0 failed", "1 failed"), 0),
                               (SUCCESS.replace("0 ignored", "1 ignored"), 0)):
            result, _, _, _ = self.wrapper(output=output, status=status)
            self.assertNotEqual(result.returncode, 0)

    def test_actual_coordinator_fragment_always_reads_immediately_with_independent_arguments(self):
        harness = (ROOT / "scripts/native-conformance.sh").read_text()
        marker = '(\n  export NATIVE_LIFECYCLE_CLEANUP_OWNER=native_conformance_outer_v1\n'
        first = harness.index(marker)
        owner = harness.index(marker, first + len(marker))
        fragment = harness[owner:harness.index('"$(dirname "$0")/run-exact-native-test.sh" native_command_clear', owner)]
        for exact_status, reader_status in ((0, 0), (17, 0), (0, 23)):
            with self.subTest(exact=exact_status, reader=reader_status), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                trace = root / "trace"
                exact = root / "run-exact-native-test.sh"
                exact.write_text('''#!/usr/bin/python3
import json,os,sys
with open(os.environ["TRACE"], "a") as stream:
    stream.write(json.dumps({"kind":"exact", "args":sys.argv[1:],
        "owner":os.environ.get("NATIVE_LIFECYCLE_CLEANUP_OWNER")}) + "\\n")
sys.exit(int(os.environ["EXACT_STATUS"]))
''')
                exact.chmod(0o700)
                (root / "native_hostname_proof.py").write_text('''import json,os,sys
with open(os.environ["TRACE"], "a") as stream:
    stream.write(json.dumps({"kind":"reader", "args":sys.argv[1:],
        "owner":os.environ.get("NATIVE_LIFECYCLE_CLEANUP_OWNER")}) + "\\n")
sys.exit(int(os.environ["READER_STATUS"]))
''')
                driver = root / "driver"
                driver.write_text("set -euo pipefail\n" + fragment + "printf 'continued\\n'\n")
                expected = [str(root / "capture"), "a" * 40, "Ab12Cd34", "upstream-rootless",
                            "29.8.1", "1.56", "rootless", "", "independent-fixture", "independent-outer",
                            "f" * 64, "1000"]
                env = {**os.environ, "TRACE": str(trace), "EXACT_STATUS": str(exact_status),
                       "READER_STATUS": str(reader_status), "script_dir": str(root),
                       "NATIVE_HOSTNAME_PROOF_PATH": SECRET,
                       **dict(zip(("run_dir", "NATIVE_HOSTNAME_CANDIDATE_SHA", "run_id", "lane", "server_version",
                                   "api_version", "expected_mode", "installed_docker_package", "NATIVE_FIXTURE_IMAGE",
                                   "image", "NATIVE_OUTER_CONTAINER_ID", "NATIVE_BIND_RELABEL_DAEMON_UID"), expected))}
                env.pop("NATIVE_LIFECYCLE_CLEANUP_OWNER", None)
                env.pop("DOCKERLENS_NATIVE_EVIDENCE_DIR", None)
                result = subprocess.run(["bash", str(driver)], env=env, capture_output=True, text=True, timeout=5)
                calls = [json.loads(line) for line in trace.read_text().splitlines()]
                self.assertEqual(calls[0], {"kind": "exact", "args": [TARGET, TEST],
                                           "owner": "native_conformance_outer_v1"})
                self.assertEqual(len(calls), 1 if exact_status else 2)
                if not exact_status:
                    self.assertEqual(calls[1], {"kind": "reader", "args": expected, "owner": None})
                self.assertEqual(result.returncode, exact_status or reader_status)
                self.assertEqual(result.stdout, "continued\n" if not (exact_status or reader_status) else "")
                self.assertEqual(result.stderr, "")

    def test_only_closed_markers_and_first_numeric_source_site_cross_boundary(self):
        output = (f"DOCKERLENS_NATIVE_CHECK: hostname_effects\n"
                  f"thread '{SELECTED}' panicked at src/native_hostname_tests.rs:123:4:\n{SECRET}\n"
                  f"DOCKERLENS_NATIVE_CHECK: hostname_cleanup\n{FAILED}")
        result, _, _, _ = self.wrapper(output, 1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source=native_hostname_tests line=123 column=4", result.stderr)
        self.assertIn("DOCKERLENS_NATIVE_CHECK: hostname_effects", result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        for private in (f"DOCKERLENS_NATIVE_CHECK: hostname_{SECRET}", f"hostname={SECRET}"):
            result, _, _, _ = self.wrapper(private + "\n" + SUCCESS)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_only_the_failed_native_child_and_closed_scope_are_reported(self):
        def row(case, role, operation, status):
            return f"DOCKERLENS_NATIVE_HOSTNAME_CHILD: case={case} role={role} op={operation} exit={status}"

        panic = (f"thread '{SELECTED}' (123) panicked at src/native_health_metadata_tests.rs:1257:9:\n"
                 "original native command must complete successfully\n")
        effect = "DOCKERLENS_NATIVE_CHECK: hostname_effects\n"
        final = "DOCKERLENS_NATIVE_CHECK: hostname_final\n"
        cleanup = "DOCKERLENS_NATIVE_CHECK: hostname_cleanup\n"
        samples = ((effect, row("omitted", "oracle", "hostname", "exit_125")),
                   (effect, row("ipv6", "rendered", "hosts", "signal")),
                   (final, row("final", "image", "snapshot", "exit_28")),
                   (final, row("final", "outer", "snapshot", "exit_255")))
        for stage, record in samples:
            with self.subTest(stage=stage, record=record):
                result, _, _, _ = self.wrapper(stage + record + "\n\n" + panic + cleanup + FAILED, 101)
                self.assertEqual(result.returncode, 1)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertIn(record, result.stderr)
                self.assertIn("source=native_health_metadata_tests line=1257 column=9", result.stderr)

        valid = samples[0][1] + "\n"
        for output, status in (
            (effect + valid + SUCCESS, 0),
            (effect + valid + panic + FAILED, 124),
            (effect + valid + valid + panic + FAILED, 101),
            (effect + valid + f"{SECRET}\n" + panic + FAILED, 101),
            (effect + valid + "HOSTNAME_CHILD_PANIC\n" + panic + FAILED, 101),
            (effect + valid + panic.replace("successfully", SECRET) + FAILED, 101),
            (effect + valid + panic.replace(SELECTED, SECRET) + FAILED, 101),
            (effect + valid + panic.replace("health_metadata", "hostname") + FAILED, 101),
            (effect + panic + valid + FAILED, 101),
            (cleanup + valid + panic + FAILED, 101),
            (effect + row("dns_only", "oracle", "resolv", "exit_1") + "\n" + panic + FAILED, 101),
            (effect + row("omitted", "oracle", "resolv", "exit_1") + "\n" + panic + FAILED, 101),
            (effect + row("ipv6", "rendered", "hosts", "exit_256") + "\n" + panic + FAILED, 101),
            (effect + row("ipv6", "rendered", "hosts", "exit_01") + "\n" + panic + FAILED, 101),
            (effect + valid.rstrip() + f" stderr={SECRET}\n" + panic + FAILED, 101),
        ):
            with self.subTest(output=output, status=status):
                result, _, _, _ = self.wrapper(output, status)
                self.assertEqual(result.returncode, int(status != 0))
                streams = result.stdout + result.stderr
                self.assertNotIn("DOCKERLENS_NATIVE_HOSTNAME_CHILD", streams)
                self.assertNotIn(SECRET, streams)

    def test_resolver_extends_one_original_owner_before_the_same_terminal_cleanup(self):
        source = (ROOT / "src/native_hostname_tests.rs").read_text()
        self.assertEqual(source.count("let mut run = HealthRun::new_for("), 1)
        self.assertEqual(source.count("BoundOuterCleanupOwner::bind(&run)"), 1)
        self.assertIn('const OWNER_SLOTS: usize = 10;', source)
        self.assertIn('run.ids = vec![None; OWNER_SLOTS]', source)
        self.assertIn('run.attempted = vec![false; OWNER_SLOTS]', source)
        self.assertLess(source.index(".extend(RESOLVER_CASES"),
                        source.index("BoundOuterCleanupOwner::bind(&run)"))
        self.assertLess(source.index("observe(run, index, ChildScope { case: name, role }, &image)"),
                        source.index("resolver_observe(", source.index("fn live_hostname_matches_engine")))
        self.assertLess(source.index("combined_cleanup_room(", source.index("fn live_hostname_matches_engine")),
                        source.index("cleanup(&mut run)"))
        for required in ('"/etc/resolv.conf"', '"/etc/hosts"', 'RESOLVER_FILE_LIMIT + 1',
                         'resolver_file_observations(case, &resolv, &hosts, &own_hostname)',
                         'resolver_host_matches(hosts, targets, own_hostname)',
                         'backend.final_snapshot_room(calls, bytes, 2)',
                         '"resolver":{"contract":RESOLVER_CONTRACT,"cases":resolver_cases}'):
            self.assertIn(required, source)
        for name in ('("ipv4", &["oracle", "rendered"])', '("ipv6", &["oracle", "rendered"])',
                     '("dns_only", &["rendered"])', '("extra_hosts_only", &["rendered"])'):
            self.assertIn(name, source)
        self.assertIn("run.calls.get() == ordinary_calls + OWNER_CLEANUP_CALLS", source)
        self.assertIn("let publication_deadline = run.deadline;", source)
        self.assertIn("run.deadline -= BorrowedOwnerPhase::CLEANUP;", source)
        self.assertIn("target.publish_before(&proof, publication_deadline)", source)
        self.assertIn('"schema_version":2', source)
        self.assertIn('const FILENAME: &str = "hostname-v2.json";', source)
        self.assertIn('const CONTRACT: &str = "hostname-v1";', source)

    def test_source_requires_real_hostname_and_preserves_scoped_cleanup(self):
        source = (ROOT / "src/native_hostname_tests.rs").read_text()
        self.assertIn("use super::super::ProofTarget;", source)
        self.assertIn('ProofTarget::new_for("NATIVE_HOSTNAME_PROOF_PATH", FILENAME)', source)
        self.assertIn("struct ProofTarget {", (ROOT / "src/native_health_metadata_tests.rs").read_text())
        self.assertNotIn("PrivateTarget", source)
        for required in ('"--hostname"', '"hostname".into()', 'process_hostname_matches(&output, &expected)',
                         'before["Config"]["Hostname"]', 'before["State"]["StartedAt"] == after["State"]["StartedAt"]',
                         'BoundOuterCleanupOwner::bind(&run)', 'cleanup(&mut run)', 'terminal_cleanup(&mut run, &owner, disposition)',
                         'require_verified_result(result, disposition)', 'assert!(final_image == image', 'assert!(final_outer == outer'):
            self.assertIn(required, source)
        self.assertIn('body["Hostname"] = json!(hostname)', source)
        self.assertIn('if let Some(hostname) = authored', source)
        self.assertIn('"capability_admission":[]', source)
        self.assertIn('"catalogue_admission":false', source)
        self.assertNotIn("TargetCapabilityCatalog", source)
        self.assertNotIn("run.cleanup()", source)
        self.assertNotIn("run.image_for(", source)
        self.assertNotIn("Command::new(", source)

    def test_first_panic_and_exact_marker_privacy(self):
        for first in (f"thread '{SECRET}' panicked at private-worker.rs:8:2:",
                      f"thread '{SELECTED}' panicked at /private/{SECRET}/src/native_hostname_tests.rs:12:4:",
                      f"thread '{SELECTED}' panicked at src/native_hostname_tests.rs:1234567:4:"):
            output = (f"DOCKERLENS_NATIVE_CHECK: hostname_context\n{first}\n{SECRET}\n"
                      f"DOCKERLENS_NATIVE_CHECK: hostname_effects\n"
                      f"thread '{SELECTED}' panicked at src/native_hostname_tests.rs:999:8:\n"
                      f"DOCKERLENS_NATIVE_CHECK: hostname_cleanup\n{FAILED}")
            result, _, _, _ = self.wrapper(output, 101)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("source=native_hostname_tests location=unavailable", result.stderr)
            self.assertNotIn("line=999", result.stderr)
            self.assertNotIn("DOCKERLENS_NATIVE_CHECK: hostname_effects", result.stderr)
            self.assertNotIn(SECRET, result.stdout + result.stderr)
        for marker in (f"DOCKERLENS_NATIVE_CHECK: hostname_context {SECRET}",
                       "DOCKERLENS_NATIVE_CHECK: hostname_effects\r", "\x1b[31mDOCKERLENS_NATIVE_CHECK: hostname_cleanup"):
            result, _, _, _ = self.wrapper(marker + "\n" + FAILED, 101)
            self.assertNotIn("DOCKERLENS_NATIVE_CHECK:", result.stderr)
            self.assertNotIn(SECRET, result.stdout + result.stderr)


class HostnameEvidenceTests(unittest.TestCase):
    run_emit = external.ExternalNetworkEvidenceTests.run_emit
    emit = external.ExternalNetworkEvidenceTests.emit

    def test_all_lanes_emit_complete_resolver_and_scoped_hostname_groups(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            result, path = self.emit(lane)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout + result.stderr, "")
            raw = path.read_text()
            record = json.loads(raw)
            self.assertEqual(record["hostname_contract"], "hostname-v1")
            self.assertEqual(record["hostname_outcomes"], {
                "admission": "unadmitted", "outcome": "omitted_and_explicit_verified",
            })
            external.legacy.assert_canonical_raw_maps(self, record)
            self.assertEqual(record["capability_outcome"]["ContainerHostname"], "available")
            self.assertEqual(record["admitted_shapes"]["ContainerHostname"], ["ContainerHostname"])
            scope = record["finite_identity_security_source"]
            self.assertEqual(scope["contract"], "finite-identity-security-native-source-v2")
            self.assertEqual(scope["source_admission"], "raw_source_only")
            self.assertEqual(scope["catalogue_admission"], "unadmitted")
            self.assertEqual(scope["hostname"], {
                "omitted": "short_id_matches_configuration_and_process",
                "explicit": "authored_value_matches_configuration_and_process",
            })
            for private in ("dl-host-", "dl-hostname-", "configured_hostname", "process_hostname",
                            "daemon_uid", "a" * 64, "f" * 64, "dl-resolver-", "fixture-v4.local", "fixture-v6.local",
                            "nameservers", "host_matches", "configured_dns", "configured_extra_hosts",
                            "resolver-files-v2", "hostname-v2", "192.0.2.53", "192.0.2.10",
                            "2001:db8::53", "fixture-ordered-v6.local", "fixture-ordered-v4.local",
                            "dns_only", "extra_hosts_only",
                            "2001:4860:4860::8888", "2001:db8::10", SECRET):
                self.assertNotIn(private, raw)

    def test_missing_or_invalid_resolver_never_publishes_on_any_lane(self):
        from test_native_hostname_proof import fixture
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            for fault in ("missing", "old_private_version", "old_resolver_version", "missing_family",
                          "wrong_configured_dns", "wrong_nameserver", "wrong_configured_host", "duplicate_host",
                          "reordered_dns", "reordered_hosts", "inherited_dns_claim", "unrelated_host",
                          "uncertain_cleanup"):
                with self.subTest(lane=lane, fault=fault):
                    proof = fixture(lane)
                    if fault == "missing":
                        del proof["resolver"]
                    elif fault == "old_private_version":
                        proof["schema_version"] = 1
                    elif fault == "old_resolver_version":
                        proof["resolver"]["contract"] = "resolver-files-v1"
                        proof["resolver"]["cases"] = proof["resolver"]["cases"][:2]
                    elif fault == "missing_family":
                        proof["resolver"]["cases"].pop()
                    elif fault == "uncertain_cleanup":
                        proof["cleanup"]["uncertain"] = True
                    elif fault == "duplicate_host":
                        proof["resolver"]["cases"][0]["containers"][0]["host_matches"] *= 2
                    elif fault == "reordered_dns":
                        proof["resolver"]["cases"][2]["containers"][0]["nameservers"].reverse()
                    elif fault == "reordered_hosts":
                        proof["resolver"]["cases"][3]["containers"][0]["host_matches"].reverse()
                    elif fault == "inherited_dns_claim":
                        proof["resolver"]["cases"][3]["containers"][0]["nameservers"] = ["192.0.2.53"]
                    elif fault == "unrelated_host":
                        proof["resolver"]["cases"][2]["containers"][0]["host_matches"] = [
                            {"address": "192.0.2.10", "names": [SECRET]},
                        ]
                    else:
                        field = {"wrong_configured_dns": "configured_dns",
                                 "wrong_nameserver": "nameservers",
                                 "wrong_configured_host": "configured_extra_hosts"}[fault]
                        proof["resolver"]["cases"][1]["containers"][0][field] = [SECRET]
                    result, path = self.emit(lane, hostname=proof)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(path.exists())
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, "native evidence rejected\n")
                    self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_missing_hostname_never_publishes_on_any_lane(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            result, path = self.emit(lane, hostname_missing=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(path.exists())
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "native evidence rejected\n")

    def test_stale_partial_cross_context_effect_type_and_custody_refuse_before_publication(self):
        for fault in ("candidate", "outer", "uid", "path", "partial", "effect", "admission", "typed_flag",
                      "unknown", "malformed", "duplicate", "mode", "hardlink", "symlink"):
            with self.subTest(fault=fault):
                result, path = self.emit()
                self.assertEqual(result.returncode, 0, result.stderr)
                proof_path = path.parent.parent / "hostname-v2.json"
                proof = json.loads(proof_path.read_text())
                path.unlink()
                if fault == "candidate":
                    proof["context"]["candidate_sha"] = "e" * 40
                elif fault == "outer":
                    proof["context"]["outer"]["id"] = "e" * 64
                elif fault == "uid":
                    proof["context"]["daemon_uid"] = 1
                elif fault == "path":
                    proof["context"]["outer"]["socket_source"] = "/foreign/socket"
                elif fault == "partial":
                    proof["cases"].pop()
                elif fault == "effect":
                    proof["cases"][1]["containers"][0]["process_hostname"] = SECRET
                elif fault == "admission":
                    proof["capability_admission"] = ["ContainerHostname"]
                elif fault == "typed_flag":
                    proof["catalogue_admission"] = 0
                elif fault == "unknown":
                    proof[SECRET] = SECRET
                proof_path.write_text(json.dumps(proof))
                if fault == "malformed":
                    proof_path.write_text("{" + SECRET)
                elif fault == "duplicate":
                    proof_path.write_text(proof_path.read_text().replace('"schema_version": 2', '"schema_version": 0, "schema_version": 2', 1))
                elif fault == "mode":
                    proof_path.chmod(0o640)
                elif fault == "hardlink":
                    os.link(proof_path, proof_path.with_name("second-link"))
                elif fault == "symlink":
                    moved = proof_path.with_name("moved-private")
                    proof_path.rename(moved)
                    proof_path.symlink_to(moved)
                output = subprocess.run(result.args, capture_output=True, text=True, check=False, timeout=5,
                    env={**os.environ, "NATIVE_OUTER_ENGINE": "podman", "NATIVE_FIXTURE_IMAGE": external.legacy.HEALTH_FIXTURE_IMAGE,
                         "NATIVE_OUTER_CONTAINER_ID": "f" * 64, "NATIVE_BIND_RELABEL_DAEMON_UID": "0"})
                self.assertNotEqual(output.returncode, 0)
                self.assertFalse(path.exists())
                self.assertEqual(output.stdout, "")
                self.assertEqual(output.stderr, "native evidence rejected\n")
                self.assertNotIn(SECRET, output.stdout + output.stderr)


if __name__ == "__main__":
    unittest.main()
