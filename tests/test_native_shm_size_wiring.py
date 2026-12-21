"""Canonical source-contract wiring; synthetic controls do not qualify Docker."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from test_native_command_clear_wiring import native_calls
from test_native_lifecycle_wiring import LIFECYCLE_OWNER_BLOCK

ROOT = Path(__file__).resolve().parents[1]
TARGET = "native_shm_size"
TEST = "live_shm_size_effects_match_engine"
SELECTED = f"native_health_metadata_tests::lifecycle::shm_size::{TEST}"
SUCCESS = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
FAILED = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 100 filtered out;"
# Historical selector-24 observation scope, independent of the active outer pin.
FAILURE_PROFILE = {
    "NATIVE_LANE": "debian11-rootless",
    "NATIVE_DAEMON_MODE": "rootless",
    "NATIVE_API_VERSION": "1.41",
    "NATIVE_ENGINE_VERSION": "20.10.5",
    "NATIVE_OUTER_IMAGE": (
        "ghcr.io/strukturpiloten/docker-debian-11-conformance-rootless:v1.0.0@"
        "sha256:465a5e81602743dd02e764c056d275ab98239c99daac00c9f6b1c2f727b2a9e4"
    ),
    "NATIVE_FIXTURE_IMAGE": (
        "docker.io/library/busybox:1.37.0@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e"
    ),
    "NATIVE_DOCKER_PACKAGE": "20.10.5+dfsg1-1+deb11u2",
    "NATIVE_LIFECYCLE_CLEANUP_OWNER": "native_conformance_outer_v1",
}
CONTEXT = "DOCKERLENS_NATIVE_CHECK: shm_size_context"
SEED = "DOCKERLENS_NATIVE_CHECK: shm_size_seed"
START = "DOCKERLENS_NATIVE_SHM_START: case=one_mib_plus_byte role=rendered status=500 reason=unknown"
START_DETAIL = "DOCKERLENS_NATIVE_SHM_PRIVATE_START_DETAIL:"
CLEANUP = "DOCKERLENS_NATIVE_CHECK: shm_size_cleanup"
CLEANUP_DETAIL = "DOCKERLENS_NATIVE_SHM_CLEANUP_REFUSAL:"
UNVERIFIED = "DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified"
HANDOFF = ("DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 "
           "scope=outer_container_and_data_volume state=required")
CARGO_FOOTER = ": test failed, to rerun pass `--lib`"
ORIGINAL_CALLS = [
    ("native_capture", "live_engine_capture_decodes"),
    ("acquisition", "live_read_only_acquisition_matches_oracle"),
    ("native_selection", "live_native_selection_and_source_observations"),
    ("native_selection", "live_network_membership_matches_engine"),
    ("native_target", "live_target_render_matches_engine"),
    ("native_network", "live_network_render_matches_engine"),
    ("native_network", "live_internal_network_blocks_external_egress"),
    ("native_volume", "live_existing_volume_prerequisite_matches_engine"),
    ("native_volume_label", "live_created_volume_labels_match_engine"),
    ("native_identity", "live_container_process_identity_matches_engine"),
    ("native_port", "live_port_publications_match_engine"),
    ("native_health_metadata", "live_health_metadata_matches_engine"),
    ("native_network_attachment", "live_network_attachments_match_engine"),
    ("native_bind_relabel", "live_bind_relabel_configuration_matches_engine"),
    ("native_external_network", "live_external_network_internal_matches_engine"),
    ("native_stop_signal", "live_stop_signal_matches_engine"),
    ("native_lifecycle", "live_lifecycle_matches_engine"),
    ("native_runtime_filesystem", "live_runtime_filesystem_matches_engine"),
    ("native_tmpfs_effect", "live_tmpfs_effects_match_engine"),
    ("native_health_start_interval_boundary", "live_health_start_interval_boundary_matches_engine"),
    ("native_lifecycle_default_effect", "live_lifecycle_default_effects_match_engine"),
    ("native_hostname", "live_hostname_matches_engine"),
    ("native_command_clear", "live_command_clear_matches_engine"),
]


class ShmSizeWiringTests(unittest.TestCase):
    def wrapper(self, output=SUCCESS, status=0, listing=None, *, padding=0, preamble_bytes=0, environment=None):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cargo, trace = root / "cargo", root / "trace"
            cargo.write_text('''#!/usr/bin/env python3
import json, os, sys
with open(os.environ["TRACE"], "a") as stream:
    stream.write(json.dumps({"args":sys.argv[1:],
        "deadline":os.environ.get("NATIVE_SHM_SIZE_DEADLINE_EPOCH"),
        "shared":os.environ.get("NATIVE_LIFECYCLE_DEADLINE_EPOCH"),
        "owner":os.environ.get("NATIVE_LIFECYCLE_CLEANUP_OWNER")}) + "\\n")
if "--list" in sys.argv:
    print(os.environ["LISTING"])
else:
    preamble = int(os.environ["PREAMBLE_BYTES"])
    if preamble:
        sys.stdout.buffer.write(b"P" * (preamble - 1) + b"\\n")
    sys.stdout.buffer.write(os.environ["OUTPUT"].replace("<NUL>", chr(0)).encode() + b"\\n")
    sys.stdout.buffer.write(b" " * int(os.environ["PADDING"]))
    sys.exit(int(os.environ["STATUS"]))
''')
            cargo.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", TRACE=str(trace),
                       LISTING=f"{SELECTED}: test" if listing is None else listing,
                       OUTPUT=output, STATUS=str(status), NATIVE_LIFECYCLE_CLEANUP_OWNER="native_conformance_outer_v1",
                       PADDING=str(padding), PREAMBLE_BYTES=str(preamble_bytes))
            if environment is not None:
                env.update(environment)
            began = int(time.time())
            result = subprocess.run([str(ROOT / "scripts/run-exact-native-test.sh"), TARGET, TEST],
                                    env=env, capture_output=True, text=True, timeout=10, check=False)
            ended = int(time.time())
            return result, [json.loads(line) for line in trace.read_text().splitlines()], began, ended

    def test_twenty_eight_registrations_preserve_first_twenty_six_and_owner_block_bytes(self):
        source = (ROOT / "scripts/native-conformance.sh").read_text()
        call_prefix = '"$(dirname "$0")/run-exact-native-test.sh" '
        calls = native_calls(source)
        self.assertEqual(calls[:26], ORIGINAL_CALLS + [(TARGET, TEST),
            ("native_supplementary_groups", "live_supplementary_groups_match_engine"),
            ("native_kernel_settings", "live_kernel_settings_match_engine")])
        self.assertEqual(len(calls), 32)
        scope_prefix = '(\n  export NATIVE_LIFECYCLE_CLEANUP_OWNER=native_conformance_outer_v1\n'
        new_block = scope_prefix + call_prefix + f'{TARGET} {TEST}\n)'
        self.assertEqual(source.count(LIFECYCLE_OWNER_BLOCK), 1)
        self.assertEqual(source.count(new_block), 1)
        self.assertEqual(source.count("export NATIVE_LIFECYCLE_CLEANUP_OWNER="), 11)
        self.assertEqual([native_calls(block) for block in re.findall(r'^[ \t]*\(\n[ \t]+export NATIVE_LIFECYCLE_CLEANUP_OWNER=native_conformance_outer_v1\n(.*?)^[ \t]*\)', source, re.S | re.M)],
                         [ORIGINAL_CALLS[16:21], [ORIGINAL_CALLS[21]], [(TARGET, TEST)],
                          [("native_supplementary_groups", "live_supplementary_groups_match_engine")],
                          [("native_kernel_settings", "live_kernel_settings_match_engine")],
                          [("native_pids", "live_pids_limits_and_effects_match_engine")],
                          [("native_nofile", "live_nofile_limits_and_effects_match_engine")],
                          [("native_device_mapping", "live_device_mapping_matches_engine")],
                          [("native_memory", "live_memory_limits_and_effects_match_engine")], [("native_capabilities", "live_named_capabilities_match_engine")], [("native_logging", "live_logging_matches_engine")]])
        self.assertLess(source.index('COMMAND_CLEAR_PROOF\n\n'), source.index(new_block))
        reader = source.index('python3 "$script_dir/native_shm_size_proof.py"')
        self.assertLess(source.index(new_block), reader)
        self.assertLess(reader, source.index('if [[ -n ${DOCKERLENS_NATIVE_EVIDENCE_DIR:-} ]]', reader))
        invocation = source[reader:source.index('\n\n', reader)].replace('\\\n', ' ')
        self.assertEqual(len(shlex.split(invocation)) - 2, 12)
        for independent in ('"$run_dir"', '"$NATIVE_SHM_SIZE_CANDIDATE_SHA"', '"$run_id"', '"$lane"',
                            '"$server_version"', '"$api_version"', '"$expected_mode"', '"$installed_docker_package"',
                            '"$NATIVE_FIXTURE_IMAGE"', '"$image"', '"$NATIVE_OUTER_CONTAINER_ID"', '"$NATIVE_BIND_RELABEL_DAEMON_UID"'):
            self.assertIn(independent, invocation)
        self.assertIn('export NATIVE_SHM_SIZE_PROOF_PATH="$run_dir/shm-size-v2.json"', source)
        self.assertIn('export NATIVE_SHM_SIZE_CANDIDATE_SHA=$NATIVE_IDENTITY_CANDIDATE_SHA', source)
        self.assertIn('#[path = "native_shm_size_tests.rs"]\nmod shm_size;',
                      (ROOT / "src/native_lifecycle_tests.rs").read_text())

    def test_exact_ignored_selection_shared_original_deadline_and_no_silent_skip(self):
        result, calls, began, ended = self.wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertIn("--lib", calls[0]["args"])
        self.assertEqual(calls[1]["args"][-4:], ["--", "--ignored", "--exact", SELECTED])
        self.assertEqual(calls[1]["deadline"], calls[1]["shared"])
        self.assertTrue(began + 180 <= int(calls[1]["deadline"]) <= ended + 180)
        self.assertEqual(calls[1]["owner"], "native_conformance_outer_v1")
        for listing in ("", "foreign: test", f"{SELECTED}: test\n{SELECTED}: test"):
            result, calls, _, _ = self.wrapper(listing=listing)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(calls), 1)
        for output in (SUCCESS.replace("1 passed", "0 passed"), SUCCESS.replace("1 passed", "2 passed"),
                       'DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n' + SUCCESS,
                       'DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required\n' + SUCCESS):
            self.assertNotEqual(self.wrapper(output)[0].returncode, 0)

    def test_later_two_children_use_exact_selectors_deadlines_and_closed_failure_projection(self):
        for family, test in (("supplementary_groups", "live_supplementary_groups_match_engine"),
                             ("kernel_settings", "live_kernel_settings_match_engine")):
            selected = f"native_health_metadata_tests::lifecycle::{family}::{test}"
            with patch.dict(globals(), TARGET="native_" + family, TEST=test, SELECTED=selected):
                result, calls, _, _ = self.wrapper()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls[1]["args"][-4:], ["--", "--ignored", "--exact", selected])
                for listing in ("", "foreign: test", selected + ": test\n" + selected + ": test"):
                    self.assertNotEqual(self.wrapper(listing=listing)[0].returncode, 0)
                failure = (f"DOCKERLENS_NATIVE_CHECK: {family}_effects\n"
                           f"thread '{selected}' panicked at src/native_{family}_tests.rs:123:4:\nPRIVATE_FAMILY_CANARY\n"
                           f"DOCKERLENS_NATIVE_CHECK: {family}_cleanup\n{FAILED}")
                result = self.wrapper(failure, 101)[0]
                self.assertIn(f"source=native_{family}_tests line=123 column=4", result.stderr)
                self.assertIn(f"{family}_effects", result.stderr)
                self.assertNotIn("PRIVATE_FAMILY_CANARY", result.stdout + result.stderr)
                for output in ("DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n" + SUCCESS,
                               "DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required\n" + SUCCESS):
                    self.assertNotEqual(self.wrapper(output)[0].returncode, 0)

    def test_fixed_first_panic_and_causal_marker_preserve_failure_without_private_payload(self):
        output = (f"DOCKERLENS_NATIVE_CHECK: shm_size_effects\n"
                  f"thread '{SELECTED}' panicked at src/native_shm_size_tests.rs:123:4:\nPRIVATE_SHM_CANARY\n"
                  f"DOCKERLENS_NATIVE_CHECK: shm_size_cleanup\n"
                  f"DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n{FAILED}")
        result = self.wrapper(output, 101)[0]
        for fixed in ("(exit 101)", "shm_size_effects", "lifecycle_cleanup_unverified",
                      "source=native_shm_size_tests line=123 column=4"):
            self.assertIn(fixed, result.stderr)
        self.assertNotIn("PRIVATE_SHM_CANARY", result.stdout + result.stderr)
        result = self.wrapper("thread 'worker' panicked at /private/PRIVATE_SHM_CANARY:1:1:\n" + output, 101)[0]
        self.assertIn("source=native_shm_size_tests location=unavailable", result.stderr)
        self.assertNotIn("line=123", result.stderr)
        self.assertNotIn("PRIVATE_SHM_CANARY", result.stdout + result.stderr)

    def source(self):
        return re.sub(r"\s+", " ", (ROOT / "src/native_shm_size_tests.rs").read_text())

    def start_panic(self):
        source = (ROOT / "src/native_shm_size_tests.rs").read_text().splitlines()
        line = source.index('    assert!(status == 204, "shm START requires HTTP 204");') + 1
        return f"thread '{SELECTED}' (456) panicked at src/native_shm_size_tests.rs:{line}:5:"

    def failure_frame(self, layout, *, start_detail="", cleanup_detail="", cleanup_failed=True,
                      secondary_panic=False):
        stages = [SEED]
        if start_detail:
            stages.append(start_detail)
        stages.extend((START, "", self.start_panic(), "shm START requires HTTP 204",
                       "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace", CLEANUP))
        if secondary_panic:
            stages.extend((f"thread '{SELECTED}' (456) panicked at src/native_lifecycle_tests.rs:123:4:",
                           "PRIVATE_SHM_CANARY"))
        custody = [UNVERIFIED, HANDOFF] if cleanup_failed else []
        detail = [cleanup_detail] if cleanup_detail else []
        if layout == "captured":
            body = [*custody, f"test {SELECTED} ... FAILED", "", "failures:",
                    f"---- {SELECTED} stdout ----", CONTEXT, *stages, *detail]
            footer = "error" + CARGO_FOOTER
        else:
            body = [f"test {SELECTED} ... {CONTEXT}", *stages, *custody, *detail, "FAILED"]
            footer = "\x1b[1m\x1b[91merror\x1b[0m" + CARGO_FOOTER
        return "\n".join(("warning: PRIVATE_SHM_CANARY", "", "running 1 test", *body, "", "failures:",
                          f"    {SELECTED}", "", FAILED + " finished in 0.10s", "", footer))

    def assert_shm_projection(self, output, expected=(), *, environment=None, status=101, preamble_bytes=0):
        # With the exact same transcript but profile out of scope, the result
        # is exclusively the stock projection. No source file or stub changes.
        stock, stock_calls, _, _ = self.wrapper(
            output, status, preamble_bytes=preamble_bytes,
            environment={**FAILURE_PROFILE, "NATIVE_LANE": "debian11-rootful"},
        )
        observed, calls, _, _ = self.wrapper(
            output, status, preamble_bytes=preamble_bytes,
            environment=FAILURE_PROFILE if environment is None else environment,
        )
        self.assertEqual(observed.returncode, stock.returncode)
        self.assertEqual(observed.stdout, stock.stdout)
        self.assertEqual(observed.stderr, stock.stderr + "".join(line + "\n" for line in expected))
        self.assertEqual([call["args"] for call in calls], [call["args"] for call in stock_calls])
        self.assertEqual(len(calls), 2)
        self.assertNotIn("PRIVATE_SHM_CANARY", observed.stdout + observed.stderr)
        return observed

    def test_selected_shm_refusal_projects_independent_rows_in_both_libtest_layouts(self):
        detail = START_DETAIL + " envelope=message report=final_pid_eof"
        cleanup = CLEANUP_DETAIL + " phase=lookup_name lookup_failure=stdout_limit"
        for layout in ("captured", "direct"):
            for start_row, cleanup_row, failed, secondary in (
                (detail, cleanup, True, False),
                (detail, cleanup, True, True),
                (detail, "", False, False),
                ("", cleanup, True, False),
                (detail, "", True, False),
            ):
                with self.subTest(layout=layout, start=bool(start_row), cleanup=bool(cleanup_row),
                                  failed=failed, secondary=secondary):
                    output = self.failure_frame(layout, start_detail=start_row, cleanup_detail=cleanup_row,
                                                cleanup_failed=failed, secondary_panic=secondary)
                    result = self.assert_shm_projection(output, tuple(row for row in (start_row, cleanup_row) if row))
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(START, result.stderr.splitlines())
                    line = self.start_panic().rsplit(":", 3)[1]
                    self.assertIn(f"DOCKERLENS_NATIVE_PANIC: source=native_shm_size_tests line={line} column=5",
                                  result.stderr.splitlines())
                    if failed:
                        self.assertIn(UNVERIFIED, result.stderr.splitlines())
                        self.assertIn(HANDOFF, result.stderr.splitlines())

    def test_direct_shm_empty_failure_output_section_keeps_exact_failed_roster(self):
        detail = START_DETAIL + " envelope=message report=final_pid_eof"
        cleanup = CLEANUP_DETAIL + " phase=lookup_name lookup_failure=process"
        roster = f"failures:\n    {SELECTED}"
        duplicate_heading = "failures:\n\n" + roster
        inline_context = f"test {SELECTED} ... {CONTEXT}"
        for cleanup_row in ("", cleanup):
            output = self.failure_frame("direct", start_detail=detail, cleanup_detail=cleanup_row,
                                        cleanup_failed=bool(cleanup_row)).replace(roster, duplicate_heading)
            expected = (detail, cleanup_row) if cleanup_row else (detail,)
            with self.subTest(cleanup=bool(cleanup_row)):
                self.assert_shm_projection(output, expected)
                self.assert_shm_projection(output.replace(inline_context, f"test {SELECTED} ... \n{CONTEXT}"),
                                           expected)
        for bad in (
            output.replace(duplicate_heading, "failures:\n\n" + duplicate_heading),
            output.replace(duplicate_heading, f"    {SELECTED}"),
            output.replace(duplicate_heading, f"failures:\n---- {SELECTED} stdout ----\n{roster}"),
            output.replace(duplicate_heading, "failures:\nPRIVATE_SHM_CANARY\n" + roster),
            output.replace(roster, "failures:\n    foreign_test"),
            output.replace("\nFAILED\n", "\nfailures:\nFAILED\n"),
            output.rsplit("\n", 1)[0],
            output.replace(self.start_panic(), "thread 'worker' panicked at src/private.rs:1:1:\n"
                           + self.start_panic()),
        ):
            self.assert_shm_projection(bad)
        captured = self.failure_frame("captured", start_detail=detail, cleanup_detail=cleanup)
        self.assert_shm_projection(captured.replace(roster, duplicate_heading))

    def test_shm_private_vocabularies_are_closed(self):
        legal_start = [
            f"{START_DETAIL} envelope={envelope} report=unrecognised"
            for envelope in ("oversized", "empty", "invalid_json", "invalid_shape")
        ] + [
            f"{START_DETAIL} envelope=message report={report}"
            for report in ("unrecognised", "init_spawn", "final_pid_eof",
                           "final_pid_reset", "final_pid_read", "mount_shm", "mount_other",
                           "setup_cgroup", "setup_network", "setup_shim", "oci_start", "oci_create")
        ]
        legal_cleanup = [
            f"{CLEANUP_DETAIL} phase={phase}"
            for phase in ("lookup_name", "name_ownership", "id_ownership", "delete", "post_delete_id_absence",
                          "post_delete_name_absence", "readback_id_absence", "readback_name_absence")
        ] + [
            f"{CLEANUP_DETAIL} phase=lookup_name lookup_failure={band}"
            for band in ("stdout_limit", "stderr_limit", "both_limits", "process", "http_frame", "http_status", "json")
        ]
        for index, start_row in enumerate(legal_start):
            cleanup_row = legal_cleanup[index % len(legal_cleanup)]
            with self.subTest(start=start_row, cleanup=cleanup_row):
                output = self.failure_frame("captured", start_detail=start_row, cleanup_detail=cleanup_row)
                self.assert_shm_projection(output, (start_row, cleanup_row))

    def test_invalid_optional_shm_rows_preserve_stock_and_independent_detail(self):
        detail = START_DETAIL + " envelope=message report=mount_shm"
        cleanup = CLEANUP_DETAIL + " phase=lookup_name lookup_failure=http_status"
        invalid_start = (
            detail + " PRIVATE_SHM_CANARY", detail + "\n" + detail, detail.replace(" ", "\t", 1),
            detail.replace("message", "invalid_json"), detail.replace("mount_shm", "mount"),
            detail.replace("mount_shm", "init_spawn_eagain"), detail.replace("mount_shm", "mount_shm_daemon"),
            detail + "\r", "PRIVATE_SHM_CANARY " + detail,
        )
        invalid_cleanup = (
            cleanup + " PRIVATE_SHM_CANARY", cleanup + "\n" + cleanup, cleanup.replace(" ", "\t", 1),
            cleanup.replace("lookup_name", "delete"), cleanup.replace("http_status", "before_capture"),
            cleanup.replace("http_status", "capture_incomplete"), cleanup.replace("http_status", "500"),
            cleanup + "\r", "PRIVATE_SHM_CANARY " + cleanup,
        )
        for layout in ("captured", "direct"):
            for invalid in invalid_start:
                with self.subTest(layout=layout, start=invalid):
                    self.assert_shm_projection(
                        self.failure_frame(layout, start_detail=invalid, cleanup_detail=cleanup), (cleanup,),
                    )
            for invalid in invalid_cleanup:
                with self.subTest(layout=layout, cleanup=invalid):
                    self.assert_shm_projection(
                        self.failure_frame(layout, start_detail=detail, cleanup_detail=invalid), (detail,),
                    )
            self.assert_shm_projection(
                self.failure_frame(layout, start_detail=detail, cleanup_detail=cleanup, cleanup_failed=False),
                (detail,),
            )

    def test_shm_response_envelopes_keep_report_pairs_closed(self):
        classified = f"{START_DETAIL} envelope=message_layout report=shim_reexec_eagain"
        unrecognised = f"{START_DETAIL} envelope=message_layout report=unrecognised"
        cleanup = f"{CLEANUP_DETAIL} phase=lookup_name lookup_failure=stdout_limit"
        new_envelopes = ("strict_refusal", "blank_message", "message_layout", "other_text")
        for layout in ("captured", "direct"):
            for envelope in new_envelopes:
                row = f"{START_DETAIL} envelope={envelope} report=unrecognised"
                with self.subTest(layout=layout, accepted=row):
                    output = self.failure_frame(layout, start_detail=row, cleanup_detail=cleanup)
                    self.assert_shm_projection(output, (row, cleanup))
            output = self.failure_frame(layout, start_detail=classified, cleanup_detail=cleanup)
            self.assert_shm_projection(output, (classified, cleanup))
            invalid = (
                classified.replace("message_layout", envelope)
                for envelope in ("oversized", "empty", "invalid_json", "invalid_shape", "message",
                                 "strict_refusal", "blank_message", "other_text")
            )
            for row in (
                *invalid,
                *(f"{START_DETAIL} envelope={envelope} report=final_pid_eof" for envelope in new_envelopes),
                classified + " PRIVATE_SHM_CANARY",
                classified + "\nPRIVATE_SHM_CANARY",
                classified + "\n" + unrecognised,
            ):
                with self.subTest(layout=layout, refused=row):
                    self.assert_shm_projection(output.replace(classified, row), (cleanup,))

    def test_early_shm_cleanup_row_before_caught_panic_preserves_start_detail(self):
        detail = START_DETAIL + " envelope=message report=final_pid_eof"
        cleanup = CLEANUP_DETAIL + " phase=lookup_name lookup_failure=process"
        secondary = f"thread '{SELECTED}' (456) panicked at src/native_lifecycle_tests.rs:123:4:"
        for layout in ("captured", "direct"):
            with self.subTest(layout=layout):
                frame = self.failure_frame(layout, start_detail=detail, cleanup_detail=cleanup, secondary_panic=True)
                early = frame.replace(cleanup + "\n", "").replace(secondary, cleanup + "\n" + secondary)
                self.assert_shm_projection(early, (detail,))
                self.assert_shm_projection(early.replace(secondary, secondary.replace(SELECTED, "foreign")))
                self.assert_shm_projection(early + "\n" + secondary + "\nPRIVATE_SHM_CANARY")
                if layout == "direct":
                    late = frame.replace(secondary + "\nPRIVATE_SHM_CANARY\n", "").replace(
                        HANDOFF, HANDOFF + "\n" + secondary + "\nPRIVATE_SHM_CANARY",
                    )
                    self.assert_shm_projection(late)

    def test_historical_shm_profile_binds_the_preserved_receipt_and_diagnostic_guards(self):
        source = ROOT / "docs/evidence/maintenance/2026-12-03-debian-11-rootless-conformance.json"
        receipt = source.read_bytes()
        self.assertEqual(sha256(receipt).hexdigest(),
                         "938e364d9fc18ebc517723de13f6417331ad851836867fc06004abf80fb99992")
        record = json.loads(receipt)
        self.assertIs(record["native_admission"], False)
        (image,) = record["images"]
        self.assertEqual(image["lane"], FAILURE_PROFILE["NATIVE_LANE"])
        outer = FAILURE_PROFILE["NATIVE_OUTER_IMAGE"]
        fixture = FAILURE_PROFILE["NATIVE_FIXTURE_IMAGE"]
        self.assertEqual(outer, f"{image['image']}:{image['tag']}@{image['index_digest']}")
        rust = (ROOT / "src/native_shm_size_tests.rs").read_text()
        self.assertIn(f'const SHM_DIAGNOSTIC_OUTER: &str = "{outer}";', rust)
        self.assertIn(f'const SHM_DIAGNOSTIC_FIXTURE: &str = "{fixture}";', rust)
        self.assertIn("outer_image == Some(SHM_DIAGNOSTIC_OUTER)", rust)
        wrapper = (ROOT / "scripts/run-exact-native-test.sh").read_text()
        projector = wrapper.split("project_shm_refusal() {", 1)[1].split("\n}", 1)[0]
        self.assertIn(f"local outer='{outer}'", projector)
        self.assertIn(f"local fixture='{fixture}'", projector)
        self.assertIn('${NATIVE_OUTER_IMAGE:-} == "$outer"', projector)

    def test_other_outer_digest_keeps_stock_shm_failure_and_cleanup(self):
        historical = FAILURE_PROFILE["NATIVE_OUTER_IMAGE"]
        synthetic = historical.rsplit(":", 1)[0] + ":" + "0" * 64
        harness = (ROOT / "scripts/native-conformance.sh").read_text()
        (operational,) = re.findall(r"^DEBIAN_ROOTLESS_IMAGE='([^'\n]+)'$", harness, re.M)
        other_images = [("synthetic", synthetic)]
        if operational != historical:
            other_images.append(("operational", operational))

        detail = START_DETAIL + " envelope=message report=oci_start"
        cleanup = CLEANUP_DETAIL + " phase=delete"
        line = self.start_panic().rsplit(":", 3)[1]
        panic = f"DOCKERLENS_NATIVE_PANIC: source=native_shm_size_tests line={line} column=5"
        for label, image in other_images:
            self.assertNotEqual(image, historical)
            environment = {**FAILURE_PROFILE, "NATIVE_OUTER_IMAGE": image}
            for layout in ("captured", "direct"):
                for cleanup_failed in (False, True):
                    with self.subTest(image=label, layout=layout, cleanup_failed=cleanup_failed):
                        output = self.failure_frame(layout, start_detail=detail, cleanup_detail=cleanup,
                                                    cleanup_failed=cleanup_failed)
                        result = self.assert_shm_projection(output, environment=environment)
                        self.assertEqual(result.returncode, 1)
                        self.assertIn("(exit 101)", result.stderr)
                        lines = result.stderr.splitlines()
                        self.assertIn(START, lines)
                        self.assertIn(panic, lines)
                        self.assertEqual(UNVERIFIED in lines, cleanup_failed)
                        self.assertEqual(HANDOFF in lines, cleanup_failed)
                        if not cleanup_failed:
                            self.assertIn(CLEANUP, lines)
                        self.assertNotIn(START_DETAIL, result.stdout + result.stderr)
                        self.assertNotIn(CLEANUP_DETAIL, result.stdout + result.stderr)
            with self.subTest(image=label, status=0):
                result = self.assert_shm_projection(
                    detail + "\n" + cleanup + "\n" + SUCCESS, environment=environment, status=0,
                )
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, f"required native test passed: {TARGET}::{TEST}\n")
                self.assertEqual(result.stderr, "")

    def test_shm_detail_requires_exact_scope_and_bound_failed_frame(self):
        detail = START_DETAIL + " envelope=message report=oci_start"
        cleanup = CLEANUP_DETAIL + " phase=delete"
        rootless_image = FAILURE_PROFILE["NATIVE_OUTER_IMAGE"]
        fixture_image = FAILURE_PROFILE["NATIVE_FIXTURE_IMAGE"]
        harness = (ROOT / "scripts/native-conformance.sh").read_text()
        for pin, value in (("FIXTURE_IMAGE", fixture_image),
                           ("DEBIAN_DOCKER_PACKAGE", FAILURE_PROFILE["NATIVE_DOCKER_PACKAGE"])):
            self.assertIn(f"{pin}='{value}'", harness)
        for name, value in (
            ("NATIVE_LANE", "upstream-rootless"), ("NATIVE_DAEMON_MODE", "rootful"),
            ("NATIVE_API_VERSION", "1.42"), ("NATIVE_ENGINE_VERSION", "20.10.6"),
            ("NATIVE_LIFECYCLE_CLEANUP_OWNER", "foreign"),
            ("NATIVE_OUTER_IMAGE", rootless_image.replace(":v1.0.0@", ":v1.0.1@")),
            ("NATIVE_FIXTURE_IMAGE", fixture_image.replace(":1.37.0@", ":1.37.1@")),
            ("NATIVE_FIXTURE_IMAGE", fixture_image.rsplit(":", 1)[0] + ":" + "0" * 64),
            ("NATIVE_DOCKER_PACKAGE", ""),
        ):
            with self.subTest(name=name, value=value):
                output = self.failure_frame("captured", start_detail=detail, cleanup_detail=cleanup)
                self.assert_shm_projection(output, environment={**FAILURE_PROFILE, name: value})
        for layout in ("captured", "direct"):
            output = self.failure_frame(layout, start_detail=detail, cleanup_detail=cleanup)
            for bad in (
                output.replace("status=500", "status=500 PRIVATE_SHM_CANARY"),
                output.replace("status=500", "status=418"), output.replace("reason=unknown", "reason=permission_denied"),
                output.replace("role=rendered", "role=oracle"), output.replace("one_mib_plus_byte", "one_mib"),
                output.replace(SEED, SEED + "\n" + SEED),
                output.replace(START, START + "\n" + START),
                output.replace(self.start_panic(), self.start_panic().replace(":5:", ":6:")),
                output.replace("shm START requires HTTP 204", "PRIVATE_SHM_CANARY"),
                output.replace(self.start_panic(), "thread 'worker' panicked at src/private.rs:1:1:\n" + self.start_panic()),
                output.replace(FAILED, "PRIVATE_SHM_CANARY"),
                output.replace(f"    {SELECTED}", "    different_test"),
                output.replace("FAILED", "ok", 1), output + "\n" + self.start_panic(),
                output + "\n" + UNVERIFIED + "\n" + HANDOFF,
                output.replace(CARGO_FOOTER, ": FOREIGN PRIVATE_SHM_CANARY"),
                output.rsplit("\n", 1)[0],
                output.replace("role=rendered", "role=render<NUL>ed"),
                output.replace(SEED, SEED + "\nDOCKERLENS_NATIVE_NOFILE_PRIVATE_SHM_CANARY"),
                output.replace(START, "DOCKERLENS_NATIVE_SHM_PRIVATE_START_DETAIL: " + START + "\n" + START),
            ):
                self.assert_shm_projection(bad)
            moved = self.failure_frame(layout, start_detail=detail).replace(CLEANUP, cleanup + "\n" + CLEANUP)
            for bad in (output.replace(HANDOFF, HANDOFF.replace("required", "unknown")),
                        output.replace(UNVERIFIED, HANDOFF + "\n" + UNVERIFIED),
                        moved):
                self.assert_shm_projection(bad, (detail,))
            self.assert_shm_projection(output, status=124)
            self.assert_shm_projection(
                output, (detail, cleanup), environment={**FAILURE_PROFILE, "NATIVE_ENGINE_VERSION": "20.10.5+dfsg1"},
            )
        success = self.assert_shm_projection(detail + "\n" + cleanup + "\n" + SUCCESS, status=0)
        self.assertEqual(success.stdout, f"required native test passed: {TARGET}::{TEST}\n")
        with patch.dict(globals(), TEST="other_test", SELECTED=SELECTED.replace(TEST, "other_test")):
            output = self.failure_frame("captured", start_detail=detail, cleanup_detail=cleanup)
            self.assert_shm_projection(output)

    def test_shm_detail_keeps_the_existing_whole_capture_boundary(self):
        detail = START_DETAIL + " envelope=message report=setup_shim"
        cleanup = CLEANUP_DETAIL + " phase=readback_name_absence"
        output = self.failure_frame("captured", start_detail=detail, cleanup_detail=cleanup)
        size = len(output.encode()) + 1  # fake Cargo supplies the final LF
        self.assert_shm_projection(output, (detail, cleanup), preamble_bytes=1_048_576 - size)
        over_cap = self.assert_shm_projection(output, preamble_bytes=1_048_577 - size)
        self.assertNotIn(START, over_cap.stderr)

    def test_start_projects_only_the_exact_failed_request(self):
        prefix = "DOCKERLENS_NATIVE_CHECK: shm_size_seed\n"
        marker = "DOCKERLENS_NATIVE_SHM_START: case=one_mib_plus_byte role=rendered status=500 reason=resource_unavailable"
        window = " begin_monotonic_us=1000 end_monotonic_us=1050"
        panic = (f"\nthread '{SELECTED}' (456) panicked at src/native_shm_size_tests.rs:123:9:\n"
                 "shm START requires HTTP 204\n"
                 "DOCKERLENS_NATIVE_CHECK: shm_size_cleanup\nPRIVATE_SHM_CANARY\n" + FAILED)
        for line in (marker, marker.replace("500 reason=resource_unavailable", "418 reason=unknown")):
            result = self.wrapper(prefix + line + "\n" + panic, 101)[0]
            self.assertEqual(result.returncode, 1)
            self.assertIn(line, result.stderr.splitlines())
            self.assertNotIn("PRIVATE_SHM_CANARY", result.stdout + result.stderr)

        for output, status, padding in (
            (prefix + marker + "\n" + marker + "\n" + panic, 101, 0),
            (prefix.replace("seed", "effects") + marker + "\n" + panic, 101, 0),
            (prefix + marker.replace("500", "204") + "\n" + panic, 101, 0),
            (prefix + marker.replace("500", "301") + "\n" + panic, 101, 0),
            (prefix + marker.replace("500", "600") + "\n" + panic, 101, 0),
            (prefix + marker.replace("500", "65535") + "\n" + panic, 101, 0),
            (prefix + marker.replace("rendered", "render<NUL>ed") + "\n" + panic, 101, 0),
            (prefix + marker + "\n" + panic.replace("HTTP 204", "different"), 101, 0),
            (prefix + marker + "\n" + panic.replace(SELECTED, "other_test"), 101, 0),
            (prefix + marker + " PRIVATE_SHM_CANARY\n" + panic, 101, 0),
            (prefix + marker + "\n" + panic, 124, 0),
            (prefix + marker + "\n" + panic, 101, 1_048_576),
            (prefix + marker + window + "\n" + panic, 101, 0),
            (prefix + marker + "\nPRIVATE_SHM_CANARY" + panic, 101, 0),
        ):
            result = self.wrapper(output, status, padding=padding)[0]
            self.assertEqual(result.returncode, 1)
            for value in ("DOCKERLENS_NATIVE_SHM_START", "PRIVATE_SHM_CANARY", "null byte"):
                self.assertNotIn(value, result.stdout + result.stderr)

    def test_direct_idle_command_keeps_one_start_on_the_same_owned_id(self):
        source = self.source()
        for text in ('const SHM_COMMAND: [&str; 2] = ["sleep", "180"]', 'args.extend(SHM_COMMAND.map(String::from))',
                     'command: ImageCommand::Exec( SHM_COMMAND',
                     '"Cmd":["sleep","180"]', 'value["Config"]["Cmd"] == json!(SHM_COMMAND)',
                     'value["Path"] == "sleep" && value["Args"] == json!(["180"])'):
            self.assertIn(text, source)
        start, guard = source.split("fn start_shm(", 1)[1].split("fn assert_shm_started(", 1)
        guard = guard.split("#[test]", 1)[0]
        self.assertIn('let id = run.ids[index].as_deref().unwrap()', start)
        self.assertIn('format!("/v{}/containers/{id}/start", run.api)', start)
        request = 'run.api_with_error_body("POST", &path, None, false, read)'
        self.assertEqual(start.count('run.api_with_error_body("POST", &path, None, false,'), 1)
        self.assertIn('let read = diagnostic.observe(run, index, &mut observation);', start)
        stock_row = (
            'let reason = diagnostic.start_result(status, observation); diagnostic.start_row(format_args!( '
            '"DOCKERLENS_NATIVE_SHM_START: case={case} role={role} status={status} reason={reason}" ));'
        )
        self.assertLess(start.index(request), start.index(stock_row))
        self.assertLess(start.index(stock_row), start.index('assert_shm_started(status);'))
        self.assertIn('status: u16) { assert!(status == 204, "shm START requires HTTP 204"); }', guard)
        self.assertTrue(self.start_panic().endswith(":234:5:"))
        self.assertIn("fn start_row(&self, row: std::fmt::Arguments<'_>) "
                      "{ emit_shm_row(row, self.selected); }", source)
        self.assertIn('catch_unwind(std::panic::AssertUnwindSafe(||', source)
        self.assertIn('start_shm(&run, index, &mut diagnostic); let configured = configured_shm', source)

    def test_finite_cases_use_borrowed_eight_slot_ownership_and_once_only_cleanup(self):
        source = self.source()
        self.assertRegex(source, r'\("omitted", None\).*\("one_mib", Some\(1_048_576\)\).*\("two_mib", Some\(2_097_152\)\)')
        for text in ('run.ids = vec![None; OWNER_SLOTS]', 'run.attempted = vec![false; OWNER_SLOTS]',
                     'let owner = BoundOuterCleanupOwner::bind(&run)', 'image_snapshot(&run)',
                     'outer_context(&run)', '!run.image_attempted && run.derived_id.is_none()'):
            self.assertIn(text, source)
        self.assertEqual(source.count('shm_cleanup_with_phase,'), 1)
        self.assertIn('finish_shm_cleanup( &mut run, diagnostic.selected, '
                      '|| eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_cleanup"), shm_cleanup_with_phase, )', source)
        cleanup_entry = source.split('fn shm_cleanup_with_phase(', 1)[1].split('impl<T:', 1)[0]
        self.assertIn('let mut io = ShmCleanup::new(run, required("NATIVE_OUTER_CONTAINER_ID"), NativeShmCleanup); '
                      'io.execute(run)', cleanup_entry)
        execute = source.split('fn execute(&mut self, run: &mut HealthRun)', 1)[1].split('fn byte_room(', 1)[0]
        self.assertEqual(execute.count('cleanup_range_with_io('), 1)
        self.assertIn('cleanup_range_with_io(run, 0..OWNER_SLOTS, |_| false, None, |_| {}, Some(self))', execute)
        finish, first_failure = source.split('fn finish_shm_cleanup(', 1)[1].split('fn first_shm_failure', 1)
        self.assertEqual(finish.count('|| cleanup(run)'), 1)
        self.assertLess(finish.index('let marker = std::panic::catch_unwind(std::panic::AssertUnwindSafe(marker));'),
                        finish.index('|| cleanup(run)'))
        self.assertIn('(marker, disposition, phase, lookup_failure)', finish)
        self.assertIn('work.and_then(|value| marker.map(|()| value))', first_failure.split('#[test]', 1)[0])
        self.assertNotIn('cleanup(&mut run)', source)
        self.assertNotIn('run.cleanup()', source)
        self.assertNotIn('derive_image(', source)
        self.assertNotIn('impl Drop', source)
        cleanup = source.index('let (marker, disposition, phase, lookup_failure) = finish_shm_cleanup(')
        terminal = source.index('terminal_cleanup(&mut run, &owner, disposition)')
        emission = source.index('emit_shm_row(format_args!("{row}"), true)', terminal)
        prioritize = source.index('let result = first_shm_failure(result, marker)', emission)
        verified = source.index('require_verified_result(result, disposition)')
        publication = source.index('target.publish_before(&proof, run.borrowed_final_cutoff())')
        self.assertLess(source.index('Some(BorrowedOwnerPhase::Work)'),
                        source.index('let owner = BoundOuterCleanupOwner::bind(&run)'))
        self.assertLess(source.index('Some(BorrowedOwnerPhase::Cleanup(cleanup_started))'), cleanup)
        self.assertLess(cleanup, terminal)
        self.assertLess(terminal, emission)
        self.assertLess(emission, prioritize)
        self.assertLess(prioritize, verified)
        for snapshot in ('let before_calls = run.calls.get()', 'let before_bytes = run.bytes.get()'):
            self.assertLess(source.index(snapshot), cleanup)
        final_phase = source.index('run.begin_borrowed_final(Instant::now(), before_calls, before_bytes)')
        final_read = source.index('image_snapshot(&run) == image && outer_context(&run) == outer')
        self.assertLess(verified, final_phase)
        self.assertLess(final_phase, final_read)
        self.assertLess(final_read, publication)
        self.assertIn('CleanupDisposition::OuterTeardownRequired', source)
        self.assertIn('cleanup_calls == OWNER_SLOTS * 9', source)

    def test_cli_and_literal_requests_keep_omission_separate_from_native_default(self):
        source = self.source()
        create = source.split('fn create_shm(', 1)[1].split('fn configured_shm(', 1)[0]
        self.assertIn('if let Some(size) = authored', create)
        self.assertIn('args.extend(["--shm-size".into(), size.to_string()])', create)
        self.assertIn('body["HostConfig"]["ShmSize"] = json!(size)', create)
        self.assertIn('"HostConfig":{}', create)
        self.assertNotIn('"IpcMode"', create)
        self.assertEqual(create.count('run.attempted[index] = true'), 2)
        self.assertLess(create.index('run.attempted[index] = true'), create.index('let bytes = docker(run, &args)'))
        self.assertIn('request == json!({"method":"POST","path":path,"body":body})', create)
        self.assertIn('measured[0].capacity == measured[1].capacity', source)
        self.assertIn('measured[0].capacity >= CONTROL_BYTES', source)
        self.assertIn('const CONTROL_BYTES: u64 = 3_145_728', source)
        self.assertNotIn('67_108_864', source)
        self.assertNotIn('67108864', source)

    def test_independent_effects_keep_all_eight_canaries_and_private_ipc_live(self):
        source = self.source()
        for text in ('stat -f -c %T /dev/shm', 'stat -f -c %S /dev/shm', 'stat -f -c %b /dev/shm',
                     'readlink /proc/self/ns/ipc', 'namespaces.insert(observed.ipc)',
                     'value["HostConfig"]["IpcMode"] == "private"',
                     'No space left on device', 'cmp /dev/shm/dl-shm-payload -',
                     'stat -c %s /dev/shm/dl-shm-payload', 'own_value_retained_after_all_eight_seeds'):
            self.assertIn(text, source)
        self.assertLess(source.index('measured.push(observed)'), source.index('effect_shm(&run, index, observed)'))
        self.assertIn('test ! -e /dev/shm/dl-shm-canary', source)
        self.assertIn('test ! -L /dev/shm/dl-shm-canary', source)
        self.assertIn('test ! -L /dev/shm/dl-shm-payload', source)
        self.assertIn('if failure=$(dd ', source)
        self.assertIn('if authored.is_some()', source)

    def assert_shm_configured_inspect_is_read_only(self, source):
        helper = source.split('fn configured_shm(', 1)[1].split('fn seed_shm(', 1)[0].strip()
        read = ('run: &HealthRun, index: usize, image: &Value) -> u64 { '
                'let id = run.ids[index].as_deref().unwrap(); let (status, value) = run.inspect(id, false); ')
        predicates = (
            'status == 200 && owned(run, &value, index, Some(id))',
            'value["Image"] == image["id"] && value["Config"]["Cmd"] == json!(SHM_COMMAND)',
            'value["Config"]["Entrypoint"].is_null() || value["Config"]["Entrypoint"] == json!([])',
            'value["Path"] == "sleep" && value["Args"] == json!(["180"])',
            'running(&value)',
            'value["Mounts"].as_array().is_some_and(Vec::is_empty)',
            'value["HostConfig"]["IpcMode"] == "private"',
        )
        checks = ''.join(rf'assert!\( {re.escape(predicate)}, "[^"]+" \); ' for predicate in predicates)
        size = ('let size = value["HostConfig"]["ShmSize"] .as_u64() '
                '.filter(|size| *size > 0 && *size <= i64::MAX as u64) '
                '.unwrap_or_else(|| panic!("positive native shm size")); ')
        authored = re.escape('CASES[index / 2].1.is_none_or(|authored| size == authored)')
        self.assertRegex(helper, rf'^{re.escape(read)}{checks}{re.escape(size)}'
                                 rf'assert!\( {authored}, "[^"]+" \); size \}}$')

    def assert_two_pass_seed_schedule(self, source):
        self.assertIn('const CASES: [(&str, Option<u64>); 4] = [ ("omitted", None), '
                      '("one_mib", Some(1_048_576)), ("two_mib", Some(2_097_152)), '
                      '("one_mib_plus_byte", Some(1_048_577)), ];', source)
        self.assertIn('const OWNER_SLOTS: usize = CASES.len() * 2;', source)
        self.assert_shm_configured_inspect_is_read_only(source)
        # The checked pass and the helper declaration own both references.
        self.assertEqual(len(re.findall(r'\bseed_shm\b', source)), 2, 'seed outside the ordered pass')
        live = source.split(f'fn {TEST}()', 1)[1].split('#[test]', 1)[0]
        self.assertIn('run.names = CASES .into_iter() .flat_map(|(case, _)| { '
                      '["oracle", "rendered"].map(|role| format!("dl-shm-{}-{case}-{role}", run.run)) '
                      '}) .collect();', live)
        seed_marker = f'eprintln!("{SEED}");'
        effects_marker = 'eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_effects");'
        self.assertEqual(live.count(seed_marker), 1)
        self.assertEqual(live.count(effects_marker), 1)
        _, _, work = live.partition(seed_marker)
        passes, _, effects = work.partition(effects_marker)
        expected = """
            let mut configured_sizes = Vec::new();
            for index in 0..OWNER_SLOTS {
                create_shm(&mut run, index);
                start_shm(&run, index, &mut diagnostic);
                let configured = configured_shm(&run, index, &image);
                configured_sizes.push(configured);
            }
            for (index, &configured) in configured_sizes.iter().enumerate() {
                let observed = seed_shm(&run, index);
                assert!(
                    expected_capacity(configured, observed.unit, CASES[index / 2].0)
                        == Some(observed.capacity),
                    "configured and measured shm capacity match the exact case"
                );
                assert!(
                    namespaces.insert(observed.ipc),
                    "eight distinct private IPC namespaces"
                );
                measured.push(observed);
            }
            assert!(
                measured[0].capacity == measured[1].capacity && measured[0].capacity >= CONTROL_BYTES,
                "observed comparative omission default"
            );
        """
        self.assertEqual(passes.strip(), re.sub(r'\s+', ' ', expected).strip())
        effect_loop = effects.split('eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_capture");', 1)[0]
        before_receipt, _, receipt = effect_loop.partition('containers.push(json!({')
        expected_effects = """
            let mut cases = Vec::new();
            for (case, (name, authored)) in CASES.into_iter().enumerate() {
                let mut containers = Vec::new();
                for (role_index, role) in ["oracle", "rendered"].into_iter().enumerate() {
                    let index = 2 * case + role_index;
                    let observed = &measured[index];
                    effect_shm(&run, index, observed);
                    assert!(
                        configured_shm(&run, index, &image) == configured_sizes[index],
                        "stable native shm size after effects"
                    );
        """
        self.assertEqual(before_receipt.strip(), re.sub(r'\s+', ' ', expected_effects).strip())
        _, _, after_receipt = receipt.partition('}));')
        self.assertEqual(after_receipt.strip(),
                         '} cases.push(json!({"case":name,"authored_size_bytes":authored,"containers":containers})); }')
        for call, count in (('create_shm(', 1), ('start_shm(', 1), ('configured_shm(', 2), ('effect_shm(', 1)):
            self.assertEqual(live.count(call), count, call)

    def test_seed_pass_starts_only_after_all_eight_owned_starts_and_configured_reads(self):
        self.assert_two_pass_seed_schedule(self.source())

    def test_two_pass_seed_schedule_refuses_order_and_barrier_regressions(self):
        source = self.source()
        start = source.index(f'fn {TEST}()')
        end = source.index('#[test]', start)
        live = source[start:end]
        for old, new in (
            ('configured_sizes.push(configured); } for (index, &configured) in configured_sizes.iter().enumerate() {',
             'configured_sizes.push(configured);'),
            (f'eprintln!("{SEED}");', f'seed_shm(&run, 0); eprintln!("{SEED}");'),
            ('for index in 0..OWNER_SLOTS {', 'for index in 0..OWNER_SLOTS - 1 {'),
            ('for index in 0..OWNER_SLOTS {', 'for index in (0..OWNER_SLOTS).rev() {'),
            ('["oracle", "rendered"].map(|role|', '["rendered", "oracle"].map(|role|'),
            ('let configured = configured_shm(&run, index, &image);', 'let configured = 1;'),
            ('start_shm(&run, index, &mut diagnostic); let configured = configured_shm(&run, index, &image);',
             'let configured = configured_shm(&run, index, &image); start_shm(&run, index, &mut diagnostic);'),
            ('in configured_sizes.iter().enumerate() {', 'in configured_sizes.iter().enumerate().skip(1) {'),
            ('in configured_sizes.iter().enumerate() {', 'in configured_sizes.iter().enumerate().rev() {'),
            ('let observed = seed_shm(&run, index);', 'let observed = seed_shm(&run, 0);'),
            ('expected_capacity(configured, observed.unit, CASES[index / 2].0)',
             'expected_capacity(configured_sizes[0], observed.unit, CASES[index / 2].0)'),
            ('measured.push(observed);', 'effect_shm(&run, index, &observed); measured.push(observed);'),
            ('for (case, (name, authored)) in CASES.into_iter().enumerate() {',
             'for (case, (name, authored)) in CASES.into_iter().take(3).enumerate() {'),
            ('for (role_index, role) in ["oracle", "rendered"].into_iter().enumerate() {',
             'for (role_index, role) in ["oracle", "rendered"].into_iter().take(1).enumerate() {'),
        ):
            with self.subTest(mutation=new):
                self.assertEqual(live.count(old), 1)
                with self.assertRaises(AssertionError):
                    self.assert_two_pass_seed_schedule(source[:start] + live.replace(old, new) + source[end:])

    def test_seed_schedule_refuses_mutating_or_unchecked_setup_helpers(self):
        source = self.source()
        for old, new in (
            ('size } fn seed_shm(', 'let _early = seed_shm(run, index); size } fn seed_shm('),
            ('assert!( running(&value), "running shm fixture without OOM or restart" );',
             'assert!( true, "running shm fixture without OOM or restart" );'),
            ('bind(run, index, id); return; } let container',
             'bind(run, index, id); let _early = seed_shm(run, index); return; } let container'),
        ):
            with self.subTest(mutation=new):
                self.assertEqual(source.count(old), 1)
                with self.assertRaises(AssertionError):
                    self.assert_two_pass_seed_schedule(source.replace(old, new))

    def test_one_batched_product_capture_charges_before_io_and_checks_decoded_evidence(self):
        source = self.source()
        capture = source.split('fn acquire_shm(', 1)[1].split('#[test]', 1)[0]
        self.assertEqual(capture.count('let capture = acquire('), 1)
        self.assertIn('const ACQUISITION_CALLS: usize = 16', source)
        self.assertIn('const ACQUISITION_BYTES: usize = 512 * 1024', source)
        for text in ('run.calls.set(calls)', 'run.bytes.set(bytes)'):
            self.assertLess(capture.index(text), capture.index('let capture = acquire('))
        for text in ('Selector::ContainerIds(selected)', 'max_selected_resources: 6', 'max_expansions: 8',
                     'max_response_bytes: 128 * 1024', 'max_total_bytes: ACQUISITION_BYTES',
                     'elapsed.min(Duration::from_secs(10))', 'run.acquisition_remaining()',
                     'capture.selected_roots().len() == 6', 'capture.route() == CaptureRoute::ExplicitUnixSocket',
                     'exchange.status().code() == 200', 'exchange.api_version()', 'decode_capture(&capture)',
                     'decoded.containers.len() == 6', 'seen.insert(index)', 'Availability::Present',
                     'Origin::Effective', 'Origin::RuntimeAssigned', 'measured[index].capacity',
                     'decoded.version.daemon.observation_id == capture.observation_id()'):
            self.assertIn(text, capture)
        self.assertIn('if run.lane.starts_with("debian11-") { 41 } else { 49 }', capture)
        self.assertIn('"byte_scope":"decoded_response_bodies_only"', capture)
        self.assertIn('"actual_wire_bytes":"not_measured"', capture)
        transport = (ROOT / "src/acquisition.rs").read_text()
        self.assertIn('const MAX_HEADER_BYTES: usize = 16 * 1024', transport)
        self.assertIn('wire.line(64)?', transport)
        self.assertIn('wire.line(MAX_HEADER_BYTES)?', transport)

    def assert_shm_accounting_never_resets(self, source):
        for counter in ('calls', 'bytes'):
            self.assertNotRegex(source, rf'\brun\s*\.\s*{counter}\s*\.\s*set\s*\(\s*0\s*\)',
                                f'SHM {counter} counter reset')

        self.assertNotRegex(source, r'\brun\s*\.\s*deadline\s*(?:[+*/%&|^-]|<<|>>)?=(?!=)',
                            'SHM deadline assignment')

    def test_appended_shm_budget_resets_are_refused(self):
        source = (ROOT / 'src/native_shm_size_tests.rs').read_text()
        for statement, reason in (
            ('run.calls.set(0);', 'SHM calls counter reset'),
            ('run.bytes.set(0);', 'SHM bytes counter reset'),
            ('run.deadline = now + Duration::from_secs(60);', 'SHM deadline assignment'),
        ):
            with self.subTest(statement=statement):
                appended = f'\nfn appended_budget_regression(run: &mut HealthRun, now: Instant) {{\n    {statement}\n}}\n'
                with self.assertRaisesRegex(AssertionError, reason):
                    self.assert_shm_accounting_never_resets(source + appended)

    def test_original_budgets_remain_closed_and_initial_context_is_separate(self):
        raw_source = (ROOT / 'src/native_shm_size_tests.rs').read_text()
        source = re.sub(r'\s+', ' ', raw_source)
        parent = (ROOT / "src/native_health_metadata_tests.rs").read_text()
        for text in ('const MAX_CALLS: usize = 400', 'const MAX_BYTES: usize = 4 * 1024 * 1024',
                     'const CLEANUP_CALLS: usize = 100', 'const CLEANUP_BYTES: usize = 2 * 1024 * 1024'):
            self.assertIn(text, parent)
        self.assertIn('outer_backend.final_snapshot_room(calls, bytes, 2)', source)
        self.assertIn('cleanup_elapsed <= Duration::from_secs(46)', source)
        self.assertIn('started.elapsed() <= Duration::from_secs(180)', source)
        self.assertIn('"accounting":"separate_existing_bound"', source)
        self.assertIn('"max_requests":16,"max_total_bytes":2*1024*1024,"max_elapsed_seconds":15', source)
        self.assertIn('const SHM_CLEANUP_BYTES: usize = 737_280;', source)
        self.assertIn('needed <= SHM_CLEANUP_BYTES', source)
        self.assert_shm_accounting_never_resets(raw_source)

    def test_proof_is_private_source_only_and_closed_diagnostics_have_no_dynamic_payload(self):
        source = self.source()
        self.assertIn('ProofTarget::new_for("NATIVE_SHM_SIZE_PROOF_PATH", FILENAME)', source)
        self.assertIn('"NATIVE_SHM_SIZE_CANDIDATE_SHA", "NATIVE_SHM_SIZE_DEADLINE_EPOCH"', source)
        self.assertIn('"capability_admission":[],"catalogue_admission":false', source)
        markers = re.findall(r'eprintln!\("([^"]*)"\)', source)
        self.assertEqual(set(markers), {"DOCKERLENS_NATIVE_CHECK: shm_size_" + step
                                      for step in ("context", "seed", "effects", "capture", "cleanup", "proof")} | {"{row}"})
        self.assertEqual(source.count('eprintln!('), len(markers))
        self.assertIn('"DOCKERLENS_NATIVE_SHM_START: case={case} role={role} status={status} reason={reason}"', source)
        self.assertIn(f'"{START_DETAIL} envelope={{}} report={{}}"', source)
        self.assertIn(f'"{CLEANUP_DETAIL} phase={{}}"', source)
        self.assertIn('" lookup_failure={}"', source)
        self.assertNotIn('TargetCapabilityCatalog', source)
        self.assertIn('fn shm_measurement_refuses_partial_malformed_and_overflowing_effects()', source)
        reader = (ROOT / "scripts/native_shm_size_proof.py").read_text()
        self.assertIn('lambda proof, context: validate_shm_size_proof(proof, context, outer_backend=outer_backend)', reader)
        self.assertNotIn('subprocess', reader)
        catalogue = (ROOT / "src/reviewed_catalog.rs").read_text()
        for prefix in ("REVIEWED", "UPSTREAM"):
            selected = catalogue.split(f"const {prefix}_CAPABILITIES:", 1)[1].split('];', 1)[0]
            self.assertNotIn('Capability::ShmSize,', selected)


if __name__ == "__main__":
    unittest.main()
