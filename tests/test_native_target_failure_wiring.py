"""Verify the real wrapper's failure-only target diagnostic boundary offline."""

import os
from pathlib import Path
import sys
import tempfile
import unittest

from native_timeout_support import run_exact_fixture


ROOT = Path(__file__).resolve().parents[1]
PREFIX = "DOCKERLENS_NATIVE_TARGET_RENDER:"
TARGET = "native_target"
TEST = "live_target_render_matches_engine"
PHASE = "DOCKERLENS_NATIVE_CHECK: read_only_api"
NEXT_PHASE = "DOCKERLENS_NATIVE_CHECK: target_shape_network_attach"
BIND_PHASE = "DOCKERLENS_NATIVE_CHECK: target_shape_bind_rw"
AFTER_BIND_PHASE = "DOCKERLENS_NATIVE_CHECK: target_shape_volume_ro"
PANIC = f"thread '{TARGET}_tests::{TEST}' (123) panicked at src/native_target_tests.rs:157:5:"
PANIC_SITE = "DOCKERLENS_NATIVE_PANIC: source=native_target_tests line=157 column=5"
FAILED = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 461 filtered out;"
PASSED = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 461 filtered out;"
PRIVATE = "/private/runner/socket payload=synthetic-secret id=private-native-id"


class TargetFailureWiringTests(unittest.TestCase):
    def run_wrapper(self, lines, *, status=101, summary=FAILED, target=TARGET, test=TEST):
        with tempfile.TemporaryDirectory(prefix="dockerlens-target-diagnostic-") as directory:
            tools = Path(directory)
            cargo = tools / "cargo"
            selected = f"{target}_tests::{test}"
            output = "\n".join((*lines, summary))
            cargo.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "if '--list' in sys.argv:\n"
                f"    print({selected + ': test'!r})\n"
                "else:\n"
                f"    print({output!r})\n"
                f"    raise SystemExit({status})\n",
                encoding="utf-8",
            )
            cargo.chmod(0o700)
            captures = tools / "captures"
            captures.mkdir(mode=0o700)
            env = {
                "PATH": f"{tools}{os.pathsep}/usr/bin:/bin",
                "LC_ALL": "C",
                "TMPDIR": str(captures),
            }
            result = run_exact_fixture(
                ["/bin/bash", str(ROOT / "scripts/run-exact-native-test.sh"), target, test],
                env=env, capture_output=True, text=True, timeout=5, check=False,
            )
            self.assertEqual(list(captures.iterdir()), [])
            return result

    def test_malformed_binary_capture_refuses_before_reporting(self):
        diagnostic = f"{PREFIX} stage=tcp_read exit=exit_124"
        for status, summary in ((101, FAILED), (0, PASSED)):
            with self.subTest(status=status):
                result = self.run_wrapper(
                    [PHASE, diagnostic.replace("tcp_read", "tcp\x00_read"), PANIC, PRIVATE],
                    status=status, summary=summary,
                )
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertEqual(
                    result.stderr,
                    f"required native test {TARGET}::{TEST} failed (exit {status or 1})\n",
                )

    def test_completed_rendered_server_retires_before_the_remaining_effects(self):
        source = (ROOT / "src/native_target_tests.rs").read_text(encoding="utf-8")
        test = source.split("fn live_target_render_matches_engine()", 1)[1]
        ordered = (
            "probe_traffic(&target_id, 18090, 18091, true);",
            "read-only bind mount must reject a container write",
            'completed_rendered.expect("rendered exec-form healthcheck must become healthy")',
            "rendered_witness.retire_rendered",
            "target_shape_bind_rw",
            "target_shape_volume_ro",
            "target_shape_restart",
            'required("NATIVE_SHAPES_PATH")',
        )
        self.assertEqual(sorted(test.index(row) for row in ordered), [test.index(row) for row in ordered])
        marker = "DOCKERLENS_NATIVE_CHECK: target_shape_rendered_retire"
        result = self.run_wrapper([PHASE, marker, PANIC, PRIVATE])
        self.assertEqual(result.returncode, 1)
        self.assertIn(marker, result.stderr.splitlines())
        self.assertNotIn(PRIVATE, result.stderr)

    def test_start_failure_binds_the_actual_call_site_and_exit(self):
        prefix = "DOCKERLENS_NATIVE_TARGET_START:"
        for stage, role, exit_kind in (
            ("target_traffic", "source", "cli_nonzero"),
            ("target_shape_volume_ro_inspected", "volume_ro", "exit_125"),
        ):
            phase = f"DOCKERLENS_NATIVE_CHECK: {stage}"
            valid = f"{prefix} role={role} exit={exit_kind}"
            generic = ["DOCKERLENS_NATIVE_CHECK: target_start_runtime",
                       "DOCKERLENS_NATIVE_CHECK: target_start_reason_unclassified"]
            with self.subTest(role=role):
                result = self.run_wrapper([phase, *generic, valid, PANIC, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertIn(valid, result.stderr.splitlines())
                self.assertNotIn(PRIVATE, result.stderr)
                for lines in (
                    [*generic, valid, PANIC],
                    [phase, valid.replace(role, "unknown"), PANIC],
                    [phase, valid + f" {PRIVATE}", PANIC],
                    [phase, valid, valid, PANIC],
                    [phase, valid, PANIC, valid],
                    [phase, valid, PANIC.replace(TEST, "other_test")],
                    [phase, PANIC, valid],
                ):
                    result = self.run_wrapper(lines)
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn(prefix, result.stderr)
                    self.assertNotIn(PRIVATE, result.stderr)
                result = self.run_wrapper([phase, valid], status=0, summary=PASSED)
                self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_each_affected_call_emits_the_exact_closed_pair(self):
        for stage, exit_kind in (
            ("network_create", "http_bad_request"),
            ("volume_create", "http_forbidden"),
            ("container_create", "http_conflict"),
            ("network_lookup", "http_not_found"),
            ("volume_lookup", "http_server"),
            ("container_start", "http_rejected"),
            ("container_start", "connect"),
            ("container_start", "timeout"),
            ("container_start", "curl_nonzero"),
            ("container_start", "signal"),
            ("tcp_read", "exit_124"),
            ("tcp_read", "exit_125"),
            ("udp_send", "exit_126_or_127"),
            ("udp_send", "exit_137"),
            ("udp_read", "cli_nonzero"),
            ("udp_read", "signal"),
        ):
            with self.subTest(stage=stage, exit_kind=exit_kind):
                diagnostic = f"{PREFIX} stage={stage} exit={exit_kind}"
                result = self.run_wrapper([PHASE, diagnostic, PANIC, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertEqual(
                    result.stderr.splitlines(),
                    [f"required native test {TARGET}::{TEST} failed (exit 101)", PHASE,
                     diagnostic, PANIC_SITE, FAILED],
                )

    def test_refuses_near_matches_duplicates_and_cross_transport_labels(self):
        valid = f"{PREFIX} stage=tcp_read exit=exit_124"
        for diagnostic in (
            (" " + valid,), (valid + "\r",), (valid + " " + PRIVATE,),
            (f"{PREFIX} stage=bind_read exit=exit_124",),
            (f"{PREFIX} stage=container_start exit=exit_124",),
            (f"{PREFIX} stage=tcp_read exit=http_server",),
            (f"{PREFIX} stage=tcp_read exit=exit_139",),
            (f"{PREFIX} stage=tcp_read exit={PRIVATE}",),
            (valid, valid), (valid, valid + " " + PRIVATE),
        ):
            with self.subTest(diagnostic=diagnostic):
                result = self.run_wrapper([PHASE, *diagnostic, PANIC, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertNotIn(PREFIX, result.stderr)
                self.assertNotIn(PRIVATE, result.stderr)
                self.assertIn(PANIC_SITE, result.stderr)

    def test_writable_bind_projects_only_its_causal_http_operation(self):
        for operation, status in (
            ("create", "http_conflict"),
            ("inspect", "http_not_found"),
            ("start", "timeout"),
            ("start", "unexpected_status"),
        ):
            with self.subTest(operation=operation, status=status):
                diagnostic = f"{PREFIX} stage=bind_rw_{operation} exit={status}"
                result = self.run_wrapper([PHASE, NEXT_PHASE, BIND_PHASE, diagnostic, PANIC, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertEqual(
                    result.stderr.splitlines(),
                    [f"required native test {TARGET}::{TEST} failed (exit 101)", BIND_PHASE,
                     diagnostic, PANIC_SITE, FAILED],
                )

    def test_writable_bind_suppresses_wrong_phase_duplicate_and_private_rows(self):
        valid = f"{PREFIX} stage=bind_rw_inspect exit=http_not_found"
        render = f"{PREFIX} stage=container_start exit=http_server"
        for lines in (
            [BIND_PHASE, valid, PANIC],
            [PHASE, valid, PANIC],
            [PHASE, render, BIND_PHASE, PANIC],
            [PHASE, BIND_PHASE, render, PANIC],
            [PHASE, BIND_PHASE, BIND_PHASE, valid, PANIC],
            [PHASE, BIND_PHASE, valid, AFTER_BIND_PHASE, PANIC],
            [PHASE, BIND_PHASE, valid, PANIC, valid],
            [PHASE, BIND_PHASE, valid, PANIC.replace(TEST, "other_test")],
            [PHASE, BIND_PHASE, valid.replace("http_not_found", "exit_125"), PANIC],
            [PHASE, BIND_PHASE, valid + " " + PRIVATE, PANIC],
        ):
            with self.subTest(lines=lines):
                result = self.run_wrapper([*lines, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertNotIn(PREFIX, result.stderr)
                self.assertNotIn(PRIVATE, result.stderr)
        result = self.run_wrapper([PHASE, BIND_PHASE, valid], status=0, summary=PASSED)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, f"required native test passed: {TARGET}::{TEST}\n")

    def test_tcp_125_projects_only_closed_stderr_categories(self):
        prefix = f"{PREFIX} stage=tcp_read exit=exit_125 stderr="
        for category in ("empty", "unavailable", "unclassified", "inner_socket", "oci_create",
                         "oci_start", "oci_exec", "containerd_task", "daemon_response"):
            with self.subTest(category=category):
                diagnostic = prefix + category
                result = self.run_wrapper([PHASE, diagnostic, PANIC, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertEqual(result.stderr.splitlines(),
                                 [f"required native test {TARGET}::{TEST} failed (exit 101)", PHASE,
                                  diagnostic, PANIC_SITE, FAILED])
        for diagnostic in (prefix + "oci_create " + PRIVATE, prefix + "other",
                           prefix.replace("tcp_read", "udp_send") + "oci_create",
                           prefix.replace("exit_125", "exit_124") + "oci_create",
                           prefix.replace("exit_125", "http_server") + "oci_create"):
            with self.subTest(diagnostic=diagnostic):
                result = self.run_wrapper([PHASE, diagnostic, PANIC, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertNotIn(PREFIX, result.stderr)
                self.assertNotIn(PRIVATE, result.stderr)
        result = self.run_wrapper([PHASE, prefix + "oci\x00_create", PANIC])
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, f"required native test {TARGET}::{TEST} failed (exit 101)\n")

    def test_tcp_oci_create_details_are_closed_and_causal(self):
        base = f"{PREFIX} stage=tcp_read exit=exit_125 stderr=oci_create"
        for detail in (
            "stage1_eagain", "stage2_eagain", "stage1_permission", "stage2_permission",
            "final_pid_pipe_eof", "final_pid_pipe_reset", "init_pipe_eof", "init_pipe_reset",
            "resource_unavailable", "file_descriptors", "memory", "storage", "permission",
            "invalid_argument",
        ):
            with self.subTest(detail=detail):
                diagnostic = f"{base} detail={detail}"
                result = self.run_wrapper([PHASE, diagnostic, PANIC, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertEqual(result.stderr.splitlines(),
                                 [f"required native test {TARGET}::{TEST} failed (exit 101)", PHASE,
                                  diagnostic, PANIC_SITE, FAILED])
        valid = f"{base} detail=init_pipe_eof"
        for lines in (
            [PHASE, base + " detail=" + PRIVATE, PANIC],
            [PHASE, valid + " " + PRIVATE, PANIC],
            [PHASE, base + " detail=stage3_eagain", PANIC],
            [PHASE, valid.replace("oci_create", "oci_start"), PANIC],
            [PHASE, valid.replace("tcp_read", "udp_send"), PANIC],
            [PHASE, valid.replace("exit_125", "exit_124"), PANIC],
            [PHASE, base, valid, PANIC],
            [PHASE, valid, NEXT_PHASE, PANIC],
            [PHASE, PANIC, valid],
        ):
            with self.subTest(lines=lines):
                result = self.run_wrapper([*lines, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertNotIn(PREFIX, result.stderr)
                self.assertNotIn(PRIVATE, result.stderr)

    def test_suppresses_wrong_phase_panic_test_and_success(self):
        diagnostic = f"{PREFIX} stage=container_start exit=http_server"
        for lines in (
            [diagnostic, PANIC], [PHASE, NEXT_PHASE, diagnostic, PANIC],
            [PHASE, NEXT_PHASE, PHASE, diagnostic, PANIC],
            [PHASE, diagnostic, NEXT_PHASE, PANIC], [PHASE, PANIC, diagnostic],
            [PHASE, diagnostic], [PHASE, "thread 'other' panicked at private.rs:1:1:",
                                 diagnostic, PANIC],
        ):
            with self.subTest(lines=lines):
                result = self.run_wrapper([*lines, PRIVATE])
                self.assertEqual((result.returncode, result.stdout), (1, ""))
                self.assertNotIn(PREFIX, result.stderr)
                self.assertNotIn(PRIVATE, result.stderr)
        for target, test in ((TARGET, "different_target_test"),
                             ("native_network", "live_network_render_matches_engine")):
            with self.subTest(target=target, test=test):
                result = self.run_wrapper([PHASE, diagnostic, PANIC, PRIVATE],
                                          target=target, test=test)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(PREFIX, result.stdout + result.stderr)
        result = self.run_wrapper([PHASE, diagnostic, PRIVATE], status=0, summary=PASSED)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, f"required native test passed: {TARGET}::{TEST}\n")
