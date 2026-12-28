"""Runner causality, ownership markers and private-suffix projection controls."""

import os
import shlex
import tempfile
import unittest

from native_timeout_support import run_exact_fixture
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORK = "DOCKERLENS_NATIVE_ATTACHMENT_WORK: role=oracle stage=primary_unique_dns"
CLEANUP = "DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: origin=role role=oracle operation=ownership slot=server"
SECRET = "PRIVATE_ATTACHMENT_CANARY"


class NetworkAttachmentWiringTests(unittest.TestCase):
    def run_fake(self, lines, *, target="native_network_attachment",
                 name="live_network_attachments_match_engine", success=False, summary_ok=False):
        selected = f"{target}_tests::{name}"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cargo = root / "cargo"
            summary = ("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;"
                       if success or summary_ok else
                       "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 2 filtered out;")
            cargo.write_text("#!/usr/bin/env bash\n"
                             f'if [[ " $* " == *" --list "* ]]; then echo "{selected}: test"; exit 0; fi\n'
                             + "".join(f"printf '%s\\n' {shlex.quote(line)}\n" for line in [*lines, summary])
                             + f"exit {0 if success else 101}\n")
            cargo.chmod(0o700)
            return run_exact_fixture(["bash", str(ROOT / "scripts/run-exact-native-test.sh"), target, name],
                                  env={**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"]},
                                  capture_output=True, text=True, timeout=10, check=False)

    def test_each_role_failure_survives_cleanup_without_native_output(self):
        for stage in ("context", "oracle", "rendered"):
            with self.subTest(stage=stage):
                result = self.run_fake([
                    f"DOCKERLENS_NATIVE_CHECK: network_attachment_{stage}",
                    f"DOCKERLENS_NATIVE_CHECK: network_attachment_{stage} {SECRET}",
                    "DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup",
                    "DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup_unverified",
                ])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"DOCKERLENS_NATIVE_CHECK: network_attachment_{stage}\n", result.stderr)
                self.assertIn("DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup_unverified\n", result.stderr)
                self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_specific_first_work_and_cleanup_survive_later_generic_markers(self):
        result = self.run_fake([
            "DOCKERLENS_NATIVE_CHECK: network_attachment_oracle", WORK, CLEANUP,
            "DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup",
            "DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup_unverified",
            "DOCKERLENS_NATIVE_CHECK: network_attachment_oracle",
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr.count(WORK + "\n"), 1)
        self.assertEqual(result.stderr.count(CLEANUP + "\n"), 1)
        self.assertIn("test result: FAILED. 0 passed; 1 failed;", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_context_oracle_rendered_and_effect_boundaries_remain_distinct(self):
        for role, stage in (("context", "acquisition"), ("oracle", "primary_unique_dns"),
                            ("rendered", "secondary_shared_http"), ("rendered", "outer_readback")):
            marker = f"DOCKERLENS_NATIVE_ATTACHMENT_WORK: role={role} stage={stage}"
            with self.subTest(role=role, stage=stage):
                result = self.run_fake([marker])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(marker + "\n", result.stderr)
                self.assertNotIn("DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP:", result.stderr)

    def test_cleanup_only_failures_never_fabricate_work_and_cover_all_caught_categories(self):
        for origin in ("role", "terminal", "drop"):
            for operation in ("outer_ownership", "inspect", "status", "ownership", "delete", "name_absence", "id_absence"):
                slot = "none" if operation == "outer_ownership" else "secondary_peer"
                marker = (f"DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: origin={origin} role=rendered "
                          f"operation={operation} slot={slot}")
                with self.subTest(origin=origin, operation=operation):
                    result = self.run_fake([
                        "DOCKERLENS_NATIVE_CHECK: network_attachment_rendered", marker,
                        "DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup_unverified",
                    ])
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(marker + "\n", result.stderr)
                    self.assertNotIn("DOCKERLENS_NATIVE_ATTACHMENT_WORK:", result.stderr)

    def test_malformed_duplicate_conflicting_or_private_records_invalidate_whole_family(self):
        bad_records = [
            WORK + " " + SECRET, " " + WORK, WORK.replace("oracle", SECRET),
            "\x1b[31m" + WORK, "\r" + WORK, "\x01" + WORK, SECRET + ": " + WORK,
            "\x1b[31m" + CLEANUP, "\r" + CLEANUP, "\x01" + CLEANUP,
            WORK.replace("primary_unique_dns", "deadline"), WORK.replace("role=oracle", "role=context"),
            WORK.replace("WORK:", "WORK_EXTRA:"), WORK.replace("WORK:", "UNKNOWN:"),
            WORK.replace("role=oracle stage=primary_unique_dns", "stage=primary_unique_dns role=oracle"),
            CLEANUP + " id=" + SECRET, CLEANUP.replace("origin=role", "origin=" + SECRET),
            CLEANUP.replace("operation=ownership", "operation=" + SECRET),
            CLEANUP.replace("slot=server", "slot=" + SECRET),
        ]
        extra_records = [[bad] for bad in bad_records] + [
            [WORK], [CLEANUP], [WORK.replace("oracle", "rendered")],
            [CLEANUP.replace("origin=role", "origin=drop")],
        ]
        for extra in extra_records:
            with self.subTest(extra=extra):
                result = self.run_fake([WORK, CLEANUP, *extra])
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("DOCKERLENS_NATIVE_ATTACHMENT_", result.stdout + result.stderr)
                self.assertNotIn(SECRET, result.stdout + result.stderr)
                self.assertIn("test result: FAILED.", result.stderr)

    def test_exact_test_only_and_unrelated_marker_compatibility(self):
        for target, name in (("native_network_attachment", "other_ignored_test"),
                             ("native_target", "live_standalone_target_matches_engine")):
            with self.subTest(target=target):
                result = self.run_fake([WORK, CLEANUP, "DOCKERLENS_NATIVE_CHECK: target_daemon_uid"],
                                       target=target, name=name)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("DOCKERLENS_NATIVE_ATTACHMENT_", result.stdout + result.stderr)
                self.assertIn("DOCKERLENS_NATIVE_CHECK: target_daemon_uid\n", result.stderr)

    def test_diagnostics_do_not_change_native_status_or_numeric_success_requirement(self):
        success = self.run_fake([WORK, CLEANUP], success=True)
        self.assertEqual(success.returncode, 0, success.stderr)
        self.assertNotIn("DOCKERLENS_NATIVE_ATTACHMENT_", success.stdout + success.stderr)
        failed = self.run_fake([WORK + " " + SECRET], summary_ok=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn("DOCKERLENS_NATIVE_ATTACHMENT_", failed.stdout + failed.stderr)
        self.assertNotIn(SECRET, failed.stdout + failed.stderr)
        self.assertNotIn("required native test passed:", failed.stdout)

    def test_rich_server_delete_window_is_bound_to_the_authenticated_call(self):
        source = (ROOT / "src/native_network_attachment_tests.rs").read_text()
        timing = source.split("impl CaptureWindow {", 1)[1].split(
            "fn rich_disconnect_allowed", 1
        )[0]
        self.assertNotIn("rendered_delete_failure", timing)
        self.assertNotIn("first_failures", timing)
        capture = source.split("    fn capture(", 1)[1].split("    fn podman(", 1)[0]
        self.assertIn("window.term_after()", capture)
        self.assertEqual(capture.count('"--kill-after=0.25s"'), 1)
        reserve = capture.index("window.admits_spawn(|| self.remaining())")
        self.assertLess(capture.index("with_output_capacity(used, cap"), reserve)
        self.assertLess(reserve, capture.index("command.spawn()"))
        api = source.split("    fn api_with_window(", 1)[1].split("    fn inspect(", 1)[0]
        self.assertIn('"--max-time".into(),\n            window.curl_seconds().into(),', api)
        self.assertIn(
            "self.capture(window, false, 3, &args, input.as_deref(), 16 * 1024 + 8)", api
        )
        self.assertIn("self.route_allowed(method, path, body)", api)
        self.assertIn("output.status.success()", api)
        cleanup = source.split("    fn cleanup(&mut self, origin:", 1)[1].split(
            "impl Drop for Run", 1
        )[0]
        steps = (
            "self.authenticate(index, &value)",
            "CaptureWindow::cleanup_delete(self.rich, origin, &self.resources, index)",
            'assert_eq!(self.api_with_window(window, "DELETE", &path, None).0, 204)',
            "all &= removed;",
            "for _ in 0..2",
            "self.cleanup_uncertain |= !result;",
        )
        order = [cleanup.index(step) for step in steps]
        self.assertEqual(order, sorted(order))
        self.assertEqual(cleanup.count("self.api_with_window("), 1)
        self.assertIn('if r.network { "" } else { "?force=1" }', cleanup)
        self.assertNotIn("retry", cleanup)
        self.assertNotIn("/stop", cleanup)

    def test_rust_latch_wiring_preserves_original_limits_and_cleanup_attempts(self):
        source = (ROOT / "src/native_network_attachment_tests.rs").read_text()
        self.assertIn("self.cleanup(CleanupOrigin::Drop)", source)
        self.assertIn("self.cleanup(CleanupOrigin::Role)", source)
        self.assertIn("run.cleanup(CleanupOrigin::Terminal)", source)
        self.assertLess(source.index("run.record_work_failure();"), source.index("let cleaned = run.cleanup("))
        self.assertIn("self.work_site = None;", source)
        for operation in ("Inspect", "Status", "Ownership", "Delete", "NameAbsence", "IdAbsence"):
            self.assertIn(f"self.cleanup_stage(origin, CleanupOperation::{operation}, Some(index))", source)
        self.assertIn("self.work_calls <= 200", source)
        self.assertIn("self.cleanup_calls <= 160", source)
        self.assertIn(".min(Duration::from_secs(180))", source)
        self.assertNotIn("set_hook", source)
        self.assertNotIn("downcast", source)

TEST = "live_network_attachments_match_engine"
SELECTED = f"native_network_attachment_tests::{TEST}"
SOURCE = "native_network_attachment_tests"
PANIC = f"DOCKERLENS_NATIVE_PANIC: source={SOURCE}"
FAILURE = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 2 filtered out;"
CLEANUP_MARKER = "DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup"
TRANSPORT = f"DOCKERLENS_NATIVE_TRANSPORT: source={SOURCE}"
UNAVAILABLE_TRANSPORT = TRANSPORT + " phase=unavailable status=unavailable"


class NetworkAttachmentCausalSiteTests(unittest.TestCase):
    def runner(self, lines, status=101, test_name=TEST):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cargo = root / "cargo"
            cargo.write_text(
                "#!/usr/bin/env bash\n"
                'printf "%s\\n" "$*" >> "$FAKE_CALLS"\n'
                'if [[ " $* " == *" --list "* ]]; then printf "%s: test\\n" "$FAKE_SELECTED"; exit 0; fi\n'
                'printf "%s\\n" "$FAKE_OUTPUT"\n'
                'exit "$FAKE_STATUS"\n')
            cargo.chmod(0o700)
            result = run_exact_fixture(
                ["bash", str(ROOT / "scripts/run-exact-native-test.sh"),
                 "native_network_attachment", test_name],
                env={**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"],
                     "FAKE_CALLS": str(root / "calls"), "FAKE_OUTPUT": "\n".join(lines),
                     "FAKE_STATUS": str(status),
                     "FAKE_SELECTED": f"native_network_attachment_tests::{test_name}"},
                capture_output=True, text=True, timeout=10, check=False)
            calls = (root / "calls").read_text().splitlines()
            self.assertEqual(len(calls), 2)
            self.assertIn("--ignored --list", calls[0])
            self.assertIn(f"--ignored --exact native_network_attachment_tests::{test_name}", calls[1])
            self.assertEqual(result.stdout, "" if status else
                             f"required native test passed: native_network_attachment::{test_name}\n")
            self.assertNotIn(SECRET, result.stdout + result.stderr)
            return result

    def assert_unavailable(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(PANIC + " location=unavailable\n", result.stderr)
        self.assertNotIn(" line=", result.stderr)

    def test_first_causal_site_survives_later_panics_and_cleanup(self):
        for thread_id, line, column in (("", "321", "7"), (" (1234567890)", "999999", "9999")):
            with self.subTest(thread_id=thread_id):
                result = self.runner([
                    "DOCKERLENS_NATIVE_CHECK: network_attachment_rendered",
                    f"thread '{SELECTED}'{thread_id} panicked at src/{SOURCE}.rs:{line}:{column}:",
                    f"assertion failed: left={SECRET} right=daemon-response",
                    f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:654:8:",
                    CLEANUP_MARKER, CLEANUP_MARKER + "_unverified",
                    f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:999:9:", FAILURE,
                ])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertIn("DOCKERLENS_NATIVE_CHECK: network_attachment_rendered\n", result.stderr)
                self.assertIn(CLEANUP_MARKER + "_unverified\n", result.stderr)
                self.assertEqual([entry for entry in result.stderr.splitlines() if entry.startswith(PANIC)],
                                 [f"{PANIC} line={line} column={column}"])
                self.assertNotIn(SELECTED + "'", result.stderr)
                self.assertNotIn("daemon-response", result.stderr)

    def test_unverifiable_first_panic_never_becomes_later_selected_site(self):
        headers = [
            f"thread '{SECRET}' panicked at src/{SOURCE}.rs:12:4:",
            f"thread '{SELECTED}' panicked at /private/{SECRET}/src/{SOURCE}.rs:12:4:",
            f"thread '{SELECTED}' panicked at src/native_network_tests.rs:12:4:",
            f"thread '{SELECTED}' (12345678901) panicked at src/{SOURCE}.rs:12:4:",
            f"thread '{SELECTED}' (private) panicked at src/{SOURCE}.rs:12:4:",
            f" thread '{SELECTED}' panicked at src/{SOURCE}.rs:12:4:",
            f"thread '{SELECTED}' panicked at",
            f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:12:4: {SECRET}",
        ]
        for location in ("0:4", "12:0", "012:4", "12:04", "1234567:4", "12:12345",
                         "word:4", "-1:4", "12:-1", "12:4:5"):
            headers.append(f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:{location}:")
        for header in headers:
            with self.subTest(header=header):
                result = self.runner([
                    header, SECRET,
                    f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:654:8:",
                    CLEANUP_MARKER, CLEANUP_MARKER + "_unverified", FAILURE,
                ])
                self.assert_unavailable(result)

    def test_cleanup_only_and_missing_metadata_are_unavailable(self):
        for cleanup in (CLEANUP_MARKER, CLEANUP_MARKER + "_unverified"):
            with self.subTest(cleanup=cleanup):
                result = self.runner([
                    cleanup, f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:999:9:",
                    SECRET, FAILURE,
                ])
                self.assert_unavailable(result)
        self.assert_unavailable(self.runner([SECRET, FAILURE]))

    def test_different_selected_test_cannot_claim_attachment_site(self):
        result = self.runner([
            f"thread 'native_network_attachment_tests::other_test' panicked at src/{SOURCE}.rs:12:4:",
            FAILURE,
        ], test_name="other_test")
        self.assert_unavailable(result)

    def test_private_payload_and_marker_suffixes_never_escape(self):
        payloads = [f"{SECRET}:daemon-response", f"ENV={SECRET}",
                    f"unix:///private/{SECRET}/engine.sock", f"/store/{SECRET}"]
        result = self.runner([
            "DOCKERLENS_NATIVE_CHECK: network_attachment_rendered",
            f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:321:7:",
            *payloads,
            f"DOCKERLENS_NATIVE_CHECK: network_attachment_oracle {SECRET}",
            CLEANUP_MARKER, CLEANUP_MARKER + "_unverified", FAILURE,
        ])
        self.assertEqual(result.stderr.splitlines(), [
            f"required native test native_network_attachment::{TEST} failed (exit 101)",
            CLEANUP_MARKER + "_unverified",
            "DOCKERLENS_NATIVE_CHECK: network_attachment_rendered",
            UNAVAILABLE_TRANSPORT, PANIC + " line=321 column=7", FAILURE,
        ])
        for payload in payloads:
            self.assertNotIn(payload, result.stdout + result.stderr)

    def test_each_role_failure_survives_cleanup_without_native_output(self):
        for stage in ("context", "oracle", "rendered"):
            with self.subTest(stage=stage):
                result = self.runner([
                    f"DOCKERLENS_NATIVE_CHECK: network_attachment_{stage}",
                    f"DOCKERLENS_NATIVE_CHECK: network_attachment_{stage} {SECRET}",
                    CLEANUP_MARKER, CLEANUP_MARKER + "_unverified", FAILURE,
                ])
                self.assert_unavailable(result)
                self.assertIn(f"DOCKERLENS_NATIVE_CHECK: network_attachment_{stage}\n", result.stderr)
                self.assertIn(CLEANUP_MARKER + "_unverified\n", result.stderr)

    def transport_rows(self, result):
        return [line for line in result.stderr.splitlines()
                if line.startswith("DOCKERLENS_NATIVE_TRANSPORT:")]

    def test_first_work_transport_survives_cleanup_transport_and_original_panic(self):
        for status in ("exit=7", "exit=28", "exit=124", "exit=137", "exit=255", "signal=9",
                       "signal=15", "signal=64", "status=unavailable"):
            with self.subTest(status=status):
                first = f"{TRANSPORT} phase=work {status}"
                result = self.runner([
                    "DOCKERLENS_NATIVE_CHECK: network_attachment_oracle", first,
                    f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:504:9:", SECRET,
                    CLEANUP_MARKER, f"{TRANSPORT} phase=cleanup exit=1",
                    f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:654:8:",
                    CLEANUP_MARKER + "_unverified", FAILURE,
                ])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.transport_rows(result), [first])
                self.assertIn(PANIC + " line=504 column=9\n", result.stderr)
                self.assertIn(CLEANUP_MARKER + "_unverified\n", result.stderr)
                self.assertIn("failed (exit 101)", result.stderr)

    def test_cleanup_first_transport_is_retained_before_or_after_outer_cleanup_marker(self):
        for outer_marker in ([], [CLEANUP_MARKER]):
            with self.subTest(outer_marker=outer_marker):
                first = TRANSPORT + " phase=cleanup signal=15"
                result = self.runner([
                    "DOCKERLENS_NATIVE_CHECK: network_attachment_rendered", *outer_marker, first,
                    f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:504:9:",
                    TRANSPORT + " phase=cleanup exit=124", CLEANUP_MARKER + "_unverified", FAILURE,
                ])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.transport_rows(result), [first])
                self.assertIn(CLEANUP_MARKER + "_unverified\n", result.stderr)

    def test_invalid_first_transport_never_becomes_later_valid_classification(self):
        malformed = [
            TRANSPORT + " phase=work " + status
            for status in ("exit=0", "exit=256", "exit=-1", "exit=01", "exit=9999",
                           "exit=word", "signal=0", "signal=65", "signal=-9", "signal=09",
                           "status=success", "status=unavailable " + SECRET)
        ] + [
            " " + TRANSPORT + " phase=work exit=7",
            TRANSPORT + " phase=other exit=7",
            TRANSPORT + " phase=work exit=7 " + SECRET,
            TRANSPORT + " phase=cleanup exit=7 signal=9",
            TRANSPORT.replace(SOURCE, "native_network_tests") + " phase=work exit=7",
            TRANSPORT + ":" + SECRET,
        ]
        for first in malformed:
            with self.subTest(first=first):
                result = self.runner([
                    first, TRANSPORT + " phase=cleanup exit=124",
                    f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:504:9:", FAILURE,
                ])
                self.assertEqual(self.transport_rows(result), [UNAVAILABLE_TRANSPORT])
                self.assertIn(PANIC + " line=504 column=9\n", result.stderr)

    def test_transport_after_first_panic_or_for_another_selected_test_is_unavailable(self):
        for panic in (
            f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:504:9:",
            f"thread '{SECRET}' panicked at /private/{SECRET}:1:1:",
            f" thread '{SELECTED}' panicked at",
        ):
            with self.subTest(panic=panic):
                result = self.runner([panic, TRANSPORT + " phase=cleanup exit=124", FAILURE])
                self.assertEqual(self.transport_rows(result), [UNAVAILABLE_TRANSPORT])
        result = self.runner([TRANSPORT + " phase=work exit=7", FAILURE], test_name="other_test")
        self.assertEqual(self.transport_rows(result), [UNAVAILABLE_TRANSPORT])

    def test_failure_context_remains_private_and_success_has_no_diagnostics(self):
        private = [f"unix:///private/{SECRET}/engine.sock", f"POST /{SECRET}",
                   f"ID={SECRET}", f"ENV={SECRET}", f"stdout={SECRET}", f"stderr={SECRET}"]
        result = self.runner([
            TRANSPORT + " phase=work exit=28", *private,
            f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:504:9:", FAILURE,
        ])
        self.assertEqual(self.transport_rows(result), [TRANSPORT + " phase=work exit=28"])
        for payload in private:
            self.assertNotIn(payload, result.stdout + result.stderr)
        result = self.runner([
            TRANSPORT + " phase=work exit=28", *private,
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;",
        ], status=0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")

    def test_rust_transport_latch_preserves_existing_failure_and_execution_boundary(self):
        source = (ROOT / "src/native_network_attachment_tests.rs").read_text()
        classifier = source.split("fn first_transport_failure(", 1)[1].split("struct Run {", 1)[0]
        self.assertLess(classifier.index("status.success() || *reported"),
                        classifier.index("*reported = true"))
        self.assertIn("status.code().filter(|code| (1..=255).contains(code))", classifier)
        self.assertIn("status.signal().filter(|signal| (1..=64).contains(signal))", classifier)
        self.assertIn('"status=unavailable"', classifier)
        self.assertNotRegex(classifier, r"stdout|stderr|self\.(socket|directory|candidate|token|path)")
        report = source.split("    fn report_transport_failure(", 1)[1].split("    fn api(", 1)[0]
        self.assertIn("first_transport_failure(&mut self.transport_failure_reported, cleanup, status)", report)
        self.assertIn('eprintln!("{context}")', report)
        api = source.split("    fn api(", 1)[1].split("    fn inspect(", 1)[0]
        self.assertEqual(api.count("self.capture("), 1)
        self.assertLess(api.index("self.report_transport_failure(cleanup, &output.status)"),
                        api.index("output.status.success()"))
        self.assertIn('"attachment API transport must complete"', api)
        production = source.split("#[test]", 1)[0]
        self.assertEqual(production.count("transport_failure_reported: false"), 1)

    def test_success_still_prints_only_the_required_test_confirmation(self):
        result = self.runner([
            f"thread '{SELECTED}' panicked at src/{SOURCE}.rs:321:7:", SECRET,
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;",
        ], status=0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
