"""Original HTTP mismatch projection: inert wrapper controls, not native evidence."""

import unittest

import test_native_supplementary_stage as base

reader = base.reader
PANIC = base.PANIC.replace("native_health_metadata_tests.rs:905:9", "native_lifecycle_tests.rs:1065:5")
PAYLOAD = "closed health metadata equality failed"


def row(step=4, status=500, envelope="message", category="cgroup", reason="operation_not_permitted"):
    return base.stage(step).replace("STAGE:", "HTTP:") + (
        f" site=lifecycle_start expected=204 actual={status} envelope={envelope}"
        f" class={category} reason={reason}")


def transcript(step=4, supplied=None, serial=False):
    text = base.transcript(step).replace(base.PANIC, PANIC).replace("genuine semantic assertion", PAYLOAD)
    if supplied is not None:
        text = text.replace(base.stage(step) + "\n", base.stage(step) + "\n" + supplied + "\n")
    if serial:
        text = text.replace("DOCKERLENS_NATIVE_CHECK: supplementary_groups_context",
                            f"test {base.SELECTED} ... DOCKERLENS_NATIVE_CHECK: supplementary_groups_context")
        text = text.replace(f"test {base.SELECTED} ... FAILED", "FAILED")
    return text


class SupplementaryHttpTests(unittest.TestCase):
    def test_all_ten_positive_start_scopes_and_unavailable_statuses(self):
        steps = [i for i, (case, role, op) in enumerate(reader.sequence(), 1)
                 if case != "unknown" and op == "start"]
        self.assertEqual(len(steps), 10)
        for step in steps:
            for status, envelope, category, reason in (
                (500, "message", "identity", "invalid_argument"),
                (409, "empty", "unavailable", "unavailable"),
                (500, "invalid_json", "unavailable", "unavailable"),
                (500, "invalid_shape", "unavailable", "unavailable"),
                (500, "oversized", "unavailable", "unavailable"),
                (304, "not_error_status", "unavailable", "unavailable"),
                (0, "not_error_status", "unavailable", "unavailable"),
                (65535, "not_error_status", "unavailable", "unavailable"),
            ):
                expected = row(step, status, envelope, category, reason)
                for serial in (False, True):
                    self.assertEqual(reader.project(transcript(step, expected, serial).encode(), base.SELECTED, 101), expected)

    def test_actual_wrapper_binds_shared_site_both_layouts_and_keeps_original_failure(self):
        wrapper = base.SupplementaryStageTests()
        for serial in (False, True):
            result = wrapper.raw_wrapper(transcript(supplied=row(), serial=serial).encode())
            self.assertEqual(result.returncode, 1)
            self.assertIn("failed (exit 101)", result.stderr)
            self.assertIn(row(), result.stderr)
            self.assertIn("source=native_lifecycle_tests line=1065 column=5", result.stderr)
            self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)
        stage_only = reader.project(transcript().encode(), base.SELECTED, 101)
        self.assertEqual(stage_only, base.stage(4) + " waited_status=unobserved")

    def test_exact_shared_guard_location_and_wrong_sites_in_both_layouts(self):
        source = (base.ROOT / "src/native_lifecycle_tests.rs").read_text()
        begin = source.index("fn start(run: &HealthRun, index: usize) {")
        guard = source.index("assert_eq!(status, 204);", begin)
        line = source.count("\n", 0, guard) + 1
        column = guard - source.rfind("\n", 0, guard)
        self.assertEqual(reader.START_SITE, f"src/native_lifecycle_tests.rs:{line}:{column}:")
        wrapper = base.SupplementaryStageTests()
        for serial in (False, True):
            good = transcript(supplied=row(), serial=serial)
            for wrong in ("src/native_lifecycle_tests.rs:1068:5:", "src/native_lifecycle_tests.rs:1065:9:"):
                supplied = good.replace(reader.START_SITE, wrong)
                self.assertEqual(reader.project(supplied.encode(), base.SELECTED, 101), "")
                result = wrapper.raw_wrapper(supplied.encode())
                self.assertEqual(result.returncode, 1)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertNotIn(reader.PREFIX, result.stdout + result.stderr)

    def test_conflicting_unreachable_malformed_wrong_panic_and_body_claims_refuse(self):
        good = transcript(supplied=row())
        unknown = next(i for i, (case, role, op) in enumerate(reader.sequence(), 1)
                       if case == "unknown" and op == "start")
        invalid = [
            good.replace(row(), row() + "\n" + row()),
            good.replace(row(), row() + "\n" + base.child(4, "curl_timer")),
            good.replace(row(), base.child(4, "curl_timer") + "\n" + row()),
            good.replace(row(), row() + " PRIVATE_CANARY"),
            good.replace(row(), row().replace("actual=500", "actual=0500")),
            good.replace(row(), row(status=204)),
            good.replace(row(), row(status=65536)),
            good.replace(row(), row(status=200)),
            good.replace(row(), row(envelope="not_error_status", category="unavailable", reason="unavailable")),
            good.replace(row(), row(envelope="empty")),
            good.replace(row(), row(category="unavailable")),
            good.replace(row(), row().replace("expected=204", "expected=500")),
            good.replace(row(), row().replace("site=lifecycle_start", "site=unrelated")),
            good.replace(row(), row().replace("role=oracle", "role=rendered")),
            good.replace(row(), row().replace("op=start", "op=prepare")),
            good.replace(row(), row() + "\nUNRELATED"),
            good.replace(PAYLOAD, "original native command must complete successfully"),
            good.replace(PANIC, PANIC.replace("native_lifecycle_tests", "native_health_metadata_tests")),
            good.replace(PANIC, "thread 'foreign' panicked at src/native_lifecycle_tests.rs:1065:5:\n" + PANIC),
            good.replace(row() + "\n", "").replace(PANIC, PANIC + "\n" + row()),
            good.replace("DOCKERLENS_NATIVE_CHECK: supplementary_groups_effects", "---- foreign stdout ----"),
            transcript(6, row(6)),
            transcript(unknown, row(unknown)),
            good.rstrip("\n"),
            good.replace("\n", "\v", 1),
            good.replace("    " + base.SELECTED, "    foreign"),
        ]
        for text in invalid:
            with self.subTest(text=text):
                self.assertEqual(reader.project(text.encode(), base.SELECTED, 101), "")
        for status in (0, 1, 124, 137, 143):
            self.assertEqual(reader.project(good.encode(), base.SELECTED, status), "")

    def test_actual_wrapper_timeout_raw_limits_success_silence_and_cleanup_independence(self):
        wrapper = base.SupplementaryStageTests()
        good = transcript(supplied=row())
        for data, status in ((good.encode(), 124), (good.rstrip("\n").encode(), 101),
                             ((good + "x" * 1048577).encode(), 101),
                             (good.replace("PRIVATE_CANARY", "\0").encode(), 101)):
            result = wrapper.raw_wrapper(data, status)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(reader.PREFIX, result.stdout + result.stderr)
        cleanup = good.replace("DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup",
                               "DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup\n"
                               "DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n"
                               "DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required")
        result = wrapper.raw_wrapper(cleanup.encode())
        self.assertEqual(result.returncode, 1)
        self.assertIn(row(), result.stderr)
        self.assertIn("lifecycle_cleanup_unverified", result.stderr)
        self.assertIn("state=required", result.stderr)
        result = wrapper.raw_wrapper(good.encode(), 0)
        self.assertNotIn(reader.PREFIX, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
