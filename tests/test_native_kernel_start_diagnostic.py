"""Exercise selector-26 HTTP status and waited-command attribution."""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

from native_timeout_support import run_exact_fixture

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("kernel_reader", ROOT / "scripts/native_kernel_start_diagnostic.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
SELECTED = reader.SELECTED
PANIC = f"thread '{SELECTED}' panicked at {reader.START_SITE}"
CLEANUP = "DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup"
TRANSITION = [
    "DOCKERLENS_NATIVE_CHECK: kernel_settings_capture",
    "DOCKERLENS_NATIVE_CHECK: kernel_settings_retire",
    "DOCKERLENS_NATIVE_CHECK: kernel_settings_effects",
]
SLOT8_WITNESS = "DOCKERLENS_NATIVE_CHECK: kernel_settings_slot8_continuity"
LAST_TRANSITION = [*TRANSITION[:2], SLOT8_WITNESS, *TRANSITION[1:]]
WAIT_PREFIX = "DOCKERLENS_NATIVE_KERNEL_WAIT"


def core(index=0, status=500):
    return (f"DOCKERLENS_NATIVE_KERNEL_START: slot={index} case={reader.CASES[index // 2]}"
            f" role={'oracle' if index % 2 == 0 else 'rendered'} op=start expected=204 actual={status}")


def detail(index=0, status=500):
    return core(index, status).replace("START:", "START_DETAIL:") + " envelope=message class=cgroup reason=operation_not_permitted"


def transcript(index=0, serial=False, optional=True):
    context = "DOCKERLENS_NATIVE_CHECK: kernel_settings_context"
    if serial:
        context = f"test {SELECTED} ... " + context
    lines = ["running 1 test", context, "DOCKERLENS_NATIVE_CHECK: kernel_settings_effects"]
    if index >= 7:
        lines += TRANSITION
    if index == 13:
        lines += LAST_TRANSITION
    lines += [core(index)]
    if optional:
        lines += [detail(index)]
    return "\n".join([*lines, PANIC, "closed health metadata equality failed", "PRIVATE_CANARY",
                       "DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup",
                       "FAILED" if serial else f"test {SELECTED} ... FAILED",
                       "failures:", "    " + SELECTED,
                       "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 100 filtered out;", ""])


def wrapper(data, status=101, target="native_kernel_settings", selected=SELECTED, *, lane="upstream-rootless"):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "raw").write_bytes(data)
        (root / "cargo").write_text("#!/usr/bin/python3\nimport os,sys\nfrom pathlib import Path\n"
            "if '--list' in sys.argv: print(os.environ['SELECTED']+': test')\n"
            "else:\n sys.stdout.buffer.write(Path(os.environ['RAW']).read_bytes())\n sys.exit(int(os.environ['STATUS']))\n")
        (root / "cargo").chmod(0o700)
        env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", RAW=str(root / "raw"),
                   STATUS=str(status), SELECTED=selected, NATIVE_LANE=lane)
        return run_exact_fixture([str(ROOT / "scripts/run-exact-native-test.sh"), target, selected.split("::")[-1]], env=env, capture_output=True, text=True, timeout=10, check=False)


class KernelStartDiagnosticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.health_source = (ROOT / "src/native_health_metadata_tests.rs").read_text()
        capture = cls.health_source.index("impl NativeCommandCapture")
        guard = cls.health_source.index("        assert!(\n            self.status.success()", capture)
        cls.wait_line = cls.health_source.count("\n", 0, guard) + 1
        cls.wait_site = f"src/native_health_metadata_tests.rs:{cls.wait_line}:9:"

    def wait_transcript(self, row, *, index=0, serial=False):
        return (transcript(index, serial, optional=False).replace(core(index), row)
                .replace(reader.START_SITE, self.wait_site)
                .replace("closed health metadata equality failed",
                         "original native command must complete successfully"))

    def test_waited_command_routes_and_statuses_preserve_work_and_cleanup(self):
        for index, fields in (
            (0, "role=oracle op=start route=http termination=exit code=3"),
            (1, "role=rendered op=start route=http termination=signal code=10"),
            (8, "role=oracle op=create route=cli termination=exit code=3"),
            (9, "role=rendered op=create route=http termination=exit code=3"),
            (10, "role=oracle op=observe route=cli termination=exit code=3"),
            (13, "role=rendered op=start route=http termination=exit code=3"),
            (13, "role=rendered op=observe route=cli termination=exit code=128"),
        ):
            row = f"{WAIT_PREFIX}: slot={index} {fields} stderr=empty"
            for serial in (False, True):
                with self.subTest(index=index, serial=serial):
                    raw = self.wait_transcript(row, index=index, serial=serial).encode()
                    projected = reader.project_wait(raw, SELECTED, 101, "upstream-rootless", self.health_source)
                    self.assertEqual(projected, row)
                    result = wrapper(raw)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("failed (exit 101)", result.stderr)
                    self.assertIn(f"source=native_health_metadata_tests line={self.wait_line} column=9", result.stderr)
                    self.assertEqual(result.stderr.splitlines().count(row), 1)
                    self.assertIn(CLEANUP, result.stderr)
                    self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)

    def test_waited_command_refuses_ambiguous_evidence_without_replacing_failure(self):
        row = f"{WAIT_PREFIX}: slot=0 role=oracle op=start route=http termination=exit code=3 stderr=unclassified"
        raw = self.wait_transcript(row)
        self.assertEqual(reader.project_wait(raw.encode(), SELECTED, 101, "upstream-rootless",
                                             self.health_source * 2), "")
        baseline = wrapper(raw.replace(row + "\n", "").encode())
        self.assertIn("failed (exit 101)", baseline.stderr)
        self.assertIn(CLEANUP, baseline.stderr)
        for replacement in (
            row.replace("role=oracle", "role=rendered"),
            row.replace("route=http", "route=cli"),
            row.replace("code=3", "code=124"),
            row.replace("code=3", "code=03"),
            row + "\n" + row,
            row + "\nPRIVATE_CANARY",
        ):
            with self.subTest(replacement=replacement):
                bad = raw.replace(row, replacement).encode()
                projected = reader.project_wait(bad, SELECTED, 101, "upstream-rootless", self.health_source)
                self.assertEqual(projected, "")
                result = wrapper(bad)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (baseline.returncode, baseline.stdout, baseline.stderr))
        for data, lane, status in (
            (raw, "upstream-rootful", 101),
            (raw, "upstream-rootless", 124),
            (raw.replace(self.wait_site, self.wait_site.replace(":9:", ":5:")), "upstream-rootless", 101),
            (raw.replace(row + "\n", "").replace(CLEANUP, CLEANUP + "\n" + row), "upstream-rootless", 101),
        ):
            with self.subTest(lane=lane, status=status, data=data):
                result = wrapper(data.encode(), status, lane=lane)
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"failed (exit {status})", result.stderr)
                self.assertIn(CLEANUP, result.stderr)
                self.assertNotIn(WAIT_PREFIX, result.stderr)

    def test_waited_failure_preserves_cleanup_failure_and_legacy_http_status(self):
        row = f"{WAIT_PREFIX}: slot=0 role=oracle op=start route=http termination=exit code=3 stderr=empty"
        cleanup_failure = "DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified"
        handoff = ("DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 "
                   "scope=outer_container_and_data_volume state=required")
        for raw, expected, excluded in (
            (self.wait_transcript(row), row, "DOCKERLENS_NATIVE_KERNEL_START:"),
            (transcript().replace(CLEANUP, CLEANUP + "\n" + row),
             core() + " envelope=message class=cgroup reason=operation_not_permitted", WAIT_PREFIX),
        ):
            raw = raw.replace(CLEANUP, f"{CLEANUP}\nthread 'cleanup' panicked at src/lib.rs:1:1:\n"
                              f"PRIVATE_CLEANUP\n{cleanup_failure}\n{handoff}")
            result = wrapper(raw.encode())
            self.assertEqual(result.returncode, 1)
            self.assertIn("failed (exit 101)", result.stderr)
            for evidence in (expected, cleanup_failure, handoff):
                self.assertIn(evidence, result.stderr)
            self.assertNotIn(excluded, result.stderr)
            self.assertNotIn("PRIVATE_CLEANUP", result.stdout + result.stderr)

    def test_all_roles_cases_and_both_layouts(self):
        for index in range(14):
            for serial in (False, True):
                raw = transcript(index, serial).encode()
                expected = core(index) + " envelope=message class=cgroup reason=operation_not_permitted"
                self.assertEqual(reader.project(raw, SELECTED, 101), expected)
                result = wrapper(raw)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertIn("source=native_lifecycle_tests line=1065 column=5", result.stderr)
                self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)

    def test_optional_detail_is_independent_and_missing_message_is_explicit(self):
        for serial in (False, True):
            good = transcript(9, serial)
            unknown = core(9) + " envelope=unavailable class=unclassified reason=unclassified"
            for replacement in ("", "DOCKERLENS_NATIVE_KERNEL_START_DETAIL: PRIVATE_CANARY",
                                detail(9) + " PRIVATE_CANARY", detail(8),
                                detail(9) + "\n" + detail(9),
                                detail(9).replace("class=cgroup", "class=PRIVATE_CANARY"),
                                detail(9).replace("reason=operation_not_permitted", "reason=unavailable")):
                raw = good.replace(detail(9), replacement).encode()
                self.assertEqual(reader.project(raw, SELECTED, 101), unknown)
                result = wrapper(raw)
                self.assertIn(unknown, result.stderr)
                self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)
            without = good.replace(detail(9) + "\n", "")
            for misplaced in (without.replace(core(9), detail(9) + "\n" + core(9)),
                              without.replace("DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup",
                                              "DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup\n" + detail(9))):
                self.assertEqual(reader.project(misplaced.encode(), SELECTED, 101), unknown)
                result = wrapper(misplaced.encode())
                self.assertIn(unknown, result.stderr)
            for envelope in ("empty", "invalid_json", "invalid_shape", "oversized"):
                supplied = detail(9).replace("envelope=message class=cgroup reason=operation_not_permitted", f"envelope={envelope} class=unclassified reason=unclassified")
                self.assertEqual(reader.project(good.replace(detail(9), supplied).encode(), SELECTED, 101), core(9) + f" envelope={envelope} class=unclassified reason=unclassified")

    def test_runtime_detail_preserves_stock_projection_and_closes_reported_cause(self):
        index = 13
        original = transcript(index, serial=True)
        for cause, reason in (
            ("fork_eagain", "unclassified"),
            ("fork_permission", "operation_not_permitted"),
            ("spawn_eagain", "resource_exhausted"),
            ("resource_unavailable", "resource_exhausted"),
            ("final_pid_pipe_eof", "unclassified"),
            ("final_pid_pipe_reset", "unclassified"),
        ):
            with self.subTest(cause=cause):
                fields = f" envelope=message class=runtime reason={reason}"
                row = detail(index).split(" envelope=", 1)[0] + fields
                stock = original.replace(detail(index), row)
                expected = core(index) + fields
                self.assertEqual(reader.project(stock.encode(), SELECTED, 101), expected)
                positive = stock.replace(row, row + f" runtime_detail={cause}")
                self.assertEqual(reader.project(positive.encode(), SELECTED, 101),
                                 expected + f" runtime_detail={cause}")
                self.assertEqual(reader.project(positive.encode(), SELECTED, 137), "")
                for suffix in ("runtime_detail=PRIVATE_CANARY",
                               f"runtime_detail={cause} PRIVATE_CANARY",
                               f"runtime_detail={cause} runtime_detail={cause}"):
                    raw = stock.replace(row, row + " " + suffix)
                    self.assertEqual(reader.project(raw.encode(), SELECTED, 101), expected)
        runtime = detail(index).replace("class=cgroup", "class=runtime")
        mismatch = original.replace(detail(index), runtime + " runtime_detail=final_pid_pipe_eof")
        self.assertEqual(reader.project(mismatch.encode(), SELECTED, 101),
                         core(index) + " envelope=message class=runtime reason=operation_not_permitted")
        nonruntime = original.replace(detail(index), detail(index) + " runtime_detail=fork_permission")
        self.assertEqual(reader.project(nonruntime.encode(), SELECTED, 101),
                         core(index) + " envelope=message class=cgroup reason=operation_not_permitted")
        wrapped = wrapper(positive.encode())
        self.assertEqual(wrapped.returncode, 1)
        self.assertIn("failed (exit 101)", wrapped.stderr)
        self.assertIn("source=native_lifecycle_tests line=1065 column=5", wrapped.stderr)
        self.assertIn(CLEANUP, wrapped.stderr)
        self.assertIn(expected + " runtime_detail=final_pid_pipe_reset", wrapped.stderr)
        self.assertNotIn("PRIVATE_CANARY", wrapped.stdout + wrapped.stderr)

    def test_slot_13_runtime_detail_cannot_project_from_success(self):
        index = 13
        fields = " envelope=message class=runtime reason=unclassified runtime_detail=final_pid_pipe_reset"
        row = detail(index).split(" envelope=", 1)[0] + fields
        raw = transcript(index, serial=True).replace(detail(index), row)
        self.assertEqual(reader.project(raw.encode(), SELECTED, 101), core(index) + fields)
        success = (f"running 1 test\n{core(index)}\n{row}\nPRIVATE_CANARY\n"
                   f"test {SELECTED} ... ok\n"
                   "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;\n")
        self.assertEqual(reader.project(success.encode(), SELECTED, 0), "")
        result = wrapper(success.encode(), status=0)
        self.assertEqual(result.returncode, 0)
        self.assertIn("required native test passed:", result.stdout)
        for unavailable in ("DOCKERLENS_NATIVE_KERNEL_START", "runtime_detail", "PRIVATE_CANARY"):
            self.assertNotIn(unavailable, result.stdout + result.stderr)

    def test_slot_13_requires_both_retirements_and_exact_intervening_witness(self):
        capture, retire, effects = TRANSITION
        last = "\n".join(LAST_TRANSITION) + "\n"
        wrong_transitions = {
            "v3 prefix": TRANSITION,
            "no B transition": [],
            "missing witness": [capture, retire, retire, effects],
            "missing retirement 7": [capture, SLOT8_WITNESS, retire, effects],
            "missing retirement 8": [capture, retire, SLOT8_WITNESS, effects],
            "witness before both retirements": [capture, SLOT8_WITNESS, retire, retire, effects],
            "witness after both retirements": [capture, retire, retire, SLOT8_WITNESS, effects],
            "duplicate witness": [capture, retire, SLOT8_WITNESS, SLOT8_WITNESS, retire, effects],
            "forged witness": [capture, retire, " " + SLOT8_WITNESS, retire, effects],
            "forged duplicate": [capture, retire, SLOT8_WITNESS, "foreign " + SLOT8_WITNESS, retire, effects],
        }
        waited = f"{WAIT_PREFIX}: slot=13 role=rendered op=start route=http termination=exit code=3 stderr=empty"
        for serial in (False, True):
            for raw, diagnostic_row, panic, project in (
                (transcript(13, serial), core(13), PANIC,
                 lambda data: reader.project(data, SELECTED, 101)),
                (self.wait_transcript(waited, index=13, serial=serial), waited,
                 PANIC.replace(reader.START_SITE, self.wait_site),
                 lambda data: reader.project_wait(data, SELECTED, 101, "upstream-rootless", self.health_source)),
            ):
                for reason, phases in wrong_transitions.items():
                    with self.subTest(serial=serial, row=diagnostic_row, reason=reason):
                        wrong = raw.replace(last, "".join(phase + "\n" for phase in phases), 1)
                        self.assertEqual(project(wrong.encode()), "")
                for reason, wrong in (
                    ("witness from cleanup", raw.replace(SLOT8_WITNESS + "\n", "")
                     .replace(CLEANUP, f"{CLEANUP}\n{SLOT8_WITNESS}")),
                    ("witness after summary", raw + SLOT8_WITNESS + "\n"),
                    ("premature failure row", raw.replace(diagnostic_row + "\n", "")
                     .replace(SLOT8_WITNESS, f"{diagnostic_row}\n{SLOT8_WITNESS}")),
                    ("earlier foreign panic", raw.replace(SLOT8_WITNESS, "thread 'foreign' panicked at src/lib.rs:1:1:\n"
                                                         + SLOT8_WITNESS)),
                    ("wrong guard", raw.replace(panic, panic.replace(":5:", ":7:").replace(":9:", ":7:"))),
                    ("wrong role", raw.replace(diagnostic_row, diagnostic_row.replace("role=rendered", "role=oracle"))),
                ):
                    with self.subTest(serial=serial, row=diagnostic_row, reason=reason):
                        self.assertEqual(project(wrong.encode()), "")

    def test_v4_transition_does_not_change_earlier_slot_prefixes_or_stock_failure(self):
        last = "\n".join(LAST_TRANSITION) + "\n"
        for index in (6, 12):
            row = f"{WAIT_PREFIX}: slot={index} role=oracle op=start route=http termination=exit code=3 stderr=empty"
            for raw, marker in ((transcript(index), core(index)), (self.wait_transcript(row, index=index), row)):
                self.assertNotIn(SLOT8_WITNESS, raw)
                forged = raw.replace(marker, last + marker)
                result = wrapper(forged.encode())
                self.assertEqual(result.returncode, 1)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertIn(CLEANUP, result.stderr)
                self.assertNotIn(marker, result.stderr)

        old = "\n".join(TRANSITION) + "\n"
        row = f"{WAIT_PREFIX}: slot=13 role=rendered op=start route=http termination=exit code=3 stderr=empty"
        for raw, source, marker in (
            (transcript(13, serial=True), "source=native_lifecycle_tests line=1065 column=5", core(13)),
            (self.wait_transcript(row, index=13, serial=True),
             f"source=native_health_metadata_tests line={self.wait_line} column=9", row),
        ):
            result = wrapper(raw.replace(last, old).encode())
            self.assertEqual(result.returncode, 1)
            self.assertIn("failed (exit 101)", result.stderr)
            self.assertIn(source, result.stderr)
            self.assertIn(CLEANUP, result.stderr)
            self.assertNotIn(marker, result.stderr)
            self.assertNotIn(SLOT8_WITNESS, result.stdout + result.stderr)
            self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)

    def test_primary_scope_chronology_panic_and_framing_refusals(self):
        for serial in (False, True):
            good = transcript(9, serial)
            mutations = [good.replace(core(9), core(9) + "\n" + core(9)),
                         good.replace(core(9), core(9) + "\n" + core(8)),
                         good.replace(core(9), core(9).replace("slot=9", "slot=09")),
                         good.replace(core(9), core(9).replace("case=nnp_true_only", "case=omitted")),
                         good.replace(core(9), core(9).replace("role=rendered", "role=oracle")),
                         good.replace("op=start", "op=create"),
                         good.replace("expected=204", "expected=200"),
                         good.replace("actual=500", "actual=204"),
                         good.replace(reader.START_SITE, "src/native_lifecycle_tests.rs:1090:5:"),
                         good.replace(reader.START_SITE, "src/native_lifecycle_tests.rs:1065:9:"),
                         good.replace("closed health metadata equality failed", "foreign assertion"),
                         good.replace(PANIC, "thread 'foreign' panicked at src/lib.rs:1:1:\n" + PANIC),
                         good.replace("    " + SELECTED, "    foreign"),
                         good.replace("DOCKERLENS_NATIVE_CHECK: kernel_settings_retire\n", ""),
                         good.replace("DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup", "DOCKERLENS_NATIVE_CHECK: kernel_settings_proof"),
                         good.replace(core(9), "---- foreign stdout ----\n" + core(9)),
                         good.replace("\n", "\v", 1), good.rstrip("\n")]
            for bad in mutations:
                self.assertEqual(reader.project(bad.encode(), SELECTED, 101), "")
            for status in (0, 1, 124, 137, 143):
                self.assertEqual(reader.project(good.encode(), SELECTED, status), "")
                self.assertNotIn("DOCKERLENS_NATIVE_KERNEL_START:", wrapper(good.encode(), status).stderr)
            self.assertEqual(reader.project(good.encode(), "foreign", 101), "")
        success = wrapper(b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;\n", 0)
        self.assertEqual(success.returncode, 0)
        self.assertNotIn("DOCKERLENS_NATIVE_KERNEL_START", success.stdout + success.stderr)

    def test_indented_optional_detail_retains_original_500_without_trusting_detail(self):
        for serial in (False, True):
            good = transcript(9, serial)
            expected = core(9) + " envelope=unavailable class=unclassified reason=unclassified"
            for replacement in (" " + detail(9), "\t" + detail(9),
                                "  " + detail(9) + " PRIVATE_CANARY",
                                " DOCKERLENS_NATIVE_KERNEL_START_DETAIL: malformed PRIVATE_CANARY"):
                raw = good.replace(detail(9), replacement).encode()
                self.assertEqual(reader.project(raw, SELECTED, 101), expected)
                result = wrapper(raw)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertIn("source=native_lifecycle_tests line=1065 column=5", result.stderr)
                self.assertIn("kernel_settings_cleanup", result.stderr)
                self.assertNotIn("class=cgroup", result.stdout + result.stderr)
                self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)
            for replacement in (" unrelated evidence", " " + core(8),
                                " DOCKERLENS_NATIVE_KERNEL_START_DETAIL_OTHER: unrelated",
                                " x" + detail(9)):
                raw = good.replace(detail(9), replacement).encode()
                self.assertEqual(reader.project(raw, SELECTED, 101), "")
                result = wrapper(raw)
                self.assertEqual(result.returncode, 1)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertNotIn("DOCKERLENS_NATIVE_KERNEL_START:", result.stderr)

    def test_precise_shared_site_and_no_added_engine_operations(self):
        source = (ROOT / "src/native_lifecycle_tests.rs").read_text()
        guard = source.index("assert_eq!(status, 204);", source.index("fn start(run:"))
        self.assertEqual(reader.START_SITE, f"src/native_lifecycle_tests.rs:{source.count(chr(10), 0, guard)+1}:{guard-source.rfind(chr(10),0,guard)}:")
        observer = (ROOT / "src/native_lifecycle_start_observation.rs").read_text().split("struct Message;")[0]
        self.assertNotIn("run.api", observer)
        self.assertNotIn("Command::", observer)

    def test_independent_cleanup_failure_cannot_replace_the_start_or_be_hidden(self):
        for serial in (False, True):
            raw = transcript(9, serial).replace(
                "DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup",
                "DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup\n"
                "thread 'foreign-cleanup' panicked at src/lib.rs:1:1:\n"
                "PRIVATE_CLEANUP\nDOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n"
                "DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required")
            result = wrapper(raw.encode())
            self.assertEqual(result.returncode, 1)
            self.assertIn(core(9) + " envelope=message class=cgroup reason=operation_not_permitted", result.stderr)
            self.assertIn("lifecycle_cleanup_unverified", result.stderr)
            self.assertIn("scope=outer_container_and_data_volume state=required", result.stderr)
            self.assertNotIn("PRIVATE_CLEANUP", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
