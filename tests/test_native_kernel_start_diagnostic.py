"""Original selector-26 attribution and independent optional detail controls."""

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("kernel_reader", ROOT / "scripts/native_kernel_start_diagnostic.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
SELECTED = reader.SELECTED
PANIC = f"thread '{SELECTED}' panicked at {reader.START_SITE}"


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
        lines += ["DOCKERLENS_NATIVE_CHECK: kernel_settings_capture", "DOCKERLENS_NATIVE_CHECK: kernel_settings_retire", "DOCKERLENS_NATIVE_CHECK: kernel_settings_effects"]
    lines += [core(index)]
    if optional:
        lines += [detail(index)]
    return "\n".join([*lines, PANIC, "closed health metadata equality failed", "PRIVATE_CANARY",
                       "DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup",
                       "FAILED" if serial else f"test {SELECTED} ... FAILED",
                       "failures:", "    " + SELECTED,
                       "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 100 filtered out;", ""])


def wrapper(data, status=101, target="native_kernel_settings", selected=SELECTED):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "raw").write_bytes(data)
        (root / "cargo").write_text("#!/usr/bin/python3\nimport os,sys\nfrom pathlib import Path\n"
            "if '--list' in sys.argv: print(os.environ['SELECTED']+': test')\n"
            "else:\n sys.stdout.buffer.write(Path(os.environ['RAW']).read_bytes())\n sys.exit(int(os.environ['STATUS']))\n")
        (root / "cargo").chmod(0o700)
        env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", RAW=str(root / "raw"), STATUS=str(status), SELECTED=selected)
        return subprocess.run([str(ROOT / "scripts/run-exact-native-test.sh"), target, selected.split("::")[-1]], env=env, capture_output=True, text=True, timeout=10, check=False)


class KernelStartDiagnosticTests(unittest.TestCase):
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
