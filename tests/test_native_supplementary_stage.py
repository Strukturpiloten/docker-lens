"""Original-child diagnostics: fake wrapper controls are not native evidence."""

import importlib.util
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_native_shm_size_wiring as wiring
from native_timeout_support import run_exact_fixture

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("supplementary_reader", ROOT / "scripts/native_supplementary_diagnostic.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
SELECTED = reader.SELECTED
EFFECTS = reader.EFFECTS
PANIC = f"thread '{SELECTED}' panicked at src/native_health_metadata_tests.rs:905:9:"


def stage(step):
    case, role, operation = reader.sequence()[step - 1]
    return f"{reader.PREFIX}STAGE: step={step} case={case} role={role} op={operation}"


def child(step=6, layer="outer_exec_timer", termination="exit", value=37):
    return stage(step).replace("STAGE:", "CHILD:") + f" layer={layer} termination={termination} value={value}"


def transcript(step=6, row=None):
    lines = ["running 1 test", "DOCKERLENS_NATIVE_CHECK: supplementary_groups_context", EFFECTS, *(stage(i) for i in range(1, step + 1))]
    if step >= 50:
        lines.insert(lines.index(stage(49)) + 1, "DOCKERLENS_NATIVE_CHECK: supplementary_groups_capture")
    if row is not None:
        lines.append(row)
    return "\n".join([*lines, PANIC, "original native command must complete successfully" if row is not None else "genuine semantic assertion", "PRIVATE_CANARY", "DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup", f"test {SELECTED} ... FAILED", "failures:", "    " + SELECTED, wiring.FAILED]) + "\n"


class SupplementaryStageTests(unittest.TestCase):
    def raw_wrapper(self, data, status=101):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw, cargo = root / "fixture", root / "cargo"
            raw.write_bytes(data)
            cargo.write_text(
                "#!/usr/bin/env python3\nimport os, sys\nfrom pathlib import Path\n"
                "if '--list' in sys.argv:\n    print(os.environ['SELECTED'] + ': test')\n"
                "else:\n    sys.stdout.buffer.write(Path(os.environ['RAW']).read_bytes())\n"
                "    sys.exit(int(os.environ['STATUS']))\n")
            cargo.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", RAW=str(raw),
                       SELECTED=SELECTED, STATUS=str(status))
            return run_exact_fixture([str(ROOT / "scripts/run-exact-native-test.sh"),
                                   "native_supplementary_groups", "live_supplementary_groups_match_engine"],
                                  env=env, capture_output=True, text=True, timeout=10, check=False)

    def run_wrapper(self, output, status=101, padding=0):
        with patch.multiple(wiring, TARGET="native_supplementary_groups",
                            TEST="live_supplementary_groups_match_engine", SELECTED=SELECTED):
            return wiring.ShmSizeWiringTests().wrapper(output, status, padding=padding)[0]

    def project(self, text, status=101, selected=SELECTED):
        return reader.project(text.encode(), selected, status)

    def test_exact_status_and_signal_across_all_reachable_stages(self):
        self.assertEqual(len(reader.sequence()), 87)
        for step, (case, role, operation) in enumerate(reader.sequence(), 1):
            for layer in reader.layers(case, role, operation):
                for termination, value in (("exit", 37), ("exit", 124), ("signal", 15)):
                    row = child(step, layer, termination, value)
                    self.assertEqual(self.project(transcript(step, row)), row)

    def test_stage_only_is_distinct_and_success_is_silent(self):
        self.assertEqual(self.project(transcript()), stage(6) + " waited_status=unobserved")
        result = self.run_wrapper("\n".join((EFFECTS, stage(1), wiring.SUCCESS)), 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(reader.PREFIX, result.stdout + result.stderr)

    def test_real_wrapper_preserves_failure_and_only_fixed_status(self):
        for termination, value in (("exit", 37), ("signal", 15)):
            row = child(termination=termination, value=value)
            result = self.run_wrapper(transcript(row=row))
            self.assertEqual(result.returncode, 1)
            self.assertIn("failed (exit 101)", result.stderr)
            self.assertIn(row, result.stderr)
            self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)

    def test_parser_refuses_duplicates_conflicts_wrong_identity_and_chronology(self):
        row = child()
        good = transcript(row=row)
        invalid = [
            good.replace(row, row + "\n" + row),
            good.replace(row, row + "\n" + child(value=38)),
            good.replace(stage(2), stage(1)),
            good.replace(stage(2) + "\n", ""),
            good.replace("role=oracle op=prepare", "role=rendered op=prepare"),
            good.replace("case=omitted", "case=unknown"),
            good.replace(row, row.replace("outer_exec_timer", "curl_timer")),
            good.replace(row, row + " PRIVATE_CANARY"),
            good.replace("original native command must complete successfully", "unrelated assertion"),
            good.replace("original native command must complete successfully\n", ""),
            good.replace(row, child(value=0)),
            good.replace(row, child(value=256)),
            good.replace(row, child(termination="signal", value=65)),
            good.replace(row, child(value=37).replace("value=37", "value=037")),
            good.replace(row, row + "\nUNRELATED_CHILD"),
            good.replace(row + "\n", "").replace(PANIC, PANIC + "\n" + row),
            good.replace(PANIC, "thread 'worker' panicked at src/native_health_metadata_tests.rs:900:9:\n" + PANIC),
            good.replace(PANIC, PANIC.replace(SELECTED, "foreign")),
            good.replace(PANIC, PANIC.replace("native_health_metadata_tests.rs", "foreign.rs")),
            good.replace(EFFECTS, ""),
            good.replace(EFFECTS, "---- foreign stdout ----\n" + EFFECTS),
            good.replace("DOCKERLENS_NATIVE_CHECK: supplementary_groups_context\n", ""),
            good.replace(EFFECTS, EFFECTS + "\n" + EFFECTS),
            good.replace(row, "DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup\n" + row),
            good.replace(row, "DOCKERLENS_NATIVE_CHECK: supplementary_groups_capture\n" + row),
            good.replace(wiring.FAILED, ""),
            good + "\n" + wiring.FAILED,
            good + "\n" + stage(5),
            good + "\0",
            good.rstrip("\n"),
            good.replace("\n", "\v", 1),
            good.replace("    " + SELECTED, "    foreign"),
            good.replace(f"test {SELECTED} ... FAILED", "test foreign ... FAILED"),
        ]
        for text in invalid:
            with self.subTest(text=text):
                self.assertEqual(self.project(text), "")
        self.assertEqual(self.project(good, selected="foreign"), "")
        for status in (0, 1, 124, 137, 143):
            self.assertEqual(self.project(good, status), "")

    def test_wrapper_refuses_timeout_truncation_and_foreign_selector(self):
        good = transcript(row=child())
        for status, output, padding in ((124, good, 0), (137, good, 0), (101, good, 1048577),
                                        (101, good.replace(wiring.FAILED, ""), 0),
                                        (101, good.replace("PRIVATE_CANARY", "<NUL>"), 0)):
            result = self.run_wrapper(output, status, padding)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(reader.PREFIX, result.stdout + result.stderr)
        result = wiring.ShmSizeWiringTests().wrapper(good, 101)[0]
        self.assertNotIn(reader.PREFIX, result.stdout + result.stderr)

    def test_original_raw_framing_and_two_real_libtest_layouts(self):
        parallel = transcript(row=child())
        serial = parallel.replace("DOCKERLENS_NATIVE_CHECK: supplementary_groups_context", f"test {SELECTED} ... DOCKERLENS_NATIVE_CHECK: supplementary_groups_context").replace(f"test {SELECTED} ... FAILED", "FAILED")
        for text in (parallel, serial):
            self.assertEqual(self.project(text), child())
            result = self.raw_wrapper(text.encode())
            self.assertEqual(result.returncode, 1)
            self.assertIn(child(), result.stderr)
        for data in (parallel.rstrip("\n").encode(), parallel.replace("\n", "\v", 1).encode(),
                     parallel.replace("\n", "\r\n").encode(),
                     parallel.replace("    " + SELECTED, "    foreign").encode(),
                     parallel.replace(EFFECTS, "---- foreign stdout ----\n" + EFFECTS).encode()):
            result = self.raw_wrapper(data)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(reader.PREFIX, result.stdout + result.stderr)
        result = self.raw_wrapper(parallel.replace("value=37", "value=124").encode())
        self.assertIn("termination=exit value=124", result.stderr)
        self.assertNotIn(reader.PREFIX, self.raw_wrapper(parallel.encode(), 124).stderr)

    def test_original_capture_custody_is_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = root / "run.raw"
            data = transcript(row=child()).encode()
            raw.write_bytes(data)
            raw.chmod(0o600)
            self.assertEqual(reader.read_capture(raw), data)
            raw.chmod(0o644)
            with self.assertRaises(ValueError):
                reader.read_capture(raw)
            raw.chmod(0o600)
            linked = root / "linked"
            os.link(raw, linked)
            with self.assertRaises(ValueError):
                reader.read_capture(raw)
            linked.unlink()
            raw.rename(linked)
            raw.symlink_to(linked)
            with self.assertRaises(OSError):
                reader.read_capture(raw)

    def test_actual_hook_reads_original_wait_result_before_unchanged_assertions(self):
        source = (ROOT / "src/native_health_metadata_tests.rs").read_text()
        capture = source.split("    fn capture_process<", 1)[1].split("    fn charge_outer_snapshot", 1)[0]
        self.assertEqual(capture.count(".wait()"), 1)
        capture = re.sub(r"\s+", "", capture)
        self.assertLess(capture.index(".wait()"), capture.index("supplementary_diagnostic::observe(status,"))
        self.assertLess(capture.index("supplementary_diagnostic::observe(status,"), capture.index("privatestreambudget"))
        self.assertIn("self.status.success(),", source)
        supplementary = (ROOT / "src/native_supplementary_groups_tests.rs").read_text()
        self.assertIn("drop(diagnostic_run);", supplementary)
        self.assertLess(supplementary.index("supplementary_groups_capture"), supplementary.index("retirement.retire(&mut run)"))
        self.assertLess(supplementary.index("drop(diagnostic_run);"), supplementary.index("supplementary_groups_cleanup"))
        self.assertIn("supplementary_diagnostic::pause()", supplementary)

    def test_numeric_capture_is_unique_after_group_read_and_before_named_roles(self):
        marker = "DOCKERLENS_NATIVE_CHECK: supplementary_groups_capture"
        good = transcript(61, child(61, "curl_timer"))
        self.assertIn(stage(49) + "\n" + marker + "\n" + stage(50), good)
        self.assertEqual(self.project(good), child(61, "curl_timer"))
        for bad in (good.replace(marker + "\n", ""),
                    good.replace(marker, marker + "\n" + marker),
                    good.replace(marker + "\n", "").replace(stage(48), marker + "\n" + stage(48)),
                    good.replace(marker + "\n", "").replace(stage(50), stage(50) + "\n" + marker)):
            self.assertEqual(self.project(bad), "")
        capture_failure = transcript(49).replace(PANIC, marker + "\n" + PANIC)
        self.assertEqual(self.project(capture_failure), stage(49) + " waited_status=unobserved")
        # A failed group-file child cannot originate after the capture boundary.
        bad = transcript(49, child(49)).replace(child(49), marker + "\n" + child(49))
        self.assertEqual(self.project(bad), "")


if __name__ == "__main__":
    unittest.main()
