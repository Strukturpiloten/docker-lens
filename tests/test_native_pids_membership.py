"""Real locator refusals and ordinary wrapper controls; no native runtime."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_native_pids_locator as fixture
import test_native_pids_wiring as wiring
from test_native_pids_wiring import OrderedCaseTest, SELECTED

ROOT = Path(__file__).resolve().parents[1]
CALLER = 'DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-eof caller=locate_batch slot=none phase=none'
LOCATE = 'DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=BoundaryRefusal'
PANIC_LOCATION = "src/native_pids_tests.rs:5384:13:"


def actual_refusal(slot, name, value):
    case = fixture.LocatorTests()
    records = []
    def operation(tree):
        runtime = case.runtime(tree)
        if name == 'child-directory':
            tree.make_group(tree.cg / 'owned' / slot / 'empty-child', 16, [])
        else:
            (tree.cg / 'owned' / slot / name).write_text(value)
        with patch.object(fixture.l.os, 'write', side_effect=lambda fd, row: records.append((fd, row)) or len(row)):
            with case.assertRaises(fixture.l.LocatorRefusal):
                runtime.locate_batch(tree.ids)
        case.assertTrue(runtime.failed)
        case.assertEqual(runtime.bound, {})
    case.run_tree(True, operation)
    assert len(records) == 1 and records[0][0] == 2
    return records[0][1].decode('ascii').removesuffix('\n')


def build_libtest(root):
    """An inert real panic hook/Drop, pinned to the actual selected failure site."""
    source = (ROOT / 'src/native_pids_tests.rs').read_text().splitlines()
    sites = [(index + 1, line.index('panic!') + 1) for index, line in enumerate(source)
             if line.strip() == 'panic!("private native PIDs observation refused");']
    assert sites == [(5384, 13)]  # This is also the source-bound wrapper guard.
    before = '''mod native_health_metadata_tests { mod lifecycle { mod pids {
    struct Observation;
    impl Drop for Observation {
        fn drop(&mut self) {
            eprintln!("{}", std::env::var("MEMBERSHIP_TEST_RECORD").unwrap());
        }
    }
    #[test]
    fn live_pids_limits_and_effects_match_engine() {
        eprintln!("DOCKERLENS_NATIVE_CHECK: pids_context");
        eprintln!("DOCKERLENS_NATIVE_CHECK: pids_cleanup");
        if std::env::var_os("MEMBERSHIP_TEST_SUCCESS").is_some() {
            eprintln!("DOCKERLENS_NATIVE_CHECK: pids_evidence");
            return;
        }
        let _observation = Observation;
        eprintln!("DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-eof caller=locate_batch slot=none phase=none");
'''
    text = (
        before
        + "\n" * (5383 - before.count("\n"))
        + '            panic!("private native PIDs observation refused");\n    }\n}}}\n'
    )
    (root / 'src').mkdir()
    (root / 'src/native_pids_tests.rs').write_text(text)
    binary = root / 'inert-libtest'
    channel = re.search(r'^channel = "([^"]+)"$', (ROOT / 'rust-toolchain.toml').read_text(), re.MULTILINE).group(1)
    env = {**os.environ, 'RUSTUP_TOOLCHAIN': channel}
    version = subprocess.run(['rustc', '--version'], env=env, capture_output=True, timeout=10, check=True)
    assert version.stdout.startswith(('rustc ' + channel + ' ').encode())
    result = subprocess.run(['rustc', '--test', '--edition=2024', '--crate-name', 'membership_control',
                             'src/native_pids_tests.rs', '-o', str(binary)], cwd=root, env=env, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return binary


def real_layout(binary, record, threads, success=False):
    env = {**os.environ, 'MEMBERSHIP_TEST_RECORD': record}
    env.pop('MEMBERSHIP_TEST_SUCCESS', None)
    env.pop('RUST_BACKTRACE', None)
    if success:
        env['MEMBERSHIP_TEST_SUCCESS'] = '1'
    return subprocess.run([str(binary), '--exact', SELECTED, '--nocapture', '--test-threads', str(threads)],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)


def build_codec(root):
    """Compile the actual first decoder, caller gate and bounded writer."""
    raw = (ROOT / 'src/native_pids_tests.rs').read_text()
    start = raw.index('const LOCATE_PREFIX')
    end = raw.index('\n\n#[derive', raw.index('let mut line = [0; 112]', start))
    driver = '''
#[derive(Clone, Copy)] enum MeasurementCaller { LocateBatch, SealMeasurements }
#[derive(Clone, Copy)] enum CapturedConstructorObservation { Locate(ClosedLocateFailure) }
const STARTUP_PREFIX: &str = "DOCKERLENS_NATIVE_PIDS_START";
const BIND_PREFIX: &str = "DOCKERLENS_NATIVE_PIDS_BIND";
fn constructor_observation_from_capture(_: &[u8], _: bool) -> Option<CapturedConstructorObservation> { None }
''' + raw[start:end] + '''
fn main() {
    use std::io::Read;
    let mut raw = Vec::new();
    std::io::stdin().read_to_end(&mut raw).unwrap();
    let captured = root_observation_from_capture(&raw, false);
    if let Some(record) = locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), captured) {
        write_locate_failure(std::io::stdout().lock(), record);
    }
}
'''
    (root / 'codec.rs').write_text(driver)
    binary = root / 'codec'
    channel = re.search(r'^channel = "([^"]+)"$', (ROOT / 'rust-toolchain.toml').read_text(), re.MULTILINE).group(1)
    subprocess.run(['rustc', '--edition=2024', '-A', 'warnings', 'codec.rs', '-o', str(binary)],
                   cwd=root, env={**os.environ, 'RUSTUP_TOOLCHAIN': channel}, capture_output=True, timeout=30, check=True)
    return binary


class MembershipTests(OrderedCaseTest):
    wrapper = wiring.PidsWiringTests.wrapper

    def test_real_operation_refusals_and_both_real_libtest_layouts(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = build_libtest(Path(directory))
            for index, slot in enumerate(fixture.l.ORDER):
                for name, value, check in [('pids.current', '2\n', 'pids_current'),
                                           ('pids.events', 'PRIVATE_MEMBERSHIP_CANARY\n', 'pids_read')]:
                    record = actual_refusal(slot, name, value)
                    self.assertEqual(record, LOCATE + f' r={index} c={check}')
                    for threads in (1, 2):
                        raw = real_layout(binary, record, threads)
                        self.assertEqual(raw.returncode, 101)
                        capture = raw.stdout.decode()
                        self.assertEqual(capture.count(f" panicked at {PANIC_LOCATION}\n"), 1)
                        rows = capture.splitlines()
                        context = "DOCKERLENS_NATIVE_CHECK: pids_context"
                        prefix = f"test {SELECTED} ... "
                        start, failed = (
                            (prefix + context, "FAILED")
                            if threads == 1
                            else (context, prefix + "FAILED")
                        )
                        self.assertIn(start, rows)
                        self.assertIn(failed, rows)
                        output, trace = self.wrapper(capture, status=raw.returncode)
                        self.assertEqual(output.returncode, 1)
                        self.assertEqual(len(trace), 2)
                        self.assertIn(f'membership_slot={slot} membership_check={check}\n'.encode(), output.stderr)
                        self.assertIn(b'(exit 101)', output.stderr)
                        self.assertIn(b'DOCKERLENS_NATIVE_CHECK: pids_cleanup\n', output.stderr)
                        self.assertNotIn(b'PRIVATE_MEMBERSHIP_CANARY', output.stdout + output.stderr)
            for index in (2, 5):
                slot = fixture.l.ORDER[index]
                record = actual_refusal(slot, 'pids.max', '76\n')
                self.assertEqual(record, LOCATE + f' r={index} c=pids_max m=76')
                for threads in (1, 2):
                    raw = real_layout(binary, record, threads)
                    output, _ = self.wrapper(raw.stdout.decode(), status=raw.returncode)
                    self.assertIn(f'membership_slot={slot} membership_check=pids_max membership_maximum=76\n'.encode(), output.stderr)
                    success = real_layout(binary, record, threads, success=True)
                    self.assertEqual(success.returncode, 0)
                    output, _ = self.wrapper(success.stdout.decode(), status=0)
                    self.assertEqual(output.returncode, 0)
                    self.assertNotIn(b'membership_', output.stdout + output.stderr)
                    self.assertNotIn(b'DOCKERLENS_NATIVE_PIDS_LOCATE', output.stdout + output.stderr)
            record = actual_refusal('rendered16', 'child-directory', '')
            self.assertEqual(record, LOCATE + ' r=3 c=leaf')
            for threads in (1, 2):
                raw = real_layout(binary, record, threads)
                output, _ = self.wrapper(raw.stdout.decode(), status=raw.returncode)
                self.assertIn(b'membership_slot=rendered16 membership_check=leaf\n', output.stderr)

    def test_actual_wrapper_refuses_conflicts_bad_chronology_and_capture_boundaries(self):
        record = actual_refusal('cli_unlimited', 'pids.max', '76\n')
        with tempfile.TemporaryDirectory() as directory:
            binary = build_libtest(Path(directory))
            for threads in (1, 2):
                raw = real_layout(binary, record, threads).stdout.decode()
                self.assertEqual(raw.count(f" panicked at {PANIC_LOCATION}\n"), 1)
                variants = {
                    'competing-ok': raw.replace('failures:\n', 'ok\nfailures:\n', 1),
                    'competing-ignored': raw.replace('failures:\n', 'ignored\nfailures:\n', 1),
                    'indented-ok': raw.replace('failures:\n', '\tok\nfailures:\n', 1),
                    'indented-ignored': raw.replace('failures:\n', ' ignored\nfailures:\n', 1),
                    'indented-extra-summary': raw.replace('failures:\n', '\ttest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\nfailures:\n', 1),
                    'indented-extra-heading': raw.replace('failures:\n', ' failures:\nfailures:\n', 1),
                    'indented-extra-member': raw.replace('failures:\n', '\t' + SELECTED + '\nfailures:\n', 1),
                    'indented-extra-run': raw.replace('running 1 test', 'running 1 test\n\trunning 1 test', 1),
                    'indented-extra-context': raw.replace(CALLER, '\tDOCKERLENS_NATIVE_CHECK: pids_context\n' + CALLER),
                    'indented-extra-cleanup': raw.replace(CALLER, ' DOCKERLENS_NATIVE_CHECK: pids_cleanup\n' + CALLER),
                    'indented-extra-panic': raw.replace(record, "\tthread 'foreign' panicked at src/unrelated.rs:1:1:\n" + record),
                    'indented-extra-test': raw.replace(record, ' test unrelated::test ... ok\n' + record),
                    'indented-extra-caller': raw.replace(record, '\t' + CALLER + '\n' + record),
                    'indented-extra-bind': raw.replace(record, ' DOCKERLENS_NATIVE_PIDS_BIND: s=w_capture_adopt\n' + record),
                    'indented-extra-start': raw.replace(record, '\tDOCKERLENS_NATIVE_PIDS_START: s=source_read k=exception\n' + record),
                    'indented-extra-setup': raw.replace(record, ' DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code=pids-eof\n' + record),
                    'indented-extra-io': raw.replace(record, '\tDOCKERLENS_NATIVE_PIDS_IO: phase=bind kind=eof\n' + record),
                    'indented-duplicate-locate': raw.replace(record, record + '\n\t' + record),
                    'indented-conflicting-locate': raw.replace(record, record + '\n ' + record.replace('m=76', 'm=77')),
                    "old-site": raw.replace(PANIC_LOCATION, "src/native_pids_tests.rs:5386:13:"),
                    "wrong-site": raw.replace(PANIC_LOCATION, "src/native_pids_tests.rs:5387:13:"),
                    "wrong-column": raw.replace(PANIC_LOCATION, "src/native_pids_tests.rs:5384:9:"),
                    "adjacent-column": raw.replace(
                        PANIC_LOCATION, "src/native_pids_tests.rs:5384:12:"
                    ),
                    'wrong-payload': raw.replace('private native PIDs observation refused', 'PRIVATE_MEMBERSHIP_CANARY'),
                    'wrong-roster': raw.replace('    ' + SELECTED, '    unrelated::test'),
                    'foreign-banner': raw.replace(CALLER, '---- unrelated::test stdout ----\n' + CALLER),
                    'extra-terminal': raw.replace('failures:', 'FAILED\nfailures:', 1),
                    'duplicate': raw.replace(record, record + '\n' + record),
                    'conflicting': raw.replace(record, record + '\n' + record.replace('m=76', 'm=77')),
                    'missing-lf': raw.rstrip('\n'),
                    'vertical-tab': raw.replace('\n' + record, '\v' + record),
                    'wrong-role': raw.replace('r=2 c=', 'r=- c='),
                    'wrong-scalar': raw.replace('m=76', 'm=max'),
                    'truncated-scalar': raw.replace('m=76', 'm='),
                }
                for name, capture in variants.items():
                    with self.subTest(threads=threads, case=name):
                        output, _ = self.wrapper(capture, status=101, terminate_output=False)
                        self.assertEqual(output.returncode, 1)
                        self.assertIn(b'(exit 101)', output.stderr)
                        self.assertIn(b'DOCKERLENS_NATIVE_CHECK: pids_cleanup\n', output.stderr)
                        self.assertIn(CALLER.encode(), output.stderr)
                        self.assertNotIn(b'membership_', output.stdout + output.stderr)
                        self.assertNotIn(b'PRIVATE_MEMBERSHIP_CANARY', output.stdout + output.stderr)
                for status in (124, 137, 143):
                    output, _ = self.wrapper(raw, status=status, terminate_output=False)
                    self.assertIn(f'(exit {status})'.encode(), output.stderr)
                    self.assertNotIn(b'membership_', output.stdout + output.stderr)
                bare = raw.replace(record, LOCATE)
                output, _ = self.wrapper(bare, status=101, terminate_output=False)
                self.assertIn((CALLER + ' source_stage=membership source_category=BoundaryRefusal\n').encode(), output.stderr)
                self.assertNotIn(b'membership_', output.stdout + output.stderr)
                cleanup = 'DOCKERLENS_NATIVE_CHECK: pids_cleanup'
                handoff = ('DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n'
                           'DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required')
                owned = 'DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL: measurement=incomplete operation=delete outcome=rejected'
                failed_cleanup = raw.replace(cleanup, '\n'.join((cleanup, handoff, owned)))
                output, _ = self.wrapper(failed_cleanup, status=101, terminate_output=False)
                self.assertIn(b'membership_maximum=76', output.stderr)
                self.assertEqual(owned.encode() in output.stderr, threads == 2)
                for optional in ('', record + '\n' + record, record + ' m=extra', record + '\n\t' + record.replace('m=76', 'm=77')):
                    output, _ = self.wrapper(failed_cleanup.replace(record, optional), status=101, terminate_output=False)
                    self.assertIn(CALLER.encode(), output.stderr)
                    for marker in handoff.splitlines():
                        self.assertIn(marker.encode() + b'\n', output.stderr)
                    self.assertEqual(owned.encode() in output.stderr, threads == 2)
                    self.assertNotIn(b'membership_', output.stdout + output.stderr)

    def test_first_decoder_conflicts_cannot_be_reencoded_into_wrapper_evidence(self):
        record = actual_refusal('cli_unlimited', 'pids.max', '76\n')
        row = (record + '\n').encode()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            codec = build_codec(root)
            libtest = build_libtest(root)
            valid = [row, b'unrelated output\n' + row + b'debug: DOCKERLENS_NATIVE_PIDS_BIND token\n']
            invalid = [row + prefix + other for prefix in (b'', b' ', b'\t', b' \t') for other in (
                row.replace(b'm=76', b'm=77'),
                b'DOCKERLENS_NATIVE_PIDS_BIND: s=w_capture_adopt\n',
                b'DOCKERLENS_NATIVE_PIDS_START: s=source_read k=exception\n',
                (CALLER + '\n').encode(),
                b'DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code=pids-eof\n',
                b'DOCKERLENS_NATIVE_PIDS_IO: phase=bind kind=eof\n')]
            invalid.extend(prefix + row for prefix in (b' ', b'\t', b' \t'))
            for expected, captures in ((row, valid), (b'', invalid)):
                for source in captures:
                    decoded = subprocess.run([str(codec)], input=source, capture_output=True, timeout=3, check=True)
                    self.assertEqual(decoded.stdout, expected)
                    self.assertFalse(decoded.stderr)
                    for threads in (1, 2):
                        raw = real_layout(libtest, decoded.stdout.decode().removesuffix('\n'), threads)
                        self.assertEqual(raw.returncode, 101)
                        output, _ = self.wrapper(raw.stdout.decode(), status=raw.returncode, terminate_output=False)
                        self.assertEqual(output.returncode, 1)
                        self.assertIn(CALLER.encode(), output.stderr)
                        self.assertIn(b'DOCKERLENS_NATIVE_CHECK: pids_cleanup\n', output.stderr)
                        self.assertEqual(b'membership_maximum=76' in output.stderr, bool(expected))


if __name__ == '__main__':
    unittest.main()
