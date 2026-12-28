"""Bounded call-6 wrapper capture controls with an inert Cargo substitute."""
import os
from pathlib import Path
import tempfile
import unittest

from native_timeout_support import run_exact_fixture

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'native_network'
RICH = 'live_network_render_matches_engine'
ADJACENT = 'live_internal_network_blocks_external_egress'


class NetworkCaptureWiringTests(unittest.TestCase):
    def invoke(self, case, selected=RICH):
        with tempfile.TemporaryDirectory(prefix='network-capture-control-') as name:
            root = Path(name)
            tools, captures = root / 'bin', root / 'captures'
            tools.mkdir()
            captures.mkdir(mode=0o700)
            cargo = tools / 'cargo'
            cargo.write_text('''#!/usr/bin/env python3
import os, signal, sys
selected = os.environ['SELECTED']
listing = '--list' in sys.argv
case = os.environ['CASE']
if listing:
    result = ('native_network_tests::' + selected + ': test\\n').encode()
else:
    result = b'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\\n'
if case == ('listing-overflow' if listing else 'run-overflow'):
    result += b'x' * 1048577
if case == ('listing-nul' if listing else 'run-nul'):
    result += b'\\0private-canary'
if case == ('listing-term' if listing else 'run-term'):
    os.kill(os.getpid(), signal.SIGTERM)
if not listing and case == 'run-kill':
    os.kill(os.getpid(), signal.SIGKILL)
sys.stdout.buffer.write(result)
''')
            cargo.chmod(0o700)
            mktemp = tools / 'mktemp'
            mktemp.write_text('#!/bin/sh\nprintf used > "$MKTRACE"\nexec /usr/bin/mktemp "$@"\n')
            mktemp.chmod(0o700)
            trace = root / 'mktemp-used'
            result = run_exact_fixture(['/bin/bash', str(ROOT / "scripts/run-exact-native-test.sh"), TARGET, selected],
                env={'PATH': f'{tools}:/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': str(captures),
                     'SELECTED': selected, 'CASE': case, 'MKTRACE': str(trace)},
                capture_output=True, timeout=8, check=False)
            self.assertEqual(list(captures.iterdir()), [])
            self.assertNotIn(b'private-canary', result.stdout + result.stderr)
            return result, trace.exists()

    def test_exact_call_accepts_valid_summary_and_cleans_capture(self):
        result, captured = self.invoke('valid')
        self.assertTrue(captured)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, f'required native test passed: {TARGET}::{RICH}\n'.encode(), b''))

    def test_listing_and_run_overflow_or_nul_refuse_and_cleanup(self):
        for case in ('listing-overflow', 'run-overflow', 'listing-nul', 'run-nul'):
            with self.subTest(case=case):
                result, captured = self.invoke(case)
                self.assertTrue(captured)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b'required native test passed:', result.stdout)

    def test_adjacent_network_selector_keeps_original_no_capture_path(self):
        result, captured = self.invoke('valid', ADJACENT)
        self.assertFalse(captured)
        self.assertEqual((result.returncode, result.stderr), (0, b''))

    def test_real_signalled_cargo_preserves_closed_stderr_and_original_status(self):
        for case, code, message in (
            ('listing-term', 143, f'failed to list required ignored native test {TARGET}::{RICH} (exit 143)\n'),
            ('run-term', 143, f'required native test {TARGET}::{RICH} failed (exit 143)\n'),
            ('run-kill', 137, f'required native test {TARGET}::{RICH} failed (exit 137)\n'),
        ):
            with self.subTest(case=case, code=code):
                result, captured = self.invoke(case)
                self.assertTrue(captured)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', message.encode()))


if __name__ == '__main__':
    unittest.main()
