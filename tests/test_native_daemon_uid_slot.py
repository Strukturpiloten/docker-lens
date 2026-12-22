"""Inert custody and deadline controls for the owned Debian UID slot."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src/native_daemon_uid_slot.sh"
CID = "a" * 64
RUN = "Ab12Cd34"
START = "2026-12-19T23:00:00.123Z"


class DebianUidSlotTests(unittest.TestCase):
    def test_slot_clock_refuses_shift_and_expiry_only_on_multiple(self):
        with tempfile.TemporaryDirectory() as temporary:
            uptime = Path(temporary) / "uptime"
            uptime.write_text("123.45 0.00\n")
            stat_path = Path(temporary) / "stat"
            stat_path.write_text("1 (systemd) S " + "1 " * 18 + "891 " + "1 " * 29 + "1\n")
            script = (SCRIPT.read_text().replace("/proc/uptime", str(uptime))
                      .replace("/proc/1/stat", str(stat_path)))

            def run_slot(host, legacy, roster=""):
                return subprocess.run(
                    ["/usr/bin/timeout", "0.75s", "/bin/sh", "-ec", script, script,
                     str(host), "3", legacy, roster, "", "891"],
                    capture_output=True, timeout=4, check=False,
                )

            legacy_singleton = "sleep 0.45; printf '1:1000\\n'"
            singleton = run_slot(12120, legacy_singleton)
            self.assertEqual((singleton.returncode, singleton.stdout), (0, b"1:1000\n"))
            self.assertEqual(run_slot(12346, legacy_singleton).returncode, 0)
            legacy_multiple = "printf '2:1234\\n'"
            self.assertEqual(run_slot(12346, legacy_multiple, "exit 83").returncode, 124)
            self.assertEqual(run_slot(12095, legacy_multiple, "exit 83").returncode, 124)
            # Only 250 ms of TERM time remains. A command that ignores TERM
            # must be killed by the guest supervisor without proof.
            killed = run_slot(12120, legacy_multiple, "trap '' TERM; sleep 2")
            self.assertIn(killed.returncode, (-9, 137))
            self.assertEqual(killed.stdout, b"2:1234\n")

    def test_guest_slot_preserves_shell_framing_and_refuses_a_changed_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            stat_path = Path(temporary) / "stat"
            uptime = Path(temporary) / "uptime"
            uptime.write_text("123.45 0.00\n")
            script = (SCRIPT.read_text().replace("/proc/uptime", str(uptime))
                      .replace("/proc/1/stat", str(stat_path)))
            legacy = "printf '2:1234\\n'"
            roster = ("printf '2:1234\\nP3 complete=many incomplete=0 race=0 relation=none "
                      "lifetime=stable set1=mf-mx......\\n'")
            probe = 'print "DLPORT-LISTENER2 joined 1000 12:34\\n";'

            def run_slot(ticks, scan):
                stat_path.write_text("1 (systemd) S " + "1 " * 18 + f"{ticks} " + "1 " * 29 + "1\n")
                return subprocess.run(
                    ["/bin/sh", "-ec", script, script, "12345", "3", legacy, scan, probe, "891"],
                    capture_output=True, timeout=2, check=False,
                )

            positive = run_slot("891", roster)
            self.assertEqual(positive.returncode, 0)
            self.assertEqual(positive.stdout, (
                b"2:1234\n2:1234\nP3 complete=many incomplete=0 race=0 relation=none "
                b"lifetime=stable set1=mf-mx......\nDLPORT-LISTENER2 joined 1000 12:34\n"
            ))
            changed = run_slot("892", roster)
            self.assertEqual((changed.returncode, changed.stdout), (0, b"2:1234\n"))
            terminal_only = run_slot("891", "printf '1:1000\\n'")
            self.assertEqual((terminal_only.returncode, terminal_only.stdout), (0, b"2:1234\n1:1000\n"))


if __name__ == "__main__":
    unittest.main()
