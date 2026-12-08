"""Exercise the port daemon scanner and its closed wrapper projection."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/native_port_tests.rs"
WRAPPER = ROOT / "scripts/run-exact-native-test.sh"
SELECTED = "native_port_tests::live_port_publications_match_engine"
PHASE = "DOCKERLENS_NATIVE_CHECK: port_outer_identity"
CLEANUP = "DOCKERLENS_NATIVE_PORT_CLEANUP_DIAG: attempt=primary outcome=pass reserve=reserved mutation=clear"
DETAIL = "DOCKERLENS_NATIVE_PORT_DAEMON_UID_DIAG: "
SUMMARY = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out;"


class NativePortDaemonUidTests(unittest.TestCase):
    def scan(self, rows, observe=False):
        scanner = (ROOT / "src/native_dockerd_uid_scan.sh").read_text()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for pid, status in enumerate(rows, 1):
                process = root / str(pid)
                process.mkdir()
                (process / "comm").write_text("dockerd\n")
                (process / "status").write_text(status)
            # Use only test-provided proc files and the real POSIX shell code.
            private = 'root=$1; shift\n' + scanner.replace("/proc/", '"$root"/', 1)
            option = ["port-observe-v1"] if observe else []
            result = subprocess.run(
                ["/bin/sh", "-ec", private, "scanner", directory, *option],
                capture_output=True, text=True, timeout=3, check=True,
            )
            self.assertEqual(result.stderr, "")
            return result.stdout

    @staticmethod
    def status(state="S", uid="1234", name="dockerd"):
        return f"Name:\t{name}\nState:\t{state}\nUid:\t111\t{uid}\t222\t333\n"

    def test_scanner_counts_only_living_dockerd(self):
        reference = 'include_str!("native_dockerd_uid_scan.sh")'
        self.assertIn(reference, SOURCE.read_text())
        self.assertIn(reference, (ROOT / "src/native_network_attachment_tests.rs").read_text())
        for states, expected in (
            (("S", "Z"), "1:1234\n"),
            (("Z",), "0:\n"),
            (("S",), "1:1234\n"),
            (("S", "X", "x"), "1:1234\n"),
            (("S", "S"), "2:1234\n"),
        ):
            with self.subTest(states=states):
                self.assertEqual(self.scan([self.status(state) for state in states]), expected)

    def test_scanner_observes_only_a_multiple_refusal(self):
        live = self.status()
        changed = self.status(name="exe")
        for rows, primary, optional in (
            ([], "0:\n", ""),
            ([self.status(uid="0")], "1:0\n", ""),
            ([live, self.status("Z"), self.status("X"), self.status("x")], "1:1234\n", ""),
            ([live, changed], "1:1234\n", ""),
            ([live, live], "2:1234\n", "P1 complete=many incomplete=0 race=0\n"),
            ([live, changed, live], "2:1234\n", "P1 complete=many incomplete=0 race=1\n"),
            ([self.status(name="dockerd extra"), live], "2:1234\n", "P1 complete=1 incomplete=0 race=1\n"),
            ([live, "Name:\tdockerd extra\n"], "2:\n", "P1 complete=1 incomplete=1 race=1\n"),
            ([live, self.status(name="dockerd extra") + "Uid:\t111\t5678\t222\t333\n"],
             "2:1234\n", "P1 complete=1 incomplete=1 race=1\n"),
            ([live, self.status(name="dockerd extra") + "Name:\tdockerd\n"],
             "2:1234\n", "P1 complete=1 incomplete=1 race=0\n"),
            ([self.status().replace("State:\tS\n", ""), live], "2:1234\n", "P1 complete=1 incomplete=1 race=0\n"),
            ([live, "Name:\tdockerd\nState:\tS\n"], "2:\n", "P1 complete=1 incomplete=1 race=0\n"),
            ([self.status().replace("Name:\tdockerd\n", ""), live], "2:1234\n", "P1 complete=1 incomplete=1 race=0\n"),
            ([live, "State:\tS\nUid:\t111\t5678\t222\t333\nName:\tdockerd\n"],
             "2:\n", ""),
            ([live, "State:\tS\nUid:\t111\t5678\t222\t333\nName:\telsewhere\n"],
             "2:\n", ""),
            ([live, self.status(uid="4294967296")], "2:4294967296\n", "P1 complete=1 incomplete=1 race=0\n"),
            ([live, live + "Uid:\t111\t5678\t222\t333\n"], "2:1234\n", "P1 complete=1 incomplete=1 race=0\n"),
            ([live, live + "Name:\texe\n"], "2:1234\n", "P1 complete=1 incomplete=1 race=0\n"),
            ([live, live + "Uid:\t111\t5678\t222\t333"], "2:1234\n", ""),
            ([live, live + "Groups:\t0\0\n"], "2:1234\n", ""),
            ([live, live + "Groups:\t" + (" " * 24576) + "\n"], "2:1234\n", ""),
            ([live, live + "Groups:\t" + ("1 " * 8192) + "\n"], "2:1234\n", ""),
            ([live, live + ("Other:\t0\n" * 100)], "2:1234\n", ""),
            ([live] * 9, "9:1234\n", ""),
        ):
            with self.subTest(primary=primary, optional=optional):
                self.assertEqual(self.scan(rows), primary)
                self.assertEqual(self.scan(rows, observe=True), primary + optional)

    def wrapper(self, transcript, status=101):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cargo = root / "cargo"
            cargo.write_text(
                "#!/bin/sh\n"
                f"case \" $* \" in *' --list '*) printf '%s\\n' '{SELECTED}: test' ;;\n"
                '*) cat "$PORT_UID_TRANSCRIPT"; exit "$PORT_UID_STATUS" ;; esac\n'
            )
            cargo.chmod(0o700)
            raw = root / "transcript"
            raw.write_text(transcript)
            return subprocess.run(
                [str(WRAPPER), "native_port", "live_port_publications_match_engine"],
                env=dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                         PORT_UID_TRANSCRIPT=str(raw), PORT_UID_STATUS=str(status)),
                capture_output=True, text=True, timeout=8, check=False,
            )

    def coordinate(self, fields):
        source = SOURCE.read_text()
        outcome = fields.split()[0]
        marker = source.index(DETAIL + f"outcome={outcome}")
        macro = source.rindex("assert!(" if outcome == "mode_mismatch" else "panic!(", 0, marker)
        return source.count("\n", 0, macro) + 1, macro - source.rindex("\n", 0, macro)

    def transcript(self, payload, *, captured, site):
        line, column = site
        panic = f"thread '{SELECTED}' (10102) panicked at src/native_port_tests.rs:{line}:{column}:"
        work = f"{PHASE}\n\n{panic}\n{payload}\n{CLEANUP}\n"
        if captured:
            body = f"test {SELECTED} ... FAILED\n\nfailures:\n\n---- {SELECTED} stdout ----\n{work}"
        else:
            body = f"test {SELECTED} ... {work}FAILED\n\nfailures:\n\n"
        return f"running 1 test\n{body}\nfailures:\n    {SELECTED}\n\n{SUMMARY}\n"

    def test_wrapper_projects_closed_uid_failure_in_both_layouts(self):
        for captured in (True, False):
            for fields in (
                "rejected count=zero uid=missing",
                "rejected count=one uid=nonnumeric",
                "rejected count=multiple uid=numeric",
                "rejected count=multiple uid=numeric complete=many incomplete=0 race=0",
                "rejected count=multiple uid=missing complete=0 incomplete=1 race=0",
                "rejected count=multiple uid=nonnumeric complete=1 incomplete=1 race=1",
                "mode_mismatch count=one uid=numeric",
                "child_failure",
                "malformed",
            ):
                with self.subTest(captured=captured, fields=fields):
                    payload = DETAIL + f"outcome={fields}"
                    result = self.wrapper(
                        self.transcript(payload, captured=captured, site=self.coordinate(fields))
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stderr.splitlines().count(payload), 1)
                    self.assertIn(CLEANUP, result.stderr)

    def test_wrapper_refuses_unowned_or_nonfinite_detail(self):
        payload = DETAIL + "outcome=rejected count=multiple uid=numeric"
        clean = self.transcript(
            payload, captured=True, site=self.coordinate("rejected count=multiple uid=numeric")
        )
        for transcript, status in (
            (clean.replace(payload, payload + " 23456"), 101),
            (clean.replace(payload, payload.replace("count=multiple", "count=17")), 101),
            (clean.replace(payload, payload + "\n" + payload), 101),
            (clean.replace(payload + "\n", ""), 101),
            (clean.replace(payload, "unrelated panic\n" + payload), 101),
            (clean.replace(PHASE, "DOCKERLENS_NATIVE_CHECK: port_context"), 101),
            (clean.replace(f"---- {SELECTED} stdout ----", "---- foreign stdout ----"), 101),
            (clean.replace(f"    {SELECTED}\n", f"    {SELECTED}\n    foreign\n"), 101),
            (clean, 124),
        ):
            with self.subTest(transcript=transcript, status=status):
                result = self.wrapper(transcript, status)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(DETAIL, result.stderr)
                self.assertNotIn("23456", result.stderr)
                self.assertIn(CLEANUP, result.stderr)

    def test_wrapper_refuses_unbound_scan_categories_without_losing_cleanup(self):
        rejected = "rejected count=multiple uid=numeric"
        suffix = " complete=many incomplete=0 race=0"
        site = self.coordinate(rejected)
        for captured in (True, False):
            for fields, at, status in (
                (rejected + " complete=1 incomplete=0 race=0", site, 101),
                (rejected.replace("numeric", "missing") + suffix, site, 101),
                (rejected.replace("numeric", "nonnumeric") + suffix, site, 101),
                (rejected.replace("numeric", "missing") + " complete=1 incomplete=0 race=1", site, 101),
                (rejected.replace("multiple", "one") + suffix, site, 101),
                (rejected + suffix + " pid=987654", site, 101),
                (rejected + suffix, (site[0], site[1] + 1), 101),
                (rejected + suffix, site, 124),
            ):
                with self.subTest(captured=captured, fields=fields, at=at, status=status):
                    result = self.wrapper(
                        self.transcript(DETAIL + "outcome=" + fields, captured=captured, site=at), status
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn(DETAIL, result.stderr)
                    self.assertNotIn("987654", result.stderr)
                    self.assertIn(CLEANUP, result.stderr)

    def test_wrapper_refuses_stale_or_wrong_uid_guard_in_both_layouts(self):
        payload = DETAIL + "outcome=rejected count=multiple uid=numeric"
        line, column = self.coordinate("rejected count=multiple uid=numeric")
        for captured in (True, False):
            for site in ((1204, 9), (1256, 9), (1346, 9), (1387, 18), (line, column + 1)):
                with self.subTest(captured=captured, site=site):
                    result = self.wrapper(self.transcript(payload, captured=captured, site=site))
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("failed (exit 101)", result.stderr)
                    self.assertNotIn(DETAIL, result.stderr)
                    self.assertIn(f"DOCKERLENS_NATIVE_PANIC: source=native_port_tests line={site[0]} column={site[1]}",
                                  result.stderr)
                    self.assertIn(CLEANUP, result.stderr)

    def test_wrapper_refuses_impossible_uid_fields_at_current_guard(self):
        for fields, extra in (
            ("child_failure", " count=one uid=missing"),
            ("malformed", " count=one uid=missing"),
            ("mode_mismatch count=one uid=numeric", " uid=missing"),
            ("rejected count=zero uid=missing", " uid=numeric"),
        ):
            with self.subTest(fields=fields):
                transcript = self.transcript(
                    DETAIL + f"outcome={fields}{extra}", captured=True, site=self.coordinate(fields)
                )
                result = self.wrapper(transcript)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(DETAIL, result.stderr)
                self.assertIn(CLEANUP, result.stderr)
