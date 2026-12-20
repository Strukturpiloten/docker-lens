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
COUNTED = "DOCKERLENS_NATIVE_PORT_COUNTED_SET_DIAG: uid=mixed_fixture pid_depth=mixed"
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

    @staticmethod
    def identity_status(pid, parent):
        return (f"Name:\tdockerd\nState:\tS\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{parent}\n"
                "Uid:\t111\t1234\t222\t333\n")

    @staticmethod
    def stat(pid, parent, stamp, name="dockerd", state="S"):
        fields = [state, str(parent), *["0"] * 17, str(stamp), *["0"] * 30]
        return f"{pid} ({name}) {' '.join(fields)}\n"

    def scan_identity(self, parents, *, changes=None, status_override=None, stat_override=None,
                      deadline=False, option="port-observe-v2"):
        scanner = (ROOT / "src/native_dockerd_uid_scan.sh").read_text()
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            for pid, parent in enumerate(parents, 1):
                proc = root / str(pid)
                proc.mkdir()
                (proc / "comm").write_text("dockerd\n")
                (proc / "stat").write_text((stat_override or {}).get(pid, self.stat(pid, parent, pid + 100)))
                (proc / "status").write_text((status_override or {}).get(pid, self.identity_status(pid, parent)))
            for pid, next_stat in (changes or {}).items():
                (root / str(pid) / "readback").write_text(next_stat)
            # Interpose only the synthetic numbered paths. Inject a transition
            # on the second invocation for that path and retain its read count.
            guard = '''
root=$1; shift
port_stat_sample() {
  directory=${1%/stat}
  printf '%s\n' "$2" >> "$root/stat-reads"
  if [ -f "$directory/sample-taken" ]; then
    if [ -f "$directory/readback" ]; then
      cp "$directory/readback" "$1"
    fi
    if [ "${PORT_UID_INERT_DEADLINE-}" = yes ]; then sleep 5; fi
  else
    : > "$directory/sample-taken"
  fi
  original_port_stat_sample "$@"
}
head() {
  printf '%s\n' "$2" >> "$root/head-caps"
  command head "$@"
}
'''
            private = guard + scanner.replace("/proc/", '"$root"/', 1).replace(
                "port_stat_sample() {", "original_port_stat_sample() {", 1)
            argv = ["/bin/sh", "-ec", private, "scanner", path, option]
            if deadline:
                # The actual work timer owns both samples. Model its expiry
                # on the readback without reaching an Engine or starting work.
                argv = ["timeout", "--signal=TERM", "--kill-after=1", "1", *argv]
            result = subprocess.run(
                argv, capture_output=True, text=True, timeout=4, check=False,
                env=dict(os.environ, PORT_UID_INERT_DEADLINE="yes" if deadline else "no"),
            )
            reads = (root / "stat-reads").read_text().splitlines()
            caps = [int(cap) for cap in (root / "head-caps").read_text().splitlines()]
            return result, reads, caps

    def test_scanner_correlates_only_stable_complete_identity_samples(self):
        for parents, relation in (((0, 1), "direct"), ((0, 0), "none"), ((0, 1, 2), "direct")):
            with self.subTest(parents=parents):
                result, reads, caps = self.scan_identity(parents)
                pids = [str(pid) for pid in range(1, len(parents) + 1)]
                self.assertEqual(reads, pids * 2)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, "")
                self.assertEqual(result.stdout, f"{len(parents)}:1234\nP2 complete=many incomplete=0 race=0 "
                                               f"relation={relation} lifetime=stable peer=unavailable\n")
                self.assertEqual(caps.count(1025), 2 * len(parents))
                self.assertTrue(all(0 < cap <= 16384 - 2050 + 1 for cap in caps))

    def test_counted_scan_distinguishes_uid_and_depth_without_changing_primary(self):
        first = self.identity_status(1, 0).replace("\t1234\t", "\t1000\t")
        first += "NStgid:\t1\nNSpid:\t1\n"
        second = self.identity_status(2, 1) + "NStgid:\t2\t8\nNSpid:\t2\t8\n"
        frame = "complete=many incomplete=0 race=0 relation=direct lifetime=stable"
        for record, expected in (
            (second, f"P3 {frame} set1=mf-mx......"),
            (second.replace("NSpid:", "NSpid "), f"P3 {frame} set1=mf-na......"),
            (second + "NSpid:\t2\t8\n", f"P3 {frame} set1=mf-na......"),
            (second.replace("\t222\t", "\tinvalid\t"), f"P2 {frame} peer=unavailable"),
        ):
            with self.subTest(expected=expected, record=record):
                result, reads, _ = self.scan_identity(
                    (0, 1), option="port-observe-v3", status_override={1: first, 2: record}
                )
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertEqual(result.stdout, f"2:1234\n{expected}\n")
                self.assertEqual(reads, ["1", "2", "1", "2"])

    def test_scanner_abstains_on_incomplete_untrusted_or_changed_identity(self):
        primary = "2:1234\n"
        detail = "P2 complete=many incomplete=0 race=0 relation=unavailable lifetime="
        for opts, expected, reads in (
            ({"status_override": {1: self.status(), 2: self.status()}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"status_override": {2: self.identity_status(2, 1) + "Pid:\t2\n"}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"status_override": {2: self.identity_status(2, 1).replace("Tgid:\t2", "Tgid:\t1")}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"stat_override": {2: self.stat(7, 1, 900)}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"stat_override": {2: self.stat(2, 1, 900).rstrip("\n")}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"stat_override": {2: self.stat(2, 1, 900).replace("dockerd", "dockerd\0")}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"stat_override": {2: self.stat(2, 1, "18446744073709551616")}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"stat_override": {2: "X" * 2048}},
             detail + "unavailable peer=unavailable\n", ["1", "2"]),
            ({"stat_override": {1: self.stat(1, 0, "18446744073709551615"),
                                2: self.stat(2, 1, "18446744073709551614")}},
             detail + "stable peer=unavailable\n", ["1", "2", "1", "2"]),
            ({"changes": {2: self.stat(2, 1, 8987654321)}},
             detail + "changed peer=unavailable\n", ["1", "2", "1", "2"]),
            ({"changes": {2: self.stat(2, 1, 102, name="private-helper")}},
             detail + "changed peer=unavailable\n", ["1", "2", "1", "2"]),
            ({"changes": {2: self.stat(2, 1, 102, state="Z")}},
             detail + "changed peer=unavailable\n", ["1", "2", "1", "2"]),
            ({"changes": {2: self.stat(2, 0, 102)}},
             detail + "stable peer=unavailable\n", ["1", "2", "1", "2"]),
            ({"changes": {2: "invalid\n"}},
             detail + "unavailable peer=unavailable\n", ["1", "2", "1", "2"]),
            ({"status_override": {1: "Name:\tdockerd\n"}},
             "P1 complete=1 incomplete=1 race=0\n", ["1", "2"]),
            ({"status_override": {2: self.identity_status(2, 1) + "Groups:\t" + (" " * 16384) + "\n"}},
             "", ["1", "2"]),
        ):
            with self.subTest(opts={key: list(value) for key, value in opts.items()}):
                result, observed, _ = self.scan_identity((0, 1), **opts)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(observed, reads)
                self.assertEqual(result.stderr, "")
                self.assertEqual(result.stdout, primary + expected)
        result, observed, _ = self.scan_identity((2, 1))
        self.assertEqual(result.stdout, primary + detail + "stable peer=unavailable\n")
        self.assertEqual(observed, ["1", "2", "1", "2"])
        result, observed, _ = self.scan_identity((0,))
        self.assertEqual((result.returncode, result.stdout, observed), (0, "1:1234\n", ["1"]))

    def test_scanner_obeys_existing_timer_boundary(self):
        result, observed, _ = self.scan_identity((0, 1), deadline=True)
        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.stdout, "2:1234\n")
        self.assertEqual(observed, ["1", "2", "1"])

    def test_scanner_caps_identity_reads_without_changing_primary_count(self):
        admitted = [str(pid) for pid in range(1, 9)]
        result, reads, _ = self.scan_identity((0,) * 8)
        self.assertEqual(reads, admitted * 2)
        self.assertEqual(result.stdout, "8:1234\nP2 complete=many incomplete=0 race=0 "
                                        "relation=none lifetime=stable peer=unavailable\n")
        result, reads, _ = self.scan_identity((0,) * 9)
        self.assertEqual(reads, admitted)
        self.assertEqual((result.returncode, result.stdout), (0, "9:1234\n"))

    def test_scanner_requires_raw_framing_before_identity_inference(self):
        clean = self.identity_status(2, 1)
        refused = "2:1234\n"
        for field in ("Pid:", "Tgid:", "PPid:"):
            line = next(row for row in clean.splitlines() if row.startswith(field))
            for untrusted in (line + "\0", line + "\r", line + " ", line.replace("\t", " ", 1)):
                with self.subTest(field=field, framing=repr(untrusted)):
                    record = clean.replace(line + "\n", untrusted + "\n", 1)
                    result, reads, _ = self.scan_identity((0, 1), status_override={2: record})
                    self.assertEqual((result.returncode, result.stderr, reads), (0, "", ["1", "2"]))
                    self.assertIn(result.stdout, (refused, refused +
                                  "P2 complete=many incomplete=0 race=0 relation=unavailable "
                                  "lifetime=unavailable peer=unavailable\n"))
        for record, primary in (
            (clean.replace("Pid:\t2", "Pid:\t2" + (" " * 2048), 1), refused),
            (clean.replace("Uid:", ("\n" * 2048) + "Uid:"), refused),
            (clean.replace("Uid:\t111\t1234", "Uid:\t111" + (" " * 2048) + "1234"), refused),
            (clean.replace("Uid:\t111\t1234", "Uid:\t111" + (" " * 2048) + "1234").rstrip("\n"), "2:\n"),
            (clean[:-1], "2:\n"),
        ):
            with self.subTest(primary=primary, size=len(record)):
                result, reads, _ = self.scan_identity((0, 1), status_override={2: record})
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, primary, ""))
                self.assertEqual(reads, ["1", "2"])

    def test_scanner_charges_prefetched_bytes_to_existing_raw_allowance(self):
        prefix = self.identity_status(2, 1)
        allowance = 16384 - 2 * 1025
        for extra in (0, 1):
            with self.subTest(extra=extra):
                tail = "Groups:\t" + (" " * (allowance + extra - len(prefix) - 9)) + "\n"
                record = prefix + tail
                self.assertEqual(len(record), allowance + extra)
                result, reads, caps = self.scan_identity((0, 1), status_override={2: record})
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertEqual(caps.count(1024), 2)
                self.assertIn(allowance - 1024 + 1, caps)
                if extra:
                    self.assertEqual((result.stdout, reads), ("2:1234\n", ["1", "2"]))
                else:
                    self.assertEqual(result.stdout, "2:1234\nP2 complete=many incomplete=0 race=0 "
                                                    "relation=direct lifetime=stable peer=unavailable\n")
                    self.assertEqual(reads, ["1", "2", "1", "2"])

    def test_scanner_recognizes_raw_identity_labels_before_delimiter(self):
        clean = self.identity_status(2, 1)
        primary = "2:1234\n"
        unavailable = ("P2 complete=many incomplete=0 race=0 relation=unavailable "
                       "lifetime=unavailable peer=unavailable\n")
        for field, conflicting in (("Pid:", "3"), ("Tgid:", "3"), ("PPid:", "0")):
            duplicate = field + conflicting + "\n"
            before_uid = clean.replace("Uid:", duplicate + "Uid:", 1)
            after_cap = clean + "Groups:\t" + (" " * 1100) + "\n" + duplicate
            # Cover cap before, within and just after the label, and
            # between the duplicate's value and its line ending.
            records = [before_uid, after_cap]
            for consumed in range(len(duplicate) + 1):
                pad = "Groups:\t" + (" " * (1024 - len(clean) - 9 - consumed)) + "\n"
                records.append(clean + pad + duplicate)
            for index, record in enumerate(records):
                with self.subTest(field=field, position=index):
                    result, reads, _ = self.scan_identity((0, 1), status_override={2: record})
                    self.assertEqual((result.returncode, result.stderr, reads), (0, "", ["1", "2"]))
                    self.assertIn(result.stdout, (primary, primary + unavailable))
        clean += "NSpid:\t2\nNStgid:\t2\n"
        result, reads, _ = self.scan_identity((0, 1), status_override={2: clean})
        self.assertEqual((result.returncode, result.stderr, reads), (0, "", ["1", "2", "1", "2"]))
        self.assertEqual(result.stdout, primary + "P2 complete=many incomplete=0 race=0 "
                                        "relation=direct lifetime=stable peer=unavailable\n")

    def test_scanner_counts_only_living_dockerd(self):
        reference = 'include_str!("native_dockerd_uid_scan.sh")'
        self.assertIn(reference, SOURCE.read_text())
        attachment = (ROOT / "src/native_network_attachment_tests.rs").read_text()
        shared_oracle = (ROOT / "src/native_daemon_uid.rs").read_text()
        self.assertIn("uid_slot.args(UidOracle::Attachment,", attachment)
        self.assertIn("Self::Attachment => STOCK_SCAN,", shared_oracle)
        self.assertIn(reference, shared_oracle)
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

    def wrapper(self, transcript, status=101, *, lane="debian11-rootless", mode="rootless",
                libtest=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cargo = root / "cargo"
            if libtest is None:
                cargo.write_text(
                    "#!/bin/sh\n"
                    f"case \" $* \" in *' --list '*) printf '%s\\n' '{SELECTED}: test' ;;\n"
                    '*) cat "$PORT_UID_TRANSCRIPT"; exit "$PORT_UID_STATUS" ;; esac\n'
                )
            else:
                cargo.write_text(
                    "#!/bin/sh\n"
                    'while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done\n'
                    '[ "$#" -gt 0 ] || exit 2\n'
                    'shift\nexec "$PORT_UID_LIBTEST" "$@"\n'
                )
            cargo.chmod(0o700)
            raw = root / "transcript"
            raw.write_text(transcript)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                       PORT_UID_TRANSCRIPT=str(raw), PORT_UID_STATUS=str(status),
                       PORT_UID_LIBTEST=str(libtest or ""), NATIVE_LANE=lane, NATIVE_DAEMON_MODE=mode)
            env.pop("RUST_TEST_NOCAPTURE", None)
            return subprocess.run(
                [str(WRAPPER), "native_port", "live_port_publications_match_engine"],
                env=env,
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

    def test_wrapper_projects_identity_only_for_bound_debian_failure(self):
        fields = "rejected count=multiple uid=numeric complete=many incomplete=0 race=0"
        valid = fields + " relation=direct lifetime=stable peer=unavailable"
        at = self.coordinate(fields)
        for captured in (True, False):
            for row, lane, mode, status, projected in (
                (valid, "debian11-rootless", "rootless", 101, True),
                (fields + " relation=unavailable lifetime=changed peer=unavailable",
                 "debian11-rootless", "rootless", 101, True),
                (valid, "upstream-rootless", "rootless", 101, False),
                (valid, "debian11-rootless", "rootful", 101, False),
                (valid, "debian11-rootless", "rootless", 124, False),
                (valid.replace("incomplete=0", "incomplete=1"), "debian11-rootless", "rootless", 101, False),
                (valid.replace("race=0", "race=1"), "debian11-rootless", "rootless", 101, False),
                (valid.replace("lifetime=stable", "lifetime=changed"), "debian11-rootless", "rootless", 101, False),
                (valid.replace("peer=unavailable", "peer=matched"), "debian11-rootless", "rootless", 101, False),
                (valid + " pid=9876543", "debian11-rootless", "rootless", 101, False),
            ):
                with self.subTest(captured=captured, row=row, lane=lane, mode=mode, status=status):
                    payload = DETAIL + f"outcome={row}"
                    result = self.wrapper(self.transcript(payload, captured=captured, site=at), status,
                                          lane=lane, mode=mode)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(DETAIL in result.stderr, projected)
                    if projected:
                        self.assertEqual(result.stderr.splitlines().count(payload), 1)
                    self.assertNotIn("9876543", result.stderr)
                    self.assertIn(CLEANUP, result.stderr)

    def test_counted_wrapper_preserves_original_failure_and_separate_cleanup(self):
        fields = ("rejected count=multiple uid=numeric complete=many incomplete=0 race=0 "
                  "relation=none lifetime=stable peer=unavailable")
        payload = DETAIL + "outcome=" + fields
        for captured in (True, False):
            with self.subTest(captured=captured):
                raw = self.transcript(payload, captured=captured, site=self.coordinate(fields))
                baseline = self.wrapper(raw)
                self.assertEqual(baseline.stderr.splitlines().count(payload), 1)
                self.assertIn(CLEANUP, baseline.stderr)
                self.assertIn("failed (exit 101)", baseline.stderr)
                for evidence, projected in (
                    (COUNTED, COUNTED),
                    (COUNTED + " listener=joined", COUNTED + " listener=joined"),
                    (COUNTED + " listener=timeout", COUNTED + " listener=timeout"),
                    (COUNTED + " listener=late", COUNTED + " listener=late"),
                    (COUNTED + " listener=mount", COUNTED + " listener=mount"),
                    (COUNTED + " listener=DLPORT-LISTENER2 joined 1000 12:34", COUNTED),
                    (COUNTED + " listener=joined uid=PRIVATE_CANARY", COUNTED),
                    (COUNTED + "\n" + COUNTED, None),
                    (COUNTED.replace("pid_depth=mixed", "pid_depth=PRIVATE_CANARY"), None),
                    ("unrelated\n" + COUNTED, None),
                ):
                    with self.subTest(evidence=evidence):
                        result = self.wrapper(raw.replace(payload, payload + "\n" + evidence))
                        expected = baseline.stderr
                        if projected:
                            expected = expected.replace(payload, projected + "\n" + payload)
                        self.assertEqual((result.returncode, result.stdout, result.stderr),
                                         (1, baseline.stdout, expected))
                raw = raw.replace(payload, payload + "\n" + COUNTED + " listener=joined")
                wrong_lane = self.wrapper(raw, lane="upstream-rootless")
                self.assertEqual(wrong_lane.returncode, 1)
                self.assertNotIn("DOCKERLENS_NATIVE_PORT_COUNTED_SET_DIAG", wrong_lane.stderr)
                self.assertIn(CLEANUP, wrong_lane.stderr)
                failed_cleanup = CLEANUP.replace("outcome=pass", "outcome=fail")
                result = self.wrapper(raw.replace(CLEANUP, failed_cleanup))
                self.assertEqual(result.returncode, 1)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertIn(failed_cleanup, result.stderr)
                self.assertIn(payload, result.stderr)

    def test_listener_branch_marker_requires_one_closed_match_and_a_pass(self):
        marker = "DOCKERLENS_NATIVE_CHECK: port_serving_listener_verified"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\n"
        for evidence, lane, status, expected in (
            (marker, "debian11-rootless", 0, True),
            (f"test {SELECTED} ... {marker}", "debian11-rootless", 0, True),
            (f"test other::test ... {marker}", "debian11-rootless", 0, False),
            (marker, "upstream-rootless", 0, False),
            (marker, "debian11-rootless", 101, False),
            (marker + "\n" + marker, "debian11-rootless", 0, False),
            (f"{marker}\ntest {SELECTED} ... {marker}", "debian11-rootless", 0, False),
            (marker + " uid=1000", "debian11-rootless", 0, False),
        ):
            with self.subTest(evidence=evidence, lane=lane, status=status):
                result = self.wrapper(f"running 1 test\n{evidence}\n{summary}", status, lane=lane)
                self.assertEqual(result.returncode, int(status != 0))
                self.assertEqual(result.stdout.splitlines().count(marker), int(expected))
                self.assertNotIn("uid=1000", result.stdout + result.stderr)

    def test_listener_branch_marker_survives_real_default_libtest_capture(self):
        marker = "DOCKERLENS_NATIVE_CHECK: port_serving_listener_verified"
        signature = "fn emit_port_serving_listener_marker() {"
        source = SOURCE.read_text()
        start = source.index(signature)
        end = source.index("\n}", start) + len("\n}")
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "listener_marker.rs"
            libtest = fixture.with_suffix("")
            fixture.write_text(
                "use std::io::Write;\n" + source[start:end] + "\n"
                "mod native_port_tests {\n"
                "    #[test]\n"
                "    #[ignore]\n"
                "    fn live_port_publications_match_engine() {\n"
                '        eprintln!("PRIVATE_LIBTEST_CANARY");\n'
                "        super::emit_port_serving_listener_marker();\n"
                "    }\n"
                "}\n"
            )
            build = subprocess.run(["rustc", "--edition=2024", "--test", str(fixture),
                                    "-o", str(libtest)], cwd=ROOT, capture_output=True,
                                   text=True, timeout=30, check=False)
            self.assertEqual(build.returncode, 0, build.stderr)
            result = self.wrapper("", libtest=libtest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [marker,
                         "required native test passed: native_port::live_port_publications_match_engine"])
        self.assertNotIn("PRIVATE_LIBTEST_CANARY", result.stdout + result.stderr)
