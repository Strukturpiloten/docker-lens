"""Private, inert controls for the exact Debian resolver startup projection."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/native-dns-peer-journal.py"
PEER = "b" * 64
START = 1796653501000000
END = START + 10_000_000
CANARY = "PRIVATE_STARTUP_BYTES"


def record(error, *, operation="Resolver Start failed", peer=PEER, timestamp=START + 1):
    message = operation + f' for container {peer}, "{error}"'
    return {
        "MESSAGE": 'time="2026-12-07T12:00:00.123Z" level=error msg=' + json.dumps(message),
        "_BOOT_ID": "a" * 32,
        "_UID": "1000",
        "_SYSTEMD_USER_UNIT": "docker.service",
        "_SYSTEMD_INVOCATION_ID": "c" * 32,
        "__REALTIME_TIMESTAMP": str(timestamp),
    }


def encode(*rows):
    return "".join(json.dumps(row) + "\n" for row in rows).encode()


class NativeDnsPeerJournalTests(unittest.TestCase):
    def assert_projection(self, data, expected, *, start=START, end=END):
        result = subprocess.run(
            [sys.executable, "-IB", SCRIPT, PEER, str(start), str(end)],
            input=data,
            capture_output=True,
            timeout=3,
            check=False,
        )
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.returncode, 2 if expected is None else 0)
        self.assertEqual(result.stdout, b"" if expected is None else (expected + "\n").encode())

    def test_exact_errors(self):
        for row, expected in (
            (record("read failed", operation="Updating resolv.conf failed"), "resolver_file"),
            (record("setns failed", operation="Resolver Setup function failed"), "namespace_setup"),
            (record("setns failed", operation="Resolver Setup Function failed"), "namespace_setup"),
            (
                record(f"error in opening name server socket listen udp 127.0.0.11:0: {CANARY}"),
                "udp_bind",
            ),
            (
                record(
                    f"error in opening name TCP server socket listen tcp 127.0.0.11:0: {CANARY}"
                ),
                "tcp_bind",
            ),
            (
                record("setting up IP table rules failed: reexec failed: exit status 3"),
                "helper_exited",
            ),
            (
                record("setting up IP table rules failed: reexec failed: "
                       "fork/exec /proc/self/exe: resource temporarily unavailable"),
                "helper_spawn_eagain",
            ),
        ):
            with self.subTest(expected=expected):
                self.assert_projection(encode(row), expected)

    def test_unverified_redirect_errors_keep_the_coarse_stage(self):
        prefix = "setting up IP table rules failed: reexec failed: "
        for error in (
            "exit status 0",
            "exit status 256",
            "exit status 3 " + CANARY,
            "fork/exec /other/path: resource temporarily unavailable",
            "fork/exec /proc/self/exe: resource temporarily unavailable " + CANARY,
            "signal: killed",
        ):
            with self.subTest(error=error):
                self.assert_projection(encode(record(prefix + error)), "redirect_setup")

    def test_unmatched_peer_time_or_operation_withholds_detail(self):
        failure = (
            "error in opening name server socket listen udp 127.0.0.11:0: bind: permission denied"
        )
        for raw in (
            b"",
            encode(record(failure, peer="a" * 64)),
            encode(record(failure, timestamp=START - 1)),
            encode(record(failure, timestamp=END + 1)),
            encode(record(failure, operation="set up rule failed")),
        ):
            self.assert_projection(raw, "unobserved")

    def test_exact_unfamiliar_start_error_is_distinct_from_an_empty_slice(self):
        for error in (
            "unfamiliar inner error",
            r"logrus Go error at \"unknown resolver step\"",
            "",
        ):
            row = record(error)
            self.assert_projection(encode(row), "startup_error")
            self.assert_projection(encode(row, row), None)
        self.assert_projection(b"", "unobserved")

    def test_refused_or_incomplete_captures_project_nothing(self):
        row = record("setting up IP table rules failed: reexec failed: exit status 3")
        for raw in (
            encode(row)[:-1],
            encode(row, row),
            encode(row, {**row, "_SYSTEMD_INVOCATION_ID": "e" * 32}),
            encode({**row, "_UID": "1001"}),
            encode({**row, "_SYSTEMD_USER_UNIT": "other.service"}),
            encode({**row, "_BOOT_ID": None}),
            encode({**row, "_SYSTEMD_INVOCATION_ID": None}),
            encode({**row, "MESSAGE": None}),
            encode({**row, "MESSAGE": row["MESSAGE"] + "\n"}),
            encode(row).replace(b'"_UID"', b'"_UID": "1000", "_UID"'),
            encode(row) + b"\0",
            encode(*[record("foreign", peer="a" * 64)] * 33),
            b"x" * 16385,
        ):
            self.assert_projection(raw, None)
        self.assert_projection(encode(row), None, end=START - 1)
        self.assert_projection(encode(row), None, end=START + 75_000_001)
