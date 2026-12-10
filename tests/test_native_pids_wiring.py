"""PIDs27 closed argv/caller/stream controls with inert runtime substitutes."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from functools import partial
from itertools import islice
from threading import Event

ROOT = Path(__file__).resolve().parents[1]
WRAPPER_BYTES = (ROOT / "scripts/run-exact-native-test.sh").read_bytes()
SETUP_REGISTRY_BYTES = (ROOT / "src/native_pids_setup_refusals.txt").read_bytes()
MEASUREMENT_REGISTRY_BYTES = (ROOT / "src/native_pids_measurement_refusals.txt").read_bytes()
CID = "a" * 64
NONCE = "0123456789abcdef0123456789abcdef"
TEST = "live_pids_limits_and_effects_match_engine"
SELECTED = "native_health_metadata_tests::lifecycle::pids::" + TEST
HANDOFF = "DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required"
SETUP_REFUSAL = "DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code="
IO_DETAIL = "DOCKERLENS_NATIVE_PIDS_IO:"
STARTUP_REFUSAL = "DOCKERLENS_NATIVE_PIDS_START:"
BIND_OBSERVATION = "DOCKERLENS_NATIVE_PIDS_BIND:"
# Bound matrix work. Each case owns its process and raw capture.
PROJECTION_WORKERS = 4


class OrderedCaseTest(unittest.TestCase):
    case_result = None

    def run(self, result=None):
        self.case_result = result
        try:
            return super().run(result)
        finally:
            self.case_result = None


@contextmanager
def ordered_case_calls(test, cases, invoke):
    """Yield each case and its result callable to the owning test thread."""
    result = test.case_result
    remaining = iter(cases)

    def schedule():
        # Direct run() and debug() do not supply a runner-owned result.
        if result is None or result.failfast:
            for case in remaining:
                yield case, partial(invoke, case)
            return

        # Preserve the first-case interruption boundary before admitting peers.
        for case in islice(remaining, 1):
            yield case, partial(invoke, case)

        startup = Event()
        workers = ThreadPoolExecutor(max_workers=PROJECTION_WORKERS)
        try:
            # Keep each worker occupied until every submit has registered its thread.
            starters = [workers.submit(startup.wait) for _ in range(PROJECTION_WORKERS)]
            startup.set()
            for starter in starters:
                starter.result()
            startup = None

            pending = []
            for case in remaining:
                pending.append((case, workers.submit(invoke, case)))
                if len(pending) == PROJECTION_WORKERS:
                    ready, future = pending.pop(0)
                    yield ready, future.result
            for case, future in pending:
                yield case, future.result
        finally:
            if startup is not None:
                startup.set()
            workers.shutdown(wait=True, cancel_futures=True)

    with closing(schedule()) as ordered:
        yield ordered


def decode_cargo_trace(raw):
    # Remove exactly one terminator: an empty final argument is observable.
    if not raw or not raw.endswith(b"\0"):
        raise AssertionError("incomplete inert cargo trace")
    fields = raw[:-1].split(b"\0")
    rows = []
    while fields:
        argc = int(fields.pop(0))
        row = {}
        for key in ("deadline", "owner", "nocapture"):
            present, value = fields[:2]
            del fields[:2]
            if present not in (b"", b"x"):
                raise AssertionError("invalid inert cargo metadata")
            row[key] = os.fsdecode(value) if present else None
        if len(fields) < argc:
            raise AssertionError("incomplete inert cargo argv")
        row["argv"] = [os.fsdecode(value) for value in fields[:argc]]
        del fields[:argc]
        rows.append(row)
    return rows


def report_host_case(output, status):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        result = subprocess.run(
            ["bash", "-c", '''
set -euo pipefail
source "$1"
prepare_exact_native_test native_pids "$2"
umask 077
set -o noclobber
cat > "$capture_directory/run.raw"
run_status=$3
original_run_status=$run_status
raw_capture_invalid=0
result=$(materialize_native_raw "$capture_directory/run.raw")
report_exact_native_result
''', "report-native-pids", str(ROOT / "scripts/run-exact-native-test.sh"), TEST, str(status)],
            env={**os.environ, "TMPDIR": directory}, input=output,
            capture_output=True, check=False, timeout=10,
        )
        if any(root.iterdir()):
            raise AssertionError("private presentation capture was retained")
        return result


class PidsWiringTests(OrderedCaseTest):
    def assert_host_case(self, result, status, diagnostic):
        header = f"required native test native_pids::{TEST} failed (exit {status or 1})\n"
        fallback = "DOCKERLENS_NATIVE_PANIC: source=native_pids_tests location=unavailable\n"
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b"", (header + diagnostic + fallback).encode()))

    def check_host_wrapper(self, output, status, diagnostic):
        result, trace = self.wrapper(output, status=status)
        self.assertEqual(len(trace), 2)
        self.assertIn("--list", trace[0]["argv"])
        self.assertIn("--exact", trace[1]["argv"])
        self.assert_host_case(result, status, diagnostic)

    def bridge(self, engine, arguments):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "native-outer-command.sh"
            script.write_bytes((ROOT / "scripts/native-outer-command.sh").read_bytes())
            (root / "native-outer-runtime.sh").write_text('''native_outer_attach() {
  [[ $1 == "$EXPECTED_ENGINE" && $2 == "$EXPECTED_DIRECTORY" ]] || return 1
  native_outer_cmd=("$FAKE_RUNTIME")
}
''')
            runtime = root / "inert-runtime"
            runtime.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
Path(os.environ["TRACE"]).write_text(json.dumps(sys.argv[1:]))
sys.stdout.buffer.write(sys.stdin.buffer.read())
''')
            runtime.chmod(0o700)
            result = subprocess.run(["bash", str(script), "--engine", engine, "--directory", directory, "pids-controller", *arguments],
                input=b"private literal stream\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                env={**os.environ, "EXPECTED_ENGINE": engine, "EXPECTED_DIRECTORY": directory,
                     "FAKE_RUNTIME": str(runtime), "TRACE": str(root / "trace")}, timeout=5)
            trace = json.loads((root / "trace").read_text()) if (root / "trace").exists() else None
            return result, trace

    def test_selected_backend_keeps_fixed_argv_and_interactive_bytes_without_host_runtime(self):
        for engine in ("podman", "docker"):
            for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
                args = [CID, "Ab12Cd34", lane, NONCE, "123456789"]
                result, trace = self.bridge(engine, args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(trace, ["exec", "-i", "--user", "0", CID,
                    "/dockerlens-native/pids-worker/native-pids-worker", "serve", *args[1:]])
                self.assertEqual(result.stdout, b"private literal stream\n")
                self.assertEqual(result.stderr, b"")

    def test_bridge_rejects_widening_ids_lanes_nonce_deadline_and_extra_arguments(self):
        args = [CID, "Ab12Cd34", "upstream-rootful", NONCE, "123456789"]
        for changed in [args + ["/bin/sh"], args[:-1], ["name", *args[1:]], [CID, "../run", *args[2:]],
                        [*args[:2], "foreign-rootful", *args[3:]], [*args[:3], "x" * 32, args[4]],
                        [*args[:4], "0"], [*args[:4], "123;id"]]:
            result, trace = self.bridge("podman", changed)
            self.assertEqual(result.returncode, 2)
            self.assertIsNone(trace)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, b"native outer command refused\n")

    def wrapper(self, output, status=0, listing=None, *, target="native_pids", test_name=TEST,
                registry=None, registry_kind="file", capture_failure=None, terminate_output=True,
                measurement_registry=None, measurement_registry_kind="file", capture_trace=True, selector=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            (root / "src").mkdir()
            capture_parent = root / "captures"
            capture_parent.mkdir(mode=0o700)
            if capture_failure in ("create", "write"):
                mktemp = root / "mktemp"
                mktemp.write_text('''#!/usr/bin/env python3
import os, sys, tempfile
if os.environ["CAPTURE_FAILURE"] == "create":
    print("PRIVATE_CAPTURE_PATH_CANARY", file=sys.stderr)
    raise SystemExit(1)
directory = tempfile.mkdtemp()
with open(os.path.join(directory, "run.raw"), "xb") as held:
    held.write(b"private preexisting capture")
print(directory)
''')
                mktemp.chmod(0o700)
            if capture_failure == "cleanup":
                remove = root / "rm"
                remove.write_text('#!/usr/bin/env bash\nprintf "PRIVATE_CAPTURE_PATH_CANARY\\n" >&2\nexit 1\n')
                remove.chmod(0o700)
            wrapper = root / "scripts/run-exact-native-test.sh"
            wrapper.write_bytes(WRAPPER_BYTES)
            timer = root / "scripts/native_gnu_timeout.py"
            timer.write_bytes((ROOT / "scripts/native_gnu_timeout.py").read_bytes() if selector is None else selector)
            timer.chmod((ROOT / "scripts/native_gnu_timeout.py").stat().st_mode & 0o777)
            registry_path = root / "src/native_pids_setup_refusals.txt"
            registry_bytes = SETUP_REGISTRY_BYTES if registry is None else registry
            if registry_kind == "file":
                registry_path.write_bytes(registry_bytes)
            elif registry_kind == "symlink":
                (root / "foreign-registry").write_bytes(registry_bytes)
                registry_path.symlink_to(root / "foreign-registry")
            elif registry_kind == "fifo":
                os.mkfifo(registry_path)
            elif registry_kind != "missing":
                raise AssertionError("unknown inert registry fixture")
            measurement_path = root / "src/native_pids_measurement_refusals.txt"
            measurement_bytes = MEASUREMENT_REGISTRY_BYTES if measurement_registry is None else measurement_registry
            if measurement_registry_kind in ("file", "writable"):
                measurement_path.write_bytes(measurement_bytes)
                if measurement_registry_kind == "writable":
                    measurement_path.chmod(0o666)
            elif measurement_registry_kind == "symlink":
                (root / "foreign-measurement-registry").write_bytes(measurement_bytes)
                measurement_path.symlink_to(root / "foreign-measurement-registry")
            elif measurement_registry_kind == "fifo":
                os.mkfifo(measurement_path)
            elif measurement_registry_kind == "hardlink":
                (root / "foreign-measurement-registry").write_bytes(measurement_bytes)
                os.link(root / "foreign-measurement-registry", measurement_path)
            elif measurement_registry_kind != "missing":
                raise AssertionError("unknown inert measurement registry fixture")
            output_bytes = output.encode() if isinstance(output, str) else output
            (root / "output").write_bytes(output_bytes + (b"\n" if terminate_output else b""))
            selected = "native_health_metadata_tests::lifecycle::pids::" + test_name if target == "native_pids" else test_name
            listing = selected + ": test" if listing is None else listing
            listing_bytes = listing.encode() if isinstance(listing, str) else listing
            (root / "listing").write_bytes(listing_bytes + b"\n")
            cargo = root / "cargo"
            if capture_trace:
                # The client remains a real child of the selected GNU timer.
                # Record a NUL-delimited argv vector without another interpreter.
                cargo.write_text('''#!/bin/sh
{
    printf '%s\\0' "$#" "${NATIVE_PIDS_DEADLINE_EPOCH+x}" "${NATIVE_PIDS_DEADLINE_EPOCH-}" \
        "${NATIVE_LIFECYCLE_CLEANUP_OWNER+x}" "${NATIVE_LIFECYCLE_CLEANUP_OWNER-}" \
        "${RUST_TEST_NOCAPTURE+x}" "${RUST_TEST_NOCAPTURE-}"
    printf '%s\\0' "$@"
} >> "$TRACE"
for arg do
    if [ "$arg" = --list ]; then
        exec cat -- "$LISTING_PATH"
    fi
done
cat -- "$OUTPUT_PATH" || exit "$?"
exit "$STATUS"
''')
            else:
                # The two high-cardinality matrices inspect only launcher results.
                cargo.write_text('''#!/bin/sh
for arg do
    if [ "$arg" = --list ]; then
        exec cat -- "$LISTING_PATH"
    fi
done
cat -- "$OUTPUT_PATH" || exit "$?"
exit "$STATUS"
''')
            cargo.chmod(0o700)
            result = subprocess.run(["bash", str(wrapper), target, test_name],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=10,
                env={**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"], "TRACE": str(root / "trace"),
                     "NATIVE_LIFECYCLE_CLEANUP_OWNER": "native_conformance_outer_v1", "LISTING_PATH": str(root / "listing"),
                     "OUTPUT_PATH": str(root / "output"), "STATUS": str(status), "TMPDIR": str(capture_parent),
                     "CAPTURE_FAILURE": capture_failure or ""})
            if capture_failure != "cleanup":
                self.assertEqual(list(capture_parent.iterdir()), [], "private raw captures must be removed")
            else:
                self.assertTrue(list(capture_parent.iterdir()), "fixture must actually refuse raw-capture cleanup")
            self.assertNotIn(b"PRIVATE_CAPTURE_PATH_CANARY", result.stdout + result.stderr)
            trace = root / "trace"
            return result, decode_cargo_trace(trace.read_bytes()) if trace.exists() else []

    def test_exact_selector_and_original_deadline_reject_zero_execution_and_cleanup_handoff(self):
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        result, trace = self.wrapper(success)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(trace), 2)
        self.assertIn("--lib", trace[1]["argv"])
        self.assertIn(SELECTED, trace[1]["argv"])
        self.assertIn("--ignored", trace[1]["argv"])
        self.assertIn("--exact", trace[1]["argv"])
        self.assertRegex(trace[1]["deadline"], r"^[1-9][0-9]+$")
        self.assertEqual(trace[1]["owner"], "native_conformance_outer_v1")
        self.assertEqual(trace[1]["nocapture"], "1")
        for output, status, listing in [(success, 0, ""), (success, 0, (SELECTED + ": test\n") * 2),
                (success.replace("1 passed", "0 passed"), 0, None), (success + "\n" + HANDOFF, 0, None),
                ("DOCKERLENS_NATIVE_CHECK: pids_context\nPRIVATE_PIDS_CANARY\n" + success, 1, None)]:
            result, _ = self.wrapper(output, status, listing)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)

    def test_wrapper_resolves_real_timer_once_for_both_independent_children(self):
        # The inert recorder delegates to the ordinary, isolated selector.
        selector = (f'#!/bin/sh\nprintf "selection\\n" >> "$TRACE.selector"\n'
                    f'exec "{ROOT / "scripts/native_gnu_timeout.py"}" "$@"\n').encode()
        with tempfile.TemporaryDirectory() as directory:
            recorded = Path(directory) / "selections"
            selector = selector.replace(b'"$TRACE.selector"', os.fsencode(recorded))
            result, trace = self.wrapper("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;",
                                         selector=selector)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(recorded.read_bytes(), b"selection\n")
            self.assertEqual(len(trace), 2)
            self.assertIn("--list", trace[0]["argv"])
            self.assertIn("--exact", trace[1]["argv"])

    def test_wrapper_rejects_failed_or_unapproved_selection_before_client(self):
        for output, status in (("", 0), ("timeout", 0), ("/tmp/timer", 0),
                               ("/usr/bin/timeout\nextra", 0), ("/usr/bin/timeout", 2)):
            with self.subTest(output=output, status=status):
                selector = ("#!/bin/sh\nprintf '%s' " + repr(output) + f"\nexit {status}\n").encode()
                result, trace = self.wrapper("must not execute", selector=selector)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"failed to list required ignored native test", result.stderr)
                self.assertEqual(trace, [])

    def test_cargo_recorder_keeps_empty_and_literal_argument_boundaries(self):
        # Exactly one record terminator; neither whitespace nor a final empty
        # argument can disappear in the fixture's transport.
        argv = ["literal with spaces", "line\nbreak", "", "last", ""]
        raw = b"\0".join([str(len(argv)).encode(), b"", b"", b"x", b"", b"x", b"1",
                            *(os.fsencode(arg) for arg in argv)]) + b"\0"
        self.assertEqual(decode_cargo_trace(raw),
                         [{"argv": argv, "deadline": None, "owner": "", "nocapture": "1"}])
        with self.assertRaises(AssertionError):
            decode_cargo_trace(raw[:-1])

    def test_constructor_refusal_registry_is_packaged_and_projects_every_actual_code_on_failure(self):
        # Independent complete expectations: changing registry alone cannot
        # silently expand the reviewed constructor diagnostic vocabulary.
        expected = (
            "pids-ancillary pids-artifact pids-artifact-source pids-bootstrap pids-budget "
            "pids-build-tools pids-build-tools-raw pids-capture pids-cgroup-namespace "
            "pids-child-custody pids-clock pids-deadline pids-eof pids-frame pids-frames "
            "pids-input pids-integer pids-json pids-nonce pids-outer pids-outer-changed "
            "pids-proc pids-read pids-reservation pids-schema pids-sequence pids-shutdown "
            "pids-socket pids-source-budget pids-status pids-supervisor pids-write"
        ).split()
        self.assertEqual((ROOT / "src/native_pids_setup_refusals.txt").read_text().splitlines(), expected)
        self.assertIn('include_str!("native_pids_setup_refusals.txt")', (ROOT / "src/native_pids_tests.rs").read_text())
        self.assertIn('"src/**"', (ROOT / "Cargo.toml").read_text())

        def invoke(code):
            output = "DOCKERLENS_NATIVE_CHECK: pids_context\n" + SETUP_REFUSAL + code + "\nPRIVATE_PIDS_CANARY"
            return self.wrapper(output, status=101)

        with ordered_case_calls(self, expected + ["unclassified"], invoke) as results:
            for code, take in results:
                with self.subTest(code=code):
                    result, trace = take()
                    line = SETUP_REFUSAL + code
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(len(trace), 2)
                    self.assertIn((line + "\n").encode(), result.stderr)
                    self.assertEqual(result.stderr.count(SETUP_REFUSAL.encode()), 1)
                    self.assertIn(b"DOCKERLENS_NATIVE_CHECK: pids_context\n", result.stderr)
                    self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)
                    self.assertLessEqual(len(line), 64)

    def cleanup_output(self, record, *, during=(), after=(), handoff=HANDOFF):
        return "\n".join([
            "DOCKERLENS_NATIVE_CHECK: pids_context",
            "DOCKERLENS_NATIVE_CHECK: pids_cleanup",
            *during,
            "DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified",
            handoff,
            record,
            *after,
        ])

    def test_cleanup_refusal_projects_the_first_operation_independently(self):
        prefix = "DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL: "
        later_panic = f"thread '{SELECTED}' panicked at src/native_health_metadata_tests.rs:728:9:"
        measurement = "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-eof"
        for observed, other in [
            ("measurement=complete operation=wait outcome=nonzero", ()),
            ("measurement=incomplete operation=delete outcome=rejected", (measurement,)),
        ]:
            with self.subTest(observed=observed):
                record = prefix + observed
                output = self.cleanup_output(record, during=(later_panic, "PRIVATE_PIDS_CANARY"), after=other)
                result, _ = self.wrapper(output, status=101)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"failed (exit 101)", result.stderr)
                self.assertIn(HANDOFF.encode(), result.stderr)
                self.assertEqual(result.stderr.count(record.encode()), 1)
                self.assertNotIn(b"DOCKERLENS_NATIVE_PANIC:", result.stderr)
                self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)
                for line in other:
                    self.assertIn(line.encode(), result.stderr)

        command_failure = prefix + "measurement=complete operation=wait outcome=panic"
        result, _ = self.wrapper(self.cleanup_output(command_failure, during=(later_panic,)), status=101)
        self.assertIn(b"source=native_health_metadata_tests line=728 column=9", result.stderr)
        self.assertIn(command_failure.encode(), result.stderr)

        record = prefix + "measurement=incomplete operation=delete outcome=rejected"
        output = self.cleanup_output(record).replace(
            "DOCKERLENS_NATIVE_CHECK: pids_cleanup", later_panic + "\nDOCKERLENS_NATIVE_CHECK: pids_cleanup"
        )
        result, _ = self.wrapper(output, status=101)
        self.assertIn(b"source=native_health_metadata_tests line=728 column=9", result.stderr)
        self.assertIn(record.encode(), result.stderr)

    def test_cleanup_refusal_rejects_conflicts_and_invalid_operation_outcomes(self):
        prefix = "DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL: "
        wait = prefix + "measurement=complete operation=wait outcome=nonzero"
        measurement = "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-eof"
        positive = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        cases = [
            (self.cleanup_output(wait, after=(wait,)), {}),
            (self.cleanup_output(wait, after=(wait.replace("nonzero", "empty"),)), {}),
            (self.cleanup_output(wait, handoff=""), {}),
            (self.cleanup_output(wait, during=(HANDOFF,)), {}),
            (self.cleanup_output(wait).replace("pids_cleanup", "pids_context"), {}),
            (self.cleanup_output(wait).replace(HANDOFF + "\n" + wait, wait + "\n" + HANDOFF), {}),
            (self.cleanup_output(wait), {"terminate_output": False}),
            (self.cleanup_output(wait.replace("complete", "incomplete")), {}),
            (self.cleanup_output(wait.replace("nonzero", "137")), {}),
            (self.cleanup_output(wait.replace("wait", "close_stream")), {}),
            (self.cleanup_output(wait.replace("nonzero", "nonzero private=PRIVATE_PIDS_CANARY")), {}),
            (self.cleanup_output(wait, after=(measurement,)), {}),
            (self.cleanup_output(wait, after=(positive,)), {}),
            (self.cleanup_output(wait, after=("DOCKERLENS_NATIVE_CHECK: pids_evidence",)), {}),
            (self.cleanup_output(wait, during=("DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code=pids-clock",)), {}),
            (self.cleanup_output(wait, after=(positive,)), {"status": 0}),
            (self.cleanup_output(wait), {"test_name": "other_pids_test"}),
        ]
        for raw, options in cases:
            with self.subTest(raw=raw, options=options):
                status = options.get("status", 101)
                kwargs = {key: value for key, value in options.items() if key != "status"}
                result, _ = self.wrapper(raw, status=status, **kwargs)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(prefix.encode(), result.stdout + result.stderr)
                self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)

        a_bad_cleanup = wait.replace("complete", "incomplete")
        result, _ = self.wrapper(self.cleanup_output(a_bad_cleanup, after=(measurement,)), status=101)
        self.assertIn(measurement.encode(), result.stderr)
        self.assertNotIn(prefix.encode(), result.stderr)

    def test_ordinary_selector_preserves_legacy_foreign_family_scopes(self):
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        for family in ("MEASUREMENT_REFUSAL", "LOCATE", "CLEANUP_REFUSAL"):
            for embedded in (False, True):
                with self.subTest(family=family, embedded=embedded):
                    note = ("private note " if embedded else "") + "DOCKERLENS_NATIVE_PIDS_" + family + ": PRIVATE_PIDS_CANARY"
                    result, trace = self.wrapper(note + "\n" + success, target="native_capture",
                                                 test_name="live_engine_capture_decodes")
                    passes = embedded and family != "CLEANUP_REFUSAL"
                    self.assertEqual(result.returncode, 0 if passes else 1, result.stderr)
                    self.assertEqual(b"required native test passed:" in result.stdout, passes)
                    self.assertEqual([row["nocapture"] for row in trace], [None, None])
                    self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)

    def test_cleanup_rejects_foreign_nofile_before_any_projection(self):
        record = "DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL: measurement=complete operation=wait outcome=nonzero"
        foreign = "DOCKERLENS_NATIVE_NOFILE_FAILURE: PRIVATE_PIDS_CANARY"
        for token in (foreign, "embedded " + foreign):
            with self.subTest(token=token):
                result, _ = self.wrapper(self.cleanup_output(record, after=(token,)), status=101)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"failed (exit 101)", result.stderr)
                self.assertNotIn(record.encode(), result.stderr)
                self.assertNotIn(HANDOFF.encode(), result.stderr)
                self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)

    def test_cleanup_locate_reuses_measurement_pairing(self):
        prefix = "DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL: "
        complete = prefix + "measurement=complete operation=wait outcome=nonzero"
        incomplete = prefix + "measurement=incomplete operation=delete outcome=rejected"
        locate = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=discovery category=NoMatch"
        eof = "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-eof caller=locate_batch slot=none phase=none"
        for record, following, projects in (
            (complete, (), False), (complete, (eof,), False),
            (incomplete, (), False), (incomplete, (eof,), True),
            (incomplete, (eof.replace("locate_batch", "seal_measurements"),), False),
            (incomplete, (eof, eof), False),
        ):
            with self.subTest(record=record, following=following):
                result, _ = self.wrapper(self.cleanup_output(record, during=(locate,), after=following), status=101)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"failed (exit 101)", result.stderr)
                self.assertIn(HANDOFF.encode(), result.stderr)
                self.assertEqual(record.encode() in result.stderr, projects)
                if projects:
                    self.assertIn((eof + " source_stage=discovery source_category=NoMatch").encode(), result.stderr)
                self.assertNotIn(locate.encode(), result.stdout + result.stderr)

    def test_cleanup_refusal_projects_closed_wait_and_close_outcomes(self):
        prefix = "DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL: measurement=complete "
        for operation, outcome in [
            ("wait", "empty"), ("wait", "malformed"), ("close_ack", "eof"),
            ("close_ack", "invalid"), ("close_ack", "sequence"), ("close_stream", "trailing"),
            ("close_child", "nonzero"), ("close_child", "signal"), ("close_child", "unknown"),
            ("close_child", "diagnostic_present"), ("close_child", "diagnostic_overflow"),
        ]:
            with self.subTest(operation=operation, outcome=outcome):
                record = f"{prefix}operation={operation} outcome={outcome}"
                result, _ = self.wrapper(self.cleanup_output(record), status=101)
                self.assertEqual(result.returncode, 1)
                self.assertIn(record.encode(), result.stderr)

    def test_constructor_refusal_projection_is_failure_only_and_exact_test_only(self):
        line = SETUP_REFUSAL + "pids-outer"
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        for kwargs in ({"status": 101, "target": "native_container"},
                       {"status": 101, "test_name": "other_pids_test"}):
            result, _ = self.wrapper(line + "\n" + success, **kwargs)
            self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)
            self.assertEqual(result.returncode == 0, kwargs["status"] == 0)
        result, _ = self.wrapper(success)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)

    def test_constructor_refusal_projection_rejects_private_suffixes_unknowns_and_duplicates(self):
        valid = SETUP_REFUSAL + "pids-outer"
        for output in [
            SETUP_REFUSAL + "pids-secret-PRIVATE_PIDS_CANARY",
            SETUP_REFUSAL + "/tmp/PRIVATE_PIDS_CANARY/socket",
            SETUP_REFUSAL + "token=PRIVATE_PIDS_CANARY",
            SETUP_REFUSAL + "pids-version",
            valid + " PRIVATE_PIDS_CANARY",
            valid + "\r",
            SETUP_REFUSAL + "pids-ou\0ter",
            valid + "\0",
            valid + "\0PRIVATE_PIDS_CANARY",
            valid + "\x1b[31mPRIVATE_PIDS_CANARY",
            SETUP_REFUSAL + "pids-secret-" + "x" * 70000,
            valid + "\n" + SETUP_REFUSAL + "pids-cgroup-namespace",
            valid + "\n" + SETUP_REFUSAL + "pids-secret-PRIVATE_PIDS_CANARY",
            "x" * 1048577 + "\n" + valid,
        ]:
            with self.subTest(length=len(output)):
                result, _ = self.wrapper(output, status=101)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)
                self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)
                self.assertNotIn(b"ignored null byte", result.stdout + result.stderr)
                self.assertNotIn(b"run-exact-native-test.sh:", result.stdout + result.stderr)
                self.assertIn(b"(exit 101)", result.stderr)

    def test_constructor_refusal_deduplicates_identical_records_but_rejects_success_conflicts(self):
        line = SETUP_REFUSAL + "pids-outer"
        result, _ = self.wrapper(line + "\n" + line, status=101)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr.count((line + "\n").encode()), 1)
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        evidence = "DOCKERLENS_NATIVE_CHECK: pids_evidence"
        for output, status in [(line + "\n" + evidence, 101), (evidence + "\n" + line, 101),
                               (line + "\n" + success, 101), (line + "\n" + success, 0),
                               (line, 0), (line + "\n" + evidence, 0)]:
            result, _ = self.wrapper(output, status=status)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(line.encode(), result.stdout + result.stderr)
            self.assertNotIn(evidence.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"test result: ok.", result.stdout + result.stderr)
            self.assertIn((SETUP_REFUSAL + "unclassified\n").encode(), result.stderr)
            self.assertNotIn(b"required native test passed:", result.stdout + result.stderr)
        for registry in [b"", None]:
            result, _ = self.wrapper(line + "\n" + evidence + "\n" + success, status=0, registry=registry)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(evidence.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"test result: ok.", result.stdout + result.stderr)
            self.assertIn((SETUP_REFUSAL + "unclassified\n").encode(), result.stderr)

    def test_raw_capture_refuses_invalid_listing_and_oversize_without_normalizing_bytes(self):
        for listing in [(SELECTED + ": test\0").encode(), b"x" * 1048577]:
            result, trace = self.wrapper("", listing=listing)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(trace), 1)
            self.assertNotIn(b"ignored null byte", result.stdout + result.stderr)
            self.assertNotIn(b"run-exact-native-test.sh:", result.stdout + result.stderr)
        for output in [SETUP_REFUSAL.encode() + b"pids-ou\0ter", b"x" * 1048577]:
            result, _ = self.wrapper(output, status=0)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"ignored null byte", result.stdout + result.stderr)
        output = b"\x1b[31mUTF8: \xc3\xa9\x1b[0m\nDOCKERLENS_NATIVE_CHECK: pids_context\n"
        output += (SETUP_REFUSAL + "pids-outer").encode()
        result, _ = self.wrapper(output, status=101)
        self.assertIn((SETUP_REFUSAL + "pids-outer\n").encode(), result.stderr)
        self.assertIn(b"DOCKERLENS_NATIVE_CHECK: pids_context\n", result.stderr)
        self.assertNotIn(b"UTF8", result.stdout + result.stderr)

    def test_raw_capture_creation_write_and_cleanup_failures_stay_closed(self):
        for failure in ["create", "write", "cleanup"]:
            result, _ = self.wrapper(SETUP_REFUSAL + "pids-outer", status=101, capture_failure=failure)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"PRIVATE_CAPTURE_PATH_CANARY", result.stdout + result.stderr)
            self.assertNotIn(b"run-exact-native-test.sh:", result.stdout + result.stderr)
            if failure == "cleanup":
                self.assertIn(b"private capture cleanup unavailable", result.stderr)
            if failure == "write":
                self.assertIn(b"(exit 101)", result.stderr)
                self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        result, _ = self.wrapper(success, capture_failure="cleanup")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"required native test passed:", result.stdout + result.stderr)

    def test_constructor_refusal_projection_fails_closed_for_registry_tampering(self):
        registry = (ROOT / "src/native_pids_setup_refusals.txt").read_bytes()
        for changed in [b"", registry.rstrip(b"\n"), registry.replace(b"\n", b"\r\n"),
                        registry.replace(b"pids-write", b"pids-status"),
                        registry.replace(b"pids-write", b"pids-secret-xxxxxxxxxx"),
                        registry.replace(b"pids-write", b"pids-WRITE"),
                        registry.replace(b"pids-write", b"pids--write"),
                        registry.replace(b"pids-write", b"pids-write-"),
                        registry.replace(b"pids-write", b"pids-writ\xff"),
                        registry + b"pids-z\n", b"x" * 705,
                        b"\n".join(reversed(registry.splitlines())) + b"\n"]:
            result, _ = self.wrapper(SETUP_REFUSAL + "pids-outer", status=101, registry=changed)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)
        for kind in ["missing", "symlink", "fifo"]:
            result, _ = self.wrapper(SETUP_REFUSAL + "pids-outer", status=101, registry_kind=kind)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)

    def test_constructor_io_projects_only_closed_paired_phase_and_kind_on_failure(self):
        general = SETUP_REFUSAL + "pids-read"
        cases = [(phase, kind) for phase in ("ready", "bind", "confirm")
                 for kind in ("reset", "not_connected", "bad_descriptor", "invalid_argument",
                              "permission_denied", "resource", "other")]

        def invoke(case):
            phase, kind = case
            detail = IO_DETAIL + f" phase={phase} kind={kind}"
            self.assertLessEqual(len(detail.encode("ascii")), 64)
            return self.wrapper(detail + "\n" + general + "\n" + detail + "\n" + general, status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for (phase, kind), take in results:
                with self.subTest(phase=phase, kind=kind):
                    detail = IO_DETAIL + f" phase={phase} kind={kind}"
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stderr.count((general + "\n").encode()), 1)
                    self.assertEqual(result.stderr.count((detail + "\n").encode()), 1)
                    self.assertIn(b"(exit 101)", result.stderr)

    def test_constructor_io_rejects_unpaired_conflicting_malformed_and_private_detail(self):
        general = SETUP_REFUSAL + "pids-read"
        detail = IO_DETAIL + " phase=ready kind=reset"
        bad_details = [
            IO_DETAIL,
            IO_DETAIL + " phase=bootstrap_ready kind=reset",
            IO_DETAIL + " phase=ready kind=ECONNRESET",
            IO_DETAIL + " phase=ready kind=reset errno=104",
            IO_DETAIL + " phase=ready kind=PRIVATE_PIDS_CANARY",
            detail + " PRIVATE_PIDS_CANARY",
            detail + "\r",
            " " + detail,
            detail + "\0PRIVATE_PIDS_CANARY",
            detail + "\n" + IO_DETAIL + " phase=confirm kind=reset",
            detail + "\n" + IO_DETAIL + " phase=ready kind=other",
            detail + "\n" + IO_DETAIL + " PRIVATE_PIDS_CANARY",
            IO_DETAIL + "x" * 70000,
        ]
        outputs = [detail, general, SETUP_REFUSAL + "pids-eof\n" + detail,
                   SETUP_REFUSAL + "unclassified\n" + detail,
                   general + "\n" + SETUP_REFUSAL + "pids-outer\n" + detail]
        outputs.extend(general + "\n" + bad for bad in bad_details)
        with ordered_case_calls(self, outputs, lambda output: self.wrapper(output, status=101)) as results:
            for output, take in results:
                with self.subTest(length=len(output)):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(IO_DETAIL.encode(), result.stdout + result.stderr)
                    self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)
                    self.assertIn(b"(exit 101)", result.stderr)
        for target, name in [("native_pids", "other_pids_test"), ("native_nofile", "other_test")]:
            result, _ = self.wrapper(general + "\n" + detail, status=101, target=target, test_name=name)
            self.assertNotIn(IO_DETAIL.encode(), result.stdout + result.stderr)
            self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)

    def test_constructor_io_any_prefix_contradicts_success_even_without_valid_companion(self):
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        evidence = "DOCKERLENS_NATIVE_CHECK: pids_evidence"
        detail = IO_DETAIL + " phase=bind kind=permission_denied"

        def cases():
            for diagnostic in (detail, IO_DETAIL, IO_DETAIL + " PRIVATE_PIDS_CANARY",
                               SETUP_REFUSAL + "pids-read\n" + detail):
                for status, positive in [(0, ""), (0, success), (0, evidence),
                                         (101, success), (101, evidence)]:
                    for output in (diagnostic + "\n" + positive, positive + "\n" + diagnostic):
                        yield diagnostic, status, positive, output

        def invoke(case):
            _, status, _, output = case
            return self.wrapper(output, status=status)

        with ordered_case_calls(self, cases(), invoke) as results:
            for (diagnostic, status, positive, _), take in results:
                with self.subTest(diagnostic=diagnostic, status=status, positive=positive):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(IO_DETAIL.encode(), result.stdout + result.stderr)
                    self.assertNotIn(b"PRIVATE_PIDS_CANARY", result.stdout + result.stderr)
                    self.assertNotIn(evidence.encode(), result.stdout + result.stderr)
                    self.assertNotIn(success.encode(), result.stdout + result.stderr)
                    self.assertIn((SETUP_REFUSAL + "unclassified\n").encode(), result.stderr)

    def test_startup_catalogue_matches_finite_origins_and_every_instrumented_site(self):
        import ast
        source = (ROOT / "scripts/native-pids-supervisor.py").read_text()
        values = {}
        for node in ast.parse(source).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in ("SUPERVISOR_SITES", "WORKER_SITES", "PEER_SITES", "STARTUP_KINDS"):
                    values[node.targets[0].id] = ast.literal_eval(node.value)
        # Literal contract checks independent of the parser's tables: exact
        # process prefixes and all taxonomic kinds, not arbitrary pids-* data.
        self.assertEqual(values["STARTUP_KINDS"], ("guard", "no_api", "import", "bad_arg", "denied", "missing",
                         "unsupported", "resource", "io", "cancelled", "other"))
        self.assertIn("parent_uid", values["WORKER_SITES"])
        self.assertIn("kid_gate_read", values["WORKER_SITES"])
        self.assertIn("mon_wait", values["SUPERVISOR_SITES"])
        self.assertNotIn("mon_wait", values["WORKER_SITES"])
        self.assertNotIn("parent_uid", values["SUPERVISOR_SITES"])
        sites = [origin + "_" + site for origin, key in (("s", "SUPERVISOR_SITES"), ("w", "WORKER_SITES"))
                 for site in values[key] + values["PEER_SITES"]]
        self.assertEqual(len(sites), len(set(sites)))
        rust = (ROOT / "src/native_pids_tests.rs").read_text()
        rust_sites = re.findall(r'"([a-z_0-9]+)"', rust.split("const STARTUP_SITES: &[&str] = &[", 1)[1].split("];", 1)[0])
        wrapper = (ROOT / "scripts/run-exact-native-test.sh").read_text()
        wrapper_sites = re.search(r'startup_sites = set\(b"([a-z_0-9 ]+)"\.split\(\)\)', wrapper)[1].split()
        self.assertEqual(rust_sites, sites)
        self.assertEqual(wrapper_sites, sites)
        # Read the actual startup hooks. The local Sample recorder is absent
        # from this source, and bind-only scopes do not declare startup sites.
        hooks = {"_STARTUP.scope", "_STARTUP.fault", "startup_scope", "startup_fault",
                 "startup_require", "STARTUP_OBSERVER.fault"}
        hooks |= {"boundary." + hook for hook in hooks if not hook.startswith("_")}
        used = {
            node.args[0].value
            for name in ("native-pids-supervisor.py", "native_pids_boundary.py",
                         "native_pids_locator.py", "native_pids_discovery.py", "native_pids_topology.py")
            for node in ast.walk(ast.parse((ROOT / "scripts" / name).read_text()))
            if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
            and ast.unparse(node.func) in hooks
        }
        declared = set(values["SUPERVISOR_SITES"] + values["WORKER_SITES"] + values["PEER_SITES"])
        self.assertEqual(used, declared)
        for site in sites:
            for kind in values["STARTUP_KINDS"]:
                record = f"DOCKERLENS_NATIVE_PIDS_START: s={site} k={kind}"
                self.assertTrue(record.isascii())
                self.assertLessEqual(len(record), 63)
        drop = rust.split("impl Drop for RootChannel {", 1)[1].split("struct WorkerControl", 1)[0]
        self.assertEqual(drop.count("retire_child("), 1)
        self.assertEqual(drop.count("self.startup.get().copied()"), 1)
        self.assertLess(drop.index("retire_child("), drop.index("self.startup.get().copied()"))
        for forbidden in (".join(", ".is_finished(", ".try_wait(", "sleep(", "get_or_init("):
            self.assertNotIn(forbidden, drop)

    def test_startup_projects_only_triple_paired_finite_records(self):
        general = SETUP_REFUSAL + "pids-read"
        detail = IO_DETAIL + " phase=ready kind=reset"
        cases = [STARTUP_REFUSAL + f" s={site} k={kind}"
                 for site in ("s_fd0", "w_parent_uid")
                 for kind in ("guard", "no_api", "import", "bad_arg", "denied", "missing",
                              "unsupported", "resource", "io", "cancelled", "other")]
        with ordered_case_calls(self, cases, lambda startup: self.wrapper(
                startup + "\n" + detail + "\n" + general + "\n" + startup, status=101)) as results:
            for startup, take in results:
                with self.subTest(startup=startup):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stderr.count((startup + "\n").encode()), 1)
                    self.assertEqual(result.stderr.count((general + "\n").encode()), 1)
                    self.assertEqual(result.stderr.count((detail + "\n").encode()), 1)
                    self.assertIn(b"(exit 101)", result.stderr)
        startup = STARTUP_REFUSAL + " s=w_parent_uid k=guard"
        for prefix in ("", general, detail, SETUP_REFUSAL + "pids-eof\n" + detail,
                       general + "\n" + IO_DETAIL + " phase=bind kind=reset",
                       general + "\n" + IO_DETAIL + " phase=ready kind=other"):
            result, _ = self.wrapper(prefix + "\n" + startup, status=101)
            self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
        for target, name in (("native_pids", "other_test"), ("native_nofile", "other_test")):
            result, _ = self.wrapper(general + "\n" + detail + "\n" + startup, status=101, target=target, test_name=name)
            self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)

    def test_startup_conflicts_unknown_private_records_nul_and_overflow_never_project(self):
        companions = SETUP_REFUSAL + "pids-read\n" + IO_DETAIL + " phase=ready kind=reset\n"
        valid = STARTUP_REFUSAL + " s=w_parent_uid k=guard"
        parent = STARTUP_REFUSAL + " s=s_par_gate_send k=io"
        gate = STARTUP_REFUSAL + " s=w_kid_gate_read k=guard"
        for value in [
            STARTUP_REFUSAL, STARTUP_REFUSAL + " PRIVATE_CANARY", valid + " PRIVATE_CANARY", valid + "\r",
            valid + "\0", valid + "\0PRIVATE_CANARY", STARTUP_REFUSAL + " s=w_PRIVATE_CANARY k=guard",
            STARTUP_REFUSAL + " s=s_parent_uid k=guard", STARTUP_REFUSAL + " s=w_mon_wait k=io",
            STARTUP_REFUSAL + " s=w_parent_uid k=PRIVATE_CANARY", valid + "\n" + parent, parent + "\n" + valid,
            parent + "\n" + gate, gate + "\n" + parent,
            STARTUP_REFUSAL + " s=s_peer_live k=io\n" + STARTUP_REFUSAL + " s=w_peer_live k=io",
            valid + "\n" + STARTUP_REFUSAL + " PRIVATE_CANARY", STARTUP_REFUSAL + "x" * 70000,
            "x" * 1048577 + "\n" + valid,
        ]:
            with self.subTest(length=len(value)):
                result, _ = self.wrapper(companions + value, status=101)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
                self.assertNotIn(b"PRIVATE_CANARY", result.stdout + result.stderr)
                self.assertIn(b"(exit 101)", result.stderr)
        # A gate record is only its observed site; no retirement/root-cause field.
        result, _ = self.wrapper(companions + gate, status=101)
        self.assertIn((gate + "\n").encode(), result.stderr)
        self.assertNotIn(b"cause=", result.stdout + result.stderr)
        self.assertNotIn((STARTUP_REFUSAL + " s=unavailable").encode(), result.stdout + result.stderr)

    def test_any_startup_prefix_contradicts_success_before_companion_or_registry_validation(self):
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        evidence = "DOCKERLENS_NATIVE_CHECK: pids_evidence"
        cases = [(startup, status, positive, output)
                 for startup in (STARTUP_REFUSAL, STARTUP_REFUSAL + " PRIVATE_CANARY",
                                 STARTUP_REFUSAL + " s=w_parent_uid k=guard")
                 for status, positive in ((0, ""), (0, success), (0, evidence), (101, success), (101, evidence))
                 for output in (startup + "\n" + positive, positive + "\n" + startup)]

        def invoke(case):
            _, status, _, output = case
            return self.wrapper(output, status=status, registry=b"")

        with ordered_case_calls(self, cases, invoke) as results:
            for (startup, status, positive, _), take in results:
                with self.subTest(startup=startup, status=status, positive=positive):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
                    self.assertNotIn(b"PRIVATE_CANARY", result.stdout + result.stderr)
                    self.assertNotIn(evidence.encode(), result.stdout + result.stderr)
                    self.assertNotIn(success.encode(), result.stdout + result.stderr)
                    self.assertIn((SETUP_REFUSAL + "unclassified\n").encode(), result.stderr)

    def test_constructor_eof_pairs_closed_phase_and_preserves_original_failure(self):
        general = SETUP_REFUSAL + "pids-eof"
        startup = STARTUP_REFUSAL + " s=s_fd0 k=guard"
        for phase in ("ready", "bind", "confirm"):
            detail = IO_DETAIL + f" phase={phase} kind=eof"
            result, _ = self.wrapper(startup + "\n" + detail + "\n" + general + "\n" + detail + "\n" + startup, status=101)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stderr.count((general + "\n").encode()), 1)
            self.assertEqual(result.stderr.count((detail + "\n").encode()), 1)
            self.assertEqual(result.stderr.count((startup + "\n").encode()), int(phase == "ready"))
            self.assertIn(b"(exit 101)", result.stderr)

    def test_constructor_eof_rejects_mismatched_missing_conflicting_and_foreign_pairs(self):
        eof = SETUP_REFUSAL + "pids-eof"
        read = SETUP_REFUSAL + "pids-read"
        detail = IO_DETAIL + " phase=ready kind=eof"
        reset = IO_DETAIL + " phase=ready kind=reset"
        startup = STARTUP_REFUSAL + " s=w_parent_uid k=guard"
        for prefix in (eof, detail, read + "\n" + detail, eof + "\n" + reset,
                       SETUP_REFUSAL + "pids-outer\n" + detail,
                       eof + "\n" + IO_DETAIL + " phase=ready kind=other",
                       eof + "\n" + read + "\n" + detail,
                       eof + "\n" + detail + "\n" + reset):
            result, _ = self.wrapper(prefix + "\n" + startup, status=101)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
            self.assertNotIn(IO_DETAIL.encode(), result.stdout + result.stderr)
            self.assertIn(b"(exit 101)", result.stderr)
        for target, name in (("native_pids", "other_pids_test"), ("native_nofile", "other_test")):
            result, _ = self.wrapper(eof + "\n" + detail + "\n" + startup, status=101, target=target, test_name=name)
            self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)
            self.assertNotIn(IO_DETAIL.encode(), result.stdout + result.stderr)
            self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)

    def test_constructor_eof_unknown_private_and_nul_records_remain_unobserved(self):
        general = SETUP_REFUSAL + "pids-eof\n"
        detail = IO_DETAIL + " phase=ready kind=eof"
        startup = STARTUP_REFUSAL + " s=w_parent_uid k=guard"
        for malformed in (detail + " PRIVATE_EOF_CANARY", detail + "\r", detail + "\0PRIVATE_EOF_CANARY",
                          IO_DETAIL + " phase=ready kind=e\\x6ff",
                          IO_DETAIL + " phase=ready kind=EOF",
                          IO_DETAIL + " phase=PRIVATE_EOF_CANARY kind=eof"):
            result, _ = self.wrapper(general + malformed + "\n" + startup, status=101)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(IO_DETAIL.encode(), result.stdout + result.stderr)
            self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"PRIVATE_EOF_CANARY", result.stdout + result.stderr)
        for malformed in (startup + "\0", startup + " PRIVATE_EOF_CANARY",
                          STARTUP_REFUSAL + " s=w_PRIVATE_EOF_CANARY k=guard",
                          startup + "\n" + STARTUP_REFUSAL + " s=s_peer_live k=io",
                          STARTUP_REFUSAL + "x" * 70000):
            result, _ = self.wrapper(general + detail + "\n" + malformed, status=101)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"PRIVATE_EOF_CANARY", result.stdout + result.stderr)

    def test_constructor_eof_prefixes_and_paired_startup_contradict_all_positive_results(self):
        general = SETUP_REFUSAL + "pids-eof"
        detail = IO_DETAIL + " phase=ready kind=eof"
        startup = STARTUP_REFUSAL + " s=w_parent_uid k=guard"
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        evidence = "DOCKERLENS_NATIVE_CHECK: pids_evidence"
        cases = [(diagnostic, status, positive, output)
                 for diagnostic in (detail, detail + " PRIVATE_EOF_CANARY", general + "\n" + detail + "\n" + startup)
                 for status, positive in ((0, ""), (0, success), (101, success), (101, evidence))
                 for output in (diagnostic + "\n" + positive, positive + "\n" + diagnostic)]
        with ordered_case_calls(self, cases, lambda case: self.wrapper(case[3], status=case[1])) as results:
            for (diagnostic, status, positive, _), take in results:
                with self.subTest(diagnostic=diagnostic, status=status, positive=positive):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(IO_DETAIL.encode(), result.stdout + result.stderr)
                    self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
                    self.assertNotIn(b"PRIVATE_EOF_CANARY", result.stdout + result.stderr)
                    self.assertNotIn(success.encode(), result.stdout + result.stderr)
                    self.assertNotIn(evidence.encode(), result.stdout + result.stderr)
                    self.assertIn((SETUP_REFUSAL + "unclassified\n").encode(), result.stderr)

    def host_pairs(self):
        sites = ("w_gh_read", "w_gh_mount", "w_gh_walk", "w_gh_leaf", "w_gh_verify", "w_gh_root", "w_gh_nodes", "w_gv_make", "w_gv_call", "w_gv_time", "w_gv_record", "w_gv_bind", "w_gv_ids", "w_gv_dirs", "w_gv_files", "w_gv_type", "w_gv_cache")
        tags = ("unclassified", "ENOENT", "EACCES", "EPERM", "EMFILE", "ENFILE", "ENOMEM", "ENOSPC",
            "EIO", "EINVAL", "ESPIPE", "EINTR", "other_os", "declared_unsupported_events")
        return [(site, tag) for site in sites for tag in tags
            if tag != "declared_unsupported_events" or site in ("w_gh_root", "w_gh_nodes")]

    def test_host_catalogues_are_independent_closed_literals_and_223_pairs(self):
        import ast
        sites = ("gh_read", "gh_mount", "gh_walk", "gh_leaf", "gh_verify", "gh_root", "gh_nodes", "gv_make", "gv_call", "gv_time", "gv_record", "gv_bind", "gv_ids", "gv_dirs", "gv_files", "gv_type", "gv_cache")
        tags = ("unclassified", "ENOENT", "EACCES", "EPERM", "EMFILE", "ENFILE", "ENOMEM", "ENOSPC",
            "EIO", "EINVAL", "ESPIPE", "EINTR", "other_os", "declared_unsupported_events")
        tree = ast.parse((ROOT / "scripts/native-pids-supervisor.py").read_text())
        declarations = {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in ("HOST_BIND_SITES", "HOST_BIND_EXCEPTIONS")}
        self.assertEqual(declarations, {"HOST_BIND_SITES": sites, "HOST_BIND_EXCEPTIONS": tags})
        used = set()
        for path, helper in (("scripts/native_pids_boundary.py", "_group_escape"),
                             ("scripts/native_pids_locator.py", "_host_group_escape")):
            for node in ast.walk(ast.parse((ROOT / path).read_text())):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == helper:
                    used.add(node.args[1].value)
        self.assertEqual(used, set(sites))
        rust = (ROOT / "src/native_pids_tests.rs").read_text()
        rust_sites = re.findall(r'"([a-z_]+)"', rust.split("const HOST_BIND_SITES: &[&str] = &[", 1)[1].split("];", 1)[0])
        rust_tags = re.findall(r'"([A-Za-z_]+)"', rust.split("const HOST_BIND_EXCEPTIONS:", 1)[1].split("];", 1)[0])
        wrapper = (ROOT / "scripts/run-exact-native-test.sh").read_text()
        wrapper_sites = re.search(r'host_bind_sites = set\(b"([a-z_ ]+)"\.split\(\)\)', wrapper)[1].split()
        wrapper_tags = re.search(r'host_bind_exceptions = set\(b"([A-Za-z_ ]+)"\.split\(\)\)', wrapper)[1].split()
        self.assertEqual(rust_sites, ["w_" + site for site in sites]); self.assertEqual(wrapper_sites, rust_sites)
        self.assertEqual(rust_tags, list(tags)); self.assertEqual(wrapper_tags, list(tags))
        pairs = self.host_pairs()
        self.assertEqual(len(set(pairs)), 223)
        self.assertEqual(max(len(BIND_OBSERVATION + f" s={site} e={tag}\n") for site, tag in pairs), 72)

    def test_every_host_pair_projects_only_with_both_exact_eligible_pairs(self):
        def project(case):
            code, kind, site, tag = case
            general = SETUP_REFUSAL + code + "\n"
            detail = IO_DETAIL + f" phase=bind kind={kind}\n"
            bind = BIND_OBSERVATION + f" s={site} e={tag}\n"
            result = report_host_case((bind + detail + general + bind).encode() + b"\n", 101)
            return result, bind, general, detail

        pairs = self.host_pairs()
        cases = [(code, kind, site, tag)
                 for code, kind in (("pids-eof", "eof"), ("pids-read", "reset"))
                 for site, tag in pairs]
        with ordered_case_calls(self, cases, project) as results:
            for case, take in results:
                code, kind, site, tag = case
                with self.subTest(code=code, kind=kind, site=site, tag=tag):
                    result, bind, general, detail = take()
                    self.assert_host_case(result, 101, general + detail + bind)

        for code, kind, site, fields in (
            ("pids-eof", "eof", "w_gh_read", "e=ENOENT"),
            ("pids-read", "reset", "w_gv_type", "e=unclassified d=d_thread"),
            ("pids-eof", "eof", "w_gh_nodes", "e=declared_unsupported_events"),
            ("pids-read", "reset", "w_gh_root", "e=declared_unsupported_events"),
        ):
            with self.subTest(wrapper_site=site):
                general = SETUP_REFUSAL + code + "\n"
                detail = IO_DETAIL + f" phase=bind kind={kind}\n"
                bind = BIND_OBSERVATION + f" s={site} {fields}\n"
                self.check_host_wrapper(bind + detail + general + bind, 101, general + detail + bind)

    def type_detail_forms(self):
        tokens = ("o_time", "o_fds", "o_opens", "o_other", "m_syscall", "m_guard", "m_other",
            "r_time", "r_reads", "r_bytes", "r_cap", "r_other", "d_domain", "d_domthr", "d_dominv",
            "d_thread", "d_other", "cleanup")
        return [BIND_OBSERVATION + " s=w_gv_type e=unclassified d=" + token for token in tokens]

    def test_type_details_are_18_closed_additions_to_223_bare_forms(self):
        records = self.type_detail_forms()
        self.assertEqual(len(set(records)) + len(self.host_pairs()), 241)
        self.assertLessEqual(max(len(record + "\n") for record in records), 72)
        cases = [(code, kind, record)
                 for code, kind in (("pids-eof", "eof"), ("pids-read", "reset"))
                 for record in records]

        def invoke(case):
            code, kind, record = case
            prefix = SETUP_REFUSAL + code + "\n" + IO_DETAIL + f" phase=bind kind={kind}\n"
            return self.wrapper(prefix + record + "\n" + record + "\n", status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for (code, kind, record), take in results:
                with self.subTest(code=code, kind=kind, record=record):
                    result, _ = take()
                    self.assertEqual(result.stderr.count((record + "\n").encode()), 1)
                    self.assertNotEqual(result.returncode, 0)
        valid = records[0] + "\n"
        bad = [valid.rstrip("\n"), valid.replace(" d=", "  d="), valid.replace("d=o_time", "d=PRIVATE"),
            valid.replace("w_gv_type", "w_gv_files"), valid.replace("unclassified", "ENOENT"),
            valid.replace("unclassified", "other_os"), valid.replace(" e=unclassified", ""),
            valid.replace("d=o_time", "d=o_time d=o_time"), valid + records[1] + "\n",
            valid + BIND_OBSERVATION + " s=w_gv_type e=unclassified\n", valid + STARTUP_REFUSAL + " invalid\n"]
        prefix = SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=bind kind=eof\n"
        for record in bad:
            result, _ = self.wrapper(prefix + record, status=101, terminate_output=False)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)
        for companions in (SETUP_REFUSAL + "pids-read\n" + IO_DETAIL + " phase=bind kind=eof\n",
                SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=ready kind=eof\n"):
            result, _ = self.wrapper(companions + valid, status=101)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)

    def test_host_strict_fields_partial_eof_conflicts_and_family_taint(self):
        prefix = SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=bind kind=eof\n"
        valid = BIND_OBSERVATION + " s=w_gh_read e=ENOENT\n"
        records = [
            BIND_OBSERVATION + " s=w_gh_read\n",
            BIND_OBSERVATION + " s=w_oc_host e=ENOENT\n",
            BIND_OBSERVATION + " s=w_gh_read e=declared_unsupported_events\n",
            BIND_OBSERVATION + " s=w_gh_verify e=declared_unsupported_events\n",
            BIND_OBSERVATION + " s=w_gh_read e=PRIVATE_HOST_CANARY\n",
            BIND_OBSERVATION + " s=w_unknown e=ENOENT\n",
            BIND_OBSERVATION + " e=ENOENT s=w_gh_read\n",
            BIND_OBSERVATION + " s=w_gh_read  e=ENOENT\n",
            BIND_OBSERVATION + " s=w_gh_read e=ENOENT e=ENOENT\n",
            BIND_OBSERVATION + " s=w_gh_read e=ENOENT k=guard\n",
            valid.rstrip("\n"), valid.rstrip("\n") + "\r\n", valid.rstrip("\n") + "\0\n",
            valid + BIND_OBSERVATION + " s=w_gh_read e=EACCES\n",
            valid + BIND_OBSERVATION + " s=w_oc_host\n",
            valid + STARTUP_REFUSAL + " PRIVATE_HOST_CANARY\n",
            STARTUP_REFUSAL + " PRIVATE_HOST_CANARY\n" + valid,
            BIND_OBSERVATION + "x" * 70000,
            "x" * 1048577 + "\n" + valid,
        ]
        for record in records:
            result, _ = self.wrapper(prefix + record, status=101, terminate_output=False)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)
            self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"PRIVATE_HOST_CANARY", result.stdout + result.stderr)
        for companions in (SETUP_REFUSAL + "pids-read\n" + IO_DETAIL + " phase=bind kind=eof\n",
                SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=bind kind=reset\n",
                SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=ready kind=eof\n",
                SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=confirm kind=eof\n",
                SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=bind kind=other\n"):
            result, _ = self.wrapper(companions + valid, status=101)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)
        for target, name in (("native_hostname", TEST), ("native_pids", TEST + "_foreign")):
            result, _ = self.wrapper(prefix + valid, status=101, target=target, test_name=name)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)

    def test_new_valid_and_malformed_host_prefixes_always_taint_positive_results(self):
        records = [BIND_OBSERVATION + f" s={site} e={tag}\n" for site, tag in self.host_pairs()]
        records.extend(record + "\n" for record in self.type_detail_forms())
        records.extend((BIND_OBSERVATION + " s=w_gh_read e=PRIVATE_HOST_CANARY\n",
                        BIND_OBSERVATION + " s=w_gh_read\n"))
        def project(case):
            record, status, positive = case
            return report_host_case((record + positive).encode() + b"\n", status)

        outcomes = ((0, ""), (0, "test result: ok. 1 passed; 0 failed\n"),
                    (101, "DOCKERLENS_NATIVE_CHECK: pids_evidence\n"))
        cases = [(record, status, positive) for record in records for status, positive in outcomes]
        diagnostic = SETUP_REFUSAL + "unclassified\n"
        with ordered_case_calls(self, cases, project) as results:
            for (record, status, positive), take in results:
                with self.subTest(record=record, status=status, positive=positive):
                    self.assert_host_case(take(), status, diagnostic)

        for record in (records[0], self.type_detail_forms()[0] + "\n", *records[-2:]):
            for status, positive in outcomes:
                with self.subTest(wrapper_record=record, status=status, positive=positive):
                    self.check_host_wrapper(record + positive, status, diagnostic)

    def test_bind_catalogue_is_exact_and_separate_from_startup(self):
        import ast
        expected = ("capture_adopt", "session_init", "request_read", "handler", "request_schema",
            "context_schema", "labels", "external_debit", "outer_args", "outer_process", "outer_vector",
            "outer_pidns", "outer_cgroup", "endpoint", "daemon_context", "daemon_bind", "reserve_api",
            "outer_recheck", "pending_reply",
        "oc_pre", "oc_host", "oc_guest", "oc_select", "oc_max", "oc_recheck",
        "db_budget", "db_reserve", "db_endpoint", "db_peer_socket", "db_discovery",
        "db_peer_bind", "db_peer_check", "db_read_budget", "db_http", "db_http_time",
        "db_http_proto", "db_http_size", "db_status", "db_json", "db_version", "db_api",
        "db_recheck")
        tree = ast.parse((ROOT / "scripts/native-pids-supervisor.py").read_text())
        declared = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "BIND_SITES" for target in node.targets))
        self.assertEqual(declared, expected)
        used = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "scope":
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "_BIND":
                    used.add(node.args[0].value)
        locator = ast.parse((ROOT / "scripts/native_pids_locator.py").read_text())
        for node in ast.walk(locator):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_outer_escape":
                used.add(node.args[1].value)
        for node in ast.walk(locator):
            if not isinstance(node, ast.Call) or not node.args or not isinstance(node.args[0], ast.Constant):
                continue
            func = node.func
            if ((isinstance(func, ast.Name) and func.id == "bind_scope")
                    or (isinstance(func, ast.Attribute) and func.attr == "bind_scope")):
                used.add(node.args[0].value)
        http_sites, = (node.value for node in locator.body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "_BIND_HTTP_SITES" for target in node.targets))
        used.update(value.value for value in http_sites.values)
        self.assertEqual(used, set(expected))
        self.assertEqual(len(expected), 42)
        sites = ["w_" + name for name in expected]
        rust = (ROOT / "src/native_pids_tests.rs").read_text()
        rust_sites = re.findall(r'"([a-z_]+)"', rust.split("const BIND_SITES: &[&str] = &[", 1)[1].split("];", 1)[0])
        wrapper = (ROOT / "scripts/run-exact-native-test.sh").read_text()
        wrapper_sites = re.search(r'bind_sites = set\(b"([a-z_ ]+)"\.split\(\)\)', wrapper)[1].split()
        self.assertEqual(rust_sites, sites)
        self.assertEqual(wrapper_sites, sites)
        for site in sites:
            line = BIND_OBSERVATION + " s=" + site
            self.assertTrue(line.isascii())
            self.assertLessEqual(len(line), 63)
            self.assertNotIn(" k=", line)
        self.assertEqual(max(len(BIND_OBSERVATION + " s=" + site) for site in sites), 47)
        # Pure setup/normal stop only: bootstrap must return BEFORE activation,
        # and pending response must return BEFORE stop. No shared phase channel.
        source = (ROOT / "scripts/native-pids-supervisor.py").read_text()
        factory = source.split("def source_server(", 1)[1].split("def monitor(", 1)[0]
        self.assertLess(factory.index("capture = channel.bootstrap("), factory.index("_BIND.begin()"))
        self.assertLess(factory.index("_BIND.begin()"), factory.index('_BIND.scope("capture_adopt")'))
        server = source.split("def serve_session(", 1)[1].split("def source_server(", 1)[0]
        self.assertLess(server.index("channel.response(session.handle("), server.index("_BIND.stop()"))
        self.assertLess(server.index("_BIND.stop()"), server.index("finally:"))

    def test_bind_projects_every_site_only_with_exact_consistent_bind_pair(self):
        sites = ("capture_adopt", "session_init", "request_read", "handler", "request_schema",
            "context_schema", "labels", "external_debit", "outer_args", "outer_process", "outer_vector",
            "outer_pidns", "outer_cgroup", "endpoint", "daemon_context", "daemon_bind", "reserve_api",
            "outer_recheck", "pending_reply",
        "oc_pre", "oc_host", "oc_guest", "oc_select", "oc_max", "oc_recheck",
        "db_budget", "db_reserve", "db_endpoint", "db_peer_socket", "db_discovery",
        "db_peer_bind", "db_peer_check", "db_read_budget", "db_http", "db_http_time",
        "db_http_proto", "db_http_size", "db_status", "db_json", "db_version", "db_api",
        "db_recheck")

        def cases():
            for code, kind in (("pids-eof", "eof"), ("pids-read", "reset")):
                general, detail = SETUP_REFUSAL + code, IO_DETAIL + f" phase=bind kind={kind}"
                for site in sites:
                    bind = BIND_OBSERVATION + " s=w_" + site
                    yield bind, general, detail

        def invoke(case):
            bind, general, detail = case
            return self.wrapper("\n".join((bind, detail, general, bind)), status=101)

        with ordered_case_calls(self, cases(), invoke) as results:
            for (bind, general, detail), take in results:
                result, _ = take()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr.count((bind + "\n").encode()), 1)
                self.assertEqual(result.stderr.count((general + "\n").encode()), 1)
                self.assertEqual(result.stderr.count((detail + "\n").encode()), 1)
                self.assertIn(b"(exit 101)", result.stderr)

    def test_bind_rejects_missing_wrong_phase_errno_code_and_foreign_selector(self):
        bind = BIND_OBSERVATION + " s=w_outer_cgroup"
        eof, read = SETUP_REFUSAL + "pids-eof", SETUP_REFUSAL + "pids-read"
        detail = IO_DETAIL + " phase=bind kind=eof"
        for prefix in ("", eof, detail, read + "\n" + detail,
                       eof + "\n" + IO_DETAIL + " phase=bind kind=reset",
                       read + "\n" + IO_DETAIL + " phase=bind kind=other",
                       eof + "\n" + IO_DETAIL + " phase=ready kind=eof",
                       eof + "\n" + IO_DETAIL + " phase=confirm kind=eof",
                       eof + "\n" + detail + "\n" + read,
                       eof + "\n" + detail + "\n" + IO_DETAIL + " phase=ready kind=eof"):
            result, _ = self.wrapper(prefix + "\n" + bind, status=101)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)
        for target, name in (("native_pids", "other_test"), ("native_nofile", "other_test")):
            result, _ = self.wrapper(eof + "\n" + detail + "\n" + bind, status=101, target=target, test_name=name)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)

    def test_bind_and_start_conflicts_suppress_both_sites_before_phase_selection(self):
        cases = [(SETUP_REFUSAL + code, IO_DETAIL + " " + detail, records)
                 for code, detail in (("pids-eof", "phase=bind kind=eof"), ("pids-read", "phase=bind kind=reset"),
                                      ("pids-eof", "phase=ready kind=eof"), ("pids-read", "phase=ready kind=reset"))
                 for bind in (BIND_OBSERVATION + " s=w_endpoint", BIND_OBSERVATION + " PRIVATE_BIND_CANARY")
                 for start in (STARTUP_REFUSAL + " s=w_parent_uid k=guard", STARTUP_REFUSAL + " PRIVATE_BIND_CANARY")
                 for records in (bind + "\n" + start, start + "\n" + bind)]
        with ordered_case_calls(self, cases, lambda case: self.wrapper("\n".join(case), status=101)) as results:
            for (general, io, records), take in results:
                with self.subTest(general=general, io=io, records=records):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)
                    self.assertNotIn(STARTUP_REFUSAL.encode(), result.stdout + result.stderr)
                    self.assertNotIn(b"PRIVATE_BIND_CANARY", result.stdout + result.stderr)
                    self.assertIn((general + "\n").encode(), result.stderr)
                    self.assertIn((io + "\n").encode(), result.stderr)

    def test_bind_unknown_kind_suffix_private_nul_and_overflow_are_unobserved(self):
        companions = SETUP_REFUSAL + "pids-eof\n" + IO_DETAIL + " phase=bind kind=eof\n"
        valid = BIND_OBSERVATION + " s=w_endpoint"
        for record in (BIND_OBSERVATION, BIND_OBSERVATION + " PRIVATE_BIND_CANARY",
                       valid + " k=guard", valid + " PRIVATE_BIND_CANARY", valid + "\r", valid + "\0",
                       valid + "\0PRIVATE_BIND_CANARY", BIND_OBSERVATION + " s=s_endpoint",
                       BIND_OBSERVATION + " s=w_PRIVATE_BIND_CANARY", valid + "\n" + BIND_OBSERVATION + " s=w_handler",
                       BIND_OBSERVATION + "x" * 70000, "x" * 1048577 + "\n" + valid):
            result, _ = self.wrapper(companions + record, status=101)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"PRIVATE_BIND_CANARY", result.stdout + result.stderr)
            self.assertIn(b"(exit 101)", result.stderr)

    def test_any_bind_prefix_taints_positive_results_even_without_companions(self):
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
        evidence = "DOCKERLENS_NATIVE_CHECK: pids_evidence"
        cases = [(record, status, positive, output)
                 for record in (BIND_OBSERVATION, BIND_OBSERVATION + " PRIVATE_BIND_CANARY",
                                BIND_OBSERVATION + " s=w_endpoint")
                 for status, positive in ((0, ""), (0, success), (0, evidence), (101, success), (101, evidence))
                 for output in (record + "\n" + positive, positive + "\n" + record)]

        def invoke(case):
            _, status, _, output = case
            return self.wrapper(output, status=status, registry=b"")

        with ordered_case_calls(self, cases, invoke) as results:
            for (record, status, positive, _), take in results:
                with self.subTest(record=record, status=status, positive=positive):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(BIND_OBSERVATION.encode(), result.stdout + result.stderr)
                    self.assertNotIn(b"PRIVATE_BIND_CANARY", result.stdout + result.stderr)
                    self.assertNotIn(success.encode(), result.stdout + result.stderr)
                    self.assertNotIn(evidence.encode(), result.stdout + result.stderr)
                    self.assertIn((SETUP_REFUSAL + "unclassified\n").encode(), result.stderr)

    def test_canonical27_is_after_kernel_reader_and_before_final_emission(self):
        source = (ROOT / "scripts/native-conformance.sh").read_text()
        calls = re.findall(r'run-exact-native-test\.sh" ([a-z_0-9]+) ([a-z_0-9]+)', source)
        self.assertEqual(calls[25:], [("native_kernel_settings", "live_kernel_settings_match_engine"), ("native_pids", TEST),
                                     ("native_nofile", "live_nofile_limits_and_effects_match_engine"),
                                 ("native_device_mapping", "live_device_mapping_matches_engine"),
                                 ("native_memory", "live_memory_limits_and_effects_match_engine"), ("native_capabilities", "live_named_capabilities_match_engine"), ("native_logging", "live_logging_matches_engine")])
        self.assertEqual(len(calls), 32)
        reader = source.index('python3 "$script_dir/native_pids_proof.py"')
        child = source.index('"$(dirname "$0")/run-exact-native-test.sh" native_pids')
        prebuild = source.index('python3 "$script_dir/build-native-pids-worker.py"')
        publication = source.index('publish_native_evidence() {')
        self.assertEqual(source.count('publish_native_evidence() {'), 1)
        self.assertLess(source.index('python3 "$script_dir/native_kernel_settings_proof.py"'), child)
        self.assertLess(prebuild, child)
        self.assertLess(child, reader)
        # The maintained-profile lane publishes only during EXIT after outer
        # teardown. Native work must complete before that deferred function is
        # even defined, irrespective of optional public evidence selection.
        for required_native_step in (prebuild, child, reader):
            self.assertLess(required_native_step, publication)
        self.assertLess(reader, source.index('if [[ -n ${DOCKERLENS_NATIVE_EVIDENCE_DIR:-} ]]', reader))

    def test_required27_precedes_cleanup_and_failure_never_reaches_deferred_publication(self):
        source = (ROOT / "scripts/native-conformance.sh").read_text()
        # Execute the actual final coordinator segment with inert command
        # substitutes. Only publication is deferred; no runtime is contacted.
        start = source.index('# Build the fixed inert witness before invocation27')
        end = source.index('\nnative_success_summary=', start)
        segment = source[start:end]
        for profile in ("", "owned-profile"):
            for evidence in ("", "synthetic-evidence"):
                for failure in ("", "prebuild", "child", "reader"):
                    with self.subTest(profile=profile, evidence=bool(evidence), failure=failure), tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        (root / "socket").mkdir(mode=0o700)
                        timer = root / "native_gnu_timeout.py"
                        timer.write_bytes((ROOT / "scripts/native_gnu_timeout.py").read_bytes())
                        timer.chmod((ROOT / "scripts/native_gnu_timeout.py").stat().st_mode & 0o777)
                        (root / "python3").write_text('''#!/usr/bin/python3
import os, sys
if sys.argv[1] == "-c":
    print("123456789")
    raise SystemExit(0)
name = sys.argv[1].rsplit("/", 1)[-1]
event = {"build-native-pids-worker.py":"prebuild", "native_pids_proof.py":"reader",
         "native_nofile_proof.py":"nofile_reader", "native_device_mapping_proof.py":"device_reader", "native_memory_proof.py":"memory_reader", "native_capabilities_proof.py":"capabilities_reader", "native_logging_proof.py":"logging_reader"}[name]
with open(os.environ["TRACE"], "a") as stream:
    stream.write(event + "\\n")
raise SystemExit(int(os.environ["FAILURE"] == event))
''')
                        (root / "python3").chmod(0o700)
                        child = root / "run-exact-native-test.sh"
                        child.write_text('''#!/usr/bin/env bash
set -euo pipefail
if [[ $1 == native_pids && $2 == live_pids_limits_and_effects_match_engine ]]; then
  printf 'child\\n' >> "$TRACE"
  [[ $FAILURE != child ]]
elif [[ $1 == native_logging && $2 == live_logging_matches_engine ]]; then
  printf 'logging_child\\n' >> "$TRACE"
elif [[ $1 == native_capabilities && $2 == live_named_capabilities_match_engine ]]; then
  printf 'capabilities_child\\n' >> "$TRACE"
elif [[ $1 == native_memory && $2 == live_memory_limits_and_effects_match_engine ]]; then
  printf 'memory_child\\n' >> "$TRACE"
elif [[ $1 == native_device_mapping && $2 == live_device_mapping_matches_engine ]]; then
  printf 'device_child\\n' >> "$TRACE"
else
  [[ $1 == native_nofile && $2 == live_nofile_limits_and_effects_match_engine ]]
  printf 'nofile_child\\n' >> "$TRACE"
fi
''')
                        child.chmod(0o700)
                        harness = root / "coordinator-tail.sh"
                        harness.write_text('''#!/usr/bin/env bash
set -euo pipefail
native_publication_command() {
  if [[ $1 == git ]]; then
    if [[ $* == *'rev-parse HEAD' ]]; then printf '%s\\n' "$NATIVE_PIDS_CANDIDATE_SHA"; fi
  else
    printf 'emitter\\n' >> "$TRACE"
  fi
}
cleanup() {
  local status=$?
  trap - EXIT
  printf 'teardown\\n' >> "$TRACE"
  if [[ -n $apparmor_profile && $status == 0 && ${apparmor_native_completed:-0} == 1 ]]; then
    publish_native_evidence || status=$?
  fi
  exit "$status"
}
trap cleanup EXIT
''' + segment + '\nprintf "complete\\n" >> "$TRACE"\n')
                        variables = {name: "synthetic" for name in (
                            "run_id", "lane", "server_version", "api_version", "expected_mode", "image", "installed_docker_package",
                            "NATIVE_FIXTURE_IMAGE", "NATIVE_OUTER_CONTAINER_ID", "NATIVE_OUTER_IMAGE", "NATIVE_SHAPES_PATH",
                            "NATIVE_SOURCE_PROBES_PATH", "NATIVE_NETWORK_PROBES_PATH", "NATIVE_VOLUME_PROBES_PATH",
                            "NATIVE_VOLUME_LABEL_PROBES_PATH", "NATIVE_IDENTITY_PROBES_PATH", "NATIVE_PORT_PROBES_PATH",
                            "NATIVE_HEALTH_METADATA_PROOF_PATH", "NATIVE_NETWORK_ATTACHMENT_PROOF_PATH", "NATIVE_BIND_RELABEL_PROOF_PATH")}
                        result = subprocess.run(["bash", str(harness)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=5,
                            env={**os.environ, **variables, "PATH": str(root) + os.pathsep + os.environ["PATH"],
                                 "TRACE": str(root / "trace"), "FAILURE": failure, "run_dir": directory, "script_dir": directory,
                                 "NATIVE_PIDS_CANDIDATE_SHA": "a" * 40, "DOCKERLENS_NATIVE_CANDIDATE_SHA": "a" * 40,
                                      "NATIVE_DEVICE_MAPPING_CANDIDATE_SHA": "a" * 40, "NATIVE_MEMORY_CANDIDATE_SHA": "a" * 40, "NATIVE_CAPABILITIES_CANDIDATE_SHA": "a" * 40, "NATIVE_LOGGING_CANDIDATE_SHA": "a" * 40, "NATIVE_NOFILE_CANDIDATE_SHA": "a" * 40, "NATIVE_BIND_RELABEL_DAEMON_UID": "0",
                                 "apparmor_profile": profile, "DOCKERLENS_NATIVE_EVIDENCE_DIR": evidence})
                        trace = (root / "trace").read_text().splitlines()
                        expected = ["prebuild", "child", "reader"]
                        if failure:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertEqual(trace, expected[:expected.index(failure) + 1] + ["teardown"])
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            expected.extend(["nofile_child", "nofile_reader", "device_child", "device_reader", "memory_child", "memory_reader", "capabilities_child", "capabilities_reader", "logging_child", "logging_reader"])
                            if evidence and not profile:
                                expected.append("emitter")
                            expected.extend(["complete", "teardown"])
                            if evidence and profile:
                                expected.append("emitter")
                            self.assertEqual(trace, expected)


if __name__ == "__main__":
    unittest.main()
