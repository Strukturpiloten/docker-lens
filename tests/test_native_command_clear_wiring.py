"""Canonical process-source wiring; synthetic controls are not native evidence."""

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import unittest

from native_timeout_support import fixture_scripts, run_exact_fixture
from pathlib import Path
from unittest.mock import patch
import importlib.util

import test_native_external_network_evidence as external
from test_native_command_clear_projection import OUTCOME
from test_native_command_clear_proof import write_inherited_cmd_fixture

from test_native_hostname_wiring import assert_current_cohort

ROOT = Path(__file__).resolve().parents[1]
TARGET = "native_command_clear"
TEST = "live_command_clear_matches_engine"
SELECTED = f"native_health_metadata_tests::command_clear::{TEST}"
SUCCESS = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
FAILED = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 100 filtered out;"
SECRET = "PRIVATE_COMMAND_CLEAR_CANARY"


def native_calls(source):
    return re.findall(r'^[ \t]*"\$\(dirname "\$0"\)/run-exact-native-test.sh" (\w+) (\w+)$', source, re.M)


class CommandClearWiringTests(unittest.TestCase):
    def wrapper(self, output=SUCCESS, status=0, listing=None, list_status=0):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cargo = root / "cargo"
            trace = root / "trace"
            for name, value in (("listing", f"{SELECTED}: test" if listing is None else listing),
                                ("output", output)):
                data = value if isinstance(value, bytes) else value.encode()
                (root / name).write_bytes(data + b"\n")
            cargo.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
root = Path(os.environ["TRACE"]).parent
with open(os.environ["TRACE"], "a") as stream:
    stream.write(json.dumps({"args": sys.argv[1:],
        "deadline": os.environ.get("NATIVE_COMMAND_CLEAR_DEADLINE_EPOCH"),
        "shared_deadline": os.environ.get("NATIVE_HEALTH_METADATA_DEADLINE_EPOCH"),
        "owner": os.environ.get("NATIVE_LIFECYCLE_CLEANUP_OWNER")}) + "\\n")
if "--list" in sys.argv:
    sys.stdout.buffer.write((root / "listing").read_bytes())
    sys.exit(int(os.environ["LIST_STATUS"]))
else:
    sys.stdout.buffer.write((root / "output").read_bytes())
    sys.exit(int(os.environ["STATUS"]))
''')
            cargo.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", TRACE=str(trace),
                       TMPDIR=str(root), STATUS=str(status), LIST_STATUS=str(list_status),
                       NATIVE_COMMAND_CLEAR_DEADLINE_EPOCH="1")
            env.pop("NATIVE_LIFECYCLE_CLEANUP_OWNER", None)
            began = int(time.time())
            result = run_exact_fixture([str(ROOT / "scripts/run-exact-native-test.sh"), TARGET, TEST],
                                    env=env, capture_output=True, text=True, timeout=10, check=False)
            ended = int(time.time())
            calls = [json.loads(line) for line in trace.read_text().splitlines()]
            self.assertEqual({path.name for path in root.iterdir()}, {"cargo", "trace", "listing", "output"})
            return result, calls, began, ended

    def test_twenty_third_registration_and_mandatory_independent_reader(self):
        harness = (ROOT / "scripts/native-conformance.sh").read_text()
        calls = assert_current_cohort(self, harness)
        self.assertEqual(len(calls), 32)
        self.assertEqual(calls[21:23], [("native_hostname", "live_hostname_matches_engine"), (TARGET, TEST)])
        self.assertEqual(calls.count((TARGET, TEST)), 1)
        hostname_reader = harness.index('python3 "$script_dir/native_hostname_proof.py"')
        command = harness.index(f'"$(dirname "$0")/run-exact-native-test.sh" {TARGET} {TEST}')
        reader = harness.index("from native_command_clear_proof import read_command_clear_proof")
        emission_gate = harness.index('if [[ -n ${DOCKERLENS_NATIVE_EVIDENCE_DIR:-} ]]', command)
        self.assertLess(hostname_reader, command)
        self.assertLess(command, reader)
        self.assertLess(reader, emission_gate)
        self.assertIn('export NATIVE_COMMAND_CLEAR_PROOF_PATH="$run_dir/command-clear-v1.json"', harness)
        self.assertIn('export NATIVE_COMMAND_CLEAR_CANDIDATE_SHA=$NATIVE_IDENTITY_CANDIDATE_SHA', harness)
        self.assertIn('read_command_clear_proof(Path(directory) / "command-clear-v1.json", Path(directory), context)', harness)
        owner = harness.index('(\n  export NATIVE_LIFECYCLE_CLEANUP_OWNER=native_conformance_outer_v1\n')
        self.assertLess(harness.index('\n)\n', owner), command)
        hostname_owner = harness.index('(\n  export NATIVE_LIFECYCLE_CLEANUP_OWNER=native_conformance_outer_v1\n', owner + 1)
        self.assertLess(harness.index('\n)\n', hostname_owner), command)
        self.assertEqual(harness.count('export NATIVE_LIFECYCLE_CLEANUP_OWNER='), 11)
        self.assertLess(reader, harness.index('if [[ -n ${apparmor_profile:-} ]]; then', reader))
        emitter = harness.index('python3 "$script_dir/native-evidence.py"')
        protocol = harness[emitter:harness.index('\n  fi\n}', emitter)].replace('\\\n', ' ')
        self.assertEqual(len(shlex.split(protocol)) - 2, 19)
        self.assertNotIn('"$NATIVE_COMMAND_CLEAR_PROOF_PATH"', protocol)
        self.assertIn('!= ("ClearCommand", "ClearEntrypoint")', harness)
        self.assertIn('!= ("ClearCommand", "ClearEntrypoint")', (ROOT / "scripts/native-evidence.py").read_text())

    def test_exact_selection_deadline_and_no_lifecycle_handoff(self):
        result, calls, began, ended = self.wrapper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["args"][-3:], ["--", "--ignored", "--list"])
        self.assertEqual(calls[1]["args"][-4:], ["--", "--ignored", "--exact", SELECTED])
        self.assertEqual(calls[1]["deadline"], calls[1]["shared_deadline"])
        self.assertTrue(began + 180 <= int(calls[1]["deadline"]) <= ended + 180)
        self.assertIsNone(calls[1]["owner"])
        self.assertEqual((ROOT / "scripts/run-exact-native-test.sh").read_text().count(
            'run_deadline_epoch=$(( $(date +%s) + 180 ))'), 1)
        for listing in ("", f"{SELECTED}: test\n{SELECTED}: test", "other: test"):
            result, calls, _, _ = self.wrapper(listing=listing)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(len(calls), 1)
        result, calls, _, _ = self.wrapper(listing=SECRET, list_status=17)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(calls), 1)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        for output in ("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;",
                       "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;",
                       SUCCESS.replace("0 failed", "1 failed"), SUCCESS.replace("0 ignored", "1 ignored"),
                       SUCCESS + "\nDOCKERLENS_NATIVE_CHECK: command_clear_cleanup_unverified"):
            self.assertNotEqual(self.wrapper(output)[0].returncode, 0)
        self.assertNotEqual(self.wrapper(SUCCESS, 17)[0].returncode, 0)
        for refused in ("DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified",
                        "DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required"):
            self.assertNotEqual(self.wrapper(refused + "\n" + SUCCESS)[0].returncode, 0)

    def test_fixed_causal_diagnostics_first_panic_and_cleanup_failure(self):
        output = (f"DOCKERLENS_NATIVE_CHECK: command_clear_derive\n"
                  f"DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case=command_clear role=rendered stage=effect\n"
                  f"thread '{SELECTED}' panicked at src/native_command_clear_tests.rs:123:4:\n{SECRET}\n"
                  f"DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case=image_defaults role=oracle stage=create\n"
                  f"DOCKERLENS_NATIVE_CHECK: command_clear_cleanup\n"
                  f"DOCKERLENS_NATIVE_CHECK: command_clear_cleanup_unverified\n{FAILED}")
        result = self.wrapper(output, 101)[0]
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("(exit 101)", result.stderr)
        for fixed in ("command_clear_derive", "command_clear_cleanup_unverified",
                      "case=command_clear role=rendered stage=effect",
                      "source=native_command_clear_tests line=123 column=4"):
            self.assertIn(fixed, result.stderr)
        self.assertNotIn("case=image_defaults", result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)

        for first in (f"thread 'worker' panicked at src/native_command_clear_tests.rs:1:1:\n{SECRET}\n",
                      f"thread '{SELECTED}' panicked at /private/{SECRET}.rs:1:1:\n"):
            result = self.wrapper(first + output, 101)[0]
            self.assertIn("source=native_command_clear_tests location=unavailable", result.stderr)
            self.assertNotIn("line=123", result.stderr)
            self.assertNotIn(SECRET, result.stdout + result.stderr)
        result = self.wrapper(f"DOCKERLENS_NATIVE_CHECK: command_clear_{SECRET}\n"
                              f"DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case={SECRET} role=oracle stage=create\n{FAILED}", 101)[0]
        self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_inherited_cmd_bad_request_remains_visible_when_cleanup_is_uncertain(self):
        marker = "DOCKERLENS_NATIVE_CHECK: command_clear_inherited_cmd_bad_request"
        result = self.wrapper(
            marker + "\nDOCKERLENS_NATIVE_CHECK: command_clear_cleanup_unverified\n"
            + SECRET + "\n" + FAILED,
            101,
        )[0]
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(marker, result.stderr)
        self.assertIn("command_clear_cleanup_unverified", result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_binary_refusal_precedes_closed_projection_and_preserves_cargo_status(self):
        both = (
            b"DOCKERLENS_NATIVE_CHECK: command_clear_inherited_cmd_bad_\0request\n"
            b"DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case=entrypoint_clear_inherited_\0cmd "
            b"role=oracle stage=create\n"
        )
        for status in (0, 101):
            with self.subTest(status=status):
                result, calls, _, _ = self.wrapper(
                    both + SECRET.encode() + b"\n" + SUCCESS.encode(), status
                )
                self.assertEqual(len(calls), 2)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"(exit {status or 1})", result.stderr)
                for forbidden in ("inherited_cmd_bad_request", "case=entrypoint_clear_inherited_cmd",
                                  "ignored null byte", str(ROOT), SECRET):
                    self.assertNotIn(forbidden, result.stdout + result.stderr)

        listing = f"{SELECTED}: te\0st".encode()
        result, calls, _, _ = self.wrapper(listing=listing, list_status=17)
        self.assertEqual(len(calls), 1)
        self.assertIn("(exit 17)", result.stderr)
        self.assertNotIn("ignored null byte", result.stderr)

        for kwargs, count in (({"listing": b"x" * (1024 * 1024)}, 1),
                              ({"output": b"x" * (1024 * 1024), "status": 17}, 2)):
            with self.subTest(kwargs=tuple(kwargs)):
                result, calls, _, _ = self.wrapper(**kwargs)
                self.assertEqual(len(calls), count)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"(exit {kwargs.get('status', 1)})", result.stderr)
                self.assertNotIn("xxxxxxxx", result.stdout + result.stderr)

    def test_all_fixed_stages_and_malformed_marker_privacy(self):
        for case in ("image_defaults", "entrypoint_inherit", "command_clear", "entrypoint_clear",
                     "entrypoint_clear_inherited_cmd"):
            for role in ("oracle", "rendered"):
                for stage in ("create", "effect"):
                    marker = f"DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case={case} role={role} stage={stage}"
                    result = self.wrapper(marker + "\n" + SECRET + "\n" + FAILED, 101)[0]
                    self.assertIn(marker, result.stderr)
                    self.assertNotIn(SECRET, result.stdout + result.stderr)
        for marker in ("DOCKERLENS_NATIVE_CHECK: command_clear_derive\r",
                       "\x1b[31mDOCKERLENS_NATIVE_CHECK: command_clear_context",
                       "DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case=command_clear role=rendered stage=effect " + SECRET):
            result = self.wrapper(marker + "\n" + FAILED, 101)[0]
            self.assertNotIn("DOCKERLENS_NATIVE_CHECK:", result.stderr)
            self.assertNotIn("DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE:", result.stderr)
            self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_closed_case_child_is_bound_to_the_first_shared_status_panic(self):
        def stage(phase, role="rendered"):
            return f"DOCKERLENS_NATIVE_COMMAND_CLEAR_STAGE: case=entrypoint_clear role={role} stage={phase}\n"

        def child(op, status="exit_7"):
            return f"DOCKERLENS_NATIVE_COMMAND_CLEAR_CHILD: case=entrypoint_clear role=rendered op={op} exit={status}\n"

        panic = (f"thread '{SELECTED}' (123) panicked at src/native_health_metadata_tests.rs:1267:9:\n"
                 "original native command must complete successfully\n")
        cleanup = "DOCKERLENS_NATIVE_CHECK: command_clear_cleanup_unverified\n"
        for phase, op in (("create", "name_absent"), ("create", "create"),
                          ("create", "bind_owner"), ("create", "configured"),
                          ("create", "start"), ("effect", "marker"), ("effect", "argv"),
                          ("effect", "running_after")):
            with self.subTest(op=op):
                row = child(op, "signal" if phase == "effect" else "exit_255")
                result = self.wrapper(stage(phase) + row + "\n" + panic + cleanup + FAILED, 101)[0]
                self.assertEqual(result.returncode, 1)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertIn(row, result.stderr)
                self.assertIn(cleanup, result.stderr)

        valid = child("start")
        for record, exit_status in (
            (stage("create") + valid + SUCCESS, 0),
            (stage("create") + valid + panic + FAILED, 124),
            (stage("create", role="oracle") + valid + panic + FAILED, 101),
            (stage("effect") + valid + panic + FAILED, 101),
            (stage("create") + valid + valid + panic + FAILED, 101),
            (stage("create") + valid + "COMMAND_CLEAR_CHILD_PANIC\n" + panic + FAILED, 101),
            (stage("create") + valid + SECRET + "\n" + panic + FAILED, 101),
            (stage("create") + valid + cleanup + panic + FAILED, 101),
            (stage("create") + valid + panic.replace("original native", cleanup + "original native") + FAILED, 101),
            (stage("create") + valid + panic.replace("successfully", SECRET) + FAILED, 101),
            (stage("create") + valid + panic.replace(SELECTED, SECRET) + FAILED, 101),
            (stage("create") + valid + panic.replace("health_metadata", "command_clear") + FAILED, 101),
            (stage("create") + panic + valid + FAILED, 101),
            (stage("create") + child("start", "exit_256") + panic + FAILED, 101),
            (stage("create") + child("start", "exit_01") + panic + FAILED, 101),
            (stage("create") + valid.rstrip() + " stderr=" + SECRET + "\n" + panic + FAILED, 101),
        ):
            with self.subTest(record=record, exit_status=exit_status):
                result = self.wrapper(record, exit_status)[0]
                self.assertEqual(result.returncode, int(exit_status != 0))
                streams = result.stdout + result.stderr
                self.assertNotIn("DOCKERLENS_NATIVE_COMMAND_CLEAR_CHILD", streams)
                self.assertNotIn(SECRET, streams)

    def test_child_has_exact_ignored_entry_and_dedicated_environment(self):
        parent = (ROOT / "src/native_health_metadata_tests.rs").read_text()
        child = (ROOT / "src/native_command_clear_tests.rs").read_text()
        self.assertIn('#[path = "native_command_clear_tests.rs"]\nmod command_clear;', parent)
        self.assertIn('fn live_command_clear_matches_engine()', child)
        self.assertIn('#[ignore = "requires isolated exact-profile Docker Engine and authenticated harness"]', child)
        for key in ("NATIVE_COMMAND_CLEAR_CANDIDATE_SHA", "NATIVE_COMMAND_CLEAR_DEADLINE_EPOCH",
                    "NATIVE_COMMAND_CLEAR_PROOF_PATH", "command-clear-v1.json"):
            self.assertIn(key, child)

    def test_inline_adapter_uses_independent_harness_facts_and_fixed_errors(self):
        from test_native_command_clear_proof import fixture

        harness = (ROOT / "scripts/native-conformance.sh").read_text()
        adapter = harness.split("<<'COMMAND_CLEAR_PROOF'\n", 1)[1].split("\nCOMMAND_CLEAR_PROOF", 1)[0]
        for lane in ("upstream-rootful", "upstream-rootless"):
            with self.subTest(lane=lane), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                proof = fixture(lane)
                context = proof["context"]
                context["outer"]["socket_source"] = str(root / "socket")
                facts = [str(root), context["candidate_sha"], context["run_id"], lane,
                         context["engine_release"], context["rendering_api"], context["mode"],
                         context["docker_package"], context["fixture_image"], context["outer"]["image"],
                         context["outer"]["id"], str(context["daemon_uid"])]
                path = root / "command-clear-v1.json"

                def invoke(arguments, library=ROOT / "scripts"):
                    return subprocess.run(["python3", "-", str(library), *arguments],
                                          input=adapter, capture_output=True, text=True, timeout=5, check=False)

                path.write_text(json.dumps(proof))
                path.chmod(0o600)
                inherited = write_inherited_cmd_fixture(root, proof)
                result = invoke(facts)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout + result.stderr, "")
                # Every independently supplied fact is required; proof self-context
                # cannot authorize a different lane/candidate/runtime/ownership.
                for index in range(len(facts)):
                    wrong = facts.copy()
                    wrong[index] = SECRET
                    result = invoke(wrong)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stderr.strip(), "native command-clear proof rejected")
                    self.assertEqual(result.stdout, "")
                for uid in ("00", "+0", "-1", "4294967296", " 0", "0\n"):
                    result = invoke(facts[:-1] + [uid])
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stderr.strip(), "native command-clear proof rejected")
                inherited.unlink()
                self.assertNotEqual(invoke(facts).returncode, 0)
                write_inherited_cmd_fixture(root, proof)
                path.unlink()
                self.assertNotEqual(invoke(facts).returncode, 0)
                for wrong in (facts[:-1], [*facts, SECRET]):
                    self.assertNotEqual(invoke(wrong).returncode, 0)
                for returned in (["ClearCommand", "ClearEntrypoint"], ("ClearCommand",),
                                 ("ClearEntrypoint", "ClearCommand"), None):
                    (root / "native_command_clear_proof.py").write_text(
                        "def read_command_clear_proof(*arguments):\n    return " + repr(returned) + "\n")
                    result = invoke(facts, root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr.strip(), "native command-clear proof rejected")

    def test_actual_harness_tail_requires_both_readers_before_public_emission(self):
        from test_native_command_clear_proof import fixture as command_fixture
        from test_native_hostname_proof import fixture as hostname_fixture
        from test_native_shm_size_proof import fixture as shm_fixture
        from test_native_supplementary_groups_proof import fixture as groups_fixture
        from test_native_kernel_settings_proof import fixture as kernel_fixture
        from test_native_nofile_proof import fixture as nofile_fixture, bind_context as bind_nofile_context
        from test_native_device_mapping_proof import fixture as device_fixture
        from test_native_memory_proof import fixture as memory_fixture, bind_context as bind_memory_context
        from test_native_capabilities_proof import fixture as capabilities_fixture, bind_context as bind_capabilities_context
        from test_native_logging_proof import fixture as logging_fixture, bind_context as bind_logging_context

        harness = (ROOT / "scripts/native-conformance.sh").read_text()
        start = harness.index('python3 "$script_dir/native_hostname_proof.py"')
        tail = harness[start:harness.index('publish_native_evidence() {', start)]
        tail = tail.replace('"$(dirname "$0")/run-exact-native-test.sh"', 'command_wrapper')
        for lane in ("upstream-rootful", "upstream-rootless"):
            for fault in ("none", "hostname_missing", "hostname_context", "command_missing",
                          "command_effect", "command_cleanup", "native_failure",
                          "shm_size_missing", "supplementary_groups_missing", "kernel_settings_missing",
                          "kernel_settings_legacy", "kernel_settings_continuity",
                          "pids_prebuild_failure", "pids_native_failure", "pids_reader_failure", "nofile_missing"):
                with self.subTest(lane=lane, fault=fault), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    (root / "socket").mkdir(mode=0o700)
                    # Intercept only the new tail's build and reader. Earlier
                    # private readers still run on the real interpreter.
                    python = root / "python3"
                    python.write_text(f"#!{sys.executable}\n" + '''import os, pathlib, sys, time
root = pathlib.Path(os.environ["run_dir"])
target = str(pathlib.Path(os.environ["script_dir"]) / "build-native-pids-worker.py")
reader = str(pathlib.Path(os.environ["script_dir"]) / "native_pids_proof.py")
if sys.argv[1] not in (target, reader):
    allowed = {str(pathlib.Path(os.environ["script_dir"]) / ("native_" + family + "_proof.py"))
               for family in ("hostname", "shm_size", "supplementary_groups", "kernel_settings", "nofile", "device_mapping", "memory", "capabilities", "logging")}
    assert sys.argv[1] in allowed | {"-", "-c"}
    if sys.argv[1] == "-c":
        assert sys.argv[2:] == ["import time; print(time.monotonic_ns() + 180_000_000_000)"]
    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
def event(value):
    with open(os.environ["TRACE"], "a") as stream:
        stream.write(value + "\\n")
if sys.argv[1] == target:
    assert sys.argv[2:6] == ["--output-directory", str(root / "socket/pids-worker"),
                           "--candidate", os.environ["NATIVE_PIDS_CANDIDATE_SHA"]]
    assert sys.argv[6] == "--deadline-ns" and len(sys.argv) == 8
    assert 0 < int(sys.argv[7]) - time.monotonic_ns() <= 180_000_000_000
    assert (root / "socket/pids-worker").is_dir()
    event("pids-prebuild")
    if os.environ["FAULT"] == "pids_prebuild_failure":
        sys.exit(41)
    (root / "fixture-prebuilt").touch()
else:
    assert sys.argv[2:] == [str(root), os.environ["NATIVE_PIDS_CANDIDATE_SHA"],
        os.environ["run_id"], os.environ["lane"], os.environ["server_version"],
        os.environ["api_version"], os.environ["expected_mode"], os.environ["NATIVE_FIXTURE_IMAGE"],
        os.environ["NATIVE_OUTER_CONTAINER_ID"], os.environ["NATIVE_OUTER_IMAGE"]]
    assert (root / "fixture-prebuilt").is_file() and (root / "fixture-pids-ran").is_file()
    event("pids-reader")
    if os.environ["FAULT"] == "pids_reader_failure":
        sys.exit(43)
''')
                    python.chmod(0o700)
                    hostname = hostname_fixture(lane)
                    context = hostname["context"]
                    context["outer"]["socket_source"] = str(root / "socket")
                    command = command_fixture(lane)
                    command["context"] = json.loads(json.dumps(context))
                    command["seed"]["image"] = context["fixture_image"]
                    trace = root / "trace"
                    scripts = fixture_scripts(root / "scripts")
                    for reader in ("hostname", "shm_size", "supplementary_groups", "kernel_settings",
                                   "nofile", "device_mapping", "memory", "capabilities", "logging",
                                   "command_clear", "external_network", "network_attachment"):
                        filename = f"native_{reader}_proof.py"
                        (scripts / filename).symlink_to(ROOT / "scripts" / filename)
                    env = dict(os.environ, script_dir=str(scripts), run_dir=str(root),
                        run_id=context["run_id"], lane=lane, server_version=context["engine_release"],
                        api_version=context["rendering_api"], expected_mode=context["mode"],
                        installed_docker_package=context["docker_package"],
                        NATIVE_HOSTNAME_CANDIDATE_SHA=context["candidate_sha"],
                        NATIVE_COMMAND_CLEAR_CANDIDATE_SHA=context["candidate_sha"],
                        NATIVE_SHM_SIZE_CANDIDATE_SHA=context["candidate_sha"],
                        NATIVE_SUPPLEMENTARY_GROUPS_CANDIDATE_SHA=context["candidate_sha"],
                        NATIVE_KERNEL_SETTINGS_CANDIDATE_SHA=context["candidate_sha"],
                        NATIVE_PIDS_CANDIDATE_SHA=context["candidate_sha"],
                        NATIVE_NOFILE_CANDIDATE_SHA=context["candidate_sha"],
                               NATIVE_DEVICE_MAPPING_CANDIDATE_SHA=context["candidate_sha"],
                               NATIVE_MEMORY_CANDIDATE_SHA=context["candidate_sha"],
                               NATIVE_CAPABILITIES_CANDIDATE_SHA=context["candidate_sha"],
                               NATIVE_LOGGING_CANDIDATE_SHA=context["candidate_sha"],
                        NATIVE_OUTER_IMAGE=context["outer"]["image"],
                        NATIVE_OUTER_ENGINE="podman",
                        NATIVE_FIXTURE_IMAGE=context["fixture_image"], image=context["outer"]["image"],
                        NATIVE_OUTER_CONTAINER_ID=context["outer"]["id"],
                        NATIVE_BIND_RELABEL_DAEMON_UID=str(context["daemon_uid"]),
                        NATIVE_COMMAND_CLEAR_PROOF_PATH=SECRET, TRACE=str(trace),
                        PATH=str(root) + os.pathsep + os.environ["PATH"], FAULT=fault,
                        STATUS="37" if fault == "native_failure" else "0")
                    env.pop("NATIVE_LIFECYCLE_CLEANUP_OWNER", None)
                    env.pop("DOCKERLENS_NATIVE_EVIDENCE_DIR", None)
                    if fault == "hostname_context":
                        hostname["context"]["candidate_sha"] = "e" * 40
                    elif fault == "command_effect":
                        command["cases"][2]["containers"][1]["marker"] = SECRET
                    elif fault == "command_cleanup":
                        command["cleanup"]["uncertain"] = True
                    for family, proof in (("hostname", hostname), ("command", command)):
                        if fault != family + "_missing":
                            path = root / ("hostname-v2.json" if family == "hostname" else "command-clear-v1.json")
                            path.write_text(json.dumps(proof, separators=(",", ":") if family == "logging" else None))
                            path.chmod(0o600)
                    write_inherited_cmd_fixture(root, command)
                    for family, fixture in (("shm_size", shm_fixture), ("supplementary_groups", groups_fixture),
                                            ("kernel_settings", kernel_fixture), ("nofile", nofile_fixture), ("device_mapping", device_fixture), ("memory", memory_fixture), ("capabilities", capabilities_fixture), ("logging", logging_fixture)):
                        if fault != family + "_missing":
                            proof = fixture(lane)
                            if family == "memory":
                                proof = bind_memory_context(proof, context)
                            if family == "logging":
                                proof = bind_logging_context(proof, context)
                            if family == "capabilities":
                                proof = bind_capabilities_context(proof, context)
                            proof["context"] = json.loads(json.dumps(context))
                            if family == "nofile":
                                proof = bind_nofile_context(proof, context)
                            if family == "device_mapping":
                                for item in proof["containers"]:
                                    item["owner"] = context["run_id"]
                                    item["name"] = f"dl-device-{context['run_id']}-{item['role']}"
                            filename = {
                                "memory": "memory-limits-v1.json",
                                "capabilities": "named-capabilities-v2.json",
                                "shm_size": "shm-size-v2.json",
                                "supplementary_groups": "supplementary-groups-v2.json",
                                "kernel_settings": "kernel-settings-v4.json",
                                "logging": "logging-v2.json",
                            }.get(family, family.replace("_", "-") + "-v1.json")
                            if fault == "kernel_settings_legacy" and family == "kernel_settings":
                                filename = "kernel-settings-v3.json"
                            if fault == "kernel_settings_continuity" and family == "kernel_settings":
                                proof["continuity"]["rows"][5][4] = SECRET
                            path = root / filename
                            separators = (",", ":") if family in ("kernel_settings", "logging") else None
                            path.write_text(json.dumps(proof, separators=separators))
                            path.chmod(0o600)
                    script = ('set -euo pipefail\ncommand_wrapper() {\n'
                              '  if [[ $1 == native_command_clear ]]; then\n'
                              '    [[ -z ${NATIVE_LIFECYCLE_CLEANUP_OWNER:-} ]] || return 98\n'
                              '  else\n'
                              '    [[ ${NATIVE_LIFECYCLE_CLEANUP_OWNER:-} == native_conformance_outer_v1 ]] || return 98\n'
                              '  fi\n'
                              '  if [[ $1 == native_pids ]]; then\n'
                              '    [[ -f $run_dir/fixture-prebuilt ]] || return 98\n'
                              '    touch "$run_dir/fixture-pids-ran"\n'
                              '  fi\n'
                              '  printf "%s %s\\n" "$1" "$2" >> "$TRACE"\n'
                              '  if [[ $1 == native_pids && $FAULT == pids_native_failure ]]; then return 42; fi\n'
                              '  return "$STATUS"\n}\n' + tail + 'printf "public\\n" >> "$TRACE"\n')
                    result = subprocess.run(["bash", "-c", script], env=env,
                                            capture_output=True, text=True, timeout=5)
                    events = trace.read_text().splitlines() if trace.exists() else []
                    expected = [] if fault.startswith("hostname_") else [f"{TARGET} {TEST}"]
                    if fault == "none" or fault.startswith(("pids_", "nofile_", "kernel_settings_")) or fault in ("shm_size_missing", "supplementary_groups_missing"):
                        for family, test in (("shm_size", "live_shm_size_effects_match_engine"),
                                             ("supplementary_groups", "live_supplementary_groups_match_engine"),
                                             ("kernel_settings", "live_kernel_settings_match_engine")):
                            expected.append("native_" + family + " " + test)
                            if fault == family + "_missing":
                                break
                    if fault == "none" or fault.startswith(("pids_", "nofile_")):
                        expected.append("pids-prebuild")
                        if fault != "pids_prebuild_failure":
                            expected.append("native_pids live_pids_limits_and_effects_match_engine")
                            if fault != "pids_native_failure":
                                expected.append("pids-reader")
                    if fault in ("none", "nofile_missing"):
                        expected.append("native_nofile live_nofile_limits_and_effects_match_engine")
                    if fault == "none":
                        expected.append("native_device_mapping live_device_mapping_matches_engine")
                        expected.append("native_memory live_memory_limits_and_effects_match_engine")
                        expected.append("native_capabilities live_named_capabilities_match_engine")
                        expected.append("native_logging live_logging_matches_engine")
                        expected.append("public")
                    self.assertEqual(events, expected, result.stderr)
                    self.assertEqual(result.returncode == 0, fault == "none", result.stderr)
                    if fault == "native_failure":
                        self.assertEqual(result.returncode, 37)
                    elif fault == "pids_native_failure":
                        self.assertEqual(result.returncode, 42)
                    elif fault == "pids_reader_failure":
                        self.assertEqual(result.returncode, 43)
                    elif fault.startswith("kernel_settings_"):
                        self.assertEqual((result.returncode, result.stderr),
                                         (1, "invalid private kernel settings proof\n"))
                    self.assertEqual(result.stdout, "")
                    self.assertNotIn(SECRET, result.stderr)

    def test_cleanup_delegation_is_not_success_and_is_not_retried(self):
        parent = (ROOT / "src/native_health_metadata_tests.rs").read_text()
        child = (ROOT / "src/native_command_clear_tests.rs").read_text()
        self.assertIn("cleanup_delegated: false", parent)
        self.assertIn("if self.owns_drop_cleanup()", parent)
        self.assertIn("!self.cleaned && !self.cleanup_delegated", parent)
        self.assertIn("native.cleanup_delegated = true", child)
        self.assertNotIn(".cleaned =", child)
        self.assertIn("impl Drop for CommandRun", child)
        self.assertIn("self.cleanup_attempted = true", child)
        self.assertIn("command_clear_cleanup_unverified", child)
        self.assertIn("assert!(owned.cleanup_verified", child)
        acquire = child.split("fn new() -> Self", 1)[1].split("fn image_for", 1)[0]
        self.assertRegex(acquire, r"native\.cleanup_delegated = true;\s*let mut owned = Self \{")
        self.assertLess(acquire.index("let mut owned = Self"), acquire.index("run.names ="))
        cleanup = child.split("fn cleanup(&mut self)", 1)[1].split("impl Drop", 1)[0]
        self.assertLess(cleanup.index("if self.cleanup_attempted"), cleanup.index("self.cleanup_attempted = true"))
        self.assertLess(cleanup.index("self.cleanup_attempted = true"), cleanup.index("self.cleanup_inner()"))
        controls = (ROOT / "src/native_lifecycle_default_effect_tests.rs").read_text().split(
            "fn health_drop_cleanup_ownership_guard_is_hermetic_for_all_states()", 1)[1].split("#[test]", 1)[0]
        self.assertIn("for cleaned in [false, true]", controls)
        self.assertIn("for delegated in [false, true]", controls)
        self.assertLess(controls.index("let required = run.owns_drop_cleanup()"), controls.index("run.cleaned = true"))
        self.assertLess(controls.index("run.cleaned = true"), controls.index("assert_eq!"))
        self.assertNotIn(".cleanup(", controls)

    def test_selected_snapshot_prefix_retains_original_charge_before_io_and_both_backends(self):
        child = (ROOT / "src/native_command_clear_tests.rs").read_text()
        snapshot = child.split("fn outer_snapshot(", 1)[1].split("#[test]", 1)[0]
        ordered = ["run.charge_outer_snapshot(false)", "crate::native_outer_test_command::prefix()",
                   "run.capture_timed(&command, None, false, elevated)"]
        self.assertEqual([snapshot.index(item) for item in ordered], sorted(snapshot.index(item) for item in ordered))
        self.assertNotIn('["podman"', snapshot)
        self.assertNotIn('["docker"', snapshot)
        parent = (ROOT / "src/native_health_metadata_tests.rs").read_text()
        charge = parent.split("fn charge_outer_snapshot(", 1)[1].split("fn outer(", 1)[0]
        for required in ("snapshot_extra_calls()", "self.calls.get() + extra", "extra * 65536",
                         "capture_room(self.calls.get(), self.bytes.get(), cleanup)"):
            self.assertIn(required, charge)
        bridge = (ROOT / "src/native_outer_test_command.rs").read_text()
        self.assertIn('usize::from(std::env::var("NATIVE_OUTER_ENGINE").as_deref() == Ok("docker"))', bridge)
        self.assertIn('matches!(engine.as_str(), PODMAN_ENGINE | "docker")', bridge)
        for original in ('value["Id"] == id', 'value["Name"] == run.outer', 'value["ImageDigest"] == digest',
                         'mounts.len() == 2', 'networks.len() == 1', '4294967296_u64', '== 512'):
            self.assertIn(original, snapshot)

    def test_effect_and_image_mutations_stay_test_only_and_exact(self):
        source = (ROOT / "src/native_command_clear_tests.rs").read_text()
        for spelling in ("/proc/1/cmdline", '"commit"', '"--attach"', '"--change"',
                         "?force=0", "?force=1", "for _ in 0..2", "base_snapshot(run)",
                         "outer_snapshot(run)", "ImageCommand::Clear", "ImageCommand::Inherit"):
            self.assertIn(spelling, source)
        for forbidden in ('"pull"', '"build"', '"prune"', '"rmi"', "--privileged", "--volume"):
            self.assertNotIn(forbidden, source)
        lib = (ROOT / "src/lib.rs").read_text()
        self.assertIn("mod native_health_metadata_tests;", lib)
        self.assertNotIn("mod native_command_clear_tests;", lib)


class CommandClearEvidenceTests(unittest.TestCase):
    run_emit = external.ExternalNetworkEvidenceTests.run_emit
    emit = external.ExternalNetworkEvidenceTests.emit

    def test_all_lanes_project_only_guarded_raw_source_singleton_and_exact_baseline(self):
        for lane in ("upstream-rootful", "upstream-rootless"):
            result, path = self.emit(lane)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout + result.stderr, "")
            raw = path.read_text()
            record = json.loads(raw)
            self.assertEqual(record["command_clear_contract"], "command-clear-v1")
            self.assertEqual(record["command_clear_projection_contract"], "command-clear-native-source-v1")
            self.assertEqual(record["command_clear_outcomes"], OUTCOME)
            self.assertEqual(record["entrypoint_clear_inherited_cmd"], {
                "contract": "entrypoint-clear-inherited-cmd-v1", "source_admission": "raw_source_only",
                "catalogue_admission": "unadmitted", "scope": "empty_entrypoint_omitted_cmd",
                "outcome": "inherited_cmd_process_verified",
            })
            external.legacy.assert_canonical_raw_maps(self, record)
            for forbidden in ("EntrypointClear", "PidsLimit"):
                self.assertNotIn(forbidden, record["capability_outcome"])
                self.assertNotIn(forbidden, record["admitted_shapes"])
            for private in ("process_argv", "dl-command-", "/dl-image-entrypoint", "image-command",
                            "daemon_uid", "f" * 64, SECRET):
                self.assertNotIn(private, raw)

    def test_emitter_requires_exact_ordered_two_shape_reader_return_before_publication(self):
        spec = importlib.util.spec_from_file_location("command_clear_emitter_test", ROOT / "scripts/native-evidence.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result, destination = self.emit()
        self.assertEqual(result.returncode, 0, result.stderr)
        destination.unlink()
        arguments = result.args[2:]
        for returned in (("ClearCommand",), ("ClearEntrypoint", "ClearCommand"),
                         ["ClearCommand", "ClearEntrypoint"], (), None):
            with self.subTest(returned=returned), patch.object(module, "read_command_clear_proof", return_value=returned), \
                    patch.dict(os.environ, {"NATIVE_OUTER_ENGINE": "podman", "NATIVE_FIXTURE_IMAGE": external.legacy.HEALTH_FIXTURE_IMAGE,
                                            "NATIVE_OUTER_CONTAINER_ID": "f" * 64, "NATIVE_BIND_RELABEL_DAEMON_UID": "0"}):
                with self.assertRaisesRegex(ValueError, "^invalid private command clear proof$"):
                    module.emit(*[Path(item) for item in arguments[:13]], *arguments[13:])
                self.assertFalse(destination.exists())

    def test_missing_either_proof_never_publishes_on_any_lane(self):
        for lane in ("upstream-rootful", "upstream-rootless"):
            for option in ("hostname_missing", "command_clear_missing", "inherited_cmd_missing"):
                result, path = self.emit(lane, **{option: True})
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(path.exists())
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "native evidence rejected\n")

    def test_independent_context_defaults_effect_types_and_private_custody_refuse(self):
        for fault in ("candidate", "uid", "outer", "path", "missing_default", "missing_role", "reordered_controls", "empty_default", "partial",
                      "marker", "argv", "type", "cleanup", "unknown", "malformed", "duplicate", "mode", "hardlink", "symlink"):
            with self.subTest(fault=fault):
                result, path = self.emit()
                self.assertEqual(result.returncode, 0, result.stderr)
                proof_path = path.parent.parent / "command-clear-v1.json"
                proof = json.loads(proof_path.read_text())
                path.unlink()
                if fault == "candidate":
                    proof["context"]["candidate_sha"] = "e" * 40
                elif fault == "uid":
                    proof["context"]["daemon_uid"] = 1
                elif fault == "outer":
                    proof["context"]["outer"]["id"] = "e" * 64
                elif fault == "path":
                    proof["context"]["outer"]["socket_source"] = "/foreign/socket"
                elif fault == "missing_default":
                    proof["cases"].pop(0)
                elif fault == "missing_role":
                    proof["cases"][2]["containers"].pop()
                elif fault == "reordered_controls":
                    proof["cases"].reverse()
                elif fault == "empty_default":
                    proof["derived_image"]["command"] = []
                elif fault == "partial":
                    proof["shapes"].pop()
                elif fault == "marker":
                    proof["cases"][2]["containers"][1]["marker"] = SECRET
                elif fault == "argv":
                    proof["cases"][3]["containers"][1]["process_argv"].pop()
                elif fault == "type":
                    proof["cases"][0]["containers"][0]["restart_count"] = False
                elif fault == "cleanup":
                    proof["cleanup"]["uncertain"] = True
                elif fault == "unknown":
                    proof[SECRET] = SECRET
                proof_path.write_text(json.dumps(proof))
                if fault == "malformed":
                    proof_path.write_text("{" + SECRET)
                elif fault == "duplicate":
                    proof_path.write_text(proof_path.read_text().replace('"schema_version": 1', '"schema_version": 0, "schema_version": 1', 1))
                elif fault == "mode":
                    proof_path.chmod(0o640)
                elif fault == "hardlink":
                    os.link(proof_path, proof_path.with_name("second-link"))
                elif fault == "symlink":
                    moved = proof_path.with_name("moved-private")
                    proof_path.rename(moved)
                    proof_path.symlink_to(moved)
                output = subprocess.run(result.args, capture_output=True, text=True, check=False, timeout=5,
                    env={**os.environ, "NATIVE_OUTER_ENGINE": "podman", "NATIVE_FIXTURE_IMAGE": external.legacy.HEALTH_FIXTURE_IMAGE,
                         "NATIVE_OUTER_CONTAINER_ID": "f" * 64, "NATIVE_BIND_RELABEL_DAEMON_UID": "0"})
                self.assertNotEqual(output.returncode, 0)
                self.assertFalse(path.exists())
                self.assertEqual(output.stdout, "")
                self.assertEqual(output.stderr, "native evidence rejected\n")
                self.assertNotIn(SECRET, output.stdout + output.stderr)


if __name__ == "__main__":
    unittest.main()
