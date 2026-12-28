"""Capabilities31 exact selection, privacy, original30 dominance and reservations."""
import base64
import json
import os
from pathlib import Path
import re
import shlex
import tempfile
import unittest

from native_timeout_support import run_exact_fixture
import test_native_nofile_wiring as previous
from test_native_capabilities_proof import LANES, rebind
from test_native_pids_wiring import OrderedCaseTest, ordered_case_calls

ROOT=Path(__file__).resolve().parents[1]
TARGET="native_capabilities"
TEST="live_named_capabilities_match_engine"
SELECTED="native_health_metadata_tests::lifecycle::capabilities::"+TEST
SUCCESS=b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;\n"
HANDOFF=b"DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required\n"
SECRET=b"PRIVATE_CAPABILITIES_WIRING_CANARY"
ORIGINAL30=previous.ORIGINAL27+[("native_nofile","live_nofile_limits_and_effects_match_engine"),("native_device_mapping","live_device_mapping_matches_engine"),("native_memory","live_memory_limits_and_effects_match_engine")]


class CapabilitiesWiringTests(OrderedCaseTest):
    tail=previous.NofileWiringTests.tail

    def wrapper(self,output=SUCCESS,status=0,*,listing=None,name=TEST):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/"cargo").write_text('''#!/usr/bin/python3
import base64,json,os,sys
with open(os.environ["TRACE"],"a") as out:
    out.write(json.dumps({"argv":sys.argv[1:],"deadline":os.environ.get("NATIVE_CAPABILITIES_DEADLINE_EPOCH"),"shared":os.environ.get("NATIVE_LIFECYCLE_DEADLINE_EPOCH"),"owner":os.environ.get("NATIVE_LIFECYCLE_CLEANUP_OWNER")})+"\\n")
if "--list" in sys.argv:sys.stdout.buffer.write(base64.b64decode(os.environ["LISTING"]))
else:sys.stdout.buffer.write(open(os.environ["OUTPUT"],"rb").read());sys.exit(int(os.environ["STATUS"]))
''')
            (root/"date").write_text('#!/bin/sh\nprintf "date\\n" >> "$DATES"\nprintf "2000\\n"\n')
            for file in ("cargo","date"):(root/file).chmod(0o700)
            (root/"output").write_bytes(output)
            env={**os.environ,"PATH":str(root)+os.pathsep+os.environ["PATH"],"TMPDIR":directory,"TRACE":str(root/"trace"),"DATES":str(root/"dates"),"OUTPUT":str(root/"output"),"STATUS":str(status),
                 "LISTING":base64.b64encode((SELECTED+": test\n").encode() if listing is None else listing).decode(),"NATIVE_LIFECYCLE_CLEANUP_OWNER":"native_conformance_outer_v1"}
            result=run_exact_fixture(["bash",str(ROOT / "scripts/run-exact-native-test.sh"),TARGET,name],env=env,capture_output=True,timeout=10,check=False)
            calls=[json.loads(line) for line in (root/"trace").read_text().splitlines()] if (root/"trace").exists() else []
            dates=(root/"dates").read_text().splitlines() if (root/"dates").exists() else []
            self.assertNotIn(SECRET,result.stdout+result.stderr)
            return result,calls,dates

    def test_exact_ignored_selection_and_existing_once_created_deadline(self):
        result,calls,dates=self.wrapper();self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(len(calls),2);self.assertEqual(calls[1]["argv"][-4:],["--","--ignored","--exact",SELECTED]);self.assertIn("--lib",calls[1]["argv"])
        self.assertEqual((calls[1]["deadline"],calls[1]["shared"]),("2180","2180"));self.assertEqual(calls[1]["owner"],"native_conformance_outer_v1");self.assertEqual(dates,["date"])
        for listing in (b"",b"foreign: test\n",(SELECTED+": test\n").encode()*2):
            result,calls,dates=self.wrapper(listing=listing);self.assertNotEqual(result.returncode,0);self.assertEqual(len(calls),1);self.assertEqual(dates,[])
        result,calls,dates=self.wrapper(name="other_test");self.assertNotEqual(result.returncode,0);self.assertEqual(calls,[]);self.assertEqual(dates,[])

    def test_failed_cancelled_uncertain_or_zero_work_results_never_pass(self):
        for output,status in ((SUCCESS,101),(SUCCESS,124),(SUCCESS,130),(SUCCESS,143),(SUCCESS.replace(b"1 passed",b"0 passed"),0),
                              (SUCCESS.replace(b"1 passed",b"2 passed"),0),(HANDOFF+SUCCESS,0),(b"DOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n"+SUCCESS,0),
                              (SECRET+b"\0"+SUCCESS,0),(b"x"*1048577+SUCCESS,0)):
            self.assertNotEqual(self.wrapper(output,status)[0].returncode,0)
        output=(b"DOCKERLENS_NATIVE_CHECK: capabilities_effects\n"+f"thread '{SELECTED}' panicked at src/native_capabilities_tests.rs:123:4:\n".encode()+SECRET+b"\nDOCKERLENS_NATIVE_CHECK: capabilities_cleanup\n"+HANDOFF)
        result,_,_=self.wrapper(output,101);self.assertIn(b"source=native_capabilities_tests line=123 column=4",result.stderr);self.assertIn(b"capabilities_effects",result.stderr);self.assertIn(HANDOFF.rstrip(),result.stderr)
        result,_,_=self.wrapper(b"thread 'worker' panicked at /private/hidden:1:1:\n"+output,101);self.assertIn(b"source=native_capabilities_tests location=unavailable",result.stderr);self.assertNotIn(b"line=123",result.stderr)

    def test_original30_and_each_immediate_reader_precede_only_capabilities31(self):
        source=(ROOT/"scripts/native-conformance.sh").read_text()
        calls=re.findall(r'^[ \t]*"\$\(dirname "\$0"\)/run-exact-native-test.sh" (\w+) (\w+)$',source,re.M)
        self.assertEqual(calls,ORIGINAL30+[(TARGET,TEST),("native_logging","live_logging_matches_engine")])
        self.assertEqual(source.count("export NATIVE_LIFECYCLE_CLEANUP_OWNER="),11)
        stages=['run-exact-native-test.sh" native_pids ','python3 "$script_dir/native_pids_proof.py"','run-exact-native-test.sh" native_nofile ','python3 "$script_dir/native_nofile_proof.py"','run-exact-native-test.sh" native_device_mapping ','python3 "$script_dir/native_device_mapping_proof.py"','run-exact-native-test.sh" native_memory ','python3 "$script_dir/native_memory_proof.py"','run-exact-native-test.sh" native_capabilities ','python3 "$script_dir/native_capabilities_proof.py"','publish_native_evidence() {']
        positions=[source.index(stage) for stage in stages]
        self.assertEqual(positions,sorted(positions));self.assertEqual(source.count(stages[-2]),1)
        command=shlex.split(source[positions[-2]:source.index('\n\n',positions[-2])].replace('\\\n',' '))
        self.assertEqual(command[2:],["$run_dir","$NATIVE_CAPABILITIES_CANDIDATE_SHA","$run_id","$lane","$server_version","$api_version","$expected_mode","$installed_docker_package","$NATIVE_FIXTURE_IMAGE","$image","$NATIVE_OUTER_CONTAINER_ID","$NATIVE_BIND_RELABEL_DAEMON_UID"])
        self.assertIn('export NATIVE_CAPABILITIES_PROOF_PATH="$run_dir/named-capabilities-v2.json"',source)
        self.assertIn('export NATIVE_CAPABILITIES_CANDIDATE_SHA=$NATIVE_IDENTITY_CANDIDATE_SHA',source)

    def test_real_capabilities_reader_is_required_without_public_emission(self):
        expected=["prebuild","pids_child","pids_reader","nofile_child","nofile_reader","device_child","device_reader","memory_child","memory_reader","capabilities_child","capabilities_reader", "logging_child", "logging_reader","complete","teardown"]

        def corrupt(proof):
            effect = proof["containers"][8]["effect"]
            effect["raw"] = effect["raw"].replace("0000000000000400", "0000000000000401")
            rebind(proof)

        cases = ((lane, backend, malformed) for lane in LANES for backend in ("podman", "docker")
                 for malformed in (False, True))
        with ordered_case_calls(self, cases, lambda case: self.tail(
                case[0], case[1], capabilities_mutate=corrupt if case[2] else None)) as results:
            for (_, backend, malformed), take in results:
                result, events, _ = take()
                if malformed:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual([e["event"] for e in events][-2:], ["capabilities_reader", "teardown"])
                    self.assertEqual(result.stderr, b"invalid private named capabilities proof\n")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual([e["event"] for e in events], expected)
                    self.assertEqual(events[9]["owner"], "native_conformance_outer_v1")
                    self.assertEqual(events[10]["backend"], backend)

    def test_missing_legacy_or_out_of_order_private_proof_stops_before_logging(self):
        controls = {
            "missing": {"capabilities_missing": True},
            "legacy": {"capabilities_mutate": lambda proof: proof.update(
                schema_version=1, contract="named-capabilities-v1")},
            "reordered": {"capabilities_mutate": lambda proof: proof["retirements"].reverse()},
        }
        for case, options in controls.items():
            with self.subTest(case=case):
                result, events, _ = self.tail("upstream-rootless", "docker", **options)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, b"", b"invalid private named capabilities proof\n"))
                event_names = [event["event"] for event in events]
                self.assertEqual(event_names[-3:], ["capabilities_child", "capabilities_reader", "teardown"])
                self.assertNotIn("logging_child", event_names)
                self.assertNotIn("emitter", event_names)

    def test_every_prefix_failure_and_capability_failure_retains_exit_teardown(self):
        sequence=["prebuild","pids_child","pids_reader","nofile_child","nofile_reader","device_child","device_reader","memory_child","memory_reader","capabilities_child","capabilities_reader", "logging_child", "logging_reader"]
        with ordered_case_calls(self, sequence, lambda failure: self.tail(
                "upstream-rootless", "docker", failure=failure, evidence=True)) as results:
            for failure, take in results:
                result, events, _ = take()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual([e["event"] for e in events], sequence[:sequence.index(failure)+1]+["teardown"])

    def test_exact_small_accounting_and_unknown_id_guard(self):
        source=(ROOT/'src/native_capabilities_tests.rs').read_text()
        compact=re.sub(r'\s+','',source)
        for token in ('BoundOuterCleanupOwner::bind', 'terminal_cleanup(&mut run',
                      'require_verified_result(result,disposition)', 'publish_bounded(&proof,65536)',
                      'meter.calls.get()==88', 'BorrowedOwnerPhase::WorkRetirement',
                      'cleanup_calls==TERMINAL_CALLS', 'cleaned.rounds.len()==2',
                      'const RETIRE_SLOTS: [usize; 4] = [1, 2, 3, 4]',
                      'const TERMINAL_CALLS: usize = ORIGINAL_TERMINAL_CALLS - RETIRE_CALLS',
                      'retirements_due * DISPOSAL_CALLS * DISPOSAL_CAPTURE',
                      'pending_bytes = envelope + 3 * FULL + backend.snapshot_extra_bytes()',
                      'pending_capability_room(&run, backend, ROLES.len() - 7, 0, TERMINAL_CALLS)',
                      'cleanup_range_with_retirements(&mut run, 0..ROLES.len(), |index| retirement.verified[index]'):
            self.assertIn(re.sub(r'\s+','',token),compact)
        final_stages = ('terminal_cleanup(&mutrun,', 'require_verified_result(result,disposition)',
                        'begin_borrowed_final(', 'observe_command(("final","none","image_inspect","http")',
                        'observe_command(("final","none","outer_inspect","outer")',
                        'publish_bounded(&proof,65536)')
        positions = [compact.index(stage) for stage in final_stages]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(source.index('run.attempted[index] = true'),source.index('let (status, value) = small'))
        self.assertEqual(re.findall(r"run\.attempted\[\w+\]\s*=\s*(true|false)", source), ["true"])
        for forbidden in ('run.calls.set(','run.bytes.set(','"--privileged"','"setns"','"capsh"','run.cleanup()'):
            self.assertNotIn(forbidden,source)

    def test_schedule_preserves_all_roles_and_both_global_rounds(self):
        source = (ROOT / "src/native_capabilities_tests.rs").read_text()
        roster = source[source.index("const ROLES:"):source.index("const SMALL:")]
        self.assertEqual(re.findall(r'"([a-z-]+)"', roster), [
            "default-cli", "add-cli", "add-rendered", "drop-cli", "drop-rendered",
            "both-cli", "both-rendered", "drop-all-cli", "netbind-only-cli", "all-cli", "all-minus-sysadmin-cli",
        ])
        self.assertIn(
            "(0..7).map(CapabilityStep::Role).chain(std::iter::once(CapabilityStep::Retirement))"
            ".chain((7..ROLES.len()).map(CapabilityStep::Role))",
            re.sub(r"\s+", "", source),
        )
        lifecycle = re.sub(r"\s+", "", (ROOT / "src/native_lifecycle_tests.rs").read_text())
        self.assertIn("indices.filter(|index|attempted[*index]).collect()", lifecycle)
        self.assertIn("for_in0..2{plan.push(LifecycleCleanupStep::RoundStart);"
                      "plan.extend(census.iter().copied().map(LifecycleCleanupStep::Verify));"
                      "plan.push(LifecycleCleanupStep::RoundFinish);}", lifecycle)

    def test_retirement_keeps_the_original_disposal_and_capture_limits(self):
        terminal_calls = 7 * 5 + 2 * 11 * 2
        retirement_calls = 4 * 5
        self.assertEqual((retirement_calls, terminal_calls, retirement_calls + terminal_calls),
                         (20, 79, 99))
        cleanup_bytes = terminal_calls * (8192 + 2048)
        self.assertEqual(cleanup_bytes, 808960)
        for lane in LANES:
            for backend in ("podman", "docker"):
                with self.subTest(lane=lane, backend=backend):
                    extra = int(backend == "docker")
                    debian = lane.startswith("debian11-")
                    full = 12 if debian else 11
                    # The final full captures and both backend supplements remain ordinary.
                    calls = full + 88 + retirement_calls + 2 * extra
                    byte_reserve = full * 73742 + 88 * 8192 + retirement_calls * 10240 + 2 * 65536 * extra
                    expected = {
                        (True, "podman"): (120, 1810600), (True, "docker"): (122, 1941672),
                        (False, "podman"): (119, 1736858), (False, "docker"): (121, 1867930),
                    }
                    self.assertEqual((calls, byte_reserve), expected[debian, backend])
                    self.assertLessEqual(calls, 300)
                    self.assertLessEqual(byte_reserve, 2097152)
                    self.assertLessEqual(calls + terminal_calls, 400)
                    self.assertLessEqual(byte_reserve + cleanup_bytes, 4194304)

    def test_only_init_uses_optional_host_config_lookup(self):
        for fixture in ("memory", "capabilities"):
            source = (ROOT / f"src/native_{fixture}_tests.rs").read_text()
            template = re.search(r'const PROJECTION: &str = r#"(.*?)"#;', source)[1]
            with self.subTest(fixture=fixture):
                self.assertEqual(re.findall(r'index \.HostConfig "(\w+)"', template), ["Init"])
                self.assertIn('"init":{{json (index .HostConfig "Init")}}', template)
                self.assertIn('"privileged":{{json .HostConfig.Privileged}}', template)
                self.assertIn('"user":{{json .Config.User}}', template)
                self.assertIn('"running":{{json .State.Running}}', template)
                self.assertIn('borrowed_image_config(&image["config"], &run.api)', source)

if __name__=='__main__':unittest.main()
