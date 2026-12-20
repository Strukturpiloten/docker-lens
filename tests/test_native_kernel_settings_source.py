"""Finite actor, scope and budget assertions; shell programs only syntax-checked."""

import json
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class KernelSettingsSourceTests(unittest.TestCase):
    def raw(self):
        return (ROOT / "src/native_kernel_settings_tests.rs").read_text()

    def compact(self):
        return re.sub(r"\s+", "", self.raw())

    def script(self, name):
        return re.search(r'const ' + name + r': &str = r#"(.*?)"#;', self.raw(), re.S)[1]

    def assert_source_order(self, source, *anchors):
        position = 0
        for anchor in anchors:
            found = source.find(anchor, position)
            self.assertNotEqual(found, -1, f"Missing or out-of-order source anchor: {anchor}")
            position = found + len(anchor)

    def test_three_programs_parse_and_literal_request_fits_existing_body_envelope(self):
        for name in ("PARENT", "CHILD", "OBSERVE"):
            result = subprocess.run(["sh", "-n"], input=self.script(name), text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, name + ": " + result.stderr)
        body = {"Image": "x" * 256, "Cmd": ["sh", "-c", self.script("PARENT"), "dl-ks-Ab12Cd34-true_one-rendered", self.script("CHILD")],
                "Labels": {"io.dockerlens.native-run": "Ab12Cd34"},
                "HostConfig": {"SecurityOpt": ["no-new-privileges:true"], "Sysctls": {"net.ipv4.ip_forward": "1"}}}
        self.assertLessEqual(len(json.dumps(body).encode()), 4096)

    def test_genuine_background_child_exec_has_pid_argv_exe_and_parent_wait_bindings(self):
        parent = self.script("PARENT")
        child = self.script("CHILD")
        observer = self.script("OBSERVE")
        self.assertIn('test "$$" = 1', parent)
        self.assertIn('test "$$" -gt 1', child)
        self.assertIn('(exec /bin/sh -c "$1" "$0-child") &', parent)
        self.assertIn('child=$!', parent)
        self.assertIn('wait "$child"', parent)
        self.assertIn('mkfifo /tmp/dl-ks/idle || exit 64', child)
        self.assertIn('test -p /tmp/dl-ks/idle && test ! -L /tmp/dl-ks/idle || exit 64', child)
        self.assertIn('exec 0<>/tmp/dl-ks/idle || exit 64', child)
        self.assertIn('while :; do IFS= read -r idle || exit 64; done', child)
        self.assertNotIn('sleep', child)
        for script in (parent, observer):
            self.assertIn('test "/proc/$child/exe" -ef /bin/sh', script)
            self.assertIn('"/proc/$child/cmdline"', script)
            self.assertIn('"/proc/$child/status"' if script == parent else '"/proc/$pid/status"', script)
            self.assertEqual(script.count('printf \'%s\\000\' /bin/sh -c "$1" "$0-child" | cmp "/proc/$child/cmdline" -'), 1)
            self.assertNotRegex(script, r'\btr\s')
        self.assertIn('sample pre', parent)
        self.assertIn('sample post', parent)
        self.assertIn('done </proc/self/status', child)
        for script in (parent, child, observer):
            self.assertIn('NoNewPrivs:', script)
            self.assertIn('/proc/sys/net/ipv4/ip_forward', script)
        self.assertIn('"pre","post","child","bound","root1","rootchild"', self.compact())

    def test_newline_normalization_collides_but_exact_nul_argv_rejects_boundary_drift(self):
        child = self.script("CHILD").encode()
        token = b"dl-ks-Ab12Cd34-false_zero-cli-child"
        self.assertIn(b"\n", child)
        self.assertTrue(child.endswith(b"while :; do IFS= read -r idle || exit 64; done"))
        expected = b"/bin/sh\0-c\0" + child + b"\0" + token + b"\0"
        four_arguments = (b"/bin/sh", b"-c", child, token)
        merged_arguments = (b"/bin/sh", b"-c", child + b"\n" + token)
        exact = b"\0".join(four_arguments) + b"\0"
        merged = b"\0".join(merged_arguments) + b"\0"
        # Model the old tr followed by shell command substitution (trailing LF removal).
        self.assertEqual(exact.replace(b"\0", b"\n").rstrip(b"\n"),
                         merged.replace(b"\0", b"\n").rstrip(b"\n"))
        self.assertEqual(exact, expected)
        for drifted in (merged, exact[:-1], exact + b"\0",
                        b"/bin/sh\0-c\0" + child + b"\n\0" + token + b"\0"):
            with self.subTest(drifted=drifted):
                self.assertNotEqual(drifted, expected)

    def test_independently_authored_intents_and_explicit_false_requires_zero(self):
        source = self.compact()
        for case in ('("omitted",None,None)', '("false_zero",Some(false),Some(0))',
                     '("true_one",Some(true),Some(1))', '("nnp_false_only",Some(false),None)',
                     '("nnp_true_only",Some(true),None)', '("forward_zero_only",None,Some(0))',
                     '("forward_one_only",None,Some(1))'):
            self.assertIn(case, source)
        for needle in ('"nnp_false_only"=>&["--security-opt","no-new-privileges:false"]',
                       '"forward_one_only"=>&["--sysctl","net.ipv4.ip_forward=1"]',
                       '"nnp_true_only"=>json!({"SecurityOpt":["no-new-privileges:true"]})',
                       '"forward_zero_only"=>json!({"Sysctls":{"net.ipv4.ip_forward":"0"}})',
                       'SecurityOption::NoNewPrivileges(flag)', 'nnp==u8::from(flag)', 'forward==bit',
                       '"scope":"diagonal_and_independently_authored_fields"'):
            self.assertIn(needle, source)
        self.assertIn('inherited one cannot count as false', self.raw())
        self.assertNotIn('unsupported_inherited', self.raw())
        for state in ('Missing', 'Null', 'Empty'):
            self.assertIn('FieldState::' + state, self.raw())

    def test_private_per_kind_namespaces_are_bound_to_unchanged_outer_without_mutation(self):
        source = self.compact()
        for needle in ('letouter_ns=outer_namespaces(&run)', 'KernelNamespaces::new(outer_ns)',
                       'namespaces.reserve(index,observed["net_namespace"].as_u64().unwrap(),observed["pid_namespace"].as_u64().unwrap()',
                       'net==self.outer.0', 'pid==self.outer.1', 'net==other_net||pid==other_pid',
                       'outer_namespaces(&run)==outer_ns', 'namespace(&value["root_net"],"net")==Some(net)',
                       'namespace(&value["root_pidns"],"pid")==Some(pidns)'):
            self.assertIn(needle, source)
        self.assertIn('Some("default"|"bridge")', source)
        for name in ('PARENT', 'CHILD', 'OBSERVE'):
            script = self.script(name)
            self.assertNotRegex(script, r'>\s*/proc/')
            for forbidden in ('sysctl -w', 'nsenter', 'unshare', 'mount ', 'prctl ', 'setpriv '):
                self.assertNotIn(forbidden, script)
        for forbidden in ('--cap-add', '--cap-drop', 'SYS_ADMIN', '--network=host', '--pid=host'):
            self.assertNotIn(forbidden, self.raw())

    def test_actual_decoder_batches_check_security_sysctl_identity_and_availability(self):
        source = self.compact()
        capture = source.split('fnacquisition(', 1)[1].split('fnkernel_cleanup_room(', 1)[0]
        self.assertEqual(capture.count('letcapture=acquire('), 1)
        for needle in ('run.calls.set(calls)', 'run.bytes.set(bytes)'):
            self.assertLess(capture.index(needle), capture.index('letcapture=acquire('))
        for needle in ('checked_add(reserved_calls)', 'checked_add(body_allowance)', 'Selector::ContainerIds(ids)',
                       'max_requests:reserved_calls', 'max_selected_resources:count', 'max_expansions:ACQUIRE_EXPANSIONS',
                       'max_response_bytes:response_allowance', 'response_allowance=body_allowance.min(CAPTURE_RESPONSE_BYTES)',
                       'run.acquisition_remaining().min(remaining.time)', 'validate_acquired_fixtures(run,start_index,states,&capture,api)',
                       'decode_capture(&capture)', 'decoded.containers.len()==count', 'seen.insert(offset)',
                       'container.runtime.security_options', 'container.runtime.sysctls', 'Origin::Effective',
                       'Availability::Present', 'security.availability==states[offset].security.availability()',
                       'sysctls.availability==states[offset].sysctls.availability()', 'entry.key.as_bytes()==b"net.ipv4.ip_forward"',
                       '"actual_requests":capture.exchanges().len()', '"actual_expansions":capture.bounds().expansions'):
            self.assertIn(needle, capture)
        for needle in ('constBODY_ALLOWANCE:usize=512*1024', 'constACQUIRE_CALLS:usize=32', 'constACQUIRE_EXPANSIONS:usize=8',
                       'constACQUIRE_TIME:Duration=Duration::from_secs(10)', 'constCAPTURE_RESPONSE_BYTES:usize=128*1024',
                       '"byte_scope":"decoded_response_bodies_only"', '"actual_wire_bytes":"not_measured"'):
            self.assertIn(needle, source)
        self.assertIn('ifbatch.retire.is_some(){run.bytes.set(bytes.checked_sub(remaining.body).unwrap());}', capture)
        self.assertLess(capture.index('decode_capture(&capture)'), capture.index('remaining.after(body_bytes,measured)'))
        self.assertEqual(capture.count('run.calls.set('), 1)

    def test_kernel_owner_retires_only_slots_0_through_5_and_7(self):
        source = self.compact()
        for needle in ('run.ids=vec![None;SLOTS]', 'run.attempted=vec![false;SLOTS]', 'BoundOuterCleanupOwner::bind(&run)',
                       '!run.image_attempted&&run.derived_id.is_none()', 'cleanup_calls==TERMINAL_CALLS', 'ordinary_bytes<=MAX_BYTES-CLEANUP_BYTES',
                       'BorrowedOwnerPhase::WorkRetirement',
                       'run.finish_borrowed_work()', 'run.borrowed_final_cutoff()', 'retirement_uncertain{CleanupDisposition::OuterTeardownRequired',
                       '"initial_context_acquisition":{"max_requests":16,"max_body_bytes":2097152,"max_elapsed_seconds":15',
                       '"accounting":"separate_existing_bound"', '"capability_admission":[],"catalogue_admission":false'):
            self.assertIn(needle, source)
        plan = source.split('constBATCHES:', 1)[1].split('];', 1)[0]
        self.assertEqual(re.findall(r'KernelBatch\{slots:(\S+?),reserved_calls:(\d+),retire:(Some\(\d+\.\.\d+\)|None),?\}', plan),
                         [('0..7', '16', 'Some(0..6)'), ('7..13', '10', 'Some(7..8)'), ('13..SLOTS', '6', 'None')])
        live = source.split('fnlive_kernel_settings_match_engine()', 1)[1].split('fnstart_kernel_fixture(', 1)[0]
        self.assertEqual(live.count('cleanup_kernel(&run,'), 1)
        self.assert_source_order(
            live, 'letmutwork=LiveKernelWork{', 'run:&mutrun,', 'image:&image,',
            'retirement_uncertain:&mutretirement_uncertain,', 'letbridge=run_kernel_schedule(&mutwork,outer_ns);',
            'letevidence=work.finish(bridge);', 'cleanup_kernel(&run,0..SLOTS)',
            'terminal_cleanup(&mutrun,&owner,disposition)', 'require_verified_result(result,disposition)',
            'target.publish_before(&proof,final_cutoff)',
        )
        schedule = source.split('fnrun_kernel_schedule(', 1)[1].split('structLiveKernelWork', 1)[0]
        for operation in ('work.acquire(', 'work.retire(', 'work.retired(', 'work.continuity('):
            self.assertEqual(schedule.count(operation), 1)
        self.assert_source_order(
            schedule, 'forbatchinBATCHES{', 'work.begin_effects();', 'forindexinbatch.slots.clone(){',
            'namespaces.open_fixture(index,||{work.create(index);work.start(index);',
            'work.inspect(index,WaitOp::RunningInspect)', 'work.effect(index)', 'namespaces.reserve(index,',
            'work.inspect(index,WaitOp::StableInspect)==state', '==&state.bridge',
            'work.record_fixture(index,state,observed);', 'work.acquire(&batch);',
            'ifletSome(retire)=batch.retire{', 'work.retire(retire.clone())',
            'commit_kernel_retirement(work.attempted(),&mutnamespaces,retire,retirement.disposition,retirement.calls,retirement.bytes',
            'work.retired(retirement);', 'CONTINUITY_SLOTS.contains(&slot)||slot==SLOTS-1',
            'forindexinCONTINUITY_SLOTS{work.continuity(index);}',
        )
        operations = source.split("implKernelWorkOperationsforLiveKernelWork<'_>{", 1)[1].split("implLiveKernelWork<'_>", 1)[0]
        for adapter in ('fncreate(&mutself,index:usize){create_kernel_fixture(self.run,index);}',
                        'fnstart(&mutself,index:usize){start_kernel_fixture(self.run,index);}',
                        'fninspect(&mutself,index:usize,operation:WaitOp)->FixtureSample{configured(self.run,index,self.image,operation)}',
                        'fneffect(&mutself,index:usize)->Value{effect(self.run,index)}',
                        'fnattempted(&mutself)->&mut[bool]{&mutself.run.attempted}'):
            self.assertIn(adapter, operations)
        record = operations.split('fnrecord_fixture(', 1)[1].split('fnacquire(', 1)[0]
        self.assert_source_order(record, 'self.slots.push(kernel_slot_receipt(self.run,index,&state,observed,',
                                 'self.states.push(state);')
        acquire = operations.split('fnacquire(', 1)[1].split('fnretire(', 1)[0]
        self.assert_source_order(acquire, 'acquisition(self.run,batch,&self.states[batch.slots.clone()]',
                                 'self.captures.push(capture);', 'self.acquired.extend(generations);')
        retire = operations.split('fnretire(', 1)[1].split('fnattempted(', 1)[0]
        self.assertEqual(retire.count('cleanup_kernel('), 1)
        self.assert_source_order(retire, '*self.retirement_uncertain=true;', 'BorrowedOwnerPhase::WorkRetirement',
                                 'cleanup_kernel(self.run,slots)', 'KernelRetirement{disposition,calls:',
                                 'self.run.calls.get().checked_sub(before.0)', 'self.run.bytes.get().checked_sub(before.1)')
        retired = operations.split('fnretired(', 1)[1].split('fncontinuity(', 1)[0]
        self.assertIn('*self.retirement_uncertain=false;', retired)
        finish = source.split("implLiveKernelWork<'_>{", 1)[1].split('fnlive_kernel_settings_match_engine()', 1)[0]
        self.assert_source_order(finish, 'self.outer_backend.final_snapshot_room(', 'self.run.finish_borrowed_work();')
        self.assertIn('self.live[..6].iter().all(|live|!live)&&self.live[6]', source)
        self.assertIn('!self.live[7]&&self.live[8..13].iter().all(|live|*live)', source)
        commit = source.split('fncommit_kernel_retirement(', 1)[1].split('fnkernel_terminal_disposition(', 1)[0]
        self.assertLess(commit.index('disposition==CleanupDisposition::VerifiedAbsent'), commit.index('namespaces.release('))
        self.assertLess(commit.index('calls==slots.len()*REMOVE_AND_VERIFY_CALLS'), commit.index('namespaces.release('))
        self.assertLess(commit.index('namespaces.release('), commit.index('attempted[slots].fill(false)'))
        self.assertNotIn('run.ids', commit)
        for forbidden in ('run.cleanup()', 'implDrop', 'run.calls.set(0)', 'run.bytes.set(0)', 'run.deadline='):
            self.assertNotIn(forbidden, source)
        markers = re.findall(r'eprintln!\(\s*"([^"]*)"\s*\)', self.raw())
        self.assertEqual(set(markers), {'DOCKERLENS_NATIVE_CHECK: kernel_settings_' + item
                                      for item in ('context', 'effects', 'capture', 'retire', 'cleanup', 'proof')})
        self.assertEqual(self.raw().count('eprintln!('), len(markers))
        reader = (ROOT / 'scripts/native_kernel_settings_proof.py').read_text()
        self.assertIn('lambda proof, context: validate_kernel_settings_proof(proof, context, outer_backend=outer_backend)', reader)
        self.assertNotIn('subprocess', reader)
        selected = (ROOT / 'src/reviewed_catalog.rs').read_text()
        for family in ('REVIEWED', 'UPSTREAM'):
            capabilities = selected.split(f'const {family}_CAPABILITIES:', 1)[1].split('];', 1)[0]
            for capability in ('SecurityOptions', 'Sysctls', 'SysctlIpv4Forward'):
                self.assertNotIn('Capability::' + capability + ',', capabilities)

    def test_six_continuity_reads_bind_original_generation_before_terminal_cleanup(self):
        source = self.compact()
        self.assertIn('constCONTINUITY_SLOTS:[usize;6]=[6,8,9,10,11,12];', source)
        self.assertIn('value["State"]["StartedAt"].as_str().filter(|text|timestamp_ns(text).is_some_and(|ns|ns>0))', source)
        self.assertIn('owned(run,value,index,Some(id))&&running(value)', source)
        self.assertIn('letacquired=fixture_sample(run,index,&acquired_body(exchange));', source)
        self.assertIn('acquired==*state', source)
        self.assertIn('generations.push(acquired.generation)', source)
        operations = source.split("implKernelWorkOperationsforLiveKernelWork<'_>{", 1)[1].split("implLiveKernelWork<'_>", 1)[0]
        continuity = operations.split('fncontinuity(', 1)[1]
        self.assertEqual(continuity.count('verify_kernel_continuity('), 1)
        self.assert_source_order(
            continuity, 'verify_kernel_continuity(self.run,index,&self.states[index],&self.acquired[index]',
            'self.continuity_rows.push(row);', 'self.continuity_bytes+=bytes;',
        )
        self.assertIn('"rows":self.continuity_rows,"bytes":self.continuity_bytes', source)
        verify = source.split('fnverify_kernel_continuity(', 1)[1].split('fnkernel_ordinary_calls(', 1)[0]
        before_request = ('kernel_continuity_room(outer_backend,before.0,before.1)',
                          'letid=run.ids[index].as_deref().filter(|id|identifier(id))',
                          'format!("/v{}/containers/{id}/json",run.api)',
                          'run.request_allowed_with_body("GET",&path,None)')
        request = 'run.api_capture("GET",&path,None,false).require_success()'
        self.assertEqual(verify.count('run.api_capture('), 1)
        self.assert_source_order(
            verify, *before_request, request, 'checked_kernel_continuity_row(run,index,&output,acquired,state',
            'run.bytes.get().checked_sub(before.1).filter(|bytes|(1..=ORDINARY_CAPTURE_ENVELOPE).contains(bytes))',
            'run.calls.get().checked_sub(before.0)==Some(1)', '(row,bytes)',
        )
        self.assertNotIn('WaitScope', verify)
        checked = source.split('fnkernel_continuity_body(', 1)[1].split('fnverify_kernel_continuity(', 1)[0]
        self.assertIn(r'output.strip_suffix(b"\n200")', checked)
        self.assertIn('UniqueDiagnosticJson', checked)
        self.assertIn('observed==*state&&observed.generation==*original', checked)
        self.assertLess(checked.index('observed==*state'), checked.index('clock()'))

    def test_cleanup_projection_reserves_full_body_and_preserves_actual_output_charge(self):
        source = self.compact()
        inspect = source.split('fnkernel_cleanup_inspect(', 1)[1].split('fnkernel_cleanup_with(', 1)[0]
        self.assertIn('run.request_allowed("GET",&path)', inspect)
        self.assertIn('format!("/v{}/containers/{key}/json",run.api)', inspect)
        self.assertIn('run.command_capture_room(run.calls.get(),reserved,true)', inspect)
        self.assertIn('/scripts/native_kernel_cleanup.py', inspect)
        self.assertLess(inspect.index('kernel_cleanup_room(run.calls.get(),run.bytes.get())'), inspect.index('run.capture_timed('))
        self.assertLess(inspect.index('run.bytes.set(reserved)'), inspect.index('run.capture_timed('))
        self.assertLess(inspect.index('run.capture_timed('), inspect.index('kernel_cleanup_charge(run.bytes.get(),body_bytes)'))
        self.assertIn('constCLEANUP_INSPECT_BODY_BYTES:usize=65536;', source)
        self.assertIn('constCLEANUP_PROJECTION_ENVELOPE:usize=8192+2048;', source)
        charge = source.split('fnkernel_cleanup_charge(', 1)[1].split('fnkernel_cleanup_inspect(', 1)[0]
        self.assertIn('CLEANUP_INSPECT_BODY_BYTES.checked_sub(actual_body)?', charge)
        self.assertIn('counted_with_reservation.checked_sub(unused)', charge)
        self.assertIn('cleanup_bytes<=TERMINAL_SLOTS*CLEANUP_SLOT_BYTES', source)
        self.assertNotIn('docker(', inspect)

    def test_cleanup_both_exact_owned_reads_precede_delete_and_two_existing_absence_rounds(self):
        source = self.compact()
        remove = source.split('fnremove_kernel_container(', 1)[1].split('fncleanup_kernel(', 1)[0]
        name_read = remove.index('kernel_cleanup_inspect(run,&run.names[index])')
        name_owned = remove.index('owned(run,&value,index,Some(id))')
        id_read = remove.index('kernel_cleanup_inspect(run,id)')
        id_owned = remove.index('owned(run,&immediate,index,Some(id))')
        deletion = remove.index('run.api("DELETE"')
        self.assertLess(name_read, name_owned)
        self.assertLess(name_owned, id_read)
        self.assertLess(id_read, id_owned)
        self.assertLess(id_owned, deletion)
        self.assertIn('run.inspect(id,true).0==404', remove)
        self.assertIn('run.inspect(&run.names[index],true).0==404', remove)
        self.assertNotIn('run.ids[index]=', remove)
        cleanup = source.split('fncleanup_kernel(', 1)[1].split('fncommit_kernel_retirement(', 1)[0]
        self.assertIn('kernel_cleanup_with(&run.attempted,&run.ids,&required("NATIVE_OUTER_CONTAINER_ID"),||', cleanup)
        self.assertEqual(cleanup.count('forindexinrange.clone()'), 2)
        self.assertIn('for_in0..2', cleanup)
        self.assertIn('run.inspect(id,true).0==404', cleanup)
        self.assertIn('run.inspect(&run.names[index],true).0==404', cleanup)

    def test_unknown_created_id_has_no_inner_io_and_first_panic_outer_handoff_stay_authoritative(self):
        source = self.compact()
        guard = source.split('fnkernel_cleanup_with(', 1)[1].split('fnremove_kernel_container(', 1)[0]
        self.assertIn('attempted.len()!=SLOTS||ids.len()!=SLOTS', guard)
        self.assertIn('BTreeSet::from([outer_id])', guard)
        self.assertIn('!identifier(outer_id)', guard)
        self.assertIn('ifletSome(id)=id.as_deref(){!identifier(id)||!registered.insert(id)}else{*attempted}', guard)
        self.assertLess(guard.index('returnCleanupDisposition::OuterTeardownRequired;'), guard.index('inner()'))
        for forbidden in ('inspect(', 'run.api(', 'kernel_cleanup_inspect('):
            self.assertNotIn(forbidden, guard)
        self.assertIn('fnkernel_cleanup_guard_and_body_accounting_controls_are_nonpositive_on_unknowns()', source)
        disposition = source.split('fnkernel_terminal_disposition(', 1)[1].split('fnkernel_continuity_room(', 1)[0]
        self.assertIn('ifretirement_uncertain{CleanupDisposition::OuterTeardownRequired}else{', disposition)
        self.assertIn('std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup))', disposition)
        terminal = source.index('terminal_cleanup(&mutrun,&owner,disposition)')
        self.assertLess(source.index('kernel_terminal_disposition(retirement_uncertain,'), terminal)
        self.assertLess(source.index('cleanup_kernel(&run,0..SLOTS)'), terminal)
        self.assertLess(terminal, source.index('require_verified_result(result,disposition)'))
        lifecycle = (ROOT / 'src/native_lifecycle_tests.rs').read_text()
        self.assertIn('Err(error) => std::panic::resume_unwind(error)', lifecycle)
        self.assertIn('owner.require_teardown()', lifecycle)
        self.assertIn('run.cleaned = true;', lifecycle)



if __name__ == '__main__':
    unittest.main()
