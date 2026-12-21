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
                       'actual_requests:capture.exchanges().len()', 'actual_expansions:capture.bounds().expansions'):
            self.assertIn(needle, capture)
        for needle in ('constBODY_ALLOWANCE:usize=512*1024', 'constACQUIRE_CALLS:usize=32', 'constACQUIRE_EXPANSIONS:usize=8',
                       'constACQUIRE_TIME:Duration=Duration::from_secs(10)', 'constCAPTURE_RESPONSE_BYTES:usize=128*1024',
                       '"byte_scope":"decoded_response_bodies_only"', '"actual_wire_bytes":"not_measured"'):
            self.assertIn(needle, source)
        self.assertIn('ifbatch.retire.is_some(){run.bytes.set(bytes.checked_sub(remaining.body).unwrap());}', capture)
        self.assertLess(capture.index('decode_capture(&capture)'), capture.index('remaining.after(body_bytes,measured)'))
        self.assertEqual(capture.count('run.calls.set('), 1)
        wire = source.split('implKernelAcquisition{', 1)[1].split('fnacquisition(', 1)[0]
        fields = ('selected_ids', 'api', 'daemon_mode_evidence', 'reserved_calls', 'reserved_body_bytes',
                  'actual_requests', 'actual_body_bytes', 'started_ns', 'elapsed_ns', 'elapsed_limit_ns',
                  'max_response_bytes', 'actual_expansions', 'joined_ids_sha256', 'bridge_id')
        self.assertIn('json!([' + ','.join('self.' + field for field in fields) + '])', wire)
        self.assertIn('.map(KernelAcquisition::wire)', source)

    def test_kernel_owner_retires_only_slots_0_through_5_7_and_8(self):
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
        self.assert_kernel_schedule(source)
        operations = source.split("implKernelWorkOperationsforLiveKernelWork<'_>{", 1)[1].split("implLiveKernelWork<'_>", 1)[0]
        for adapter in ('fncreate(&mutself,index:usize){create_kernel_fixture(self.run,index);}',
                        'fnstart(&mutself,index:usize){start_kernel_fixture(self.run,index);}',
                        'fninspect(&mutself,index:usize,operation:WaitOp)->FixtureSample{configured(self.run,index,self.image,operation)}',
                        'fneffect(&mutself,index:usize)->Value{effect(self.run,index)}',
                        'fnattempted(&mutself)->&mut[bool]{&mutself.run.attempted}'):
            self.assertIn(adapter, operations)
        create = source.split('fncreate_kernel_fixture(', 1)[1]
        self.assertIn('letabsence={let_wait=WaitScope::enter(&run.lane,index,WaitOp::Absence);'
                      'run.inspect(&run.names[index],false)};assert!(absence.0==404,', create)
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
        self.assert_source_order(retired, 'Some(BorrowedOwnerPhase::Work)', '*self.retirement_uncertain=false;',
                                 'self.retirement_bytes+=retirement.bytes;', 'self.retirements.push(retirement.wire());')
        self.assertIn('json!([self.calls,self.bytes,self.started_ns,self.finished_ns])', source)
        finish = source.split("implLiveKernelWork<'_>{", 1)[1].split('fnlive_kernel_settings_match_engine()', 1)[0]
        self.assert_source_order(
            finish, 'BODY_ALLOWANCE+self.retirement_bytes+self.continuity_bytes.iter().sum::<usize>()'
            '+self.outer_backend.snapshot_extra_bytes()',
            'self.outer_backend.final_snapshot_room(', 'self.run.finish_borrowed_work();',
        )
        self.assertEqual(finish.count('self.continuity_bytes.iter().sum::<usize>()'), 1)
        for forbidden in ('run.cleanup()', 'implDrop', 'run.calls.set(0)', 'run.bytes.set(0)', 'run.deadline='):
            self.assertNotIn(forbidden, source)
        markers = re.findall(r'eprintln!\(\s*"([^"]*)"\s*\)', self.raw())
        self.assertEqual(set(markers), {'DOCKERLENS_NATIVE_CHECK: kernel_settings_' + item
                                      for item in ('context', 'effects', 'capture', 'retire', 'slot8_continuity',
                                                   'cleanup', 'proof')})
        self.assertEqual(self.raw().count('eprintln!('), len(markers))
        reader = (ROOT / 'scripts/native_kernel_settings_proof.py').read_text()
        self.assertIn('lambda proof, context: validate_kernel_settings_proof(proof, context, outer_backend=outer_backend)', reader)
        self.assertNotIn('subprocess', reader)
        selected = (ROOT / 'src/reviewed_catalog.rs').read_text()
        for family in ('REVIEWED', 'UPSTREAM'):
            capabilities = selected.split(f'const {family}_CAPABILITIES:', 1)[1].split('];', 1)[0]
            for capability in ('SecurityOptions', 'Sysctls', 'SysctlIpv4Forward'):
                self.assertNotIn('Capability::' + capability + ',', capabilities)

    def assert_kernel_schedule(self, source):
        self.assertIn('constEARLY_CONTINUITY_SLOT:usize=8;', source)
        self.assertIn('constLATE_CONTINUITY_SLOTS:[usize;5]=[6,9,10,11,12];', source)
        namespace_gate = source.split('fnopen_fixture(', 1)[1].split('structAcquisitionBudget', 1)[0]
        self.assert_source_order(
            namespace_gate, 'assert!(self.observed.iter().position(Option::is_none)==Some(slot)',
            'slot<7||(self.live[..6].iter().all(|live|!live)&&self.live[6])',
            'slot<13||(self.live[7..9].iter().all(|live|!live)&&self.live[9..13].iter().all(|live|*live))',
            'open();',
        )
        schedule = source.split('fnrun_kernel_schedule(', 1)[1].split('structLiveKernelWork', 1)[0]
        self.assert_source_order(
            schedule, 'letmutslot8_continuity_verified=false;', 'forbatchinBATCHES{', 'work.begin_effects();',
            'forindexinbatch.slots.clone(){namespaces.open_fixture(index,||{ifindex==SLOTS-1{',
            'assert!(slot8_continuity_verified,',
            'assert!(work.attempted().iter().copied().eq((0..SLOTS).map(|slot|LATE_CONTINUITY_SLOTS.contains(&slot))),'
            '"exactattemptedkernelfixturerosterbeforeslot13");work.open_slot13();}work.create(index);work.start(index);});',
            'work.inspect(index,WaitOp::RunningInspect)', 'work.effect(index)', 'namespaces.reserve(index,',
            'work.inspect(index,WaitOp::StableInspect)==state', '==&state.bridge',
            'work.record_fixture(index,state,observed);}work.acquire(&batch);',
            'ifletSome(retire)=batch.retire{verify_kernel_retirement(work,&mutnamespaces,retire);',
            'ifbatch.slots.contains(&EARLY_CONTINUITY_SLOT){work.continuity(EARLY_CONTINUITY_SLOT);'
            'slot8_continuity_verified=true;'
            'verify_kernel_retirement(work,&mutnamespaces,EARLY_CONTINUITY_SLOT..EARLY_CONTINUITY_SLOT+1,);}}}',
            'LATE_CONTINUITY_SLOTS.contains(&slot)||slot==SLOTS-1',
            'forindexinLATE_CONTINUITY_SLOTS{work.continuity(index);}',
        )
        for operation, count in (('open_slot13', 1), ('create', 1), ('start', 1), ('acquire', 1),
                                 ('continuity', 2)):
            self.assertEqual(schedule.count(f'work.{operation}('), count)
        self.assertEqual(schedule.count('verify_kernel_retirement('), 2)
        self.assertIn('fnopen_slot13(&mutself){self.slot13_open_ns=Some(self.started.elapsed().as_nanos());}', source)
        retirement = source.split('fnverify_kernel_retirement(', 1)[1].split('fnrun_kernel_schedule(', 1)[0]
        self.assert_source_order(retirement, 'work.retire(slots.clone());',
                                 'commit_kernel_retirement(work.attempted(),namespaces,slots,'
                                 'retirement.disposition,retirement.calls,retirement.bytes,);',
                                 'work.retired(retirement);')
        commit = source.split('fncommit_kernel_retirement(', 1)[1].split('fnkernel_terminal_disposition(', 1)[0]
        self.assert_source_order(commit, 'assert!(disposition==CleanupDisposition::VerifiedAbsent',
                                 'attempted[slots.clone()].iter().all(|created|*created)',
                                 'calls==slots.len()*REMOVE_AND_VERIFY_CALLS',
                                 '(1..=slots.len()*CLEANUP_SLOT_BYTES).contains(&bytes)',
                                 'namespaces.release(slots.clone());', 'attempted[slots].fill(false);')
        self.assertNotIn('run.ids', commit)

    def assert_continuity_binding(self, source):
        self.assertIn('value["State"]["StartedAt"].as_str().filter(|text|timestamp_ns(text).is_some_and(|ns|ns>0))', source)
        self.assertIn('owned(run,value,index,Some(id))&&running(value)', source)
        self.assertIn('letacquired=fixture_sample(run,index,&acquired_body(exchange));', source)
        self.assertIn('acquired==*state', source)
        self.assertIn('generations.push(acquired.generation)', source)
        operations = source.split("implKernelWorkOperationsforLiveKernelWork<'_>{", 1)[1].split("implLiveKernelWork<'_>", 1)[0]
        continuity = operations.split('fncontinuity(', 1)[1]
        self.assertEqual(continuity.count('verify_kernel_continuity('), 1)
        self.assert_source_order(
            continuity, 'verify_kernel_continuity(self.run,index,&self.states[index],&self.acquired[index],'
            'self.outer_backend,self.started,);self.continuity_rows.push(row);'
            'ifindex==EARLY_CONTINUITY_SLOT{self.continuity_bytes[0]=bytes;',
            'eprintln!("DOCKERLENS_NATIVE_CHECK:kernel_settings_slot8_continuity");',
            '}else{self.continuity_bytes[1]+=bytes;}',
        )
        self.assertIn('"rows":self.continuity_rows,"bytes":self.continuity_bytes,'
                      '"slot13_open_ns":self.slot13_open_ns.expect(', source)
        verify = source.split('fnverify_kernel_continuity(', 1)[1].split('fnkernel_ordinary_calls(', 1)[0]
        before_request = ('assert!(run.attempted[index],', 'kernel_continuity_room(outer_backend,before.0,before.1)',
                          'letid=run.ids[index].as_deref().filter(|id|identifier(id))',
                          'format!("/v{}/containers/{id}/json",run.api)',
                          'run.request_allowed_with_body("GET",&path,None)',
                          'letread_started_ns=(index==EARLY_CONTINUITY_SLOT).then(||started.elapsed().as_nanos());')
        request = 'run.api_capture("GET",&path,None,false).require_success()'
        self.assertEqual(verify.count('run.api_capture('), 1)
        self.assert_source_order(
            verify, *before_request, request, 'checked_kernel_continuity_row(run,index,&output,acquired,state,'
            'read_started_ns,||started.elapsed().as_nanos(),);',
            'run.bytes.get().checked_sub(before.1).filter(|bytes|(1..=ORDINARY_CAPTURE_ENVELOPE).contains(bytes))',
            'run.calls.get().checked_sub(before.0)==Some(1)', '(row,bytes)',
        )
        self.assertNotIn('WaitScope', verify)
        checked = source.split('fnkernel_continuity_body(', 1)[1].split('fnverify_kernel_continuity(', 1)[0]
        self.assertIn(r'output.strip_suffix(b"\n200")', checked)
        self.assertIn('UniqueDiagnosticJson', checked)
        self.assert_source_order(
            checked, 'kernel_continuity_body(output)', 'fixture_sample(run,index,&value)',
            'assert!(observed==*state&&observed.generation==*original,',
            'assert_eq!(read_started_ns.is_some(),index==EARLY_CONTINUITY_SLOT);',
            'vec![json!(index),json!(original.pid),json!(original.started_at),'
            'json!(observed.generation.pid),json!(observed.generation.started_at),];',
            'row.extend(read_started_ns.map(|time|json!(time)));', 'row.push(json!(clock()));',
        )

    def test_six_continuity_reads_bind_original_generation_before_terminal_cleanup(self):
        self.assert_continuity_binding(self.compact())

    def test_v4_guards_refuse_custody_and_continuity_mutations(self):
        source = self.compact()
        for guard, good, bad in (
                (self.assert_kernel_schedule, 'work.continuity(EARLY_CONTINUITY_SLOT);', ''),
                (self.assert_kernel_schedule, 'self.live[7..9]', 'self.live[7..8]'),
                (self.assert_kernel_schedule, 'work.open_slot13();}work.create(index);',
                 'work.create(index);work.open_slot13();}'),
                (self.assert_kernel_schedule,
                 'work.attempted().iter().copied().eq((0..SLOTS).map(|slot|LATE_CONTINUITY_SLOTS.contains(&slot)))',
                 'work.attempted()[EARLY_CONTINUITY_SLOT]==false'),
                (self.assert_kernel_schedule, 'work.retired(retirement);', ''),
                (self.assert_kernel_schedule, '[6,9,10,11,12];', '[8,9,10,11,12];'),
                (self.assert_continuity_binding, 'observed==*state&&observed.generation==*original',
                 'observed==*state'),
                (self.assert_continuity_binding, '(index==EARLY_CONTINUITY_SLOT).then(||started.elapsed().as_nanos())',
                 '(index==EARLY_CONTINUITY_SLOT).then(||0)'),
                (self.assert_continuity_binding, 'self.continuity_rows.push(row);',
                 'ifindex!=EARLY_CONTINUITY_SLOT{self.continuity_rows.push(row);}')):
            with self.subTest(anchor=good):
                self.assertIn(good, source)
                with self.assertRaises(AssertionError):
                    guard(source.replace(good, bad, 1))

    def test_wide_synthetic_receipt_respects_strict_final_cutoff(self):
        source = self.raw()
        self.assertIn('finished < final_cutoff', source)
        wide = source.split('fn kernel_v4_wide_fixture(', 1)[1]
        ledger = tuple(int(re.search(rf'"{key}":([\d_]+)_u64', wide)[1])
                       for key in ('work_ns', 'cleanup_ns', 'final_ns', 'elapsed_ns'))
        self.assertEqual(ledger, (112_000_000_000, 45_000_000_000, 21_999_999_999, 178_999_999_999))
        self.assertEqual(sum(ledger[:3]), ledger[3])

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
        self.assert_terminal_custody(source)
        for good, bad in (
                ('cleanup_kernel(&run,0..SLOTS)', 'cleanup_kernel(&run,9..SLOTS)'),
                ('forindexinrange.clone(){ifrun.attempted[index]{',
                 'forindexinrange.clone(){ifLATE_CONTINUITY_SLOTS.contains(&index){'),
                ('ifretirement_uncertain{CleanupDisposition::OuterTeardownRequired}else{',
                 'if!retirement_uncertain{CleanupDisposition::OuterTeardownRequired}else{')):
            with self.subTest(anchor=good):
                self.assertIn(good, source)
                with self.assertRaises(AssertionError):
                    self.assert_terminal_custody(source.replace(good, bad, 1))
        lifecycle = (ROOT / 'src/native_lifecycle_tests.rs').read_text()
        self.assertIn('Err(error) => std::panic::resume_unwind(error)', lifecycle)
        self.assertIn('owner.require_teardown()', lifecycle)
        self.assertIn('run.cleaned = true;', lifecycle)

    def assert_terminal_custody(self, source):
        cleanup = source.split('fncleanup_kernel(', 1)[1].split('fncommit_kernel_retirement(', 1)[0]
        self.assertEqual(cleanup.count('forindexinrange.clone(){ifrun.attempted[index]{'), 2)
        disposition = source.split('fnkernel_terminal_disposition(', 1)[1].split('fnkernel_continuity_room(', 1)[0]
        self.assertIn('ifretirement_uncertain{CleanupDisposition::OuterTeardownRequired}else{', disposition)
        self.assertIn('std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup))', disposition)
        self.assert_source_order(
            source, 'kernel_terminal_disposition(retirement_uncertain,||cleanup_kernel(&run,0..SLOTS))',
            'terminal_cleanup(&mutrun,&owner,disposition)', 'require_verified_result(result,disposition)',
        )



if __name__ == '__main__':
    unittest.main()
