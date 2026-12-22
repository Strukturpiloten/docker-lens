//! Independent Init/ReadonlyRootfs matrix in the existing borrowed-image slot.
//! Each CLI and rendered fixture proves its own PID1 and rootfs effects.

use super::*;

const CONTRACT: &str = "runtime-filesystem-v2";
const FILENAME: &str = "runtime-filesystem-v2.json";
const CASES: [(&str, Option<bool>, Option<bool>); 9] = [
    ("omitted", None, None),
    ("false", Some(false), Some(false)),
    ("true", Some(true), Some(true)),
    ("init-omitted-rootfs-false", None, Some(false)),
    ("init-omitted-rootfs-true", None, Some(true)),
    ("init-false-rootfs-omitted", Some(false), None),
    ("init-false-rootfs-true", Some(false), Some(true)),
    ("init-true-rootfs-omitted", Some(true), None),
    ("init-true-rootfs-false", Some(true), Some(false)),
];
const SLOTS: usize = CASES.len() * 2;
const ORDINARY_RETIRE_SLOTS: usize = 7;
const OBSERVE_CALLS: usize = 12;
const REMOVE_AND_VERIFY_CALLS: usize = 9;
const ORDINARY_RETIRE_CALLS: usize = ORDINARY_RETIRE_SLOTS * REMOVE_AND_VERIFY_CALLS;
const RETIRE_CALLS: usize = (SLOTS - 1) * REMOVE_AND_VERIFY_CALLS;
const RESERVED_RETIRE_CALLS: usize = RETIRE_CALLS - ORDINARY_RETIRE_CALLS;
const TERMINAL_CALLS: usize = REMOVE_AND_VERIFY_CALLS;
const CLEANUP_ENVELOPE: usize = 8192 + 2048;
const PROCESS: &str = "while :; do sleep 1; done";
// Exact NUL-delimited authored argv locates the worker, never the init binary's
// name. The exec observer has different argv. Polling is finite readiness work
// inside one API-pinned exec, not a retried mutation or a reset time budget.
const PROC: &str = r#"expected=$(printf 'sh\n-c\n%s\n%s' "$1" "$2"); for n in 1 2 3 4 5 6 7 8 9 10; do found=; for d in /proc/[0-9]*; do args=$(tr '\000' '\n' < "$d/cmdline" 2>/dev/null) || continue; [ "$args" = "$expected" ] || continue; [ -z "$found" ] || exit 31; found=$d; done; if [ -n "$found" ]; then pid=; ppid=; state=; while read -r key value rest; do case "$key" in Pid:) pid=$value;; PPid:) ppid=$value;; State:) state=$value;; esac; done < "$found/status"; one=; while read -r key value rest; do [ "$key" != 'Pid:' ] || one=$value; done < /proc/1/status; printf '%s %s %s %s\n' "$pid" "$ppid" "$state" "$one"; exit 0; fi; sleep 0.2; done; exit 32"#;
// The failing write's own status and stderr are measured inside the container.
// Permission errors, command/transport failures and arbitrary nonzero exits
// cannot impersonate EROFS. Native stderr remains inside the private transport.
const WRITE: &str = r#"export LC_ALL=C; p=/dockerlens-rootfs-canary; [ ! -e "$p" ] || exit 33; err=$( { printf '%s' 'dockerlens-rootfs-canary-v1' > "$p"; } 2>&1); code=$?; if [ "$code" -eq 0 ]; then [ "$(cat "$p")" = 'dockerlens-rootfs-canary-v1' ] || exit 34; printf '0 written exact_canary\n'; else [ ! -e "$p" ] || exit 35; case "$err" in *'Read-only file system'*) printf '%s erofs absent\n' "$code";; *) exit 36;; esac; fi"#;

fn inspect_configured(run: &HealthRun, index: usize, image: &Value) -> Value {
    let id = run.ids[index]
        .as_deref()
        .unwrap_or_else(|| panic!("bound runtime ID"));
    let (status, value) = run.inspect(id, false);
    assert_eq!(status, 200);
    configured(run, index, image, &value, true);
    value
}

fn configured(run: &HealthRun, index: usize, image: &Value, value: &Value, running: bool) {
    let id = run.ids[index].as_deref().expect("bound runtime ID");
    assert!(
        owned(run, value, index, Some(id)),
        "exact runtime ownership"
    );
    assert_eq!(value["Image"], image["id"]);
    assert_eq!(
        value["Config"]["Cmd"],
        json!(["sh", "-c", PROCESS, run.names[index]])
    );
    assert!(
        value["Config"]["Entrypoint"].is_null() || value["Config"]["Entrypoint"] == json!([]),
        "borrowed entrypoint"
    );
    assert_eq!(value["Path"], "sh");
    assert_eq!(value["Args"], json!(["-c", PROCESS, run.names[index]]));
    assert!(
        value["Mounts"].as_array().is_some_and(Vec::is_empty),
        "no rootfs probe mount"
    );
    let (_, init, readonly) = CASES[index / 2];
    if let Some(init) = init {
        assert_eq!(value["HostConfig"]["Init"], init);
    } else {
        assert!(
            value["HostConfig"]["Init"].is_null() || value["HostConfig"]["Init"] == false,
            "omitted init is not positive"
        );
    }
    assert_eq!(
        value["HostConfig"]["ReadonlyRootfs"],
        readonly == Some(true)
    );
    assert_eq!(
        value["State"]["Status"],
        if running { "running" } else { "created" }
    );
    assert_eq!(value["State"]["Running"], running);
    assert_eq!(value["State"]["Restarting"], false);
    assert_eq!(value["State"]["Paused"], false);
    assert_eq!(value["State"]["OOMKilled"], false);
    assert_eq!(value["RestartCount"], 0);
}

fn append_cli_flags(args: &mut Vec<String>, init: Option<bool>, readonly: Option<bool>) {
    if let Some(flag) = init {
        args.push(format!("--init={flag}"));
    }
    if let Some(flag) = readonly {
        args.push(format!("--read-only={flag}"));
    }
}

fn literal_host_config(init: Option<bool>, readonly: Option<bool>) -> Value {
    let mut host = json!({});
    if let Some(flag) = init {
        host["Init"] = json!(flag);
    }
    if let Some(flag) = readonly {
        host["ReadonlyRootfs"] = json!(flag);
    }
    host
}

fn create(run: &mut HealthRun, index: usize) -> Value {
    assert_eq!(run.inspect(&run.names[index], false).0, 404);
    let (_, init, readonly) = CASES[index / 2];
    if index.is_multiple_of(2) {
        // Independent CLI spelling: omission is no flags, false is explicit,
        // true is explicit. No renderer output is used to author this oracle.
        let mut args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
        ];
        append_cli_flags(&mut args, init, readonly);
        args.extend([
            run.base.clone(),
            "sh".into(),
            "-c".into(),
            PROCESS.into(),
            run.names[index].clone(),
        ]);
        run.attempted[index] = true;
        let bytes = docker(run, &args);
        let id = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("canonical runtime create output"));
        return bind(run, index, id);
    }
    let container = ContainerIntent {
        reference: ResourceRef::new(1),
        identity: TargetIdentity::new(run.names[index].as_bytes().to_vec())
            .unwrap_or_else(|_| panic!("typed name")),
        image: ImageReference::new(run.base.as_bytes().to_vec())
            .unwrap_or_else(|_| panic!("typed image")),
        environment: vec![],
        ports: vec![],
        mounts: vec![],
        networks: vec![],
        entrypoint: ImageCommand::Inherit,
        command: ImageCommand::Exec(
            ["sh", "-c", PROCESS, run.names[index].as_str()]
                .map(|text| {
                    Argument::new(text.as_bytes().to_vec())
                        .unwrap_or_else(|_| panic!("typed process"))
                })
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings: ContainerSettings {
            labels: vec![
                ContainerLabel::new(OWNER.as_bytes().to_vec(), run.run.as_bytes().to_vec())
                    .unwrap_or_else(|_| panic!("typed owner")),
            ],
            init,
            read_only_rootfs: readonly,
            ..ContainerSettings::default()
        },
    };
    let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
        .unwrap_or_else(|_| panic!("typed runtime intent"));
    let facts = run
        .facts
        .as_ref()
        .unwrap_or_else(|| panic!("actual runtime context"));
    let caps =
        ValidatedCapabilities::new(facts).unwrap_or_else(|_| panic!("test scoped capabilities"));
    let graph = DockerPlanner
        .plan(&intent, &caps)
        .unwrap_or_else(|_| panic!("runtime plan"));
    let artifact = DockerApiRenderer
        .render(&graph)
        .unwrap_or_else(|_| panic!("runtime rendering"));
    let request: Value = serde_json::from_slice(artifact.bytes())
        .unwrap_or_else(|_| panic!("one inert runtime request"));
    let path = format!("/v{}/containers/create?name={}", run.api, run.names[index]);
    // Independent literal expectation, not renderer roundtrip agreement.
    let expected = json!({"method":"POST", "path":path, "body":{"Image":run.base,
        "Cmd":["sh","-c",PROCESS,run.names[index]],"Labels":{(OWNER):run.run},
        "HostConfig":literal_host_config(init, readonly)}});
    assert_eq!(request, expected);
    run.attempted[index] = true;
    let (status, value) = run.api("POST", &path, Some(&request["body"]), false);
    assert_eq!(status, 201);
    bind(
        run,
        index,
        value["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("canonical rendered ID")),
    )
}

fn process_effect(bytes: &[u8], init: bool) -> (u32, u32, &'static str) {
    let text = std::str::from_utf8(bytes).unwrap_or_else(|_| panic!("closed proc output"));
    let fields: Vec<_> = text
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("closed proc terminator"))
        .split(' ')
        .collect();
    assert_eq!(fields.len(), 4);
    let numeric = |text: &str| {
        let number = text
            .parse::<u32>()
            .unwrap_or_else(|_| panic!("native proc number"));
        assert_eq!(text, number.to_string());
        number
    };
    let pid = numeric(fields[0]);
    let ppid = numeric(fields[1]);
    assert_eq!(numeric(fields[3]), 1);
    assert!(
        pid <= 4_194_304 && ppid <= 4_194_304,
        "bounded native proc IDs"
    );
    assert!(
        if init {
            pid > 1 && ppid == 1
        } else {
            pid == 1 && ppid == 0
        },
        "actual PID1 indirection"
    );
    let state = match fields[2] {
        "R" => "R",
        "S" => "S",
        _ => panic!("live worker state"),
    };
    (pid, ppid, state)
}

fn write_effect(bytes: &[u8], readonly: bool) -> (u8, &'static str, &'static str) {
    let text = std::str::from_utf8(bytes).unwrap_or_else(|_| panic!("closed write output"));
    let fields: Vec<_> = text
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("closed write terminator"))
        .split(' ')
        .collect();
    assert_eq!(fields.len(), 3);
    let code = fields[0]
        .parse::<u8>()
        .unwrap_or_else(|_| panic!("native write exit"));
    assert_eq!(fields[0], code.to_string());
    if readonly {
        assert!(code > 0, "actual rejected rootfs write");
        assert_eq!(fields[1], "erofs");
        assert_eq!(fields[2], "absent");
        (code, "erofs", "absent")
    } else {
        assert_eq!(code, 0);
        assert_eq!(fields[1], "written");
        assert_eq!(fields[2], "exact_canary");
        (code, "written", "exact_canary")
    }
}

fn observe(
    run: &mut HealthRun,
    index: usize,
    image: &Value,
    work_started: Instant,
) -> (Value, [u128; 2]) {
    let observation_started = work_started.elapsed().as_nanos();
    let (_, init, readonly) = CASES[index / 2];
    // The exact name/ID binding GET already carries the created-state inspect.
    let created = create(run, index);
    configured(run, index, image, &created, false);
    let id = run.ids[index].as_deref().unwrap().to_owned();
    assert_eq!(
        run.api(
            "POST",
            &format!("/v{}/containers/{id}/start", run.api),
            None,
            false
        )
        .0,
        204
    );
    let before = inspect_configured(run, index, image);
    let output = docker(
        run,
        &[
            "exec".into(),
            id.clone(),
            "sh".into(),
            "-c".into(),
            PROC.into(),
            "dl-proc".into(),
            PROCESS.into(),
            run.names[index].clone(),
        ],
    );
    let (pid, ppid, state) = process_effect(&output, init == Some(true));
    let process_at = native_time(run).0;
    let output = docker(
        run,
        &[
            "exec".into(),
            id.clone(),
            "sh".into(),
            "-c".into(),
            WRITE.into(),
        ],
    );
    let (code, effect, readback) = write_effect(&output, readonly == Some(true));
    let write_at = native_time(run).0;
    let after = inspect_configured(run, index, image);
    assert_eq!(after["State"]["StartedAt"], before["State"]["StartedAt"]);
    // Recheck the actual worker after the write, not only inspect booleans.
    let output = docker(
        run,
        &[
            "exec".into(),
            id.clone(),
            "sh".into(),
            "-c".into(),
            PROC.into(),
            "dl-proc".into(),
            PROCESS.into(),
            run.names[index].clone(),
        ],
    );
    let (after_pid, after_ppid, _) = process_effect(&output, init == Some(true));
    assert_eq!((after_pid, after_ppid), (pid, ppid));
    let observed_at = native_time(run).0;
    let observation_finished = work_started.elapsed().as_nanos();
    let started = before["State"]["StartedAt"]
        .as_str()
        .unwrap_or_else(|| panic!("native start time"));
    let times = [started, &process_at, &write_at, &observed_at]
        .map(|text| timestamp_ns(text).unwrap_or_else(|| panic!("native time")));
    assert!(
        times[0] < times[1]
            && times.windows(2).all(|pair| pair[0] <= pair[1])
            && times[3] - times[0] <= 112 * u128::from(SECOND),
        "ordered bounded effects"
    );
    let record = json!({"role":if index.is_multiple_of(2) {"oracle"} else {"rendered"},"id":id,"name":run.names[index],
        "image_id":image["id"],"wire":if index.is_multiple_of(2) {"independent_cli"} else {"literal_rendered"},
        "init_configured":before["HostConfig"]["Init"],"readonly_configured":before["HostConfig"]["ReadonlyRootfs"],
        "worker_pid":pid,"worker_ppid":ppid,"worker_state":state,"pid1_pid":1,
        "probe_path_mount":false,"write_exit":code,"write_effect":effect,"readback":readback,"started_at":started,
        "process_observed_at":process_at,"write_observed_at":write_at,"running_after_at":observed_at,
        "running_after":true,"restart_count":0,"cleanup":"absent"});
    (record, [observation_started, observation_finished])
}

#[test]
#[ignore = "requires reviewed bound outer cleanup owner and exact native harness"]
fn live_runtime_filesystem_matches_engine() {
    crate::native_profile::require_current();
    let target = ProofTarget::new_for("NATIVE_RUNTIME_FILESYSTEM_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_RUNTIME_FILESYSTEM_CANDIDATE_SHA",
        "NATIVE_RUNTIME_FILESYSTEM_DEADLINE_EPOCH",
    );
    let started = Instant::now();
    run.names = CASES
        .into_iter()
        .flat_map(|(case, _, _)| {
            ["oracle", "rendered"].map(|role| format!("dl-runtime-{}-{case}-{role}", run.run))
        })
        .collect();
    run.ids = vec![None; SLOTS];
    run.attempted = vec![false; SLOTS];
    let backend = source_outer_backend();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    // Authenticate outer ID/owner/storage before marking attempted mutations.
    let owner = BoundOuterCleanupOwner::bind(&run);
    let mut retirement_uncertain = false;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: runtime_filesystem_context");
        let outer = owner.snapshot.clone();
        let daemon_uid = run.context();
        let image = image_snapshot(&run);
        assert!(
            image["config"]["Volumes"].is_null() || image["config"]["Volumes"] == json!({}),
            "borrowed fixture has no automatic mounts"
        );
        let facts = run.facts.as_mut().unwrap();
        let scope = facts.capabilities[0].scope.clone();
        facts.capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::ContainerInit,
            Capability::ReadOnlyRootfs,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: scope.clone(),
        })
        .collect();
        let context_calls = (if run.lane.starts_with("debian11-") {
            9
        } else {
            8
        }) + backend.snapshot_extra_calls();
        assert_eq!(run.calls.get(), context_calls);
        let mut slots = Vec::with_capacity(SLOTS);
        let mut retirement_offsets = Vec::with_capacity(SLOTS - 1);
        let mut retirement_bytes = 0;
        let mut reserved = (0, 0);
        for index in 0..SLOTS {
            assert!(!run.attempted.iter().any(|attempted| *attempted));
            eprintln!("DOCKERLENS_NATIVE_CHECK: runtime_filesystem_effects");
            slots.push(observe(&mut run, index, &image, started));
            if index == SLOTS - 1 {
                break;
            }
            eprintln!("DOCKERLENS_NATIVE_CHECK: runtime_filesystem_retire");
            retirement_uncertain = true;
            let before = (run.calls.get(), run.bytes.get());
            run.borrowed_owner_phase = Some(if index < ORDINARY_RETIRE_SLOTS {
                BorrowedOwnerPhase::WorkRetirement
            } else {
                BorrowedOwnerPhase::WorkReservedRetirement {
                    ordinary: (before.0 - reserved.0, before.1 - reserved.1),
                    terminal_calls: TERMINAL_CALLS,
                }
            });
            assert!(
                cleanup_range(&mut run, index..index + 1).0 == CleanupDisposition::VerifiedAbsent,
                "runtime work retirement requires verified absence"
            );
            let bytes = run.bytes.get() - before.1;
            assert!(
                run.calls.get() - before.0 == REMOVE_AND_VERIFY_CALLS
                    && (1..=REMOVE_AND_VERIFY_CALLS * CLEANUP_ENVELOPE).contains(&bytes),
                "exact bounded work retirement"
            );
            retirement_bytes += bytes;
            if index >= ORDINARY_RETIRE_SLOTS {
                reserved.0 += REMOVE_AND_VERIFY_CALLS;
                reserved.1 += bytes;
            }
            retirement_offsets.push(started.elapsed().as_nanos());
            run.attempted[index] = false;
            run.borrowed_owner_phase =
                Some(BorrowedOwnerPhase::WorkAfterReservedRetirement { reserved });
            retirement_uncertain = false;
        }
        assert_eq!(reserved.0, RESERVED_RETIRE_CALLS);
        assert_eq!(
            run.calls.get(),
            context_calls + SLOTS * OBSERVE_CALLS + RETIRE_CALLS
        );
        assert!(
            backend.final_snapshot_room(
                run.calls.get() - reserved.0,
                run.bytes.get() - reserved.1,
                2
            ),
            "runtime work leaves both final ordinary read envelopes"
        );
        let (slots, observation_offsets): (Vec<_>, Vec<_>) = slots.into_iter().unzip();
        let (pairs, unpaired) = slots.as_chunks::<2>();
        assert!(unpaired.is_empty() && pairs.len() == CASES.len());
        let cases: Vec<_> = CASES.into_iter().zip(pairs).map(
            |((name, init, readonly), containers)| {
                json!({"case":name,"authored_init":init,"authored_readonly":readonly,"containers":containers})
            }
        ).collect();
        run.finish_borrowed_work();
        (
            outer,
            daemon_uid,
            image,
            cases,
            retirement_bytes,
            retirement_offsets,
            observation_offsets,
            reserved,
        )
    }));
    let (before_calls, before_bytes) = (run.calls.get(), run.bytes.get());
    let cleanup_started = Instant::now();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(cleanup_started));
    // An uncertain retirement goes directly to the outer owner. Other failures
    // get the same one-pass terminal ledger over still-attempted slots.
    eprintln!("DOCKERLENS_NATIVE_CHECK: runtime_filesystem_cleanup");
    let disposition = if retirement_uncertain {
        CleanupDisposition::OuterTeardownRequired
    } else {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cleanup(&mut run)))
            .unwrap_or(CleanupDisposition::OuterTeardownRequired)
    };
    terminal_cleanup(&mut run, &owner, disposition);
    let (
        outer,
        daemon_uid,
        image,
        cases,
        retirement_bytes,
        retirement_offsets,
        observation_offsets,
        reserved,
    ) = require_verified_result(result, disposition);
    assert!(
        cleanup_started <= BorrowedOwnerPhase::Work.cutoff(run.deadline, false),
        "completed work and terminal transition fit the reserved deadline"
    );
    let final_started = Instant::now();
    let (all_reserved_calls, all_reserved_bytes) = run.begin_borrowed_final(
        final_started,
        before_calls - reserved.0,
        before_bytes - reserved.1,
    );
    let (cleanup_calls, cleanup_bytes) = (
        all_reserved_calls - reserved.0,
        all_reserved_bytes - reserved.1,
    );
    assert_eq!(cleanup_calls, TERMINAL_CALLS);
    let final_calls_at = run.calls.get();
    let final_bytes_at = run.bytes.get();
    assert!(
        !run.image_attempted && run.derived_id.is_none(),
        "borrowed image never owned"
    );
    assert_eq!(image_snapshot(&run), image);
    assert_eq!(outer_context(&run), outer);
    assert_eq!(
        run.calls.get() - final_calls_at,
        2 + backend.snapshot_extra_calls()
    );
    let finished = Instant::now();
    let final_cutoff = run.borrowed_final_cutoff();
    assert!(
        finished < final_cutoff,
        "final authenticated reads meet the cutoff"
    );
    let proof = json!({"schema_version":3,"contract":CONTRACT,"context":{
        "candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,
        "rendering_api":run.api,"acquisition_api":if run.lane.starts_with("debian11-") {"1.41"} else {"1.49"},
        "mode":if run.mode == DaemonMode::Rootless {"rootless"} else {"rootful"},
        "docker_package":if run.lane.starts_with("debian11-") {"20.10.5+dfsg1-1+deb11u2"} else {""},
        "fixture_image":run.base,"daemon_uid":daemon_uid,"outer":outer},
        "capability_admission":[],"catalogue_admission":false,"init_effect_scope":"pid1_indirection_only",
        "rootfs_probe_path":"/dockerlens-rootfs-canary","cli_api":run.api,
        "borrowed_image":{"id":image["id"],"identity":"unchanged","removal":"not_owned"},"cases":cases,
        "accounting":{"before_cleanup_calls":before_calls,"before_cleanup_bytes":before_bytes,
            "retirement_calls":RETIRE_CALLS,"retirement_bytes":retirement_bytes,
            "reserved_retirement_bytes":reserved.1,
            "cleanup_calls":cleanup_calls,"cleanup_bytes":cleanup_bytes,
            "final_calls":run.calls.get()-final_calls_at,"final_bytes":run.bytes.get()-final_bytes_at,
            "deadline_ns":(run.deadline-started).as_nanos(),"total_ns":(finished-started).as_nanos(),
            "work_ns":(cleanup_started-started).as_nanos(),"cleanup_ns":(final_started-cleanup_started).as_nanos(),
            "final_ns":(finished-final_started).as_nanos(),
            "observation_offsets_ns":observation_offsets,"retirement_offsets_ns":retirement_offsets},
        "cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    eprintln!("DOCKERLENS_NATIVE_CHECK: runtime_filesystem_evidence");
    target.publish_before(&proof, final_cutoff);
}

#[test]
fn runtime_wire_options_are_independent() {
    let expected = [
        (vec![], json!({})),
        (
            vec!["--init=false", "--read-only=false"],
            json!({"Init":false,"ReadonlyRootfs":false}),
        ),
        (
            vec!["--init=true", "--read-only=true"],
            json!({"Init":true,"ReadonlyRootfs":true}),
        ),
        (vec!["--read-only=false"], json!({"ReadonlyRootfs":false})),
        (vec!["--read-only=true"], json!({"ReadonlyRootfs":true})),
        (vec!["--init=false"], json!({"Init":false})),
        (
            vec!["--init=false", "--read-only=true"],
            json!({"Init":false,"ReadonlyRootfs":true}),
        ),
        (vec!["--init=true"], json!({"Init":true})),
        (
            vec!["--init=true", "--read-only=false"],
            json!({"Init":true,"ReadonlyRootfs":false}),
        ),
    ];
    assert_eq!(CASES.len(), expected.len());
    for ((_, init, readonly), (flags, host)) in CASES.into_iter().zip(expected) {
        let mut args = Vec::new();
        append_cli_flags(&mut args, init, readonly);
        assert_eq!(args, flags);
        assert_eq!(literal_host_config(init, readonly), host);
    }
}

#[test]
fn runtime_work_retirement_preserves_terminal_reserve() {
    let phase = BorrowedOwnerPhase::WorkRetirement;
    let deadline = Instant::now() + Duration::from_secs(180);
    assert_eq!(
        phase.cutoff(deadline, true),
        deadline - Duration::from_secs(68)
    );
    let ordinary_call_limit = MAX_CALLS - CLEANUP_CALLS;
    let last_start_bytes = MAX_BYTES - CLEANUP_BYTES - CLEANUP_ENVELOPE;
    assert!(phase.capture_room(ordinary_call_limit - 1, last_start_bytes, true));
    assert!(!phase.capture_room(ordinary_call_limit, last_start_bytes, true));
    assert!(!phase.capture_room(ordinary_call_limit - 1, last_start_bytes + 1, true));
    assert!(!phase.capture_room(ordinary_call_limit - 1, last_start_bytes, false));
    let hosted_debian_ordinary = 10 + SLOTS * OBSERVE_CALLS + ORDINARY_RETIRE_CALLS + 3;
    assert_eq!(
        (
            RETIRE_CALLS,
            RESERVED_RETIRE_CALLS,
            TERMINAL_CALLS,
            hosted_debian_ordinary
        ),
        (153, 90, 9, 292)
    );
    const { assert!(RESERVED_RETIRE_CALLS + TERMINAL_CALLS <= CLEANUP_CALLS) };
    assert!(hosted_debian_ordinary + RESERVED_RETIRE_CALLS + TERMINAL_CALLS <= MAX_CALLS);

    let phase = BorrowedOwnerPhase::WorkReservedRetirement {
        ordinary: (200, 1_000_000),
        terminal_calls: TERMINAL_CALLS,
    };
    assert_eq!(
        phase.cutoff(deadline, true),
        deadline - Duration::from_secs(68)
    );
    assert!(phase.capture_room(290, 1_000_000, true));
    assert!(!phase.capture_room(291, 1_000_000, true));
    let last_start = 1_000_000 + CLEANUP_BYTES - (TERMINAL_CALLS + 1) * CLEANUP_ENVELOPE;
    assert!(phase.capture_room(290, last_start, true));
    assert!(!phase.capture_room(290, last_start + 1, true));
    assert!(!phase.capture_room(290, 1_000_000, false));
    let resumed = BorrowedOwnerPhase::WorkAfterReservedRetirement {
        reserved: (90, 700_000),
    };
    assert_eq!(
        resumed.cutoff(deadline, false),
        deadline - Duration::from_secs(68)
    );
    assert!(resumed.capture_room(90 + ordinary_call_limit - 1, 700_000, false));
    assert!(!resumed.capture_room(90 + ordinary_call_limit, 700_000, false));
    assert!(!resumed.capture_room(90, 700_000, true));

    // At every possible CREATE, all earlier identities are already absent.
    // Even with the ordinary ledger full, the sole current attempted slot has
    // a full terminal pass after all preceding reserve-backed retirements.
    for index in 0..SLOTS {
        let spent = index.saturating_sub(ORDINARY_RETIRE_SLOTS) * REMOVE_AND_VERIFY_CALLS;
        let work_cutoff = deadline - Duration::from_secs(68);
        let cleanup = BorrowedOwnerPhase::Cleanup(work_cutoff);
        assert_eq!(
            cleanup.cutoff(deadline, true),
            work_cutoff + Duration::from_secs(46)
        );
        for request in 0..TERMINAL_CALLS {
            let reserved_calls = spent + request;
            assert!(reserved_calls < CLEANUP_CALLS);
            assert!(cleanup.capture_room(
                ordinary_call_limit + reserved_calls,
                MAX_BYTES - CLEANUP_BYTES + reserved_calls * CLEANUP_ENVELOPE,
                true
            ));
        }
    }
}

#[test]
fn runtime_process_and_write_controls_require_effects() {
    assert_eq!(process_effect(b"1 0 S 1\n", false), (1, 0, "S"));
    assert_eq!(process_effect(b"7 1 R 1\n", true), (7, 1, "R"));
    for (bytes, init) in [
        (b"1 0 S 1\n".as_slice(), true),
        (b"7 1 S 1\n", false),
        (b"7 2 S 1\n", true),
        (b"7 1 Z 1\n", true),
    ] {
        assert!(std::panic::catch_unwind(|| process_effect(bytes, init)).is_err());
    }
    assert_eq!(
        write_effect(b"0 written exact_canary\n", false),
        (0, "written", "exact_canary")
    );
    assert_eq!(
        write_effect(b"2 erofs absent\n", true),
        (2, "erofs", "absent")
    );
    for (bytes, readonly) in [
        (b"0 written exact_canary\n".as_slice(), true),
        (b"2 erofs absent\n", false),
        (b"2 permission_denied absent\n", true),
        (b"0 erofs absent\n", true),
    ] {
        assert!(std::panic::catch_unwind(|| write_effect(bytes, readonly)).is_err());
    }
}
