//! Finite tmpfs-effect-v2 child of the reviewed native lifecycle harness.
//! Finite source controls are test-local facts, never capability admission.

use super::*;
use crate::acquisition::{Budget, ReadRequest};
use crate::decoder::decode_capture_with_mount_details;
use crate::evidence::HttpStatus;
use crate::observation::{Availability, Origin};
use crate::target::{Mount, TmpfsOptions};

const CONTRACT: &str = "tmpfs-effect-v2";
const FILENAME: &str = "tmpfs-effect-v2.json";
const COVERAGE: &str = "explicit_1MiB_0700_and_2MiB_0750_plus_omitted_size_only_mode_only_rw_ro";
const TARGET: &str = "/dl-tmpfs";
const TMPFS_PROCESS: &str = "while :; do sleep 1; done";
// Preserve both original fully specified tuples and both access settings.
const OPTIONS: [(u64, u32, bool); 4] = [
    (1_048_576, 0o700, false),
    (1_048_576, 0o700, true),
    (2_097_152, 0o750, false),
    (2_097_152, 0o750, true),
];
const SLOTS: usize = OPTIONS.len() * 2;
const OBSERVE_CALLS: usize = 7;
const CLEANUP_CALLS_PER_SLOT: usize = 9;
const CLEANUP_ENVELOPE: usize = 8192 + 2048;

#[derive(Clone, Copy)]
struct MountCase {
    target: &'static str,
    size: Option<i64>,
    mode: Option<u32>,
}

fn mount_cases(index: usize) -> Vec<MountCase> {
    let (size, mode, _) = OPTIONS[index / 2];
    let mut cases = vec![MountCase {
        target: TARGET,
        size: Some(i64::try_from(size).unwrap()),
        mode: Some(mode),
    }];
    // Pair each extra destination across independent CLI and rendered containers.
    // Packing only these owned mounts keeps the original eight cleanup slots.
    if index < 4 {
        cases.extend([
            MountCase {
                target: "/dl-tmpfs-default",
                size: None,
                mode: None,
            },
            MountCase {
                target: "/dl-tmpfs-size",
                size: Some(1_048_576),
                mode: None,
            },
        ]);
    } else {
        cases.push(MountCase {
            target: "/dl-tmpfs-mode",
            size: None,
            mode: Some(0o750),
        });
    }
    cases
}

fn cli_mount(case: MountCase, read_only: bool) -> String {
    let mut specification = format!("type=tmpfs,destination={}", case.target);
    if let Some(size) = case.size {
        specification.push_str(&format!(",tmpfs-size={size}"));
    }
    if let Some(mode) = case.mode {
        specification.push_str(&format!(",tmpfs-mode={mode:o}"));
    }
    if read_only {
        specification.push_str(",readonly");
    }
    specification
}

fn literal_options(case: MountCase) -> Option<Value> {
    match (case.size, case.mode) {
        (None, None) => None,
        (Some(size), None) => Some(json!({"SizeBytes":size})),
        (None, Some(mode)) => Some(json!({"Mode":mode})),
        (Some(size), Some(mode)) => Some(json!({"SizeBytes":size,"Mode":mode})),
    }
}

fn literal_mount(case: MountCase, read_only: bool) -> Value {
    let mut value = json!({"Type":"tmpfs","Target":case.target,"ReadOnly":read_only});
    if let Some(options) = literal_options(case) {
        value["TmpfsOptions"] = options;
    }
    value
}

fn create_tmpfs(run: &mut HealthRun, index: usize) {
    let (_, _, read_only) = OPTIONS[index / 2];
    let cases = mount_cases(index);
    assert_eq!(run.inspect(&run.names[index], false).0, 404);
    if index.is_multiple_of(2) {
        // CLI is independently authored, not generated from a rendered request.
        let mut args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
        ];
        for case in cases {
            args.extend(["--mount".into(), cli_mount(case, read_only)]);
        }
        args.extend([
            run.base.clone(),
            "sh".into(),
            "-c".into(),
            TMPFS_PROCESS.into(),
        ]);
        run.attempted[index] = true;
        let bytes = docker(run, &args);
        let id = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("closed tmpfs CLI ID"));
        bind(run, index, id);
        return;
    }
    let request = render_tmpfs(
        &run.names[index],
        &run.base,
        &run.run,
        run.facts.as_ref().unwrap(),
        &cases,
        read_only,
    );
    let path = format!("/v{}/containers/create?name={}", run.api, run.names[index]);
    let mounts: Vec<_> = cases
        .into_iter()
        .map(|case| literal_mount(case, read_only))
        .collect();
    let literal = json!({"method":"POST","path":path,"body":{
        "Image":run.base,"Cmd":["sh","-c",TMPFS_PROCESS],"Labels":{(OWNER):run.run},
        "HostConfig":{"Mounts":mounts}}});
    assert_eq!(request, literal);
    run.attempted[index] = true;
    let (status, created) = run.api("POST", &path, Some(&request["body"]), false);
    assert_eq!(status, 201);
    assert!(created["Warnings"].is_null() || created["Warnings"] == json!([]));
    bind(
        run,
        index,
        created["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("closed rendered tmpfs ID")),
    );
}

fn render_tmpfs(
    name: &str,
    image: &str,
    owner: &str,
    facts: &DaemonFacts,
    cases: &[MountCase],
    read_only: bool,
) -> Value {
    let container = ContainerIntent {
        reference: ResourceRef::new(1),
        identity: TargetIdentity::new(name.as_bytes().to_vec()).unwrap(),
        image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
        environment: vec![],
        ports: vec![],
        mounts: cases
            .iter()
            .map(|case| {
                Mount::tmpfs(
                    case.target.as_bytes().to_vec(),
                    read_only,
                    TmpfsOptions {
                        size_bytes: case
                            .size
                            .and_then(|size| NonZeroU64::new(u64::try_from(size).unwrap())),
                        mode: case.mode,
                    },
                )
                .unwrap()
            })
            .collect(),
        networks: vec![],
        entrypoint: ImageCommand::Inherit,
        command: ImageCommand::Exec(
            ["sh", "-c", TMPFS_PROCESS]
                .map(|text| Argument::new(text.as_bytes().to_vec()).unwrap())
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings: ContainerSettings {
            labels: vec![
                ContainerLabel::new(OWNER.as_bytes().to_vec(), owner.as_bytes().to_vec()).unwrap(),
            ],
            ..ContainerSettings::default()
        },
    };
    let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
    let caps = ValidatedCapabilities::new(facts).unwrap();
    let graph = DockerPlanner.plan(&intent, &caps).unwrap();
    let rendered = DockerApiRenderer.render(&graph).unwrap();
    serde_json::from_slice(rendered.bytes()).unwrap_or_else(|_| panic!("one closed tmpfs request"))
}

fn configured_read_only_matches(mount: &Value, expected: bool) -> bool {
    let Some(mount) = mount.as_object() else {
        return false;
    };
    match mount.get("ReadOnly") {
        // Engine Mount.ReadOnly uses omitempty: only absent false is equivalent.
        None => !expected,
        Some(Value::Bool(actual)) => *actual == expected,
        Some(_) => false,
    }
}

#[test]
fn configured_read_only_accepts_only_matching_booleans_or_absent_false() {
    for (mount, expected, accepted) in [
        (json!({}), false, true),
        (json!({}), true, false),
        (json!({"ReadOnly": false}), false, true),
        (json!({"ReadOnly": false}), true, false),
        (json!({"ReadOnly": true}), false, false),
        (json!({"ReadOnly": true}), true, true),
    ] {
        assert_eq!(configured_read_only_matches(&mount, expected), accepted);
    }
}

#[test]
fn configured_read_only_rejects_null_nonbooleans_and_nonobjects() {
    for expected in [false, true] {
        for field in [
            Value::Null,
            json!(0),
            json!(1),
            json!("false"),
            json!([]),
            json!({}),
        ] {
            assert!(!configured_read_only_matches(
                &json!({"ReadOnly": field}),
                expected
            ));
        }
        for mount in [
            Value::Null,
            json!(false),
            json!(0),
            json!("mount"),
            json!([]),
        ] {
            assert!(!configured_read_only_matches(&mount, expected));
        }
    }
}

fn native_mount_matches(mount: &Value, case: MountCase, read_only: bool) -> bool {
    mount["Type"] == "tmpfs"
        && mount["Target"] == case.target
        && configured_read_only_matches(mount, read_only)
        && (mount["Source"].is_null() || mount["Source"] == "")
        && mount.get("TmpfsOptions") == literal_options(case).as_ref()
}

fn typed_effective<T: PartialEq>(
    observation: &crate::observation::Observed<T>,
    expected: Option<&T>,
) -> bool {
    observation.origin == Origin::Effective
        && observation.availability
            == if expected.is_some() {
                Availability::Present
            } else {
                Availability::Missing
            }
        && observation.value() == expected
}

fn configured_tmpfs(run: &HealthRun, index: usize, base: &Value) {
    let (_, _, read_only) = OPTIONS[index / 2];
    let cases = mount_cases(index);
    let id = run.ids[index].as_deref().unwrap();
    let (status, value) = run.inspect(id, false);
    assert_eq!(status, 200);
    assert!(owned(run, &value, index, Some(id)));
    assert_eq!(value["Image"], base["id"]);
    assert_eq!(value["Config"]["Cmd"], json!(["sh", "-c", TMPFS_PROCESS]));
    assert!(value["Config"]["Entrypoint"].is_null() || value["Config"]["Entrypoint"] == json!([]));
    assert!(running(&value));
    assert_tmpfs_mounts(&value, id, &run.api, &cases, read_only);
}

fn assert_tmpfs_mounts(value: &Value, id: &str, api: &str, cases: &[MountCase], read_only: bool) {
    let configured = value["HostConfig"]["Mounts"]
        .as_array()
        .unwrap_or_else(|| panic!("closed configured tmpfs array"));
    assert_eq!(configured.len(), cases.len());
    // Replay the existing request-bound inspect without another Engine call.
    let api_minor = api.strip_prefix("1.").unwrap().parse().unwrap();
    let mut budget = Budget::new(Limits {
        max_requests: 1,
        max_selected_resources: 1,
        max_expansions: 1,
        max_response_bytes: 131072,
        max_total_bytes: 131072,
        max_elapsed: Duration::from_secs(2),
    })
    .expect("bounded tmpfs inspect replay");
    budget
        .record_request(
            ReadRequest::InspectContainer(NativeId::new(id.to_owned()).unwrap()),
            Some(ResourceRef::new(1)),
            Some(ApiVersion::new(NonZeroU16::new(1).unwrap(), api_minor)),
        )
        .expect("closed tmpfs inspect identity");
    let body = serde_json::to_vec(value).expect("bounded tmpfs inspect serialization");
    budget
        .read_response(HttpStatus::new(200).unwrap(), body.as_slice())
        .expect("bounded tmpfs inspect bytes");
    let decoded = decode_capture_with_mount_details(&budget.into_capture().unwrap())
        .expect("typed tmpfs inspect");
    assert_eq!(decoded.containers().len(), 1);
    let observed = decoded.containers().next().unwrap();
    assert_eq!(observed.configured_mounts().len(), cases.len());
    let active = value["Mounts"]
        .as_array()
        .unwrap_or_else(|| panic!("closed active mounts"));
    assert_eq!(active.len(), cases.len());
    for ((case, raw), typed) in cases
        .iter()
        .copied()
        .zip(configured)
        .zip(observed.configured_mounts())
    {
        assert!(
            native_mount_matches(raw, case, read_only),
            "exact raw tmpfs options"
        );
        assert!(typed_effective(
            &typed.mount().tmpfs_size_bytes,
            case.size.as_ref()
        ));
        assert!(typed_effective(typed.tmpfs_mode(), case.mode.as_ref()));
        let raw_access = raw.get("ReadOnly").and_then(Value::as_bool);
        assert!(typed_effective(
            &typed.mount().read_only,
            raw_access.as_ref()
        ));
        // Engine active mounts are map-derived and need not preserve request order.
        let mut matches = active
            .iter()
            .filter(|mount| mount["Destination"] == case.target);
        let mount = matches.next().expect("exact active tmpfs target");
        assert!(matches.next().is_none());
        assert_eq!(mount["Type"], "tmpfs");
        assert_eq!(mount["RW"], !read_only);
    }
}

fn tmpfs_probe(case: MountCase, read_only: bool) -> String {
    let target = case.target;
    let access = if read_only { "ro" } else { "rw" };
    let mut script = format!(
        "test \"$(stat -c %u {target})\" = 0; test \"$(stat -f -c %T {target})\" = tmpfs; \
         permissions=$(stat -c %a {target}); case $permissions in ''|*[!0-7]*) exit 73;; esac; \
         unit=$(stat -f -c %S {target}); blocks=$(stat -f -c %b {target}); \
         capacity=$((unit * blocks)); test \"$capacity\" -gt 0; \
         options=$(awk '$2==\"{target}\" && $3==\"tmpfs\" {{count++; print $4}} END {{exit count!=1}}' /proc/mounts); \
         case ,$options, in *,{access},*) ;; *) exit 71;; esac; "
    );
    if let Some(size) = case.size {
        script.push_str(&format!(
            "test \"$capacity\" = {size}; case ,$options, in *,size={}k,*) ;; *) exit 72;; esac; ",
            size / 1024
        ));
    }
    if let Some(mode) = case.mode {
        script.push_str(&format!(
            "test \"$permissions\" = {mode:o}; case ,$options, in *,mode={mode:o},*) ;; *) exit 73;; esac; "
        ));
    }
    let (outcome, saturation) = if read_only {
        script.push_str(&format!(
            "test ! -e {target}/access; if failure=$( (printf tmpfs-canary >{target}/access) 2>&1); then exit 74; fi; \
             case \"$failure\" in *'Read-only file system'*) ;; *) exit 76;; esac; test ! -e {target}/access; "
        ));
        ("refused", "0")
    } else {
        script.push_str(&format!(
            "printf tmpfs-canary >{target}/access; test \"$(cat {target}/access)\" = tmpfs-canary; rm {target}/access; "
        ));
        if let Some(size) = case.size {
            script.push_str(&format!(
                "if failure=$(dd if=/dev/zero of={target}/full bs=4096 count={} 2>&1); then exit 75; fi; \
                 case \"$failure\" in *'No space left on device'*) ;; *) exit 77;; esac; \
                 saturation=$(stat -c %s {target}/full); test \"$saturation\" = {size}; rm {target}/full; ",
                size / 4096 + 1
            ));
            ("written_then_enospc", "$saturation")
        } else {
            // Never fill a kernel-selected default capacity.
            ("written", "null")
        }
    };
    script.push_str(&format!(
        "printf '{{\"filesystem\":\"tmpfs\",\"capacity_bytes\":%s,\"mode\":%s,\"mount_access\":\"{access}\",\"write_outcome\":\"{outcome}\",\"saturation_bytes\":%s}}\\n' \
         \"$capacity\" \"$((0$permissions))\" \"{saturation}\"; "
    ));
    script
}

fn effect_matches(effect: &Value, case: MountCase, read_only: bool) -> bool {
    let capacity = effect["capacity_bytes"].as_i64();
    let mode = effect["mode"].as_u64();
    if !capacity.is_some_and(|size| size > 0 && case.size.is_none_or(|expected| size == expected))
        || !mode.is_some_and(|mode| {
            mode <= 0o7777 && case.mode.is_none_or(|expected| u64::from(expected) == mode)
        })
    {
        return false;
    }
    let (outcome, saturation) = match (read_only, case.size) {
        (true, _) => ("refused", json!(0)),
        (false, Some(size)) => ("written_then_enospc", json!(size)),
        (false, None) => ("written", Value::Null),
    };
    *effect
        == json!({"filesystem":"tmpfs","capacity_bytes":capacity,"mode":mode,
        "mount_access":if read_only {"ro"} else {"rw"},"write_outcome":outcome,"saturation_bytes":saturation})
}

fn parse_tmpfs_effects(bytes: &[u8]) -> Vec<Value> {
    let bytes = bytes.strip_suffix(b"\n").expect("terminated tmpfs effects");
    bytes
        .split(|&byte| byte == b'\n')
        .map(|line| {
            pids::unique_json(line).unwrap_or_else(|_| panic!("closed tmpfs effect observation"))
        })
        .collect()
}

fn observe_tmpfs(run: &mut HealthRun, index: usize, base: &Value) -> Value {
    let (_, _, read_only) = OPTIONS[index / 2];
    let cases = mount_cases(index);
    create_tmpfs(run, index);
    start(run, index);
    configured_tmpfs(run, index, base);
    let id = run.ids[index].as_deref().unwrap();
    let mut script = String::from("set -eu; LC_ALL=C; export LC_ALL; test \"$(id -u)\" = 0; ");
    for &case in &cases {
        script.push_str(&tmpfs_probe(case, read_only));
    }
    let bytes = docker(
        run,
        &["exec".into(), id.into(), "sh".into(), "-c".into(), script],
    );
    let effects = parse_tmpfs_effects(&bytes);
    assert_eq!(effects.len(), cases.len());
    let mut mounts = cases.into_iter().zip(effects).map(|(case, effect)| {
        assert!(
            effect_matches(&effect, case, read_only),
            "exact guest tmpfs effect"
        );
        json!({"configuration":{"type":"tmpfs","target":case.target,
            "size_bytes":case.size,"mode":case.mode,"read_only":read_only},"effect":effect})
    });
    let original = mounts.next().unwrap();
    let partial: Vec<_> = mounts.collect();
    configured_tmpfs(run, index, base);
    json!({"role":if index.is_multiple_of(2) {"oracle"} else {"rendered"},
        "id":id,"name":run.names[index],"owner":run.run,"image_id":base["id"],
        "configuration":original["configuration"],"effect":original["effect"],"partial":partial})
}

fn tmpfs_capabilities(scope: Option<CapabilityScope>) -> Vec<CapabilityFact> {
    [
        Capability::StandaloneContainer,
        Capability::Command,
        Capability::ContainerLabels,
        Capability::TmpfsMount,
    ]
    .into_iter()
    .map(|capability| CapabilityFact {
        capability,
        state: CapabilityState::Available,
        provenance: FactProvenance::NativeConformance,
        scope: scope.clone(),
    })
    .collect()
}

#[test]
#[ignore = "requires independently integrated exact-profile authenticated native harness"]
fn live_tmpfs_effects_match_engine() {
    crate::native_profile::require_current();
    let target = ProofTarget::new_for("NATIVE_TMPFS_EFFECT_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_TMPFS_EFFECT_CANDIDATE_SHA",
        "NATIVE_TMPFS_EFFECT_DEADLINE_EPOCH",
    );
    run.names = (0..SLOTS)
        .map(|index| format!("dl-tmpfs-{}-{index}", run.run))
        .collect();
    run.ids = vec![None; SLOTS];
    run.attempted = vec![false; SLOTS];
    // Lifecycle's independently bound outer owner is mandatory BEFORE mutation.
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    let backend = source_outer_backend();
    let owner = BoundOuterCleanupOwner::bind(&run);
    let mut retirement_uncertain = false;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let outer = owner.snapshot.clone();
        let daemon_uid = run.context();
        let base = image_snapshot(&run);
        let facts = run.facts.as_mut().unwrap();
        let scope = facts.capabilities[0].scope.clone();
        facts.capabilities = tmpfs_capabilities(scope);
        let before = run.calls.get();
        let mut reserved = (0, 0);
        let mut observe_and_retire = |index| {
            assert!(!run.attempted.iter().any(|attempted| *attempted));
            let observation = observe_tmpfs(&mut run, index, &base);
            if index + 1 == SLOTS {
                return observation;
            }
            // All native reads for this fixture have completed. Paired
            // comparisons use the retained observation, which needs no live ID.
            retirement_uncertain = true;
            let (calls, bytes) = (run.calls.get(), run.bytes.get());
            run.borrowed_owner_phase = Some(BorrowedOwnerPhase::WorkReservedRetirement {
                ordinary: (calls - reserved.0, bytes - reserved.1),
                terminal_calls: CLEANUP_CALLS_PER_SLOT,
            });
            assert!(
                cleanup_range(&mut run, index..index + 1).0 == CleanupDisposition::VerifiedAbsent,
                "tmpfs work retirement requires verified absence"
            );
            let captured = run.bytes.get() - bytes;
            assert!(
                run.calls.get() - calls == CLEANUP_CALLS_PER_SLOT
                    && (1..=CLEANUP_CALLS_PER_SLOT * CLEANUP_ENVELOPE).contains(&captured),
                "exact bounded tmpfs work retirement"
            );
            reserved.0 += CLEANUP_CALLS_PER_SLOT;
            reserved.1 += captured;
            run.attempted[index] = false;
            run.borrowed_owner_phase =
                Some(BorrowedOwnerPhase::WorkAfterReservedRetirement { reserved });
            retirement_uncertain = false;
            observation
        };
        let mut cases = Vec::new();
        for (case, (size, mode, read_only)) in OPTIONS.into_iter().enumerate() {
            let containers = [
                observe_and_retire(2 * case),
                observe_and_retire(2 * case + 1),
            ];
            for (oracle, rendered) in containers[0]["partial"]
                .as_array()
                .unwrap()
                .iter()
                .zip(containers[1]["partial"].as_array().unwrap())
            {
                assert!(
                    oracle == rendered,
                    "matching independent tmpfs observations"
                );
            }
            cases.push(json!({"size_bytes":size,"mode":mode,"read_only":read_only,"containers":containers}));
        }
        assert_eq!(reserved.0, (SLOTS - 1) * CLEANUP_CALLS_PER_SLOT);
        assert_eq!(run.calls.get() - before - reserved.0, SLOTS * OBSERVE_CALLS);
        assert!(backend.final_snapshot_room(
            run.calls.get() - reserved.0,
            run.bytes.get() - reserved.1,
            2
        ));
        run.finish_borrowed_work();
        (outer, daemon_uid, base, cases, reserved)
    }));
    let (before_calls, before_bytes) = (run.calls.get(), run.bytes.get());
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(Instant::now()));
    let disposition = if retirement_uncertain {
        CleanupDisposition::OuterTeardownRequired
    } else {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cleanup(&mut run)))
            .unwrap_or(CleanupDisposition::OuterTeardownRequired)
    };
    terminal_cleanup(&mut run, &owner, disposition);
    let (outer, daemon_uid, base, cases, reserved) = require_verified_result(result, disposition);
    let (cleanup_calls, _) = run.begin_borrowed_final(
        Instant::now(),
        before_calls - reserved.0,
        before_bytes - reserved.1,
    );
    assert_eq!(cleanup_calls, SLOTS * CLEANUP_CALLS_PER_SLOT);
    assert!(!run.image_attempted && run.derived_id.is_none());
    let final_calls_at = run.calls.get();
    assert_eq!(image_snapshot(&run), base);
    assert_eq!(outer_context(&run), outer);
    assert_eq!(
        run.calls.get() - final_calls_at,
        2 + backend.snapshot_extra_calls()
    );
    let proof = json!({"schema_version":2,"contract":CONTRACT,"admission":"unadmitted","context":{
        "candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,
        "rendering_api":run.api,"acquisition_api":if run.lane.starts_with("debian11-") {"1.41"} else {"1.49"},
        "mode":if run.mode==DaemonMode::Rootless {"rootless"} else {"rootful"},
        "docker_package":if run.lane.starts_with("debian11-") {"20.10.5+dfsg1-1+deb11u2"} else {""},
        "fixture_image":run.base,"daemon_uid":daemon_uid,"outer":outer},
        "apis":{"fixture_cli":run.api,"renderer":run.api,"request":run.api},
        "borrowed_image":{"id":base["id"],"identity":"unchanged","removal":"not_owned"},
        "cases":cases,"limits":{"containers":8,"deadline_seconds":180,"retries":0},
        "coverage":COVERAGE,
        "cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    target.publish_before(&proof, run.borrowed_final_cutoff());
}

#[test]
fn tmpfs_partial_cli_raw_and_typed_options_are_independent() {
    let owned_id = "a".repeat(64);
    for api in ["1.41", "1.56"] {
        let api_version = ApiVersion::new(
            NonZeroU16::new(1).unwrap(),
            api.strip_prefix("1.").unwrap().parse().unwrap(),
        );
        let release = crate::version::EngineRelease::new(
            if api == "1.41" { "20.10.5" } else { "29.8.1" }.to_owned(),
        )
        .unwrap();
        let observation_id = crate::version::ObservationId::fresh().unwrap();
        let mode = DaemonMode::Rootful;
        let scope = CapabilityScope {
            observation_id,
            release: release.clone(),
            api_version,
            mode,
        };
        let facts = DaemonFacts {
            observation_id,
            release: Some(release),
            api_version: Some(api_version),
            minimum_api_version: None,
            mode,
            capabilities: tmpfs_capabilities(Some(scope)),
        };
        for read_only in [false, true] {
            let mount = |target, options: Option<Value>| {
                let mut value = json!({"Type":"tmpfs","Target":target});
                if read_only {
                    value["ReadOnly"] = json!(true);
                }
                if let Some(options) = options {
                    value["TmpfsOptions"] = options;
                }
                value
            };
            for (index, expected) in [
                (
                    0,
                    vec![
                        (
                            "/dl-tmpfs",
                            ",tmpfs-size=1048576,tmpfs-mode=700",
                            Some(json!({"SizeBytes":1048576,"Mode":448})),
                        ),
                        ("/dl-tmpfs-default", "", None),
                        (
                            "/dl-tmpfs-size",
                            ",tmpfs-size=1048576",
                            Some(json!({"SizeBytes":1048576})),
                        ),
                    ],
                ),
                (
                    4,
                    vec![
                        (
                            "/dl-tmpfs",
                            ",tmpfs-size=2097152,tmpfs-mode=750",
                            Some(json!({"SizeBytes":2097152,"Mode":488})),
                        ),
                        (
                            "/dl-tmpfs-mode",
                            ",tmpfs-mode=750",
                            Some(json!({"Mode":488})),
                        ),
                    ],
                ),
            ] {
                let cases = mount_cases(index);
                assert_eq!(cases.len(), expected.len());
                let rendered = render_tmpfs(
                    "dl-tmpfs-Ab12Cd34-1",
                    "fixture:1",
                    "Ab12Cd34",
                    &facts,
                    &cases,
                    read_only,
                );
                assert_eq!(
                    rendered["path"],
                    format!("/v{api}/containers/create?name=dl-tmpfs-Ab12Cd34-1")
                );
                let mut raw = Vec::new();
                let mut active = Vec::new();
                for (slot, (&case, (target, cli_options, options))) in
                    cases.iter().zip(expected).enumerate()
                {
                    let access = if read_only { ",readonly" } else { "" };
                    assert_eq!(
                        cli_mount(case, read_only),
                        format!("type=tmpfs,destination={target}{cli_options}{access}")
                    );
                    let mut literal = mount(target, options.clone());
                    literal["ReadOnly"] = json!(read_only);
                    assert_eq!(literal_mount(case, read_only), literal);
                    assert_eq!(rendered["body"]["HostConfig"]["Mounts"][slot], literal);
                    raw.push(mount(target, options));
                    active.push(json!({"Type":"tmpfs","Destination":target,"RW":!read_only}));
                }
                active.reverse();
                let value = json!({"Id":owned_id,"HostConfig":{"Mounts":raw},"Mounts":active});
                assert_tmpfs_mounts(&value, &owned_id, api, &cases, read_only);
                for (field, wrong) in [("SizeBytes", json!(4096)), ("Mode", json!(511))] {
                    let mut altered = value.clone();
                    let option = &mut altered["HostConfig"]["Mounts"][1]["TmpfsOptions"][field];
                    *option = wrong;
                    assert!(
                        std::panic::catch_unwind(|| {
                            assert_tmpfs_mounts(&altered, &owned_id, api, &cases, read_only);
                        })
                        .is_err()
                    );
                }
                let mut wrong_access = value.clone();
                wrong_access["Mounts"][0]["RW"] = json!(read_only);
                assert!(
                    std::panic::catch_unwind(|| {
                        assert_tmpfs_mounts(&wrong_access, &owned_id, api, &cases, read_only);
                    })
                    .is_err()
                );
            }
        }
    }
}

#[test]
fn tmpfs_partial_effects_never_saturate_a_default_capacity() {
    let default = mount_cases(0)[1];
    let size_only = mount_cases(0)[2];
    let mode_only = mount_cases(4)[1];
    let observed = json!({"filesystem":"tmpfs","capacity_bytes":268435456,"mode":1023,
        "mount_access":"rw","write_outcome":"written","saturation_bytes":null});
    assert!(effect_matches(&observed, default, false));
    assert!(!effect_matches(&observed, size_only, false));
    assert!(!effect_matches(&observed, mode_only, false));
    assert!(!effect_matches(&observed, default, true));
    let mut invalid = observed;
    invalid["capacity_bytes"] = json!(0);
    assert!(!effect_matches(&invalid, default, false));
    for case in [default, size_only, mode_only] {
        for read_only in [false, true] {
            let probe = tmpfs_probe(case, read_only);
            assert_eq!(
                probe.contains("dd if=/dev/zero"),
                !read_only && case.size.is_some()
            );
            assert_eq!(probe.contains("Read-only file system"), read_only);
            assert!(
                Command::new("sh")
                    .args(["-n", "-c", &probe])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
}

#[test]
fn tmpfs_guest_effect_ingress_preserves_original_and_mode_only_observations() {
    // Literal captures for the original tuples and the mode-only positive control.
    // These are inert fixtures for the guest format, not hosted stdout.
    let bytes = br#"{"filesystem":"tmpfs","capacity_bytes":1048576,"mode":448,"mount_access":"rw","write_outcome":"written_then_enospc","saturation_bytes":1048576}
{"filesystem":"tmpfs","capacity_bytes":1048576,"mode":448,"mount_access":"ro","write_outcome":"refused","saturation_bytes":0}
{"filesystem":"tmpfs","capacity_bytes":2097152,"mode":488,"mount_access":"rw","write_outcome":"written_then_enospc","saturation_bytes":2097152}
{"filesystem":"tmpfs","capacity_bytes":2097152,"mode":488,"mount_access":"ro","write_outcome":"refused","saturation_bytes":0}
{"filesystem":"tmpfs","capacity_bytes":335544320,"mode":488,"mount_access":"rw","write_outcome":"written","saturation_bytes":null}
"#;
    let effects = parse_tmpfs_effects(bytes);
    let expected = [
        (mount_cases(0)[0], false),
        (mount_cases(2)[0], true),
        (mount_cases(4)[0], false),
        (mount_cases(6)[0], true),
        (mount_cases(4)[1], false),
    ];
    assert_eq!(effects.len(), expected.len());
    for (effect, (case, read_only)) in effects.iter().zip(expected) {
        assert!(effect_matches(effect, case, read_only));
    }

    // The strictly parsed values serialize exactly like the existing proof values.
    let old: Vec<Value> = bytes
        .strip_suffix(b"\n")
        .unwrap()
        .split(|&byte| byte == b'\n')
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert_eq!(
        serde_json::to_vec(&effects).unwrap(),
        serde_json::to_vec(&old).unwrap()
    );
}

#[test]
fn tmpfs_guest_effect_ingress_refuses_repeated_fields_in_any_line() {
    let captures: &[&[u8]] = &[
        br#"{"filesystem":"tmpfs","capacity_bytes":335544320,"mode":488,"mount_access":"ro","write_outcome":"permission-denied","mount_access":"rw","write_outcome":"written","saturation_bytes":null}
"#,
        br#"{"filesystem":"tmpfs","capacity_bytes":335544320,"mode":488,"mount_access":"rw","mount_access":"rw","write_outcome":"written","saturation_bytes":null}
"#,
        br#"{"filesystem":"tmpfs","capacity_bytes":335544320,"mode":488,"\u006dount_access":"ro","mount_access":"rw","write_outcome":"written","saturation_bytes":null}
"#,
        br#"{"filesystem":"tmpfs","capacity_bytes":335544320,"mode":488,"mount_access":"rw","write_outcome":"written","saturation_bytes":{"unused":false,"unused":true}}
"#,
        br#"{"filesystem":"tmpfs","capacity_bytes":1048576,"mode":448,"mount_access":"rw","write_outcome":"written_then_enospc","saturation_bytes":1048576}
{"filesystem":"tmpfs","capacity_bytes":335544320,"mode":488,"mount_access":"rw","write_outcome":"refused","write_outcome":"written","saturation_bytes":null}
"#,
    ];
    for bytes in captures {
        assert!(std::panic::catch_unwind(|| parse_tmpfs_effects(bytes)).is_err());
    }
}
