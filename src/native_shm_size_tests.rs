//! Registered shm-size-v2 lifecycle child, canonical invocation 24.
//! Only disposable borrowed-image fixtures are mutated. No catalogue admission.

use super::*;
use crate::observation::{Availability, Origin};

const CONTRACT: &str = "shm-size-v2";
const FILENAME: &str = "shm-size-v2.json";
const CASES: [(&str, Option<u64>); 4] = [
    ("omitted", None),
    ("one_mib", Some(1_048_576)),
    ("two_mib", Some(2_097_152)),
    ("one_mib_plus_byte", Some(1_048_577)),
];
// Direct PID 1 holds the private IPC namespace past the test deadline.
const SHM_COMMAND: [&str; 2] = ["sleep", "180"];
const ORIGINAL_ACQUISITION_SLOTS: usize = 6;
const OWNER_SLOTS: usize = CASES.len() * 2;
const CONTROL_BYTES: u64 = 3_145_728;
const ACQUISITION_CALLS: usize = 16;
const ACQUISITION_BYTES: usize = 512 * 1024;

#[derive(Clone)]
struct Measurement {
    capacity: u64,
    unit: u64,
    blocks: u64,
    ipc: u64,
}

fn positive_decimal(text: &str) -> Option<u64> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn measurement(bytes: &[u8]) -> Option<Measurement> {
    if bytes.len() > 192 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let fields: Vec<_> = text.split(' ').collect();
    if fields.len() != 4 {
        return None;
    }
    let capacity = positive_decimal(fields[0])?;
    let unit = positive_decimal(fields[1])?;
    let blocks = positive_decimal(fields[2])?;
    let ipc = positive_decimal(fields[3].strip_prefix("ipc:[")?.strip_suffix(']')?)?;
    if capacity > i64::MAX as u64
        || !(4096..=65_536).contains(&unit)
        || !unit.is_power_of_two()
        || unit.checked_mul(blocks)? != capacity
    {
        return None;
    }
    Some(Measurement {
        capacity,
        unit,
        blocks,
        ipc,
    })
}

fn marker(run: &HealthRun, index: usize) -> String {
    format!("dockerlens-shm-{}-{index}", run.run)
}

fn create_shm(run: &mut HealthRun, index: usize) {
    assert!(
        run.inspect(&run.names[index], false).0 == 404,
        "fresh shm fixture name"
    );
    let authored = CASES[index / 2].1;
    if index.is_multiple_of(2) {
        let mut args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
        ];
        if let Some(size) = authored {
            // Docker CLI documentation: no suffix means bytes. Never derive the
            // oracle argv from a rendered request or assume a daemon default.
            args.extend(["--shm-size".into(), size.to_string()]);
        }
        args.push(run.base.clone());
        args.extend(SHM_COMMAND.map(String::from));
        run.attempted[index] = true;
        let bytes = docker(run, &args);
        let id = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|value| value.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("closed shm CLI create ID"));
        bind(run, index, id);
        return;
    }
    let container = ContainerIntent {
        reference: ResourceRef::new(1),
        identity: TargetIdentity::new(run.names[index].as_bytes().to_vec()).unwrap(),
        image: ImageReference::new(run.base.as_bytes().to_vec()).unwrap(),
        environment: vec![],
        ports: vec![],
        mounts: vec![],
        networks: vec![],
        entrypoint: ImageCommand::Inherit,
        command: ImageCommand::Exec(
            SHM_COMMAND
                .map(|text| Argument::new(text.as_bytes().to_vec()).unwrap())
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings: ContainerSettings {
            labels: vec![
                ContainerLabel::new(OWNER.as_bytes().to_vec(), run.run.as_bytes().to_vec())
                    .unwrap(),
            ],
            shm_size_bytes: authored.and_then(NonZeroU64::new),
            ..ContainerSettings::default()
        },
    };
    let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
    let graph = DockerPlanner
        .plan(
            &intent,
            &ValidatedCapabilities::new(run.facts.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
    let request: Value =
        serde_json::from_slice(DockerApiRenderer.render(&graph).unwrap().bytes()).unwrap();
    let path = format!("/v{}/containers/create?name={}", run.api, run.names[index]);
    let mut body =
        json!({"Image":run.base,"Cmd":["sleep","180"],"Labels":{(OWNER):run.run},"HostConfig":{}});
    if let Some(size) = authored {
        body["HostConfig"]["ShmSize"] = json!(size);
    }
    assert!(
        request == json!({"method":"POST","path":path,"body":body}),
        "independent shm literal request"
    );
    run.attempted[index] = true;
    let (status, created) = run.api("POST", &path, Some(&request["body"]), false);
    assert!(status == 201, "shm create accepted");
    assert!(
        created["Warnings"].is_null() || created["Warnings"] == json!([]),
        "no shm create warning"
    );
    bind(
        run,
        index,
        created["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("closed rendered shm ID")),
    );
}

fn start_reason(body: &[u8]) -> &'static str {
    if body.len() > 8192 {
        return "unknown";
    }
    let Ok(payload) = pids::unique_json(body) else {
        return "unknown";
    };
    let Some(message) = payload
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("message"))
        .and_then(Value::as_str)
        .filter(|text| text.bytes().all(|byte| matches!(byte, b' '..=b'~')))
    else {
        return "unknown";
    };

    fn category(phrase: &str) -> Option<&'static str> {
        Some(match phrase {
            "resource temporarily unavailable" | "EAGAIN" => "resource_unavailable",
            "permission denied" => "permission_denied",
            "operation not permitted" => "operation_not_permitted",
            "invalid argument" => "invalid_argument",
            "no such file or directory" => "missing_path",
            "read-only file system" | "read-only filesystem" => "read_only_filesystem",
            "no space left on device" | "disk quota exceeded" => "storage_exhausted",
            "cannot allocate memory" => "allocation_failed",
            _ => return None,
        })
    }

    // Attribute only the daemon's exact reported reason. It proves no host cause.
    let message = message.trim_end_matches(' ');
    let message = message.strip_suffix('.').unwrap_or(message);
    let message = message.strip_suffix(": unknown").unwrap_or(message);
    if let Some(reason) = category(message) {
        return reason;
    }
    if ![
        "failed to create task for container: ",
        "OCI runtime create failed: ",
    ]
    .iter()
    .any(|prefix| message.starts_with(prefix))
    {
        return "unknown";
    }
    let Some((envelope, phrase)) = message.rsplit_once(": ") else {
        return "unknown";
    };
    if envelope.split(": ").any(|part| category(part).is_some()) {
        return "unknown";
    }
    category(phrase).unwrap_or("unknown")
}

fn start_shm(run: &HealthRun, index: usize, diagnostic: &mut ShmObservation<'_>) {
    let id = run.ids[index].as_deref().unwrap();
    let path = format!("/v{}/containers/{id}/start", run.api);
    let mut observation = ("unknown", None);
    let read = diagnostic.observe(run, index, &mut observation);
    let (status, _) = run.api_with_error_body("POST", &path, None, false, read);
    if (100..=599).contains(&status) && status != 204 {
        let case = CASES[index / 2].0;
        let role = ["oracle", "rendered"][index % 2];
        let reason = diagnostic.start_result(status, observation);
        diagnostic.start_row(format_args!(
            "DOCKERLENS_NATIVE_SHM_START: case={case} role={role} status={status} reason={reason}"
        ));
    }
    assert_shm_started(status);
}

fn assert_shm_started(status: u16) {
    assert!(status == 204, "shm START requires HTTP 204");
}

#[test]
fn shm_start_reason_uses_only_bounded_unambiguous_daemon_envelopes() {
    for (message, expected) in [
        ("resource temporarily unavailable", "resource_unavailable"),
        (
            "OCI runtime create failed: fork: EAGAIN: unknown",
            "resource_unavailable",
        ),
        (
            "failed to create task for container: OCI runtime create failed: mount: permission denied.",
            "permission_denied",
        ),
        ("cannot allocate memory", "allocation_failed"),
        ("unrelated: resource temporarily unavailable", "unknown"),
        (
            "OCI runtime create failed: permission denied: EAGAIN",
            "unknown",
        ),
        (
            "OCI runtime create failed: fork: EAGAIN or permission denied",
            "unknown",
        ),
        (
            "OCI runtime create failed: fork: EAGAIN\nprivate",
            "unknown",
        ),
    ] {
        assert_eq!(
            start_reason(&serde_json::to_vec(&json!({"message":message})).unwrap()),
            expected
        );
    }
    for body in [
        b"permission denied".as_slice(),
        br#"{"message":"permission denied","message":"EAGAIN"}"#,
        br#"{"message":"permission denied","extra":"data"}"#,
        br#"{"message":400}"#,
    ] {
        assert_eq!(start_reason(body), "unknown");
    }
    let mut body = br#"{"message":"permission denied"}"#.to_vec();
    body.resize(8192, b' ');
    assert_eq!(start_reason(&body), "permission_denied");
    body.push(b' ');
    assert_eq!(start_reason(&body), "unknown");
}

fn configured_shm(run: &HealthRun, index: usize, image: &Value) -> u64 {
    let id = run.ids[index].as_deref().unwrap();
    let (status, value) = run.inspect(id, false);
    assert!(
        status == 200 && owned(run, &value, index, Some(id)),
        "owned shm inspect"
    );
    assert!(
        value["Image"] == image["id"] && value["Config"]["Cmd"] == json!(SHM_COMMAND),
        "shm image and argv"
    );
    assert!(
        value["Config"]["Entrypoint"].is_null() || value["Config"]["Entrypoint"] == json!([]),
        "borrowed shm entrypoint"
    );
    assert!(
        value["Path"] == "sleep" && value["Args"] == json!(["180"]),
        "actual shm worker argv"
    );
    assert!(
        running(&value),
        "running shm fixture without OOM or restart"
    );
    assert!(
        value["Mounts"].as_array().is_some_and(Vec::is_empty),
        "no authored mount over shm"
    );
    assert!(
        value["HostConfig"]["IpcMode"] == "private",
        "private native IPC mode"
    );
    let size = value["HostConfig"]["ShmSize"]
        .as_u64()
        .filter(|size| *size > 0 && *size <= i64::MAX as u64)
        .unwrap_or_else(|| panic!("positive native shm size"));
    assert!(
        CASES[index / 2].1.is_none_or(|authored| size == authored),
        "authored shm size retained"
    );
    size
}

fn seed_shm(run: &HealthRun, index: usize) -> Measurement {
    let id = run.ids[index].as_deref().unwrap();
    // Every fixture remains live with its own value at the SAME path until all
    // eight seed writes finish. Shared shm/IPC cannot pass sequential overwrites.
    let script = format!(
        "set -eu; LC_ALL=C; export LC_ALL; test \"$(id -u)\" = 0; test -d /dev/shm; test ! -L /dev/shm; \
         test \"$(stat -f -c %T /dev/shm)\" = tmpfs; \
         unit=$(stat -f -c %S /dev/shm); blocks=$(stat -f -c %b /dev/shm); capacity=$((unit * blocks)); \
         options=$(awk '$2==\"/dev/shm\" && $3==\"tmpfs\" {{count++; value=$4}} END {{if (count != 1) exit 1; print value}}' /proc/mounts); \
         case ,$options, in *,rw,*) ;; *) exit 71;; esac; \
         test ! -e /dev/shm/dl-shm-canary; test ! -L /dev/shm/dl-shm-canary; \
         test ! -e /dev/shm/dl-shm-payload; test ! -L /dev/shm/dl-shm-payload; \
         printf '%s' '{marker}' >/dev/shm/dl-shm-canary; \
         test \"$(cat /dev/shm/dl-shm-canary)\" = '{marker}'; \
         ipc=$(readlink /proc/self/ns/ipc); printf '%s %s %s %s\\n' \"$capacity\" \"$unit\" \"$blocks\" \"$ipc\"",
        marker = marker(run, index),
    );
    let bytes = docker(
        run,
        &["exec".into(), id.into(), "sh".into(), "-c".into(), script],
    );
    measurement(&bytes).unwrap_or_else(|| panic!("closed native shm measurement"))
}

fn expected_capacity(configured: u64, unit: u64, case: &str) -> Option<u64> {
    if case == "one_mib_plus_byte" {
        if configured.is_multiple_of(unit) {
            return None;
        }
        configured.div_ceil(unit).checked_mul(unit)
    } else {
        Some(configured)
    }
}

#[test]
fn unaligned_shm_capacity_uses_reported_fragment() {
    for unit in [4096, 16384, 65536] {
        assert_eq!(
            expected_capacity(1_048_577, unit, "one_mib_plus_byte"),
            Some(1_048_576 + unit)
        );
        assert_eq!(
            expected_capacity(1_048_576, unit, "one_mib_plus_byte"),
            None
        );
        assert_eq!(
            expected_capacity(1_048_576, unit, "one_mib"),
            Some(1_048_576)
        );
    }
}

fn effect_shm(run: &HealthRun, index: usize, measured: &Measurement) {
    let id = run.ids[index].as_deref().unwrap();
    let authored = CASES[index / 2].1;
    let bytes = if authored.is_some() {
        measured.capacity
    } else {
        CONTROL_BYTES
    };
    let write = if authored.is_some() {
        format!(
            "if failure=$(dd if=/dev/zero of=/dev/shm/dl-shm-payload bs=4096 count={} 2>&1); then exit 74; fi; \
            case \"$failure\" in *'No space left on device'*) ;; *) exit 75;; esac;",
            bytes / 4096 + 1
        )
    } else {
        format!(
            "dd if=/dev/zero of=/dev/shm/dl-shm-payload bs=4096 count={} 2>/dev/null;",
            bytes / 4096
        )
    };
    let script = format!(
        "set -eu; LC_ALL=C; export LC_ALL; \
         test \"$(readlink /proc/self/ns/ipc)\" = 'ipc:[{ipc}]'; \
         test \"$(cat /dev/shm/dl-shm-canary)\" = '{marker}'; rm /dev/shm/dl-shm-canary; \
         test ! -e /dev/shm/dl-shm-payload; test ! -L /dev/shm/dl-shm-payload; \
         unit=$(stat -f -c %S /dev/shm); blocks=$(stat -f -c %b /dev/shm); \
         test \"$unit\" = {unit}; test \"$blocks\" = {blocks}; \
         test $((unit * blocks)) = {capacity}; test \"$(stat -f -c %T /dev/shm)\" = tmpfs; \
         {write} test \"$(stat -c %s /dev/shm/dl-shm-payload)\" = {bytes}; \
         dd if=/dev/zero bs=4096 count={count} 2>/dev/null | cmp /dev/shm/dl-shm-payload -; \
         rm /dev/shm/dl-shm-payload; test ! -e /dev/shm/dl-shm-payload; \
         printf 'shm-effect-v1 {outcome} {bytes}\\n'",
        ipc = measured.ipc,
        marker = marker(run, index),
        capacity = measured.capacity,
        unit = measured.unit,
        blocks = measured.blocks,
        count = bytes / 4096,
        outcome = if authored.is_some() {
            "enospc"
        } else {
            "control_written"
        },
    );
    let observed = docker(
        run,
        &["exec".into(), id.into(), "sh".into(), "-c".into(), script],
    );
    let expected = format!(
        "shm-effect-v1 {} {bytes}\n",
        if authored.is_some() {
            "enospc"
        } else {
            "control_written"
        }
    );
    assert!(
        observed == expected.as_bytes(),
        "closed actual shm write effect"
    );
}

fn acquire_shm(
    run: &HealthRun,
    measured: &[Measurement],
    outer_backend: SourceOuterBackend,
) -> Value {
    // Charge the entire allowance, never six per-container captures and never
    // silently reuse the separately bounded initial context acquisition.
    let calls = run.calls.get().checked_add(ACQUISITION_CALLS).unwrap();
    let bytes = run.bytes.get().checked_add(ACQUISITION_BYTES).unwrap();
    assert!(
        outer_backend.final_snapshot_room(calls, bytes, 2),
        "shm acquisition and final snapshot reserve"
    );
    let elapsed = run.acquisition_remaining();
    run.calls.set(calls);
    run.bytes.set(bytes);
    let selected: Vec<_> = run
        .ids
        .iter()
        .take(ORIGINAL_ACQUISITION_SLOTS)
        .map(|id| NativeId::new(id.as_ref().unwrap().clone()).unwrap())
        .collect();
    let capture = acquire(
        &Endpoint::unix_socket(PathBuf::from(&run.socket)),
        Selector::ContainerIds(selected),
        Limits {
            max_requests: ACQUISITION_CALLS,
            max_selected_resources: 6,
            max_expansions: 8,
            max_response_bytes: 128 * 1024,
            max_total_bytes: ACQUISITION_BYTES,
            max_elapsed: elapsed.min(Duration::from_secs(10)),
        },
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|_| panic!("actual six-ID shm capture"));
    assert!(
        capture.route() == CaptureRoute::ExplicitUnixSocket
            && capture.selected_roots().len() == 6
            && capture
                .exchanges()
                .iter()
                .all(|exchange| exchange.status().code() == 200),
        "complete selected shm capture"
    );
    let requested = ApiVersion::new(
        NonZeroU16::new(1).unwrap(),
        if run.lane.starts_with("debian11-") {
            41
        } else {
            49
        },
    );
    assert!(
        capture
            .exchanges()
            .iter()
            .filter_map(|exchange| exchange.api_version())
            .all(|api| api == requested),
        "actual shm acquisition API"
    );
    let decoded = decode_capture(&capture).unwrap_or_else(|_| panic!("actual shm capture decode"));
    assert!(
        decoded.containers.len() == 6
            && decoded.version.requested_api_versions == vec![requested]
            && decoded.version.daemon.observation_id == capture.observation_id()
            && decoded
                .version
                .daemon
                .release
                .as_ref()
                .is_some_and(|release| release.as_str() == run.engine),
        "exact decoded shm context"
    );
    let mode_evidence = match (run.mode, decoded.version.daemon.mode) {
        (DaemonMode::Rootless, DaemonMode::Rootless) => "rootless_observed",
        (DaemonMode::Rootful, DaemonMode::Rootful) => "rootful_observed",
        // Docker /info can omit Rootless. Preserve Unknown rather than promote
        // absence to a decoder fact; independent context already binds UID/mode.
        (DaemonMode::Rootful, DaemonMode::Unknown) => "unknown_with_independent_rootful_context",
        _ => panic!("nonconflicting decoded shm daemon mode"),
    };
    let mut seen = BTreeSet::new();
    for container in &decoded.containers {
        let id = container
            .id
            .value()
            .unwrap_or_else(|| panic!("request-bound decoded shm ID"))
            .as_bytes();
        let index = run
            .ids
            .iter()
            .position(|expected| expected.as_ref().unwrap().as_bytes() == id)
            .unwrap_or_else(|| panic!("selected decoded shm ID"));
        let value = &container.runtime.shm_size_bytes;
        assert!(
            seen.insert(index)
                && container.id.availability == Availability::Present
                && container.id.origin == Origin::RuntimeAssigned
                && value.availability == Availability::Present
                && value.origin == Origin::Effective
                && value
                    .value()
                    .is_some_and(|size| *size > 0 && *size as u64 == measured[index].capacity),
            "present effective decoded shm size matches independent native effect"
        );
    }
    let response_bytes: usize = capture
        .exchanges()
        .iter()
        .map(|exchange| exchange.body().as_bytes().len())
        .sum();
    assert!(
        capture.exchanges().len() <= ACQUISITION_CALLS && response_bytes <= ACQUISITION_BYTES,
        "bounded actual shm exchanges"
    );
    json!({"route":"explicit_unix_socket","selected_ids":6,"requested_api":format!("{}.{}",requested.major,requested.minor),
        "daemon_mode_evidence":mode_evidence,
        "reserved_calls":ACQUISITION_CALLS,"reserved_bytes":ACQUISITION_BYTES,
        "byte_scope":"decoded_response_bodies_only",
        "separate_transport_bounds":{"response_header_bytes":16384,"chunk_line_bytes":64,
            "chunk_payload_crlf_bytes":2,"final_trailer_line_bytes":16384,"actual_wire_bytes":"not_measured"},
        "actual_requests":capture.exchanges().len(),"actual_response_bytes":response_bytes,
        "decoded":"present_effective_exact_sizes","limits":{"max_requests":16,"max_selected_resources":6,"max_expansions":8,
            "max_response_bytes":128*1024,"max_total_bytes":ACQUISITION_BYTES,"max_elapsed_seconds":10}})
}

#[test]
#[ignore = "requires exact native harness and bound outer owner"]
fn live_shm_size_effects_match_engine() {
    let outer_backend = source_outer_backend();
    let started = Instant::now();
    let target = ProofTarget::new_for("NATIVE_SHM_SIZE_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_SHM_SIZE_CANDIDATE_SHA",
        "NATIVE_SHM_SIZE_DEADLINE_EPOCH",
    );
    run.names = CASES
        .into_iter()
        .flat_map(|(case, _)| {
            ["oracle", "rendered"].map(|role| format!("dl-shm-{}-{case}-{role}", run.run))
        })
        .collect();
    run.ids = vec![None; OWNER_SLOTS];
    run.attempted = vec![false; OWNER_SLOTS];
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    let owner = BoundOuterCleanupOwner::bind(&run);
    run.cleanup_delegated = true;
    let mut diagnostic = ShmObservation {
        owner: &owner,
        selected: false,
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_context");
        let outer = owner.snapshot.clone();
        let daemon_uid = run.context();
        let image = image_snapshot(&run);
        assert!(
            image["config"]["Volumes"].is_null() || image["config"]["Volumes"] == json!({}),
            "no borrowed automatic volumes"
        );
        let facts = run.facts.as_mut().unwrap();
        let scope = facts.capabilities[0].scope.clone();
        facts.capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::ShmSize,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: scope.clone(),
        })
        .collect();
        let mut measured = Vec::new();
        let mut namespaces = BTreeSet::new();
        eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_seed");
        let mut configured_sizes = Vec::new();
        for index in 0..OWNER_SLOTS {
            create_shm(&mut run, index);
            start_shm(&run, index, &mut diagnostic);
            let configured = configured_shm(&run, index, &image);
            let observed = seed_shm(&run, index);
            assert!(
                expected_capacity(configured, observed.unit, CASES[index / 2].0)
                    == Some(observed.capacity),
                "configured and measured shm capacity match the exact case"
            );
            configured_sizes.push(configured);
            assert!(
                namespaces.insert(observed.ipc),
                "eight distinct private IPC namespaces"
            );
            measured.push(observed);
        }
        assert!(
            measured[0].capacity == measured[1].capacity && measured[0].capacity >= CONTROL_BYTES,
            "observed comparative omission default"
        );
        eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_effects");
        let mut cases = Vec::new();
        for (case, (name, authored)) in CASES.into_iter().enumerate() {
            let mut containers = Vec::new();
            for (role_index, role) in ["oracle", "rendered"].into_iter().enumerate() {
                let index = 2 * case + role_index;
                let observed = &measured[index];
                effect_shm(&run, index, observed);
                assert!(
                    configured_shm(&run, index, &image) == configured_sizes[index],
                    "stable native shm size after effects"
                );
                containers.push(json!({"role":role,"id":run.ids[index],"name":run.names[index],"owner":run.run,
                    "image_id":image["id"],"wire":if role_index == 0 {"independent_cli"} else {"literal_rendered"},
                    "configured_size_bytes":configured_sizes[index],"filesystem":"tmpfs","mount_access":"rw","ipc_mode":"private",
                    "ipc_namespace":observed.ipc,"statfs_unit":observed.unit,"statfs_blocks":observed.blocks,"capacity_bytes":observed.capacity,
                    "canary":"own_value_retained_after_all_eight_seeds","payload_bytes":if authored.is_some() { observed.capacity } else { CONTROL_BYTES },
                    "write_outcome":if authored.is_some() {"exact_saturation_native_enospc"} else {"three_mib_written_readback"},
                    "running_after":true,"restart_count":0,"oom_killed":false,"cleanup":"absent"}));
            }
            cases.push(json!({"case":name,"authored_size_bytes":authored,"containers":containers}));
        }
        eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_capture");
        let acquisition = acquire_shm(&run, &measured, outer_backend);
        run.finish_borrowed_work();
        (outer, daemon_uid, image, cases, acquisition)
    }));
    let work_elapsed = started.elapsed();
    let before_calls = run.calls.get();
    let before_bytes = run.bytes.get();
    let cleanup_started = Instant::now();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(cleanup_started));
    let (marker, disposition, phase, lookup_failure) = finish_shm_cleanup(
        &mut run,
        diagnostic.selected,
        || eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_cleanup"),
        cleanup_with_phase,
    );
    let cleanup_elapsed = cleanup_started.elapsed();
    terminal_cleanup(&mut run, &owner, disposition);
    if let Some(phase) = phase {
        let row = ShmCleanupRow {
            phase,
            lookup_failure,
        };
        emit_shm_row(format_args!("{row}"), true);
    }
    let result = first_shm_failure(result, marker);
    let (outer, daemon_uid, image, cases, acquisition) =
        require_verified_result(result, disposition);
    let (cleanup_calls, cleanup_bytes) =
        run.begin_borrowed_final(Instant::now(), before_calls, before_bytes);
    assert!(
        !run.image_attempted && run.derived_id.is_none(),
        "borrowed image never owned"
    );
    assert!(
        image_snapshot(&run) == image && outer_context(&run) == outer,
        "unchanged borrowed image and outer"
    );
    let ordinary_elapsed = started.elapsed().saturating_sub(cleanup_elapsed);
    let work_calls = run.calls.get() - cleanup_calls;
    let work_bytes = run.bytes.get() - cleanup_bytes;
    assert!(
        work_calls
            == (if run.lane.starts_with("debian11-") {
                91
            } else {
                90
            }) + 2 * outer_backend.snapshot_extra_calls()
            && work_bytes >= ACQUISITION_BYTES + 1 + 2 * outer_backend.snapshot_extra_bytes()
            && work_bytes <= MAX_BYTES - CLEANUP_BYTES
            && cleanup_calls == OWNER_SLOTS * 9
            && cleanup_bytes <= CLEANUP_BYTES,
        "closed positive shm accounting"
    );
    assert!(
        work_elapsed <= Duration::from_secs(134)
            && ordinary_elapsed <= Duration::from_secs(134)
            && cleanup_elapsed <= Duration::from_secs(46)
            && started.elapsed() <= Duration::from_secs(180),
        "original bounded shm deadline"
    );
    let proof = json!({"schema_version":2,"contract":CONTRACT,"capability_admission":[],"catalogue_admission":false,
        "scope":"explicit_1MiB_2MiB_and_1MiB_plus_byte_private_ipc","context":{
            "candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,
            "rendering_api":run.api,"acquisition_api":if run.lane.starts_with("debian11-") {"1.41"} else {"1.49"},
            "mode":if run.mode == DaemonMode::Rootless {"rootless"} else {"rootful"},
            "docker_package":if run.lane.starts_with("debian11-") {"20.10.5+dfsg1-1+deb11u2"} else {""},
            "fixture_image":run.base,"daemon_uid":daemon_uid,"outer":outer},
        "borrowed_image":{"id":image["id"],"identity":"unchanged","removal":"not_owned"},"cases":cases,
        "acquisition":acquisition,"accounting":{"ordinary_calls":work_calls,"ordinary_bytes":work_bytes,
            "cleanup_calls":cleanup_calls,"cleanup_bytes":cleanup_bytes,"deadline_seconds":180,"cleanup_reserve_seconds":46,
            "ordinary_elapsed_ns":ordinary_elapsed.as_nanos(),"cleanup_elapsed_ns":cleanup_elapsed.as_nanos(),"elapsed_ns":started.elapsed().as_nanos(),
            "initial_context_acquisition":{"max_requests":16,"max_total_bytes":2*1024*1024,"max_elapsed_seconds":15,"accounting":"separate_existing_bound"}},
        "cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    eprintln!("DOCKERLENS_NATIVE_CHECK: shm_size_proof");
    target.publish_before(&proof, run.borrowed_final_cutoff());
}

#[test]
fn shm_measurement_refuses_partial_malformed_and_overflowing_effects() {
    assert!(measurement(b"1048576 4096 256 ipc:[1234]\n").is_some());
    for bytes in [
        b"1048576 4096 256 ipc:[1234]".as_slice(),
        b"1048576 4096 255 ipc:[1234]\n",
        b"1048576 0 256 ipc:[1234]\n",
        b"1048576 4096 256 ipc:[0]\n",
        b"1048576 4096 256 ipc:[+1]\n",
        b"1048576 4096 256 ipc:[01]\n",
        b"1048576 4096 256 ipc:[1234]\nprivate",
        b"1048576 4096 256 ipc:[1234] \n",
        b"9223372036854775808 4096 2251799813685248 ipc:[1234]\n",
    ] {
        assert!(measurement(bytes).is_none());
    }
}

// These are the existing harness images, matched only to select this diagnostic.
const SHM_DIAGNOSTIC_OUTER: &str = "ghcr.io/strukturpiloten/docker-debian-11-conformance-rootless:v1.0.0@sha256:465a5e81602743dd02e764c056d275ab98239c99daac00c9f6b1c2f727b2a9e4";
const SHM_DIAGNOSTIC_FIXTURE: &str = "docker.io/library/busybox:1.37.0@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e";

fn shm_diagnostic_profile(
    lane: &str,
    mode: DaemonMode,
    api: &str,
    engine: &str,
    outer_image: Option<&str>,
    fixture: &str,
    package: Option<&str>,
) -> bool {
    lane == "debian11-rootless"
        && mode == DaemonMode::Rootless
        && api == "1.41"
        && matches!(engine, "20.10.5" | "20.10.5+dfsg1")
        && outer_image == Some(SHM_DIAGNOSTIC_OUTER)
        && fixture == SHM_DIAGNOSTIC_FIXTURE
        && package == Some("20.10.5+dfsg1-1+deb11u2")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShmStartDetail {
    envelope: &'static str,
    report: &'static str,
}

impl std::fmt::Display for ShmStartDetail {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "DOCKERLENS_NATIVE_SHM_PRIVATE_START_DETAIL: envelope={} report={}",
            self.envelope, self.report
        )
    }
}

struct ShmObservation<'a> {
    owner: &'a BoundOuterCleanupOwner,
    selected: bool,
}

impl ShmObservation<'_> {
    fn observe<'a>(
        &'a self,
        run: &'a HealthRun,
        index: usize,
        observation: &'a mut (&'static str, Option<ShmStartDetail>),
    ) -> impl FnOnce(&[u8]) + 'a {
        move |body| {
            let reason = start_reason(body);
            observation.0 = reason;
            if reason == "unknown"
                && index == 7
                && run.attempted[index]
                && run.ids[index].as_deref().is_some_and(identifier)
                && shm_diagnostic_profile(
                    &run.lane,
                    run.mode,
                    &run.api,
                    &run.engine,
                    self.owner.snapshot["image"].as_str(),
                    &run.base,
                    std::env::var("NATIVE_DOCKER_PACKAGE").ok().as_deref(),
                )
            {
                observation.1 = Some(shm_start_detail(body));
            }
        }
    }

    fn start_result(
        &mut self,
        status: u16,
        (reason, detail): (&'static str, Option<ShmStartDetail>),
    ) -> &'static str {
        if let (500, "unknown", Some(detail)) = (status, reason, detail) {
            self.selected = true;
            emit_shm_row(format_args!("{detail}"), true);
        }
        reason
    }

    fn start_row(&self, row: std::fmt::Arguments<'_>) {
        emit_shm_row(row, self.selected);
    }
}

fn emit_shm_row(row: std::fmt::Arguments<'_>, preserve_failure: bool) {
    // Match libtest's existing direct layout without an environment change.
    // Buffered printing writes to libtest memory. Direct printing is fallible
    // and cannot generate a panic ahead of the stock START or replace it later.
    if preserve_failure
        && (std::env::var("RUST_TEST_NOCAPTURE").is_ok_and(|value| value != "0")
            || std::env::args_os().any(|arg| arg == "--no-capture" || arg == "--nocapture"))
    {
        write_shm_direct(std::io::stderr().lock(), row);
    } else {
        eprintln!("{row}");
    }
}

fn write_shm_direct(output: impl std::io::Write, row: std::fmt::Arguments<'_>) {
    let _ = write_shm_optional(output, row);
}

fn write_shm_optional(
    mut output: impl std::io::Write,
    row: std::fmt::Arguments<'_>,
) -> std::io::Result<()> {
    writeln!(output, "{row}")
}

fn shm_start_detail(body: &[u8]) -> ShmStartDetail {
    let unavailable = |envelope| ShmStartDetail {
        envelope,
        report: "unrecognised",
    };
    if body.len() > 8192 {
        return unavailable("oversized");
    }
    if body.iter().all(u8::is_ascii_whitespace) {
        return unavailable("empty");
    }
    let Ok(payload) = pids::unique_json(body) else {
        return unavailable(if serde_json::from_slice::<Value>(body).is_ok() {
            "invalid_shape"
        } else {
            "invalid_json"
        });
    };
    let Some(message) = payload
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("message"))
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty() && text.bytes().all(|b| matches!(b, b' '..=b'~')))
    else {
        return unavailable("invalid_shape");
    };
    ShmStartDetail {
        envelope: "message",
        report: shm_legacy_report(message).unwrap_or("unrecognised"),
    }
}

fn shm_legacy_report(message: &str) -> Option<&'static str> {
    let message = message.strip_suffix(": unknown").unwrap_or(message);
    let (creating, inner) = if let Some(inner) = message.strip_prefix("OCI runtime create failed: ")
    {
        (true, inner)
    } else if let Some(inner) = message.strip_prefix("OCI runtime start failed: ") {
        (false, inner)
    } else {
        return shm_standalone_report(message);
    };
    if !shm_clean_oci_leaf(inner)
        || shm_standalone_report(inner).is_some()
        || matches!(
            inner,
            "cannot start a running process"
                | "cannot start a paused process"
                | "cannot start a stopped process"
                | "cannot start a deleted process"
        )
    {
        return None;
    }
    let start_state = [
        "cannot start a container",
        "cannot start an already running container",
        "container process is already dead",
    ]
    .iter()
    .any(|prefix| inner.starts_with(prefix));
    match (creating, shm_legacy_frame(inner)) {
        (true, Some(("container_linux.go", "starting container process", cause))) => {
            shm_init_report(cause)
        }
        (true, Some(("container_linux.go", "creating new parent process", _))) => {
            Some("oci_create")
        }
        (false, Some(("container_linux.go", "open exec fifo for reading", _))) => Some("oci_start"),
        (_, Some(_)) => None,
        (_, None) if inner.starts_with("mounting ") || shm_looks_like_frame(inner) => None,
        (true, None) if !start_state => Some("oci_create"),
        (false, None) => Some("oci_start"),
        _ => None,
    }
}

fn shm_standalone_report(text: &str) -> Option<&'static str> {
    let named = |prefix| {
        text.strip_prefix(prefix)
            .is_some_and(|tail| !tail.is_empty())
    };
    if !shm_clean_leaf(text) {
        return None;
    }
    if named("Updating join info failed: ") {
        return Some("setup_network");
    }
    // The remaining standalone reports come from the containerd shim.
    if !shm_status_coherent(text) {
        return None;
    }
    if text
        .strip_prefix("failed to mount rootfs component &{")
        .and_then(|fields| fields.split_once("}: "))
        .is_some_and(|(fields, cause)| !fields.is_empty() && !cause.is_empty())
    {
        Some("mount_other")
    } else if [
        "open shim log pipe: ",
        "failed to start io pipe copy: ",
        "failed to retrieve OCI runtime container pid: ",
    ]
    .into_iter()
    .any(named)
    {
        // The PID-file read here follows runc Create, unlike the init socket.
        Some("setup_shim")
    } else {
        None
    }
}

fn shm_init_report(text: &str) -> Option<&'static str> {
    let Some((file, operation, cause)) = shm_legacy_frame(text) else {
        return (!shm_looks_like_frame(text)).then_some("oci_create");
    };
    if file != "process_linux.go" {
        return None;
    }
    match (operation, shm_legacy_frame(cause)) {
        ("container init", Some(("rootfs_linux.go", operation, _))) => {
            let mount = operation
                .strip_prefix("mounting ")
                .and_then(|fields| fields.split_once(" to rootfs at "));
            Some(match mount {
                Some(("\"shm\"", "\"/dev/shm\"")) => "mount_shm",
                Some((source, destination))
                    if shm_mount_field(source) && shm_mount_field(destination) =>
                {
                    "mount_other"
                }
                _ => "oci_create",
            })
        }
        // The private fixture has NEWNS, so rc93 sets cgroups in procHooks.
        (
            "container init",
            Some(("process_linux.go", "setting cgroup config for procHooks process", _)),
        ) => Some("setup_cgroup"),
        (_, Some(_)) => None,
        (_, None) if shm_looks_like_frame(cause) => None,
        ("starting init process command", None) => Some("init_spawn"),
        ("getting the final child's pid from pipe", None) => Some(match cause {
            "EOF" | "unexpected EOF" => "final_pid_eof",
            "read init-p: connection reset by peer" => "final_pid_reset",
            _ => "final_pid_read",
        }),
        ("applying cgroup configuration for process", None) => Some("setup_cgroup"),
        (
            "setting cgroup config for ready process"
            | "setting cgroup config for procHooks process",
            None,
        ) => None,
        ("creating network interfaces", None) => Some("setup_network"),
        (_, None) => Some("oci_create"),
    }
}

fn shm_mount_field(field: &str) -> bool {
    field
        .strip_prefix('"')
        .and_then(|field| field.strip_suffix('"'))
        .is_some_and(|field| !field.is_empty() && !field.contains(['"', '\\']))
}

fn shm_looks_like_frame(text: &str) -> bool {
    text.split_once(':')
        .is_some_and(|(path, _)| path.ends_with(".go"))
}

fn shm_legacy_frame(message: &str) -> Option<(&str, &str, &str)> {
    let (path, rest) = message.split_once(':')?;
    let (line, rest) = rest.split_once(": ")?;
    let (operation, cause) = rest.split_once(" caused: ")?;
    let file = path.rsplit('/').next()?;
    (path.len() <= 512
        && file.ends_with(".go")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+~".contains(&b))
        && (1..=6).contains(&line.len())
        && !line.starts_with('0')
        && line.bytes().all(|b| b.is_ascii_digit())
        && !operation.is_empty()
        && !cause.is_empty())
    .then_some((file, operation, cause))
}

fn shm_clean_oci_leaf(text: &str) -> bool {
    shm_clean_leaf(text) && shm_status_coherent(text)
}

fn shm_status_coherent(text: &str) -> bool {
    // At HTTP 500, refuse the containerd reports the pinned daemon maps to 400.
    let lower = text.to_ascii_lowercase();
    let command_missing = lower.contains(SHM_COMMAND[0])
        && [
            "executable file not found",
            "no such file or directory",
            "system cannot find the file specified",
            "failed to run runc create/exec call",
        ]
        .iter()
        .any(|phrase| lower.contains(phrase));
    !command_missing && !lower.contains("permission denied") && !lower.contains("not a directory")
}

fn shm_clean_leaf(text: &str) -> bool {
    // Check named phase tokens only at delimiters outside quoted fields.
    let mut at_boundary = true;
    let mut quoted = false;
    let mut escaped = false;
    let mut terminals = 0;
    for (offset, byte) in text.bytes().enumerate() {
        if at_boundary && !quoted {
            let part = &text[offset..];
            if [
                "OCI runtime create failed:",
                "OCI runtime start failed:",
                "failed to create task for container:",
                "failed to create shim task:",
                "runc create failed:",
                "runc start failed:",
                "rpc error: code = ",
                "unable to spawn stage-",
                "can't get final child's PID from pipe",
                "nsenter:",
            ]
            .iter()
            .any(|prefix| part.starts_with(prefix))
                || part == "unknown"
            {
                return false;
            }
            let term = part.split_once(": ").map_or(part, |(term, _)| term);
            terminals += usize::from(matches!(
                term,
                "resource temporarily unavailable"
                    | "EAGAIN"
                    | "operation not permitted"
                    | "permission denied"
                    | "invalid argument"
                    | "no such file or directory"
                    | "no space left on device"
                    | "EOF"
                    | "unexpected EOF"
                    | "connection reset by peer"
            ));
        }
        if escaped {
            escaped = false;
        } else if byte == b'\\' && quoted {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        }
        at_boundary = !quoted && byte == b' ' && text[..offset].ends_with(':');
    }
    !text.is_empty() && !quoted && terminals <= 1
}

struct ShmCleanupRow {
    phase: CleanupPhase,
    lookup_failure: Option<NofileLookupFailure>,
}

impl std::fmt::Display for ShmCleanupRow {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "DOCKERLENS_NATIVE_SHM_CLEANUP_REFUSAL: phase={}",
            self.phase.name()
        )?;
        if self.phase == CleanupPhase::LookupName
            && let Some(
                band @ (NofileLookupFailure::StdoutLimit
                | NofileLookupFailure::StderrLimit
                | NofileLookupFailure::BothLimits
                | NofileLookupFailure::Process
                | NofileLookupFailure::HttpFrame
                | NofileLookupFailure::HttpStatus
                | NofileLookupFailure::Json),
            ) = self.lookup_failure
        {
            write!(out, " lookup_failure={}", band.name())?;
        }
        Ok(())
    }
}

fn finish_shm_cleanup(
    run: &mut HealthRun,
    selected: bool,
    marker: impl FnOnce(),
    cleanup: impl FnOnce(&mut HealthRun) -> (CleanupDisposition, Option<CleanupPhase>),
) -> (
    std::thread::Result<()>,
    CleanupDisposition,
    Option<CleanupPhase>,
    Option<NofileLookupFailure>,
) {
    // The owner is already bound. Contain a failed stock marker write so the
    // original cleanup still runs once and its disposition governs the handoff.
    let marker = std::panic::catch_unwind(std::panic::AssertUnwindSafe(marker));
    let original = if selected {
        run.nofile_command_observation
            .replace(NofileCommandObservation::default())
    } else {
        None
    };
    let (disposition, phase) =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cleanup(run)))
            .unwrap_or((CleanupDisposition::OuterTeardownRequired, None));
    if !selected {
        return (marker, disposition, None, None);
    }
    let observation = std::mem::replace(&mut run.nofile_command_observation, original);
    if disposition != CleanupDisposition::OuterTeardownRequired {
        return (marker, disposition, None, None);
    }
    let lookup_failure = if phase == Some(CleanupPhase::LookupName) {
        observation.and_then(|observation| observation.first_lookup_failure.get())
    } else {
        None
    };
    (marker, disposition, phase, lookup_failure)
}

fn first_shm_failure<T>(
    work: std::thread::Result<T>,
    marker: std::thread::Result<()>,
) -> std::thread::Result<T> {
    work.and_then(|value| marker.map(|()| value))
}

#[test]
fn shm_private_start_detail_distinguishes_legacy_reports() {
    let parent =
        "/build/runc/libcontainer/container_linux.go:377: starting container process caused: ";
    let frame = |line: u32, operation: &str, cause: &str| {
        format!("{parent}process_linux.go:{line}: {operation} caused: {cause}")
    };
    let create = |inner: &str| format!("OCI runtime create failed: {inner}: unknown");
    let start = |inner: &str| format!("OCI runtime start failed: {inner}: unknown");
    let pid = |cause| frame(352, "getting the final child's pid from pipe", cause);
    let spawn = frame(
        320,
        "starting init process command",
        "fork/exec /proc/self/exe: resource temporarily unavailable",
    );
    let mount = |target: &str| {
        frame(
            495,
            "container init",
            &format!(
                "rootfs_linux.go:76: mounting \"shm\" to rootfs at \"{target}\" caused: mount through procfd: operation not permitted"
            ),
        )
    };
    let body = |message: &str| serde_json::to_vec(&json!({"message":message})).unwrap();
    let cases = [
        (create(&spawn), "init_spawn"),
        (create(&frame(320, "starting init process command", "unfamiliar")), "init_spawn"),
        (create(&pid("EOF")), "final_pid_eof"),
        (create(&pid("unexpected EOF")), "final_pid_eof"),
        (create(&pid("read init-p: connection reset by peer")), "final_pid_reset"),
        (create(&pid("unfamiliar")), "final_pid_read"),
        (create(&mount("/dev/shm")), "mount_shm"),
        (create(&mount("/dev/shm-other")), "mount_other"),
        (create(&mount("/network OCI runtime start failed: pids.max")), "mount_other"),
        (create(&frame(340, "applying cgroup configuration for process", "unfamiliar")), "setup_cgroup"),
        (create(&frame(377, "creating network interfaces", "unfamiliar")), "setup_network"),
        ("mounting shm tmpfs: operation not permitted".into(), "unrecognised"),
        ("Updating join info failed: unfamiliar".into(), "setup_network"),
        ("open shim log pipe: unfamiliar".into(), "setup_shim"),
        ("open shim log pipe: permission denied".into(), "unrecognised"),
        ("mounting shm tmpfs: permission denied".into(), "unrecognised"),
        ("Updating join info failed: not a directory".into(), "setup_network"),
        (
            "failed to mount rootfs component &{bind /fixture [rbind]}: not a directory".into(),
            "unrecognised",
        ),
        ("failed to retrieve OCI runtime container pid: EOF: unknown".into(), "setup_shim"),
        ("failed to mount rootfs component &{bind /fixture [rbind]}: operation not permitted: unknown".into(), "mount_other"),
        (start("container_linux.go:338: open exec fifo for reading caused: unfamiliar"), "oci_start"),
        (start("cannot start a container that has stopped"), "oci_start"),
        (create("unable to retrieve OCI runtime error (open /path/to/log: no such file or directory): runc did not terminate successfully: exit status 1"), "oci_create"),
        (create("resource temporarily unavailable"), "oci_create"),
        (create("unrecognised report about a mount"), "oci_create"),
        (start(&spawn), "unrecognised"),
        (start(&pid("EOF")), "unrecognised"),
        (start(&mount("/dev/shm")), "unrecognised"),
        (create("container_linux.go:338: open exec fifo for reading caused: unfamiliar"), "unrecognised"),
        (create("cannot start a container that has stopped"), "unrecognised"),
        (create("failed to mount rootfs component &{bind /fixture [rbind]}: operation not permitted"), "unrecognised"),
        (create("mounting shm tmpfs: operation not permitted"), "unrecognised"),
        (create(&mount("/dev/shm").replace("operation not permitted", "permission denied")), "unrecognised"),
        (create(&mount("/dev/shm").replace("operation not permitted", "not a directory")), "unrecognised"),
        (create(&spawn.replace("process_linux.go", "rootfs_linux.go")), "unrecognised"),
        (create(&format!("{parent}{}", pid("EOF"))), "unrecognised"),
        (create("process_linux.go:352: getting the final child's pid from pipe caused: EOF"), "unrecognised"),
        (create("rpc error: code = Unavailable desc = OCI runtime start failed: arbitrary text"), "unrecognised"),
        (create("OCI runtime create failed: twice"), "unrecognised"),
        (create("runc create failed: unable to spawn stage-2: Resource temporarily unavailable"), "unrecognised"),
        (create("unfamiliar: unknown"), "unrecognised"),
        (create(&pid("EOF: connection reset by peer")), "unrecognised"),
        ("failed to create task for container: failed to create shim task: OCI runtime start failed: arbitrary text".into(), "unrecognised"),
        ("read init-p: EOF".into(), "unrecognised"),
        ("nsexec: unable to fork: child_func: Resource temporarily unavailable".into(), "unrecognised"),
        ("the mount path contained fork and cgroup".into(), "unrecognised"),
    ];
    for (message, report) in cases {
        let detail = shm_start_detail(&body(&message));
        assert_eq!(detail.envelope, "message");
        assert_eq!(detail.report, report);
        let line = detail.to_string();
        assert!(line.len() <= 128 && !line.contains("/build/"));
    }

    for (line, operation, report) in [
        (
            402,
            "setting cgroup config for ready process",
            "unrecognised",
        ),
        (
            458,
            "setting cgroup config for procHooks process",
            "setup_cgroup",
        ),
    ] {
        let nested = frame(
            495,
            "container init",
            &format!("process_linux.go:{line}: {operation} caused: unfamiliar"),
        );
        assert_eq!(shm_start_detail(&body(&create(&nested))).report, report);
        assert_eq!(
            shm_start_detail(&body(&start(&nested))).report,
            "unrecognised"
        );
        let direct = frame(line, operation, "unfamiliar");
        assert_eq!(
            shm_start_detail(&body(&create(&direct))).report,
            "unrecognised"
        );
    }
    let apply = frame(
        340,
        "applying cgroup configuration for process",
        "unfamiliar",
    );
    assert_eq!(
        shm_start_detail(&body(&start(&apply))).report,
        "unrecognised"
    );
    let wrong_apply = frame(
        495,
        "container init",
        "process_linux.go:340: applying cgroup configuration for process caused: unfamiliar",
    );
    assert_eq!(
        shm_start_detail(&body(&create(&wrong_apply))).report,
        "unrecognised"
    );

    for state in ["running", "paused", "stopped", "deleted"] {
        let state = format!("cannot start a {state} process");
        for message in [&state, &create(&state), &start(&state)] {
            assert_eq!(shm_start_detail(&body(message)).report, "unrecognised");
        }
    }
    for reason in [
        "executable file not found",
        "no such file or directory",
        "system cannot find the file specified",
        "failed to run runc create/exec call",
    ] {
        let message = format!("exec sleep: {reason}");
        for report in [
            create(&message),
            start(&message),
            format!("open shim log pipe: {message}"),
        ] {
            assert_eq!(shm_start_detail(&body(&report)).report, "unrecognised");
        }
        let daemon = format!("Updating join info failed: {message}");
        assert_eq!(shm_start_detail(&body(&daemon)).report, "setup_network");
    }
    assert_eq!(
        shm_start_detail(&body(
            "failed to retrieve OCI runtime container pid: open shim-id: no such file or directory"
        ))
        .report,
        "setup_shim"
    );

    // The most specific launch classification can already have a stock reason.
    // The path selected for extra output remains exactly 500 with stock unknown.
    assert_eq!(start_reason(&body(&create(&spawn))), "resource_unavailable");
    assert_eq!(start_reason(&body(&create(&pid("EOF")))), "unknown");
    assert_eq!(
        start_reason(&body(&create(&mount("/dev/shm")))),
        "operation_not_permitted"
    );
}

#[test]
fn shm_private_start_detail_preserves_envelope_and_scope_bounds() {
    for (body, envelope) in [
        (&b" \n\t"[..], "empty"),
        (&br#"{"message":"x"}{}"#[..], "invalid_json"),
        (&br#"{"message":"x","message":"y"}"#[..], "invalid_shape"),
        (&br#"{"message":"x","extra":0}"#[..], "invalid_shape"),
        (&br#"{"message":false}"#[..], "invalid_shape"),
        (&br#"{"message":"x\ny"}"#[..], "invalid_shape"),
        (&br#"{"message":"\u00e9"}"#[..], "invalid_shape"),
        (&br#"{"message":" "}"#[..], "invalid_shape"),
    ] {
        assert_eq!(
            shm_start_detail(body),
            ShmStartDetail {
                envelope,
                report: "unrecognised"
            }
        );
    }
    let mut at_limit = br#"{"message":"opaque"}"#.to_vec();
    at_limit.resize(8192, b' ');
    assert_eq!(shm_start_detail(&at_limit).envelope, "message");
    at_limit.push(b' ');
    assert_eq!(shm_start_detail(&at_limit).envelope, "oversized");

    let pkg = Some("20.10.5+dfsg1-1+deb11u2");
    let outer = Some(SHM_DIAGNOSTIC_OUTER);
    let base = SHM_DIAGNOSTIC_FIXTURE;
    let lane = "debian11-rootless";
    let mode = DaemonMode::Rootless;
    for engine in ["20.10.5", "20.10.5+dfsg1"] {
        assert!(shm_diagnostic_profile(
            lane, mode, "1.41", engine, outer, base, pkg
        ));
    }
    let wrong_tag = SHM_DIAGNOSTIC_OUTER.replace("v1.0.0@", "v1.0.1@");
    let wrong_digest = format!("{}0", SHM_DIAGNOSTIC_OUTER.strip_suffix('4').unwrap());
    for (lane, mode, api, engine, outer, base, pkg) in [
        (
            "upstream-rootless",
            mode,
            "1.41",
            "20.10.5",
            outer,
            base,
            pkg,
        ),
        (
            lane,
            DaemonMode::Rootful,
            "1.41",
            "20.10.5",
            outer,
            base,
            pkg,
        ),
        (lane, mode, "1.40", "20.10.5", outer, base, pkg),
        (lane, mode, "1.41", "20.10.50", outer, base, pkg),
        (
            lane,
            mode,
            "1.41",
            "20.10.5",
            Some(wrong_tag.as_str()),
            base,
            pkg,
        ),
        (
            lane,
            mode,
            "1.41",
            "20.10.5",
            Some(wrong_digest.as_str()),
            base,
            pkg,
        ),
        (lane, mode, "1.41", "20.10.5", outer, "busybox:1.37.0", pkg),
        (lane, mode, "1.41", "20.10.5", outer, base, None),
        (
            lane,
            mode,
            "1.41",
            "20.10.5",
            outer,
            base,
            Some("20.10.5+dfsg1-1+deb11u4"),
        ),
    ] {
        assert!(!shm_diagnostic_profile(
            lane, mode, api, engine, outer, base, pkg
        ));
    }

    let owner = BoundOuterCleanupOwner {
        snapshot: json!({"image":SHM_DIAGNOSTIC_OUTER}),
    };
    let mut observation = ShmObservation {
        owner: &owner,
        selected: false,
    };
    let detail = Some(shm_start_detail(b"{}"));
    for (status, reason, detail) in [
        (204, "unknown", detail),
        (400, "unknown", detail),
        (500, "resource_unavailable", detail),
        (500, "unknown", None),
    ] {
        assert_eq!(observation.start_result(status, (reason, detail)), reason);
        assert!(!observation.selected);
    }
    let mut run = super::default_effect::allowlist_fixture(lane);
    run.attempted = vec![true; OWNER_SLOTS];
    run.ids = vec![None; OWNER_SLOTS];
    for index in [6, 7] {
        let mut result = ("unknown", None);
        observation.observe(&run, index, &mut result)(br#"{"message":"open shim log pipe: EOF"}"#);
        assert_eq!(result, ("unknown", None));
    }
    assert_eq!(
        observation.start_result(500, ("unknown", detail)),
        "unknown"
    );
    assert!(observation.selected);
}

#[test]
fn shm_private_cleanup_preserves_first_failure_with_marker_and_writer_errors() {
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let status = 500;
    let exhausted = std::panic::catch_unwind(|| {
        let detail = shm_start_detail(br#"{"message":"opaque"}"#);
        write_shm_direct(Closed, format_args!("{detail}"));
        write_shm_direct(Closed, format_args!("DOCKERLENS_NATIVE_SHM_START: case=one_mib_plus_byte role=rendered status={status} reason=unknown"));
        assert_shm_started(status);
    })
    .unwrap_err();
    assert_eq!(
        exhausted.downcast_ref::<&str>().copied(),
        Some("shm START requires HTTP 204")
    );

    let owner = BoundOuterCleanupOwner {
        snapshot: json!({}),
    };
    for (marker_fails, phase, cleanup_unwinds) in [
        (false, Some(CleanupPhase::LookupName), false),
        (true, Some(CleanupPhase::IdOwnership), false),
        (true, None, true),
    ] {
        let mut run = super::default_effect::allowlist_fixture("debian11-rootless");
        run.cleaned = false;
        run.cleanup_delegated = true;
        run.nofile_command_observation = Some(NofileCommandObservation::default());
        run.nofile_command_observation
            .as_ref()
            .unwrap()
            .first_lookup_failure
            .set(Some(NofileLookupFailure::Process));
        let original = std::panic::catch_unwind(|| {
            assert_shm_started(500);
            7
        });
        let calls = Cell::new(0);
        let (marker, disposition, found, lookup) = finish_shm_cleanup(
            &mut run,
            true,
            || {
                if marker_fails {
                    write_shm_optional(Closed, format_args!("test cleanup marker")).unwrap();
                }
            },
            |run| {
                calls.set(calls.get() + 1);
                assert!(!run.owns_drop_cleanup());
                let observer = run.nofile_command_observation.as_ref().unwrap();
                assert_eq!(observer.first_lookup_failure.get(), None);
                if cleanup_unwinds {
                    panic!("test cleanup panic");
                }
                // A band must never annotate a different first phase.
                observer
                    .first_lookup_failure
                    .set(Some(NofileLookupFailure::StdoutLimit));
                (CleanupDisposition::OuterTeardownRequired, phase)
            },
        );
        assert_eq!(calls.get(), 1);
        assert!(disposition == CleanupDisposition::OuterTeardownRequired);
        assert_eq!(found, phase);
        assert_eq!(
            lookup,
            if phase == Some(CleanupPhase::LookupName) {
                Some(NofileLookupFailure::StdoutLimit)
            } else {
                None
            }
        );
        assert_eq!(
            run.nofile_command_observation
                .as_ref()
                .unwrap()
                .first_lookup_failure
                .get(),
            Some(NofileLookupFailure::Process)
        );
        terminal_cleanup(&mut run, &owner, disposition);
        if let Some(phase) = found {
            let row = ShmCleanupRow {
                phase,
                lookup_failure: lookup,
            };
            assert!(write_shm_optional(Closed, format_args!("{row}")).is_err());
            // With --show-output or --no-capture this exercises the actual
            // libtest buffered or direct writer using just synthetic custody.
            emit_shm_row(format_args!("{row}"), true);
        }
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            require_verified_result(first_shm_failure(original, marker), disposition)
        }))
        .unwrap_err();
        assert_eq!(
            first.downcast_ref::<&str>().copied(),
            Some("shm START requires HTTP 204")
        );
        assert!(run.cleaned && !run.owns_drop_cleanup());
    }

    // The real cleanup planner has nothing to issue for this unattempted ledger.
    let mut run = super::default_effect::allowlist_fixture("debian11-rootless");
    run.cleaned = false;
    run.cleanup_delegated = true;
    let (marker, disposition, phase, lookup) =
        finish_shm_cleanup(&mut run, true, || {}, cleanup_with_phase);
    assert!(phase.is_none() && lookup.is_none() && run.nofile_command_observation.is_none());
    terminal_cleanup(&mut run, &owner, disposition);
    assert_eq!(
        require_verified_result(first_shm_failure(Ok(7), marker), disposition),
        7
    );

    // A real name lookup that exhausts admission before capture latches the
    // phase but cannot supply a concrete band or issue a command.
    run.attempted[0] = true;
    run.calls.set(MAX_CALLS);
    let (marker, disposition, phase, lookup) =
        finish_shm_cleanup(&mut run, true, || {}, cleanup_with_phase);
    assert!(marker.is_ok() && disposition == CleanupDisposition::OuterTeardownRequired);
    assert_eq!(phase, Some(CleanupPhase::LookupName));
    assert_eq!(lookup, Some(NofileLookupFailure::BeforeCapture));
    assert_eq!(run.calls.get(), MAX_CALLS);
    assert_eq!(
        ShmCleanupRow {
            phase: phase.unwrap(),
            lookup_failure: lookup
        }
        .to_string(),
        "DOCKERLENS_NATIVE_SHM_CLEANUP_REFUSAL: phase=lookup_name"
    );
    run.attempted[0] = false;

    for verify_absent in [true, false] {
        let mut run = super::default_effect::allowlist_fixture("debian11-rootless");
        run.cleaned = false;
        run.cleanup_delegated = true;
        let calls = Cell::new(0);
        let (marker, disposition, phase, lookup) = finish_shm_cleanup(
            &mut run,
            false,
            || panic!("original cleanup marker failure"),
            |run| {
                calls.set(calls.get() + 1);
                if verify_absent {
                    cleanup_with_phase(run)
                } else {
                    panic!("later cleanup failure");
                }
            },
        );
        assert_eq!(calls.get(), 1);
        assert!(phase.is_none() && lookup.is_none());
        assert_eq!(
            disposition == CleanupDisposition::VerifiedAbsent,
            verify_absent
        );
        terminal_cleanup(&mut run, &owner, disposition);
        let advanced = Cell::new(false);
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            require_verified_result(first_shm_failure(Ok(7), marker), disposition);
            advanced.set(true);
        }))
        .unwrap_err();
        assert_eq!(
            failure.downcast_ref::<&str>().copied(),
            Some("original cleanup marker failure")
        );
        assert!(!advanced.get() && run.cleaned && !run.owns_drop_cleanup());
    }

    let (_, disposition, phase, lookup) = finish_shm_cleanup(
        &mut run,
        false,
        || {},
        |run| {
            assert!(run.nofile_command_observation.is_none());
            (
                CleanupDisposition::OuterTeardownRequired,
                Some(CleanupPhase::LookupName),
            )
        },
    );
    assert!(disposition == CleanupDisposition::OuterTeardownRequired);
    assert!(phase.is_none() && lookup.is_none());
}

#[test]
fn shm_private_cleanup_row_allows_only_the_first_lookup_band() {
    let phases = [
        CleanupPhase::LookupName,
        CleanupPhase::NameOwnership,
        CleanupPhase::IdOwnership,
        CleanupPhase::Delete,
        CleanupPhase::PostDeleteIdAbsence,
        CleanupPhase::PostDeleteNameAbsence,
        CleanupPhase::ReadbackIdAbsence,
        CleanupPhase::ReadbackNameAbsence,
    ];
    let bands = [
        (NofileLookupFailure::StdoutLimit, true),
        (NofileLookupFailure::StderrLimit, true),
        (NofileLookupFailure::BothLimits, true),
        (NofileLookupFailure::Process, true),
        (NofileLookupFailure::HttpFrame, true),
        (NofileLookupFailure::HttpStatus, true),
        (NofileLookupFailure::Json, true),
        (NofileLookupFailure::BeforeCapture, false),
        (NofileLookupFailure::CaptureIncomplete, false),
    ];
    for phase in phases {
        let prefix = format!(
            "DOCKERLENS_NATIVE_SHM_CLEANUP_REFUSAL: phase={}",
            phase.name()
        );
        assert_eq!(
            ShmCleanupRow {
                phase,
                lookup_failure: None
            }
            .to_string(),
            prefix
        );
        for (band, allowed) in bands {
            let row = ShmCleanupRow {
                phase,
                lookup_failure: Some(band),
            };
            let mut output = Vec::new();
            write_shm_optional(&mut output, format_args!("{row}")).unwrap();
            let expected = if phase == CleanupPhase::LookupName && allowed {
                format!("{prefix} lookup_failure={}\n", band.name())
            } else {
                format!("{prefix}\n")
            };
            assert_eq!(output, expected.as_bytes());
            assert!(output.len() <= 129);
        }
    }
}
