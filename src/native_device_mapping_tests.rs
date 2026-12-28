//! Device mapping configured retention and bounded read source; never admission.
use super::*;
use crate::target::{DeviceMapping, DevicePermissions, WorkingDirectory};
use sha2::{Digest, Sha256};

const CONTRACT: &str = "device-mapping-v1";
const REFUSAL_CONTRACT: &str = "device-mapping-refusal-v1";
const FILENAME: &str = "device-mapping-v1.json";
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";
const REFUSAL_ERROR_LIMIT: usize = 8192;
const PROCESS: &str = "test \"$$\" = 1 || exit 61; while :; do sleep 1; done";
// Read only the held descriptor. Compare its inode with the nonsymlink target
// before and after the bounded read; all failures propagate through docker exec.
const OBSERVE: &str = r#"set -eu; LC_ALL=C; export LC_ALL; umask 077
p=/dev/native-null; f=/tmp/dl-device-read
test ! -L /dev/null; test -c /dev/null
test ! -L "$p"; test -c "$p"
printf 'source '; stat -c '%t %T' /dev/null
printf 'target '; stat -c '%d %i %t %T' "$p"
exec 3<"$p"
test "$p" -ef "/proc/$$/fd/3"; test -c "/proc/$$/fd/3"
printf 'opened '; stat -L -c '%d %i %t %T' "/proc/$$/fd/3"
test ! -e "$f"; test ! -L "$f"; set -C
: >"$f"; set +C
dd bs=1 count=1 <&3 >"$f" 2>/dev/null
printf 'read '; wc -c <"$f"
test ! -L "$p"; test -c "$p"; test "$p" -ef "/proc/$$/fd/3"
printf 'after '; stat -c '%d %i %t %T' "$p"
rm "$f"; exec 3<&-"#;
const ORDINARY_ENVELOPE: usize = 65_550 + 8192;
const CLEANUP_ENVELOPE: usize = 8192 + 2048;

fn mapping() -> Value {
    json!([{"PathOnHost":"/dev/null","PathInContainer":"/dev/native-null","CgroupPermissions":"r"}])
}

fn authored(run: &HealthRun, index: usize) -> Value {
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
            ["sh", "-c", PROCESS]
                .map(|v| Argument::new(v.as_bytes().to_vec()).unwrap())
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings: ContainerSettings {
            labels: vec![
                ContainerLabel::new(OWNER.as_bytes().to_vec(), run.run.as_bytes().to_vec())
                    .unwrap(),
            ],
            devices: vec![DeviceMapping {
                host_path: WorkingDirectory::new(b"/dev/null".to_vec()).unwrap(),
                container_path: WorkingDirectory::new(b"/dev/native-null".to_vec()).unwrap(),
                permissions: DevicePermissions {
                    read: true,
                    write: false,
                    create: false,
                },
            }],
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
    // Literal expectation authored independently from both renderer and decoder.
    assert!(
        request
            == json!({"method":"POST","path":format!("/v{}/containers/create?name={}",run.api,run.names[index]),
        "body":{"Image":run.base,"Cmd":["sh","-c",PROCESS],"Labels":{(OWNER):run.run},
        "HostConfig":{"Devices":[{"PathOnHost":"/dev/null","PathInContainer":"/dev/native-null","CgroupPermissions":"r"}]}}}),
        "independent complete device request literal"
    );
    request
}

fn create_device(run: &mut HealthRun, index: usize) {
    assert!(
        run.inspect(&run.names[index], false).0 == 404,
        "fresh device name"
    );
    let request = if index == 1 {
        Some(authored(run, index))
    } else {
        None
    };
    // Publish mutation liability before either actual create attempt.
    run.attempted[index] = true;
    if let Some(request) = request {
        let (status, value) = run.api(
            "POST",
            request["path"].as_str().unwrap(),
            Some(&request["body"]),
            false,
        );
        assert!(
            status == 201 && (value["Warnings"].is_null() || value["Warnings"] == json!([])),
            "known device create ID"
        );
        bind(
            run,
            index,
            value["Id"]
                .as_str()
                .unwrap_or_else(|| panic!("canonical device create ID")),
        );
    } else {
        let bytes = docker(
            run,
            &[
                "create".into(),
                "--name".into(),
                run.names[index].clone(),
                "--label".into(),
                format!("{OWNER}={}", run.run),
                "--device".into(),
                "/dev/null:/dev/native-null:r".into(),
                run.base.clone(),
                "sh".into(),
                "-c".into(),
                PROCESS.into(),
            ],
        );
        let id = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("closed device CLI ID"));
        bind(run, index, id);
    }
}

fn inspect_configured(run: &HealthRun, index: usize, image: &Value) -> Value {
    let id = run.ids[index].as_ref().unwrap();
    let (status, value) = run.inspect(id, false);
    assert!(
        status == 200
            && owned(run, &value, index, Some(id))
            && value["Image"] == image["id"]
            && value["Config"]["Cmd"] == json!(["sh", "-c", PROCESS])
            && (value["Config"]["Entrypoint"].is_null()
                || value["Config"]["Entrypoint"] == json!([]))
            && value["HostConfig"]["Devices"] == mapping()
            && value["HostConfig"]["Privileged"] == false
            && (value["HostConfig"]["CapAdd"].is_null()
                || value["HostConfig"]["CapAdd"] == json!([]))
            && (value["HostConfig"]["CapDrop"].is_null()
                || value["HostConfig"]["CapDrop"] == json!([]))
            && value["Mounts"].as_array().is_some_and(Vec::is_empty)
            && value["RestartCount"] == 0
            && value["State"]["OOMKilled"] == false
            && value["State"]["Restarting"] == false
            && value["State"]["Paused"] == false
            && value["State"]["Dead"] == false,
        "owned exact device configuration"
    );
    value
}

fn configured(run: &HealthRun, index: usize, image: &Value, live: bool) -> Value {
    let value = inspect_configured(run, index, image);
    assert!(
        value["State"]["Running"] == live
            && value["State"]["Error"] == ""
            && value["State"]["ExitCode"] == 0
            && if live {
                value["State"]["Status"] == "running"
                    && value["State"]["Pid"].as_u64().is_some_and(|n| n > 0)
            } else {
                value["State"]["Status"] == "created"
                    && value["State"]["Pid"] == 0
                    && value["State"]["StartedAt"] == ZERO_TIME
                    && value["State"]["FinishedAt"] == ZERO_TIME
            },
        "exact device running disposition"
    );
    value
}

fn refusal_profile(lane: &str, engine: &str, api: &str, mode: DaemonMode, uid: u32) -> bool {
    (lane, engine, api, mode, uid)
        == (
            "upstream-rootless",
            "29.8.1",
            "1.56",
            DaemonMode::Rootless,
            1000,
        )
}

fn proc_fd(path: &str) -> bool {
    let decimal = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if let Some(fd) = path
        .strip_prefix("/proc/thread-self/fd/")
        .or_else(|| path.strip_prefix("/proc/self/fd/"))
    {
        return decimal(fd);
    }
    path.strip_prefix("/proc/self/task/")
        .and_then(|task| task.split_once("/fd/"))
        .is_some_and(|(task, fd)| decimal(task) && decimal(fd))
}

// Same pinned frames as the separately reviewed diagnostic. The exception
// needs the single exact mount leaf, with no arbitrary cause or outer warning.
fn bind_refusal(text: &str) -> Option<String> {
    if text.len() > REFUSAL_ERROR_LIMIT
        || !text.bytes().all(|byte| matches!(byte, b'\n' | b' '..=b'~'))
    {
        return None;
    }
    let mut lines = text.strip_suffix('\n').unwrap_or(text).split('\n');
    let mut message = lines.next()?.to_owned();
    for line in lines {
        let prior = message.trim_end_matches(' ');
        let line = line.trim_start_matches(' ');
        if !prior.ends_with(':') || line.is_empty() {
            return None;
        }
        message.truncate(prior.len());
        message.push(' ');
        message.push_str(line);
    }
    let body = message
        .strip_prefix("failed to create task for container: ")
        .unwrap_or(&message);
    let body = body
        .strip_prefix("failed to create shim task: ")
        .unwrap_or(body);
    let body = body.strip_prefix(concat!(
        "OCI runtime create failed: runc create failed: ",
        "unable to start container process: error during container init: ",
        "configuring container /dev: error creating device nodes: ",
        "mount src=/dev/native-null, dst="
    ))?;
    let body = body.strip_suffix('.').unwrap_or(body);
    let body = body.strip_suffix(": unknown").unwrap_or(body);
    let bind = body
        .strip_suffix(": no such file or directory")?
        .strip_suffix(", flags=MS_BIND")?;
    let (destination, target) = bind.split_once(", dstFd=")?;
    (destination.starts_with('/')
        && destination.ends_with("/dev/native-null")
        && destination
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        && proc_fd(target))
    .then_some(message)
}

fn cli_refusal(capture: &NativeCommandCapture, id: &str) -> Option<String> {
    if capture.status.code() != Some(1) || !capture.output.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(&capture.error)
        .ok()?
        .strip_suffix('\n')?;
    let (message, trailer) = text.rsplit_once('\n')?;
    let trailer = trailer.strip_prefix("Error: ").unwrap_or(trailer);
    if trailer.strip_prefix("failed to start containers: ")? != id {
        return None;
    }
    bind_refusal(message.strip_prefix("Error response from daemon: ")?)
}

fn api_refusal(capture: &NativeCommandCapture) -> Option<String> {
    if !capture.status.success() || !capture.error.is_empty() {
        return None;
    }
    // Pinned Moby maps this ENOENT text to the InvalidParameter START reply.
    let body = capture.output.strip_suffix(b"\n400")?;
    if body.len() > REFUSAL_ERROR_LIMIT {
        return None;
    }
    // The pinned server emits only the literal message key. Decode the
    // JSON string after isolating it so duplicate or extra keys cannot hide.
    let message = body.trim_ascii().strip_prefix(b"{")?.strip_suffix(b"}")?;
    let message = message.trim_ascii_start().strip_prefix(br#""message""#)?;
    let message = message.trim_ascii_start().strip_prefix(b":")?;
    bind_refusal(&serde_json::from_slice::<String>(message).ok()?)
}

enum DeviceStart {
    Running,
    Refused(String),
}

fn device_start(run: &HealthRun, index: usize, expect_refusal: bool) -> DeviceStart {
    let id = run.ids[index].as_ref().unwrap();
    if index == 0 {
        let args = docker_args(run, &["start".into(), id.clone()]);
        let (command, elevated) = run.outer_command(&args);
        let capture = run.capture_process(
            || {
                let mut timer = run.timer(false, elevated);
                timer.args(command);
                timer
            },
            None,
            false,
        );
        if expect_refusal && let Some(message) = cli_refusal(&capture, id) {
            return DeviceStart::Refused(message);
        }
        assert!(
            capture.require_success() == format!("{id}\n").as_bytes(),
            "exact started CLI ID"
        );
    } else {
        let path = format!("/v{}/containers/{id}/start", run.api);
        assert!(
            run.request_allowed_with_body("POST", &path, None),
            "owned exact device START"
        );
        let capture = run.api_capture("POST", &path, None, false);
        if expect_refusal && let Some(message) = api_refusal(&capture) {
            return DeviceStart::Refused(message);
        }
        assert!(capture.require_success() == b"\n204", "device API start");
    }
    DeviceStart::Running
}

fn refused_state(state: &Value, start_error: &str) -> Option<String> {
    if state["Status"] != "created"
        || state["Running"] != false
        || state["Pid"] != 0
        || state["StartedAt"] != ZERO_TIME
        || state["FinishedAt"] != ZERO_TIME
        // Moby records 127 for the exact Linux no-such-file wording even
        // when task creation fails before the container command runs.
        || state["ExitCode"] != 127
    {
        return None;
    }
    let state_error = bind_refusal(state["Error"].as_str()?)?;
    (state_error == start_error).then_some(state_error)
}

fn refusal_effect(run: &HealthRun, index: usize, image: &Value, error: &str) -> Value {
    let observed = inspect_configured(run, index, image);
    let state = &observed["State"];
    let state_error = refused_state(state, error).unwrap_or_else(|| {
        panic!("device START must leave the owned fixture never started with the same error")
    });
    json!({
        "operation": "renamed_device_bind",
        "errno": "ENOENT",
        "start": if index == 0 { json!({"cli_exit": 1}) } else { json!({"http_status": 400}) },
        "start_error_sha256": digest(error.as_bytes()),
        "post_start": {
            "status": state["Status"], "running": state["Running"], "pid": state["Pid"],
            "started_at": state["StartedAt"], "finished_at": state["FinishedAt"], "exit_code": state["ExitCode"],
            "error_sha256": digest(state_error.as_bytes()),
        },
    })
}

fn pair_refused(slot_calls: [usize; 2], expect_refusal: bool) -> bool {
    match (slot_calls, expect_refusal) {
        ([8, 8], _) => false,
        ([6, 6], true) => true,
        _ => panic!("device roles must both read or both show the exact profiled START refusal"),
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn witness(bytes: &[u8]) -> Value {
    assert!(bytes.len() <= 1024, "bounded device report");
    let report = std::str::from_utf8(bytes).unwrap_or_else(|_| panic!("device report UTF8"));
    let lines: Vec<_> = report.lines().collect();
    assert!(
        report.ends_with('\n')
            && lines.len() == 5
            && lines[0] == "source 1 3"
            && lines[3] == "read 0",
        "closed real device read report"
    );
    let target: Vec<_> = lines[1].split(' ').collect();
    assert!(
        target.len() == 5 && target[0] == "target" && target[3..] == ["1", "3"],
        "null character identity"
    );
    for (i, part) in target[1..3].iter().enumerate() {
        let value = part
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("bounded device node identity"));
        assert!(
            value.to_string() == *part && (i == 0 || value > 0),
            "canonical device node identity"
        );
    }
    let suffix = target[1..].join(" ");
    assert!(
        lines[2] == format!("opened {suffix}") && lines[4] == format!("after {suffix}"),
        "held descriptor matches stable target"
    );
    let report_sha256 = digest(bytes);
    json!({"report":report,"report_sha256":report_sha256,"nonsymlink":true,"kind":"character","rdev":{"major":1,"minor":3},"read":{"exit":0,"max_bytes":1,"bytes":0},"binding":"held_fd_same_inode_before_after"})
}

fn device_cleanup_with(
    attempted: &[bool],
    ids: &[Option<String>],
    inner: impl FnOnce() -> CleanupDisposition,
) -> CleanupDisposition {
    if attempted.len() != 2
        || ids.len() != 2
        || attempted
            .iter()
            .zip(ids)
            .any(|(attempted, id)| *attempted && !id.as_deref().is_some_and(identifier))
    {
        return CleanupDisposition::OuterTeardownRequired;
    }
    inner()
}

#[test]
fn unknown_device_create_never_enters_inner_cleanup() {
    let entered = Cell::new(false);
    let disposition = device_cleanup_with(&[true, false], &[None, None], || {
        entered.set(true);
        CleanupDisposition::VerifiedAbsent
    });
    assert!(disposition == CleanupDisposition::OuterTeardownRequired && !entered.get());
}

#[test]
fn device_report_rejects_wrong_node_read_and_rebound_marker() {
    let valid = b"source 1 3\ntarget 9 12 1 3\nopened 9 12 1 3\nread 0\nafter 9 12 1 3\n";
    witness(valid);
    for text in [
        String::from_utf8(valid.to_vec())
            .unwrap()
            .replace("1 3", "1 5"),
        String::from_utf8(valid.to_vec())
            .unwrap()
            .replace("read 0", "read 1"),
        String::from_utf8(valid.to_vec())
            .unwrap()
            .replace("opened 9 12", "opened 9 13"),
        "source 1 3\nread 0\n".into(),
    ] {
        assert!(std::panic::catch_unwind(|| witness(text.as_bytes())).is_err());
    }
}

#[test]
fn device_refusal_is_bound_to_each_transport_and_the_pinned_leaf() {
    use std::os::unix::process::ExitStatusExt;
    let id = "a".repeat(64);
    let other_id = "b".repeat(64);
    let message = concat!(
        "failed to create task for container: failed to create shim task: ",
        "OCI runtime create failed: runc create failed: unable to start container process: ",
        "error during container init: configuring container /dev: error creating device nodes: ",
        "mount src=/dev/native-null, dst=/private/rootfs/dev/native-null, ",
        "dstFd=/proc/thread-self/fd/8, flags=MS_BIND: no such file or directory: unknown"
    );
    let cli = |text, id, code, output: &[u8]| NativeCommandCapture {
        status: std::process::ExitStatus::from_raw(code),
        output: output.to_vec(),
        error: format!("Error response from daemon: {text}\nfailed to start containers: {id}\n")
            .into_bytes(),
    };
    let good_cli = cli(message, &id, 1 << 8, b"");
    assert!(cli_refusal(&good_cli, &id).as_deref() == Some(message));
    for bad in [
        cli(message, &other_id, 1 << 8, b""),
        cli(message, &id, 125 << 8, b""),
        cli(message, &id, 15, b""),
        cli(message, &id, 1 << 8, b"unexpected stdout"),
    ] {
        assert!(cli_refusal(&bad, &id).is_none());
    }

    let api = |body: &str, http, code| NativeCommandCapture {
        status: std::process::ExitStatus::from_raw(code),
        output: format!("{body}\n\n{http}").into_bytes(),
        error: vec![],
    };
    let json = json!({"message":message}).to_string();
    assert!(api_refusal(&api(&json, 400, 0)).as_deref() == Some(message));
    let duplicate = format!("{{\"message\":\"{message}\", \"message\":\"{message}\"}}");
    for bad in [
        api(&json, 500, 0),
        api(&json, 204, 0),
        api(&json, 400, 28 << 8),
        api(&duplicate, 400, 0),
        api(&json[..json.len() - 2], 400, 0),
        api("{\"message\":\"not found\"}", 400, 0),
        api(&json!({"message":message,"extra":true}).to_string(), 400, 0),
    ] {
        assert!(api_refusal(&bad).is_none());
    }
    let mut dirty = api(&json, 400, 0);
    dirty.error.extend(b"curl warning");
    assert!(api_refusal(&dirty).is_none());

    for alternative in [
        message.replace("src=/dev/native-null", "src=/dev/null"),
        message.replace("flags=MS_BIND", "flags=MS_BIND|MS_REC"),
        message.replace(
            "dstFd=/proc/thread-self/fd/8",
            "dstFd=/proc/thread-self/fd/-1",
        ),
        message.replace("no such file or directory", "permission denied"),
        message.replace("OCI runtime create failed", "OCI runtime start failed"),
        message.replace("configuring container /dev", "unrelated setup"),
        message.replace(
            "file or directory: unknown",
            "file or directory; another error",
        ),
        format!("{message}\nError response from daemon: another error"),
        format!("{message}{}", "x".repeat(REFUSAL_ERROR_LIMIT)),
    ] {
        assert!(bind_refusal(&alternative).is_none());
    }
    assert!(bind_refusal(&message.replace("thread-self/fd", "self/task/42/fd")).is_some());

    let state = json!({"Status":"created","Running":false,"Pid":0,"StartedAt":ZERO_TIME,
                       "FinishedAt":ZERO_TIME,"ExitCode":127,"Error":message});
    assert!(refused_state(&state, message).as_deref() == Some(message));
    for (field, replacement) in [
        ("Running", json!(true)),
        ("StartedAt", json!("2026-12-06T00:00:00Z")),
        ("FinishedAt", json!("2026-12-06T00:00:00Z")),
        ("Status", json!("exited")),
        ("Pid", json!(8)),
        ("ExitCode", json!(128)),
        ("ExitCode", json!(0)),
        ("Error", json!("")),
        ("Error", json!(message.replace("fd/8", "fd/9"))),
    ] {
        let mut bad = state.clone();
        bad[field] = replacement;
        assert!(refused_state(&bad, message).is_none());
    }
}

#[test]
fn device_pair_keeps_success_and_refusal_separate() {
    for (lane, engine, api, mode, uid, allowed) in [
        (
            "upstream-rootless",
            "29.8.1",
            "1.56",
            DaemonMode::Rootless,
            1000,
            true,
        ),
        (
            "upstream-rootful",
            "29.8.1",
            "1.56",
            DaemonMode::Rootful,
            0,
            false,
        ),
        (
            "debian11-rootless",
            "20.10.5",
            "1.41",
            DaemonMode::Rootless,
            1000,
            false,
        ),
        (
            "upstream-rootless",
            "29.8.2",
            "1.56",
            DaemonMode::Rootless,
            1000,
            false,
        ),
        (
            "upstream-rootless",
            "29.8.1",
            "1.49",
            DaemonMode::Rootless,
            1000,
            false,
        ),
        (
            "upstream-rootless",
            "29.8.1",
            "1.56",
            DaemonMode::Rootless,
            1001,
            false,
        ),
    ] {
        assert!(refusal_profile(lane, engine, api, mode, uid) == allowed);
        assert!(!pair_refused([8, 8], allowed));
        assert!(
            std::panic::catch_unwind(|| pair_refused([6, 6], allowed)).ok()
                == allowed.then_some(true)
        );
        for mixed in [[6, 8], [8, 6], [6, 0]] {
            assert!(std::panic::catch_unwind(|| pair_refused(mixed, allowed)).is_err());
        }
    }
}

#[test]
#[ignore = "requires exact isolated native lane and bound outer owner"]
fn live_device_mapping_matches_engine() {
    crate::native_profile::require_current();
    let backend = source_outer_backend();
    let started = Instant::now();
    let target = ProofTarget::new_for("NATIVE_DEVICE_MAPPING_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_DEVICE_MAPPING_CANDIDATE_SHA",
        "NATIVE_DEVICE_MAPPING_DEADLINE_EPOCH",
    );
    run.names = ["oracle", "rendered"]
        .map(|role| format!("dl-device-{}-{role}", run.run))
        .into();
    run.ids = vec![None; 2];
    run.attempted = vec![false; 2];
    let owner = BoundOuterCleanupOwner::bind(&run);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: device_mapping_context");
        let uid = run.context();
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
            Capability::DeviceMappings,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: scope.clone(),
        })
        .collect();
        let context_calls = run.calls.get();
        assert!(
            context_calls
                == (if run.lane.starts_with("debian11-") {
                    9
                } else {
                    8
                }) + backend.snapshot_extra_calls(),
            "closed device context accounting"
        );
        // Reserve the positive route and the larger bounded rendered START
        // error frame up front. A refusal skips two calls per role.
        // No counter or timer is renewed.
        let pending_bytes = 11 * ORDINARY_ENVELOPE
            + 4 * (1024 + 8192)
            + (REFUSAL_ERROR_LIMIT + 4 + 8192)
            + ORDINARY_ENVELOPE
            + 2 * ORDINARY_ENVELOPE
            + backend.snapshot_extra_bytes();
        assert!(
            context_calls + 16 + 1 + 2 + backend.snapshot_extra_calls()
                <= MAX_CALLS - CLEANUP_CALLS
                && run
                    .bytes
                    .get()
                    .checked_add(pending_bytes)
                    .is_some_and(|n| n <= MAX_BYTES - CLEANUP_BYTES)
                && 18 * CLEANUP_ENVELOPE <= CLEANUP_BYTES
                && 18 <= CLEANUP_CALLS,
            "precomputed device work, final readback and cleanup envelopes"
        );
        eprintln!("DOCKERLENS_NATIVE_CHECK: device_mapping_effects");
        let mut records = Vec::new();
        let mut slot_calls = [0; 2];
        let expect_refusal = refusal_profile(&run.lane, &run.engine, &run.api, run.mode, uid);
        for (index, calls) in slot_calls.iter_mut().enumerate() {
            let before = run.calls.get();
            create_device(&mut run, index);
            configured(&run, index, &image, false);
            let (live, pid, effect) = match device_start(&run, index, expect_refusal) {
                DeviceStart::Running => {
                    let current = configured(&run, index, &image, true);
                    let bytes = docker(
                        &run,
                        &[
                            "exec".into(),
                            "--user".into(),
                            "0:0".into(),
                            run.ids[index].as_ref().unwrap().clone(),
                            "sh".into(),
                            "-c".into(),
                            OBSERVE.into(),
                        ],
                    );
                    let effect = witness(&bytes);
                    let after = configured(&run, index, &image, true);
                    assert!(
                        after["State"]["Pid"] == current["State"]["Pid"],
                        "stable device process"
                    );
                    (true, current["State"]["Pid"].clone(), effect)
                }
                DeviceStart::Refused(error) => {
                    (false, json!(0), refusal_effect(&run, index, &image, &error))
                }
            };
            *calls = run.calls.get() - before;
            assert!(
                *calls == if live { 8 } else { 6 },
                "exact device slot accounting"
            );
            records.push(json!({"role":if index==0{"oracle"}else{"rendered"},"id":run.ids[index],"name":run.names[index],"owner":run.run,"image_id":image["id"],
                "wire":if index==0{"independent_cli"}else{"literal_rendered"},"configured":{"devices":mapping(),"process":"owned_pid1_loop","running":live,"pid":pid,"restarts":0},"effect":effect,"cleanup":"absent"}));
        }
        let refused = pair_refused(slot_calls, expect_refusal);
        assert!(
            run.api("GET", "/version", None, false).1["Version"] == run.engine,
            "post-device daemon health"
        );
        assert!(
            backend.final_snapshot_room(run.calls.get(), run.bytes.get(), 2),
            "pending final ordinary readback reserve"
        );
        (uid, image, records, context_calls, slot_calls, refused)
    }));
    let work_elapsed = started.elapsed();
    let before_calls = run.calls.get();
    let before_bytes = run.bytes.get();
    let cleanup_started = Instant::now();
    eprintln!("DOCKERLENS_NATIVE_CHECK: device_mapping_cleanup");
    let attempted = run.attempted.clone();
    let ids = run.ids.clone();
    let disposition = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        device_cleanup_with(&attempted, &ids, || cleanup(&mut run))
    }))
    .unwrap_or(CleanupDisposition::OuterTeardownRequired);
    let cleanup_elapsed = cleanup_started.elapsed();
    let cleanup_calls = run.calls.get() - before_calls;
    let cleanup_bytes = run.bytes.get() - before_bytes;
    terminal_cleanup(&mut run, &owner, disposition);
    let (uid, image, records, context_calls, slot_calls, refused) =
        require_verified_result(result, disposition);
    assert!(
        !run.image_attempted && run.derived_id.is_none() && image_snapshot(&run) == image,
        "borrowed image unchanged and never removed"
    );
    let outer = outer_context(&run);
    assert!(outer == owner.snapshot, "same authenticated outer");
    let ordinary_calls = run.calls.get() - cleanup_calls;
    let ordinary_bytes = run.bytes.get() - cleanup_bytes;
    let ordinary_elapsed = started.elapsed().saturating_sub(cleanup_elapsed);
    let final_calls = 2 + backend.snapshot_extra_calls();
    assert!(
        ordinary_calls == context_calls + slot_calls.iter().sum::<usize>() + 1 + final_calls
            && ordinary_bytes > 0
            && ordinary_bytes <= MAX_BYTES - CLEANUP_BYTES
            && cleanup_calls == 18
            && cleanup_bytes <= 18 * CLEANUP_ENVELOPE,
        "closed final device accounting"
    );
    assert!(
        work_elapsed <= Duration::from_secs(134)
            && ordinary_elapsed <= Duration::from_secs(134)
            && cleanup_elapsed <= Duration::from_secs(46)
            && started.elapsed() <= Duration::from_secs(180),
        "original device deadline and cleanup reserve"
    );
    let proof = json!({"schema_version":1,"contract":if refused { REFUSAL_CONTRACT } else { CONTRACT },"capability_admission":[],"catalogue_admission":false,
        "scope":if refused {"paired_renamed_device_start_refusal"} else {"configured_mapping_and_character_read_only"},"outer_backend":if matches!(backend,SourceOuterBackend::Docker){"docker"}else{"podman"},
        "context":{"candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,"rendering_api":run.api,
        "acquisition_api":if run.lane.starts_with("debian11-"){"1.41"}else{"1.49"},"mode":if run.mode==DaemonMode::Rootless{"rootless"}else{"rootful"},
        "docker_package":if run.lane.starts_with("debian11-"){"20.10.5+dfsg1-1+deb11u2"}else{""},"fixture_image":run.base,"daemon_uid":uid,"outer":outer},
        "borrowed_image":{"id":image["id"],"identity":"unchanged","removal":"not_owned"},"containers":records,"daemon_health":"version_matches_after_controls",
        "accounting":{"context_calls":context_calls,"slot_calls":slot_calls,"daemon_health_calls":1,"final_readback_calls":final_calls,"ordinary_calls":ordinary_calls,"ordinary_bytes":ordinary_bytes,
        "cleanup_calls":cleanup_calls,"cleanup_bytes":cleanup_bytes,"deadline_seconds":180,"cleanup_reserve_seconds":46,"ordinary_elapsed_ns":ordinary_elapsed.as_nanos(),"cleanup_elapsed_ns":cleanup_elapsed.as_nanos(),"elapsed_ns":started.elapsed().as_nanos(),
        "initial_context_acquisition":{"max_requests":16,"max_total_bytes":2097152,"max_elapsed_seconds":15,"accounting":"separate_existing_bound"}},
        "cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    eprintln!("DOCKERLENS_NATIVE_CHECK: device_mapping_proof");
    target.publish(&proof);
}
