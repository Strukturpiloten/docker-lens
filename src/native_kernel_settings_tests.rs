//! Independent kernel settings and retained diagonal controls in invocation 26.

use super::super::kernel_wait::{Operation as WaitOp, Scope as WaitScope};
use super::*;
use crate::acquisition::{ReadRequest, RootKind, SelectionReason};
use crate::evidence::{Capture, CapturedExchange};
use crate::native_network_tests::UniqueDiagnosticJson;
use crate::observation::{Availability, Origin};
use crate::target::SecurityOption;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

const CONTRACT: &str = "kernel-settings-v2";
const FILENAME: &str = "kernel-settings-v2.json";
const CASES: [(&str, Option<bool>, Option<u8>); 7] = [
    ("omitted", None, None),
    ("false_zero", Some(false), Some(0)),
    ("true_one", Some(true), Some(1)),
    ("nnp_false_only", Some(false), None),
    ("nnp_true_only", Some(true), None),
    ("forward_zero_only", None, Some(0)),
    ("forward_one_only", None, Some(1)),
];
const SLOTS: usize = CASES.len() * 2;
const RETIRE_SLOTS: usize = 6;
const CAPTURE_SLOTS: usize = SLOTS / 2;
const OBSERVE_CALLS: usize = 7;
const ACQUIRE_CALLS: usize = 16;
const ACQUIRE_EXPANSIONS: usize = 8;
const ACQUIRE_TIME: Duration = Duration::from_secs(10);
const BODY_ALLOWANCE: usize = 512 * 1024;
const CLEANUP_INSPECT_BODY_BYTES: usize = 65536;
const CLEANUP_PROJECTION_ENVELOPE: usize = 8192 + 2048;
const REMOVE_AND_VERIFY_CALLS: usize = 9;
const RETIRE_CALLS: usize = RETIRE_SLOTS * REMOVE_AND_VERIFY_CALLS;
const TERMINAL_SLOTS: usize = SLOTS - RETIRE_SLOTS;
const TERMINAL_CALLS: usize = TERMINAL_SLOTS * REMOVE_AND_VERIFY_CALLS;
const CLEANUP_SLOT_BYTES: usize =
    2 * CLEANUP_INSPECT_BODY_BYTES + REMOVE_AND_VERIFY_CALLS * CLEANUP_PROJECTION_ENVELOPE;
const CHILD: &str = r#"test "$$" -gt 1 || exit 61
umask 077
mkfifo /tmp/dl-ks/idle || exit 64
test -p /tmp/dl-ks/idle && test ! -L /tmp/dl-ks/idle || exit 64
exec 0<>/tmp/dl-ks/idle || exit 64
{
  while read -r key value rest; do
    case "$key" in Pid:) printf 'child_pid %s\n' "$value";; PPid:) printf 'child_ppid %s\n' "$value";; NoNewPrivs:) printf 'child_nnp %s\n' "$value";; esac
  done </proc/self/status
  printf 'child_forward %s\n' "$(cat /proc/sys/net/ipv4/ip_forward)"
  printf 'child_net %s\n' "$(readlink /proc/self/ns/net)"
  printf 'child_pidns %s\n' "$(readlink /proc/self/ns/pid)"
} >/tmp/dl-ks/child.tmp
mv /tmp/dl-ks/child.tmp /tmp/dl-ks/child || exit 62
while :; do IFS= read -r idle || exit 64; done"#;

const PARENT: &str = r#"test "$$" = 1 || exit 63
set -eu; LC_ALL=C; export LC_ALL; umask 077
test ! -e /tmp/dl-ks; test ! -L /tmp/dl-ks; mkdir /tmp/dl-ks
sample() {
  while read -r key value rest; do
    case "$key" in Pid:) printf '%s_pid %s\n' "$1" "$value";; PPid:) printf '%s_ppid %s\n' "$1" "$value";; NoNewPrivs:) printf '%s_nnp %s\n' "$1" "$value";; esac
  done </proc/1/status
  printf '%s_forward %s\n' "$1" "$(cat /proc/sys/net/ipv4/ip_forward)"
  printf '%s_net %s\n' "$1" "$(readlink /proc/1/ns/net)"
  printf '%s_pidns %s\n' "$1" "$(readlink /proc/1/ns/pid)"
}
sample pre >/tmp/dl-ks/parent.tmp
# A background fork followed by explicit exec, with PID retained and a later
# wait in PID1, cannot be replaced by a final-command shell optimization.
(exec /bin/sh -c "$1" "$0-child") &
child=$!
for n in $(seq 1 100); do if [ -f /tmp/dl-ks/child ]; then break; fi; sleep 0.05; done
test -f /tmp/dl-ks/child; test ! -L /tmp/dl-ks/child
test "/proc/$child/exe" -ef /bin/sh
printf '%s\000' /bin/sh -c "$1" "$0-child" | cmp "/proc/$child/cmdline" -
{
  printf 'spawned %s\n' "$child"
  cat /tmp/dl-ks/child
  while read -r key value rest; do
    case "$key" in Pid:) printf 'bound_pid %s\n' "$value";; PPid:) printf 'bound_ppid %s\n' "$value";; NoNewPrivs:) printf 'bound_nnp %s\n' "$value";; esac
  done <"/proc/$child/status"
  printf 'bound_net %s\n' "$(readlink /proc/$child/ns/net)"
  printf 'bound_pidns %s\n' "$(readlink /proc/$child/ns/pid)"
  sample post
} >>/tmp/dl-ks/parent.tmp
mv /tmp/dl-ks/parent.tmp /tmp/dl-ks/parent
wait "$child""#;

const OBSERVE: &str = r#"set -eu; test "$(id -u)" = 0; test "$(id -g)" = 0
for n in $(seq 1 100); do if [ -f /tmp/dl-ks/parent ]; then break; fi; sleep 0.05; done
test -f /tmp/dl-ks/parent; test ! -L /tmp/dl-ks/parent
cat /tmp/dl-ks/parent
child=; while read -r key value rest; do if [ "$key" = spawned ]; then child=$value; fi; done </tmp/dl-ks/parent
test -n "$child"; test "/proc/$child/exe" -ef /bin/sh
printf '%s\000' /bin/sh -c "$1" "$0-child" | cmp "/proc/$child/cmdline" -
for slot in root1 rootchild; do
  if [ "$slot" = root1 ]; then pid=1; else pid=$child; fi
  while read -r key value rest; do
    case "$key" in Pid:) printf '%s_pid %s\n' "$slot" "$value";; PPid:) printf '%s_ppid %s\n' "$slot" "$value";; NoNewPrivs:) printf '%s_nnp %s\n' "$slot" "$value";; esac
  done <"/proc/$pid/status"
  printf '%s_net %s\n' "$slot" "$(readlink /proc/$pid/ns/net)"
  printf '%s_pidns %s\n' "$slot" "$(readlink /proc/$pid/ns/pid)"
done
printf 'root_forward %s\n' "$(cat /proc/sys/net/ipv4/ip_forward)"
printf 'root_net %s\n' "$(readlink /proc/self/ns/net)"
printf 'root_pidns %s\n' "$(readlink /proc/self/ns/pid)""#;

#[derive(Clone, Copy, Eq, PartialEq)]
enum FieldState {
    Missing,
    Null,
    Empty,
    Present,
}
impl FieldState {
    fn name(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Null => "null",
            Self::Empty => "empty",
            Self::Present => "present",
        }
    }
    fn availability(self) -> Availability {
        match self {
            Self::Missing => Availability::Missing,
            Self::Null => Availability::Null,
            Self::Empty => Availability::Empty,
            Self::Present => Availability::Present,
        }
    }
}

fn namespace(value: &str, kind: &str) -> Option<u64> {
    let number = value
        .strip_prefix(kind)?
        .strip_prefix(":[")?
        .strip_suffix(']')?;
    if number.is_empty()
        || number.starts_with('0')
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    number.parse().ok()
}

fn outer_namespaces(run: &HealthRun) -> (u64, u64) {
    let bytes = run.outer(
        &[
            "sh".into(),
            "-ec".into(),
            "readlink /proc/self/ns/net; readlink /proc/self/ns/pid".into(),
        ],
        false,
    );
    let text =
        std::str::from_utf8(&bytes).unwrap_or_else(|_| panic!("closed outer namespace bytes"));
    let lines: Vec<_> = text.lines().collect();
    assert!(
        lines.len() == 2 && text.ends_with('\n'),
        "closed outer namespace pair"
    );
    (
        namespace(lines[0], "net").unwrap_or_else(|| panic!("outer network namespace")),
        namespace(lines[1], "pid").unwrap_or_else(|| panic!("outer PID namespace")),
    )
}

fn kernel_cli_options(case: &str) -> &'static [&'static str] {
    match case {
        "omitted" => &[],
        "false_zero" => &[
            "--security-opt",
            "no-new-privileges:false",
            "--sysctl",
            "net.ipv4.ip_forward=0",
        ],
        "true_one" => &[
            "--security-opt",
            "no-new-privileges:true",
            "--sysctl",
            "net.ipv4.ip_forward=1",
        ],
        "nnp_false_only" => &["--security-opt", "no-new-privileges:false"],
        "nnp_true_only" => &["--security-opt", "no-new-privileges:true"],
        "forward_zero_only" => &["--sysctl", "net.ipv4.ip_forward=0"],
        "forward_one_only" => &["--sysctl", "net.ipv4.ip_forward=1"],
        _ => panic!("closed kernel CLI case"),
    }
}

fn kernel_literal_host_config(case: &str) -> Value {
    match case {
        "omitted" => json!({}),
        "false_zero" => {
            json!({"SecurityOpt":["no-new-privileges:false"],"Sysctls":{"net.ipv4.ip_forward":"0"}})
        }
        "true_one" => {
            json!({"SecurityOpt":["no-new-privileges:true"],"Sysctls":{"net.ipv4.ip_forward":"1"}})
        }
        "nnp_false_only" => json!({"SecurityOpt":["no-new-privileges:false"]}),
        "nnp_true_only" => json!({"SecurityOpt":["no-new-privileges:true"]}),
        "forward_zero_only" => json!({"Sysctls":{"net.ipv4.ip_forward":"0"}}),
        "forward_one_only" => json!({"Sysctls":{"net.ipv4.ip_forward":"1"}}),
        _ => panic!("closed kernel literal case"),
    }
}

fn create_kernel_fixture(run: &mut HealthRun, index: usize) {
    let absence = {
        let _wait = WaitScope::enter(&run.lane, index, WaitOp::Absence);
        run.inspect(&run.names[index], false)
    };
    assert!(absence.0 == 404, "fresh kernel fixture name");
    let (case, nnp, forwarding) = CASES[index / 2];
    if index.is_multiple_of(2) {
        let mut args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
        ];
        args.extend(
            kernel_cli_options(case)
                .iter()
                .map(|value| (*value).to_owned()),
        );
        args.extend([
            run.base.clone(),
            "sh".into(),
            "-c".into(),
            PARENT.into(),
            run.names[index].clone(),
            CHILD.into(),
        ]);
        run.attempted[index] = true;
        let bytes = {
            let _wait = WaitScope::enter(&run.lane, index, WaitOp::Create);
            docker(run, &args)
        };
        let id = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|value| value.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("canonical kernel CLI ID"));
        let _wait = WaitScope::enter(&run.lane, index, WaitOp::BindInspect);
        bind(run, index, id);
        return;
    }
    let mut settings = ContainerSettings {
        labels: vec![
            ContainerLabel::new(OWNER.as_bytes().to_vec(), run.run.as_bytes().to_vec()).unwrap(),
        ],
        ..ContainerSettings::default()
    };
    if let Some(flag) = nnp {
        settings.security_options = vec![SecurityOption::NoNewPrivileges(flag)];
    }
    if let Some(value) = forwarding {
        settings.sysctls = vec![
            ContainerLabel::new(
                b"net.ipv4.ip_forward".to_vec(),
                value.to_string().into_bytes(),
            )
            .unwrap(),
        ];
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
            ["sh", "-c", PARENT, run.names[index].as_str(), CHILD]
                .map(|text| Argument::new(text.as_bytes().to_vec()).unwrap())
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings,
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
    let body = json!({"Image":run.base,"Cmd":["sh","-c",PARENT,run.names[index],CHILD],
        "Labels":{(OWNER):run.run},"HostConfig":kernel_literal_host_config(case)});
    assert!(
        request == json!({"method":"POST","path":path,"body":body}),
        "independent complete kernel literal request"
    );
    run.attempted[index] = true;
    let (status, created) = {
        let _wait = WaitScope::enter(&run.lane, index, WaitOp::Create);
        run.api("POST", &path, Some(&request["body"]), false)
    };
    assert!(
        status == 201 && (created["Warnings"].is_null() || created["Warnings"] == json!([])),
        "kernel create without warnings"
    );
    let _wait = WaitScope::enter(&run.lane, index, WaitOp::BindInspect);
    bind(
        run,
        index,
        created["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("canonical kernel rendered ID")),
    );
}

fn field_state(value: Option<&Value>, expected: Option<Value>, object: bool) -> FieldState {
    match (value, expected) {
        (None, None) => FieldState::Missing,
        (Some(Value::Null), None) => FieldState::Null,
        (Some(value), None)
            if if object {
                value.as_object().is_some_and(serde_json::Map::is_empty)
            } else {
                value.as_array().is_some_and(Vec::is_empty)
            } =>
        {
            FieldState::Empty
        }
        (Some(value), Some(expected)) if *value == expected => FieldState::Present,
        _ => panic!("exact native kernel setting representation"),
    }
}

#[derive(Eq, PartialEq)]
struct FixtureSample {
    security: FieldState,
    sysctls: FieldState,
    image: String,
    pid: u64,
    bridge: String,
}

fn fixture_sample(run: &HealthRun, index: usize, value: &Value) -> FixtureSample {
    let id = run.ids[index].as_deref().unwrap();
    assert!(
        owned(run, value, index, Some(id)) && running(value),
        "owned live kernel fixture"
    );
    assert!(
        value["Config"]["Cmd"] == json!(["sh", "-c", PARENT, run.names[index], CHILD])
            && value["Path"] == "sh"
            && value["Args"] == json!(["-c", PARENT, run.names[index], CHILD]),
        "exact actual PID1 kernel argv"
    );
    assert!(
        value["Config"]["Entrypoint"].is_null() || value["Config"]["Entrypoint"] == json!([]),
        "borrowed kernel entrypoint"
    );
    assert!(
        value["Mounts"].as_array().is_some_and(Vec::is_empty)
            && matches!(
                value["HostConfig"]["NetworkMode"].as_str(),
                Some("default" | "bridge")
            ),
        "private container network without authored mounts"
    );
    let networks = value["NetworkSettings"]["Networks"]
        .as_object()
        .filter(|networks| networks.len() == 1)
        .unwrap_or_else(|| panic!("one expected kernel bridge attachment"));
    let bridge = networks
        .get("bridge")
        .and_then(|endpoint| endpoint["NetworkID"].as_str())
        .filter(|id| identifier(id))
        .unwrap_or_else(|| panic!("canonical attached kernel bridge ID"));
    let (_, nnp, forwarding) = CASES[index / 2];
    FixtureSample {
        security: field_state(
            value["HostConfig"].get("SecurityOpt"),
            nnp.map(|flag| json!([format!("no-new-privileges:{flag}")])),
            false,
        ),
        sysctls: field_state(
            value["HostConfig"].get("Sysctls"),
            forwarding.map(|bit| json!({"net.ipv4.ip_forward":bit.to_string()})),
            true,
        ),
        image: value["Image"]
            .as_str()
            .filter(|id| id.strip_prefix("sha256:").is_some_and(identifier))
            .unwrap_or_else(|| panic!("canonical borrowed kernel image ID"))
            .to_owned(),
        pid: value["State"]["Pid"].as_u64().unwrap(),
        bridge: bridge.to_owned(),
    }
}

fn configured(run: &HealthRun, index: usize, image: &Value, operation: WaitOp) -> FixtureSample {
    let id = run.ids[index].as_deref().unwrap();
    let (status, value) = {
        let _wait = WaitScope::enter(&run.lane, index, operation);
        run.inspect(id, false)
    };
    assert!(status == 200, "exact kernel fixture inspect status");
    let observed = fixture_sample(run, index, &value);
    assert!(
        image["id"] == observed.image,
        "unchanged borrowed kernel image"
    );
    observed
}

fn receipt(bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    if bytes.len() > 4096 || !bytes.ends_with(b"\n") {
        return None;
    }
    let mut result = BTreeMap::new();
    for line in std::str::from_utf8(bytes).ok()?.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() != 2
            || result
                .insert(fields[0].to_owned(), fields[1].to_owned())
                .is_some()
        {
            return None;
        }
    }
    let mut keys = vec![
        "spawned".to_owned(),
        "root_forward".to_owned(),
        "root_net".to_owned(),
        "root_pidns".to_owned(),
    ];
    for prefix in ["pre", "post", "child", "bound", "root1", "rootchild"] {
        for field in ["pid", "ppid", "nnp", "net", "pidns"] {
            keys.push(format!("{prefix}_{field}"));
        }
    }
    for prefix in ["pre", "post", "child"] {
        keys.push(format!("{prefix}_forward"));
    }
    if result.len() != keys.len() || keys.iter().any(|key| !result.contains_key(key)) {
        return None;
    }
    Some(result)
}

fn effect(run: &HealthRun, index: usize) -> Value {
    let id = run.ids[index].as_deref().unwrap();
    let bytes = {
        let _wait = WaitScope::enter(&run.lane, index, WaitOp::Observe);
        docker(
            run,
            &[
                "exec".into(),
                "--user".into(),
                "0:0".into(),
                id.into(),
                "sh".into(),
                "-c".into(),
                OBSERVE.into(),
                run.names[index].clone(),
                CHILD.into(),
            ],
        )
    };
    let value = receipt(&bytes).unwrap_or_else(|| panic!("closed actual worker kernel receipt"));
    let spawned = value["spawned"]
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1 && *pid <= 4194304)
        .unwrap_or_else(|| panic!("genuine child PID"));
    let nnp = value["pre_nnp"]
        .parse::<u8>()
        .ok()
        .filter(|bit| *bit <= 1)
        .unwrap_or_else(|| panic!("kernel NNP bit"));
    let forward = value["pre_forward"]
        .parse::<u8>()
        .ok()
        .filter(|bit| *bit <= 1)
        .unwrap_or_else(|| panic!("namespaced forward bit"));
    let net =
        namespace(&value["pre_net"], "net").unwrap_or_else(|| panic!("kernel network namespace"));
    let pidns =
        namespace(&value["pre_pidns"], "pid").unwrap_or_else(|| panic!("kernel PID namespace"));
    for prefix in ["pre", "post", "child", "bound", "root1", "rootchild"] {
        let parent = matches!(prefix, "pre" | "post" | "root1");
        assert!(
            value[&format!("{prefix}_pid")]
                == if parent {
                    "1".to_owned()
                } else {
                    spawned.to_string()
                }
                && value[&format!("{prefix}_ppid")] == if parent { "0" } else { "1" },
            "independently bound PID and PPID"
        );
        assert!(
            value[&format!("{prefix}_nnp")] == nnp.to_string(),
            "NNP persists across actual exec and corroboration"
        );
        assert!(
            namespace(&value[&format!("{prefix}_net")], "net") == Some(net)
                && namespace(&value[&format!("{prefix}_pidns")], "pid") == Some(pidns),
            "actual child shares only its private container namespaces"
        );
    }
    for key in ["post_forward", "child_forward", "root_forward"] {
        assert!(
            value[key] == forward.to_string(),
            "consistent namespaced forwarding reads"
        );
    }
    assert!(
        namespace(&value["root_net"], "net") == Some(net)
            && namespace(&value["root_pidns"], "pid") == Some(pidns),
        "corroborating exec namespace identity"
    );
    let (_, authored_nnp, authored_forwarding) = CASES[index / 2];
    if let Some(flag) = authored_nnp {
        assert!(
            nnp == u8::from(flag),
            "explicit NNP false must be kernel zero; inherited one cannot count as false"
        );
    }
    if let Some(bit) = authored_forwarding {
        assert!(forward == bit, "explicit finite forwarding effect");
    }
    json!({"parent_pid":1,"parent_ppid":0,"child_pid":spawned,"child_ppid":1,"parent_nnp":nnp,"child_nnp":nnp,
        "forwarding":forward,"net_namespace":net,"pid_namespace":pidns,"parent_pre_post_agree":true,
        "exec_binding":"background_pid_argv_exe_inode_and_proc","root_corroboration":"same_live_pids_and_namespaces"})
}

fn acquired_body(exchange: &CapturedExchange) -> Value {
    serde_json::from_slice::<UniqueDiagnosticJson>(exchange.body().as_bytes())
        .unwrap_or_else(|_| panic!("unique bounded kernel capture JSON"))
        .0
}

fn validate_acquired_fixtures(
    run: &HealthRun,
    start_index: usize,
    states: &[FixtureSample],
    capture: &Capture,
    api: ApiVersion,
) -> String {
    let [version, info, containers @ .., bridge] = capture.exchanges() else {
        panic!("complete kernel capture request roster");
    };
    assert!(
        states.len() == CAPTURE_SLOTS
            && containers.len() == states.len()
            && capture.selected_roots().len() == states.len()
            && capture.bounds().expansions == states.len() + 1
            && capture.route() == CaptureRoute::ExplicitUnixSocket
            && capture
                .exchanges()
                .iter()
                .all(|exchange| exchange.status().code() == 200)
            && matches!(version.request(), ReadRequest::DaemonVersion)
            && version.api_version().is_none()
            && version.resource().is_none()
            && matches!(info.request(), ReadRequest::DaemonInfo)
            && info.api_version() == Some(api)
            && info.resource().is_none(),
        "complete kernel capture request roster"
    );
    assert!(
        acquired_body(version).is_object() && acquired_body(info).is_object(),
        "closed kernel daemon context bodies"
    );
    let bridge_id = &states[0].bridge;
    let mut references = HashSet::new();
    let mut inspected_ids = BTreeSet::new();
    let mut joined_ids = Sha256::new();
    for (offset, ((exchange, state), root)) in containers
        .iter()
        .zip(states)
        .zip(capture.selected_roots())
        .enumerate()
    {
        let index = start_index + offset;
        let id = run.ids[index].as_deref().unwrap();
        assert!(
            matches!(exchange.request(), ReadRequest::InspectContainer(request_id) if request_id.as_str() == id)
                && exchange.api_version() == Some(api)
                && exchange.resource() == Some(root.resource)
                && root.kind == RootKind::Container
                && root.reason == SelectionReason::ExactId
                && references.insert(root.resource)
                && inspected_ids.insert(id)
                && state.bridge == *bridge_id,
            "exact owned kernel capture request and reference"
        );
        assert!(
            fixture_sample(run, index, &acquired_body(exchange)) == *state,
            "kernel capture drift from the observed live fixture"
        );
        joined_ids.update(id.as_bytes());
        joined_ids.update(b"\n");
    }
    let body = acquired_body(bridge);
    assert!(
        matches!(bridge.request(), ReadRequest::InspectNetwork(request_id) if request_id.as_str() == bridge_id)
            && bridge.api_version() == Some(api)
            && bridge
                .resource()
                .is_some_and(|reference| references.insert(reference))
            && body["Id"] == *bridge_id
            && body["Name"] == "bridge"
            && body["Driver"] == "bridge",
        "exact related default bridge kernel capture"
    );
    joined_ids
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn acquisition(
    run: &HealthRun,
    start_index: usize,
    states: &[FixtureSample],
    outer_backend: SourceOuterBackend,
    body_allowance: usize,
    time_allowance: Duration,
    owner_started: Instant,
) -> Value {
    let started = Instant::now();
    let count = states.len();
    let calls = run.calls.get().checked_add(ACQUIRE_CALLS).unwrap();
    let bytes = run.bytes.get().checked_add(body_allowance).unwrap();
    assert!(
        outer_backend.final_snapshot_room(calls, bytes, 3),
        "charged kernel capture and final snapshots"
    );
    let elapsed = run.acquisition_remaining().min(time_allowance);
    assert!(
        !elapsed.is_zero() && body_allowance > 0,
        "remaining shared kernel acquisition budget"
    );
    run.calls.set(calls);
    run.bytes.set(bytes);
    let ids = run.ids[start_index..start_index + count]
        .iter()
        .map(|id| NativeId::new(id.as_ref().unwrap().clone()).unwrap())
        .collect();
    let capture = acquire(
        &Endpoint::unix_socket(PathBuf::from(&run.socket)),
        Selector::ContainerIds(ids),
        Limits {
            max_requests: ACQUIRE_CALLS,
            max_selected_resources: count,
            max_expansions: ACQUIRE_EXPANSIONS,
            max_response_bytes: body_allowance.min(131072),
            max_total_bytes: body_allowance,
            max_elapsed: elapsed,
        },
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|_| panic!("actual kernel settings capture"));
    let api = ApiVersion::new(
        NonZeroU16::new(1).unwrap(),
        if run.lane.starts_with("debian11-") {
            41
        } else {
            49
        },
    );
    let joined_ids_sha256 = validate_acquired_fixtures(run, start_index, states, &capture, api);
    let decoded =
        decode_capture(&capture).unwrap_or_else(|_| panic!("actual kernel settings decode"));
    assert!(
        decoded.containers.len() == count
            && decoded.volumes.is_empty()
            && decoded.networks.len() == 1
            && decoded.selected_roots == capture.selected_roots()
            && decoded.version.requested_api_versions == vec![api]
            && decoded.version.daemon.observation_id == capture.observation_id()
            && decoded
                .version
                .daemon
                .release
                .as_ref()
                .is_some_and(|release| release.as_str() == run.engine),
        "exact decoded kernel context"
    );
    let mode = match (run.mode, decoded.version.daemon.mode) {
        (DaemonMode::Rootless, DaemonMode::Rootless) => "rootless_observed",
        (DaemonMode::Rootful, DaemonMode::Rootful) => "rootful_observed",
        (DaemonMode::Rootful, DaemonMode::Unknown) => "unknown_with_independent_rootful_context",
        _ => panic!("nonconflicting decoded kernel mode"),
    };
    let mut seen = BTreeSet::new();
    for container in &decoded.containers {
        let id = container
            .id
            .value()
            .unwrap_or_else(|| panic!("decoded kernel ID"))
            .as_bytes();
        let offset = run.ids[start_index..start_index + count]
            .iter()
            .position(|id_expected| id_expected.as_ref().unwrap().as_bytes() == id)
            .unwrap_or_else(|| panic!("selected kernel decoded ID"));
        let security = &container.runtime.security_options;
        let sysctls = &container.runtime.sysctls;
        assert!(
            seen.insert(offset)
                && container.id.availability == Availability::Present
                && container.id.origin == Origin::RuntimeAssigned
                && container.reference == capture.selected_roots()[offset].resource
                && security.origin == Origin::Effective
                && sysctls.origin == Origin::Effective
                && security.availability == states[offset].security.availability()
                && sysctls.availability == states[offset].sysctls.availability(),
            "truthful kernel decoded availability"
        );
        let (_, flag, forwarding) = CASES[(start_index + offset) / 2];
        if let Some(options) = security.value() {
            let expected = flag.map(|flag| format!("no-new-privileges:{flag}"));
            assert!(
                options.len() == usize::from(flag.is_some())
                    && options
                        .iter()
                        .map(|item| item.as_bytes())
                        .eq(expected.iter().map(String::as_bytes)),
                "decoded exact security option bytes"
            );
        } else {
            assert!(flag.is_none(), "unavailable security only on omission");
        }
        if let Some(entries) = sysctls.value() {
            let expected = forwarding.map(|bit| bit.to_string());
            assert!(
                entries.len() == usize::from(forwarding.is_some()),
                "decoded finite sysctl count"
            );
            for entry in entries {
                assert!(
                    entry.key.as_bytes() == b"net.ipv4.ip_forward"
                        && entry.value.availability == Availability::Present
                        && entry.value.origin == Origin::Effective
                        && entry
                            .value
                            .value()
                            .is_some_and(|item| Some(item.as_bytes())
                                == expected.as_deref().map(str::as_bytes)),
                    "decoded exact sysctl bytes"
                );
            }
        } else {
            assert!(forwarding.is_none(), "unavailable sysctl only on omission");
        }
    }
    let body_bytes: usize = capture
        .exchanges()
        .iter()
        .map(|exchange| exchange.body().as_bytes().len())
        .sum();
    assert!(
        body_bytes > 0 && body_bytes <= body_allowance,
        "bounded kernel capture bodies"
    );
    let elapsed_ns = started.elapsed().as_nanos();
    assert!(
        elapsed_ns <= elapsed.as_nanos(),
        "shared kernel acquisition elapsed cutoff"
    );
    // Replace the first reservation with its actual charge. The second batch
    // reserves only what remains, leaving the full common allowance charged.
    if start_index == 0 {
        run.bytes.set(bytes - body_allowance + body_bytes);
    }
    json!({"selected_ids":count,"route":"explicit_unix_socket","api":format!("{}.{}",api.major,api.minor),"daemon_mode_evidence":mode,
        "joined_ids_sha256":joined_ids_sha256,"bridge_id":states[0].bridge,
        "reserved_calls":ACQUIRE_CALLS,"reserved_body_bytes":body_allowance,"actual_requests":capture.exchanges().len(),"actual_body_bytes":body_bytes,
        "started_ns":(started-owner_started).as_nanos(),"elapsed_ns":elapsed_ns,"elapsed_limit_ns":elapsed.as_nanos(),
        "decoded":"effective_security_and_sysctls_agree","byte_scope":"decoded_response_bodies_only",
        "limits":{"max_requests":ACQUIRE_CALLS,"max_selected_resources":count,"max_expansions":ACQUIRE_EXPANSIONS,"max_response_bytes":body_allowance.min(131072),"max_total_body_bytes":body_allowance},
        "separate_transport_bounds":{"response_header_bytes":16384,"chunk_line_bytes":64,"chunk_payload_crlf_bytes":2,"final_trailer_line_bytes":16384,"actual_wire_bytes":"not_measured"}})
}

// Consume the same full bounded inspect body, without emitting Cmd/Args through
// cleanup's smaller stdout cap. This is kernel-local, not a transport change.
fn kernel_cleanup_room(calls: usize, bytes: usize) -> bool {
    calls < MAX_CALLS
        && bytes
            .checked_add(CLEANUP_INSPECT_BODY_BYTES)
            .and_then(|total| total.checked_add(CLEANUP_PROJECTION_ENVELOPE))
            .is_some_and(|total| total <= MAX_BYTES)
}

fn kernel_cleanup_charge(counted_with_reservation: usize, actual_body: usize) -> Option<usize> {
    let unused = CLEANUP_INSPECT_BODY_BYTES.checked_sub(actual_body)?;
    counted_with_reservation.checked_sub(unused)
}

fn kernel_cleanup_inspect(run: &HealthRun, key: &str) -> (u16, Value) {
    let path = format!("/v{}/containers/{key}/json", run.api);
    assert!(
        run.request_allowed("GET", &path),
        "original exact kernel cleanup GET authorization"
    );
    assert!(
        kernel_cleanup_room(run.calls.get(), run.bytes.get()),
        "full kernel cleanup body and stream capacity before I/O"
    );
    let reserved = run
        .bytes
        .get()
        .checked_add(CLEANUP_INSPECT_BODY_BYTES)
        .unwrap_or_else(|| panic!("bounded kernel cleanup body reservation"));
    assert!(
        run.command_capture_room(run.calls.get(), reserved, true),
        "kernel cleanup body and stream fit current phase"
    );
    run.bytes.set(reserved);
    let arguments = [
        "python3",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/native_kernel_cleanup.py"
        ),
        "--socket",
        &run.socket,
        "--path",
        &path,
    ];
    // Failure retains the full body charge; capture separately charges actual
    // retained projection stdout/stderr, even when capture itself panics.
    let output = run.capture_timed(&arguments, None, true, false);
    assert!(
        output.ends_with(b"\n"),
        "complete private kernel cleanup projection frame"
    );
    let frame: Value = serde_json::from_slice(&output)
        .unwrap_or_else(|_| panic!("closed private kernel cleanup projection JSON"));
    assert!(
        frame.as_object().is_some_and(|object| object.len() == 3
            && object.contains_key("status")
            && object.contains_key("body_bytes")
            && object.contains_key("object")),
        "closed kernel cleanup projection fields"
    );
    let status = match frame["status"].as_u64() {
        Some(200) => 200,
        Some(404) => 404,
        _ => panic!("closed actual kernel cleanup HTTP status"),
    };
    let body_bytes = frame["body_bytes"]
        .as_u64()
        .and_then(|count| usize::try_from(count).ok())
        .filter(|count| (1..=CLEANUP_INSPECT_BODY_BYTES).contains(count))
        .unwrap_or_else(|| panic!("actual bounded kernel cleanup body count"));
    let object = &frame["object"];
    assert!(
        if status == 404 {
            object.is_null()
        } else {
            object.as_object().is_some_and(|value| {
                value.len() == 3
                    && value.contains_key("Id")
                    && value.contains_key("Name")
                    && value.contains_key("Config")
            }) && object["Id"].as_str().is_some_and(identifier)
                && object["Name"].is_string()
                && object["Config"].as_object().is_some_and(|value| {
                    value.len() == 2 && value.contains_key("Image") && value.contains_key("Labels")
                })
                && object["Config"]["Image"].is_string()
                && object["Config"]["Labels"].as_object().is_some_and(|value| {
                    value.len() == 1 && value.get(OWNER).is_some_and(Value::is_string)
                })
        },
        "closed actual kernel cleanup ownership projection"
    );
    let charged = kernel_cleanup_charge(run.bytes.get(), body_bytes)
        .unwrap_or_else(|| panic!("checked kernel cleanup body accounting reconciliation"));
    assert!(
        charged <= MAX_BYTES,
        "unchanged aggregate kernel cleanup byte limit"
    );
    run.bytes.set(charged);
    (status, object.clone())
}

fn kernel_cleanup_with(
    attempted: &[bool],
    ids: &[Option<String>],
    inner: impl FnOnce() -> CleanupDisposition,
) -> CleanupDisposition {
    if attempted.len() != SLOTS
        || ids.len() != SLOTS
        || attempted
            .iter()
            .zip(ids)
            .any(|(attempted, id)| *attempted && !id.as_deref().is_some_and(identifier))
    {
        // No unknown-create name recovery or inner I/O is authorized here.
        return CleanupDisposition::OuterTeardownRequired;
    }
    inner()
}

fn remove_kernel_container(run: &HealthRun, index: usize) -> bool {
    let Some(id) = run.ids[index].as_deref().filter(|id| identifier(id)) else {
        return false;
    };
    let (status, value) = kernel_cleanup_inspect(run, &run.names[index]);
    if status == 404 {
        return true;
    }
    if status != 200 || !owned(run, &value, index, Some(id)) {
        return false;
    }
    if id == required("NATIVE_OUTER_CONTAINER_ID")
        || run
            .ids
            .iter()
            .enumerate()
            .any(|(other, registered)| other != index && registered.as_deref() == Some(id))
    {
        return false;
    }
    let (status, immediate) = kernel_cleanup_inspect(run, id);
    if status != 200 || !owned(run, &immediate, index, Some(id)) {
        return false;
    }
    run.api(
        "DELETE",
        &format!("/v{}/containers/{id}?force=1", run.api),
        None,
        true,
    )
    .0 == 204
        && run.inspect(id, true).0 == 404
        && run.inspect(&run.names[index], true).0 == 404
}

fn cleanup_kernel(run: &HealthRun, range: std::ops::Range<usize>) -> CleanupDisposition {
    kernel_cleanup_with(&run.attempted, &run.ids, || {
        let mut verified = true;
        for index in range.clone() {
            if run.attempted[index] {
                verified &= std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    remove_kernel_container(run, index)
                }))
                .unwrap_or(false);
            }
        }
        for _ in 0..2 {
            for index in range.clone() {
                if run.attempted[index] {
                    verified &= std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run.ids[index]
                            .as_ref()
                            .is_some_and(|id| run.inspect(id, true).0 == 404)
                            && run.inspect(&run.names[index], true).0 == 404
                    }))
                    .unwrap_or(false);
                }
            }
        }
        cleanup_disposition(verified)
    })
}

#[test]
fn kernel_cleanup_guard_and_body_accounting_controls_are_nonpositive_on_unknowns() {
    let attempted = vec![true; SLOTS];
    let valid: Vec<_> = (1..=SLOTS)
        .map(|value| Some(format!("{value:064x}")))
        .collect();
    for invalid in [None, Some("malformed".to_owned()), Some("A".repeat(64))] {
        let mut ids = valid.clone();
        ids[2] = invalid;
        let called = Cell::new(false);
        assert!(
            kernel_cleanup_with(&attempted, &ids, || {
                called.set(true);
                CleanupDisposition::VerifiedAbsent
            }) == CleanupDisposition::OuterTeardownRequired
                && !called.get(),
            "unknown kernel create ID forbids inner cleanup"
        );
    }
    let called = Cell::new(false);
    assert!(
        kernel_cleanup_with(&attempted, &valid, || {
            called.set(true);
            CleanupDisposition::VerifiedAbsent
        }) == CleanupDisposition::VerifiedAbsent
            && called.get(),
        "known canonical IDs allow ordinary cleanup"
    );
    let full = CLEANUP_INSPECT_BODY_BYTES + CLEANUP_PROJECTION_ENVELOPE;
    assert!(kernel_cleanup_room(MAX_CALLS - 1, MAX_BYTES - full));
    assert!(
        !kernel_cleanup_room(MAX_CALLS, 0)
            && !kernel_cleanup_room(0, MAX_BYTES - full + 1)
            && !kernel_cleanup_room(0, usize::MAX),
        "full body and stream reservation cannot overflow limits"
    );
    assert!(kernel_cleanup_charge(full, 8193) == Some(8193 + CLEANUP_PROJECTION_ENVELOPE));
    assert!(kernel_cleanup_charge(full, CLEANUP_INSPECT_BODY_BYTES) == Some(full));
    assert!(
        kernel_cleanup_charge(full, CLEANUP_INSPECT_BODY_BYTES + 1).is_none()
            && kernel_cleanup_charge(0, 1).is_none(),
        "unknown/oversize bodies cannot reconcile a reservation"
    );
}

#[test]
#[ignore = "requires exact disposable native harness"]
fn live_kernel_settings_match_engine() {
    let outer_backend = source_outer_backend();
    let target = ProofTarget::new_for("NATIVE_KERNEL_SETTINGS_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_KERNEL_SETTINGS_CANDIDATE_SHA",
        "NATIVE_KERNEL_SETTINGS_DEADLINE_EPOCH",
    );
    let started = Instant::now();
    run.names = CASES
        .into_iter()
        .flat_map(|(case, _, _)| {
            ["oracle", "rendered"].map(|role| format!("dl-ks-{}-{case}-{role}", run.run))
        })
        .collect();
    run.ids = vec![None; SLOTS];
    run.attempted = vec![false; SLOTS];
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    let owner = BoundOuterCleanupOwner::bind(&run);
    let mut retirement_uncertain = false;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_context");
        let outer = owner.snapshot.clone();
        let daemon_uid = run.context();
        let image = image_snapshot(&run);
        let outer_ns = outer_namespaces(&run);
        assert!(
            image["config"]["Volumes"].is_null() || image["config"]["Volumes"] == json!({}),
            "no borrowed automatic mounts"
        );
        let facts = run.facts.as_mut().unwrap();
        let scope = facts.capabilities[0].scope.clone();
        facts.capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::SecurityOptions,
            Capability::Sysctls,
            Capability::SysctlIpv4Forward,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: scope.clone(),
        })
        .collect();
        let mut slots = Vec::with_capacity(SLOTS);
        let mut captures: Vec<Value> = Vec::new();
        let mut retirement = None;
        let mut nets = BTreeSet::from([outer_ns.0]);
        let mut pids = BTreeSet::from([outer_ns.1]);
        let mut bridge = None;
        for batch in [0..CAPTURE_SLOTS, CAPTURE_SLOTS..SLOTS] {
            let first = batch.start == 0;
            let mut states = Vec::with_capacity(batch.len());
            eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_effects");
            for index in batch.clone() {
                create_kernel_fixture(&mut run, index);
                start_kernel_fixture(&run, index);
                let state = configured(&run, index, &image, WaitOp::RunningInspect);
                let observed = effect(&run, index);
                assert!(
                    nets.insert(observed["net_namespace"].as_u64().unwrap())
                        && pids.insert(observed["pid_namespace"].as_u64().unwrap()),
                    "private namespace identities distinct within the held batch and from outer"
                );
                assert!(
                    configured(&run, index, &image, WaitOp::StableInspect) == state,
                    "stable configured kernel fields and live worker"
                );
                assert!(
                    bridge.get_or_insert_with(|| state.bridge.clone()) == &state.bridge,
                    "same default bridge across kernel fixture phases"
                );
                let oracle = index.is_multiple_of(2);
                slots.push(json!({"role":if oracle{"oracle"}else{"rendered"},"id":run.ids[index],"name":run.names[index],"owner":run.run,"image_id":image["id"],
                    "wire":if oracle{"independent_cli"}else{"literal_rendered"},"security_availability":state.security.name(),"sysctls_availability":state.sysctls.name(),
                    "effect":observed,"effect_complete_ns":started.elapsed().as_nanos(),"running_after":true,"restart_count":0,"oom_killed":false,"cleanup":"absent"}));
                states.push(state);
            }
            let (body, time) = if first {
                (BODY_ALLOWANCE, ACQUIRE_TIME)
            } else {
                let prior = &captures[0];
                (
                    BODY_ALLOWANCE - prior["actual_body_bytes"].as_u64().unwrap() as usize,
                    ACQUIRE_TIME - Duration::from_nanos(prior["elapsed_ns"].as_u64().unwrap()),
                )
            };
            eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_capture");
            captures.push(acquisition(
                &run,
                batch.start,
                &states,
                outer_backend,
                body,
                time,
                started,
            ));
            if first {
                eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_retire");
                let before = (run.calls.get(), run.bytes.get());
                retirement_uncertain = true;
                run.borrowed_owner_phase = Some(BorrowedOwnerPhase::WorkRetirement);
                let begin = started.elapsed().as_nanos();
                assert!(
                    cleanup_kernel(&run, 0..RETIRE_SLOTS) == CleanupDisposition::VerifiedAbsent,
                    "kernel work retirement requires original verified absence"
                );
                let end = started.elapsed().as_nanos();
                let calls = run.calls.get() - before.0;
                let bytes = run.bytes.get() - before.1;
                assert!(
                    calls == RETIRE_CALLS
                        && (1..=RETIRE_SLOTS * CLEANUP_SLOT_BYTES).contains(&bytes),
                    "exact bounded kernel work retirement"
                );
                run.attempted[..RETIRE_SLOTS].fill(false);
                // Keep the seventh slot live and ordered across retirement.
                // Only the six removed fixtures can release their namespaces.
                let carried = &slots[RETIRE_SLOTS]["effect"];
                nets = BTreeSet::from([outer_ns.0, carried["net_namespace"].as_u64().unwrap()]);
                pids = BTreeSet::from([outer_ns.1, carried["pid_namespace"].as_u64().unwrap()]);
                run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
                retirement_uncertain = false;
                retirement =
                    Some(json!({"calls":calls,"bytes":bytes,"started_ns":begin,"finished_ns":end}));
            }
        }
        assert!(
            outer_backend.final_snapshot_room(run.calls.get(), run.bytes.get(), 3),
            "kernel work leaves all final ordinary read envelopes"
        );
        let (pairs, unpaired) = slots.as_chunks::<2>();
        assert!(unpaired.is_empty() && pairs.len() == CASES.len());
        let cases: Vec<_> = CASES.into_iter().zip(pairs).map(
            |((name, nnp, forwarding), containers)| {
                json!({"case":name,"authored_nnp":nnp,"authored_forwarding":forwarding,"containers":containers})
            }
        ).collect();
        run.finish_borrowed_work();
        (
            outer,
            daemon_uid,
            image,
            outer_ns,
            bridge.unwrap(),
            cases,
            captures,
            retirement.unwrap(),
        )
    }));
    let before_calls = run.calls.get();
    let before_bytes = run.bytes.get();
    let cleanup_started = Instant::now();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(cleanup_started));
    eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup");
    let disposition = if retirement_uncertain {
        CleanupDisposition::OuterTeardownRequired
    } else {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cleanup_kernel(&run, 0..SLOTS)
        }))
        .unwrap_or(CleanupDisposition::OuterTeardownRequired)
    };
    terminal_cleanup(&mut run, &owner, disposition);
    let (outer, daemon_uid, image, outer_ns, default_bridge, cases, captured, retirement) =
        require_verified_result(result, disposition);
    assert!(
        cleanup_started <= BorrowedOwnerPhase::Work.cutoff(run.deadline, false),
        "kernel work finishes before the reserved cleanup and final windows"
    );
    let final_started = Instant::now();
    let (cleanup_calls, cleanup_bytes) = run.begin_borrowed_final_with_body_allowance(
        final_started,
        before_calls,
        before_bytes,
        TERMINAL_SLOTS * 2 * CLEANUP_INSPECT_BODY_BYTES,
    );
    let final_before = (run.calls.get(), run.bytes.get());
    assert!(
        !run.image_attempted
            && run.derived_id.is_none()
            && image_snapshot(&run) == image
            && outer_context(&run) == outer
            && outer_namespaces(&run) == outer_ns,
        "unchanged borrowed image outer and namespaces"
    );
    let ordinary_calls = run.calls.get() - cleanup_calls;
    let ordinary_bytes = run.bytes.get() - cleanup_bytes;
    let finished = Instant::now();
    let final_cutoff = run.borrowed_final_cutoff();
    let context_calls = if run.lane.starts_with("debian11-") {
        13
    } else {
        12
    };
    assert!(
        ordinary_calls
            == context_calls
                + SLOTS * OBSERVE_CALLS
                + 2 * ACQUIRE_CALLS
                + RETIRE_CALLS
                + 2 * outer_backend.snapshot_extra_calls()
            && run.calls.get() - final_before.0 == 3 + outer_backend.snapshot_extra_calls()
            && ordinary_bytes >= BODY_ALLOWANCE + 1 + 2 * outer_backend.snapshot_extra_bytes()
            && ordinary_bytes <= MAX_BYTES - CLEANUP_BYTES
            && cleanup_calls == TERMINAL_CALLS
            && cleanup_bytes <= TERMINAL_SLOTS * CLEANUP_SLOT_BYTES,
        "closed kernel accounting"
    );
    assert!(
        finished < final_cutoff,
        "kernel final reads fit unchanged owner deadline"
    );
    let accounting = json!({
        "ordinary_calls":ordinary_calls,"ordinary_bytes":ordinary_bytes,
        "before_cleanup_calls":before_calls,"before_cleanup_bytes":before_bytes,
        "cleanup_calls":cleanup_calls,"cleanup_bytes":cleanup_bytes,
        "final_calls":run.calls.get()-final_before.0,"final_bytes":run.bytes.get()-final_before.1,
        "work_ns":(cleanup_started-started).as_nanos(),"cleanup_ns":(final_started-cleanup_started).as_nanos(),
        "final_ns":(finished-final_started).as_nanos(),"elapsed_ns":(finished-started).as_nanos(),
        "deadline_ns":(run.deadline-started).as_nanos(),"cleanup_reserve_seconds":46,"final_reserve_seconds":22,
        "initial_context_acquisition":{"max_requests":16,"max_body_bytes":2097152,"max_elapsed_seconds":15,"accounting":"separate_existing_bound"}
    });
    let proof = json!({"schema_version":2,"contract":CONTRACT,"scope":"diagonal_and_independently_authored_fields","capability_admission":[],"catalogue_admission":false,
        "context":{"candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,"rendering_api":run.api,
            "acquisition_api":if run.lane.starts_with("debian11-"){"1.41"}else{"1.49"},"mode":if run.mode==DaemonMode::Rootless{"rootless"}else{"rootful"},
            "docker_package":if run.lane.starts_with("debian11-"){"20.10.5+dfsg1-1+deb11u2"}else{""},"fixture_image":run.base,"daemon_uid":daemon_uid,"outer":outer},
        "borrowed_image":{"id":image["id"],"identity":"unchanged","removal":"not_owned"},"outer_namespaces":{"net":outer_ns.0,"pid":outer_ns.1,"unchanged":true},
        "default_bridge_id":default_bridge,"cases":cases,"acquisition":captured,
        "accounting":accounting,"retirement":retirement,
        "cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_proof");
    target.publish_before(&proof, final_cutoff);
}

fn start_kernel_fixture(run: &HealthRun, index: usize) {
    let _scope = start_observation::KernelStart::for_owner(
        std::ptr::from_ref(run).addr(),
        index,
        CASES[index / 2].0,
    );
    let _wait = WaitScope::http_start(run, index);
    start(run, index);
}

#[test]
fn kernel_wait_arms_both_start_roles_only_after_the_matching_http_capture() {
    use super::super::kernel_wait::armed_start;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut run = super::default_effect::allowlist_fixture("upstream-rootless");
    // An impossible proc-fd path makes curl fail without any daemon or listener.
    run.socket = "/proc/self/fd/-1".into();
    run.ids[0] = Some("a".repeat(64));
    run.ids[1] = Some("b".repeat(64));

    for slot in 0..2 {
        let id = run.ids[slot].as_deref().unwrap();
        let next_id = run.ids[1 - slot].as_deref().unwrap();
        let _scope = WaitScope::http_start(&run, slot);
        let calls = run.calls.get();

        let inspect = catch_unwind(AssertUnwindSafe(|| run.inspect(id, false)))
            .expect_err("neighboring inspect still fails at the waited command guard");
        assert_eq!(
            inspect.downcast_ref::<&str>().copied(),
            Some("original native command must complete successfully")
        );
        assert_eq!(run.calls.get(), calls + 1);
        assert_eq!(armed_start(), None);

        let other_path = format!("/v1.56/containers/{next_id}/start");
        let other = run.api_capture("POST", &other_path, None, false);
        assert!(!other.status.success());
        assert_eq!(armed_start(), None);

        let start_path = format!("/v1.56/containers/{id}/start");
        let capture = run.api_capture("POST", &start_path, None, false);
        assert!(!capture.status.success());
        assert_eq!(run.calls.get(), calls + 3);
        assert_eq!(armed_start(), Some((slot, "http")));
        let failed = catch_unwind(|| capture.require_success())
            .expect_err("the armed START still fails at the waited command guard");
        assert_eq!(
            failed.downcast_ref::<&str>().copied(),
            Some("original native command must complete successfully")
        );
        assert_eq!(armed_start(), None);
    }
}

#[test]
fn kernel_independent_options_keep_exact_omissions_and_existing_cleanup_reserves() {
    let rows = [
        ("omitted", vec![], json!({})),
        (
            "false_zero",
            vec![
                "--security-opt",
                "no-new-privileges:false",
                "--sysctl",
                "net.ipv4.ip_forward=0",
            ],
            json!({"SecurityOpt":["no-new-privileges:false"],"Sysctls":{"net.ipv4.ip_forward":"0"}}),
        ),
        (
            "true_one",
            vec![
                "--security-opt",
                "no-new-privileges:true",
                "--sysctl",
                "net.ipv4.ip_forward=1",
            ],
            json!({"SecurityOpt":["no-new-privileges:true"],"Sysctls":{"net.ipv4.ip_forward":"1"}}),
        ),
        (
            "nnp_false_only",
            vec!["--security-opt", "no-new-privileges:false"],
            json!({"SecurityOpt":["no-new-privileges:false"]}),
        ),
        (
            "nnp_true_only",
            vec!["--security-opt", "no-new-privileges:true"],
            json!({"SecurityOpt":["no-new-privileges:true"]}),
        ),
        (
            "forward_zero_only",
            vec!["--sysctl", "net.ipv4.ip_forward=0"],
            json!({"Sysctls":{"net.ipv4.ip_forward":"0"}}),
        ),
        (
            "forward_one_only",
            vec!["--sysctl", "net.ipv4.ip_forward=1"],
            json!({"Sysctls":{"net.ipv4.ip_forward":"1"}}),
        ),
    ];
    for ((name, nnp, forwarding), (expected_name, cli, literal)) in CASES.into_iter().zip(rows) {
        assert_eq!(name, expected_name);
        assert_eq!(kernel_cli_options(name), cli.as_slice());
        assert_eq!(kernel_literal_host_config(name), literal);
        assert_eq!(literal.get("SecurityOpt").is_some(), nnp.is_some());
        assert_eq!(literal.get("Sysctls").is_some(), forwarding.is_some());
    }

    assert_eq!((RETIRE_CALLS, TERMINAL_CALLS), (54, 72));
    assert!(std::hint::black_box(TERMINAL_CALLS) <= CLEANUP_CALLS);
    assert!(std::hint::black_box(TERMINAL_SLOTS * CLEANUP_SLOT_BYTES) <= CLEANUP_BYTES);
    let phase = BorrowedOwnerPhase::WorkRetirement;
    let last = MAX_BYTES - CLEANUP_BYTES - CLEANUP_INSPECT_BODY_BYTES - CLEANUP_PROJECTION_ENVELOPE;
    let calls = MAX_CALLS - CLEANUP_CALLS - 1;
    assert!(phase.capture_room(calls, last + CLEANUP_INSPECT_BODY_BYTES, true));
    assert!(!phase.capture_room(calls, last + CLEANUP_INSPECT_BODY_BYTES + 1, true));
    assert!(!phase.capture_room(calls + 1, last + CLEANUP_INSPECT_BODY_BYTES, true));
    let deadline = Instant::now() + Duration::from_secs(180);
    assert_eq!(
        phase.cutoff(deadline, true),
        deadline - Duration::from_secs(68)
    );
}

#[test]
fn kernel_receipt_and_namespace_controls_refuse_partial_duplicate_and_wrong_kind() {
    assert!(receipt(b"pre_pid 1\n").is_none());
    assert!(receipt(b"pre_pid 1\npre_pid 1\n").is_none());
    assert!(namespace("net:[42]", "net") == Some(42));
    for value in [
        "net:[0]",
        "net:[01]",
        "net:[+1]",
        "pid:[42]",
        "net:[18446744073709551616]",
    ] {
        assert!(namespace(value, "net").is_none());
    }
}
