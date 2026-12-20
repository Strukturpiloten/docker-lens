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
use std::ops::Range;

const CONTRACT: &str = "kernel-settings-v3";
const FILENAME: &str = "kernel-settings-v3.json";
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
const RETIRE_SLOTS: usize = 7;
const OBSERVE_CALLS: usize = 7;
// Aggregate reservation across all three acquisitions.
const ACQUIRE_CALLS: usize = 32;
const ACQUIRE_EXPANSIONS: usize = 8;
const ACQUIRE_TIME: Duration = Duration::from_secs(10);
const BODY_ALLOWANCE: usize = 512 * 1024;
const CAPTURE_RESPONSE_BYTES: usize = 128 * 1024;
const CLEANUP_INSPECT_BODY_BYTES: usize = 65536;
const CLEANUP_PROJECTION_ENVELOPE: usize = 8192 + 2048;
const REMOVE_AND_VERIFY_CALLS: usize = 9;
const RETIRE_CALLS: usize = RETIRE_SLOTS * REMOVE_AND_VERIFY_CALLS;
const TERMINAL_SLOTS: usize = SLOTS - RETIRE_SLOTS;
const TERMINAL_CALLS: usize = TERMINAL_SLOTS * REMOVE_AND_VERIFY_CALLS;
const CLEANUP_SLOT_BYTES: usize =
    2 * CLEANUP_INSPECT_BODY_BYTES + REMOVE_AND_VERIFY_CALLS * CLEANUP_PROJECTION_ENVELOPE;
const ORDINARY_CAPTURE_ENVELOPE: usize = 65_550 + 8192;
const CONTINUITY_SLOTS: [usize; 6] = [6, 8, 9, 10, 11, 12];

struct KernelBatch {
    slots: Range<usize>,
    reserved_calls: usize,
    retire: Option<Range<usize>>,
}

const BATCHES: [KernelBatch; 3] = [
    KernelBatch {
        slots: 0..7,
        reserved_calls: 16,
        retire: Some(0..6),
    },
    KernelBatch {
        slots: 7..13,
        reserved_calls: 10,
        retire: Some(7..8),
    },
    KernelBatch {
        slots: 13..SLOTS,
        reserved_calls: 6,
        retire: None,
    },
];

struct KernelNamespaces {
    outer: (u64, u64),
    observed: [Option<(u64, u64)>; SLOTS],
    live: [bool; SLOTS],
}

impl KernelNamespaces {
    fn new(outer: (u64, u64)) -> Self {
        Self {
            outer,
            observed: [None; SLOTS],
            live: [false; SLOTS],
        }
    }

    fn reserve(&mut self, slot: usize, net: u64, pid: u64) -> bool {
        if self.observed[slot].is_some()
            || net == 0
            || pid == 0
            || net == self.outer.0
            || pid == self.outer.1
            || self.observed.iter().zip(self.live).any(|(identity, live)| {
                live && identity
                    .is_some_and(|(other_net, other_pid)| net == other_net || pid == other_pid)
            })
        {
            return false;
        }
        self.observed[slot] = Some((net, pid));
        self.live[slot] = true;
        true
    }

    fn release(&mut self, slots: Range<usize>) {
        assert!(
            self.live[slots.clone()].iter().all(|live| *live),
            "release only live kernel namespace reservations"
        );
        self.live[slots].fill(false);
    }

    fn open_fixture(&self, slot: usize, open: impl FnOnce()) {
        assert!(
            self.observed.iter().position(Option::is_none) == Some(slot)
                && (slot < 7 || (self.live[..6].iter().all(|live| !live) && self.live[6]))
                && (slot < 13 || (!self.live[7] && self.live[8..13].iter().all(|live| *live))),
            "kernel fixture may open only after the required verified retirement"
        );
        open();
    }
}

#[derive(Clone, Copy)]
struct AcquisitionBudget {
    body: usize,
    time: Duration,
}

impl AcquisitionBudget {
    fn after(self, body: usize, time: Duration) -> Option<Self> {
        if body == 0 || time.is_zero() {
            return None;
        }
        Some(Self {
            body: self.body.checked_sub(body)?,
            time: self.time.checked_sub(time)?,
        })
    }
}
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
struct FixtureGeneration {
    pid: u64,
    started_at: String,
}

#[derive(Eq, PartialEq)]
struct FixtureSample {
    security: FieldState,
    sysctls: FieldState,
    image: String,
    generation: FixtureGeneration,
    bridge: String,
}

fn kernel_started_at(value: &Value) -> Option<&str> {
    value["State"]["StartedAt"]
        .as_str()
        .filter(|text| timestamp_ns(text).is_some_and(|ns| ns > 0))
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
        generation: FixtureGeneration {
            pid: value["State"]["Pid"].as_u64().unwrap(),
            started_at: kernel_started_at(value)
                .expect("positive kernel fixture StartedAt generation")
                .to_owned(),
        },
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

fn kernel_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
) -> (String, Vec<FixtureGeneration>) {
    let [version, info, containers @ .., bridge] = capture.exchanges() else {
        panic!("complete kernel capture request roster");
    };
    assert!(
        !states.is_empty()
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
    let mut generations = Vec::with_capacity(states.len());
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
        let acquired = fixture_sample(run, index, &acquired_body(exchange));
        assert!(
            acquired == *state,
            "kernel capture drift from the observed live fixture"
        );
        generations.push(acquired.generation);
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
    (kernel_hex(&joined_ids.finalize()), generations)
}

fn acquisition(
    run: &HealthRun,
    batch: &KernelBatch,
    states: &[FixtureSample],
    outer_backend: SourceOuterBackend,
    remaining: &mut AcquisitionBudget,
    owner_started: Instant,
) -> (Value, Vec<FixtureGeneration>) {
    let started = Instant::now();
    let start_index = batch.slots.start;
    let count = batch.slots.len();
    let reserved_calls = batch.reserved_calls;
    let body_allowance = remaining.body;
    let response_allowance = body_allowance.min(CAPTURE_RESPONSE_BYTES);
    assert!(
        states.len() == count
            && count > 0
            && count < ACQUIRE_EXPANSIONS
            && (count + 3..=16).contains(&reserved_calls),
        "closed exact kernel acquisition batch"
    );
    let calls = run.calls.get().checked_add(reserved_calls).unwrap();
    let bytes = run.bytes.get().checked_add(body_allowance).unwrap();
    assert!(
        outer_backend.final_snapshot_room(calls, bytes, 3),
        "charged kernel capture and final snapshots"
    );
    let elapsed = run.acquisition_remaining().min(remaining.time);
    assert!(
        !elapsed.is_zero() && body_allowance > 0,
        "remaining shared kernel acquisition budget"
    );
    run.calls.set(calls);
    run.bytes.set(bytes);
    let ids = run.ids[batch.slots.clone()]
        .iter()
        .map(|id| NativeId::new(id.as_ref().unwrap().clone()).unwrap())
        .collect();
    let capture = acquire(
        &Endpoint::unix_socket(PathBuf::from(&run.socket)),
        Selector::ContainerIds(ids),
        Limits {
            max_requests: reserved_calls,
            max_selected_resources: count,
            max_expansions: ACQUIRE_EXPANSIONS,
            max_response_bytes: response_allowance,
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
    let (joined_ids_sha256, generations) =
        validate_acquired_fixtures(run, start_index, states, &capture, api);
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
    let body_bytes = capture
        .exchanges()
        .iter()
        .try_fold(0usize, |total, exchange| {
            let body = exchange.body().as_bytes().len();
            (body <= response_allowance).then_some(())?;
            total.checked_add(body)
        })
        .expect("bounded kernel capture bodies");
    let measured = started.elapsed();
    assert!(
        measured <= elapsed,
        "shared kernel acquisition elapsed cutoff"
    );
    *remaining = remaining
        .after(body_bytes, measured)
        .expect("bounded shared kernel acquisition ledger");
    // Both earlier acquisitions release only verified unused body capacity.
    // The final reservation leaves the whole common allowance in the ledger.
    if batch.retire.is_some() {
        run.bytes.set(bytes.checked_sub(remaining.body).unwrap());
    }
    let receipt = json!({"selected_ids":count,"api":format!("{}.{}",api.major,api.minor),"daemon_mode_evidence":mode,
        "joined_ids_sha256":joined_ids_sha256,"bridge_id":states[0].bridge,
        "reserved_calls":reserved_calls,"reserved_body_bytes":body_allowance,"actual_requests":capture.exchanges().len(),"actual_body_bytes":body_bytes,
        "started_ns":(started-owner_started).as_nanos(),"elapsed_ns":measured.as_nanos(),"elapsed_limit_ns":elapsed.as_nanos(),
        "max_response_bytes":response_allowance,"actual_expansions":capture.bounds().expansions});
    (receipt, generations)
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
    outer_id: &str,
    inner: impl FnOnce() -> CleanupDisposition,
) -> CleanupDisposition {
    let mut registered = BTreeSet::from([outer_id]);
    if attempted.len() != SLOTS
        || ids.len() != SLOTS
        || !identifier(outer_id)
        || attempted.iter().zip(ids).any(|(attempted, id)| {
            if let Some(id) = id.as_deref() {
                !identifier(id) || !registered.insert(id)
            } else {
                *attempted
            }
        })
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
        // Failure cleanup can still prove final absence. Work retirement
        // must attest an actual owned removal before the next group opens.
        return !matches!(
            run.borrowed_owner_phase,
            Some(BorrowedOwnerPhase::WorkRetirement)
        );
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

fn cleanup_kernel(run: &HealthRun, range: Range<usize>) -> CleanupDisposition {
    kernel_cleanup_with(
        &run.attempted,
        &run.ids,
        &required("NATIVE_OUTER_CONTAINER_ID"),
        || {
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
        },
    )
}

fn commit_kernel_retirement(
    attempted: &mut [bool],
    namespaces: &mut KernelNamespaces,
    slots: Range<usize>,
    disposition: CleanupDisposition,
    calls: usize,
    bytes: usize,
) {
    assert!(
        disposition == CleanupDisposition::VerifiedAbsent,
        "kernel work retirement requires original verified absence"
    );
    assert!(
        !slots.is_empty()
            && attempted[slots.clone()].iter().all(|created| *created)
            && calls == slots.len() * REMOVE_AND_VERIFY_CALLS
            && (1..=slots.len() * CLEANUP_SLOT_BYTES).contains(&bytes),
        "exact bounded kernel work retirement"
    );
    // Keep every registered ID. Only these proven-absent fixtures can
    // release their typed namespace reservations and active cleanup slots.
    namespaces.release(slots.clone());
    attempted[slots].fill(false);
}

fn kernel_terminal_disposition(
    retirement_uncertain: bool,
    cleanup: impl FnOnce() -> CleanupDisposition,
) -> CleanupDisposition {
    if retirement_uncertain {
        CleanupDisposition::OuterTeardownRequired
    } else {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup))
            .unwrap_or(CleanupDisposition::OuterTeardownRequired)
    }
}

fn kernel_continuity_room(outer_backend: SourceOuterBackend, calls: usize, bytes: usize) -> bool {
    calls
        .checked_add(1)
        .zip(bytes.checked_add(ORDINARY_CAPTURE_ENVELOPE))
        .is_some_and(|(calls, bytes)| outer_backend.final_snapshot_room(calls, bytes, 3))
}

fn kernel_continuity_body(output: &[u8]) -> Option<Value> {
    let body = output.strip_suffix(b"\n200")?;
    serde_json::from_slice::<UniqueDiagnosticJson>(body)
        .ok()
        .map(|value| value.0)
}

fn checked_kernel_continuity_row(
    run: &HealthRun,
    index: usize,
    output: &[u8],
    original: &FixtureGeneration,
    state: &FixtureSample,
    clock: impl FnOnce() -> u128,
) -> Value {
    let value = kernel_continuity_body(output)
        .expect("exact successful kernel continuity inspect response");
    let observed = fixture_sample(run, index, &value);
    assert!(
        observed == *state && observed.generation == *original,
        "unchanged owned live kernel fixture generation after final acquisition"
    );
    json!([
        original.pid,
        original.started_at,
        observed.generation.pid,
        observed.generation.started_at,
        clock()
    ])
}

fn verify_kernel_continuity(
    run: &HealthRun,
    index: usize,
    state: &FixtureSample,
    acquired: &FixtureGeneration,
    outer_backend: SourceOuterBackend,
    started: Instant,
) -> (Value, usize) {
    let before = (run.calls.get(), run.bytes.get());
    assert!(
        kernel_continuity_room(outer_backend, before.0, before.1),
        "kernel continuity leaves all final ordinary read envelopes"
    );
    let id = run.ids[index]
        .as_deref()
        .filter(|id| identifier(id))
        .expect("registered kernel continuity ID");
    let path = format!("/v{}/containers/{id}/json", run.api);
    assert!(
        run.request_allowed_with_body("GET", &path, None),
        "allowlisted exact native request"
    );
    let output = run.api_capture("GET", &path, None, false).require_success();
    let row = checked_kernel_continuity_row(run, index, &output, acquired, state, || {
        started.elapsed().as_nanos()
    });
    let bytes = run
        .bytes
        .get()
        .checked_sub(before.1)
        .filter(|bytes| (1..=ORDINARY_CAPTURE_ENVELOPE).contains(bytes))
        .expect("exact bounded ordinary kernel continuity read");
    assert!(
        run.calls.get().checked_sub(before.0) == Some(1),
        "exact bounded ordinary kernel continuity read"
    );
    (row, bytes)
}

fn kernel_ordinary_calls(debian: bool, backend: SourceOuterBackend) -> usize {
    12 + usize::from(debian)
        + SLOTS * OBSERVE_CALLS
        + ACQUIRE_CALLS
        + RETIRE_CALLS
        + CONTINUITY_SLOTS.len()
        + 2 * backend.snapshot_extra_calls()
}

fn kernel_case_rows(slots: &[Value]) -> Vec<Value> {
    let (pairs, unpaired) = slots.as_chunks::<2>();
    assert!(unpaired.is_empty() && pairs.len() == CASES.len());
    CASES.into_iter().zip(pairs).map(
        |((name, nnp, forwarding), containers)| {
            json!({"case":name,"authored_nnp":nnp,"authored_forwarding":forwarding,"containers":containers})
        }
    ).collect()
}

fn kernel_slot_receipt(
    run: &HealthRun,
    index: usize,
    state: &FixtureSample,
    observed: Value,
    completed: u128,
) -> Value {
    let oracle = index.is_multiple_of(2);
    json!({"role":if oracle{"oracle"}else{"rendered"},"id":run.ids[index],"name":run.names[index],"owner":run.run,"image_id":state.image,
        "wire":if oracle{"independent_cli"}else{"literal_rendered"},"security_availability":state.security.name(),"sysctls_availability":state.sysctls.name(),
        "effect":observed,"effect_complete_ns":completed,"running_after":true,"restart_count":0,"oom_killed":false,"cleanup":"absent"})
}

struct KernelEvidence {
    bridge: String,
    cases: Vec<Value>,
    acquisitions: Vec<Value>,
    retirements: Vec<Value>,
    continuity: Value,
}

impl KernelEvidence {
    fn proof(
        self,
        context: Value,
        image_id: &Value,
        outer_ns: (u64, u64),
        accounting: Value,
    ) -> Value {
        json!({"schema_version":3,"contract":CONTRACT,"scope":"diagonal_and_independently_authored_fields","capability_admission":[],"catalogue_admission":false,
            "context":context,"borrowed_image":{"id":image_id,"identity":"unchanged","removal":"not_owned"},
            "outer_namespaces":{"net":outer_ns.0,"pid":outer_ns.1,"unchanged":true},
            "default_bridge_id":self.bridge,"cases":self.cases,"acquisition":self.acquisitions,
            "acquisition_limits":{"max_expansions":ACQUIRE_EXPANSIONS,"route":"explicit_unix_socket","decoded":"effective_security_and_sysctls_agree","byte_scope":"decoded_response_bodies_only",
                "separate_transport_bounds":{"response_header_bytes":16384,"chunk_line_bytes":64,"chunk_payload_crlf_bytes":2,"final_trailer_line_bytes":16384,"actual_wire_bytes":"not_measured"}},
            "accounting":accounting,"retirement":self.retirements,"continuity":self.continuity,
            "cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}})
    }
}

#[test]
fn kernel_cleanup_guard_and_body_accounting_controls_are_nonpositive_on_unknowns() {
    let attempted = vec![true; SLOTS];
    let outer = "f".repeat(64);
    let valid: Vec<_> = (1..=SLOTS)
        .map(|value| Some(format!("{value:064x}")))
        .collect();
    for invalid in [
        None,
        Some("malformed".to_owned()),
        Some("A".repeat(64)),
        valid[0].clone(),
        Some(outer.clone()),
    ] {
        let mut ids = valid.clone();
        ids[2] = invalid;
        let called = Cell::new(false);
        assert!(
            kernel_cleanup_with(&attempted, &ids, &outer, || {
                called.set(true);
                CleanupDisposition::VerifiedAbsent
            }) == CleanupDisposition::OuterTeardownRequired
                && !called.get(),
            "unknown kernel create ID forbids inner cleanup"
        );
    }
    let called = Cell::new(false);
    assert!(
        kernel_cleanup_with(&attempted, &valid, &outer, || {
            called.set(true);
            CleanupDisposition::VerifiedAbsent
        }) == CleanupDisposition::VerifiedAbsent
            && called.get(),
        "known canonical IDs allow ordinary cleanup"
    );
    let mut partially_retired = attempted.clone();
    partially_retired[2] = false;
    let mut collision = valid.clone();
    collision[7] = valid[2].clone();
    assert!(
        kernel_cleanup_with(&partially_retired, &collision, &outer, || {
            panic!("retired ID aliases still forbid all cleanup I/O")
        }) == CleanupDisposition::OuterTeardownRequired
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

struct KernelRetirement {
    disposition: CleanupDisposition,
    calls: usize,
    bytes: usize,
    started_ns: u128,
    finished_ns: u128,
}

trait KernelWorkOperations {
    fn begin_effects(&mut self);
    fn create(&mut self, index: usize);
    fn start(&mut self, index: usize);
    fn inspect(&mut self, index: usize, operation: WaitOp) -> FixtureSample;
    fn effect(&mut self, index: usize) -> Value;
    fn record_fixture(&mut self, index: usize, state: FixtureSample, observed: Value);
    fn acquire(&mut self, batch: &KernelBatch);
    fn retire(&mut self, slots: Range<usize>) -> KernelRetirement;
    fn attempted(&mut self) -> &mut [bool];
    fn retired(&mut self, retirement: KernelRetirement);
    fn continuity(&mut self, index: usize);
}

// This is the live producer's operation order. Only the observations and
// transport are supplied by the caller so the same gates can run inertly.
fn run_kernel_schedule(work: &mut impl KernelWorkOperations, outer_ns: (u64, u64)) -> String {
    let mut namespaces = KernelNamespaces::new(outer_ns);
    let mut bridge = None;
    for batch in BATCHES {
        work.begin_effects();
        for index in batch.slots.clone() {
            namespaces.open_fixture(index, || {
                work.create(index);
                work.start(index);
            });
            let state = work.inspect(index, WaitOp::RunningInspect);
            let observed = work.effect(index);
            assert!(
                namespaces.reserve(
                    index,
                    observed["net_namespace"].as_u64().unwrap(),
                    observed["pid_namespace"].as_u64().unwrap(),
                ),
                "private namespace identities distinct within the held batch and from outer"
            );
            assert!(
                work.inspect(index, WaitOp::StableInspect) == state,
                "stable configured kernel fields and live worker"
            );
            assert!(
                bridge.get_or_insert_with(|| state.bridge.clone()) == &state.bridge,
                "same default bridge across kernel fixture phases"
            );
            work.record_fixture(index, state, observed);
        }
        work.acquire(&batch);
        if let Some(retire) = batch.retire {
            let retirement = work.retire(retire.clone());
            commit_kernel_retirement(
                work.attempted(),
                &mut namespaces,
                retire,
                retirement.disposition,
                retirement.calls,
                retirement.bytes,
            );
            work.retired(retirement);
        }
    }
    assert!(
        work.attempted()
            .iter()
            .copied()
            .eq((0..SLOTS).map(|slot| CONTINUITY_SLOTS.contains(&slot) || slot == SLOTS - 1)),
        "exact terminal kernel fixture roster"
    );
    for index in CONTINUITY_SLOTS {
        work.continuity(index);
    }
    bridge.unwrap()
}

struct LiveKernelWork<'a> {
    run: &'a mut HealthRun,
    image: &'a Value,
    outer_backend: SourceOuterBackend,
    started: Instant,
    retirement_uncertain: &'a mut bool,
    slots: Vec<Value>,
    states: Vec<FixtureSample>,
    acquired: Vec<FixtureGeneration>,
    captures: Vec<Value>,
    retirements: Vec<Value>,
    continuity_rows: Vec<Value>,
    retirement_bytes: usize,
    continuity_bytes: usize,
    remaining: AcquisitionBudget,
}

impl KernelWorkOperations for LiveKernelWork<'_> {
    fn begin_effects(&mut self) {
        eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_effects");
    }

    fn create(&mut self, index: usize) {
        create_kernel_fixture(self.run, index);
    }

    fn start(&mut self, index: usize) {
        start_kernel_fixture(self.run, index);
    }

    fn inspect(&mut self, index: usize, operation: WaitOp) -> FixtureSample {
        configured(self.run, index, self.image, operation)
    }

    fn effect(&mut self, index: usize) -> Value {
        effect(self.run, index)
    }

    fn record_fixture(&mut self, index: usize, state: FixtureSample, observed: Value) {
        self.slots.push(kernel_slot_receipt(
            self.run,
            index,
            &state,
            observed,
            self.started.elapsed().as_nanos(),
        ));
        self.states.push(state);
    }

    fn acquire(&mut self, batch: &KernelBatch) {
        eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_capture");
        let (capture, generations) = acquisition(
            self.run,
            batch,
            &self.states[batch.slots.clone()],
            self.outer_backend,
            &mut self.remaining,
            self.started,
        );
        self.captures.push(capture);
        self.acquired.extend(generations);
    }

    fn retire(&mut self, slots: Range<usize>) -> KernelRetirement {
        eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_retire");
        let before = (self.run.calls.get(), self.run.bytes.get());
        *self.retirement_uncertain = true;
        self.run.borrowed_owner_phase = Some(BorrowedOwnerPhase::WorkRetirement);
        let started_ns = self.started.elapsed().as_nanos();
        let disposition = cleanup_kernel(self.run, slots);
        let finished_ns = self.started.elapsed().as_nanos();
        KernelRetirement {
            disposition,
            calls: self.run.calls.get().checked_sub(before.0).unwrap(),
            bytes: self.run.bytes.get().checked_sub(before.1).unwrap(),
            started_ns,
            finished_ns,
        }
    }

    fn attempted(&mut self) -> &mut [bool] {
        &mut self.run.attempted
    }

    fn retired(&mut self, retirement: KernelRetirement) {
        self.run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
        *self.retirement_uncertain = false;
        self.retirement_bytes += retirement.bytes;
        self.retirements
            .push(json!({"calls":retirement.calls,"bytes":retirement.bytes,
            "started_ns":retirement.started_ns,"finished_ns":retirement.finished_ns}));
    }

    fn continuity(&mut self, index: usize) {
        let (row, bytes) = verify_kernel_continuity(
            self.run,
            index,
            &self.states[index],
            &self.acquired[index],
            self.outer_backend,
            self.started,
        );
        self.continuity_rows.push(row);
        self.continuity_bytes += bytes;
    }
}

impl LiveKernelWork<'_> {
    fn finish(self, bridge: String) -> KernelEvidence {
        assert!(
            self.run.bytes.get()
                >= BODY_ALLOWANCE
                    + self.retirement_bytes
                    + self.continuity_bytes
                    + self.outer_backend.snapshot_extra_bytes(),
            "ordinary Work ledger includes all bounded kernel reads"
        );
        assert!(
            self.outer_backend
                .final_snapshot_room(self.run.calls.get(), self.run.bytes.get(), 3),
            "kernel work leaves all final ordinary read envelopes"
        );
        let evidence = KernelEvidence {
            bridge,
            cases: kernel_case_rows(&self.slots),
            acquisitions: self.captures,
            retirements: self.retirements,
            continuity: json!({"rows":self.continuity_rows,"bytes":self.continuity_bytes}),
        };
        self.run.finish_borrowed_work();
        evidence
    }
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
        let mut work = LiveKernelWork {
            run: &mut run,
            image: &image,
            outer_backend,
            started,
            retirement_uncertain: &mut retirement_uncertain,
            slots: Vec::with_capacity(SLOTS),
            states: Vec::with_capacity(SLOTS),
            acquired: Vec::with_capacity(SLOTS),
            captures: Vec::with_capacity(BATCHES.len()),
            retirements: Vec::with_capacity(BATCHES.len() - 1),
            continuity_rows: Vec::with_capacity(CONTINUITY_SLOTS.len()),
            retirement_bytes: 0,
            continuity_bytes: 0,
            remaining: AcquisitionBudget {
                body: BODY_ALLOWANCE,
                time: ACQUIRE_TIME,
            },
        };
        let bridge = run_kernel_schedule(&mut work, outer_ns);
        let evidence = work.finish(bridge);
        (outer, daemon_uid, image, outer_ns, evidence)
    }));
    let before_calls = run.calls.get();
    let before_bytes = run.bytes.get();
    let cleanup_started = Instant::now();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(cleanup_started));
    eprintln!("DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup");
    let disposition =
        kernel_terminal_disposition(retirement_uncertain, || cleanup_kernel(&run, 0..SLOTS));
    terminal_cleanup(&mut run, &owner, disposition);
    let (outer, daemon_uid, image, outer_ns, evidence) =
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
    let final_calls = run.calls.get() - final_before.0;
    let final_bytes = run.bytes.get() - final_before.1;
    let finished = Instant::now();
    let final_cutoff = run.borrowed_final_cutoff();
    let expected_calls = kernel_ordinary_calls(run.lane.starts_with("debian11-"), outer_backend);
    assert!(
        ordinary_calls == expected_calls
            && before_calls + final_calls == ordinary_calls
            && final_calls == 3 + outer_backend.snapshot_extra_calls()
            && before_bytes + final_bytes == ordinary_bytes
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
        "final_calls":final_calls,"final_bytes":final_bytes,
        "work_ns":(cleanup_started-started).as_nanos(),"cleanup_ns":(final_started-cleanup_started).as_nanos(),
        "final_ns":(finished-final_started).as_nanos(),"elapsed_ns":(finished-started).as_nanos(),
        "deadline_ns":(run.deadline-started).as_nanos(),"cleanup_reserve_seconds":46,"final_reserve_seconds":22,
        "initial_context_acquisition":{"max_requests":16,"max_body_bytes":2097152,"max_elapsed_seconds":15,"accounting":"separate_existing_bound"}
    });
    let context = json!({"candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,"rendering_api":run.api,
        "acquisition_api":if run.lane.starts_with("debian11-"){"1.41"}else{"1.49"},"mode":if run.mode==DaemonMode::Rootless{"rootless"}else{"rootful"},
        "docker_package":if run.lane.starts_with("debian11-"){"20.10.5+dfsg1-1+deb11u2"}else{""},"fixture_image":run.base,"daemon_uid":daemon_uid,"outer":outer});
    let proof = evidence.proof(context, &image["id"], outer_ns, accounting);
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

    assert_eq!((RETIRE_CALLS, TERMINAL_CALLS), (63, 63));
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

#[test]
fn kernel_v3_open_order_and_namespace_release_require_verified_retirement() {
    let mut namespaces = KernelNamespaces::new((1, 2));
    let mut attempted = [true; SLOTS];
    let opened = Cell::new(0);
    let open = |namespaces: &KernelNamespaces, index| {
        namespaces.open_fixture(index, || {
            // The producer puts both CREATE and START inside this gate.
            opened.set(opened.get() + 2);
        });
    };
    for index in 0..7 {
        open(&namespaces, index);
        assert!(namespaces.reserve(index, 100 + index as u64, 200 + index as u64));
    }
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            open(&namespaces, 7);
        }))
        .is_err()
    );
    assert_eq!(opened.get(), 14);

    for (disposition, calls, bytes) in [
        (
            CleanupDisposition::OuterTeardownRequired,
            54,
            6 * CLEANUP_SLOT_BYTES,
        ),
        (
            CleanupDisposition::VerifiedAbsent,
            53,
            6 * CLEANUP_SLOT_BYTES,
        ),
        (
            CleanupDisposition::VerifiedAbsent,
            54,
            6 * CLEANUP_SLOT_BYTES + 1,
        ),
    ] {
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                commit_kernel_retirement(
                    &mut attempted,
                    &mut namespaces,
                    0..6,
                    disposition,
                    calls,
                    bytes,
                );
            }))
            .is_err()
        );
        assert_eq!(attempted, [true; SLOTS]);
        assert!(namespaces.live[..7].iter().all(|live| *live));
    }
    commit_kernel_retirement(
        &mut attempted,
        &mut namespaces,
        0..6,
        CleanupDisposition::VerifiedAbsent,
        54,
        6 * CLEANUP_SLOT_BYTES,
    );
    assert_eq!(
        &attempted[..7],
        &[false, false, false, false, false, false, true]
    );
    open(&namespaces, 7);
    assert!(!namespaces.reserve(7, 106, 207));
    assert!(!namespaces.reserve(7, 107, 206));
    assert!(namespaces.reserve(7, 100, 200));
    for index in 8..13 {
        open(&namespaces, index);
        assert!(namespaces.reserve(index, 100 + index as u64, 200 + index as u64));
    }
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            open(&namespaces, 13);
        }))
        .is_err()
    );
    assert_eq!(opened.get(), 26);
    assert!(!namespaces.reserve(13, 100, 200));
    commit_kernel_retirement(
        &mut attempted,
        &mut namespaces,
        7..8,
        CleanupDisposition::VerifiedAbsent,
        9,
        CLEANUP_SLOT_BYTES,
    );
    assert!(!attempted[7]);
    open(&namespaces, 13);
    assert!(!namespaces.reserve(13, 106, 201));
    assert!(!namespaces.reserve(13, 101, 212));
    assert!(!namespaces.reserve(13, 1, 201));
    assert!(!namespaces.reserve(13, 101, 2));
    assert!(!namespaces.reserve(7, 120, 220));
    assert!(namespaces.reserve(13, 100, 200));
    assert_eq!(opened.get(), 28);

    let mut distinct_kinds = KernelNamespaces::new((1, 2));
    assert!(distinct_kinds.reserve(0, 2, 1));
}

#[derive(Clone, Eq, PartialEq)]
enum KernelTrace {
    Effects,
    Create(usize),
    Start(usize),
    RunningInspect(usize),
    Observe(usize),
    StableInspect(usize),
    Record(usize),
    Acquire(Range<usize>),
    Retire(Range<usize>),
    VerifiedRetirement(Range<usize>),
    Continuity(usize),
}

struct InertKernelWork {
    run: HealthRun,
    trace: Vec<KernelTrace>,
    refused_retirement: Option<(usize, CleanupDisposition, usize)>,
    refused_continuity: Option<usize>,
}

impl KernelWorkOperations for InertKernelWork {
    fn begin_effects(&mut self) {
        self.trace.push(KernelTrace::Effects);
    }

    fn create(&mut self, index: usize) {
        self.trace.push(KernelTrace::Create(index));
        assert!(!self.run.attempted[index]);
        self.run.attempted[index] = true;
    }

    fn start(&mut self, index: usize) {
        self.trace.push(KernelTrace::Start(index));
    }

    fn inspect(&mut self, index: usize, operation: WaitOp) -> FixtureSample {
        self.trace.push(match operation {
            WaitOp::RunningInspect => KernelTrace::RunningInspect(index),
            WaitOp::StableInspect => KernelTrace::StableInspect(index),
            _ => panic!("unexpected kernel fixture inspection in trace"),
        });
        fixture_sample(&self.run, index, &kernel_test_inspect(&self.run, index))
    }

    fn effect(&mut self, index: usize) -> Value {
        self.trace.push(KernelTrace::Observe(index));
        json!({"net_namespace":100 + index,"pid_namespace":200 + index})
    }

    fn record_fixture(&mut self, index: usize, _state: FixtureSample, _observed: Value) {
        self.trace.push(KernelTrace::Record(index));
    }

    fn acquire(&mut self, batch: &KernelBatch) {
        self.trace.push(KernelTrace::Acquire(batch.slots.clone()));
    }

    fn retire(&mut self, slots: Range<usize>) -> KernelRetirement {
        self.trace.push(KernelTrace::Retire(slots.clone()));
        let mut result = KernelRetirement {
            disposition: CleanupDisposition::VerifiedAbsent,
            calls: slots.len() * REMOVE_AND_VERIFY_CALLS,
            bytes: slots.len() * CLEANUP_SLOT_BYTES,
            started_ns: 1,
            finished_ns: 2,
        };
        if let Some((first, disposition, calls)) = self.refused_retirement
            && first == slots.start
        {
            result.disposition = disposition;
            result.calls = calls;
        }
        result
    }

    fn attempted(&mut self) -> &mut [bool] {
        &mut self.run.attempted
    }

    fn retired(&mut self, _retirement: KernelRetirement) {
        let Some(KernelTrace::Retire(slots)) = self.trace.last() else {
            panic!("verified retirement must follow its cleanup");
        };
        assert!(
            self.run.attempted[slots.clone()]
                .iter()
                .all(|created| !created)
        );
        self.trace
            .push(KernelTrace::VerifiedRetirement(slots.clone()));
    }

    fn continuity(&mut self, index: usize) {
        self.trace.push(KernelTrace::Continuity(index));
        assert!(self.run.attempted[index]);
        let mut response = kernel_test_inspect(&self.run, index);
        let acquired = fixture_sample(&self.run, index, &response);
        if self.refused_continuity == Some(index) {
            response["State"]["StartedAt"] = json!("9999-12-31T23:59:59.999999998Z");
        }
        checked_kernel_continuity_row(
            &self.run,
            index,
            &kernel_test_frame(&response),
            &acquired.generation,
            &acquired,
            || 1,
        );
    }
}

#[test]
fn kernel_v3_production_schedule_trace_stops_at_unverified_retirement() {
    fn effects(trace: &mut Vec<KernelTrace>, slots: Range<usize>) {
        trace.push(KernelTrace::Effects);
        for slot in slots {
            trace.extend([
                KernelTrace::Create(slot),
                KernelTrace::Start(slot),
                KernelTrace::RunningInspect(slot),
                KernelTrace::Observe(slot),
                KernelTrace::StableInspect(slot),
                KernelTrace::Record(slot),
            ]);
        }
    }

    let mut expected = Vec::new();
    effects(&mut expected, 0..7);
    expected.extend([KernelTrace::Acquire(0..7), KernelTrace::Retire(0..6)]);
    let first_refusal_len = expected.len();
    expected.push(KernelTrace::VerifiedRetirement(0..6));
    effects(&mut expected, 7..13);
    expected.extend([KernelTrace::Acquire(7..13), KernelTrace::Retire(7..8)]);
    let second_refusal_len = expected.len();
    expected.push(KernelTrace::VerifiedRetirement(7..8));
    effects(&mut expected, 13..14);
    expected.push(KernelTrace::Acquire(13..14));
    expected.extend([6, 8, 9, 10, 11, 12].map(KernelTrace::Continuity));

    for (refusal, prefix, live) in [
        (None, expected.len(), &[6, 8, 9, 10, 11, 12, 13][..]),
        (
            Some((0, CleanupDisposition::OuterTeardownRequired, 54)),
            first_refusal_len,
            &[0, 1, 2, 3, 4, 5, 6],
        ),
        (
            Some((7, CleanupDisposition::OuterTeardownRequired, 9)),
            second_refusal_len,
            &[6, 7, 8, 9, 10, 11, 12],
        ),
        (
            Some((7, CleanupDisposition::VerifiedAbsent, 8)),
            second_refusal_len,
            &[6, 7, 8, 9, 10, 11, 12],
        ),
    ] {
        let mut work = InertKernelWork {
            run: kernel_test_run("upstream-rootless"),
            trace: Vec::new(),
            refused_retirement: refusal,
            refused_continuity: None,
        };
        work.run.attempted.fill(false);
        let registered = work.run.ids.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_kernel_schedule(&mut work, (1, 2))
        }));
        if refusal.is_some() {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), "c".repeat(64));
        }
        assert_eq!(work.trace.as_slice(), &expected[..prefix]);
        assert_eq!(work.run.ids, registered);
        let active = work
            .run
            .attempted
            .iter()
            .enumerate()
            .filter_map(|(slot, attempted)| attempted.then_some(slot))
            .collect::<Vec<_>>();
        assert_eq!(active.as_slice(), live);
    }
}

#[test]
fn kernel_v3_final_continuity_refusal_still_invokes_terminal_cleanup() {
    let active_slots = [6, 8, 9, 10, 11, 12, 13];
    for (refuse_continuity, uncertain_cleanup) in [(false, false), (true, false), (true, true)] {
        let mut work = InertKernelWork {
            run: kernel_test_run("upstream-rootless"),
            trace: Vec::new(),
            refused_retirement: None,
            refused_continuity: refuse_continuity.then_some(12),
        };
        work.run.attempted.fill(false);
        let registered = work.run.ids.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_kernel_schedule(&mut work, (1, 2))
        }));
        assert_eq!(work.run.ids, registered);
        assert!(work.trace.ends_with(&[
            KernelTrace::Acquire(13..14),
            KernelTrace::Continuity(6),
            KernelTrace::Continuity(8),
            KernelTrace::Continuity(9),
            KernelTrace::Continuity(10),
            KernelTrace::Continuity(11),
            KernelTrace::Continuity(12),
        ]));
        let retirements = work.trace.iter().filter_map(|step| match step {
            KernelTrace::VerifiedRetirement(slots) => Some(slots.clone()),
            _ => None,
        });
        assert!(retirements.eq([0..6, 7..8]));

        let mut cleanup_attempts = Vec::new();
        let mut cleanup_disposition = None;
        let mut success_reads = Vec::new();
        let mut published = false;
        let completion = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let disposition = kernel_terminal_disposition(false, || {
                cleanup_attempts.push(
                    work.run
                        .attempted
                        .iter()
                        .enumerate()
                        .filter_map(|(slot, attempted)| attempted.then_some(slot))
                        .collect::<Vec<_>>(),
                );
                assert!(!uncertain_cleanup, "inert terminal cleanup uncertainty");
                CleanupDisposition::VerifiedAbsent
            });
            cleanup_disposition = Some(disposition);
            let bridge = require_verified_result(result, disposition);
            assert_eq!(bridge, "c".repeat(64));
            // These are sentinels. Source guards tie the same result gate to
            // live final snapshots and publication without running either.
            success_reads.extend(["image", "outer", "namespaces"]);
            published = true;
        }));
        assert_eq!(cleanup_attempts, [active_slots.to_vec()]);
        assert!(
            cleanup_disposition
                == Some(if uncertain_cleanup {
                    CleanupDisposition::OuterTeardownRequired
                } else {
                    CleanupDisposition::VerifiedAbsent
                })
        );
        if refuse_continuity {
            let error = completion.expect_err("the final continuity refusal must survive cleanup");
            let message = error
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| error.downcast_ref::<String>().map(String::as_str));
            assert_eq!(
                message,
                Some("unchanged owned live kernel fixture generation after final acquisition")
            );
            assert!(success_reads.is_empty() && !published);
        } else {
            assert!(completion.is_ok());
            assert_eq!(success_reads, ["image", "outer", "namespaces"]);
            assert!(published);
        }
    }
}

#[test]
fn kernel_v3_terminal_preserves_first_failure_and_never_retries_uncertain_retirement() {
    assert!(
        kernel_terminal_disposition(true, || panic!("forbidden inner retry"))
            == CleanupDisposition::OuterTeardownRequired
    );
    let attempted = Cell::new(false);
    let cleanup = kernel_terminal_disposition(false, || {
        attempted.set(true);
        panic!("terminal observation failed")
    });
    assert!(attempted.get() && cleanup == CleanupDisposition::OuterTeardownRequired);
    let error = std::panic::catch_unwind(|| {
        require_verified_result::<()>(Err(Box::new("first Work failure")), cleanup);
    })
    .unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"first Work failure"));
}

#[test]
fn kernel_v3_accounts_exact_requests_and_keeps_shared_budget_edges() {
    let slots = BATCHES.map(|batch| (batch.slots, batch.reserved_calls, batch.retire));
    assert_eq!(
        slots,
        [
            (0..7, 16, Some(0..6)),
            (7..13, 10, Some(7..8)),
            (13..14, 6, None)
        ]
    );
    assert_eq!(
        slots
            .iter()
            .map(|(slots, _, _)| slots.len() + 3)
            .sum::<usize>(),
        23
    );
    assert_eq!(
        slots.iter().map(|(_, calls, _)| calls).sum::<usize>(),
        ACQUIRE_CALLS
    );
    assert_eq!(ACQUIRE_CALLS, 32);
    assert_eq!(CONTINUITY_SLOTS, [6, 8, 9, 10, 11, 12]);

    let all = AcquisitionBudget {
        body: BODY_ALLOWANCE,
        time: ACQUIRE_TIME,
    };
    let first = all.after(131_072, Duration::from_secs(3)).unwrap();
    let second = first.after(262_144, Duration::from_secs(6)).unwrap();
    assert_eq!(
        (second.body, second.time),
        (131_072, Duration::from_secs(1))
    );
    assert!(second.after(131_073, second.time).is_none());
    assert!(
        second
            .after(131_072, second.time + Duration::from_nanos(1))
            .is_none()
    );
    assert!(second.after(0, second.time).is_none());
    assert!(second.after(second.body, Duration::ZERO).is_none());
    let last = second.after(second.body, second.time).unwrap();
    assert_eq!((last.body, last.time), (0, Duration::ZERO));

    for (backend, upstream, debian, room) in [
        (SourceOuterBackend::Podman, 211, 212, 1_875_926),
        (SourceOuterBackend::Docker, 213, 214, 1_810_390),
    ] {
        assert_eq!(kernel_ordinary_calls(false, backend), upstream);
        assert_eq!(kernel_ordinary_calls(true, backend), debian);
        assert!(backend.final_snapshot_room(0, room, 3));
        assert!(!backend.final_snapshot_room(0, room + 1, 3));
        let calls = MAX_CALLS - CLEANUP_CALLS - 4 - backend.snapshot_extra_calls();
        let bytes = room - ORDINARY_CAPTURE_ENVELOPE;
        assert!(kernel_continuity_room(backend, calls, bytes));
        assert!(!kernel_continuity_room(backend, calls + 1, bytes));
        assert!(!kernel_continuity_room(backend, calls, bytes + 1));
        assert!(!kernel_continuity_room(backend, calls, usize::MAX));
    }
}

fn kernel_test_run(lane: &str) -> HealthRun {
    let mut run = super::default_effect::allowlist_fixture(lane);
    run.names = CASES
        .into_iter()
        .flat_map(|(case, _, _)| {
            ["oracle", "rendered"].map(|role| format!("dl-ks-{}-{case}-{role}", run.run))
        })
        .collect();
    run.ids = (1..=SLOTS).map(|id| Some(format!("{id:064x}"))).collect();
    run.attempted = vec![true; SLOTS];
    run.base = format!("docker.io/library/busybox:1.37.0@sha256:{}", "a".repeat(64));
    run
}

fn kernel_test_inspect(run: &HealthRun, index: usize) -> Value {
    let mut host = kernel_literal_host_config(CASES[index / 2].0);
    host["NetworkMode"] = json!("default");
    json!({"Id":run.ids[index],"Name":format!("/{}",run.names[index]),"Image":format!("sha256:{}", "b".repeat(64)),
        "Config":{"Image":run.base, "Labels":{(OWNER):run.run}, "Cmd":["sh","-c",PARENT,run.names[index],CHILD]},
        "Mounts":[],"HostConfig":host,"Path":"sh","Args":["-c",PARENT,run.names[index],CHILD],
        "State":{"Status":"running","Running":true,"Pid":u64::MAX-index as u64,"StartedAt":"9999-12-31T23:59:59.999999999Z",
            "Restarting":false,"Paused":false,"Dead":false,"OOMKilled":false,"Error":""},
        "RestartCount":0,"NetworkSettings":{"Networks":{"bridge":{"NetworkID":"c".repeat(64)}}}})
}

fn kernel_test_frame(value: &Value) -> Vec<u8> {
    let mut output = serde_json::to_vec(value).unwrap();
    output.extend_from_slice(b"\n200");
    output
}

#[test]
fn kernel_v3_continuity_binds_the_actual_exact_response_and_acquired_generation() {
    for lane in [
        "debian11-rootless",
        "debian11-rootful",
        "upstream-rootless",
        "upstream-rootful",
    ] {
        let run = kernel_test_run(lane);
        let earlier = kernel_test_inspect(&run, 12);
        let sample = fixture_sample(&run, 12, &earlier);
        let frame = kernel_test_frame(&earlier);
        let row =
            checked_kernel_continuity_row(&run, 12, &frame, &sample.generation, &sample, || {
                110_000_000_000
            });
        assert_eq!(
            row,
            json!([
                u64::MAX - 12,
                "9999-12-31T23:59:59.999999999Z",
                u64::MAX - 12,
                "9999-12-31T23:59:59.999999999Z",
                110_000_000_000_u64
            ])
        );
        for (path, replacement) in [
            ("/Id", run.ids[11].as_ref().unwrap().as_str().into()),
            ("/Name", "/wrong".into()),
            ("/Image", format!("sha256:{}", "d".repeat(64)).into()),
            (
                "/Config/Labels/io.dockerlens.native-run",
                "other-run".into(),
            ),
            ("/State/Pid", json!(1)),
            ("/State/Pid", json!(0)),
            ("/State/StartedAt", "1970-01-01T00:00:00Z".into()),
            ("/State/StartedAt", "0001-01-01T00:00:00Z".into()),
            ("/State/StartedAt", "9999-12-31T23:59:59.999999998Z".into()),
            ("/State/Running", false.into()),
            ("/RestartCount", 1.into()),
            (
                "/NetworkSettings/Networks/bridge/NetworkID",
                "d".repeat(64).into(),
            ),
        ] {
            let mut changed = earlier.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            let changed = kernel_test_frame(&changed);
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    checked_kernel_continuity_row(
                        &run,
                        12,
                        &changed,
                        &sample.generation,
                        &sample,
                        || panic!("check clock before admitting invalid witness"),
                    );
                }))
                .is_err(),
                "{path}"
            );
        }
        let transposed = fixture_sample(&run, 11, &kernel_test_inspect(&run, 11));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                checked_kernel_continuity_row(
                    &run,
                    12,
                    &frame,
                    &transposed.generation,
                    &sample,
                    || panic!("transposed acquisition must fail first"),
                );
            }))
            .is_err()
        );
        assert!(
            kernel_continuity_body(
                br#"{"Id":"x","Id":"y"}
200"#
            )
            .is_none()
        );
        assert!(kernel_continuity_body(b"{}\n204").is_none());
        assert!(kernel_continuity_body(b"{}\n200\n").is_none());
    }
}

#[test]
fn kernel_v3_acquired_roster_binds_actual_inspect_identity_and_bridge() {
    use crate::acquisition::SelectedRoot;
    use crate::evidence::{CaptureBounds, HttpStatus, ProtectedValue};
    use crate::version::ObservationId;

    let run = kernel_test_run("upstream-rootless");
    let api = ApiVersion::new(NonZeroU16::new(1).unwrap(), 49);
    for batch in BATCHES {
        let states: Vec<_> = batch
            .slots
            .clone()
            .map(|index| fixture_sample(&run, index, &kernel_test_inspect(&run, index)))
            .collect();
        let roots: Vec<_> = batch
            .slots
            .clone()
            .map(|index| SelectedRoot {
                resource: ResourceRef::new(index as u64 + 1),
                kind: RootKind::Container,
                reason: SelectionReason::ExactId,
            })
            .collect();
        let build = |wrong_body_id, wrong_request_id, wrong_bridge| {
            let new = |request, resource, version, body: Value| {
                CapturedExchange::new(
                    request,
                    resource,
                    version,
                    HttpStatus::new(200).unwrap(),
                    ProtectedValue::new(serde_json::to_vec(&body).unwrap()),
                )
            };
            let mut exchanges = vec![
                new(ReadRequest::DaemonVersion, None, None, json!({})),
                new(ReadRequest::DaemonInfo, None, Some(api), json!({})),
            ];
            for (offset, (index, root)) in batch.slots.clone().zip(&roots).enumerate() {
                let mut inspect = kernel_test_inspect(&run, index);
                if offset == 0 && wrong_body_id {
                    inspect["Id"] = json!("d".repeat(64));
                }
                let id = if offset == 0 && wrong_request_id {
                    "e".repeat(64)
                } else {
                    run.ids[index].as_ref().unwrap().clone()
                };
                exchanges.push(new(
                    ReadRequest::InspectContainer(NativeId::new(id).unwrap()),
                    Some(root.resource),
                    Some(api),
                    inspect,
                ));
            }
            exchanges.push(new(
                ReadRequest::InspectNetwork(NativeId::new("c".repeat(64)).unwrap()),
                Some(ResourceRef::new(99)),
                Some(api),
                json!({"Id": if wrong_bridge { "d".repeat(64) } else { "c".repeat(64) },
                    "Name":"bridge","Driver":"bridge"}),
            ));
            let bounds = CaptureBounds {
                request_count: exchanges.len(),
                selected_resources: roots.len(),
                expansions: roots.len() + 1,
                bytes_read: exchanges
                    .iter()
                    .map(|exchange| exchange.body().as_bytes().len())
                    .sum(),
            };
            Capture::from_completed(ObservationId::fresh().unwrap(), bounds, exchanges)
                .unwrap()
                .with_explicit_socket()
                .with_selected_roots(roots.clone())
        };
        let capture = build(false, false, false);
        let (digest, generations) =
            validate_acquired_fixtures(&run, batch.slots.start, &states, &capture, api);
        let expected = batch
            .slots
            .clone()
            .map(|index| format!("{}\n", run.ids[index].as_deref().unwrap()))
            .collect::<String>();
        assert_eq!(digest, kernel_hex(&Sha256::digest(expected.as_bytes())));
        assert!(
            generations
                .iter()
                .eq(states.iter().map(|state| &state.generation))
        );
        for (wrong_body, wrong_request, wrong_bridge) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let invalid = build(wrong_body, wrong_request, wrong_bridge);
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    validate_acquired_fixtures(&run, batch.slots.start, &states, &invalid, api);
                }))
                .is_err()
            );
        }
    }
}

#[test]
fn kernel_v3_compact_receipt_uses_the_original_rust_publisher_cap() {
    let run = kernel_test_run("debian11-rootless");
    let states: Vec<_> = (0..SLOTS)
        .map(|index| fixture_sample(&run, index, &kernel_test_inspect(&run, index)))
        .collect();
    let mut slots = Vec::new();
    for (index, state) in states.iter().enumerate() {
        let (_, expected_nnp, expected_forwarding) = CASES[index / 2];
        let nnp = u8::from(expected_nnp.unwrap_or(false));
        let offset = index as u64;
        let elapsed = if index < 7 {
            10_000_000_000
        } else if index < 13 {
            60_000_000_000
        } else {
            100_000_000_000
        } + u128::from(offset);
        slots.push(kernel_slot_receipt(&run, index, state, json!({
            "parent_pid":1,"parent_ppid":0,"child_pid":4_194_304,"child_ppid":1,
            "parent_nnp":nnp,"child_nnp":nnp,"forwarding":expected_forwarding.unwrap_or(0),
            "net_namespace":u64::MAX - offset,"pid_namespace":u64::MAX - offset - 30,
            "parent_pre_post_agree":true,"exec_binding":"background_pid_argv_exe_inode_and_proc",
            "root_corroboration":"same_live_pids_and_namespaces"
        }), elapsed));
    }

    let acquisitions = BATCHES.into_iter().zip([
        (20_000_000_000_u64, 524_288, 10_000_000_000_u64),
        (70_000_000_000, 414_288, 8_999_999_999),
        (101_000_000_000, 304_288, 7_999_999_998),
    ]).map(|(batch, (started, body, limit))| {
        let joined = batch.slots.clone().map(|index| format!("{}\n", run.ids[index].as_deref().unwrap())).collect::<String>();
        json!({"selected_ids":batch.slots.len(),"api":"1.41","daemon_mode_evidence":"rootless_observed",
            "joined_ids_sha256":kernel_hex(&Sha256::digest(joined.as_bytes())), "bridge_id":states[0].bridge,
            "reserved_calls":batch.reserved_calls,"reserved_body_bytes":body,"actual_requests":batch.slots.len()+3,
            "actual_body_bytes":110_000,"started_ns":started,"elapsed_ns":1_000_000_001_u64,"elapsed_limit_ns":limit,
            "max_response_bytes":CAPTURE_RESPONSE_BYTES,"actual_expansions":batch.slots.len()+1})
    }).collect();
    let rows: Vec<_> = CONTINUITY_SLOTS
        .into_iter()
        .enumerate()
        .map(|(offset, slot)| {
            let fixture = kernel_test_inspect(&run, slot);
            let state = &states[slot];
            checked_kernel_continuity_row(
                &run,
                slot,
                &kernel_test_frame(&fixture),
                &state.generation,
                state,
                || 105_000_000_000 + offset as u128,
            )
        })
        .collect();

    let evidence = KernelEvidence {
        bridge: states[0].bridge.clone(),
        cases: kernel_case_rows(&slots),
        acquisitions,
        retirements: vec![
            json!({"calls":54,"bytes":550_000,"started_ns":22_000_000_000_u64,"finished_ns":30_000_000_000_u64}),
            json!({"calls":9,"bytes":75_000,"started_ns":72_000_000_000_u64,"finished_ns":85_000_000_000_u64}),
        ],
        continuity: json!({"rows":rows,"bytes":CONTINUITY_SLOTS.len()*ORDINARY_CAPTURE_ENVELOPE}),
    };
    let context = json!({"candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":"20.10.5+dfsg1",
        "rendering_api":"1.41","acquisition_api":"1.41","mode":"rootless","docker_package":"20.10.5+dfsg1-1+deb11u2",
        "fixture_image":run.base,"daemon_uid":u32::MAX,
        "outer":{"id":"f".repeat(64),"name":format!("dl-native-{}",run.run),"owner":run.run,
            "image":format!("ghcr.io/strukturpiloten/docker-debian-11-conformance-rootless:v1.0.0@sha256:{}", "a".repeat(64)),
            "data_volume":format!("dl-native-data-{}",run.run),"socket_source":format!("/{}/socket","x".repeat(99)),
            "privileged":true,"memory_bytes":4_294_967_296_u64,"cpu_quota":200_000,"cpu_period":100_000,"pids_limit":512}});
    let accounting = json!({
        "ordinary_calls":214,"ordinary_bytes":2_000_000,"before_cleanup_calls":210,"before_cleanup_bytes":1_800_000,
        "cleanup_calls":63,"cleanup_bytes":1_400_000,"final_calls":4,"final_bytes":200_000,
        "work_ns":110_000_000_000_u64,"cleanup_ns":40_000_000_000_u64,"final_ns":20_000_000_000_u64,
        "elapsed_ns":170_000_000_000_u64,"deadline_ns":180_000_000_000_u64,"cleanup_reserve_seconds":46,"final_reserve_seconds":22,
        "initial_context_acquisition":{"max_requests":16,"max_body_bytes":2097152,"max_elapsed_seconds":15,"accounting":"separate_existing_bound"}
    });
    let rootless_context = context.clone();
    let mut proof = evidence.proof(
        context,
        &json!(states[0].image),
        (u64::MAX - 60, u64::MAX - 61),
        accounting,
    );
    assert_eq!(
        proof["context"]["outer"]["socket_source"]
            .as_str()
            .unwrap()
            .len(),
        107
    );
    let rootless = private_proof_bytes(&proof, PRIVATE_PROOF_LIMIT);
    assert_eq!(rootless, serde_json::to_vec(&proof).unwrap());
    let mut rootful_context = rootless_context.clone();
    rootful_context["lane"] = json!("debian11-rootful");
    rootful_context["mode"] = json!("rootful");
    rootful_context["daemon_uid"] = json!(0);
    rootful_context["outer"]["image"] = json!(format!(
        "ghcr.io/strukturpiloten/docker-debian-11-rootful:v1.0.0@sha256:{}",
        "a".repeat(64)
    ));
    proof["context"] = rootful_context.clone();
    for acquired in proof["acquisition"].as_array_mut().unwrap() {
        acquired["daemon_mode_evidence"] = json!("unknown_with_independent_rootful_context");
    }
    let rootful = private_proof_bytes(&proof, PRIVATE_PROOF_LIMIT);
    assert_eq!(rootful, serde_json::to_vec(&proof).unwrap());
    assert!(rootful.len() > rootless.len());
    let added = PRIVATE_PROOF_LIMIT - rootful.len() + 1;
    proof["context"]["outer"]["socket_source"] =
        json!(format!("/{}/socket", "x".repeat(99 + added)));
    assert!(std::panic::catch_unwind(|| private_proof_bytes(&proof, PRIVATE_PROOF_LIMIT)).is_err());

    // Only synthetic fixture bytes. The repository-level reader control can
    // request these with --nocapture; ordinary Cargo tests need no Python.
    for (profile, context, payload) in [
        ("rootless", rootless_context, rootless),
        ("rootful", rootful_context, rootful),
    ] {
        println!("KERNEL_V3_TEST_CONTEXT_{profile}={context}");
        println!(
            "KERNEL_V3_TEST_RECEIPT_{profile}={}",
            std::str::from_utf8(&payload).unwrap()
        );
    }
}
