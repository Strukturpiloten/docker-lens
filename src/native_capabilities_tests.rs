//! Eleven named-capability controls: CLI causality and unmodified artifact retention.
use super::*;
use crate::target::ContainerToken;
use crate::version::{EngineRelease, ObservationId};
use sha2::{Digest, Sha256};
use std::cell::RefCell;

const CONTRACT: &str = "named-capabilities-v2";
const RAW_HEADER: &str = "named-capabilities-v1";
const FILENAME: &str = "named-capabilities-v2.json";
const ROLES: [&str; 11] = [
    "default-cli",
    "add-cli",
    "add-rendered",
    "drop-cli",
    "drop-rendered",
    "both-cli",
    "both-rendered",
    "drop-all-cli",
    "netbind-only-cli",
    "all-cli",
    "all-minus-sysadmin-cli",
];
const SMALL: usize = 8192;
const FULL: usize = 65550 + 8192;
const DISPOSAL_CAPTURE: usize = 8192 + 2048;
const RETIRE_SLOTS: [usize; 4] = [1, 2, 3, 4];
const DISPOSAL_CALLS: usize = 5;
const RETIRE_CALLS: usize = RETIRE_SLOTS.len() * DISPOSAL_CALLS;
const ORIGINAL_TERMINAL_CALLS: usize = ROLES.len() * (DISPOSAL_CALLS + 2 * 2);
const TERMINAL_CALLS: usize = ORIGINAL_TERMINAL_CALLS - RETIRE_CALLS;
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";
// Direct idle PID1, no shell wrapper/init. Exceeds the once-bound test deadline.
const COMMAND: [&str; 2] = ["sleep", "180"];
// Both pinned Engines can omit HostConfig.Init when unset. Only that lookup
// uses index; the remaining HostConfig fields still require the parent object.
const PROJECTION: &str = r#"{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Image}},"config_image":{{json .Config.Image}},"owner":{{json (index .Config.Labels "io.dockerlens.native-run")}},"hostname":{{json .Config.Hostname}},"cmd":{{json .Config.Cmd}},"entrypoint":{{json .Config.Entrypoint}},"user":{{json .Config.User}},"init":{{json (index .HostConfig "Init")}},"running":{{json .State.Running}},"pid":{{json .State.Pid}},"started_at":{{json .State.StartedAt}},"finished_at":{{json .State.FinishedAt}},"oom":{{json .State.OOMKilled}},"exit":{{json .State.ExitCode}},"status":{{json .State.Status}},"restarts":{{json .RestartCount}},"error":{{json .State.Error}},"restarting":{{json .State.Restarting}},"paused":{{json .State.Paused}},"dead":{{json .State.Dead}},"privileged":{{json .HostConfig.Privileged}},"cap_add":{{json .HostConfig.CapAdd}},"cap_drop":{{json .HostConfig.CapDrop}},"mounts":{{json .Mounts}},"devices":{{json .HostConfig.Devices}},"ports":{{json .HostConfig.PortBindings}}}"#;
// Regular, API-pinned exec, namespace-local root only. The held proc directory
// is checked against current PID1 before/after; read target status, never self.
const OBSERVE: &str = r#"set -eu; LC_ALL=C; export LC_ALL
exec 3</proc/1
p=/proc/$$/fd/3
sample() {
  test "$p" -ef /proc/1
  test "$(cat "$p/comm")" = sleep
  s=$(cat "$p/stat"); test "${s%% *}" = 1
  s=${s##*) }; start=$(printf '%s\n' "$s" | awk '{print $20}')
  ns=$(readlink "$p/ns/user"); own=$(readlink /proc/self/ns/user)
  test "$ns" = "$own"
  printf '%s 1 %s ' "$1" "$start"; stat -L -c '%d %i' "$p" | tr '\n' ' '
  printf '%s %s held_current_pid1 sleep\n' "$ns" "$own"
  awk '$1=="Uid:" {print "uid",$2,$3,$4,$5} $1=="CapInh:" {print "CapInh",$2} $1=="CapPrm:" {print "CapPrm",$2} $1=="CapEff:" {print "CapEff",$2} $1=="CapBnd:" {print "CapBnd",$2} $1=="CapAmb:" {print "CapAmb",$2}' "$p/status"
  test "$p" -ef /proc/1
}
printf 'named-capabilities-v1\nhostname '; cat /proc/sys/kernel/hostname
sample before; sample after
exec 3<&-"#;

#[derive(Default)]
struct SmallMeter {
    calls: Cell<usize>,
    bytes: Cell<usize>,
    deltas: RefCell<Vec<usize>>,
}
fn small<T>(run: &HealthRun, meter: &SmallMeter, action: impl FnOnce() -> T) -> T {
    let calls = run.calls.get();
    let bytes = run.bytes.get();
    let value = action();
    let delta = run.bytes.get().checked_sub(bytes).unwrap();
    assert!(
        run.calls.get() == calls + 1 && delta <= SMALL,
        "combined actual small capture allowance"
    );
    meter.calls.set(meter.calls.get() + 1);
    meter.bytes.set(meter.bytes.get() + delta);
    meter.deltas.borrow_mut().push(delta);
    value
}

fn observe_command<T>(context: CapabilitiesCommand, action: impl FnOnce() -> T) -> T {
    struct Restore(Option<CapabilitiesCommand>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CAPABILITIES_COMMAND.with(|slot| slot.set(self.0));
        }
    }

    let _restore = Restore(CAPABILITIES_COMMAND.with(|slot| slot.replace(Some(context))));
    action()
}

fn slot_command<T>(
    index: usize,
    operation: &'static str,
    route: &'static str,
    action: impl FnOnce() -> T,
) -> T {
    observe_command(("slot", ROLES[index], operation, route), action)
}

fn cap_lists(index: usize) -> (&'static [&'static str], &'static [&'static str]) {
    match index {
        0 => (&[], &[]),
        1 | 2 => (&["NET_BIND_SERVICE"], &[]),
        3 | 4 => (&[], &["SYS_ADMIN"]),
        5 | 6 => (&["NET_BIND_SERVICE"], &["SYS_ADMIN"]),
        7 => (&[], &["ALL"]),
        8 => (&["NET_BIND_SERVICE"], &["ALL"]),
        9 => (&["ALL"], &[]),
        10 => (&["ALL"], &["SYS_ADMIN"]),
        _ => panic!("closed capabilities role"),
    }
}
fn rendered(index: usize) -> bool {
    matches!(index, 2 | 4 | 6)
}
fn intent(
    name: &str,
    image: &str,
    owner: &str,
    add: &[&str],
    drop: &[&str],
) -> Result<TargetIntent, crate::target::IntentError> {
    let token = |v: &&str| ContainerToken::new(v.as_bytes().to_vec()).unwrap();
    TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
        reference: ResourceRef::new(1),
        identity: TargetIdentity::new(name.as_bytes().to_vec()).unwrap(),
        image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
        environment: vec![],
        ports: vec![],
        mounts: vec![],
        networks: vec![],
        entrypoint: ImageCommand::Inherit,
        command: ImageCommand::Exec(
            COMMAND
                .map(|v| Argument::new(v.as_bytes().to_vec()).unwrap())
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings: ContainerSettings {
            labels: vec![
                ContainerLabel::new(OWNER.as_bytes().to_vec(), owner.as_bytes().to_vec()).unwrap(),
            ],
            cap_add: add.iter().map(token).collect(),
            cap_drop: drop.iter().map(token).collect(),
            ..ContainerSettings::default()
        },
    }))])
}
fn authored(run: &HealthRun, index: usize) -> Value {
    assert!(rendered(index), "only three product shapes");
    let (add, drop) = cap_lists(index);
    let intent = intent(&run.names[index], &run.base, &run.run, add, drop).unwrap();
    let graph = DockerPlanner
        .plan(
            &intent,
            &ValidatedCapabilities::new(run.facts.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
    let request: Value =
        serde_json::from_slice(DockerApiRenderer.render(&graph).unwrap().bytes()).unwrap();
    // Independently authored full request literals: neither ALL nor an empty
    // opposite field can be injected to create an artifact causal transition.
    let host = match index {
        2 => json!({"CapAdd":["NET_BIND_SERVICE"]}),
        4 => json!({"CapDrop":["SYS_ADMIN"]}),
        6 => json!({"CapAdd":["NET_BIND_SERVICE"],"CapDrop":["SYS_ADMIN"]}),
        _ => unreachable!(),
    };
    assert!(
        request
            == json!({"method":"POST","path":format!("/v{}/containers/create?name={}", run.api, run.names[index]),"body":{"Image":run.base,"Cmd":["sleep","180"],"Labels":{(OWNER):run.run},"HostConfig":host}}),
        "independent complete named-capability request literal"
    );
    request
}
fn projection(
    run: &HealthRun,
    meter: &SmallMeter,
    index: usize,
    operation: &'static str,
    key: &str,
) -> Value {
    let bytes = small(run, meter, || {
        slot_command(index, operation, "cli", || {
            docker(
                run,
                &[
                    "inspect".into(),
                    "--format".into(),
                    PROJECTION.into(),
                    key.into(),
                ],
            )
        })
    });
    assert!(bytes.len() <= 4096, "bounded capability inspect projection");
    serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("closed capability inspect JSON"))
}
fn retained(value: &Value, expected: &[&str]) -> bool {
    if expected.is_empty() {
        value.is_null() || value == &json!([])
    } else {
        value == &json!(expected)
            || expected[0] != "ALL" && value == &json!([format!("CAP_{}", expected[0])])
    }
}
fn check_config(run: &HealthRun, index: usize, image: &Value, v: &Value, live: bool) {
    let (add, drop) = cap_lists(index);
    assert!(
        v["id"] == run.ids[index].as_ref().unwrap().as_str()
            && v["name"] == format!("/{}", run.names[index])
            && v["image"] == image["id"]
            && v["config_image"] == run.base
            && v["owner"] == run.run
            && v["hostname"] == run.ids[index].as_ref().unwrap()[..12]
            && v["cmd"] == json!(COMMAND)
            && (v["entrypoint"].is_null() || v["entrypoint"] == json!([]))
            && matches!(v["user"].as_str(), Some("" | "0" | "0:0"))
            && inspect_init_is_unset_or_disabled(v)
            && v["privileged"] == false
            && v["mounts"] == json!([])
            && (v["devices"].is_null() || v["devices"] == json!([]))
            && (v["ports"].is_null() || v["ports"] == json!({}))
            && retained(&v["cap_add"], add)
            && retained(&v["cap_drop"], drop)
            && v["running"] == live
            && v["restarts"] == 0
            && v["oom"] == false
            && v["exit"] == 0
            && v["error"] == ""
            && v["restarting"] == false
            && v["paused"] == false
            && v["dead"] == false
            && v["finished_at"] == ZERO_TIME,
        "owned exact named capabilities and process disposition"
    );
    if live {
        assert!(
            v["status"] == "running"
                && v["pid"].as_u64().is_some_and(|n| n > 0)
                && v["started_at"].as_str().and_then(timestamp_ns).is_some(),
            "live capability PID and start"
        );
    } else {
        assert!(
            v["status"] == "created" && v["pid"] == 0 && v["started_at"] == ZERO_TIME,
            "unstarted capability container"
        );
    }
}
fn create_capabilities(run: &mut HealthRun, meter: &SmallMeter, index: usize) {
    assert!(
        small(run, meter, || {
            slot_command(index, "check_absent", "http", || {
                run.inspect(&run.names[index], false)
            })
        })
        .0 == 404,
        "fresh capability name"
    );
    let request = rendered(index).then(|| authored(run, index));
    run.attempted[index] = true;
    let id = if let Some(request) = request {
        let (status, value) = small(run, meter, || {
            slot_command(index, "create", "http", || {
                run.api(
                    "POST",
                    request["path"].as_str().unwrap(),
                    Some(&request["body"]),
                    false,
                )
            })
        });
        assert!(
            status == 201 && (value["Warnings"].is_null() || value["Warnings"] == json!([])),
            "known capability API create"
        );
        value["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("canonical capability API ID"))
            .to_owned()
    } else {
        let mut args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
        ];
        let (add, drop) = cap_lists(index);
        // In add-back control drop ALL is an oracle precondition, then named add.
        if index == 8 {
            args.extend(["--cap-drop=ALL".into(), "--cap-add=NET_BIND_SERVICE".into()]);
        } else {
            for v in add {
                args.push(format!("--cap-add={v}"));
            }
            for v in drop {
                args.push(format!("--cap-drop={v}"));
            }
        }
        args.push(run.base.clone());
        args.extend(COMMAND.map(String::from));
        let bytes = small(run, meter, || {
            slot_command(index, "create", "cli", || docker(run, &args))
        });
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("closed capability CLI ID"))
            .to_owned()
    };
    assert!(identifier(&id), "canonical capability create ID");
    // Never use the full shared bind while charging a small allowance.
    let v = projection(run, meter, index, "bind_inspect", &run.names[index]);
    assert!(
        v["id"] == id
            && v["name"] == format!("/{}", run.names[index])
            && v["owner"] == run.run
            && v["config_image"] == run.base
            && run
                .ids
                .iter()
                .flatten()
                .all(|other| other.get(..12) != Some(&id[..12]))
            && id != required("NATIVE_OUTER_CONTAINER_ID"),
        "canonical unique owned capability binding"
    );
    run.ids[index] = Some(id);
}
fn decimal(text: &str, positive: bool) -> u64 {
    assert!(
        !text.is_empty() && text.len() <= 20 && text.bytes().all(|b| b.is_ascii_digit()),
        "bounded decimal proc identity"
    );
    let n: u64 = text
        .parse()
        .unwrap_or_else(|_| panic!("bounded decimal proc identity"));
    assert!(
        n.to_string() == text && (!positive || n > 0),
        "canonical proc identity"
    );
    n
}
fn mask(text: &str) -> u64 {
    assert!(
        text.len() == 16
            && text
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "closed u64 capability hex mask"
    );
    u64::from_str_radix(text, 16).unwrap_or_else(|_| panic!("bounded capability mask"))
}
fn witness(bytes: &[u8], id: &str) -> (Value, u64) {
    assert!(
        !bytes.is_empty() && bytes.len() <= 4096,
        "bounded capability report"
    );
    let text = std::str::from_utf8(bytes).unwrap_or_else(|_| panic!("capability report UTF8"));
    let frame = text
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("literal capability report LF"));
    let rows: Vec<Vec<_>> = frame
        .split('\n')
        .map(|line| line.split(' ').collect())
        .collect();
    assert!(
        !frame.contains('\r')
            && rows.len() == 16
            && rows[0] == [RAW_HEADER]
            && rows[1] == ["hostname", &id[..12]],
        "closed capability report rows"
    );
    let mut samples = Vec::new();
    for (offset, phase) in [(2, "before"), (9, "after")] {
        let id = &rows[offset];
        assert!(
            id.len() == 9
                && id[0] == phase
                && id[1] == "1"
                && id[7..] == ["held_current_pid1", "sleep"],
            "held direct PID1 identity"
        );
        decimal(id[2], true);
        decimal(id[3], false);
        decimal(id[4], true);
        let ns = id[5]
            .strip_prefix("user:[")
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or_else(|| panic!("user namespace identity"));
        decimal(ns, true);
        assert!(
            id[5] == id[6] && rows[offset + 1] == ["uid", "0", "0", "0", "0"],
            "namespace-local root context"
        );
        let masks: Vec<u64> = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let row = &rows[offset + 2 + i];
                assert!(
                    row.len() == 2 && row[0] == *key,
                    "closed unique capability field"
                );
                mask(row[1])
            })
            .collect();
        assert!(
            masks[2] & !masks[1] == 0 && masks[2] & !masks[3] == 0,
            "effective capability context"
        );
        samples.push((id[1..].to_vec(), masks));
    }
    assert!(
        samples[0] == samples[1],
        "identity and all mask context stable across held observation"
    );
    let digest: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (json!({"raw":text,"sha256":digest}), samples[0].1[2])
}
fn comparisons(masks: &[u64]) {
    assert!(masks.len() == 11, "all eleven capability controls");
    let d = masks[0];
    let a = masks[9];
    assert!(
        d & 1024 == 1024 && d & 2097152 == 0 && masks[1..7] == [d; 6],
        "measured defaults and all unmodified artifact/CLI pairs"
    );
    assert!(
        masks[7] == 0 && masks[8] == 1024 && a & 2097152 == 2097152 && masks[10] == a & !2097152,
        "independent zero/addback and ALL/minus causal CLI oracles"
    );
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CapabilityStep {
    Role(usize),
    Retirement,
}

fn capability_schedule() -> impl Iterator<Item = CapabilityStep> {
    (0..7)
        .map(CapabilityStep::Role)
        .chain(std::iter::once(CapabilityStep::Retirement))
        .chain((7..ROLES.len()).map(CapabilityStep::Role))
}

#[derive(Default)]
struct Retirement {
    verified: [bool; ROLES.len()],
    uncertain: bool,
}

impl Retirement {
    fn commit(&mut self, slot: usize) {
        assert!(
            self.uncertain
                && RETIRE_SLOTS
                    .iter()
                    .copied()
                    .find(|index| !self.verified[*index])
                    == Some(slot),
            "ordered capability retirement"
        );
        self.verified[slot] = true;
    }

    fn remove_pairs(&mut self, mut remove: impl FnMut(usize) -> bool) {
        self.uncertain = true;
        for slot in RETIRE_SLOTS {
            assert!(remove(slot), "verified owned capability work retirement");
            self.commit(slot);
        }
    }

    fn finish(&mut self) {
        assert!(
            self.uncertain && RETIRE_SLOTS.into_iter().all(|index| self.verified[index]),
            "verified complete capability retirement"
        );
        self.uncertain = false;
    }
}

fn capabilities_cleanup_with(
    retirement: &Retirement,
    attempted: &[bool],
    ids: &[Option<String>],
    outer_id: &str,
    inner: impl FnOnce() -> CleanupDisposition,
) -> CleanupDisposition {
    let mut identities = BTreeSet::new();
    if retirement.uncertain
        || !identifier(outer_id)
        || attempted.len() != ROLES.len()
        || ids.len() != ROLES.len()
        || attempted
            .iter()
            .zip(ids)
            .enumerate()
            .any(|(slot, (attempted, id))| match id.as_deref() {
                Some(id) => {
                    !*attempted
                        || !identifier(id)
                        || id == outer_id
                        || !identities.insert(&id[..12])
                }
                None => *attempted || retirement.verified[slot],
            })
    {
        return CleanupDisposition::OuterTeardownRequired;
    }
    inner()
}

fn cleanup_after_marker(
    marker: impl FnOnce(),
    cleanup: impl FnOnce() -> CleanupDisposition,
) -> CleanupDisposition {
    // Keep eprintln's libtest capture behavior. A closed output sink must
    // neither bypass the bound cleanup decision nor replace a Work failure.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(marker));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup))
        .unwrap_or(CleanupDisposition::OuterTeardownRequired)
}

fn terminal_capability_room(run: &HealthRun, retirement: &Retirement) -> bool {
    let (removals, census) = lifecycle_cleanup_slots(&run.attempted, 0..ROLES.len(), |index| {
        retirement.verified[index]
    });
    let requests = removals.len() * DISPOSAL_CALLS + census.len() * 2 * 2;
    let bytes = requests * DISPOSAL_CAPTURE;
    requests <= CLEANUP_CALLS
        && bytes <= CLEANUP_BYTES
        && run
            .calls
            .get()
            .checked_add(requests)
            .is_some_and(|calls| calls <= MAX_CALLS)
        && run
            .bytes
            .get()
            .checked_add(bytes)
            .is_some_and(|bytes| bytes <= MAX_BYTES)
}

struct RemovalInProgress {
    slot: usize,
    started_ns: u128,
    steps: Vec<Value>,
}

struct AbsenceRound {
    started_ns: u128,
    rows: Vec<Value>,
}

#[derive(Default)]
struct DisposalTrace {
    removals: Vec<Value>,
    rounds: Vec<Value>,
    removal: Option<RemovalInProgress>,
    round: Option<AbsenceRound>,
    calls: usize,
    bytes: usize,
}

impl DisposalTrace {
    fn charge(&mut self, bytes: usize) {
        assert!(
            bytes <= DISPOSAL_CAPTURE,
            "bounded capability disposal capture"
        );
        self.calls += 1;
        self.bytes += bytes;
    }

    fn observe(&mut self, origin: Instant, event: LifecycleCleanupEvent<'_>) {
        match event {
            LifecycleCleanupEvent::RemovalStarted(slot, started) => {
                assert!(self.removal.is_none() && self.round.is_none());
                self.removal = Some(RemovalInProgress {
                    slot,
                    started_ns: started.duration_since(origin).as_nanos(),
                    steps: Vec::new(),
                });
            }
            LifecycleCleanupEvent::RemovalResponse(phase, status, value, bytes) => {
                self.charge(bytes);
                let removal = self.removal.as_mut().expect("started capability removal");
                let step = match phase {
                    CleanupPhase::LookupName | CleanupPhase::IdOwnership => {
                        json!([
                            status,
                            value["Id"],
                            value["Name"],
                            value["Config"]["Image"],
                            value["Config"]["Labels"][OWNER],
                            bytes
                        ])
                    }
                    _ => json!([status, bytes]),
                };
                removal.steps.push(step);
            }
            LifecycleCleanupEvent::RemovalFinished(finished) => {
                let removal = self.removal.take().expect("finished capability removal");
                let [name_lookup, id_lookup, delete, id_absence, name_absence] =
                    <[Value; DISPOSAL_CALLS]>::try_from(removal.steps)
                        .expect("exact capability removal capture count");
                let finished_ns = finished.duration_since(origin).as_nanos();
                assert!(
                    removal.started_ns < finished_ns,
                    "positive capability removal interval"
                );
                self.removals.push(json!({
                    "slot":removal.slot, "started_ns":removal.started_ns, "finished_ns":finished_ns,
                    "name_lookup":name_lookup, "id_lookup":id_lookup, "delete":delete,
                    "id_absence":id_absence, "name_absence":name_absence,
                }));
            }
            LifecycleCleanupEvent::RoundStarted(started) => {
                assert!(self.removal.is_none() && self.round.is_none());
                self.round = Some(AbsenceRound {
                    started_ns: started.duration_since(origin).as_nanos(),
                    rows: Vec::new(),
                });
            }
            LifecycleCleanupEvent::Absence(
                slot,
                id,
                name,
                id_status,
                name_status,
                id_bytes,
                name_bytes,
            ) => {
                self.charge(id_bytes);
                self.charge(name_bytes);
                self.round
                    .as_mut()
                    .expect("started capability absence round")
                    .rows
                    .push(json!([
                        slot,
                        id,
                        name,
                        id_status,
                        name_status,
                        id_bytes,
                        name_bytes
                    ]));
            }
            LifecycleCleanupEvent::RoundFinished(finished) => {
                let round = self
                    .round
                    .take()
                    .expect("finished capability absence round");
                let finished_ns = finished.duration_since(origin).as_nanos();
                assert!(
                    round.started_ns < finished_ns,
                    "positive capability absence interval"
                );
                self.rounds.push(json!({
                    "started_ns":round.started_ns, "finished_ns":finished_ns, "rows":round.rows,
                }));
            }
        }
    }

    fn require_totals(&self, calls: usize, bytes: usize) {
        assert!(
            self.removal.is_none()
                && self.round.is_none()
                && self.calls == calls
                && self.bytes == bytes
                && (1..=calls * DISPOSAL_CAPTURE).contains(&bytes),
            "exact measured capability disposal"
        );
    }
}

fn pending_capability_room(
    run: &HealthRun,
    backend: SourceOuterBackend,
    roles_due: usize,
    retirements_due: usize,
    worst_terminal_calls: usize,
) -> bool {
    let requests = roles_due * 8 + retirements_due * DISPOSAL_CALLS;
    let envelope = roles_due * 8 * SMALL + retirements_due * DISPOSAL_CALLS * DISPOSAL_CAPTURE;
    // Daemon version, borrowed image and authenticated final outer snapshot.
    let pending_calls = requests + 3 + backend.snapshot_extra_calls();
    let pending_bytes = envelope + 3 * FULL + backend.snapshot_extra_bytes();
    run.calls
        .get()
        .checked_add(pending_calls)
        .is_some_and(|calls| calls <= MAX_CALLS - CLEANUP_CALLS)
        && run
            .bytes
            .get()
            .checked_add(pending_bytes)
            .is_some_and(|bytes| bytes <= MAX_BYTES - CLEANUP_BYTES)
        && worst_terminal_calls <= CLEANUP_CALLS
        && worst_terminal_calls * DISPOSAL_CAPTURE <= CLEANUP_BYTES
}

fn retire_capability_pairs(
    run: &mut HealthRun,
    retirement: &mut Retirement,
    trace: &mut DisposalTrace,
    image: &str,
    origin: Instant,
) {
    let before = (run.calls.get(), run.bytes.get());
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::WorkRetirement);
    retirement.remove_pairs(|slot| {
        remove_lifecycle_container(
            run,
            slot,
            &Cell::new(CleanupPhase::LookupName),
            Some(image),
            &mut |event| trace.observe(origin, event),
        )
    });
    trace.require_totals(RETIRE_CALLS, run.bytes.get() - before.1);
    assert_eq!(run.calls.get() - before.0, RETIRE_CALLS);
    run.finish_borrowed_work();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    retirement.finish();
}

fn capability_proof(
    backend: SourceOuterBackend,
    context: Value,
    image: &Value,
    records: Vec<Value>,
    accounting: Value,
    retirements: Vec<Value>,
    cleanup: Value,
) -> Value {
    json!({
        "schema_version":2,"contract":CONTRACT,"capability_admission":[],"catalogue_admission":false,
        "scope":"cli_causal_transitions_and_rendered_retention_namespace_local",
        "normalization":"four_profiles_named_optional_CAP_prefix_ALL_literal",
        "outer_backend":if matches!(backend,SourceOuterBackend::Docker){"docker"}else{"podman"},
        "context":context,"borrowed_image":{"id":image,"identity":"unchanged","removal":"not_owned"},
        "containers":records,"daemon_health":"version_matches_after_controls",
        "retirements":retirements,"accounting":accounting,"cleanup":cleanup,
    })
}

fn cleanup_receipt(cleaned: DisposalTrace, started_ns: u128, finished_ns: u128) -> Value {
    json!({
        "containers":"absent","rounds":2,"outstanding":0,"uncertain":false,
        "started_ns":started_ns,"finished_ns":finished_ns,"removals":cleaned.removals,
        "absence_rounds":cleaned.rounds,
    })
}

#[test]
#[ignore = "requires isolated explicitly selected native Engine"]
fn live_named_capabilities_match_engine() {
    crate::native_profile::require_current();
    let started = Instant::now();
    let backend = source_outer_backend();
    let target = ProofTarget::new_for("NATIVE_CAPABILITIES_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_CAPABILITIES_CANDIDATE_SHA",
        "NATIVE_CAPABILITIES_DEADLINE_EPOCH",
    );
    run.names = ROLES
        .iter()
        .map(|role| format!("dl-cap-{}-{role}", run.run))
        .collect();
    run.ids = vec![None; 11];
    run.attempted = vec![false; 11];
    run.deadline = run.deadline.min(started + Duration::from_secs(180));
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    let deadline_ns = run.deadline.duration_since(started).as_nanos();
    let owner = BoundOuterCleanupOwner::bind(&run);
    run.cleanup_delegated = true;
    let meter = SmallMeter::default();
    let mut retirement = Retirement::default();
    let mut retired = DisposalTrace::default();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: capabilities_context");
        let uid = run.context();
        let image = image_snapshot(&run);
        assert!(
            borrowed_image_config(&image["config"], &run.api),
            "borrowed image has no volumes, wrapper or altered UID"
        );
        let facts = run.facts.as_mut().unwrap();
        let scope = facts.capabilities[0].scope.clone();
        facts.capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::LinuxCapabilities,
            Capability::CapAddNetBindService,
            Capability::CapDropSysAdmin,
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
            "closed capability context accounting"
        );
        let context_bytes = run.bytes.get();
        assert!(
            pending_capability_room(
                &run,
                backend,
                ROLES.len(),
                RETIRE_SLOTS.len(),
                ORIGINAL_TERMINAL_CALLS
            ),
            "pre-reserved capability observations, retirement, final reads and terminal cleanup"
        );
        eprintln!("DOCKERLENS_NATIVE_CHECK: capabilities_effects");
        let mut records = Vec::new();
        let mut masks = Vec::new();
        for step in capability_schedule() {
            let CapabilityStep::Role(index) = step else {
                assert!(
                    records.len() == 7
                        && meter.calls.get() == 7 * 8
                        && pending_capability_room(
                            &run,
                            backend,
                            ROLES.len() - 7,
                            RETIRE_SLOTS.len(),
                            ORIGINAL_TERMINAL_CALLS
                        ),
                    "capability retirement follows seven complete effects with reserved room"
                );
                retire_capability_pairs(
                    &mut run,
                    &mut retirement,
                    &mut retired,
                    image["id"].as_str().expect("authenticated borrowed image"),
                    started,
                );
                assert!(
                    pending_capability_room(&run, backend, ROLES.len() - 7, 0, TERMINAL_CALLS),
                    "pre-reserved remaining capability effects and terminal cleanup"
                );
                continue;
            };
            let role = ROLES[index];
            let work_started_ns = started.elapsed().as_nanos();
            let calls = run.calls.get();
            create_capabilities(&mut run, &meter, index);
            let id = run.ids[index].as_ref().unwrap().clone();
            let created = projection(&run, &meter, index, "created_inspect", &id);
            check_config(&run, index, &image, &created, false);
            if rendered(index) {
                assert!(
                    small(&run, &meter, || {
                        slot_command(index, "start", "http", || {
                            run.api(
                                "POST",
                                &format!("/v{}/containers/{id}/start", run.api),
                                None,
                                false,
                            )
                        })
                    })
                    .0 == 204,
                    "capability API start"
                );
            } else {
                let bytes = small(&run, &meter, || {
                    slot_command(index, "start", "cli", || {
                        docker(&run, &["start".into(), id.clone()])
                    })
                });
                assert!(
                    bytes == format!("{id}\n").as_bytes(),
                    "exact capability CLI start ID"
                );
            }
            let current = projection(&run, &meter, index, "running_inspect", &id);
            check_config(&run, index, &image, &current, true);
            let bytes = small(&run, &meter, || {
                slot_command(index, "observe", "cli", || {
                    docker(
                        &run,
                        &[
                            "exec".into(),
                            "--user".into(),
                            "0:0".into(),
                            id.clone(),
                            "sh".into(),
                            "-c".into(),
                            OBSERVE.into(),
                        ],
                    )
                })
            });
            let (effect, mask) = witness(&bytes, &id);
            masks.push(mask);
            let after = projection(
                &run,
                &meter,
                index,
                "after_inspect",
                run.ids[index].as_ref().unwrap(),
            );
            check_config(&run, index, &image, &after, true);
            assert!(
                current == after && run.calls.get() - calls == 8,
                "stable running PID/start and exact eight-call capability slot"
            );
            let after_inspect_ns = started.elapsed().as_nanos();
            let deltas = meter.deltas.borrow();
            let capture_bytes = &deltas[index * 8..(index + 1) * 8];
            assert!(
                capture_bytes[6] >= bytes.len(),
                "capability witness is covered by the observed capture charge"
            );
            assert!(
                work_started_ns < after_inspect_ns,
                "positive capability role interval"
            );
            records.push(json!({"role":role,"id":run.ids[index],"name":run.names[index],"owner":run.run,"wire":if rendered(index){"literal_rendered"}else{"independent_cli"},"created":created,"running":current,"after":after,"effect":effect,"cleanup":"absent",
                "work_started_ns":work_started_ns,"after_inspect_ns":after_inspect_ns,"capture_bytes":capture_bytes}));
        }
        comparisons(&masks);
        let before_health = (run.calls.get(), run.bytes.get());
        assert!(
            observe_command(("post_effects", "none", "daemon_health", "http"), || {
                run.api("GET", "/version", None, false)
            })
            .1["Version"]
                == run.engine,
            "post-capability daemon health"
        );
        let daemon_health_bytes = run.bytes.get() - before_health.1;
        assert!(
            run.calls.get() - before_health.0 == 1
                && backend.final_snapshot_room(run.calls.get(), run.bytes.get(), 2),
            "pending final capability readback reserve"
        );
        run.finish_borrowed_work();
        (
            uid,
            image,
            records,
            context_calls,
            context_bytes,
            daemon_health_bytes,
        )
    }));
    let before_calls = run.calls.get();
    let before_bytes = run.bytes.get();
    let cleanup_started = Instant::now();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(cleanup_started));
    let strict_image = result
        .as_ref()
        .ok()
        .and_then(|(_, image, ..)| image["id"].as_str());
    let mut cleaned = DisposalTrace::default();
    let disposition = cleanup_after_marker(
        || eprintln!("DOCKERLENS_NATIVE_CHECK: capabilities_cleanup"),
        || {
            let attempted = run.attempted.clone();
            let ids = run.ids.clone();
            capabilities_cleanup_with(
                &retirement,
                &attempted,
                &ids,
                &required("NATIVE_OUTER_CONTAINER_ID"),
                || {
                    if !terminal_capability_room(&run, &retirement) {
                        return CleanupDisposition::OuterTeardownRequired;
                    }
                    cleanup_range_with_retirements(
                        &mut run,
                        0..ROLES.len(),
                        |index| retirement.verified[index],
                        strict_image,
                        |event| {
                            if strict_image.is_some() {
                                cleaned.observe(started, event);
                            }
                        },
                    )
                    .0
                },
            )
        },
    );
    terminal_cleanup(&mut run, &owner, disposition);
    let (uid, image, records, context_calls, context_bytes, daemon_health_bytes) =
        require_verified_result(result, disposition);
    let cleanup_finished = Instant::now();
    let (cleanup_calls, cleanup_bytes) =
        run.begin_borrowed_final(cleanup_finished, before_calls, before_bytes);
    cleaned.require_totals(cleanup_calls, cleanup_bytes);
    assert!(
        cleanup_calls == TERMINAL_CALLS
            && cleaned.removals.len() == ROLES.len() - RETIRE_SLOTS.len()
            && cleaned.rounds.len() == 2,
        "closed verified terminal capability census"
    );
    let before_final = (run.calls.get(), run.bytes.get());
    assert!(
        !run.image_attempted
            && run.derived_id.is_none()
            && observe_command(("final", "none", "image_inspect", "http"), || {
                image_snapshot(&run)
            }) == image,
        "borrowed capability image unchanged and never removed"
    );
    let outer = observe_command(("final", "none", "outer_inspect", "outer"), || {
        outer_context(&run)
    });
    assert!(
        outer == owner.snapshot,
        "same authenticated capability outer"
    );
    let finished = Instant::now();
    let elapsed = finished.duration_since(started);
    let cleanup_elapsed = cleanup_finished.duration_since(cleanup_started);
    let ordinary_elapsed = elapsed - cleanup_elapsed;
    let ordinary_calls = run.calls.get() - cleanup_calls;
    let ordinary_bytes = run.bytes.get() - cleanup_bytes;
    let final_calls = run.calls.get() - before_final.0;
    let final_readback_bytes = run.bytes.get() - before_final.1;
    let extra = backend.snapshot_extra_bytes();
    let full = if run.lane.starts_with("debian11-") {
        9
    } else {
        8
    };
    assert!(
        final_calls == 2 + backend.snapshot_extra_calls()
            && ordinary_calls == context_calls + 89 + RETIRE_CALLS + final_calls
            && meter.calls.get() == 88
            && (1..=88 * SMALL).contains(&meter.bytes.get())
            && (extra..=full * FULL + extra).contains(&context_bytes)
            && (1..=FULL).contains(&daemon_health_bytes)
            && (extra + 1..=2 * FULL + extra).contains(&final_readback_bytes)
            && ordinary_bytes
                == context_bytes
                    + meter.bytes.get()
                    + retired.bytes
                    + daemon_health_bytes
                    + final_readback_bytes
            && ordinary_bytes <= MAX_BYTES - CLEANUP_BYTES
            && run.calls.get() <= MAX_CALLS
            && run.bytes.get() <= MAX_BYTES,
        "closed actual capability accounting"
    );
    let cleanup_started_ns = cleanup_started.duration_since(started).as_nanos();
    let cleanup_finished_ns = cleanup_finished.duration_since(started).as_nanos();
    assert!(
        cleanup_started <= BorrowedOwnerPhase::Work.cutoff(run.deadline, false)
            && cleanup_started < cleanup_finished
            && cleanup_finished < finished
            && finished <= run.borrowed_final_cutoff()
            && ordinary_elapsed <= Duration::from_secs(134)
            && cleanup_elapsed <= Duration::from_secs(46)
            && elapsed <= Duration::from_secs(180),
        "unchanged capability deadline and cleanup reserve"
    );
    let context = json!({
        "candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,
        "rendering_api":run.api,"acquisition_api":if run.lane.starts_with("debian11-"){"1.41"}else{"1.49"},
        "mode":if run.mode==DaemonMode::Rootless{"rootless"}else{"rootful"},
        "docker_package":if run.lane.starts_with("debian11-"){"20.10.5+dfsg1-1+deb11u2"}else{""},
        "fixture_image":run.base,"daemon_uid":uid,"outer":outer,
    });
    let accounting = json!({
        "context_calls":context_calls,"context_bytes":context_bytes,"slot_calls":vec![8;11],
        "retirement_calls":retired.calls,"retirement_bytes":retired.bytes,
        "daemon_health_calls":1,"daemon_health_bytes":daemon_health_bytes,
        "final_readback_calls":final_calls,"final_readback_bytes":final_readback_bytes,
        "ordinary_calls":ordinary_calls,"ordinary_bytes":ordinary_bytes,
        "small_calls":meter.calls.get(),"small_bytes":meter.bytes.get(),
        "cleanup_calls":cleanup_calls,"cleanup_bytes":cleanup_bytes,
        "deadline_seconds":180,"cleanup_reserve_seconds":46,"deadline_ns":deadline_ns,
        "ordinary_elapsed_ns":ordinary_elapsed.as_nanos(),"cleanup_elapsed_ns":cleanup_elapsed.as_nanos(),
        "elapsed_ns":elapsed.as_nanos(),"initial_context_acquisition":{
            "max_requests":16,"max_total_bytes":2097152,"max_elapsed_seconds":15,
            "accounting":"separate_existing_bound"
        },
    });
    let proof = capability_proof(
        backend,
        context,
        &image["id"],
        records,
        accounting,
        retired.removals,
        cleanup_receipt(cleaned, cleanup_started_ns, cleanup_finished_ns),
    );
    eprintln!("DOCKERLENS_NATIVE_CHECK: capabilities_proof");
    target.publish_bounded(&proof, 65536);
}

#[test]
fn unknown_capability_create_never_enters_name_cleanup() {
    for slot in 0..11 {
        let mut attempted = vec![false; 11];
        attempted[slot] = true;
        let ids = vec![None; 11];
        let entered = Cell::new(false);
        assert!(
            capabilities_cleanup_with(
                &Retirement::default(),
                &attempted,
                &ids,
                &"f".repeat(64),
                || {
                    entered.set(true);
                    CleanupDisposition::VerifiedAbsent
                }
            ) == CleanupDisposition::OuterTeardownRequired
                && !entered.get()
        );
    }
}
#[test]
fn named_capability_shapes_require_each_fact_in_all_four_profiles() {
    for minor in [41, 56] {
        for mode in [DaemonMode::Rootful, DaemonMode::Rootless] {
            for index in [2, 4, 6] {
                let (add, drop) = cap_lists(index);
                let intent =
                    intent("capability-test", "busybox-fixture", "Run12345", add, drop).unwrap();
                let observation_id = ObservationId::fresh().unwrap();
                let release = EngineRelease::new(
                    if minor == 41 {
                        "20.10.5+dfsg1"
                    } else {
                        "29.8.1"
                    }
                    .into(),
                )
                .unwrap();
                let api_version = ApiVersion::new(NonZeroU16::new(1).unwrap(), minor);
                let scope = CapabilityScope {
                    observation_id,
                    release: release.clone(),
                    api_version,
                    mode,
                };
                let mut required = vec![
                    Capability::StandaloneContainer,
                    Capability::Command,
                    Capability::ContainerLabels,
                    Capability::LinuxCapabilities,
                ];
                if !add.is_empty() {
                    required.push(Capability::CapAddNetBindService);
                }
                if !drop.is_empty() {
                    required.push(Capability::CapDropSysAdmin);
                }
                let facts = DaemonFacts {
                    observation_id,
                    release: Some(release),
                    api_version: Some(api_version),
                    minimum_api_version: None,
                    mode,
                    capabilities: required
                        .iter()
                        .map(|&capability| CapabilityFact {
                            capability,
                            state: CapabilityState::Available,
                            provenance: FactProvenance::NativeConformance,
                            scope: Some(scope.clone()),
                        })
                        .collect(),
                };
                let graph = DockerPlanner
                    .plan(&intent, &ValidatedCapabilities::new(&facts).unwrap())
                    .unwrap();
                let request: Value =
                    serde_json::from_slice(DockerApiRenderer.render(&graph).unwrap().bytes())
                        .unwrap();
                let host = match index {
                    2 => json!({"CapAdd":["NET_BIND_SERVICE"]}),
                    4 => json!({"CapDrop":["SYS_ADMIN"]}),
                    6 => json!({"CapAdd":["NET_BIND_SERVICE"],"CapDrop":["SYS_ADMIN"]}),
                    _ => unreachable!(),
                };
                assert!(
                    request
                        == json!({"method":"POST","path":format!("/v1.{minor}/containers/create?name=capability-test"),"body":{"Image":"busybox-fixture","Cmd":["sleep","180"],"Labels":{(OWNER):"Run12345"},"HostConfig":host}})
                );
                for missing in required {
                    let mut absent = facts.clone();
                    absent.capabilities.retain(|f| f.capability != missing);
                    assert!(
                        DockerPlanner
                            .plan(&intent, &ValidatedCapabilities::new(&absent).unwrap())
                            .is_err()
                    );
                }
            }
        }
    }
}
#[test]
fn named_capability_vocabulary_rejects_oracle_only_and_duplicate_inputs() {
    for (add, drop) in [
        (vec!["ALL"], vec![]),
        (vec![], vec!["ALL"]),
        (vec!["SYS_ADMIN"], vec![]),
        (vec![], vec!["NET_BIND_SERVICE"]),
        (vec!["NET_BIND_SERVICE", "NET_BIND_SERVICE"], vec![]),
        (vec![], vec!["SYS_ADMIN", "SYS_ADMIN"]),
        (vec!["NET_BIND_SERVICE"], vec!["NET_BIND_SERVICE"]),
    ] {
        assert!(intent("invalid", "busybox-fixture", "Run12345", &add, &drop).is_err());
    }
}
#[test]
fn capability_mask_parser_and_comparisons_reject_false_causality() {
    let masks = [
        1024, 1024, 1024, 1024, 1024, 1024, 1024, 0, 1024, 2098176, 1024,
    ];
    comparisons(&masks);
    for (i, value) in [
        (0, 0),
        (0, 2098176),
        (1, 0),
        (2, 1025),
        (4, 0),
        (6, 0),
        (7, 1024),
        (8, 0),
        (8, 1025),
        (9, 1024),
        (10, 0),
        (10, 2098176),
    ] {
        let mut wrong = masks;
        wrong[i] = value;
        assert!(std::panic::catch_unwind(|| comparisons(&wrong)).is_err());
    }
    assert!(mask("ffffffffffffffff") == u64::MAX);
    for text in [
        "",
        "0",
        "0x0000000000000400",
        "0000000000000400 ",
        "00000000000004000",
        "0000000000000A00",
        "0000000000000g00",
    ] {
        assert!(std::panic::catch_unwind(|| mask(text)).is_err());
    }
}

fn inert_capability_id(slot: usize) -> String {
    format!("{:012x}{}", slot + 1, "0".repeat(52))
}

#[test]
fn capability_cleanup_marker_cannot_replace_the_first_failure_or_bypass_custody() {
    struct MarkerSink {
        closed: bool,
        bytes: Vec<u8>,
    }
    impl std::io::Write for MarkerSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.closed {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    for (closed, uncertain_delete, unknown_create) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let mut fixture = super::default_effect::allowlist_fixture("upstream-rootless");
        let outer_id = "f".repeat(64);
        let owner = BoundOuterCleanupOwner {
            snapshot: json!({"id":outer_id}),
        };
        fixture.cleanup_delegated = true;
        fixture.cleaned = false;
        assert!(!fixture.owns_drop_cleanup());
        let attempted = vec![true; ROLES.len()];
        let mut ids = (0..ROLES.len())
            .map(|slot| Some(inert_capability_id(slot)))
            .collect::<Vec<_>>();
        let mut retirement = Retirement::default();
        let original = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if uncertain_delete {
                retirement.remove_pairs(|slot| slot == 1);
            }
            if unknown_create {
                ids[7] = None;
                panic!("unknown capability CREATE");
            }
            7
        }));
        let calls = RefCell::new(Vec::new());
        let mut sink = MarkerSink {
            closed,
            bytes: Vec::new(),
        };
        let disposition = cleanup_after_marker(
            || {
                calls.borrow_mut().push("marker");
                writeln!(&mut sink, "inert cleanup marker").expect("test cleanup marker write");
            },
            || {
                calls.borrow_mut().push("decision");
                assert!(!fixture.owns_drop_cleanup() && !fixture.cleaned);
                capabilities_cleanup_with(&retirement, &attempted, &ids, &outer_id, || {
                    calls.borrow_mut().push("inner");
                    CleanupDisposition::VerifiedAbsent
                })
            },
        );
        let must_handoff = uncertain_delete || unknown_create;
        assert!((disposition == CleanupDisposition::OuterTeardownRequired) == must_handoff);
        assert_eq!(
            calls.borrow().as_slice(),
            if must_handoff {
                &["marker", "decision"][..]
            } else {
                &["marker", "decision", "inner"][..]
            },
        );
        if closed {
            assert!(sink.bytes.is_empty());
        } else {
            assert_eq!(sink.bytes.as_slice(), b"inert cleanup marker\n");
        }
        terminal_cleanup(&mut fixture, &owner, disposition);
        let advanced = Cell::new(false);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let value = require_verified_result(original, disposition);
            advanced.set(true);
            value
        }));
        assert!(fixture.cleaned && !fixture.owns_drop_cleanup());
        if must_handoff {
            assert!(!advanced.get());
            let first = result.expect_err("the original Work failure must survive");
            let expected = if uncertain_delete {
                "verified owned capability work retirement"
            } else {
                "unknown capability CREATE"
            };
            assert_eq!(first.downcast_ref::<&str>().copied(), Some(expected));
        } else {
            assert!(advanced.get());
            assert_eq!(result.expect("completed bound cleanup"), 7);
        }
    }
}

#[test]
fn capability_schedule_preserves_global_census_and_first_failure() {
    for refusal in [
        None,
        Some(CapabilityStep::Retirement),
        Some(CapabilityStep::Role(7)),
    ] {
        let mut fixture = super::default_effect::allowlist_fixture("upstream-rootless");
        let outer_id = "f".repeat(64);
        fixture.names = ROLES
            .iter()
            .map(|role| format!("dl-cap-{}-{role}", fixture.run))
            .collect();
        fixture.attempted = vec![false; ROLES.len()];
        fixture.ids = vec![None; ROLES.len()];
        let mut retirement = Retirement::default();
        let mut opened = Vec::new();
        let mut removed = Vec::new();
        let work = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for step in capability_schedule() {
                match step {
                    CapabilityStep::Role(slot) => {
                        if refusal == Some(step) {
                            panic!("first capability role refusal");
                        }
                        opened.push(slot);
                        fixture.attempted[slot] = true;
                        fixture.ids[slot] = Some(inert_capability_id(slot));
                    }
                    CapabilityStep::Retirement => {
                        assert_eq!(opened.as_slice(), &[0, 1, 2, 3, 4, 5, 6]);
                        retirement.remove_pairs(|slot| {
                            removed.push(slot);
                            refusal != Some(step) || slot != 2
                        });
                        retirement.finish();
                    }
                }
            }
        }));
        let mut plan = Vec::new();
        let disposition = capabilities_cleanup_with(
            &retirement,
            &fixture.attempted,
            &fixture.ids,
            &outer_id,
            || {
                plan.extend(lifecycle_cleanup_plan(
                    &fixture.attempted,
                    0..ROLES.len(),
                    |index| retirement.verified[index],
                ));
                cleanup_disposition(refusal.is_none())
            },
        );
        let owner = BoundOuterCleanupOwner {
            snapshot: Value::Null,
        };
        terminal_cleanup(&mut fixture, &owner, disposition);
        let mut final_reads = false;
        let mut published = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            require_verified_result(work, disposition);
            final_reads = true;
            published = true;
        }));
        assert!(fixture.cleaned);
        if refusal.is_some() {
            assert_eq!(opened.as_slice(), &[0, 1, 2, 3, 4, 5, 6]);
            assert!(!final_reads && !published);
            let failure = result.expect_err("the original work refusal must win");
            assert_eq!(
                failure.downcast_ref::<&str>().copied(),
                Some(if retirement.uncertain {
                    "verified owned capability work retirement"
                } else {
                    "first capability role refusal"
                }),
            );
        } else {
            assert!(result.is_ok() && final_reads && published);
            assert_eq!(opened, (0..ROLES.len()).collect::<Vec<_>>());
        }

        if retirement.uncertain {
            assert!(plan.is_empty());
            assert_eq!(removed.as_slice(), &[1, 2]);
            assert!(retirement.verified[1] && !retirement.verified[2]);
        } else {
            assert_eq!(removed.as_slice(), &RETIRE_SLOTS);
            let terminal = if refusal.is_none() {
                vec![0, 5, 6, 7, 8, 9, 10]
            } else {
                vec![0, 5, 6]
            };
            let mut expected = terminal
                .into_iter()
                .map(LifecycleCleanupStep::Remove)
                .collect::<Vec<_>>();
            for _ in 0..2 {
                expected.push(LifecycleCleanupStep::RoundStart);
                expected.extend(opened.iter().copied().map(LifecycleCleanupStep::Verify));
                expected.push(LifecycleCleanupStep::RoundFinish);
            }
            assert_eq!(plan, expected);
        }
        for slot in opened {
            assert!(fixture.attempted[slot]);
            assert_eq!(
                fixture.ids[slot].as_deref(),
                Some(inert_capability_id(slot).as_str())
            );
        }
    }
}

#[test]
fn capability_strict_removal_attests_exact_requests_and_refuses_incomplete_work() {
    const IMAGE: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for case in [
        "pass",
        "already-absent",
        "aliased-name",
        "wrong-image",
        "outer-id",
        "before-delete",
        "after-delete",
    ] {
        let mut fixture = super::default_effect::allowlist_fixture("upstream-rootless");
        let id = inert_capability_id(0);
        let name = fixture.names[0].clone();
        fixture.attempted[0] = true;
        fixture.ids[0] = Some(id.clone());
        let identity = json!({"Id":id, "Name":format!("/{name}"), "Image":IMAGE,
            "Config":{"Image":fixture.base,"Labels":{(OWNER):fixture.run}}});
        let origin = Instant::now();
        let mut trace = DisposalTrace::default();
        let mut requests = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            remove_lifecycle_container_using(
                &mut fixture,
                0,
                &Cell::new(CleanupPhase::LookupName),
                Some(IMAGE),
                &mut |event| trace.observe(origin, event),
                || {
                    if case == "outer-id" {
                        id.clone()
                    } else {
                        "f".repeat(64)
                    }
                },
                |fixture, request| {
                    let step = requests.len();
                    let expected = [
                        LifecycleRemovalRequest::Inspect(&name),
                        LifecycleRemovalRequest::Inspect(&id),
                        LifecycleRemovalRequest::Delete(&id),
                        LifecycleRemovalRequest::Inspect(&id),
                        LifecycleRemovalRequest::Inspect(&name),
                    ];
                    assert_eq!(request, expected[step]);
                    requests.push(step);
                    assert!(
                        case != "before-delete" || step != 1,
                        "incomplete ID inspect"
                    );
                    assert!(
                        case != "after-delete" || step != 3,
                        "incomplete absence frame"
                    );
                    fixture.calls.set(fixture.calls.get() + 1);
                    fixture.bytes.set(fixture.bytes.get() + 64);
                    let mut owned_identity = identity.clone();
                    match (case, step) {
                        ("already-absent", 0) => (404, Value::Null),
                        ("aliased-name", 0) => {
                            owned_identity["Id"] = json!(inert_capability_id(1));
                            (200, owned_identity)
                        }
                        ("wrong-image", 1) => {
                            owned_identity["Image"] = json!("foreign");
                            (200, owned_identity)
                        }
                        (_, 0 | 1) => (200, owned_identity),
                        (_, 2) => (204, Value::Null),
                        _ => (404, Value::Null),
                    }
                },
            )
        }));
        assert_eq!(fixture.ids[0].as_deref(), Some(id.as_str()));
        assert!(fixture.attempted[0]);
        if case == "pass" {
            assert!(result.is_ok_and(|verified| verified));
            trace.require_totals(5, 5 * 64);
            assert_eq!(trace.removals.len(), 1);
            assert_eq!(trace.removals[0]["name_lookup"][1], id);
        } else {
            assert!(!result.is_ok_and(|verified| verified));
            assert!(trace.removals.is_empty());
        }
        assert_eq!(
            requests.len(),
            match case {
                "pass" => 5,
                "after-delete" => 4,
                "before-delete" | "wrong-image" => 2,
                _ => 1,
            }
        );
        assert!(requests.iter().filter(|step| **step == 2).count() <= 1);
    }
}

#[test]
fn capability_prefix_exclusion_and_literal_witness_framing() {
    let outer = "f".repeat(64);
    let mut ids = vec![None; ROLES.len()];
    let mut attempted = vec![false; ROLES.len()];
    for slot in [1, 7] {
        ids[slot] = Some(inert_capability_id(slot));
        attempted[slot] = true;
    }
    let mut retired = Retirement::default();
    retired.verified[1] = true;
    let entered = Cell::new(false);
    let cleanup = || {
        entered.set(true);
        CleanupDisposition::VerifiedAbsent
    };
    assert!(
        capabilities_cleanup_with(&retired, &attempted, &ids, &outer, cleanup)
            == CleanupDisposition::VerifiedAbsent
    );
    entered.set(false);
    ids[7] = Some(format!(
        "{}{}",
        &inert_capability_id(1)[..12],
        "e".repeat(52)
    ));
    assert!(
        capabilities_cleanup_with(&retired, &attempted, &ids, &outer, cleanup)
            == CleanupDisposition::OuterTeardownRequired
    );
    assert!(!entered.get());
    let id = inert_capability_id(1);
    let identity = "1 1 0 1 user:[1] user:[1] held_current_pid1 sleep\nuid 0 0 0 0\nCapInh 0000000000000000\nCapPrm 0000000000000400\nCapEff 0000000000000400\nCapBnd 0000000000000400\nCapAmb 0000000000000000\n";
    let raw = format!(
        "{RAW_HEADER}\nhostname {}\nbefore {identity}after {identity}",
        &id[..12]
    );
    assert_eq!(witness(raw.as_bytes(), &id).1, 1024);
    for malformed in [
        raw.trim_end().to_owned(),
        raw.replace('\n', "\r\n"),
        raw.replace('\n', "\x0b"),
        format!("{raw}\n"),
    ] {
        assert!(std::panic::catch_unwind(|| witness(malformed.as_bytes(), &id)).is_err());
    }
}

#[test]
fn capability_borrowed_admission_keeps_ordinary_and_gross_ledgers() {
    let mut fixture = super::default_effect::allowlist_fixture("debian11-rootless");
    let origin = Instant::now();
    fixture.deadline = origin + Duration::from_secs(180);
    let backend = SourceOuterBackend::Docker;
    let pending =
        88 * SMALL + RETIRE_CALLS * DISPOSAL_CAPTURE + 3 * FULL + backend.snapshot_extra_bytes();
    fixture.calls.set(10);
    fixture.bytes.set(MAX_BYTES - CLEANUP_BYTES - pending);
    assert!(pending_capability_room(
        &fixture,
        backend,
        11,
        4,
        ORIGINAL_TERMINAL_CALLS
    ));
    fixture.bytes.set(fixture.bytes.get() + 1);
    assert!(!pending_capability_room(
        &fixture,
        backend,
        11,
        4,
        ORIGINAL_TERMINAL_CALLS
    ));
    let cutoff = origin + Duration::from_secs(112);
    fixture.borrowed_owner_phase = Some(BorrowedOwnerPhase::WorkRetirement);
    assert_eq!(
        fixture.timer_budget(cutoff - Duration::from_secs(9), true),
        (Duration::from_secs(9), 1)
    );
    assert_eq!(native_timer_seconds(Duration::from_secs(9), 1), Some(8));
    assert_eq!(
        native_timer_seconds(Duration::from_secs(2) - Duration::from_nanos(1), 1),
        None
    );

    let terminal_bytes = TERMINAL_CALLS * DISPOSAL_CAPTURE;
    let threshold = MAX_BYTES - CLEANUP_BYTES - 2 * FULL - backend.snapshot_extra_bytes();
    fixture.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(cutoff));
    fixture.cleaned = true;
    fixture.calls.set(119 + TERMINAL_CALLS);
    fixture.bytes.set(threshold + terminal_bytes);
    let (calls, bytes) =
        fixture.begin_borrowed_final(cutoff + Duration::from_secs(46), 119, threshold);
    assert_eq!((calls, bytes), (TERMINAL_CALLS, terminal_bytes));
    assert!(fixture.bytes.get() > MAX_BYTES - CLEANUP_BYTES);
    assert!(backend.final_snapshot_room(119, threshold, 2));
    fixture.calls.set(fixture.calls.get() + 1);
    fixture.bytes.set(fixture.bytes.get() + FULL);
    fixture.charge_outer_snapshot_with_extra(1, false);
    assert!(fixture.command_capture_room(fixture.calls.get(), fixture.bytes.get(), false));
    assert!(!fixture.command_capture_room(fixture.calls.get(), fixture.bytes.get() + 1, false));
    assert!(!fixture.command_capture_room(fixture.calls.get(), MAX_BYTES - FULL + 1, false));
}

fn inert_removal_receipt(
    trace: &mut DisposalTrace,
    origin: Instant,
    slot: usize,
    record: &Value,
    context: &Value,
    clock_ms: &mut u64,
) {
    trace.observe(
        origin,
        LifecycleCleanupEvent::RemovalStarted(slot, origin + Duration::from_millis(*clock_ms)),
    );
    let lookup = json!({
        "Id":record["id"],"Name":record["created"]["name"],
        "Config":{"Image":context["fixture_image"],"Labels":{(OWNER):context["run_id"]}},
    });
    for (phase, status, value) in [
        (CleanupPhase::LookupName, 200, &lookup),
        (CleanupPhase::IdOwnership, 200, &lookup),
        (CleanupPhase::Delete, 204, &Value::Null),
        (CleanupPhase::PostDeleteIdAbsence, 404, &Value::Null),
        (CleanupPhase::PostDeleteNameAbsence, 404, &Value::Null),
    ] {
        trace.observe(
            origin,
            LifecycleCleanupEvent::RemovalResponse(phase, status, value, DISPOSAL_CAPTURE),
        );
    }
    *clock_ms += 1;
    trace.observe(
        origin,
        LifecycleCleanupEvent::RemovalFinished(origin + Duration::from_millis(*clock_ms)),
    );
}

#[test]
#[ignore = "requires bounded synthetic receipt fixture on stdin"]
fn capabilities_v2_inert_receipt_to_stdout() {
    // This selected, synthetic-only bridge exercises the real Rust proof
    // assembly and serialization without starting the native fixture.
    let mut synthetic = Vec::new();
    std::io::stdin()
        .take(65_537)
        .read_to_end(&mut synthetic)
        .expect("synthetic receipt seed");
    assert!(!synthetic.is_empty() && synthetic.len() <= 65_536);
    let seed: Value = serde_json::from_slice(&synthetic).expect("synthetic JSON seed");
    let context = seed["context"].clone();
    assert_eq!(context["candidate_sha"], "a".repeat(40));
    let backend = SourceOuterBackend::parse(seed["outer_backend"].as_str().unwrap()).unwrap();
    let mut records = seed["containers"]
        .as_array()
        .expect("synthetic role seed")
        .clone();
    assert_eq!(records.len(), ROLES.len());
    let origin = Instant::now();
    let mut clock_ms = 1;
    let mut retired = DisposalTrace::default();
    let mut retirement = Retirement::default();
    let mut masks = Vec::new();
    for step in capability_schedule() {
        match step {
            CapabilityStep::Role(slot) => {
                let record = &mut records[slot];
                let id = record["id"].as_str().unwrap();
                assert_eq!(id, inert_capability_id(slot).as_str());
                let (effect, mask) =
                    witness(record["effect"]["raw"].as_str().unwrap().as_bytes(), id);
                record["effect"] = effect;
                masks.push(mask);
                record["capture_bytes"] = json!(vec![SMALL; 8]);
                record["work_started_ns"] = json!(clock_ms * 1_000_000);
                clock_ms += 1;
                record["after_inspect_ns"] = json!(clock_ms * 1_000_000);
            }
            CapabilityStep::Retirement => {
                retirement.remove_pairs(|slot| {
                    inert_removal_receipt(
                        &mut retired,
                        origin,
                        slot,
                        &records[slot],
                        &context,
                        &mut clock_ms,
                    );
                    true
                });
                retirement.finish();
            }
        }
    }
    comparisons(&masks);
    retired.require_totals(RETIRE_CALLS, RETIRE_CALLS * DISPOSAL_CAPTURE);
    let cleanup_started = clock_ms;
    let mut cleaned = DisposalTrace::default();
    for step in lifecycle_cleanup_plan(&[true; ROLES.len()], 0..ROLES.len(), |index| {
        retirement.verified[index]
    }) {
        match step {
            LifecycleCleanupStep::Remove(slot) => {
                inert_removal_receipt(
                    &mut cleaned,
                    origin,
                    slot,
                    &records[slot],
                    &context,
                    &mut clock_ms,
                );
            }
            LifecycleCleanupStep::RoundStart => {
                cleaned.observe(
                    origin,
                    LifecycleCleanupEvent::RoundStarted(origin + Duration::from_millis(clock_ms)),
                );
            }
            LifecycleCleanupStep::Verify(slot) => {
                cleaned.observe(
                    origin,
                    LifecycleCleanupEvent::Absence(
                        slot,
                        records[slot]["id"].as_str().unwrap(),
                        records[slot]["name"].as_str().unwrap(),
                        404,
                        404,
                        DISPOSAL_CAPTURE,
                        DISPOSAL_CAPTURE,
                    ),
                );
            }
            LifecycleCleanupStep::RoundFinish => {
                clock_ms += 1;
                cleaned.observe(
                    origin,
                    LifecycleCleanupEvent::RoundFinished(origin + Duration::from_millis(clock_ms)),
                );
            }
        }
    }
    let cleanup_calls = cleaned.calls;
    let cleanup_bytes = cleaned.bytes;
    cleaned.require_totals(TERMINAL_CALLS, TERMINAL_CALLS * DISPOSAL_CAPTURE);
    let cleanup_finished = clock_ms;
    let cleanup_elapsed_ns = (cleanup_finished - cleanup_started) * 1_000_000;
    let elapsed_ns = (cleanup_finished + 1) * 1_000_000;
    let full = if context["lane"].as_str().unwrap().starts_with("debian11-") {
        9
    } else {
        8
    };
    let extra = backend.snapshot_extra_bytes();
    let context_calls = full + backend.snapshot_extra_calls();
    let final_calls = 2 + backend.snapshot_extra_calls();
    let context_bytes = full * FULL + extra;
    let final_bytes = 2 * FULL + extra;
    let small_bytes = 88 * SMALL;
    let ordinary_bytes = context_bytes + small_bytes + retired.bytes + FULL + final_bytes;
    let accounting = json!({
        "context_calls":context_calls,"context_bytes":context_bytes,"slot_calls":vec![8; ROLES.len()],
        "retirement_calls":retired.calls,"retirement_bytes":retired.bytes,
        "daemon_health_calls":1,"daemon_health_bytes":FULL,
        "final_readback_calls":final_calls,"final_readback_bytes":final_bytes,
        "ordinary_calls":context_calls+89+RETIRE_CALLS+final_calls,"ordinary_bytes":ordinary_bytes,
        "small_calls":88,"small_bytes":small_bytes,"cleanup_calls":cleanup_calls,"cleanup_bytes":cleanup_bytes,
        "deadline_seconds":180,"cleanup_reserve_seconds":46,"deadline_ns":180_000_000_000_u64,
        "ordinary_elapsed_ns":elapsed_ns-cleanup_elapsed_ns,"cleanup_elapsed_ns":cleanup_elapsed_ns,
        "elapsed_ns":elapsed_ns,"initial_context_acquisition":{
            "max_requests":16,"max_total_bytes":2097152,"max_elapsed_seconds":15,
            "accounting":"separate_existing_bound"
        },
    });
    let proof = capability_proof(
        backend,
        context,
        &seed["borrowed_image"]["id"],
        records,
        accounting,
        retired.removals,
        cleanup_receipt(
            cleaned,
            u128::from(cleanup_started) * 1_000_000,
            u128::from(cleanup_finished) * 1_000_000,
        ),
    );
    let receipt = private_proof_bytes(&proof, 65_536);
    println!(
        "CAPABILITIES_V2_SYNTHETIC_RECEIPT={}",
        std::str::from_utf8(&receipt).unwrap()
    );
    let mut oversized = proof;
    oversized["context"]["outer"]["socket_source"] =
        json!(format!("/{}/socket", "x".repeat(65_536)));
    assert!(std::panic::catch_unwind(|| private_proof_bytes(&oversized, 65_536)).is_err());
}
