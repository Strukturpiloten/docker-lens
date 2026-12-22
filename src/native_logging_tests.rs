//! Logging32 source component, registered after mandatory capabilities31.
//! Exact configured drivers and one bounded read; never rotation or admission.
use super::*;
use crate::target::{LogConfig, LogDriver};
use sha2::{Digest, Sha256};

const CONTRACT: &str = "logging-v2";
const FILENAME: &str = "logging-v2.json";
const PROCESS: &str = "test \"$$\" = 1 || exit 61; printf \"%s\\n\" \"$1\"";
const ORIGINAL_SLOTS: usize = 6;
const SLOTS: [(&str, &str); 11] = [
    ("json-file", "oracle"),
    ("json-file", "rendered"),
    ("local", "oracle"),
    ("local", "rendered"),
    ("none", "oracle"),
    ("none", "rendered"),
    ("json-file-omitted", "oracle"),
    ("json-file-omitted", "rendered"),
    ("json-file-empty", "rendered"),
    ("json-file-64k", "rendered"),
    ("json-file-1g", "rendered"),
];
const CLEANUP_UNITS: usize = SLOTS.len() * 9;
const PRE_FINAL_ORDINARY: usize = SLOTS.len() * 7 + 1;
const FULL: usize = 65_550 + 8192;
const SMALL: usize = 1024 + 8192;
const CLEANUP_ENVELOPE: usize = 8192 + 2048;
const WORK_SECONDS: u64 = 134;
const MILLIS_IN_NS: u128 = 1_000_000;
const CLOCK_DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const REFUSAL: &str =
    "Error response from daemon: configured logging driver does not support reading\n";
const DELIMITER: &str = "\nDOCKERLENS_LOG_EXIT:";
// Stream combined CLI bytes directly; shell variables cannot preserve NUL bytes.
// Only this inner CLI status is captured; a failed outer capture never becomes
// an accepted none result. No partial/follow/streaming reader is introduced.
const STATUS_FRAME: &str =
    "\"$@\" 2>&1; status=$?; printf '\\nDOCKERLENS_LOG_EXIT:%s\\n' \"$status\"";

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn driver(index: usize) -> &'static str {
    match SLOTS[index].0 {
        "local" => "local",
        "none" => "none",
        _ => "json-file",
    }
}
fn role(index: usize) -> &'static str {
    SLOTS[index].1
}
fn token(run: &HealthRun, index: usize) -> String {
    let (case, role) = SLOTS[index];
    let token = format!("dockerlens-log-v1:{}:{case}:{role}", run.run);
    assert!(
        token.is_ascii() && token.len() < 96,
        "closed bounded logging token"
    );
    token
}
fn max_size(index: usize) -> Option<&'static str> {
    match SLOTS[index].0 {
        "json-file" => Some("1m"),
        "json-file-64k" => Some("64k"),
        "json-file-1g" => Some("1g"),
        _ => None,
    }
}
fn expected(index: usize) -> Value {
    // Independent effective configuration, including the verified ordinary default.
    match SLOTS[index].0 {
        "json-file" => json!({"Type":"json-file","Config":{"max-size":"1m"}}),
        "json-file-64k" => json!({"Type":"json-file","Config":{"max-size":"64k"}}),
        "json-file-1g" => json!({"Type":"json-file","Config":{"max-size":"1g"}}),
        "json-file-empty" | "json-file-omitted" => json!({"Type":"json-file","Config":{}}),
        "local" => json!({"Type":"local","Config":{}}),
        "none" => json!({"Type":"none","Config":{}}),
        _ => panic!("closed logging driver"),
    }
}
fn requested(index: usize) -> Value {
    if SLOTS[index].0 == "json-file-omitted" {
        Value::Null
    } else {
        expected(index)
    }
}
fn typed(driver: &str, options: Vec<ContainerLabel>) -> LogConfig {
    LogConfig {
        driver: match driver {
            "json-file" => LogDriver::JsonFile,
            "local" => LogDriver::Local,
            "none" => LogDriver::None,
            _ => panic!("closed log driver"),
        },
        options,
    }
}
fn target(
    name: &str,
    image: &str,
    run: Option<&str>,
    token: Option<&str>,
    log: Option<LogConfig>,
) -> ContainerIntent {
    ContainerIntent {
        reference: ResourceRef::new(1),
        identity: TargetIdentity::new(name.as_bytes().to_vec()).unwrap(),
        image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
        environment: vec![],
        ports: vec![],
        mounts: vec![],
        networks: vec![],
        entrypoint: ImageCommand::Inherit,
        command: if let Some(token) = token {
            ImageCommand::Exec(
                ["sh", "-c", PROCESS, "dl-log", token]
                    .map(|v| Argument::new(v.as_bytes().to_vec()).unwrap())
                    .into(),
            )
        } else {
            ImageCommand::Inherit
        },
        healthcheck: None,
        restart: None,
        settings: ContainerSettings {
            labels: run
                .map(|owner| {
                    vec![
                        ContainerLabel::new(OWNER.as_bytes().to_vec(), owner.as_bytes().to_vec())
                            .unwrap(),
                    ]
                })
                .unwrap_or_default(),
            log_config: log,
            ..ContainerSettings::default()
        },
    }
}
fn authored(run: &HealthRun, index: usize) -> Value {
    let token = token(run, index);
    let log = (SLOTS[index].0 != "json-file-omitted").then(|| {
        let options = max_size(index)
            .map(|value| {
                ContainerLabel::new(b"max-size".to_vec(), value.as_bytes().to_vec()).unwrap()
            })
            .into_iter()
            .collect();
        typed(driver(index), options)
    });
    let container = target(
        &run.names[index],
        &run.base,
        Some(&run.run),
        Some(&token),
        log,
    );
    let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
    let graph = DockerPlanner
        .plan(
            &intent,
            &ValidatedCapabilities::new(run.facts.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
    let request: Value =
        serde_json::from_slice(DockerApiRenderer.render(&graph).unwrap().bytes()).unwrap();
    let mut body = json!({"Image":run.base,"Cmd":["sh","-c",PROCESS,"dl-log",token],"Labels":{(OWNER):run.run},"HostConfig":{}});
    let literal = requested(index);
    if !literal.is_null() {
        body["HostConfig"] = json!({"LogConfig":literal});
    }
    assert!(
        request
            == json!({"method":"POST","path":format!("/v{}/containers/create?name={}",run.api,run.names[index]),"body":body}),
        "complete literal logging request"
    );
    request
}
struct AbsenceMessage {
    message: String,
}
// Manual visitor uses the existing serde dependency without adding derive features.
impl<'de> serde::Deserialize<'de> for AbsenceMessage {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MessageVisitor;
        impl<'de> serde::de::Visitor<'de> for MessageVisitor {
            type Value = AbsenceMessage;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("one exact absence message member")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut message = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key != "message" || message.is_some() {
                        return Err(serde::de::Error::custom(
                            "unknown or duplicate absence member",
                        ));
                    }
                    message = Some(map.next_value::<String>()?);
                }
                message
                    .map(|message| AbsenceMessage { message })
                    .ok_or_else(|| serde::de::Error::custom("missing absence message"))
            }
        }
        deserializer.deserialize_map(MessageVisitor)
    }
}

fn parse_absence(bytes: &[u8], name: &str) {
    assert!(bytes.len() <= 1024, "bounded name404 frame");
    let body = bytes
        .strip_suffix(b"\n404")
        .unwrap_or_else(|| panic!("exact logging name404 status"));
    let value: AbsenceMessage = serde_json::from_slice(body)
        .unwrap_or_else(|_| panic!("single exact logging absence message"));
    assert!(
        value.message == format!("No such container: {name}"),
        "absence for exact owned name only"
    );
}
fn absence(run: &HealthRun, index: usize) {
    let path = format!("/v{}/containers/{}/json", run.api, run.names[index]);
    assert!(
        run.request_allowed("GET", &path),
        "existing exact-name GET authorization"
    );
    let seconds = run.acquisition_remaining().as_secs().min(7);
    assert!(seconds > 0, "bounded logging absence cutoff");
    let before = run.bytes.get();
    let bytes = run.capture_timed(
        &[
            "python3",
            concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/native-unix-http.py"),
            "--socket",
            &run.socket,
            "--method",
            "GET",
            "--path",
            &path,
            "--timeout",
            &seconds.to_string(),
            "--max-response-bytes",
            "1000",
        ],
        None,
        false,
        false,
    );
    assert!(
        run.bytes.get() - before <= SMALL,
        "small captured logging freshness envelope"
    );
    parse_absence(&bytes, &run.names[index]);
}
fn small_docker(run: &HealthRun, args: &[String]) -> Vec<u8> {
    let before = run.bytes.get();
    let bytes = docker(run, args);
    assert!(
        bytes.len() <= 1024 && run.bytes.get() - before <= SMALL,
        "small captured logging CLI envelope"
    );
    bytes
}
struct LoggingInspection {
    identity: [String; 4],
    facts: Value,
}

fn logging_inspection(v: &Value) -> LoggingInspection {
    let identity = [
        &v["Id"],
        &v["Name"],
        &v["Config"]["Labels"][OWNER],
        &v["Image"],
    ]
    .map(|field| field.as_str().expect("checked logging identity").to_owned());
    let facts = json!({"log_config":v["HostConfig"]["LogConfig"],"cmd":v["Config"]["Cmd"],"tty":false,"entrypoint":"empty_inherited","init":"not_inserted","status":v["State"]["Status"],"pid":0,"running":false,"exit":0,"oom":false,"restarts":0,"error_empty":true,"started_at":v["State"]["StartedAt"],"finished_at":v["State"]["FinishedAt"]});
    LoggingInspection { identity, facts }
}

fn bound_digest(before: &LoggingInspection, after: &LoggingInspection, read: &Value) -> String {
    // Bind the actual target, both observed identities and the unmodified frame.
    let fields = json!([
        "dockerlens-logging-identity-v1",
        read["target"],
        before.identity,
        after.identity,
        read["frame"]
    ]);
    hash(&serde_json::to_vec(&fields).expect("compact logging binding encoding"))
}

fn start_clock_ms(round_up: bool) -> u64 {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("logging start clock after the Unix epoch")
        .as_nanos();
    let ms = if round_up {
        ns.div_ceil(MILLIS_IN_NS)
    } else {
        ns / MILLIS_IN_NS
    };
    u64::try_from(ms).expect("bounded logging start clock")
}

fn terminal_clock(
    start: u128,
    finish: u128,
    window: Option<([u64; 2], Duration)>,
) -> Option<[u64; 2]> {
    assert!(
        start > 0 && finish > 0,
        "positive logging terminal timestamps"
    );
    if start <= finish {
        return None;
    }
    // The pinned Debian daemon records StartedAt after starting the task.
    // A one-shot task can exit earlier. Both observations must fit inside
    // this same successful START exchange, with both bounds rounded inward.
    let ([lower, upper], elapsed) =
        window.expect("ordered timestamps required outside the Debian rootful profile");
    assert!(
        lower > 0
            && lower < upper
            && u128::from(upper - lower) * MILLIS_IN_NS <= elapsed.as_nanos()
            && u128::from(lower) * MILLIS_IN_NS <= finish
            && start <= u128::from(upper) * MILLIS_IN_NS,
        "reordered logging timestamps inside the owned START exchange"
    );
    Some([lower, upper])
}

fn pack_start_windows(
    windows: [Option<[u64; 2]>; SLOTS.len()],
    elapsed: Duration,
) -> Option<Value> {
    let anchor = windows.iter().flatten().next()?[0];
    // Two three-digit unsigned base-64 offsets in milliseconds, in slot
    // order, or six dots for an ordinarily ordered slot. The existing work
    // deadline bounds the offsets and the encoding fits the 16 KiB proof.
    let mut digits = String::with_capacity(SLOTS.len() * 6);
    let mut previous_upper = anchor;
    let work_ns = elapsed.min(Duration::from_secs(WORK_SECONDS)).as_nanos();
    for window in windows {
        if let Some([lower, upper]) = window {
            assert!(
                previous_upper <= lower && lower < upper,
                "ordered logging START windows"
            );
            previous_upper = upper;
            for stamp in [lower, upper] {
                let offset = stamp
                    .checked_sub(anchor)
                    .expect("start window after anchor");
                assert!(
                    u128::from(offset) * MILLIS_IN_NS <= work_ns,
                    "logging START window extent within monotonic work"
                );
                for shift in [12, 6, 0] {
                    digits.push(char::from(CLOCK_DIGITS[((offset >> shift) & 63) as usize]));
                }
            }
        } else {
            digits.push_str("......");
        }
    }
    Some(json!([anchor, digits]))
}

fn configured(
    run: &HealthRun,
    index: usize,
    id: &str,
    image: &Value,
    terminal: bool,
) -> LoggingInspection {
    let key = if terminal {
        id
    } else {
        run.names[index].as_str()
    };
    let (status, v) = run.inspect(key, false);
    let token = token(run, index);
    assert!(
        status == 200
            && owned(run, &v, index, Some(id))
            && v["Image"] == image["id"]
            && v["Config"]["Labels"] == json!({(OWNER):run.run})
            && v["Config"]["Cmd"] == json!(["sh", "-c", PROCESS, "dl-log", token])
            && v["Config"]["Tty"] == false
            && (v["Config"]["Entrypoint"].is_null() || v["Config"]["Entrypoint"] == json!([]))
            && (v["HostConfig"]["Init"].is_null() || v["HostConfig"]["Init"] == false)
            && v["Config"]["Healthcheck"].is_null()
            && v["HostConfig"]["LogConfig"] == expected(index)
            && v["Mounts"].as_array().is_some_and(Vec::is_empty)
            && v["HostConfig"]["Privileged"] == false
            && v["RestartCount"] == 0
            && v["State"]["Pid"] == 0
            && v["State"]["Running"] == false
            && v["State"]["Restarting"] == false
            && v["State"]["Paused"] == false
            && v["State"]["Dead"] == false
            && v["State"]["OOMKilled"] == false
            && v["State"]["ExitCode"] == 0
            && v["State"]["Error"] == "",
        "exact owned logging configuration and terminal/created outcome"
    );
    if terminal {
        assert!(
            v["State"]["Status"] == "exited",
            "actual exited logging state"
        );
    } else {
        assert!(
            v["State"]["Status"] == "created"
                && v["State"]["StartedAt"] == "0001-01-01T00:00:00Z"
                && v["State"]["FinishedAt"] == "0001-01-01T00:00:00Z",
            "never-started owned logging configuration"
        );
    }
    logging_inspection(&v)
}
fn create(run: &mut HealthRun, index: usize, image: &Value) -> LoggingInspection {
    absence(run, index);
    let request = if role(index) == "oracle" {
        None
    } else {
        Some(authored(run, index))
    };
    run.attempted[index] = true; // Liability is visible before either mutation.
    let id = if let Some(request) = request {
        let (status, v) = run.api(
            "POST",
            request["path"].as_str().unwrap(),
            Some(&request["body"]),
            false,
        );
        assert!(
            status == 201 && (v["Warnings"].is_null() || v["Warnings"] == json!([])),
            "known warning-free logging API create"
        );
        v["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("canonical logging API ID"))
            .to_owned()
    } else {
        let mut args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
        ];
        if SLOTS[index].0 != "json-file-omitted" {
            args.extend(["--log-driver".into(), driver(index).into()]);
        }
        if let Some(size) = max_size(index) {
            args.extend(["--log-opt".into(), format!("max-size={size}")]);
        }
        args.extend([
            run.base.clone(),
            "sh".into(),
            "-c".into(),
            PROCESS.into(),
            "dl-log".into(),
            token(run, index),
        ]);
        let bytes = small_docker(run, &args);
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("canonical logging CLI ID"))
            .to_owned()
    };
    assert!(
        identifier(&id)
            && id != required("NATIVE_OUTER_CONTAINER_ID")
            && run.ids.iter().flatten().all(|other| other != &id),
        "unique logging ID distinct from outer"
    );
    let before = configured(run, index, &id, image, false);
    run.ids[index] = Some(id);
    before
}
fn parse_read(bytes: &[u8], driver: &str, token: &str, id: &str) -> Value {
    assert!(
        bytes.len() <= 1024 && !bytes.contains(&0),
        "bounded NUL-free one-shot logging status frame"
    );
    let frame = std::str::from_utf8(bytes).unwrap_or_else(|_| panic!("closed logging UTF8 frame"));
    let stripped = frame
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("complete logging frame"));
    let (raw, status) = stripped
        .rsplit_once(DELIMITER)
        .unwrap_or_else(|| panic!("terminal logging status delimiter"));
    assert!(
        !raw.contains("DOCKERLENS_LOG_EXIT:") && matches!(status, "0" | "1"),
        "one noninjected actual CLI status"
    );
    let status = if status == "0" { 0 } else { 1 };
    assert!(
        if driver == "none" {
            status == 1 && raw == REFUSAL
        } else {
            status == 0 && raw == format!("{token}\n")
        },
        "actual exact driver-specific canary/refusal, not transport status"
    );
    json!({"target":id,"argv":["logs","--tail","1","--timestamps=false",id],"status":status,"raw":raw,"raw_sha256":hash(raw.as_bytes()),"frame":frame,"frame_sha256":hash(bytes)})
}
fn read(run: &HealthRun, index: usize) -> Value {
    let id = run.ids[index].as_ref().unwrap();
    let before = run.bytes.get();
    let bytes = run.outer(
        &[
            "sh".into(),
            "-c".into(),
            STATUS_FRAME.into(),
            "dl-log-status".into(),
            "env".into(),
            "LC_ALL=C".into(),
            format!("DOCKER_API_VERSION={}", run.api),
            "docker".into(),
            "-H".into(),
            "unix:///dockerlens-native/docker.sock".into(),
            "logs".into(),
            "--tail".into(),
            "1".into(),
            "--timestamps=false".into(),
            id.clone(),
        ],
        false,
    );
    assert!(
        run.bytes.get() - before <= SMALL,
        "small actual logging status capture"
    );
    parse_read(&bytes, driver(index), &token(run, index), id)
}
fn cleanup_with(
    attempted: &[bool],
    ids: &[Option<String>],
    inner: impl FnOnce() -> CleanupDisposition,
) -> CleanupDisposition {
    if attempted.len() != SLOTS.len()
        || ids.len() != SLOTS.len()
        || attempted
            .iter()
            .zip(ids)
            .any(|(a, id)| *a && !id.as_deref().is_some_and(identifier))
    {
        return CleanupDisposition::OuterTeardownRequired;
    }
    inner()
}
fn final_room(backend: SourceOuterBackend, calls: usize, bytes: usize) -> bool {
    backend.final_snapshot_room(calls, bytes, 2)
}

#[test]
fn logging_fast_exit_requires_positive_stamps_inside_the_same_start_exchange() {
    let ns = |ms| ms * MILLIS_IN_NS;
    let bounds = [100, 103];
    let window = Some((bounds, Duration::from_millis(3)));
    assert_eq!(terminal_clock(ns(102), ns(101), window), Some(bounds));
    assert_eq!(terminal_clock(ns(103), ns(100), window), Some(bounds));
    assert_eq!(terminal_clock(ns(101), ns(101), window), None);
    assert_eq!(terminal_clock(ns(101), ns(102), None), None);
    for (start, finish, measured) in [
        (ns(102), ns(101), None),
        (ns(102), ns(100) - 1, window),
        (ns(103) + 1, ns(101), window),
        (ns(102), 0, window),
        (0, ns(102), window),
        (ns(102), ns(101), Some(([103, 100], Duration::from_secs(1)))),
        (ns(102), ns(101), Some((bounds, Duration::from_millis(2)))),
    ] {
        assert!(std::panic::catch_unwind(|| terminal_clock(start, finish, measured)).is_err());
    }

    let mut windows = [None; SLOTS.len()];
    let budget = Duration::from_secs(WORK_SECONDS);
    assert_eq!(pack_start_windows(windows, budget), None);
    windows[0] = Some([100, 103]);
    windows[10] = Some([104, 105]);
    assert_eq!(
        pack_start_windows(windows, Duration::from_millis(5)),
        Some(json!([100, format!("AAAAAD{}AAEAAF", ".".repeat(54))]))
    );
    assert!(
        std::panic::catch_unwind(|| pack_start_windows(windows, Duration::from_millis(4))).is_err()
    );
    windows[10] = Some([102, 105]);
    assert!(std::panic::catch_unwind(|| pack_start_windows(windows, budget)).is_err());
    windows[10] = Some([104, 100 + WORK_SECONDS * 1000 + 1]);
    assert!(std::panic::catch_unwind(|| pack_start_windows(windows, budget)).is_err());
}

#[test]
fn logging_frames_require_real_inner_exit_exact_bytes_and_no_injected_records() {
    let token = "dockerlens-log-v1:RunA1234:json-file:oracle";
    let id = "a".repeat(64);
    parse_read(
        format!("{token}\n\nDOCKERLENS_LOG_EXIT:0\n").as_bytes(),
        "json-file",
        token,
        &id,
    );
    parse_read(
        format!("{REFUSAL}\nDOCKERLENS_LOG_EXIT:1\n").as_bytes(),
        "none",
        token,
        &id,
    );
    for text in [
        format!("{token}\nDOCKERLENS_LOG_EXIT:0\n"),
        format!("{token}\n\n\nDOCKERLENS_LOG_EXIT:0\n"),
        format!("{token}\n\nDOCKERLENS_LOG_EXIT:1\n"),
        format!("{token}\n\nDOCKERLENS_LOG_EXIT:0\nextra"),
        format!("{token}\n\nDOCKERLENS_LOG_EXIT:0\n\nDOCKERLENS_LOG_EXIT:0\n"),
    ] {
        assert!(
            std::panic::catch_unwind(|| parse_read(text.as_bytes(), "json-file", token, &id))
                .is_err()
        );
    }
    for (driver, raw, status) in [
        ("json-file", format!("{token}\n\0"), 0),
        ("none", format!("{REFUSAL}\0"), 1),
    ] {
        let frame = format!("{raw}\nDOCKERLENS_LOG_EXIT:{status}\n");
        assert!(
            std::panic::catch_unwind(|| parse_read(frame.as_bytes(), driver, token, &id)).is_err()
        );
    }
    assert!(
        std::panic::catch_unwind(|| parse_read(b"\nDOCKERLENS_LOG_EXIT:1\n", "none", token, &id))
            .is_err()
    );
}
#[test]
fn logging_unknown_create_never_starts_inner_cleanup() {
    let called = Cell::new(false);
    let state = cleanup_with(&[true; SLOTS.len()], &vec![None; SLOTS.len()], || {
        called.set(true);
        CleanupDisposition::VerifiedAbsent
    });
    assert!(state == CleanupDisposition::OuterTeardownRequired && !called.get());
}
#[test]
fn logging_absence_is_exact_bounded_and_rejects_duplicate_or_unknown_json() {
    parse_absence(
        b"{\"message\":\"No such container: dl-log-RunA1234-none-oracle\"}\n404",
        "dl-log-RunA1234-none-oracle",
    );
    for text in [b"{\"message\":\"No such container: wrong\"}\n404".as_slice(),b"{\"message\":\"No such container: target\",\"message\":\"No such container: target\"}\n404",b"{\"message\":\"No such container: target\",\"extra\":1}\n404",b"{\"message\":\"No such container: target\"}\n200"]{assert!(std::panic::catch_unwind(||parse_absence(text,"target")).is_err());}
}
#[test]
fn logging_pending_cleanup_and_final_reads_use_checked_original_capacity() {
    assert_eq!(CLEANUP_UNITS, 99);
    const {
        assert!(
            CLEANUP_UNITS <= CLEANUP_CALLS && CLEANUP_UNITS * CLEANUP_ENVELOPE <= CLEANUP_BYTES
        );
    }
    assert!(final_room(SourceOuterBackend::Podman, 298, 1_949_668));
    assert!(!final_room(SourceOuterBackend::Podman, 299, 1_949_668));
    assert!(!final_room(SourceOuterBackend::Podman, 298, 1_949_669));
    assert!(final_room(SourceOuterBackend::Docker, 297, 1_884_132));
    assert!(!final_room(SourceOuterBackend::Docker, 297, 1_884_133));
    assert!(!final_room(SourceOuterBackend::Docker, usize::MAX, 0));
    assert!(!final_room(SourceOuterBackend::Podman, 0, usize::MAX));
}

#[test]
#[ignore = "requires exact isolated native lane"]
fn live_logging_matches_engine() {
    crate::native_profile::require_current();
    let backend = source_outer_backend();
    let started = Instant::now();
    let target = ProofTarget::new_for("NATIVE_LOGGING_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_LOGGING_CANDIDATE_SHA",
        "NATIVE_LOGGING_DEADLINE_EPOCH",
    );
    run.names = SLOTS
        .iter()
        .map(|(case, role)| format!("dl-log-{}-{case}-{role}", run.run))
        .collect();
    run.ids = vec![None; SLOTS.len()];
    run.attempted = vec![false; SLOTS.len()];
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    let owner = BoundOuterCleanupOwner::bind(&run);
    let slot_limits = SLOTS.map(|(_, role)| {
        if role == "oracle" {
            2 * FULL + 5 * SMALL
        } else {
            4 * FULL + 3 * SMALL
        }
    });
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: logging_context");
        let uid = run.context();
        let image = image_snapshot(&run);
        assert!(
            (image["config"]["Volumes"].is_null() || image["config"]["Volumes"] == json!({}))
                && (image["config"]["Entrypoint"].is_null()
                    || image["config"]["Entrypoint"] == json!([]))
                && image["config"]["Healthcheck"].is_null(),
            "borrowed logging fixture has no volume/entrypoint/health behavior"
        );
        let facts = run.facts.as_mut().unwrap();
        let scope = facts.capabilities[0].scope.clone();
        facts.capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::LogConfig,
            Capability::LogOptionMaxSize,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: scope.clone(),
        })
        .collect();
        let default_driver = small_docker(
            &run,
            &[
                "info".into(),
                "--format".into(),
                "{{.LoggingDriver}}".into(),
            ],
        );
        assert!(
            default_driver == b"json-file\n",
            "independently observed daemon logging driver"
        );
        let context_calls = run.calls.get();
        let context_bytes = run.bytes.get();
        assert!(
            context_calls
                == (if run.lane.starts_with("debian11-") {
                    10
                } else {
                    9
                }) + backend.snapshot_extra_calls()
                && context_calls + PRE_FINAL_ORDINARY + 2 + backend.snapshot_extra_calls()
                    <= MAX_CALLS - CLEANUP_CALLS
                && final_room(backend, context_calls, context_bytes),
            "measured logging context and reserved final read envelopes"
        );
        let mut records = Vec::new();
        let mut slot_bytes = Vec::new();
        let legacy_start_clock = run.lane == "debian11-rootful"
            && run.mode == DaemonMode::Rootful
            && run.api == "1.41"
            && matches!(run.engine.as_str(), "20.10.5" | "20.10.5+dfsg1");
        let mut start_windows = [None; SLOTS.len()];
        eprintln!("DOCKERLENS_NATIVE_CHECK: logging_effects");
        for (index, limit) in slot_limits.into_iter().enumerate() {
            assert!(
                final_room(backend, run.calls.get(), run.bytes.get()),
                "logging work stays below final reserve"
            );
            let before_calls = run.calls.get();
            let before_bytes = run.bytes.get();
            let configured_before = create(&mut run, index, &image);
            let id = run.ids[index].as_ref().unwrap().clone();
            let start_before = legacy_start_clock.then(|| (Instant::now(), start_clock_ms(true)));
            if role(index) == "oracle" {
                assert!(
                    small_docker(&run, &["start".into(), id.clone()])
                        == format!("{id}\n").as_bytes(),
                    "actual oracle start ID"
                );
            } else {
                assert!(
                    run.api(
                        "POST",
                        &format!("/v{}/containers/{id}/start", run.api),
                        None,
                        false
                    )
                    .0 == 204,
                    "actual logging rendered start"
                );
            }
            let start_window = start_before.map(|(clock, lower)| {
                let upper = start_clock_ms(false);
                ([lower, upper], clock.elapsed())
            });
            assert!(
                small_docker(&run, &["wait".into(), id.clone()]) == b"0\n",
                "actual logging program wait0"
            );
            let read = read(&run, index);
            let after = configured(&run, index, &id, &image, true);
            let start = timestamp_ns(
                after.facts["started_at"]
                    .as_str()
                    .expect("logging started-at string"),
            )
            .expect("valid logging started-at timestamp");
            let finish = timestamp_ns(
                after.facts["finished_at"]
                    .as_str()
                    .expect("logging finished-at string"),
            )
            .expect("valid logging finished-at timestamp");
            start_windows[index] = terminal_clock(start, finish, start_window);
            let bytes = run.bytes.get() - before_bytes;
            assert!(
                run.calls.get() - before_calls == 7 && bytes <= limit,
                "exact logging slot call/output schedule"
            );
            slot_bytes.push(bytes);
            let wire = if role(index) == "oracle" {
                "independent_cli"
            } else {
                "literal_rendered"
            };
            if index < ORIGINAL_SLOTS {
                records.push(json!({"driver":driver(index),"role":role(index),"id":id,"name":run.names[index],"owner":run.run,"image_id":image["id"],"wire":wire,"requested":requested(index),"before":configured_before.facts,"after":after.facts,"wait_exit":0,"read":read,"cleanup":"absent"}));
            } else {
                records.push(json!({"case":SLOTS[index].0,"role":role(index),"id":id,"name":run.names[index],"wire":wire,
                    "requested":requested(index),"created":configured_before.facts["log_config"],
                    "exited":after.facts["log_config"],"started_at":after.facts["started_at"],"finished_at":after.facts["finished_at"],
                    "frame":read["frame"],"bound_sha256":bound_digest(&configured_before,&after,&read),"wait_exit":0,"cleanup":"absent"}));
            }
        }
        let before = run.bytes.get();
        let (status, health) = run.api("GET", "/version", None, false);
        assert!(
            status == 200 && health["Version"] == run.engine,
            "post-control logging daemon version"
        );
        let daemon_health_bytes = run.bytes.get() - before;
        assert!(
            final_room(backend, run.calls.get(), run.bytes.get()),
            "work leaves both final ordinary read envelopes"
        );
        run.finish_borrowed_work();
        (
            uid,
            image,
            records,
            context_calls,
            context_bytes,
            slot_bytes,
            daemon_health_bytes,
            pack_start_windows(start_windows, started.elapsed()),
        )
    }));
    let work_elapsed = started.elapsed();
    let before_calls = run.calls.get();
    let before_bytes = run.bytes.get();
    let cleanup_started = Instant::now();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(cleanup_started));
    eprintln!("DOCKERLENS_NATIVE_CHECK: logging_cleanup");
    let attempted = run.attempted.clone();
    let ids = run.ids.clone();
    let disposition = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        cleanup_with(&attempted, &ids, || cleanup(&mut run))
    }))
    .unwrap_or(CleanupDisposition::OuterTeardownRequired);
    let cleanup_elapsed = cleanup_started.elapsed();
    terminal_cleanup(&mut run, &owner, disposition);
    let (
        uid,
        image,
        records,
        context_calls,
        context_bytes,
        slot_bytes,
        daemon_health_bytes,
        start_windows,
    ) = require_verified_result(result, disposition);
    let (cleanup_calls, cleanup_bytes) =
        run.begin_borrowed_final(Instant::now(), before_calls, before_bytes);
    let final_calls = run.calls.get();
    let final_bytes = run.bytes.get();
    assert!(
        !run.image_attempted && run.derived_id.is_none() && image_snapshot(&run) == image,
        "borrowed logging image unchanged and never owned"
    );
    let outer = outer_context(&run);
    assert!(
        outer == owner.snapshot,
        "unchanged authenticated logging outer"
    );
    let final_readback_calls = run.calls.get() - final_calls;
    let final_readback_bytes = run.bytes.get() - final_bytes;
    let ordinary_calls = run.calls.get() - cleanup_calls;
    let ordinary_bytes = run.bytes.get() - cleanup_bytes;
    let ordinary_elapsed = started.elapsed().saturating_sub(cleanup_elapsed);
    assert!(
        ordinary_calls == context_calls + PRE_FINAL_ORDINARY + 2 + backend.snapshot_extra_calls()
            && ordinary_bytes <= MAX_BYTES - CLEANUP_BYTES
            && cleanup_calls == CLEANUP_UNITS
            && cleanup_bytes <= CLEANUP_UNITS * CLEANUP_ENVELOPE
            && final_readback_calls == 2 + backend.snapshot_extra_calls(),
        "exact final logging accounting"
    );
    assert!(
        work_elapsed <= Duration::from_secs(WORK_SECONDS)
            && ordinary_elapsed <= Duration::from_secs(WORK_SECONDS)
            && cleanup_elapsed <= Duration::from_secs(46)
            && started.elapsed() <= Duration::from_secs(180),
        "original logging deadline and46second reserve"
    );
    let mut proof = json!({"schema_version":2,"contract":CONTRACT,"capability_admission":[],"catalogue_admission":false,"scope":"json_file_omitted_empty_k_m_g_and_local_none_canary","default_driver":"json-file","outer_backend":if matches!(backend,SourceOuterBackend::Docker){"docker"}else{"podman"},
        "context":{"candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,"rendering_api":run.api,"acquisition_api":if run.lane.starts_with("debian11-"){"1.41"}else{"1.49"},"mode":if run.mode==DaemonMode::Rootless{"rootless"}else{"rootful"},"docker_package":if run.lane.starts_with("debian11-"){"20.10.5+dfsg1-1+deb11u2"}else{""},"fixture_image":run.base,"daemon_uid":uid,"outer":outer},"borrowed_image":{"id":image["id"],"identity":"unchanged","removal":"not_owned"},"containers":records,"daemon_health":"version_matches_after_controls",
        "accounting":{"context_calls":context_calls,"context_bytes":context_bytes,"slot_calls":vec![7; SLOTS.len()],"slot_bytes":slot_bytes,"daemon_health_calls":1,"daemon_health_bytes":daemon_health_bytes,"before_cleanup_calls":before_calls,"before_cleanup_bytes":before_bytes,"ordinary_calls":ordinary_calls,"ordinary_bytes":ordinary_bytes,"cleanup_calls":cleanup_calls,"cleanup_bytes":cleanup_bytes,"final_readback_calls":final_readback_calls,"final_readback_bytes":final_readback_bytes,
        "reservation":{"slot_byte_limits":slot_limits,"cleanup_calls":CLEANUP_UNITS,"cleanup_bytes":CLEANUP_UNITS*CLEANUP_ENVELOPE,"final_calls":2+backend.snapshot_extra_calls(),"final_bytes":2*FULL+backend.snapshot_extra_bytes(),"byte_scope":"captured_stdout_stderr_not_wire"},"deadline_seconds":180,"cleanup_reserve_seconds":46,"ordinary_elapsed_ns":ordinary_elapsed.as_nanos(),"cleanup_elapsed_ns":cleanup_elapsed.as_nanos(),"elapsed_ns":started.elapsed().as_nanos(),"initial_context_acquisition":{"max_requests":16,"max_total_bytes":2097152,"max_elapsed_seconds":15,"accounting":"separate_existing_bound"}},"cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    if let Some(start_windows) = start_windows {
        proof["start_ms"] = start_windows;
    }
    eprintln!("DOCKERLENS_NATIVE_CHECK: logging_proof");
    target.publish_before(&proof, run.borrowed_final_cutoff());
}

fn unit_facts(api: u16, mode: DaemonMode, available: &[Capability]) -> DaemonFacts {
    use crate::version::{CapabilityScope, EngineRelease, ObservationId};
    let observation_id = ObservationId::fresh().unwrap();
    let release = EngineRelease::new(if api == 41 { "20.10.5" } else { "29.8.1" }.into()).unwrap();
    let api_version = ApiVersion::new(NonZeroU16::new(1).unwrap(), api);
    let scope = CapabilityScope {
        observation_id,
        release: release.clone(),
        api_version,
        mode,
    };
    DaemonFacts {
        observation_id,
        release: Some(release),
        api_version: Some(api_version),
        minimum_api_version: None,
        mode,
        capabilities: available
            .iter()
            .copied()
            .map(|capability| CapabilityFact {
                capability,
                state: CapabilityState::Available,
                provenance: FactProvenance::NativeConformance,
                scope: Some(scope.clone()),
            })
            .collect(),
    }
}
#[test]
fn logging_omitted_empty_and_explicit_requests_have_independent_literals() {
    for api in [41, 56] {
        for mode in [DaemonMode::Rootful, DaemonMode::Rootless] {
            let facts = unit_facts(
                api,
                mode,
                &[
                    Capability::StandaloneContainer,
                    Capability::LogConfig,
                    Capability::LogOptionMaxSize,
                ],
            );
            for (driver_name, size) in [
                (None, None),
                (Some("json-file"), None),
                (Some("json-file"), Some("64k")),
                (Some("json-file"), Some("1m")),
                (Some("json-file"), Some("1g")),
                (Some("json-file"), Some("00064k")),
                (Some("json-file"), Some("9223372036854656k")),
                (Some("json-file"), Some("9223372036848m")),
                (Some("json-file"), Some("9223372036g")),
                (Some("local"), None),
                (Some("none"), None),
            ] {
                let options = size
                    .map(|value| {
                        ContainerLabel::new(b"max-size".to_vec(), value.as_bytes().to_vec())
                            .unwrap()
                    })
                    .into_iter()
                    .collect();
                let container = target(
                    "app",
                    "image:1",
                    None,
                    None,
                    driver_name.map(|d| typed(d, options)),
                );
                let intent =
                    TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
                        .unwrap();
                let graph = DockerPlanner
                    .plan(&intent, &ValidatedCapabilities::new(&facts).unwrap())
                    .unwrap();
                let actual: Value =
                    serde_json::from_slice(DockerApiRenderer.render(&graph).unwrap().bytes())
                        .unwrap();
                let mut body = json!({"Image":"image:1","HostConfig":{}});
                if let Some(d) = driver_name {
                    body["HostConfig"] = json!({"LogConfig":{"Type":d,"Config":size.map_or_else(||json!({}), |value|json!({"max-size":value}))}});
                }
                assert!(
                    actual
                        == json!({"method":"POST","path":format!("/v1.{api}/containers/create?name=app"),"body":body}),
                    "literal omission/empty/explicit logging request per exact API/mode"
                );
            }
        }
    }
}
#[test]
fn logging_driver_and_max_size_capabilities_remain_independent() {
    use crate::target::{PlanningError, TargetField};
    for api in [41, 56] {
        for mode in [DaemonMode::Rootful, DaemonMode::Rootless] {
            for (available, field, capability) in [
                (
                    vec![
                        Capability::StandaloneContainer,
                        Capability::LogOptionMaxSize,
                    ],
                    TargetField::LogConfig,
                    Capability::LogConfig,
                ),
                (
                    vec![Capability::StandaloneContainer, Capability::LogConfig],
                    TargetField::LogOptionMaxSize,
                    Capability::LogOptionMaxSize,
                ),
            ] {
                let container = target(
                    "app",
                    "image:1",
                    None,
                    None,
                    Some(typed(
                        "json-file",
                        vec![ContainerLabel::new(b"max-size".to_vec(), b"1m".to_vec()).unwrap()],
                    )),
                );
                let intent =
                    TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
                        .unwrap();
                let facts = unit_facts(api, mode, &available);
                assert!(
                    matches!(DockerPlanner.plan(&intent,&ValidatedCapabilities::new(&facts).unwrap()),Err(PlanningError::MissingCapability{field:found,capability:missing,..}) if found==field && missing==capability),
                    "logging permission facts do not imply one another"
                );
            }
        }
    }
}
#[test]
fn logging_options_refuse_unknown_driver_keys_and_malformed_sizes() {
    use crate::target::IntentError;
    for (d, key, value) in [
        ("json-file", "max-file", "3"),
        ("json-file", "compress", "false"),
        ("local", "max-size", "1m"),
        ("none", "max-size", "1m"),
        ("json-file", "max-size", "0m"),
        ("json-file", "max-size", "1"),
        ("json-file", "max-size", "1M"),
        ("json-file", "max-size", "k"),
        ("json-file", "max-size", "+1m"),
        ("json-file", "max-size", "-1m"),
        ("json-file", "max-size", "1.5m"),
        ("json-file", "max-size", "1e3k"),
        ("json-file", "max-size", "1 m"),
        ("json-file", "max-size", " 1m"),
        ("json-file", "max-size", "1m "),
        ("json-file", "max-size", "1MiB"),
        ("json-file", "max-size", "1_000k"),
        ("json-file", "max-size", "١k"),
        ("json-file", "max-size", "18446744073709551616m"),
    ] {
        let container = target(
            "app",
            "image:1",
            None,
            None,
            Some(typed(
                d,
                vec![
                    ContainerLabel::new(key.as_bytes().to_vec(), value.as_bytes().to_vec())
                        .unwrap(),
                ],
            )),
        );
        let error = TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
            .expect_err("finite logging options reject unsupported grammar");
        assert_eq!(error, IntentError::InvalidContainerSetting);
        assert_eq!(format!("{error:?}"), "InvalidContainerSetting");
    }
    let container = target(
        "app",
        "image:1",
        None,
        None,
        Some(typed(
            "json-file",
            ["1m", "2m"]
                .map(|v| ContainerLabel::new(b"max-size".to_vec(), v.as_bytes().to_vec()).unwrap())
                .into(),
        )),
    );
    assert!(
        matches!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]),
            Err(IntentError::DuplicateContainerSetting)
        ),
        "duplicate logging option never overwrites first value"
    );
}

#[test]
fn logging_max_size_rejects_signed_overflow_and_precision_loss() {
    use crate::target::IntentError;
    for value in [
        // The first decimal amount whose scaled byte count exceeds i64::MAX.
        "9223372036854776k",
        "9223372036855m",
        "9223372037g",
        // In-range amounts whose byte count the Engine rounds.
        "72057594037929k",
        "576460752305m",
        "4611686019g",
        "9223372036854657k",
        "9223372036849m",
    ] {
        let options =
            vec![ContainerLabel::new(b"max-size".to_vec(), value.as_bytes().to_vec()).unwrap()];
        let container = target(
            "app",
            "image:1",
            None,
            None,
            Some(typed("json-file", options)),
        );
        let error = TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
            .expect_err("invalid scaled logging limit must fail before planning");
        assert_eq!(error, IntentError::InvalidContainerSetting);
        assert_eq!(format!("{error:?}"), "InvalidContainerSetting");
    }
}
