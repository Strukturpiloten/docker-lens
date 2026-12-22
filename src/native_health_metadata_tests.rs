//! Independent health-metadata-v2 native proof; no catalogue admission.
//! All mutation is confined to exact run-owned fixtures in the ignored test.

use crate::acquisition::{Endpoint, Limits, NativeId, Selector, acquire};
use crate::decoder::decode_capture;
use crate::evidence::CaptureRoute;
use crate::native_daemon_uid::{UidOracle, UidSlot};
use crate::observation::ResourceRef;
use crate::target::{
    Argument, ContainerIntent, ContainerLabel, ContainerSettings, DockerApiRenderer, DockerPlanner,
    HealthTest, Healthcheck, ImageCommand, ImageReference, Planner, Renderer, TargetIdentity,
    TargetIntent, TargetResource,
};
use crate::version::{
    ApiVersion, Capability, CapabilityFact, CapabilityScope, CapabilityState, DaemonFacts,
    DaemonMode, FactProvenance, ValidatedCapabilities,
};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const OWNER: &str = "io.dockerlens.native-run";
const HEALTH: &str = "touch /tmp/dl-health-attempt; test -f /tmp/dl-health-ready";
const PROCESS: &str = "while :; do sleep 1; done";
const SECOND: u64 = 1_000_000_000;
const MAX_CALLS: usize = 400;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const CLEANUP_CALLS: usize = 100;
const CLEANUP_BYTES: usize = 2 * 1024 * 1024;
const CASES: [&str; 4] = [
    "grace_positive",
    "period_zero",
    "inherited_failure",
    "disabled",
];
const SHAPES: [&str; 5] = [
    "ContainerCreateLabels",
    "ShellHealthcheck",
    "HealthStartPeriodPositive",
    "HealthStartPeriodZero",
    "DisabledHealthcheck",
];
const LABELS: [(&str, &str); 3] = [
    ("io.dockerlens.health.simple", "present"),
    ("io.dockerlens.health.empty", ""),
    ("io.dockerlens.health.special", "Grüße \"quoted\" \\ path"),
];

// Native values never enter assertion Debug or panic messages.
macro_rules! assert_eq {
    ($left:expr, $right:expr $(,)?) => {
        assert!(&$left == &$right, "closed health metadata equality failed");
    };
}

// Declare after the closed assertion macro so child assertions cannot format
// captured native values. Historical health proof behavior is unchanged.
#[path = "native_stop_signal_tests.rs"]
mod stop_signal;

#[path = "native_lifecycle_tests.rs"]
mod lifecycle;

#[path = "native_command_clear_tests.rs"]
mod command_clear;

#[path = "native_supplementary_diagnostic.rs"]
mod supplementary_diagnostic;

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("closed health metadata environment"))
}

fn api_dimensions_match(
    advertised: Option<ApiVersion>,
    observed_requests: &[ApiVersion],
    expected_advertised: ApiVersion,
    expected_acquisition: ApiVersion,
) -> bool {
    advertised == Some(expected_advertised)
        && !observed_requests.is_empty()
        && observed_requests
            .iter()
            .all(|version| *version == expected_acquisition)
}

fn identifier(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn image_identifier(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(identifier)
}

fn timestamp_ns(text: &str) -> Option<u128> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    if date.len() != 10 || date.as_bytes()[4] != b'-' || date.as_bytes()[7] != b'-' {
        return None;
    }
    let number = |text: &str| -> Option<u32> {
        (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse().ok())
            .flatten()
    };
    let year = number(date.get(..4)?)?;
    let month = number(date.get(5..7)?)?;
    let day = number(date.get(8..10)?)?;
    let leap = |year: u32| {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    };
    let months = [
        31,
        28 + u32::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > months[usize::try_from(month - 1).ok()?]
    {
        return None;
    }
    let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
    if clock.len() != 8
        || clock.as_bytes()[2] != b':'
        || clock.as_bytes()[5] != b':'
        || fraction.len() > 9
        || time.contains('.') && fraction.is_empty()
    {
        return None;
    }
    let hour = number(clock.get(..2)?)?;
    let minute = number(clock.get(3..5)?)?;
    let second = number(clock.get(6..8)?)?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let fraction_ns = if fraction.is_empty() {
        0
    } else {
        number(fraction)? * 10_u32.pow(9 - u32::try_from(fraction.len()).ok()?)
    };
    let mut days = 0_u128;
    for previous in 1970..year {
        days += 365 + u128::from(leap(previous));
    }
    days += months
        .iter()
        .take(usize::try_from(month - 1).ok()?)
        .map(|days| u128::from(*days))
        .sum::<u128>();
    days += u128::from(day - 1);
    Some(
        ((days * 24 + u128::from(hour)) * 3600 + u128::from(minute) * 60 + u128::from(second))
            * u128::from(SECOND)
            + u128::from(fraction_ns),
    )
}

fn health_configuration(config: &Value, period: u64) -> bool {
    config["Test"] == json!(["CMD-SHELL", HEALTH])
        && config["Interval"] == SECOND
        && config["Timeout"] == SECOND
        && config["Retries"] == 2
        && match config.get("StartPeriod") {
            Some(value) => value.as_u64() == Some(period),
            None => period == 0, // Native omitempty zero; emitted wire zero is checked separately.
        }
}

fn image_start_period(image: &Value) -> Option<u64> {
    match image["Config"].get("Healthcheck") {
        None | Some(Value::Null) => Some(0),
        Some(Value::Object(health)) => match health.get("StartPeriod") {
            None => Some(0),
            Some(period) => period.as_u64(),
        },
        _ => None,
    }
}

fn completed_attempts(
    inspected: &Value,
    started: &str,
    exit_code: i64,
    lower: u128,
    upper: Option<u128>,
) -> Vec<Value> {
    assert_eq!(inspected["State"]["StartedAt"], started);
    let started_ns = timestamp_ns(started).unwrap_or_else(|| panic!("actual started timestamp"));
    let logs = match inspected["State"]["Health"].get("Log") {
        None | Some(Value::Null) => return Vec::new(),
        Some(Value::Array(logs)) => logs,
        _ => panic!("closed health log shape"),
    };
    assert!(logs.len() <= 5, "bounded native health log");
    let mut attempts = Vec::new();
    let mut seen = BTreeSet::new();
    let mut previous_end = started_ns;
    for log in logs {
        let start = log["Start"]
            .as_str()
            .unwrap_or_else(|| panic!("health log start"));
        let end = log["End"]
            .as_str()
            .unwrap_or_else(|| panic!("health log end"));
        let start_ns = timestamp_ns(start).unwrap_or_else(|| panic!("health attempt timestamp"));
        let end_ns = timestamp_ns(end).unwrap_or_else(|| panic!("health completion timestamp"));
        let code = log["ExitCode"]
            .as_i64()
            .unwrap_or_else(|| panic!("completed health exit"));
        assert!(
            matches!(code, 0 | 1)
                && start_ns >= previous_end
                && start_ns < end_ns
                && end_ns <= started_ns + 180 * u128::from(SECOND)
                && seen.insert((start_ns, end_ns)),
            "completed distinct health attempts bound to this start"
        );
        previous_end = end_ns;
        if code == exit_code && start_ns >= lower && upper.is_none_or(|upper| end_ns < upper) {
            attempts.push(json!({"start":start, "end":end, "exit_code":code}));
        }
    }
    attempts
}

fn stream(mut source: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut bytes = Vec::new();
    let mut overflow = false;
    let mut buffer = [0; 4096];
    loop {
        let count = source
            .read(&mut buffer)
            .unwrap_or_else(|_| panic!("private native stream"));
        if count == 0 {
            break;
        }
        let kept = count.min(cap - bytes.len());
        bytes.extend_from_slice(&buffer[..kept]);
        overflow |= kept != count;
    }
    (bytes, overflow)
}

fn capture_room(calls: usize, bytes: usize, cleanup: bool) -> bool {
    let calls_limit = if cleanup {
        MAX_CALLS
    } else {
        MAX_CALLS - CLEANUP_CALLS
    };
    let bytes_limit = if cleanup {
        MAX_BYTES
    } else {
        MAX_BYTES - CLEANUP_BYTES
    };
    let envelope = if cleanup { 8192 + 2048 } else { 65550 + 8192 };
    calls < calls_limit
        && bytes
            .checked_add(envelope)
            .is_some_and(|total| total <= bytes_limit)
}

/// Only the five-case CommandClear owner uses these phase reservations.
#[derive(Clone, Copy)]
enum CommandClearPhase {
    Work,
    WorkAfterRetirement { reserved: (usize, usize) },
    WorkRetirement { ordinary: (usize, usize) },
    Cleanup,
    Final,
}

impl CommandClearPhase {
    // Eleven slots each need five removal/readback and four absence calls.
    // The derived image needs three removal calls and four absence reads.
    const CLEANUP_CALLS: usize = 11 * 9 + 7;
    // Borrowed image GET, outer inspect and its hosted Docker accounting charge.
    const FINAL_CALLS: usize = 3;
    const FINAL_BYTES: usize = 2 * (65550 + 8192) + 65536;
    const CLEANUP_SECONDS: u64 = 60;
    const FINAL_SECONDS: u64 = 22;
    const REMOVE_CONTAINER_CALLS: usize = 5;
    const EARLY_CONTAINER_SLOTS: usize = 9;
    const EARLY_CALLS: usize = Self::EARLY_CONTAINER_SLOTS * Self::REMOVE_CONTAINER_CALLS;
    const CLEANUP_ENVELOPE: usize = 8192 + 2048;

    fn reserve_seconds(self, cleanup: bool) -> u64 {
        // Leave the original one-second kill grace in each phase.
        match (self, cleanup) {
            (Self::Work | Self::WorkAfterRetirement { .. }, false)
            | (Self::WorkRetirement { .. }, true) => {
                Self::CLEANUP_SECONDS + Self::FINAL_SECONDS + 1
            }
            (Self::Cleanup, true) => Self::FINAL_SECONDS + 1,
            (Self::Final, false) => 1,
            _ => panic!("closed command-clear budget phase"),
        }
    }

    fn capture_room(self, calls: usize, bytes: usize, cleanup: bool) -> bool {
        let (reserved_calls, reserved_bytes, envelope) = match (self, cleanup) {
            (Self::Work, false) => (
                Self::CLEANUP_CALLS + Self::FINAL_CALLS,
                CLEANUP_BYTES + Self::FINAL_BYTES,
                65550 + 8192,
            ),
            (Self::WorkAfterRetirement { reserved }, false) => {
                return calls
                    .checked_sub(reserved.0)
                    .zip(bytes.checked_sub(reserved.1))
                    .is_some_and(|(calls, bytes)| Self::Work.capture_room(calls, bytes, false));
            }
            (Self::WorkRetirement { ordinary }, true) => {
                return calls
                    .checked_sub(ordinary.0)
                    .zip(bytes.checked_sub(ordinary.1))
                    .is_some_and(|(spent_calls, spent_bytes)| {
                        spent_calls < Self::EARLY_CALLS
                            && spent_bytes.checked_add(Self::CLEANUP_ENVELOPE).is_some_and(
                                |total| total <= Self::EARLY_CALLS * Self::CLEANUP_ENVELOPE,
                            )
                            && Self::Cleanup.capture_room(calls, bytes, true)
                    });
            }
            (Self::Cleanup, true) => (Self::FINAL_CALLS, Self::FINAL_BYTES, Self::CLEANUP_ENVELOPE),
            (Self::Final, false) => (0, 0, 65550 + 8192),
            _ => return false,
        };
        calls < MAX_CALLS - reserved_calls
            && bytes
                .checked_add(envelope)
                .is_some_and(|total| total <= MAX_BYTES - reserved_bytes)
    }
}

// Borrowed-fixture owners share one cutoff. Early retirement uses the Work
// time and cleanup-sized captures. Call 18 can debit the existing cleanup
// reserve while keeping one full terminal slot available.
#[derive(Clone, Copy)]
enum BorrowedOwnerPhase {
    Work,
    WorkRetirement,
    WorkAfterReservedRetirement {
        reserved: (usize, usize),
    },
    WorkReservedRetirement {
        ordinary: (usize, usize),
        terminal_calls: usize,
    },
    Cleanup(Instant),
    Final {
        started: Instant,
        cleanup_calls: usize,
        cleanup_bytes: usize,
    },
}

impl BorrowedOwnerPhase {
    const CLEANUP: Duration = Duration::from_secs(46);
    const FINAL: Duration = Duration::from_secs(22);

    fn cutoff(self, deadline: Instant, cleanup: bool) -> Instant {
        match (self, cleanup) {
            (Self::Work | Self::WorkAfterReservedRetirement { .. }, false)
            | (Self::WorkRetirement | Self::WorkReservedRetirement { .. }, true) => {
                deadline - Self::CLEANUP - Self::FINAL
            }
            (Self::Cleanup(start), true) => (deadline - Self::FINAL).min(start + Self::CLEANUP),
            (Self::Final { started, .. }, false) => deadline.min(started + Self::FINAL),
            _ => panic!("closed borrowed owner budget phase"),
        }
    }

    fn capture_room(self, calls: usize, bytes: usize, cleanup: bool) -> bool {
        match (self, cleanup) {
            (Self::Work, false) | (Self::Cleanup(_), true) => capture_room(calls, bytes, cleanup),
            (Self::WorkRetirement, true) => {
                calls < MAX_CALLS - CLEANUP_CALLS
                    && bytes
                        .checked_add(8192 + 2048)
                        .is_some_and(|total| total <= MAX_BYTES - CLEANUP_BYTES)
            }
            (Self::WorkAfterReservedRetirement { reserved }, false) => {
                let (Some(ordinary_calls), Some(ordinary_bytes)) =
                    (calls.checked_sub(reserved.0), bytes.checked_sub(reserved.1))
                else {
                    return false;
                };
                capture_room(ordinary_calls, ordinary_bytes, false)
                    && calls < MAX_CALLS
                    && bytes
                        .checked_add(65_550 + 8192)
                        .is_some_and(|total| total <= MAX_BYTES)
            }
            (
                Self::WorkReservedRetirement {
                    ordinary,
                    terminal_calls,
                },
                true,
            ) => {
                let envelope = 8192 + 2048;
                let (Some(reserved_calls), Some(reserved_bytes)) =
                    (calls.checked_sub(ordinary.0), bytes.checked_sub(ordinary.1))
                else {
                    return false;
                };
                terminal_calls <= CLEANUP_CALLS
                    && reserved_calls < CLEANUP_CALLS - terminal_calls
                    && reserved_bytes
                        .checked_add(envelope)
                        .is_some_and(|total| total <= CLEANUP_BYTES - terminal_calls * envelope)
                    && capture_room(calls, bytes, true)
            }
            (
                Self::Final {
                    cleanup_calls,
                    cleanup_bytes,
                    ..
                },
                false,
            ) => {
                let (Some(ordinary_calls), Some(ordinary_bytes)) = (
                    calls.checked_sub(cleanup_calls),
                    bytes.checked_sub(cleanup_bytes),
                ) else {
                    return false;
                };
                // Cleanup is separately bounded. Both ledgers must fit this
                // ordinary read's full stdout/stderr envelope.
                capture_room(ordinary_calls, ordinary_bytes, false)
                    && calls < MAX_CALLS
                    && bytes
                        .checked_add(65_550 + 8192)
                        .is_some_and(|total| total <= MAX_BYTES)
            }
            _ => false,
        }
    }
}

fn native_timer_seconds(remaining: Duration, reserve_seconds: u64) -> Option<u64> {
    remaining
        .checked_sub(Duration::from_secs(reserve_seconds))
        .map(|left| left.as_secs().min(8))
        .filter(|seconds| *seconds > 0)
}

// A read-only absence control is not an owned mutation slot. Binding is closed
// to this one invocation, exact legacy profile, and the original run token; no
// caller-supplied path/name or arbitrary authorization callback is accepted.
enum HealthAbsenceLookup {
    Disabled,
    LifecycleDefaultLegacy {
        original_run: String,
        original_lane: String,
    },
}

impl HealthAbsenceLookup {
    fn for_invocation(
        candidate_key: &str,
        deadline_key: &str,
        run: &str,
        lane: &str,
        api: &str,
    ) -> Self {
        if candidate_key == "NATIVE_LIFECYCLE_DEFAULT_EFFECT_CANDIDATE_SHA"
            && deadline_key == "NATIVE_LIFECYCLE_DEFAULT_EFFECT_DEADLINE_EPOCH"
            && matches!(lane, "debian11-rootful" | "debian11-rootless")
            && api == "1.41"
            && run.len() == 8
            && run.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            Self::LifecycleDefaultLegacy {
                original_run: run.to_owned(),
                original_lane: lane.to_owned(),
            }
        } else {
            Self::Disabled
        }
    }

    fn name(&self, run: &str, lane: &str, api: &str) -> Option<String> {
        match self {
            Self::LifecycleDefaultLegacy {
                original_run,
                original_lane,
            } if run == original_run && lane == original_lane && api == "1.41" => {
                Some(format!("dl-def-{original_run}-zero-cli-refusal"))
            }
            _ => None,
        }
    }
}

// Disabled for every owner except nofile. Only already-waited failed statuses
// are retained; a new capture cannot inherit the preceding command's status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NofileObserverSite {
    RootUid,
    RootGid,
    ReportWait,
    ReportFile,
    ReportLink,
    WorkerError,
    WorkerPid,
    WorkerExe,
    WorkerArgv,
    Transcript,
    ParentLimits,
    WorkerLimits,
}
impl NofileObserverSite {
    const ALL: [Self; 12] = [
        Self::RootUid,
        Self::RootGid,
        Self::ReportWait,
        Self::ReportFile,
        Self::ReportLink,
        Self::WorkerError,
        Self::WorkerPid,
        Self::WorkerExe,
        Self::WorkerArgv,
        Self::Transcript,
        Self::ParentLimits,
        Self::WorkerLimits,
    ];
    fn name(self) -> &'static str {
        match self {
            Self::RootUid => "rootuid",
            Self::RootGid => "rootgid",
            Self::ReportWait => "reportwait",
            Self::ReportFile => "reportfile",
            Self::ReportLink => "reportlink",
            Self::WorkerError => "workererror",
            Self::WorkerPid => "workerpid",
            Self::WorkerExe => "workerexe",
            Self::WorkerArgv => "workerargv",
            Self::Transcript => "transcript",
            Self::ParentLimits => "parentlimits",
            Self::WorkerLimits => "workerlimits",
        }
    }
    fn from_capture(bytes: &[u8]) -> Option<Self> {
        const PREFIX: &[u8] = b"DOCKERLENS_NATIVE_NOFILE_OBSERVER";
        if bytes.len() > 8192 || bytes.contains(&0) || !bytes.ends_with(b"\n") {
            return None;
        }
        let mut records = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| line.starts_with(PREFIX));
        let line = records.next()?;
        if records.next().is_some() {
            return None;
        }
        let name = line.strip_prefix(b"DOCKERLENS_NATIVE_NOFILE_OBSERVER: site=")?;
        Self::ALL
            .into_iter()
            .find(|site| site.name().as_bytes() == name)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NofileObserverUnavailable {
    Empty,
    Oversize,
    Nul,
    NonUtf8,
    Unterminated,
    MarkerAbsent,
    DuplicateMarker,
    MalformedMarker,
}
impl NofileObserverUnavailable {
    fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Oversize => "oversize",
            Self::Nul => "nul",
            Self::NonUtf8 => "non_utf8",
            Self::Unterminated => "unterminated",
            Self::MarkerAbsent => "marker_absent",
            Self::DuplicateMarker => "duplicate_marker",
            Self::MalformedMarker => "malformed_marker",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NofileObserverCapture {
    Matched(NofileObserverSite),
    Unavailable(NofileObserverUnavailable),
}
impl NofileObserverCapture {
    fn from_capture(bytes: &[u8]) -> Self {
        // Legacy byte acceptance wins, including non-UTF8 nonmarker noise.
        if let Some(site) = NofileObserverSite::from_capture(bytes) {
            return Self::Matched(site);
        }
        let reason = if bytes.len() > 8192 {
            NofileObserverUnavailable::Oversize
        } else if bytes.contains(&0) {
            NofileObserverUnavailable::Nul
        } else if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            NofileObserverUnavailable::Unterminated
        } else if bytes.is_empty() {
            NofileObserverUnavailable::Empty
        } else {
            let mut markers = bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| line.starts_with(b"DOCKERLENS_NATIVE_NOFILE_OBSERVER"));
            let first = markers.next();
            if markers.next().is_some() {
                NofileObserverUnavailable::DuplicateMarker
            } else if first.is_some() {
                NofileObserverUnavailable::MalformedMarker
            } else if std::str::from_utf8(bytes).is_err() {
                NofileObserverUnavailable::NonUtf8
            } else {
                NofileObserverUnavailable::MarkerAbsent
            }
        };
        Self::Unavailable(reason)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NofileLookupFailure {
    BeforeCapture,
    CaptureIncomplete,
    StdoutLimit,
    StderrLimit,
    BothLimits,
    Process,
    HttpFrame,
    HttpStatus,
    Json,
}

impl NofileLookupFailure {
    fn name(self) -> &'static str {
        match self {
            Self::BeforeCapture => "before_capture",
            Self::CaptureIncomplete => "capture_incomplete",
            Self::StdoutLimit => "stdout_limit",
            Self::StderrLimit => "stderr_limit",
            Self::BothLimits => "both_limits",
            Self::Process => "process",
            Self::HttpFrame => "http_frame",
            Self::HttpStatus => "http_status",
            Self::Json => "json",
        }
    }
}

#[derive(Default)]
struct NofileCommandObservation {
    current_failure: Cell<Option<std::process::ExitStatus>>,
    observer_capture: Cell<Option<NofileObserverCapture>>,
    first_failure: Cell<Option<std::process::ExitStatus>>,
    active_lookup: Cell<Option<NofileLookupFailure>>,
    first_lookup_failure: Cell<Option<NofileLookupFailure>>,
}

impl NofileCommandObservation {
    fn reset(&self) {
        self.observer_capture.set(None);
        self.current_failure.set(None);
        self.first_failure.set(None);
        self.active_lookup.set(None);
        self.first_lookup_failure.set(None);
    }
    fn begin_capture(&self) {
        self.observer_capture.set(None);
        self.current_failure.set(None);
    }
    fn observe_stderr(&self, status: std::process::ExitStatus, error: &[u8]) {
        self.observe(status);
        self.observer_capture.set(if status.success() {
            None
        } else {
            Some(NofileObserverCapture::from_capture(error))
        });
    }

    fn observe_stderr_overflow(&self, status: std::process::ExitStatus, overflow: bool) {
        // This hook accepts only already-computed capture metadata. It must
        // never inspect an untrusted/truncated prefix before the stream guard.
        if overflow && !status.success() {
            self.observe(status);
            self.observer_capture
                .set(Some(NofileObserverCapture::Unavailable(
                    NofileObserverUnavailable::Oversize,
                )));
        }
    }

    fn observe(&self, status: std::process::ExitStatus) {
        if !status.success() {
            self.current_failure.set(Some(status));
            if self.first_failure.get().is_none() {
                self.first_failure.set(Some(status));
            }
        }
    }
}

#[derive(Clone, Copy)]
enum MemoryContextOperation {
    VersionGet,
    VersionCli,
    InfoGet,
    SecurityCli,
    DaemonUid,
    Package,
    BaseImage,
    Acquire,
    Facts,
    BorrowedImage,
    OuterSnapshot,
    Reserve,
    Baseline,
    BaselineReport,
}

impl MemoryContextOperation {
    fn name(self) -> &'static str {
        match self {
            Self::VersionGet => "version_get",
            Self::VersionCli => "version_cli",
            Self::InfoGet => "info_get",
            Self::SecurityCli => "security_cli",
            Self::DaemonUid => "daemon_uid",
            Self::Package => "package",
            Self::BaseImage => "base_image",
            Self::Acquire => "acquire",
            Self::Facts => "facts",
            Self::BorrowedImage => "borrowed_image",
            Self::OuterSnapshot => "outer_snapshot",
            Self::Reserve => "reserve",
            Self::Baseline => "baseline",
            Self::BaselineReport => "baseline_report",
        }
    }
}

// The exact memory test arms this on its own test thread and takes it before
// any effect or cleanup. Other tests and worker threads start unarmed.
std::thread_local! {
    static HOSTNAME_CHILD: Cell<Option<(&'static str, &'static str, &'static str)>> =
        const { Cell::new(None) };
    static COMMAND_CLEAR_CHILD: Cell<Option<(&'static str, &'static str, &'static str)>> =
        const { Cell::new(None) };
    static MEMORY_CONTEXT: Cell<Option<MemoryContextTrace>> = const { Cell::new(None) };
    static HEALTH_UID_FAILURE: Cell<&'static str> = const { Cell::new("assertion") };
}

#[derive(Clone, Copy)]
struct MemoryContextTrace {
    operation: MemoryContextOperation,
    status: Option<std::process::ExitStatus>,
    limited: bool,
    site: &'static str,
}

impl MemoryContextTrace {
    fn begin() {
        MEMORY_CONTEXT.set(Some(Self::new(MemoryContextOperation::VersionGet)));
    }

    fn new(operation: MemoryContextOperation) -> Self {
        Self {
            operation,
            status: None,
            limited: false,
            site: "none",
        }
    }

    fn select(operation: MemoryContextOperation) {
        MEMORY_CONTEXT.with(|state| {
            if state.get().is_some() {
                state.set(Some(Self::new(operation)));
            }
        });
    }

    fn observe(status: std::process::ExitStatus, limited: bool, error: &[u8]) {
        MEMORY_CONTEXT.with(|state| {
            if let Some(mut trace) = state.get() {
                trace.status = Some(status);
                trace.limited = limited;
                if matches!(trace.operation, MemoryContextOperation::Baseline)
                    && !status.success()
                    && !limited
                {
                    trace.site =
                        if status.code() == Some(2) && error == b"native outer command refused\n" {
                            "bridge_refused"
                        } else {
                            Self::guest_site(error).unwrap_or("none")
                        };
                }
                state.set(Some(trace));
            }
        });
    }

    fn guest_site(error: &[u8]) -> Option<&'static str> {
        if !error.ends_with(b"\n") || error.contains(&0) {
            return None;
        }
        const FAMILY: &[u8] = b"DOCKERLENS_NATIVE_MEMORY_GUEST";
        if error
            .windows(FAMILY.len())
            .filter(|bytes| *bytes == FAMILY)
            .count()
            != 1
        {
            return None;
        }
        let site = error
            .split(|byte| *byte == b'\n')
            .find(|line| line.starts_with(FAMILY))?
            .strip_prefix(b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=")?;
        [
            "identity",
            "mount",
            "namespaces",
            "outer",
            "swap",
            "node_open",
            "node_type",
            "node_type_unavailable",
            "node_type_object",
            "node_type_read",
            "node_type_domain_threaded",
            "node_type_domain_invalid",
            "node_type_threaded",
            "node_type_other",
            "node_values",
            "node_events",
            "node_readback",
            "clock",
        ]
        .into_iter()
        .find(|name| site == name.as_bytes())
    }

    fn take() -> Option<Self> {
        MEMORY_CONTEXT.take()
    }

    fn health_failure_line(self) -> String {
        let reason = match self.status {
            _ if self.limited => "stream_limit",
            Some(status) if status.code() == Some(124) => "child_timeout",
            Some(status) if !status.success() => "child_failed",
            _ => HEALTH_UID_FAILURE.with(Cell::get),
        };
        format!(
            "DOCKERLENS_NATIVE_HEALTH_CONTEXT_FAILURE: operation={} reason={reason}",
            self.operation.name()
        )
    }

    fn failure_line(self) -> String {
        use std::os::unix::process::ExitStatusExt;
        let result = match self.status {
            _ if self.limited => "stream_limit",
            Some(status) if status.success() => "success",
            Some(_) => "nonzero",
            None => "unobserved",
        };
        let (termination, code) = if let Some(code) = self.status.and_then(|status| status.code()) {
            ("exit", code.to_string())
        } else if let Some(signal) = self.status.and_then(|status| status.signal()) {
            ("signal", signal.to_string())
        } else {
            ("unknown", "none".to_owned())
        };
        format!(
            "DOCKERLENS_NATIVE_MEMORY_CONTEXT_FAILURE: operation={} result={result} termination={termination} code={code} site={}",
            self.operation.name(),
            self.site
        )
    }
}

struct NativeCommandCapture {
    status: std::process::ExitStatus,
    output: Vec<u8>,
    error: Vec<u8>,
}

// Set only around named-capabilities calls. No raw command data enters this scope.
type CapabilitiesCommand = (&'static str, &'static str, &'static str, &'static str);
thread_local! {
    static CAPABILITIES_COMMAND: Cell<Option<CapabilitiesCommand>> = const { Cell::new(None) };
}

struct CapabilitiesFailure {
    status: std::process::ExitStatus,
    stderr_empty: bool,
}

impl std::fmt::Display for CapabilitiesFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::os::unix::process::ExitStatusExt;
        CAPABILITIES_COMMAND.with(|context| {
            let Some((scope, role, operation, route)) = context.get() else {
                return Ok(());
            };
            let (termination, code) = if let Some(code) = self.status.code() {
                ("exit", code)
            } else if let Some(signal) = self.status.signal() {
                ("signal", signal)
            } else {
                ("unknown", 0)
            };
            write!(
                out,
                "\nDOCKERLENS_NATIVE_CAPABILITIES_COMMAND: scope={scope} role={role} op={operation} route={route} termination={termination} code={code}"
            )?;
            if (scope, role, operation, route) == ("slot", "netbind-only-cli", "start", "cli")
                && termination == "exit"
                && code != 0
            {
                // This timed relay's stderr does not establish a nested runtime cause.
                let class = if self.stderr_empty {
                    "empty"
                } else {
                    "unclassified"
                };
                write!(out, " stderr={class}")?;
            }
            Ok(())
        })
    }
}

impl NativeCommandCapture {
    fn require_success(self) -> Vec<u8> {
        kernel_wait::observe(self.status, self.error.is_empty());
        assert!(
            self.status.success() || CAPABILITIES_COMMAND.with(|scope| scope.get().is_some()),
            "original native command must complete successfully"
        );
        assert!(
            self.status.success(),
            "original native command must complete successfully{}",
            CapabilitiesFailure {
                status: self.status,
                stderr_empty: self.error.is_empty(),
            }
        );
        self.output
    }
}

struct HealthRun {
    command_clear_phase: Option<CommandClearPhase>,
    borrowed_owner_phase: Option<BorrowedOwnerPhase>,
    nofile_command_observation: Option<NofileCommandObservation>,
    run: String,
    lane: String,
    candidate: String,
    api: String,
    engine: String,
    mode: DaemonMode,
    socket: String,
    outer: String,
    base: String,
    derived_tag: String,
    derived_id: Option<String>,
    image_attempted: bool,
    names: Vec<String>,
    ids: Vec<Option<String>>,
    attempted: Vec<bool>,
    absence_lookup: HealthAbsenceLookup,
    deadline: Instant,
    calls: Cell<usize>,
    bytes: Cell<usize>,
    facts: Option<DaemonFacts>,
    cleaned: bool,
    cleanup_delegated: bool,
}

struct HealthExpectation {
    state: &'static str,
    exit: i64,
    lower: u128,
    upper: Option<u128>,
    count: usize,
}

impl HealthRun {
    fn new() -> Self {
        Self::new_for(
            "NATIVE_HEALTH_METADATA_CANDIDATE_SHA",
            "NATIVE_HEALTH_METADATA_DEADLINE_EPOCH",
        )
    }

    fn new_for(candidate_key: &str, deadline_key: &str) -> Self {
        let outer = required("NATIVE_OUTER_CONTAINER");
        let run = outer
            .strip_prefix("dl-native-")
            .unwrap_or_else(|| panic!("owned outer prefix"))
            .to_owned();
        assert!(
            run.len() == 8 && run.bytes().all(|byte| byte.is_ascii_alphanumeric()),
            "closed run token"
        );
        let lane = required("NATIVE_LANE");
        assert!(
            matches!(
                lane.as_str(),
                "debian11-rootful" | "debian11-rootless" | "upstream-rootful" | "upstream-rootless"
            ),
            "exact native lane"
        );
        let api = required("NATIVE_API_VERSION");
        assert_eq!(
            api,
            if lane.starts_with("debian11-") {
                "1.41"
            } else {
                "1.56"
            }
        );
        let mode = match required("NATIVE_DAEMON_MODE").as_str() {
            "rootful" => DaemonMode::Rootful,
            "rootless" => DaemonMode::Rootless,
            _ => panic!("exact native daemon mode"),
        };
        assert_eq!(
            lane.rsplit('-').next(),
            Some(if mode == DaemonMode::Rootless {
                "rootless"
            } else {
                "rootful"
            })
        );
        let candidate = required(candidate_key);
        assert!(
            candidate.len() == 40
                && candidate
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "exact candidate"
        );
        let cutoff = required(deadline_key)
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("shared suite cutoff"));
        let remaining = (UNIX_EPOCH + Duration::from_secs(cutoff))
            .duration_since(SystemTime::now())
            .unwrap_or_else(|_| panic!("expired suite cutoff"))
            .min(Duration::from_secs(180));
        assert!(
            remaining > Duration::from_secs(46),
            "cleanup reserve at entry"
        );
        let socket = required("NATIVE_ENGINE_SOCKET");
        assert!(
            PathBuf::from(&socket).is_absolute(),
            "explicit native socket"
        );
        let base = required("NATIVE_FIXTURE_IMAGE");
        assert!(
            base.rsplit_once("@sha256:")
                .is_some_and(
                    |(name, digest)| name.starts_with("docker.io/library/busybox:")
                        && !name.bytes().any(|byte| byte.is_ascii_whitespace())
                        && identifier(digest)
                ),
            "unchanged digest-pinned BusyBox fixture"
        );
        let mut names = CASES
            .into_iter()
            .flat_map(|case| {
                ["oracle", "rendered"].map(|role| format!("dl-health-{run}-{case}-{role}"))
            })
            .collect::<Vec<_>>();
        names.push(format!("dl-health-{run}-seed"));
        let absence_lookup =
            HealthAbsenceLookup::for_invocation(candidate_key, deadline_key, &run, &lane, &api);
        Self {
            command_clear_phase: None,
            borrowed_owner_phase: None,
            nofile_command_observation: None,
            derived_tag: format!("dl-health-{}:inherited", run.to_ascii_lowercase()),
            run,
            lane,
            candidate,
            api,
            engine: String::new(),
            mode,
            socket,
            outer,
            base,
            derived_id: None,
            image_attempted: false,
            names,
            ids: vec![None; 9],
            attempted: vec![false; 9],
            absence_lookup,
            deadline: Instant::now() + remaining,
            calls: Cell::new(0),
            bytes: Cell::new(0),
            facts: None,
            cleaned: false,
            cleanup_delegated: false,
        }
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    fn reserve_seconds(&self, cleanup: bool) -> u64 {
        self.command_clear_phase
            .map_or(if cleanup { 1 } else { 46 }, |phase| {
                phase.reserve_seconds(cleanup)
            })
    }

    fn timer_budget(&self, now: Instant, cleanup: bool) -> (Duration, u64) {
        if let Some(phase) = self.borrowed_owner_phase {
            let cutoff = phase.cutoff(self.deadline, cleanup);
            // The one-second GNU kill grace must also fit within this phase.
            (cutoff.saturating_duration_since(now), 1)
        } else {
            (
                self.deadline.saturating_duration_since(now),
                self.reserve_seconds(cleanup),
            )
        }
    }

    fn acquisition_remaining(&self) -> Duration {
        let (remaining, reserve) = self.timer_budget(Instant::now(), false);
        remaining
            .checked_sub(Duration::from_secs(reserve))
            .filter(|left| !left.is_zero())
            .unwrap_or_else(|| panic!("bounded native acquisition reserve"))
    }

    fn finish_borrowed_work(&self) {
        assert!(
            Instant::now() <= BorrowedOwnerPhase::Work.cutoff(self.deadline, false),
            "borrowed owner work deadline"
        );
    }

    fn begin_borrowed_final(
        &mut self,
        now: Instant,
        before_calls: usize,
        before_bytes: usize,
    ) -> (usize, usize) {
        self.begin_borrowed_final_with_body_allowance(now, before_calls, before_bytes, 0)
    }

    fn begin_borrowed_final_with_body_allowance(
        &mut self,
        now: Instant,
        before_calls: usize,
        before_bytes: usize,
        body_allowance: usize,
    ) -> (usize, usize) {
        let Some(phase @ BorrowedOwnerPhase::Cleanup(_)) = self.borrowed_owner_phase else {
            panic!("borrowed owner cleanup phase");
        };
        assert!(
            self.cleaned && now <= phase.cutoff(self.deadline, true),
            "borrowed owner cleanup deadline"
        );
        let calls = self.calls.get();
        let bytes = self.bytes.get();
        let cleanup_calls = calls
            .checked_sub(before_calls)
            .expect("monotonic borrowed owner cleanup call count");
        let cleanup_bytes = bytes
            .checked_sub(before_bytes)
            .expect("monotonic borrowed owner cleanup byte count");
        assert!(
            (1..=CLEANUP_CALLS).contains(&cleanup_calls)
                && (1..=CLEANUP_BYTES).contains(&cleanup_bytes)
                && (cleanup_calls * (8192 + 2048))
                    .checked_add(body_allowance)
                    .is_some_and(|allowance| cleanup_bytes <= allowance)
                && calls <= MAX_CALLS
                && bytes <= MAX_BYTES,
            "bounded measured borrowed owner cleanup"
        );
        self.borrowed_owner_phase = Some(BorrowedOwnerPhase::Final {
            started: now,
            cleanup_calls,
            cleanup_bytes,
        });
        (cleanup_calls, cleanup_bytes)
    }

    fn borrowed_final_cutoff(&self) -> Instant {
        assert!(
            self.cleaned,
            "verified cleanup precedes final authentication"
        );
        let Some(phase @ BorrowedOwnerPhase::Final { .. }) = self.borrowed_owner_phase else {
            panic!("final borrowed owner phase");
        };
        phase.cutoff(self.deadline, false)
    }

    fn timer(&self, cleanup: bool, elevated: bool) -> Command {
        let program = crate::native_outer_test_command::timeout_program();
        self.timer_at(Instant::now(), cleanup, elevated, program)
    }

    fn timer_at(&self, now: Instant, cleanup: bool, elevated: bool, program: &str) -> Command {
        let (remaining, reserve) = self.timer_budget(now, cleanup);
        let seconds = native_timer_seconds(remaining, reserve)
            .unwrap_or_else(|| panic!("shared health metadata deadline"));
        let mut command = Command::new(if elevated { "sudo" } else { program });
        if elevated {
            command.args(["-n", program]);
        }
        command.args(["--signal=TERM", "--kill-after=1s", &format!("{seconds}s")]);
        command
    }

    fn capture_timed(
        &self,
        args: &[impl AsRef<std::ffi::OsStr>],
        input: Option<&[u8]>,
        cleanup: bool,
        elevated: bool,
    ) -> Vec<u8> {
        self.capture_with(
            || {
                let mut command = self.timer(cleanup, elevated);
                command.args(args);
                command
            },
            input,
            cleanup,
        )
    }

    fn capture_timed_uid(&self, slot: &mut UidSlot, outer_id: &str, elevated: bool) -> Vec<u8> {
        self.capture_with(
            || {
                let now = Instant::now();
                let (remaining, reserve) = self.timer_budget(now, false);
                let seconds = native_timer_seconds(remaining, reserve)
                    .unwrap_or_else(|| panic!("shared health metadata deadline"));
                let mut command = self.timer_at(
                    now,
                    false,
                    elevated,
                    crate::native_outer_test_command::timeout_program(),
                );
                command.args(crate::native_outer_test_command::prefix());
                command.args(slot.args(UidOracle::Health, outer_id, now, seconds));
                command
            },
            None,
            false,
        )
    }

    fn capture(&self, command: &mut Command, input: Option<&[u8]>, cleanup: bool) -> Vec<u8> {
        assert!(
            self.command_clear_phase.is_none() && self.borrowed_owner_phase.is_none(),
            "scoped capture needs a launch-time timer"
        );
        self.capture_with(|| command, input, cleanup)
    }

    fn command_capture_room(&self, calls: usize, bytes: usize, cleanup: bool) -> bool {
        match (self.command_clear_phase, self.borrowed_owner_phase) {
            (Some(phase), None) => phase.capture_room(calls, bytes, cleanup),
            (None, Some(phase)) => phase.capture_room(calls, bytes, cleanup),
            (None, None) => capture_room(calls, bytes, cleanup),
            (Some(_), Some(_)) => false,
        }
    }

    fn capture_with<C: std::borrow::BorrowMut<Command>>(
        &self,
        launch: impl FnOnce() -> C,
        input: Option<&[u8]>,
        cleanup: bool,
    ) -> Vec<u8> {
        self.capture_process(launch, input, cleanup)
            .require_success()
    }

    fn capture_process<C: std::borrow::BorrowMut<Command>>(
        &self,
        launch: impl FnOnce() -> C,
        input: Option<&[u8]>,
        cleanup: bool,
    ) -> NativeCommandCapture {
        if let Some(observation) = &self.nofile_command_observation {
            observation.begin_capture();
        }
        let calls = self.calls.get();
        let bytes = self.bytes.get();
        assert!(
            self.command_capture_room(calls, bytes, cleanup),
            "reserved native command/byte budget"
        );
        let lookup = self
            .nofile_command_observation
            .as_ref()
            .filter(|observation| cleanup && observation.active_lookup.get().is_some());
        if let Some(observation) = lookup {
            observation
                .active_lookup
                .set(Some(NofileLookupFailure::CaptureIncomplete));
        }
        let mut pending = launch();
        let command = pending.borrow_mut();
        self.calls.set(calls + 1);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        if input.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command
            .spawn()
            .unwrap_or_else(|_| panic!("private native command spawn"));
        let stdout = child
            .stdout
            .take()
            .unwrap_or_else(|| panic!("private stdout"));
        let stderr = child
            .stderr
            .take()
            .unwrap_or_else(|| panic!("private stderr"));
        let out = std::thread::spawn(move || stream(stdout, if cleanup { 8192 } else { 65550 }));
        let err = std::thread::spawn(move || stream(stderr, if cleanup { 2048 } else { 8192 }));
        if let Some(input) = input {
            assert!(input.len() <= 4096, "bounded native request");
            child
                .stdin
                .take()
                .unwrap_or_else(|| panic!("private stdin"))
                .write_all(input)
                .unwrap_or_else(|_| panic!("private native request write"));
        }
        let status = child
            .wait()
            .unwrap_or_else(|_| panic!("bounded native command wait"));
        let (output, overflow) = out.join().unwrap_or_else(|_| panic!("private stdout join"));
        let (error, error_overflow) = err.join().unwrap_or_else(|_| panic!("private stderr join"));
        self.bytes
            .set(self.bytes.get() + output.len() + error.len());
        if let Some(observation) = &self.nofile_command_observation {
            observation.observe_stderr_overflow(status, error_overflow || error.len() > 8192);
        }
        if let Some(observation) = lookup {
            let stage = match (overflow, error_overflow) {
                (true, true) => NofileLookupFailure::BothLimits,
                (true, false) => NofileLookupFailure::StdoutLimit,
                (false, true) => NofileLookupFailure::StderrLimit,
                (false, false) => NofileLookupFailure::CaptureIncomplete,
            };
            observation.active_lookup.set(Some(stage));
        }
        if !cleanup {
            supplementary_diagnostic::observe(
                status,
                overflow || error_overflow || self.bytes.get() > MAX_BYTES,
            );
            MemoryContextTrace::observe(status, overflow || error_overflow, &error);
        }
        assert!(
            !overflow && !error_overflow && self.bytes.get() <= MAX_BYTES,
            "private stream budget"
        );
        if let Some(observation) = &self.nofile_command_observation {
            observation.observe_stderr(status, &error);
        }
        if let Some(observation) = lookup
            && !status.success()
        {
            observation
                .active_lookup
                .set(Some(NofileLookupFailure::Process));
        }
        if !cleanup && !status.success() {
            HOSTNAME_CHILD.with(|scope| {
                if let Some((case, role, operation)) = scope.get() {
                    let exit = status.code().map_or_else(|| "signal".into(), |code| format!("exit_{code}"));
                    eprintln!("DOCKERLENS_NATIVE_HOSTNAME_CHILD: case={case} role={role} op={operation} exit={exit}");
                }
            });
            COMMAND_CLEAR_CHILD.with(|scope| {
                if let Some((case, role, operation)) = scope.get() {
                    let exit = status.code().map_or_else(|| "signal".into(), |code| format!("exit_{code}"));
                    eprintln!("DOCKERLENS_NATIVE_COMMAND_CLEAR_CHILD: case={case} role={role} op={operation} exit={exit}");
                }
            });
        }
        NativeCommandCapture {
            status,
            output,
            error,
        }
    }

    fn charge_outer_snapshot(&self, cleanup: bool) {
        self.charge_outer_snapshot_with_extra(
            crate::native_outer_test_command::snapshot_extra_calls(),
            cleanup,
        );
    }

    fn charge_outer_snapshot_with_extra(&self, extra: usize, cleanup: bool) {
        if self.command_clear_phase.is_none() && self.borrowed_owner_phase.is_none() {
            self.calls.set(self.calls.get() + extra);
            self.bytes.set(self.bytes.get() + extra * 65536);
            assert!(
                capture_room(self.calls.get(), self.bytes.get(), cleanup),
                "outer snapshot reserve"
            );
            return;
        }
        let calls = self.calls.get() + extra;
        let bytes = self.bytes.get() + extra * 65536;
        assert!(
            self.command_capture_room(calls, bytes, cleanup),
            "outer snapshot reserve"
        );
        self.calls.set(calls);
        self.bytes.set(bytes);
    }

    fn outer_command(&self, args: &[String]) -> (Vec<String>, bool) {
        let elevated = match required("NATIVE_PODMAN_USE_SUDO").as_str() {
            "0" => false,
            "1" => true,
            _ => panic!("closed privilege selector"),
        };
        let mut command = crate::native_outer_test_command::prefix();
        command.extend(["exec".to_owned(), required("NATIVE_OUTER_CONTAINER_ID")]);
        command.extend_from_slice(args);
        (command, elevated)
    }

    fn outer(&self, args: &[String], cleanup: bool) -> Vec<u8> {
        let (command, elevated) = self.outer_command(args);
        let _diagnostic_child = supplementary_diagnostic::child("outer_exec_timer");
        self.capture_timed(&command, None, cleanup, elevated)
    }

    fn docker(&self, args: &[String], cleanup: bool) -> Vec<u8> {
        let mut command = vec![
            "docker".to_owned(),
            "-H".to_owned(),
            "unix:///dockerlens-native/docker.sock".to_owned(),
        ];
        command.extend_from_slice(args);
        self.outer(&command, cleanup)
    }

    fn legacy_default_absence_name(&self) -> Option<String> {
        self.absence_lookup.name(&self.run, &self.lane, &self.api)
    }

    fn request_allowed(&self, method: &str, path: &str) -> bool {
        let prefix = format!("/v{}", self.api);
        let keys = self
            .names
            .iter()
            .map(String::as_str)
            .chain(self.ids.iter().filter_map(Option::as_deref));
        let container_read = keys
            .clone()
            .any(|key| path == format!("{prefix}/containers/{key}/json"));
        let legacy_absence_read = self
            .legacy_default_absence_name()
            .is_some_and(|name| path == format!("{prefix}/containers/{name}/json"));
        let container_start = self
            .ids
            .iter()
            .flatten()
            .any(|id| path == format!("{prefix}/containers/{id}/start"));
        let container_delete = self
            .ids
            .iter()
            .flatten()
            .any(|id| path == format!("{prefix}/containers/{id}?force=1"));
        let create = self
            .names
            .iter()
            .any(|name| path == format!("{prefix}/containers/create?name={name}"));
        let image_read = [self.base.as_str(), self.derived_tag.as_str()]
            .into_iter()
            .chain(self.derived_id.as_deref())
            .any(|key| path == format!("{prefix}/images/{key}/json"));
        let image_delete = self
            .derived_id
            .as_ref()
            .is_some_and(|id| path == format!("{prefix}/images/{id}?force=0"));
        method == "GET"
            && (path == "/version"
                || path == format!("{prefix}/info")
                || container_read
                || legacy_absence_read
                || image_read)
            || method == "POST" && (create || container_start)
            || method == "DELETE" && (container_delete || image_delete)
    }

    fn request_allowed_with_body(&self, method: &str, path: &str, body: Option<&Value>) -> bool {
        self.request_allowed(method, path) && (method != "GET" || body.is_none())
    }

    fn api(&self, method: &str, path: &str, body: Option<&Value>, cleanup: bool) -> (u16, Value) {
        self.api_with_error_body(method, path, body, cleanup, |_| {})
    }

    fn api_with_error_body(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        cleanup: bool,
        observe_error: impl FnOnce(&[u8]),
    ) -> (u16, Value) {
        assert!(
            self.request_allowed_with_body(method, path, body),
            "allowlisted exact native request"
        );
        self.api_response(method, path, body, cleanup, observe_error)
    }

    // Only the nofile owner can construct this closed, scope-bound admission.
    // Other fixture families retain their original allowlist without networks.
    fn nofile_network_api(
        &self,
        request: &lifecycle::nofile::NetworkRequest,
        cleanup: bool,
    ) -> (u16, Value) {
        assert!(
            request.matches(self, cleanup),
            "bound nofile network request scope"
        );
        let (method, path, body) = request.parts();
        self.api_response(method, path, body, cleanup, |_| {})
    }

    fn api_capture(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        cleanup: bool,
    ) -> NativeCommandCapture {
        let input = body.map(|body| {
            serde_json::to_vec(body).unwrap_or_else(|_| panic!("private request encoding"))
        });
        let mut command = vec![
            "curl",
            "-q",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--max-time",
            "7",
            "--max-filesize",
            "65536",
            "--unix-socket",
            &self.socket,
            "--request",
            method,
            "--header",
            "Content-Type: application/json",
        ];
        if input.is_some() {
            command.extend(["--data-binary", "@-"]);
        } else if method == "POST" {
            command.extend(["--data-binary", ""]);
        }
        let url = format!("http://localhost{path}");
        command.extend(["--write-out", "\n%{http_code}", &url]);
        let _diagnostic_child = supplementary_diagnostic::child("curl_timer");
        let capture = self.capture_process(
            || {
                let mut timer = self.timer(cleanup, false);
                timer.args(command);
                timer
            },
            input.as_deref(),
            cleanup,
        );
        kernel_wait::arm_http_start(self, method, path, body.is_some(), cleanup);
        capture
    }

    fn api_response(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        cleanup: bool,
        observe_error: impl FnOnce(&[u8]),
    ) -> (u16, Value) {
        let output = self
            .api_capture(method, path, body, cleanup)
            .require_success();
        let lookup = self
            .nofile_command_observation
            .as_ref()
            .filter(|observation| cleanup && observation.active_lookup.get().is_some());
        if let Some(observation) = lookup {
            observation
                .active_lookup
                .set(Some(NofileLookupFailure::HttpFrame));
        }
        let at = output
            .iter()
            .rposition(|byte| *byte == b'\n')
            .unwrap_or_else(|| panic!("closed HTTP frame"));
        let status = std::str::from_utf8(&output[at + 1..])
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or_else(|| panic!("closed HTTP status"));
        let value = if status == 200 || status == 201 {
            if let Some(observation) = lookup {
                observation
                    .active_lookup
                    .set(Some(NofileLookupFailure::Json));
            }
            serde_json::from_slice(&output[..at])
                .unwrap_or_else(|_| panic!("bounded private native JSON"))
        } else {
            Value::Null
        };
        if let Some(observation) = lookup {
            observation
                .active_lookup
                .set(Some(NofileLookupFailure::HttpStatus));
        }
        if (400..=599).contains(&status) {
            observe_error(&output[..at]);
        }
        (status, value)
    }

    fn inspect(&self, key: &str, cleanup: bool) -> (u16, Value) {
        self.api(
            "GET",
            &format!("/v{}/containers/{key}/json", self.api),
            None,
            cleanup,
        )
    }

    fn image_for(&self, index: usize) -> &str {
        if index < 4 || index == 8 {
            &self.base
        } else {
            self.derived_id
                .as_deref()
                .unwrap_or_else(|| panic!("bound derived image"))
        }
    }

    fn owned(&self, value: &Value, index: usize, id: Option<&str>) -> bool {
        value["Id"]
            .as_str()
            .is_some_and(|actual| identifier(actual) && id.is_none_or(|id| id == actual))
            && value["Name"] == format!("/{}", self.names[index])
            && value["Config"]["Image"] == self.image_for(index)
            && value["Config"]["Labels"][OWNER] == self.run
    }

    fn sample(&self, index: usize) -> Value {
        let id = self.ids[index]
            .as_deref()
            .unwrap_or_else(|| panic!("bound fixture ID"));
        let (status, value) = self.inspect(id, false);
        assert_eq!(status, 200);
        assert!(
            self.owned(&value, index, Some(id)),
            "current exact native fixture ownership"
        );
        for (key, expected) in LABELS {
            assert_eq!(value["Config"]["Labels"][key], expected);
        }
        assert_eq!(value["Config"]["Cmd"], json!(["sh", "-c", PROCESS]));
        let case = index / 2;
        if case == 3 {
            assert_eq!(value["Config"]["Healthcheck"]["Test"], json!(["NONE"]));
        } else {
            assert!(
                health_configuration(
                    &value["Config"]["Healthcheck"],
                    if case == 0 { 20 * SECOND } else { 0 }
                ),
                "literal shell health configuration on both roles"
            );
        }
        assert_eq!(value["State"]["Running"], true);
        assert_eq!(value["State"]["Status"], "running");
        assert_eq!(value["State"]["Restarting"], false);
        assert_eq!(value["RestartCount"], 0);
        value
    }

    fn bind(&mut self, index: usize, id: &str) {
        assert!(identifier(id), "canonical created fixture ID");
        let (status, value) = self.inspect(&self.names[index], false);
        assert_eq!(status, 200);
        assert!(
            self.owned(&value, index, Some(id))
                && self.ids.iter().flatten().all(|other| other != id),
            "fresh exact created ownership"
        );
        self.ids[index] = Some(id.to_owned());
    }

    fn labels(&self) -> Value {
        let mut labels = serde_json::Map::new();
        labels.insert(OWNER.to_owned(), json!(self.run));
        for (key, value) in LABELS {
            labels.insert(key.to_owned(), json!(value));
        }
        Value::Object(labels)
    }

    fn cli_create(&mut self, index: usize) {
        assert_eq!(self.inspect(&self.names[index], false).0, 404);
        self.attempted[index] = true;
        let mut args = vec![
            "create".to_owned(),
            "--name".to_owned(),
            self.names[index].clone(),
            format!("--label={OWNER}={}", self.run),
        ];
        for (key, value) in LABELS {
            args.push(format!("--label={key}={value}"));
        }
        if index / 2 == 0 || index / 2 == 1 || index == 8 {
            args.extend([
                format!("--health-cmd={HEALTH}"),
                "--health-interval=1s".to_owned(),
                "--health-timeout=1s".to_owned(),
                "--health-retries=2".to_owned(),
                format!(
                    "--health-start-period={}s",
                    if index / 2 == 0 { 20 } else { 0 }
                ),
            ]);
        } else if index / 2 == 3 {
            args.push("--no-healthcheck".to_owned());
        }
        args.extend([
            self.image_for(index).to_owned(),
            "sh".to_owned(),
            "-c".to_owned(),
            PROCESS.to_owned(),
        ]);
        let output = self.docker(&args, false);
        let id = std::str::from_utf8(&output)
            .unwrap_or_else(|_| panic!("private CLI create ID"))
            .trim_end_matches('\n');
        self.bind(index, id);
    }

    fn rendered_create(&mut self, index: usize) {
        assert_eq!(self.inspect(&self.names[index], false).0, 404);
        let case = index / 2;
        let healthcheck = match case {
            0 | 1 => Some(
                Healthcheck::configured(
                    HealthTest::Shell(
                        Argument::new(HEALTH.as_bytes().to_vec())
                            .unwrap_or_else(|_| panic!("typed health command")),
                    ),
                    NonZeroU64::new(SECOND),
                    NonZeroU64::new(SECOND),
                    NonZeroU32::new(2),
                )
                .and_then(|health| {
                    health.with_start_period(if case == 0 { 20 * SECOND } else { 0 })
                })
                .unwrap_or_else(|_| panic!("typed authored health configuration")),
            ),
            2 => None,
            3 => Some(
                Healthcheck::configured(HealthTest::Disabled, None, None, None)
                    .unwrap_or_else(|_| panic!("typed disabled control")),
            ),
            _ => panic!("closed health case"),
        };
        let labels = std::iter::once((OWNER, self.run.as_str()))
            .chain(LABELS)
            .map(|(key, value)| {
                ContainerLabel::new(key.as_bytes().to_vec(), value.as_bytes().to_vec())
                    .unwrap_or_else(|_| panic!("typed native label"))
            })
            .collect();
        let container = ContainerIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(self.names[index].as_bytes().to_vec())
                .unwrap_or_else(|_| panic!("typed fixture identity")),
            image: ImageReference::new(self.image_for(index).as_bytes().to_vec())
                .unwrap_or_else(|_| panic!("typed fixture image")),
            environment: vec![],
            ports: vec![],
            mounts: vec![],
            networks: vec![],
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Exec(
                ["sh", "-c", PROCESS]
                    .map(|value| {
                        Argument::new(value.as_bytes().to_vec())
                            .unwrap_or_else(|_| panic!("typed command"))
                    })
                    .into(),
            ),
            healthcheck,
            restart: None,
            settings: ContainerSettings {
                labels,
                ..ContainerSettings::default()
            },
        };
        let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
            .unwrap_or_else(|_| panic!("closed target intent"));
        let facts = self
            .facts
            .as_ref()
            .unwrap_or_else(|| panic!("observed daemon context"));
        let graph = DockerPlanner
            .plan(
                &intent,
                &ValidatedCapabilities::new(facts)
                    .unwrap_or_else(|_| panic!("sealed native scope")),
            )
            .unwrap_or_else(|_| panic!("ordinary sealed native planner"));
        let artifact = DockerApiRenderer
            .render(&graph)
            .unwrap_or_else(|_| panic!("ordinary inert native renderer"));
        let request: Value = serde_json::from_slice(artifact.bytes())
            .unwrap_or_else(|_| panic!("single inert native request"));
        let mut expected = json!({"Image":self.image_for(index), "Cmd":["sh","-c",PROCESS], "Labels":self.labels(), "HostConfig":{}});
        if case < 2 {
            expected["Healthcheck"] = json!({"Test":["CMD-SHELL",HEALTH], "Interval":SECOND, "Timeout":SECOND, "Retries":2,
            "StartPeriod":if case == 0 { 20 * SECOND } else { 0 }});
        } else if case == 3 {
            expected["Healthcheck"] = json!({"Test":["NONE"]});
        }
        let path = format!(
            "/v{}/containers/create?name={}",
            self.api, self.names[index]
        );
        assert_eq!(
            request,
            json!({"method":"POST", "path":path, "body":expected})
        );
        self.attempted[index] = true;
        let (status, created) = self.api("POST", &path, Some(&request["body"]), false);
        assert_eq!(status, 201);
        let id = created["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("private created ID"));
        self.bind(index, id);
    }

    fn start(&self, index: usize) -> String {
        let id = self.ids[index]
            .as_deref()
            .unwrap_or_else(|| panic!("bound start ID"));
        let (status, before) = self.inspect(id, false);
        assert!(
            status == 200 && self.owned(&before, index, Some(id)),
            "ownership immediately before start"
        );
        if index.is_multiple_of(2) {
            self.docker(&["start".to_owned(), id.to_owned()], false);
        } else {
            assert_eq!(
                self.api(
                    "POST",
                    &format!("/v{}/containers/{id}/start", self.api),
                    None,
                    false
                )
                .0,
                204
            );
        }
        let value = self.sample(index);
        let started = value["State"]["StartedAt"]
            .as_str()
            .unwrap_or_else(|| panic!("actual start timestamp"))
            .to_owned();
        assert!(
            timestamp_ns(&started).is_some(),
            "running process actually started"
        );
        started
    }

    fn exec(&self, index: usize, script: &'static str) {
        assert!(
            matches!(
                script,
                "touch /tmp/dl-health-ready"
                    | "rm /tmp/dl-health-ready"
                    | "test -e /tmp/dl-health-attempt"
                    | "test ! -e /tmp/dl-health-attempt"
            ),
            "fixed health transition/sentinel command"
        );
        self.sample(index);
        self.docker(
            &[
                "exec".to_owned(),
                self.ids[index]
                    .clone()
                    .unwrap_or_else(|| panic!("bound exec ID")),
                "sh".to_owned(),
                "-ec".to_owned(),
                script.to_owned(),
            ],
            false,
        );
    }

    fn wait_health(
        &self,
        index: usize,
        started: &str,
        expectation: HealthExpectation,
    ) -> (Value, Vec<Value>) {
        let end = Instant::now() + Duration::from_secs(16);
        loop {
            assert!(
                Instant::now() < end && self.remaining() > Duration::from_secs(46),
                "bounded actual health effect wait"
            );
            let value = self.sample(index);
            let attempts = completed_attempts(
                &value,
                started,
                expectation.exit,
                expectation.lower,
                expectation.upper,
            );
            let streak = value["State"]["Health"]["FailingStreak"]
                .as_u64()
                .unwrap_or_else(|| panic!("actual failing streak"));
            let expected_streak = if expectation.state == "unhealthy" {
                streak >= 2
            } else {
                streak == 0
            };
            if value["State"]["Health"]["Status"] == expectation.state
                && expected_streak
                && attempts.len() >= expectation.count
            {
                return (
                    value,
                    attempts.into_iter().take(expectation.count).collect(),
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

impl HealthRun {
    fn context(&mut self) -> u32 {
        eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_context");
        let mut uid_slot = UidSlot::hold(
            &self.lane,
            self.mode == DaemonMode::Rootless,
            &self.api,
            &self.run,
            &self.candidate,
            Path::new(&self.socket),
        );
        MemoryContextTrace::select(MemoryContextOperation::VersionGet);
        let (status, version) = self.api("GET", "/version", None, false);
        assert_eq!(status, 200);
        let engine = version["Version"]
            .as_str()
            .unwrap_or_else(|| panic!("observed Engine release"))
            .to_owned();
        assert_eq!(engine, required("NATIVE_ENGINE_VERSION"));
        assert!(
            if self.lane.starts_with("debian11-") {
                matches!(engine.as_str(), "20.10.5" | "20.10.5+dfsg1")
            } else {
                engine == "29.8.1"
            },
            "exact observed Engine"
        );
        assert_eq!(version["ApiVersion"], self.api);
        MemoryContextTrace::select(MemoryContextOperation::VersionCli);
        let cli = self.docker(
            &[
                "version".to_owned(),
                "--format".to_owned(),
                "{{.Server.Version}}|{{.Server.APIVersion}}".to_owned(),
            ],
            false,
        );
        assert_eq!(
            cli.as_slice(),
            format!("{engine}|{}\n", self.api).as_bytes()
        );
        MemoryContextTrace::select(MemoryContextOperation::InfoGet);
        let (status, info) = self.api("GET", &format!("/v{}/info", self.api), None, false);
        assert_eq!(status, 200);
        let rootless = info["Rootless"] == true
            || info["SecurityOptions"].as_array().is_some_and(|options| {
                options.iter().any(|option| {
                    option.as_str().is_some_and(|option| {
                        option == "name=rootless" || option.starts_with("name=rootless,")
                    })
                })
            });
        assert_eq!(rootless, self.mode == DaemonMode::Rootless);
        MemoryContextTrace::select(MemoryContextOperation::SecurityCli);
        let security = self.docker(
            &[
                "info".to_owned(),
                "--format".to_owned(),
                "{{json .SecurityOptions}}".to_owned(),
            ],
            false,
        );
        let security: Vec<String> =
            serde_json::from_slice(&security).unwrap_or_else(|_| panic!("private CLI mode JSON"));
        assert_eq!(
            security
                .iter()
                .any(|option| option == "name=rootless" || option.starts_with("name=rootless,")),
            rootless
        );
        MemoryContextTrace::select(MemoryContextOperation::DaemonUid);
        let outer_id = required("NATIVE_OUTER_CONTAINER_ID");
        let elevated = match required("NATIVE_PODMAN_USE_SUDO").as_str() {
            "0" => false,
            "1" => true,
            _ => panic!("closed privilege selector"),
        };
        let uid = {
            let _diagnostic_child = supplementary_diagnostic::child("outer_exec_timer");
            let output = self.capture_timed_uid(&mut uid_slot, &outer_id, elevated);
            uid_slot
                .uid(UidOracle::Health, &output)
                .unwrap_or_else(|refusal| {
                    HEALTH_UID_FAILURE.set(refusal.label());
                    panic!("exact-one dockerd UID oracle");
                })
        };
        let uid_matches_mode = if rootless { uid > 0 } else { uid == 0 };
        if !uid_matches_mode {
            HEALTH_UID_FAILURE.set("uid_mode_mismatch");
        }
        assert!(uid_matches_mode, "independent effective daemon mode");
        if self.lane.starts_with("debian11-") {
            MemoryContextTrace::select(MemoryContextOperation::Package);
            let package = self.outer(
                &[
                    "dpkg-query".to_owned(),
                    "-W".to_owned(),
                    "-f=${Version}".to_owned(),
                    "docker.io".to_owned(),
                ],
                false,
            );
            assert_eq!(package.as_slice(), b"20.10.5+dfsg1-1+deb11u2".as_slice());
        }
        // Engine zero means inherit. Independently establish that this pinned
        // base has no inherited health/default positive period before zero cases.
        MemoryContextTrace::select(MemoryContextOperation::BaseImage);
        let (status, base_image) = self.api(
            "GET",
            &format!("/v{}/images/{}/json", self.api, self.base),
            None,
            false,
        );
        assert_eq!(status, 200);
        assert!(
            base_image["Id"].as_str().is_some_and(image_identifier),
            "inspected pinned image ID"
        );
        assert_eq!(image_start_period(&base_image), Some(0));
        MemoryContextTrace::select(MemoryContextOperation::Acquire);
        let elapsed = self.acquisition_remaining();
        let selected = NativeId::new(required("NATIVE_CONTAINER_ID"))
            .unwrap_or_else(|| panic!("known context fixture ID"));
        let capture = acquire(
            &Endpoint::unix_socket(PathBuf::from(&self.socket)),
            Selector::ContainerIds(vec![selected]),
            Limits {
                max_requests: 16,
                max_selected_resources: 2,
                max_expansions: 8,
                max_response_bytes: 256 * 1024,
                max_total_bytes: 2 * 1024 * 1024,
                max_elapsed: elapsed.min(Duration::from_secs(15)),
            },
            &AtomicBool::new(false),
        )
        .unwrap_or_else(|_| panic!("actual bounded native acquisition"));
        assert_eq!(capture.route(), CaptureRoute::ExplicitUnixSocket);
        assert!(
            capture
                .exchanges()
                .iter()
                .all(|exchange| exchange.status().code() == 200),
            "complete actual capture"
        );
        MemoryContextTrace::select(MemoryContextOperation::Facts);
        let decoded =
            decode_capture(&capture).unwrap_or_else(|_| panic!("actual native capture decode"));
        let mut facts = decoded.version.daemon;
        assert_eq!(facts.observation_id, capture.observation_id());
        assert_eq!(
            facts.release.as_ref().map(|release| release.as_str()),
            Some(engine.as_str())
        );
        let major = NonZeroU16::new(1).unwrap_or_else(|| panic!("API major"));
        let advertised_api = ApiVersion::new(major, if self.api == "1.41" { 41 } else { 56 });
        let acquired_api = ApiVersion::new(
            major,
            if self.lane.starts_with("debian11-") {
                41
            } else {
                49
            },
        );
        let actual_requests: Vec<_> = capture
            .exchanges()
            .iter()
            .filter_map(|exchange| exchange.api_version())
            .collect();
        assert!(
            api_dimensions_match(
                facts.api_version,
                &actual_requests,
                advertised_api,
                acquired_api
            ),
            "separate actual advertised and negotiated request APIs"
        );
        assert_eq!(decoded.version.requested_api_versions, vec![acquired_api]);
        if rootless {
            assert_eq!(facts.mode, DaemonMode::Rootless);
        }
        // Rendering uses the separately verified advertised API, not the 1.49 acquisition cap.
        facts.api_version = Some(advertised_api);
        facts.mode = self.mode;
        let scope = CapabilityScope {
            observation_id: facts.observation_id,
            release: facts
                .release
                .clone()
                .unwrap_or_else(|| panic!("observed release scope")),
            api_version: facts
                .api_version
                .unwrap_or_else(|| panic!("observed rendering scope")),
            mode: self.mode,
        };
        facts.capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::Healthcheck,
            Capability::HealthShell,
            Capability::HealthStartPeriod,
            Capability::HealthDisabled,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: Some(scope.clone()),
        })
        .collect();
        if !uid_slot.current() {
            HEALTH_UID_FAILURE.set("uid_binding_changed");
            panic!("closed health daemon endpoint");
        }
        self.engine = engine;
        self.facts = Some(facts);
        uid
    }

    fn owned_image(&self, image: &Value, id: Option<&str>) -> bool {
        image["Id"]
            .as_str()
            .is_some_and(|actual| image_identifier(actual) && id.is_none_or(|id| id == actual))
            && image["RepoTags"] == json!([self.derived_tag])
            && image["Config"]["Labels"][OWNER] == self.run
            && health_configuration(&image["Config"]["Healthcheck"], 0)
    }

    fn derive_image(&mut self) {
        eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_derive");
        assert_eq!(
            self.api(
                "GET",
                &format!("/v{}/images/{}/json", self.api, self.derived_tag),
                None,
                false
            )
            .0,
            404
        );
        self.cli_create(8);
        let seed = self.ids[8]
            .clone()
            .unwrap_or_else(|| panic!("owned image seed"));
        let (status, before) = self.inspect(&seed, false);
        assert!(
            status == 200 && self.owned(&before, 8, Some(&seed)),
            "seed ownership before commit"
        );
        assert_eq!(before["State"]["Running"], false);
        self.image_attempted = true;
        let output = self.docker(
            &["commit".to_owned(), seed, self.derived_tag.clone()],
            false,
        );
        let id = std::str::from_utf8(&output)
            .unwrap_or_else(|_| panic!("private committed image ID"))
            .trim_end_matches('\n');
        assert!(image_identifier(id), "canonical task-derived image ID");
        let (status, image) = self.api(
            "GET",
            &format!("/v{}/images/{}/json", self.api, self.derived_tag),
            None,
            false,
        );
        assert!(
            status == 200 && self.owned_image(&image, Some(id)),
            "exact derived image health/label/tag"
        );
        self.derived_id = Some(id.to_owned());
        assert!(self.remove_container(8), "exact stopped seed removal");
    }

    fn remove_container(&mut self, index: usize) -> bool {
        let (status, value) = self.inspect(&self.names[index], true);
        if status == 404 {
            return self.ids[index].is_some();
        }
        if status != 200 || !self.owned(&value, index, self.ids[index].as_deref()) {
            return false;
        }
        let id = value["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("owned cleanup ID"))
            .to_owned();
        if self
            .ids
            .iter()
            .enumerate()
            .any(|(other, registered)| other != index && registered.as_deref() == Some(&id))
        {
            return false;
        }
        self.ids[index] = Some(id.clone());
        let (status, immediate) = self.inspect(&id, true);
        if status != 200 || !self.owned(&immediate, index, Some(&id)) {
            return false;
        }
        self.api(
            "DELETE",
            &format!("/v{}/containers/{id}?force=1", self.api),
            None,
            true,
        )
        .0 == 204
            && self.inspect(&id, true).0 == 404
            && self.inspect(&self.names[index], true).0 == 404
    }

    fn remove_image(&mut self) -> bool {
        if !self.image_attempted {
            return true;
        }
        let (status, image) = self.api(
            "GET",
            &format!("/v{}/images/{}/json", self.api, self.derived_tag),
            None,
            true,
        );
        if status == 404 {
            return self.derived_id.is_some();
        }
        if status != 200 || !self.owned_image(&image, self.derived_id.as_deref()) {
            return false;
        }
        let id = image["Id"]
            .as_str()
            .unwrap_or_else(|| panic!("owned image cleanup ID"))
            .to_owned();
        self.derived_id = Some(id.clone());
        let (status, immediate) = self.api(
            "GET",
            &format!("/v{}/images/{id}/json", self.api),
            None,
            true,
        );
        if status != 200 || !self.owned_image(&immediate, Some(&id)) {
            return false;
        }
        self.api(
            "DELETE",
            &format!("/v{}/images/{id}?force=0", self.api),
            None,
            true,
        )
        .0 == 200
    }

    fn cleanup(&mut self) -> bool {
        let mut verified = true;
        for index in 0..self.names.len() {
            if self.attempted[index] {
                verified &= std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.remove_container(index)
                }))
                .unwrap_or(false);
            }
        }
        // Never remove a derived image while any child ownership/removal is uncertain.
        if verified {
            verified &=
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.remove_image()))
                    .unwrap_or(false);
        }
        for _ in 0..2 {
            for index in 0..self.names.len() {
                if self.attempted[index] {
                    verified &= std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.ids[index]
                            .as_ref()
                            .is_some_and(|id| self.inspect(id, true).0 == 404)
                            && self.inspect(&self.names[index], true).0 == 404
                    }))
                    .unwrap_or(false);
                }
            }
            if self.image_attempted {
                verified &= std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.derived_id.as_ref().is_some_and(|id| {
                        self.api(
                            "GET",
                            &format!("/v{}/images/{id}/json", self.api),
                            None,
                            true,
                        )
                        .0 == 404
                    }) && self
                        .api(
                            "GET",
                            &format!("/v{}/images/{}/json", self.api, self.derived_tag),
                            None,
                            true,
                        )
                        .0
                        == 404
                }))
                .unwrap_or(false);
            }
        }
        self.cleaned = verified;
        verified
    }

    fn observe_pair(&mut self, case: usize) -> Value {
        match case {
            0 => eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_grace_positive"),
            1 => eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_period_zero"),
            2 => eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_inherited_failure"),
            3 => eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_disabled"),
            _ => panic!("closed health case index"),
        }
        let first = 2 * case;
        self.cli_create(first);
        self.rendered_create(first + 1);
        let started = [self.start(first), self.start(first + 1)];
        let mut records = Vec::new();
        let gap = Instant::now();
        if case == 3 {
            for (offset, started_at) in started.iter().enumerate() {
                let value = self.sample(first + offset);
                assert_eq!(value["State"]["StartedAt"], started_at.as_str());
                assert!(
                    value["State"].get("Health").is_none_or(Value::is_null),
                    "disabled control has no health state"
                );
                self.exec(first + offset, "test ! -e /tmp/dl-health-attempt");
            }
            assert!(
                self.remaining() > Duration::from_secs(49),
                "disabled observation cleanup reserve"
            );
            std::thread::sleep(Duration::from_secs(3));
        }
        for (offset, started_at) in started.iter().enumerate() {
            let index = first + offset;
            let start_ns = timestamp_ns(started_at).unwrap_or_else(|| panic!("bound actual start"));
            let mut record = json!({"role":if offset == 0 { "oracle" } else { "rendered" },
                "id":self.ids[index], "name":self.names[index], "owner":self.run, "image":self.image_for(index),
                "labels":"passed", "health_config":"passed", "running":"passed", "started_at":started_at,
                "initial_state":"disabled", "initial_streak":0, "initial_attempts":[],
                "recovery_attempt":null, "recovery":"not_applicable", "regression":"not_applicable",
                "regression_attempts":[], "regression_streak":0, "regression_observed_at":null, "health_sentinel":"absent",
                "disabled_gap_ns":null, "cleanup":"absent"});
            if case == 3 {
                let value = self.sample(index);
                assert_eq!(value["State"]["StartedAt"], started_at.as_str());
                assert!(
                    value["State"].get("Health").is_none_or(Value::is_null),
                    "disabled still has no health state"
                );
                self.exec(index, "test ! -e /tmp/dl-health-attempt");
                record["disabled_test"] = value["Config"]["Healthcheck"]["Test"].clone();
                record["disabled_gap_ns"] = json!(
                    u64::try_from(gap.elapsed().as_nanos())
                        .unwrap_or_else(|_| panic!("bounded disabled interval"))
                );
            } else {
                let state = if case == 0 { "starting" } else { "unhealthy" };
                let upper = (case == 0).then_some(start_ns + 20 * u128::from(SECOND));
                let (initial, failures) = self.wait_health(
                    index,
                    started_at,
                    HealthExpectation {
                        state,
                        exit: 1,
                        lower: start_ns,
                        upper,
                        count: 2,
                    },
                );
                self.exec(index, "test -e /tmp/dl-health-attempt");
                let last_failure = timestamp_ns(
                    failures[1]["end"]
                        .as_str()
                        .unwrap_or_else(|| panic!("completed initial failure")),
                )
                .unwrap_or_else(|| panic!("bound failure completion"));
                record["initial_state"] = json!(state);
                record["initial_streak"] = initial["State"]["Health"]["FailingStreak"].clone();
                record["initial_attempts"] = json!(failures);
                record["health_sentinel"] = json!("present");
                assert!(
                    last_failure >= start_ns,
                    "initial failure actual completion"
                );
            }
            records.push(record);
        }
        if case < 2 {
            // Paired stage barriers preserve both roles' authored twenty-second
            // window; do not finish one lifecycle while the other waits unready.
            for index in first..first + 2 {
                self.exec(index, "touch /tmp/dl-health-ready");
            }
            let mut recovered = Vec::new();
            for (offset, started_at) in started.iter().enumerate() {
                let lower = timestamp_ns(
                    records[offset]["initial_attempts"][1]["end"]
                        .as_str()
                        .unwrap_or_else(|| panic!("observed initial failure")),
                )
                .unwrap_or_else(|| panic!("failure bound"));
                let start_ns =
                    timestamp_ns(started_at).unwrap_or_else(|| panic!("actual process start"));
                let (_, successes) = self.wait_health(
                    first + offset,
                    started_at,
                    HealthExpectation {
                        state: "healthy",
                        exit: 0,
                        lower,
                        upper: (case == 0).then_some(start_ns + 20 * u128::from(SECOND)),
                        count: 1,
                    },
                );
                records[offset]["recovery_attempt"] = successes[0].clone();
                records[offset]["recovery"] = json!("healthy");
                recovered.push(
                    timestamp_ns(
                        successes[0]["end"]
                            .as_str()
                            .unwrap_or_else(|| panic!("actual recovery log")),
                    )
                    .unwrap_or_else(|| panic!("recovery completion bound")),
                );
            }
            for index in first..first + 2 {
                self.exec(index, "rm /tmp/dl-health-ready");
            }
            for (offset, started_at) in started.iter().enumerate() {
                let start_ns =
                    timestamp_ns(started_at).unwrap_or_else(|| panic!("bound regression start"));
                let upper = (case == 0).then_some(start_ns + 20 * u128::from(SECOND));
                let (unhealthy, regressions) = self.wait_health(
                    first + offset,
                    started_at,
                    HealthExpectation {
                        state: "unhealthy",
                        exit: 1,
                        lower: recovered[offset],
                        upper,
                        count: 2,
                    },
                );
                let (status, clock) = self.api("GET", &format!("/v{}/info", self.api), None, false);
                assert_eq!(status, 200);
                let observed_at = clock["SystemTime"]
                    .as_str()
                    .unwrap_or_else(|| panic!("actual Engine observation clock"));
                let observed_ns = timestamp_ns(observed_at)
                    .unwrap_or_else(|| panic!("Engine observation clock bound"));
                let last_end = timestamp_ns(
                    regressions[1]["end"]
                        .as_str()
                        .unwrap_or_else(|| panic!("completed regression log")),
                )
                .unwrap_or_else(|| panic!("regression end clock"));
                assert!(
                    observed_ns >= last_end && upper.is_none_or(|upper| observed_ns < upper),
                    "actual unhealthy observation before authored grace ends"
                );
                records[offset]["regression"] = json!("unhealthy");
                records[offset]["regression_attempts"] = json!(regressions);
                records[offset]["regression_streak"] =
                    unhealthy["State"]["Health"]["FailingStreak"].clone();
                records[offset]["regression_observed_at"] = json!(observed_at);
            }
        }
        // Never continue the independent next case after a failed observation/removal.
        assert!(
            self.remove_container(first) && self.remove_container(first + 1),
            "owned completed pair removal"
        );
        json!({"case":CASES[case], "wire":"passed", "containers":records})
    }

    fn proof(&self, cases: &[Value]) -> Value {
        assert!(
            self.cleaned && cases.len() == 4 && self.ids.iter().all(Option::is_some),
            "complete verified health proof"
        );
        json!({"schema_version":2, "kind":"dockerlens-native-health-metadata-proof", "contract":"health-metadata-v2",
            "candidate_sha":self.candidate, "lane":self.lane, "engine_release":self.engine, "rendering_api":self.api,
            "acquisition_api":if self.lane.starts_with("debian11-") { "1.41" } else { "1.49" },
            "daemon_mode":if self.mode == DaemonMode::Rootless { "rootless" } else { "rootful" },
            "base_image":self.base, "base_health_start_period_ns":0,
            "debian_package":if self.lane.starts_with("debian11-") { Some("20.10.5+dfsg1-1+deb11u2") } else { None },
            "run_id":self.run, "cleanup":"absent", "shapes":SHAPES, "cases":cases,
            "derived_image":{"id":self.derived_id, "tag":self.derived_tag, "owner":self.run, "configured":"passed", "cleanup":"absent"},
            "seed_container":{"id":self.ids[8], "name":self.names[8], "owner":self.run, "image":self.base, "cleanup":"absent"}})
    }
}

impl Drop for HealthRun {
    fn drop(&mut self) {
        if self.owns_drop_cleanup() {
            let clean = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.cleanup()))
                .unwrap_or(false);
            if !clean {
                eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_cleanup_unverified");
            }
        }
    }
}

impl HealthRun {
    fn owns_drop_cleanup(&self) -> bool {
        !self.cleaned && !self.cleanup_delegated
    }
}

const PRIVATE_PROOF_LIMIT: usize = 16 * 1024;
const MAX_PRIVATE_PROOF_LIMIT: usize = 512 * 1024;

fn private_proof_bytes(proof: &Value, max_bytes: usize) -> Vec<u8> {
    assert!(
        (1..=MAX_PRIVATE_PROOF_LIMIT).contains(&max_bytes),
        "reviewed private proof bound"
    );
    let bytes = serde_json::to_vec(proof).unwrap_or_else(|_| panic!("private proof encoding"));
    assert!(
        !bytes.is_empty() && bytes.len() <= max_bytes,
        "bounded private proof"
    );
    bytes
}

#[test]
fn private_proof_payload_limits_preserve_default_and_reject_overflow() {
    for bound in [PRIVATE_PROOF_LIMIT, MAX_PRIVATE_PROOF_LIMIT] {
        let exact = json!("x".repeat(bound - 2));
        assert_eq!(private_proof_bytes(&exact, bound).len(), bound);
        let oversized = json!("x".repeat(bound - 1));
        assert!(std::panic::catch_unwind(|| private_proof_bytes(&oversized, bound)).is_err());
    }
    let old_overflow = json!("x".repeat(PRIVATE_PROOF_LIMIT - 1));
    assert!(
        std::panic::catch_unwind(|| private_proof_bytes(&old_overflow, PRIVATE_PROOF_LIMIT))
            .is_err()
    );
    for bound in [0, MAX_PRIVATE_PROOF_LIMIT + 1, usize::MAX] {
        assert!(std::panic::catch_unwind(|| private_proof_bytes(&json!({}), bound)).is_err());
    }
    for value in [json!("é"), json!("\n")] {
        assert_eq!(private_proof_bytes(&value, 4).len(), 4);
        assert!(std::panic::catch_unwind(|| private_proof_bytes(&value, 3)).is_err());
    }
}

struct ProofTarget {
    directory: PathBuf,
    path: PathBuf,
    held: File,
    filename: &'static str,
}

impl ProofTarget {
    fn new() -> Self {
        Self::new_for("NATIVE_HEALTH_METADATA_PROOF_PATH", "health-metadata.json")
    }

    fn new_for(path_key: &str, filename: &'static str) -> Self {
        let directory = PathBuf::from(required("NATIVE_CAPTURE_DIR"));
        let path = PathBuf::from(required(path_key));
        assert!(
            directory.is_absolute()
                && directory.canonicalize().is_ok_and(|real| real == directory)
                && path == directory.join(filename),
            "exact private proof location"
        );
        assert!(
            fs::symlink_metadata(&path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "exclusive new proof"
        );
        let held = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&directory)
            .unwrap_or_else(|_| panic!("held private proof directory"));
        let target = Self {
            directory,
            path,
            held,
            filename,
        };
        target.check();
        target
    }

    fn check(&self) {
        let held = self
            .held
            .metadata()
            .unwrap_or_else(|_| panic!("private directory metadata"));
        let named = fs::symlink_metadata(&self.directory)
            .unwrap_or_else(|_| panic!("private directory identity"));
        let uid = fs::metadata("/proc/self")
            .unwrap_or_else(|_| panic!("native process owner"))
            .uid();
        assert!(
            held.is_dir()
                && named.is_dir()
                && held.uid() == uid
                && held.mode() & 0o777 == 0o700
                && held.dev() == named.dev()
                && held.ino() == named.ino()
                && self
                    .directory
                    .canonicalize()
                    .is_ok_and(|real| real == self.directory),
            "stable private proof ancestry"
        );
    }

    fn publish(&self, proof: &Value) {
        self.publish_bounded(proof, PRIVATE_PROOF_LIMIT);
    }

    fn publish_bounded(&self, proof: &Value, max_bytes: usize) {
        self.publish_with_cutoff(proof, max_bytes, None);
    }

    fn publish_before(&self, proof: &Value, cutoff: Instant) {
        self.publish_with_cutoff(proof, PRIVATE_PROOF_LIMIT, Some(cutoff));
    }

    fn publish_with_cutoff(&self, proof: &Value, max_bytes: usize, cutoff: Option<Instant>) {
        let check_deadline = || {
            assert!(
                cutoff.is_none_or(|deadline| Instant::now() < deadline),
                "private proof publication deadline"
            );
        };
        self.check();
        let bytes = private_proof_bytes(proof, max_bytes);
        let relative = PathBuf::from(format!(
            "/proc/self/fd/{}/{}",
            std::os::fd::AsRawFd::as_raw_fd(&self.held),
            self.filename
        ));
        check_deadline();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&relative)
            .unwrap_or_else(|_| panic!("exclusive private proof publication"));
        let identity = file
            .metadata()
            .unwrap_or_else(|_| panic!("new proof identity"));
        let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            file.write_all(&bytes)
                .unwrap_or_else(|_| panic!("complete private proof write"));
            file.sync_all()
                .unwrap_or_else(|_| panic!("private proof sync"));
            self.check();
            let named = fs::symlink_metadata(&self.path)
                .unwrap_or_else(|_| panic!("published proof identity"));
            assert!(
                named.is_file()
                    && named.dev() == identity.dev()
                    && named.ino() == identity.ino()
                    && named.nlink() == 1
                    && named.uid() == identity.uid()
                    && named.mode() & 0o777 == 0o600
                    && named.len()
                        == u64::try_from(bytes.len()).unwrap_or_else(|_| panic!("proof size")),
                "exclusive stable private proof"
            );
            check_deadline();
        }))
        .is_ok();
        if !passed
            && fs::symlink_metadata(&relative).is_ok_and(|named| {
                named.is_file() && named.dev() == identity.dev() && named.ino() == identity.ino()
            })
        {
            fs::remove_file(&relative).unwrap_or_else(|_| panic!("partial owned proof removal"));
        }
        assert!(passed, "private health proof publication failed");
    }
}

#[test]
#[ignore = "requires the isolated exact-version native Engine harness"]
fn live_health_metadata_matches_engine() {
    crate::native_profile::require_current();
    let target = ProofTarget::new();
    let mut run = HealthRun::new();
    let mut cases = Vec::new();
    let diagnose_context = run.lane == "debian11-rootless";
    if diagnose_context {
        HEALTH_UID_FAILURE.set("assertion");
        MemoryContextTrace::begin();
    }
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run.context();
        MemoryContextTrace::take();
        run.derive_image();
        for case in 0..4 {
            cases.push(run.observe_pair(case));
        }
    }))
    .is_ok();
    if !passed && let Some(trace) = MemoryContextTrace::take() {
        eprintln!("{}", trace.health_failure_line());
    }
    eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_cleanup");
    let cleaned =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run.cleanup())).unwrap_or(false);
    assert!(
        passed && cleaned && run.remaining() > Duration::from_secs(1),
        "closed native health assertions and cleanup required"
    );
    target.publish(&run.proof(&cases));
    eprintln!("DOCKERLENS_NATIVE_CHECK: health_metadata_evidence");
}

#[test]
fn memory_guest_site_rejects_every_second_family_occurrence() {
    for error in [
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\nnotice: DOCKERLENS_NATIVE_MEMORY_GUEST: site=clock\n".as_slice(),
        b"notice: DOCKERLENS_NATIVE_MEMORY_GUEST: site=clock\nDOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\n",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\nDOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\n",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events DOCKERLENS_NATIVE_MEMORY_GUEST: site=clock\n",
        b"notice: DOCKERLENS_NATIVE_MEMORY_GUEST DOCKERLENS_NATIVE_MEMORY_GUEST\nDOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\n",
    ] {
        assert_eq!(MemoryContextTrace::guest_site(error), None);
    }
}

#[test]
fn memory_guest_site_requires_a_complete_exact_line_and_known_site() {
    assert_eq!(
        MemoryContextTrace::guest_site(
            b"notice: \xff\nDOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\nmore noise\n"
        ),
        Some("node_events")
    );
    assert_eq!(
        MemoryContextTrace::guest_site(b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=clock\n"),
        Some("clock")
    );
    for error in [
        b"ordinary stderr\n".as_slice(),
        b"notice: DOCKERLENS_NATIVE_MEMORY_GUEST: site=clock\n",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\ntruncated",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=\n",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\r\n",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events extra\n",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=bridge_refused\n",
        b"DOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\nnoise\0\n",
    ] {
        assert_eq!(MemoryContextTrace::guest_site(error), None);
    }
}

#[test]
fn memory_guest_site_checks_the_entire_retained_stderr() {
    let line = b"\nDOCKERLENS_NATIVE_MEMORY_GUEST: site=node_events\n";
    let mut error = vec![b'x'; 8192 - line.len()];
    error.extend_from_slice(line);
    assert_eq!(MemoryContextTrace::guest_site(&error), Some("node_events"));
    let embedded = b"notice: DOCKERLENS_NATIVE_MEMORY_GUEST\n";
    error[..embedded.len()].copy_from_slice(embedded);
    assert_eq!(MemoryContextTrace::guest_site(&error), None);
}

#[test]
fn health_metadata_configuration_and_clock_controls_reject_mismatched_shell_and_period() {
    let health = json!({"Test":["CMD-SHELL",HEALTH], "Interval":SECOND, "Timeout":SECOND, "Retries":2, "StartPeriod":20 * SECOND});
    assert!(health_configuration(&health, 20 * SECOND));
    let mut exec = health.clone();
    exec["Test"] = json!(["CMD", "true"]);
    assert!(!health_configuration(&exec, 20 * SECOND));
    assert!(!health_configuration(&health, 0));
    assert_eq!(image_start_period(&json!({"Config":{}})), Some(0));
    assert_eq!(
        image_start_period(&json!({"Config":{"Healthcheck":{"StartPeriod":0}}})),
        Some(0)
    );
    assert_eq!(
        image_start_period(&json!({"Config":{"Healthcheck":{"StartPeriod":20 * SECOND}}})),
        Some(20 * SECOND)
    );
    assert_eq!(timestamp_ns("1970-01-01T00:00:00.000000001Z"), Some(1));
    for invalid in [
        "0001-01-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-10-07T00:00:60Z",
        "2026-10-07T00:00:00+00:00",
    ] {
        assert!(timestamp_ns(invalid).is_none());
    }
}

#[test]
fn health_metadata_api_controls_keep_advertised_and_requested_dimensions_separate() {
    let major = NonZeroU16::new(1).unwrap_or_else(|| panic!("control API major"));
    let debian = ApiVersion::new(major, 41);
    let advertised = ApiVersion::new(major, 56);
    let acquisition = ApiVersion::new(major, 49);
    assert!(api_dimensions_match(
        Some(debian),
        &[debian, debian],
        debian,
        debian
    ));
    assert!(api_dimensions_match(
        Some(advertised),
        &[acquisition, acquisition],
        advertised,
        acquisition
    ));
    assert!(!api_dimensions_match(
        Some(acquisition),
        &[acquisition],
        advertised,
        acquisition
    ));
    assert!(!api_dimensions_match(
        Some(advertised),
        &[advertised],
        advertised,
        acquisition
    ));
    assert!(!api_dimensions_match(
        Some(advertised),
        &[],
        advertised,
        acquisition
    ));
    assert!(!api_dimensions_match(
        Some(advertised),
        &[acquisition, advertised],
        advertised,
        acquisition
    ));
}

#[test]
fn health_metadata_attempt_controls_require_completed_distinct_start_bound_failures() {
    let start = "2026-10-07T00:00:00Z";
    let value = json!({"State":{"StartedAt":start, "Health":{"Log":[
        {"Start":"2026-10-07T00:00:05Z", "End":"2026-10-07T00:00:05.001Z", "ExitCode":1},
        {"Start":"2026-10-07T00:00:10Z", "End":"2026-10-07T00:00:10.001Z", "ExitCode":1}]}}});
    let bound = timestamp_ns(start).unwrap_or_else(|| panic!("control timestamp"));
    assert_eq!(
        completed_attempts(
            &value,
            start,
            1,
            bound,
            Some(bound + 20 * u128::from(SECOND))
        )
        .len(),
        2
    );
    assert_eq!(
        completed_attempts(
            &value,
            start,
            1,
            bound,
            Some(bound + 10 * u128::from(SECOND))
        )
        .len(),
        1
    );
    let mut duplicate = value.clone();
    duplicate["State"]["Health"]["Log"][1] = duplicate["State"]["Health"]["Log"][0].clone();
    assert!(
        std::panic::catch_unwind(|| completed_attempts(&duplicate, start, 1, bound, None)).is_err()
    );
    let mut unstarted = value;
    unstarted["State"]["StartedAt"] = json!("0001-01-01T00:00:00Z");
    assert!(
        std::panic::catch_unwind(|| completed_attempts(&unstarted, start, 1, bound, None)).is_err()
    );
}

#[test]
fn health_metadata_exhausted_work_budget_preserves_authenticated_cleanup_capacity() {
    let mut calls = MAX_CALLS - CLEANUP_CALLS;
    let mut bytes = MAX_BYTES - CLEANUP_BYTES;
    assert!(!capture_room(calls, bytes, false));
    // One owned inspect, immutable revalidation, ID-only delete, ID/name404,
    // and two final ID/name404 rounds; no budget reset or anonymous removal.
    for _step in [
        "owned_name",
        "owned_id",
        "delete_id",
        "id404",
        "name404",
        "id404",
        "name404",
        "id404",
        "name404",
    ] {
        assert!(capture_room(calls, bytes, true));
        calls += 1;
        bytes += 8192 + 2048;
        assert!(!capture_room(calls, bytes, false));
    }
    assert!(calls <= MAX_CALLS && bytes <= MAX_BYTES);
    assert!(!capture_room(MAX_CALLS, bytes, true));
    assert!(!capture_room(calls, MAX_BYTES, true));
}

// Selector 26's finite operation context. Other selectors have no active scope.
mod kernel_wait {
    use super::HealthRun;
    use std::cell::Cell;
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    #[derive(Clone, Copy)]
    pub(super) enum Operation {
        Absence,
        Create,
        BindInspect,
        Start,
        RunningInspect,
        Observe,
        StableInspect,
    }

    impl Operation {
        fn name(self) -> &'static str {
            match self {
                Self::Absence => "absence",
                Self::Create => "create",
                Self::BindInspect => "bind_inspect",
                Self::Start => "start",
                Self::RunningInspect => "running_inspect",
                Self::Observe => "observe",
                Self::StableInspect => "stable_inspect",
            }
        }

        fn route(self, oracle: bool) -> &'static str {
            match self {
                Self::Create if oracle => "cli",
                Self::Observe => "cli",
                _ => "http",
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Active {
        Idle,
        Armed(usize, Operation),
        HttpStart { owner: usize, slot: usize },
        Suppressed,
    }

    thread_local! {
        static COMMAND: Cell<Active> = const { Cell::new(Active::Idle) };
    }

    pub(super) struct Scope(bool);

    impl Scope {
        pub(super) fn enter(lane: &str, slot: usize, operation: Operation) -> Self {
            if lane != "upstream-rootless" || slot >= 14 || matches!(operation, Operation::Start) {
                return Self(false);
            }
            Self::activate(Active::Armed(slot, operation))
        }

        pub(super) fn http_start(run: &HealthRun, slot: usize) -> Self {
            if run.lane != "upstream-rootless" || slot >= 14 {
                return Self(false);
            }
            Self::activate(Active::HttpStart {
                owner: std::ptr::from_ref(run).addr(),
                slot,
            })
        }

        fn activate(command: Active) -> Self {
            COMMAND.with(|cell| {
                let owner = matches!(cell.get(), Active::Idle);
                cell.set(if owner { command } else { Active::Suppressed });
                Self(owner)
            })
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            if self.0 {
                COMMAND.with(|cell| cell.set(Active::Idle));
            }
        }
    }

    // Kernel START is HTTP for both creation roles. Arm only the exact
    // owned START result at its waited guard, never a neighboring inspect.
    pub(super) fn arm_http_start(
        run: &HealthRun,
        method: &str,
        path: &str,
        has_body: bool,
        cleanup: bool,
    ) {
        if method != "POST" || has_body || cleanup {
            return;
        }
        COMMAND.with(|cell| {
            let Active::HttpStart { owner, slot } = cell.get() else {
                return;
            };
            if owner == std::ptr::from_ref(run).addr()
                && run
                    .ids
                    .get(slot)
                    .and_then(Option::as_deref)
                    .is_some_and(|id| {
                        path.strip_prefix("/v")
                            .and_then(|path| path.strip_prefix(&run.api))
                            .and_then(|path| path.strip_prefix("/containers/"))
                            .and_then(|path| path.strip_prefix(id))
                            == Some("/start")
                    })
            {
                cell.set(Active::Armed(slot, Operation::Start));
            }
        });
    }

    #[cfg(test)]
    pub(super) fn armed_start() -> Option<(usize, &'static str)> {
        COMMAND.with(|cell| match cell.get() {
            Active::Armed(slot, Operation::Start) => {
                Some((slot, Operation::Start.route(slot.is_multiple_of(2))))
            }
            _ => None,
        })
    }

    pub(super) fn observe(status: ExitStatus, stderr_empty: bool) {
        let Some((slot, operation)) = COMMAND.with(|cell| {
            let Active::Armed(slot, operation) = cell.get() else {
                return None;
            };
            cell.set(Active::Suppressed);
            Some((slot, operation))
        }) else {
            return;
        };
        // Refuse the timer's reserved or ambiguous exit statuses. Any signal
        // belongs only to the waited process; it says nothing about inner work.
        let (termination, code) = match (status.code(), status.signal()) {
            (Some(code @ 1..=255), None) if !matches!(code, 124..=127 | 137) => ("exit", code),
            (None, Some(signal @ 1..=64)) => ("signal", signal),
            _ => return,
        };
        let oracle = slot.is_multiple_of(2);
        let role = if oracle { "oracle" } else { "rendered" };
        let op = operation.name();
        let route = operation.route(oracle);
        let stderr = if stderr_empty {
            "empty"
        } else {
            "unclassified"
        };
        let _ = writeln!(
            std::io::stderr(),
            "DOCKERLENS_NATIVE_KERNEL_WAIT: slot={slot} role={role} op={op} route={route} termination={termination} code={code} stderr={stderr}"
        );
    }
}
