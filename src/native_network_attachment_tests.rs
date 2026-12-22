//! Independent, test-only network-attachments-v1 proof. Product rendering stays inert.
use crate::acquisition::{Endpoint, Limits, NativeId, Selector, acquire};
use crate::decoder::decode_capture;
use crate::evidence::CaptureRoute;
use crate::native_daemon_uid::{UidOracle, UidSlot};
use crate::observation::ResourceRef;
use crate::target::{
    Argument, ContainerIntent, ContainerLabel, ContainerSettings, DockerApiRenderer, DockerPlanner,
    ImageCommand, ImageReference, NetworkAlias, NetworkAttachmentIntent, NetworkCreate,
    NetworkIntent, NetworkLabel, NetworkRole, NetworkSource, Planner, Renderer, TargetIdentity,
    TargetIntent, TargetResource,
};
use crate::version::{
    ApiVersion, Capability, CapabilityFact, CapabilityScope, CapabilityState, DaemonFacts,
    DaemonMode, FactProvenance, ValidatedCapabilities,
};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

macro_rules! assert_eq {
    ($left:expr, $right:expr $(,)?) => {
        assert!(&$left == &$right, "closed attachment equality failed")
    };
}
#[path = "native_network_rich_tests.rs"]
pub(super) mod rich;

const OWNER: &str = "io.dockerlens.native-run";
const CONTRACT: &str = "network-attachments-v1";
const SLOTS: [&str; 5] = [
    "primary_network",
    "secondary_network",
    "server",
    "primary_peer",
    "secondary_peer",
];
const SHAPES: [&str; 4] = [
    "NetworkCreateLabels",
    "NetworkPrimaryAliases",
    "NetworkSecondaryAliases",
    "NetworkSecondaryConnect",
];
const CANARY: &str = "network-attachments-canary";
const SERVER: &str = "printf network-attachments-canary >/tmp/index.html; httpd -f -p 8080 -h /tmp";
const PEER: &str = "sleep 160";
const SPECIAL: &str = "Grüße \"quoted\" \\ path\nline";
const OUTPUT_BUDGET: usize = 4 * 1024 * 1024;

// Diagnostic state is separate from resource/uncertainty state. These tokens
// identify the boundary being checked, never a reconstructed panic reason.
macro_rules! diagnostic_tokens {
    ($name:ident { $($variant:ident => $token:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum $name { $($variant),+ }
        impl $name {
            fn token(self) -> &'static str {
                match self { $(Self::$variant => $token),+ }
            }
        }
    };
}
diagnostic_tokens!(DiagnosticRole { Context => "context", Oracle => "oracle", Rendered => "rendered" });
diagnostic_tokens!(WorkStage {
    OuterContext => "outer_context", EngineVersion => "engine_version", Package => "package",
    ClientVersion => "client_version", EngineInfo => "engine_info", ClientInfo => "client_info",
    DaemonMode => "daemon_mode", Acquisition => "acquisition", RequestPlan => "request_plan",
    PrimaryNetworkCreate => "primary_network_create", SecondaryNetworkCreate => "secondary_network_create",
    NetworkLabels => "network_labels", ServerCreate => "server_create", ServerStart => "server_start",
    PrimaryReadback => "primary_readback", SecondaryConnect => "secondary_connect",
    ConnectedReadback => "connected_readback", PrimaryPeerCreate => "primary_peer_create",
    PrimaryPeerStart => "primary_peer_start", SecondaryPeerCreate => "secondary_peer_create",
    SecondaryPeerStart => "secondary_peer_start", TopologyReadback => "topology_readback",
    PrimaryPeerOwnership => "primary_peer_ownership", PrimaryResolver => "primary_resolver",
    PrimaryUniqueDns => "primary_unique_dns", PrimarySharedDns => "primary_shared_dns",
    PrimaryUniqueHttp => "primary_unique_http", PrimarySharedHttp => "primary_shared_http",
    PrimaryDirectHttp => "primary_direct_http", SecondaryPeerOwnership => "secondary_peer_ownership",
    SecondaryResolver => "secondary_resolver", SecondaryUniqueDns => "secondary_unique_dns",
    SecondarySharedDns => "secondary_shared_dns", SecondaryUniqueHttp => "secondary_unique_http",
    SecondarySharedHttp => "secondary_shared_http", SecondaryDirectHttp => "secondary_direct_http",
    FinalReadback => "final_readback", RoleRecord => "role_record", OuterReadback => "outer_readback"
});
diagnostic_tokens!(CleanupOrigin { Role => "role", Terminal => "terminal", Drop => "drop" });
diagnostic_tokens!(CleanupOperation {
    OuterOwnership => "outer_ownership", Inspect => "inspect", Status => "status",
    Ownership => "ownership", Delete => "delete", NameAbsence => "name_absence", IdAbsence => "id_absence"
});
diagnostic_tokens!(DiagnosticSlot {
    None => "none", PrimaryNetwork => "primary_network", SecondaryNetwork => "secondary_network",
    OrdinaryNetwork => "ordinary_network",
    Server => "server", PrimaryPeer => "primary_peer", SecondaryPeer => "secondary_peer"
});

enum EffectSide {
    Primary,
    Secondary,
}
impl EffectSide {
    fn stages(self) -> [WorkStage; 7] {
        match self {
            Self::Primary => [
                WorkStage::PrimaryPeerOwnership,
                WorkStage::PrimaryResolver,
                WorkStage::PrimaryUniqueDns,
                WorkStage::PrimarySharedDns,
                WorkStage::PrimaryUniqueHttp,
                WorkStage::PrimarySharedHttp,
                WorkStage::PrimaryDirectHttp,
            ],
            Self::Secondary => [
                WorkStage::SecondaryPeerOwnership,
                WorkStage::SecondaryResolver,
                WorkStage::SecondaryUniqueDns,
                WorkStage::SecondarySharedDns,
                WorkStage::SecondaryUniqueHttp,
                WorkStage::SecondarySharedHttp,
                WorkStage::SecondaryDirectHttp,
            ],
        }
    }
}

impl DiagnosticRole {
    fn resource(role: &str) -> Self {
        match role {
            "oracle" => Self::Oracle,
            "rendered" => Self::Rendered,
            _ => unreachable!("closed attachment diagnostic role"),
        }
    }
}
impl DiagnosticSlot {
    fn resource(slot: &str) -> Self {
        match slot {
            "primary_network" => Self::PrimaryNetwork,
            "secondary_network" => Self::SecondaryNetwork,
            "ordinary_network" => Self::OrdinaryNetwork,
            "server" => Self::Server,
            "primary_peer" => Self::PrimaryPeer,
            "secondary_peer" => Self::SecondaryPeer,
            _ => unreachable!("closed attachment diagnostic slot"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WorkSite {
    role: DiagnosticRole,
    stage: WorkStage,
}
impl WorkSite {
    fn write(self, output: &mut impl Write) -> std::io::Result<()> {
        writeln!(
            output,
            "DOCKERLENS_NATIVE_ATTACHMENT_WORK: role={} stage={}",
            self.role.token(),
            self.stage.token()
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CleanupSite {
    origin: CleanupOrigin,
    role: DiagnosticRole,
    operation: CleanupOperation,
    slot: DiagnosticSlot,
}
impl CleanupSite {
    fn write(self, output: &mut impl Write) -> std::io::Result<()> {
        writeln!(
            output,
            "DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: origin={} role={} operation={} slot={}",
            self.origin.token(),
            self.role.token(),
            self.operation.token(),
            self.slot.token()
        )
    }
}

const RENDERED_SERVER_DELETE: CleanupSite = CleanupSite {
    origin: CleanupOrigin::Role,
    role: DiagnosticRole::Rendered,
    operation: CleanupOperation::Delete,
    slot: DiagnosticSlot::Server,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RenderedDeleteFailure {
    PreIo,
    Capture,
    Exit(u8),
    Signal(u8),
    MalformedHttp,
    Http(u16),
    Unknown,
}
impl RenderedDeleteFailure {
    fn after_capture(status: std::process::ExitStatus) -> Self {
        if status.success() {
            Self::MalformedHttp
        } else if let Some(code) = status.code().and_then(|code| u8::try_from(code).ok()) {
            Self::Exit(code)
        } else if let Some(signal) = status.signal().filter(|signal| (1..=64).contains(signal)) {
            Self::Signal(signal as u8)
        } else {
            Self::Unknown
        }
    }

    fn after_http(code: u16, suffix: &[u8]) -> Option<Self> {
        if code == 204 {
            None
        } else if suffix.len() != 3 || !suffix.iter().all(u8::is_ascii_digit) {
            Some(Self::MalformedHttp)
        } else if (100..=599).contains(&code) {
            Some(Self::Http(code))
        } else {
            Some(Self::Unknown)
        }
    }

    fn write(self, output: &mut impl Write) -> std::io::Result<()> {
        write!(
            output,
            "DOCKERLENS_NATIVE_DELETE_DETAIL: origin=role role=rendered operation=delete slot=server "
        )?;
        match self {
            Self::PreIo => writeln!(output, "result=pre_io"),
            Self::Capture => writeln!(output, "result=capture"),
            Self::Exit(code) => writeln!(output, "exit={code}"),
            Self::Signal(signal) => writeln!(output, "signal={signal}"),
            Self::MalformedHttp => writeln!(output, "result=malformed_http"),
            Self::Http(code) => writeln!(output, "http={code}"),
            Self::Unknown => writeln!(output, "result=unknown"),
        }
    }
}

#[derive(Default)]
struct FirstFailures {
    work: Option<WorkSite>,
    cleanup: Option<CleanupSite>,
}
impl FirstFailures {
    fn work_failed(&mut self, site: Option<WorkSite>) -> Option<WorkSite> {
        if self.work.is_some() {
            return None;
        }
        let site = site?;
        self.work = Some(site);
        Some(site)
    }
    fn cleanup_failed(&mut self, site: CleanupSite) -> Option<CleanupSite> {
        if self.cleanup.is_some() {
            return None;
        }
        self.cleanup = Some(site);
        Some(site)
    }
}

fn with_output_capacity<T>(used: usize, stream_cap: usize, start: impl FnOnce() -> T) -> Option<T> {
    if stream_cap == 0 || used.checked_add(stream_cap.checked_mul(2)?)? > OUTPUT_BUDGET {
        return None;
    }
    Some(start())
}

fn required(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("closed attachment harness input missing"))
}
fn canonical(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn pin(value: &str) -> bool {
    value.split_once("@sha256:").is_some_and(|(tag, digest)| {
        tag.contains(':')
            && !tag.contains('@')
            && !tag.bytes().any(|b| b.is_ascii_whitespace())
            && canonical(digest, 64)
    })
}
fn private_stream(mut stream: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    let mut overflow = false;
    let mut chunk = [0; 4096];
    loop {
        let count = stream
            .read(&mut chunk)
            .unwrap_or_else(|_| panic!("closed attachment stream read"));
        if count == 0 {
            break;
        }
        let keep = count.min(limit - data.len());
        data.extend_from_slice(&chunk[..keep]);
        overflow |= keep != count;
    }
    (data, overflow)
}

#[derive(Clone)]
struct Resource {
    role: String,
    slot: String,
    name: String,
    network: bool,
    id: Option<String>,
    live: bool,
    deleted: bool,
}
impl Resource {
    fn new(run: &str, role: &str, slot: &str, rich: bool) -> Self {
        let slots = if rich { &rich::SLOTS } else { &SLOTS };
        assert!(
            matches!(role, "oracle" | "rendered") && slots.contains(&slot),
            "closed attachment role/slot"
        );
        Self {
            role: role.into(),
            slot: slot.into(),
            name: format!("dl-na-{run}-{role}-{}", slot.replace('_', "-")),
            network: slot.ends_with("network"),
            id: None,
            live: false,
            deleted: false,
        }
    }
    fn kind(&self) -> &'static str {
        if self.network {
            "networks"
        } else {
            "containers"
        }
    }
}

// The extended window spends half a second of the existing final-role margin.
const RENDERED_SERVER_DELETE_BOUND: Duration = Duration::from_millis(1500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptureWindow {
    Work,
    Cleanup,
    RenderedServerDelete { tail_calls: usize },
}
impl CaptureWindow {
    fn standard(cleanup: bool) -> Self {
        if cleanup { Self::Cleanup } else { Self::Work }
    }

    fn cleanup_delete(
        rich: bool,
        origin: CleanupOrigin,
        resources: &[Resource],
        index: usize,
    ) -> Self {
        let resource = &resources[index];
        if !rich
            || origin != CleanupOrigin::Role
            || resource.role != "rendered"
            || resource.slot != "server"
            || resource.network
            || !resource.live
            || resource.deleted
            || resource.id.is_none()
        {
            return Self::Cleanup;
        }
        // The loop visits lower indices once. Higher indices have already
        // been attempted, including a peer that may still be live on failure.
        let pending = resources[..index]
            .iter()
            .filter(|item| item.live && !item.deleted)
            .count();
        // Allow both absence rounds for every name and every possible ID,
        // including IDs the remaining ownership inspections may discover.
        Self::RenderedServerDelete {
            tail_calls: 2 * pending + 4 * resources.len(),
        }
    }

    fn curl_seconds(self) -> &'static str {
        match self {
            Self::Work => "2",
            Self::Cleanup => "0.5",
            Self::RenderedServerDelete { .. } => "1",
        }
    }

    fn term_after(self) -> &'static str {
        match self {
            Self::Work => "3s",
            Self::Cleanup => "0.75s",
            Self::RenderedServerDelete { .. } => "1.25s",
        }
    }

    fn admits_spawn(self, remaining: impl FnOnce() -> Duration) -> bool {
        match self {
            Self::RenderedServerDelete { tail_calls } => {
                // Reserve the entire TERM/KILL window even if the request
                // fails, then the original one-second tail and 2s floor.
                remaining()
                    > RENDERED_SERVER_DELETE_BOUND + Duration::from_secs(tail_calls as u64 + 2)
            }
            Self::Work | Self::Cleanup => true,
        }
    }
}

fn rich_disconnect_allowed(
    network: &Resource,
    resources: &[Resource],
    prefix: &str,
    path: &str,
    body: Option<&Value>,
) -> bool {
    network.network
        && network.slot == "secondary_network"
        && network.live
        && !network.deleted
        && network
            .id
            .as_ref()
            .is_some_and(|id| path == format!("{prefix}/networks/{id}/disconnect"))
        && resources.iter().any(|member| {
            !member.network
                && member.role == network.role
                && member.slot == "server"
                && member.live
                && !member.deleted
                && member.id.as_ref().is_some_and(|id| {
                    body.is_some_and(|body| *body == json!({"Container":id,"Force":false}))
                })
        })
}

fn cleanup_reserve(history: usize, outstanding: usize) -> Duration {
    // Each live resource needs ownership + delete; all known ID/name pairs
    // receive two final absence rounds. Standard cleanup calls have a 1s
    // outer bound including KILL grace. The rich rendered server DELETE
    // uses 0.5s of the five-second margin for context and publication.
    Duration::from_secs((2 * outstanding + 4 * history + 5).max(45) as u64)
}

fn exact_acquisition_versions(
    captured: &[ApiVersion],
    decoded: &[ApiVersion],
    expected: ApiVersion,
) -> bool {
    !captured.is_empty() && captured.iter().all(|api| *api == expected) && decoded == [expected]
}

fn first_transport_failure(
    reported: &mut bool,
    cleanup: bool,
    status: &std::process::ExitStatus,
) -> Option<String> {
    if status.success() || *reported {
        return None;
    }
    *reported = true;
    let phase = if cleanup { "cleanup" } else { "work" };
    let context = if let Some(code) = status.code().filter(|code| (1..=255).contains(code)) {
        format!("exit={code}")
    } else if let Some(signal) = status.signal().filter(|signal| (1..=64).contains(signal)) {
        format!("signal={signal}")
    } else {
        "status=unavailable".to_owned()
    };
    Some(format!(
        "DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase={phase} {context}"
    ))
}

struct Run {
    rich: bool,
    token: String,
    lane: String,
    mode: DaemonMode,
    api: String,
    release: String,
    package: String,
    image: String,
    outer_image: String,
    outer_id: String,
    outer_name: String,
    socket: String,
    directory: PathBuf,
    path: PathBuf,
    candidate: String,
    elevated: bool,
    deadline: Instant,
    epoch: SystemTime,
    work_calls: usize,
    work_bytes: usize,
    cleanup_calls: usize,
    cleanup_bytes: usize,
    resources: Vec<Resource>,
    facts: Option<DaemonFacts>,
    context: Value,
    mutation_uncertain: bool,
    cleanup_uncertain: bool,
    transport_failure_reported: bool,
    finished: bool,
    diagnostic_role: DiagnosticRole,
    work_site: Option<WorkSite>,
    cleanup_site: Option<CleanupSite>,
    rendered_delete_failure: Option<RenderedDeleteFailure>,
    first_failures: FirstFailures,
}
impl Run {
    fn new() -> Self {
        Self::new_for(false)
    }

    fn new_for(rich: bool) -> Self {
        let outer_name = required("NATIVE_OUTER_CONTAINER");
        let token = outer_name
            .strip_prefix("dl-native-")
            .unwrap_or_else(|| panic!("closed attachment outer prefix"))
            .to_owned();
        assert!(
            token.len() == 8 && token.bytes().all(|b| b.is_ascii_alphanumeric()),
            "closed attachment run token"
        );
        let lane = required("NATIVE_LANE");
        let api = required("NATIVE_API_VERSION");
        let mode = match required("NATIVE_DAEMON_MODE").as_str() {
            "rootful" => DaemonMode::Rootful,
            "rootless" => DaemonMode::Rootless,
            _ => panic!("closed attachment mode"),
        };
        assert!(
            matches!(lane.as_str(), "debian11-rootful" | "debian11-rootless") && api == "1.41"
                || matches!(lane.as_str(), "upstream-rootful" | "upstream-rootless")
                    && api == "1.56",
            "closed attachment lane/API"
        );
        assert_eq!(lane.ends_with("-rootless"), mode == DaemonMode::Rootless);
        let candidate = required("NATIVE_NETWORK_ATTACHMENT_CANDIDATE_SHA");
        let outer_id = required("NATIVE_OUTER_CONTAINER_ID");
        assert!(
            canonical(&candidate, 40) && canonical(&outer_id, 64),
            "closed attachment exact identities"
        );
        let image = required("NATIVE_FIXTURE_IMAGE");
        let outer_image = required("NATIVE_OUTER_IMAGE");
        assert!(
            pin(&image) && pin(&outer_image),
            "closed attachment immutable images"
        );
        let directory = PathBuf::from(required("NATIVE_CAPTURE_DIR"));
        let (proof_key, filename) = if rich {
            ("NATIVE_NETWORK_RICH_PROOF_PATH", rich::FILENAME)
        } else {
            (
                "NATIVE_NETWORK_ATTACHMENT_PROOF_PATH",
                "network-attachments-v1.json",
            )
        };
        let path = PathBuf::from(required(proof_key));
        assert_eq!(path, directory.join(filename));
        let _ = held_directory(&directory);
        assert!(
            fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "new attachment proof only"
        );
        let socket = required("NATIVE_ENGINE_SOCKET");
        assert_eq!(PathBuf::from(&socket), directory.join("socket/docker.sock"));
        let epoch = UNIX_EPOCH
            + Duration::from_secs(
                required("NATIVE_NETWORK_TEST_DEADLINE_EPOCH")
                    .parse()
                    .unwrap_or_else(|_| panic!("closed attachment cutoff")),
            );
        let remaining = epoch
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            .min(Duration::from_secs(180));
        assert!(
            remaining > Duration::from_secs(60),
            "closed attachment startup reserve"
        );
        let elevated = match required("NATIVE_PODMAN_USE_SUDO").as_str() {
            "0" => false,
            "1" => true,
            _ => panic!("closed attachment privilege selector"),
        };
        Self {
            rich,
            token,
            lane,
            mode,
            api,
            release: required("NATIVE_ENGINE_VERSION"),
            package: required("NATIVE_DOCKER_PACKAGE"),
            image,
            outer_image,
            outer_id,
            outer_name,
            socket,
            directory,
            path,
            candidate,
            elevated,
            deadline: Instant::now() + remaining,
            epoch,
            work_calls: 0,
            work_bytes: 0,
            cleanup_calls: 0,
            cleanup_bytes: 0,
            resources: Vec::new(),
            facts: None,
            context: Value::Null,
            mutation_uncertain: false,
            cleanup_uncertain: false,
            transport_failure_reported: false,
            finished: false,
            diagnostic_role: DiagnosticRole::Context,
            work_site: Some(WorkSite {
                role: DiagnosticRole::Context,
                stage: WorkStage::OuterContext,
            }),
            cleanup_site: None,
            rendered_delete_failure: None,
            first_failures: FirstFailures::default(),
        }
    }
    fn work_stage(&mut self, role: DiagnosticRole, stage: WorkStage) {
        self.diagnostic_role = role;
        self.work_site = Some(WorkSite { role, stage });
    }
    fn cleanup_stage(
        &mut self,
        origin: CleanupOrigin,
        operation: CleanupOperation,
        index: Option<usize>,
    ) {
        let (role, slot) = index.map_or((self.diagnostic_role, DiagnosticSlot::None), |index| {
            let resource = &self.resources[index];
            (
                DiagnosticRole::resource(&resource.role),
                DiagnosticSlot::resource(&resource.slot),
            )
        });
        let site = CleanupSite {
            origin,
            role,
            operation,
            slot,
        };
        self.cleanup_site = Some(site);
        // The attempt's detail expires at the next boundary. Only the first latch can emit it.
        self.rendered_delete_failure =
            (self.rich && self.first_failures.cleanup.is_none() && site == RENDERED_SERVER_DELETE)
                .then_some(RenderedDeleteFailure::PreIo);
    }
    fn record_work_failure(&mut self) {
        if let Some(site) = self.first_failures.work_failed(self.work_site) {
            // Diagnostic I/O failure cannot replace a cause or prevent cleanup.
            let _ = site.write(&mut std::io::stderr().lock());
        }
    }
    fn record_cleanup_failure(&mut self) {
        if let Some(site) = self
            .cleanup_site
            .and_then(|site| self.first_failures.cleanup_failed(site))
        {
            let mut output = std::io::stderr().lock();
            if site.write(&mut output).is_ok()
                && site == RENDERED_SERVER_DELETE
                && let Some(failure) = self.rendered_delete_failure
            {
                let _ = failure.write(&mut output);
            }
        }
    }
    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now()).min(
            self.epoch
                .duration_since(SystemTime::now())
                .unwrap_or_default(),
        )
    }
    fn capture(
        &mut self,
        window: CaptureWindow,
        elevated: bool,
        seconds: u64,
        args: &[String],
        input: Option<&[u8]>,
        cap: usize,
    ) -> std::process::Output {
        let cleanup = window != CaptureWindow::Work;
        if let Some(failure) = &mut self.rendered_delete_failure {
            *failure = RenderedDeleteFailure::Capture;
        }
        let remaining = self.remaining();
        if cleanup {
            assert!(
                remaining > Duration::from_secs(2),
                "attachment cleanup deadline"
            );
            self.cleanup_calls += 1;
            assert!(self.cleanup_calls <= 160, "attachment cleanup call budget");
        } else {
            let outstanding = self.resources.iter().filter(|r| r.live).count();
            assert!(outstanding <= 5, "attachment live resource bound");
            assert!(
                remaining
                    > cleanup_reserve(self.resources.len(), outstanding)
                        + Duration::from_secs(seconds + 1),
                "attachment work cleanup reserve"
            );
            self.work_calls += 1;
            assert!(self.work_calls <= 200, "attachment work call budget");
        }
        let mut command = Command::new(if elevated {
            "sudo"
        } else {
            crate::native_outer_test_command::timeout_program()
        });
        if elevated {
            command.args(["-n", crate::native_outer_test_command::timeout_program()]);
        }
        command.args(["--signal=TERM", "--kill-after=0.25s", window.term_after()]);
        // Work callers request only 2s curl/CLI operations, with a 3s outer
        // bound. KILL grace is 0.25s in every window.
        assert!(seconds <= 3, "closed attachment command bound");
        command
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if input.is_some() {
            command.stdin(Stdio::piped());
        }
        let used = if cleanup {
            self.cleanup_bytes
        } else {
            self.work_bytes
        };
        let mut child = with_output_capacity(used, cap, || {
            assert!(
                window.admits_spawn(|| self.remaining()),
                "rich rendered server deletion cleanup reserve"
            );
            command.spawn()
        })
        .unwrap_or_else(|| panic!("closed attachment output capacity"))
        .unwrap_or_else(|_| panic!("closed attachment command spawn"));
        if let Some(bytes) = input {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(bytes)
                .unwrap_or_else(|_| panic!("closed attachment input write"));
        }
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let out = std::thread::spawn(move || private_stream(stdout, cap));
        let err = std::thread::spawn(move || private_stream(stderr, cap));
        let status = child
            .wait()
            .unwrap_or_else(|_| panic!("closed attachment command wait"));
        let (stdout, out_over) = out
            .join()
            .unwrap_or_else(|_| panic!("closed attachment output join"));
        let (stderr, err_over) = err
            .join()
            .unwrap_or_else(|_| panic!("closed attachment error join"));
        let retained = stdout.len() + stderr.len();
        if cleanup {
            self.cleanup_bytes += retained;
            assert!(
                self.cleanup_bytes <= OUTPUT_BUDGET,
                "attachment cleanup byte budget"
            );
        } else {
            self.work_bytes += retained;
            assert!(
                self.work_bytes <= OUTPUT_BUDGET,
                "attachment work byte budget"
            );
        }
        assert!(!out_over && !err_over, "attachment output overflow");
        std::process::Output {
            status,
            stdout,
            stderr,
        }
    }
    fn podman(&mut self, cleanup: bool, args: &[String]) -> std::process::Output {
        if args.first().is_some_and(|arg| arg == "inspect") {
            let extra = crate::native_outer_test_command::snapshot_extra_calls();
            if cleanup {
                self.cleanup_calls += extra;
                self.cleanup_bytes += extra * 65536;
            } else {
                self.work_calls += extra;
                self.work_bytes += extra * 65536;
            }
        }
        let mut command = crate::native_outer_test_command::prefix();
        command.extend_from_slice(args);
        self.capture(
            CaptureWindow::standard(cleanup),
            self.elevated,
            3,
            &command,
            None,
            64 * 1024,
        )
    }
    fn cli(&mut self, args: &[String], mutation: bool) -> Vec<u8> {
        let previous = self.mutation_uncertain;
        if mutation {
            self.mutation_uncertain = true;
        }
        let mut command = vec![
            "exec".into(),
            self.outer_id.clone(),
            "docker".into(),
            "-H".into(),
            format!("unix://{}", "/dockerlens-native/docker.sock"),
        ];
        command.extend_from_slice(args);
        let output = self.podman(false, &command);
        assert!(
            output.status.success(),
            "attachment CLI completed positive required"
        );
        if mutation {
            self.mutation_uncertain = previous;
        }
        output.stdout
    }
    fn route_allowed(&self, method: &str, path: &str, body: Option<&Value>) -> bool {
        let prefix = format!("/v{}", self.api);
        if method == "GET" && (path == "/version" || path == format!("{prefix}/info")) {
            return true;
        }
        self.resources.iter().any(|r| {
            let keys = std::iter::once(r.name.as_str()).chain(r.id.as_deref());
            if method == "GET"
                && keys.into_iter().any(|key| {
                    path == format!(
                        "{prefix}/{}/{key}{}",
                        r.kind(),
                        if r.network { "" } else { "/json" }
                    )
                })
            {
                return true;
            }
            if method == "DELETE" {
                return r.id.as_ref().is_some_and(|id| {
                    path == format!(
                        "{prefix}/{}/{id}{}",
                        r.kind(),
                        if r.network { "" } else { "?force=1" }
                    )
                });
            }
            if method != "POST" {
                return false;
            }
            if self.rich && rich_disconnect_allowed(r, &self.resources, &prefix, path, body) {
                return true;
            }
            if r.network && path == format!("{prefix}/networks/create") {
                return body.is_some_and(|v| {
                    v["Name"] == r.name && (!self.rich || v["Labels"][OWNER] == self.token)
                });
            }
            if !r.network && path == format!("{prefix}/containers/create?name={}", r.name) {
                return body
                    .is_some_and(|v| v["Labels"][OWNER] == self.token && v["Image"] == self.image);
            }
            if !r.network
                && r.id
                    .as_ref()
                    .is_some_and(|id| path == format!("{prefix}/containers/{id}/start"))
            {
                return body.is_none();
            }
            r.network
                && r.id.is_some()
                && (!self.rich || (r.live && !r.deleted))
                && path == format!("{prefix}/networks/{}/connect", r.name)
                && body.is_some_and(|v| {
                    if self.rich && v.as_object().is_none_or(|fields| fields.len() != 2) {
                        return false;
                    }
                    self.resources.iter().any(|server| {
                        server.role == r.role
                            && (server.slot == "server"
                                || self.rich && server.slot == "primary_peer")
                            && server.id.is_some()
                            && (!self.rich || (server.live && !server.deleted))
                            && v["Container"] == server.name
                            && (!self.rich
                                || r.slot == "secondary_network"
                                    && rich::secondary_connect_matches(
                                        &server.slot,
                                        &v["EndpointConfig"],
                                    )
                                || r.slot == "ordinary_network"
                                    && rich::ordinary_connect_matches(
                                        &server.slot,
                                        &v["EndpointConfig"],
                                    ))
                    })
                })
        })
    }
    fn report_transport_failure(&mut self, cleanup: bool, status: &std::process::ExitStatus) {
        if let Some(context) =
            first_transport_failure(&mut self.transport_failure_reported, cleanup, status)
        {
            eprintln!("{context}");
        }
    }

    fn api(
        &mut self,
        cleanup: bool,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> (u16, Vec<u8>) {
        self.api_with_window(CaptureWindow::standard(cleanup), method, path, body)
    }

    fn api_with_window(
        &mut self,
        window: CaptureWindow,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> (u16, Vec<u8>) {
        let cleanup = window != CaptureWindow::Work;
        assert!(
            self.route_allowed(method, path, body),
            "closed attachment API allowlist"
        );
        let previous = self.mutation_uncertain;
        if method != "GET" {
            self.mutation_uncertain = true;
        }
        let input = body.map(|v| serde_json::to_vec(v).unwrap());
        let mut args = vec![
            "curl".into(),
            "-q".into(),
            "--noproxy".into(),
            "*".into(),
            "-sS".into(),
            "--max-time".into(),
            window.curl_seconds().into(),
            "--max-filesize".into(),
            "16384".into(),
            "--unix-socket".into(),
            self.socket.clone(),
            "-X".into(),
            method.into(),
            "-H".into(),
            "Content-Type: application/json".into(),
        ];
        if input.is_some() {
            args.extend(["--data-binary".into(), "@-".into()]);
        } else if method == "POST" {
            args.extend(["--data-binary".into(), String::new()]);
        }
        args.extend([
            "-w".into(),
            "\n%{http_code}".into(),
            format!("http://localhost{path}"),
        ]);
        let output = self.capture(window, false, 3, &args, input.as_deref(), 16 * 1024 + 8);
        if let Some(failure) = &mut self.rendered_delete_failure {
            *failure = RenderedDeleteFailure::after_capture(output.status);
        }
        self.report_transport_failure(cleanup, &output.status);
        assert!(
            output.status.success(),
            "attachment API transport must complete"
        );
        let split = output
            .stdout
            .iter()
            .rposition(|b| *b == b'\n')
            .unwrap_or_else(|| panic!("closed attachment HTTP framing"));
        let code = std::str::from_utf8(&output.stdout[split + 1..])
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("closed attachment HTTP code"));
        if self.rendered_delete_failure.is_some() {
            self.rendered_delete_failure =
                RenderedDeleteFailure::after_http(code, &output.stdout[split + 1..]);
        }
        if method != "GET" {
            self.mutation_uncertain = previous;
        }
        (code, output.stdout[..split].to_vec())
    }
    fn inspect(&mut self, index: usize, cleanup: bool) -> (u16, Value) {
        let r = &self.resources[index];
        let key = r.id.as_deref().unwrap_or(&r.name);
        let path = format!(
            "/v{}/{}/{key}{}",
            self.api,
            r.kind(),
            if r.network { "" } else { "/json" }
        );
        let (code, bytes) = self.api(cleanup, "GET", &path, None);
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("closed attachment inspect JSON"));
        (code, value)
    }
    fn authenticate(&self, index: usize, value: &Value) -> bool {
        let r = &self.resources[index];
        let Some(id) = value["Id"].as_str() else {
            return false;
        };
        canonical(id, 64)
            && r.id.as_ref().is_none_or(|expected| expected == id)
            && value["Name"]
                == if r.network {
                    r.name.clone()
                } else {
                    format!("/{}", r.name)
                }
            && if r.network {
                value["Driver"] == "bridge" && value["Labels"][OWNER] == self.token
            } else {
                value["Config"]["Labels"][OWNER] == self.token
                    && value["Config"]["Image"] == self.image
            }
    }
    fn owned(&mut self, index: usize) -> Value {
        let (code, value) = self.inspect(index, false);
        assert_eq!(code, 200);
        assert!(
            self.authenticate(index, &value),
            "attachment exact owned resource required"
        );
        if !self.resources[index].network {
            assert_eq!(value["Config"]["Labels"], json!({OWNER:self.token}));
            let slot = &self.resources[index].slot;
            let command = if self.rich {
                json!(rich::member_command(slot))
            } else {
                json!(["sh", "-c", if slot == "server" { SERVER } else { PEER }])
            };
            assert_eq!(value["Config"]["Cmd"], command);
        }
        value
    }
    fn add(&mut self, role: &str, slot: &str) -> usize {
        let mut r = Resource::new(&self.token, role, slot, self.rich);
        if self.rich {
            r.name = rich::name(&self.token, role, slot);
        }
        assert!(
            self.resources.iter().filter(|r| r.live).count() < 5,
            "attachment maximum five live resources"
        );
        assert!(
            !self.resources.iter().any(|known| known.name == r.name),
            "attachment unique attempted name"
        );
        self.resources.push(r);
        self.resources.len() - 1
    }
    fn bind(&mut self, index: usize, id: &str) {
        assert!(
            canonical(id, 64)
                && id != self.outer_id
                && !self.resources.iter().any(|r| r.id.as_deref() == Some(id)),
            "attachment unique canonical creation ID"
        );
        self.resources[index].id = Some(id.into());
        let _ = self.owned(index);
    }
    fn start(&mut self, index: usize) {
        let _ = self.owned(index);
        let path = format!(
            "/v{}/containers/{}/start",
            self.api,
            self.resources[index].id.as_ref().unwrap()
        );
        assert_eq!(self.api(false, "POST", &path, None).0, 204);
        let value = self.owned(index);
        assert!(
            value["State"]["Running"] == true && value["State"]["Status"] == "running",
            "attachment running positive required"
        );
    }
    fn absent(&mut self, index: usize, id: bool) -> bool {
        let r = &self.resources[index];
        let key = if id {
            r.id.as_deref().unwrap()
        } else {
            &r.name
        };
        let path = format!(
            "/v{}/{}/{key}{}",
            self.api,
            r.kind(),
            if r.network { "" } else { "/json" }
        );
        self.api(true, "GET", &path, None).0 == 404
    }
    fn cleanup(&mut self, origin: CleanupOrigin) -> bool {
        self.cleanup_stage(origin, CleanupOperation::OuterOwnership, None);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(
                self.outer_snapshot(true, false).is_some(),
                "attachment outer ownership for cleanup"
            );
            let mut all = true;
            for index in (0..self.resources.len()).rev() {
                if !self.resources[index].live || self.resources[index].deleted {
                    continue;
                }
                let removed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.cleanup_stage(origin, CleanupOperation::Inspect, Some(index));
                    let (code, value) = self.inspect(index, true);
                    self.cleanup_stage(origin, CleanupOperation::Status, Some(index));
                    if code == 404 {
                        assert!(
                            self.resources[index].id.is_none(),
                            "unexpected attachment disappearance"
                        );
                        self.resources[index].deleted = true;
                        return;
                    }
                    assert_eq!(code, 200);
                    self.cleanup_stage(origin, CleanupOperation::Ownership, Some(index));
                    assert!(
                        self.authenticate(index, &value),
                        "attachment cleanup refuses foreign ownership"
                    );
                    if self.resources[index].id.is_none() {
                        self.resources[index].id = value["Id"].as_str().map(str::to_owned);
                    }
                    let r = &self.resources[index];
                    let path = format!(
                        "/v{}/{}/{}{}",
                        self.api,
                        r.kind(),
                        r.id.as_ref().unwrap(),
                        if r.network { "" } else { "?force=1" }
                    );
                    self.cleanup_stage(origin, CleanupOperation::Delete, Some(index));
                    let window =
                        CaptureWindow::cleanup_delete(self.rich, origin, &self.resources, index);
                    assert_eq!(self.api_with_window(window, "DELETE", &path, None).0, 204);
                    self.resources[index].deleted = true;
                }))
                .is_ok();
                if !removed {
                    self.record_cleanup_failure();
                }
                all &= removed;
            }
            for _ in 0..2 {
                for index in 0..self.resources.len() {
                    let absent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.cleanup_stage(origin, CleanupOperation::NameAbsence, Some(index));
                        assert!(self.absent(index, false), "attachment final name absence");
                        if self.resources[index].id.is_some() {
                            self.cleanup_stage(origin, CleanupOperation::IdAbsence, Some(index));
                            assert!(self.absent(index, true), "attachment final ID absence");
                        }
                    }))
                    .is_ok();
                    if !absent {
                        self.record_cleanup_failure();
                    }
                    all &= absent;
                }
            }
            if all {
                for r in &mut self.resources {
                    r.live = false;
                }
            }
            all
        }));
        if result.is_err() {
            self.record_cleanup_failure();
        }
        let result = result.unwrap_or(false);
        self.cleanup_uncertain |= !result;
        result
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        if !self.finished
            && self.resources.iter().any(|r| r.live)
            && !self.cleanup(CleanupOrigin::Drop)
        {
            eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup_unverified");
        }
    }
}

impl Run {
    fn outer_snapshot(&mut self, cleanup: bool, full: bool) -> Option<Value> {
        self.outer_snapshot_observation(cleanup, full, None)
    }

    fn outer_snapshot_observation(
        &mut self,
        cleanup: bool,
        full: bool,
        uid: Option<&mut UidSlot>,
    ) -> Option<Value> {
        let output = self.podman(
            cleanup,
            &[
                "inspect".into(),
                "--format".into(),
                "{{json .}}".into(),
                self.outer_id.clone(),
            ],
        );
        if !output.status.success() || !output.stderr.is_empty() {
            return None;
        }
        let value: Value = serde_json::from_slice(&output.stdout).ok()?;
        if let Some(uid) = uid {
            uid.vet_snapshot(&value, &self.token);
        }
        if value["Id"] != self.outer_id
            || value["Name"] != self.outer_name
            || value["Config"]["Labels"][OWNER] != self.token
            || value["ImageDigest"] != self.outer_image.split_once('@')?.1
        {
            return None;
        }
        if full {
            let h = &value["HostConfig"];
            let mounts = value["Mounts"].as_array()?;
            let volume: Vec<_> = mounts.iter().filter(|m| m["Type"] == "volume").collect();
            let bind: Vec<_> = mounts.iter().filter(|m| m["Type"] == "bind").collect();
            let networks = value["NetworkSettings"]["Networks"].as_object()?;
            let root = if self.mode == DaemonMode::Rootless {
                "/home/docker/.local/share/docker"
            } else {
                "/var/lib/docker"
            };
            if value["State"]["Running"] != true
                || h["Privileged"] != true
                || h["Memory"] != 4294967296_u64
                || h["CpuQuota"] != 200000
                || h["CpuPeriod"] != 100000
                || h["PidsLimit"] != 512
                || mounts.len() != 2
                || volume.len() != 1
                || bind.len() != 1
                || volume[0]["Name"] != format!("dl-native-data-{}", self.token)
                || volume[0]["Destination"] != root
                || volume[0]["RW"] != true
                || bind[0]["Source"] != self.directory.join("socket").to_str()?
                || bind[0]["Destination"] != "/dockerlens-native"
                || bind[0]["RW"] != true
                || networks.len() != 1
                || !networks.contains_key(&format!("dl-native-net-{}", self.token))
            {
                return None;
            }
        }
        Some(
            json!({"id":self.outer_id,"name":self.outer_name,"owner":self.token,"image":self.outer_image,
            "data_volume":format!("dl-native-data-{}",self.token),"socket_source":self.directory.join("socket"),
            "privileged":true,"memory_bytes":4294967296_u64,"cpu_quota":200000,"cpu_period":100000,"pids_limit":512}),
        )
    }
    fn observe_context(&mut self) {
        eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_context");
        let mut uid_slot = if self.rich {
            // Call 6 retains its original singleton scanner and outer readback.
            UidSlot::default()
        } else {
            UidSlot::hold(
                &self.lane,
                self.mode == DaemonMode::Rootless,
                &self.api,
                &self.token,
                &self.candidate,
                Path::new(&self.socket),
            )
        };
        self.work_stage(DiagnosticRole::Context, WorkStage::OuterContext);
        let outer = if self.rich {
            self.outer_snapshot(false, true)
        } else {
            self.outer_snapshot_observation(false, true, Some(&mut uid_slot))
        }
        .unwrap_or_else(|| panic!("attachment exact native outer setup"));
        self.work_stage(DiagnosticRole::Context, WorkStage::EngineVersion);
        let (code, bytes) = self.api(false, "GET", "/version", None);
        assert_eq!(code, 200);
        let version: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("closed attachment version JSON"));
        assert_eq!(version["Version"], self.release);
        assert_eq!(version["ApiVersion"], self.api);
        if self.lane.starts_with("debian11-") {
            assert!(
                matches!(self.release.as_str(), "20.10.5" | "20.10.5+dfsg1"),
                "exact attachment Debian release"
            );
            self.work_stage(DiagnosticRole::Context, WorkStage::Package);
            let package = self.podman(
                false,
                &[
                    "exec".into(),
                    self.outer_id.clone(),
                    "dpkg-query".into(),
                    "-W".into(),
                    "-f=${Version}".into(),
                    "docker.io".into(),
                ],
            );
            assert!(package.status.success(), "attachment exact package query");
            assert_eq!(package.stdout, b"20.10.5+dfsg1-1+deb11u2".to_vec());
            assert_eq!(self.package, "20.10.5+dfsg1-1+deb11u2");
        } else {
            assert_eq!(self.release, "29.8.1");
            assert_eq!(self.package, "");
        }
        self.work_stage(DiagnosticRole::Context, WorkStage::ClientVersion);
        let client = self.cli(
            &[
                "version".into(),
                "--format".into(),
                "{{.Server.Version}}|{{.Server.APIVersion}}".into(),
            ],
            false,
        );
        assert_eq!(
            client,
            format!("{}|{}\n", self.release, self.api).into_bytes()
        );
        self.work_stage(DiagnosticRole::Context, WorkStage::EngineInfo);
        let (code, bytes) = self.api(false, "GET", &format!("/v{}/info", self.api), None);
        assert_eq!(code, 200);
        let info: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("closed attachment info JSON"));
        let rootless = info["Rootless"] == true
            || info["SecurityOptions"].as_array().is_some_and(|options| {
                options.iter().any(|v| {
                    v.as_str()
                        .is_some_and(|s| s == "name=rootless" || s.starts_with("name=rootless,"))
                })
            });
        assert_eq!(rootless, self.mode == DaemonMode::Rootless);
        self.work_stage(DiagnosticRole::Context, WorkStage::ClientInfo);
        let cli_security = self.cli(
            &[
                "info".into(),
                "--format".into(),
                "{{json .SecurityOptions}}".into(),
            ],
            false,
        );
        let cli_security: Vec<String> = serde_json::from_slice(&cli_security)
            .unwrap_or_else(|_| panic!("closed attachment CLI mode JSON"));
        assert_eq!(
            cli_security
                .iter()
                .any(|s| s == "name=rootless" || s.starts_with("name=rootless,")),
            rootless
        );
        self.work_stage(DiagnosticRole::Context, WorkStage::DaemonMode);
        let args = uid_slot.args(UidOracle::Attachment, &self.outer_id, Instant::now(), 3);
        let process = self.podman(false, &args);
        self.report_transport_failure(false, &process.status);
        assert!(
            process.status.success(),
            "attachment unique dockerd process query"
        );
        let uid = uid_slot
            .uid(UidOracle::Attachment, &process.stdout)
            .unwrap_or_else(|_| panic!("closed attachment daemon UID"));
        assert_eq!(uid != 0, rootless);
        self.work_stage(DiagnosticRole::Context, WorkStage::Acquisition);
        self.work_calls += 16;
        self.work_bytes += 1024 * 1024;
        assert!(
            self.work_calls <= 200 && self.work_bytes <= 4 * 1024 * 1024,
            "attachment capture work budget"
        );
        let max_elapsed = self
            .remaining()
            .checked_sub(Duration::from_secs(45))
            .unwrap()
            .min(Duration::from_secs(10));
        let capture = acquire(
            &Endpoint::unix_socket(PathBuf::from(&self.socket)),
            Selector::ContainerIds(vec![
                NativeId::new(required("NATIVE_CONTAINER_ID")).unwrap(),
            ]),
            Limits {
                max_requests: 16,
                max_selected_resources: 2,
                max_expansions: 8,
                max_response_bytes: 128 * 1024,
                max_total_bytes: 1024 * 1024,
                max_elapsed,
            },
            &AtomicBool::new(false),
        )
        .unwrap_or_else(|_| panic!("actual attachment socket capture required"));
        assert_eq!(capture.route(), CaptureRoute::ExplicitUnixSocket);
        assert!(
            capture.exchanges().iter().all(|e| e.status().code() == 200),
            "attachment complete capture exchanges"
        );
        assert!(uid_slot.current(), "closed attachment daemon endpoint");
        let decoded = decode_capture(&capture)
            .unwrap_or_else(|_| panic!("actual attachment decode required"));
        let expected_acquisition = ApiVersion::new(
            std::num::NonZeroU16::new(1).unwrap(),
            if self.lane.starts_with("debian11-") {
                41
            } else {
                49
            },
        );
        let versions: Vec<_> = capture
            .exchanges()
            .iter()
            .filter_map(|e| e.api_version())
            .collect();
        assert!(
            exact_acquisition_versions(
                &versions,
                &decoded.version.requested_api_versions,
                expected_acquisition
            ),
            "attachment exact lane acquisition API required"
        );
        let mut facts = decoded.version.daemon;
        assert_eq!(facts.observation_id, capture.observation_id());
        assert_eq!(facts.release.as_ref().unwrap().as_str(), self.release);
        assert_eq!(
            format!(
                "{}.{}",
                facts.api_version.unwrap().major,
                facts.api_version.unwrap().minor
            ),
            self.api
        );
        if rootless {
            assert_eq!(facts.mode, DaemonMode::Rootless);
        } else {
            assert!(
                facts.mode != DaemonMode::Rootless,
                "attachment rootful corroboration"
            );
            facts.mode = DaemonMode::Rootful;
        }
        let acquisition_api = format!("{}.{}", versions[0].major, versions[0].minor);
        self.context = json!({"candidate_sha":self.candidate,"run_id":self.token,"lane":self.lane,
            "engine_release":self.release,"rendering_api":self.api,"acquisition_api":acquisition_api,
            "mode":if rootless {"rootless"} else {"rootful"},"docker_package":self.package,"fixture_image":self.image,"outer":outer});
        self.facts = Some(facts);
    }
    fn create_network(&mut self, role: &str, slot: &str, request: Option<&Value>) -> usize {
        let index = self.add(role, slot);
        let name = self.resources[index].name.clone();
        // Check genuine exact-name absence before mutation; a collision can
        // never be adopted from a creation response or removed as this role.
        assert_eq!(self.inspect(index, false).0, 404);
        self.resources[index].live = true;
        let id = if let Some(request) = request {
            let (code, bytes) = self.api(
                false,
                "POST",
                request["path"].as_str().unwrap(),
                Some(&request["body"]),
            );
            assert_eq!(code, 201);
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            value["Id"].as_str().unwrap().to_owned()
        } else {
            let labels = labels(&self.token);
            let mut args = vec![
                "network".into(),
                "create".into(),
                "--driver".into(),
                "bridge".into(),
            ];
            for (key, value) in labels.as_object().unwrap() {
                args.extend([
                    "--label".into(),
                    format!("{key}={}", value.as_str().unwrap()),
                ]);
            }
            args.push(name);
            String::from_utf8(self.cli(&args, true))
                .unwrap_or_else(|_| panic!("closed attachment network ID"))
                .trim_end_matches('\n')
                .into()
        };
        self.bind(index, &id);
        index
    }
    fn create_container(
        &mut self,
        role: &str,
        slot: &str,
        network: usize,
        aliases: &[String],
        request: Option<&Value>,
    ) -> usize {
        let _ = self.owned(network);
        let index = self.add(role, slot);
        assert_eq!(self.inspect(index, false).0, 404);
        self.resources[index].live = true;
        let name = self.resources[index].name.clone();
        let script = if slot == "server" { SERVER } else { PEER };
        let id = if let Some(request) = request {
            let (code, bytes) = self.api(
                false,
                "POST",
                request["path"].as_str().unwrap(),
                Some(&request["body"]),
            );
            assert_eq!(code, 201);
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            value["Id"].as_str().unwrap().to_owned()
        } else {
            let mut args = vec![
                "container".into(),
                "create".into(),
                "--name".into(),
                name,
                "--label".into(),
                format!("{OWNER}={}", self.token),
                "--network".into(),
                self.resources[network].id.as_ref().unwrap().clone(),
            ];
            for alias in aliases {
                args.extend(["--network-alias".into(), alias.clone()]);
            }
            args.extend([self.image.clone(), "sh".into(), "-c".into(), script.into()]);
            String::from_utf8(self.cli(&args, true))
                .unwrap_or_else(|_| panic!("closed attachment container ID"))
                .trim_end_matches('\n')
                .into()
        };
        self.bind(index, &id);
        index
    }
    fn connect(
        &mut self,
        server: usize,
        network: usize,
        aliases: &[String],
        request: Option<&Value>,
    ) {
        let _ = self.owned(server);
        let _ = self.owned(network);
        if let Some(request) = request {
            assert_eq!(
                self.api(
                    false,
                    "POST",
                    request["path"].as_str().unwrap(),
                    Some(&request["body"])
                )
                .0,
                200
            );
        } else {
            let mut args = vec!["network".into(), "connect".into()];
            for alias in aliases {
                args.extend(["--alias".into(), alias.clone()]);
            }
            args.extend([
                self.resources[network].id.as_ref().unwrap().clone(),
                self.resources[server].id.as_ref().unwrap().clone(),
            ]);
            let _ = self.cli(&args, true);
        }
    }
    fn membership(&mut self, network: usize, expected: &[usize]) {
        let value = self.owned(network);
        let map = value["Containers"]
            .as_object()
            .unwrap_or_else(|| panic!("attachment active membership map"));
        let mut actual: Vec<_> = map.keys().map(String::as_str).collect();
        actual.sort_unstable();
        let mut expected_ids: Vec<_> = expected
            .iter()
            .map(|i| self.resources[*i].id.as_deref().unwrap())
            .collect();
        expected_ids.sort_unstable();
        assert_eq!(actual, expected_ids);
        for index in expected {
            let r = &self.resources[*index];
            assert_eq!(map[r.id.as_ref().unwrap()]["Name"], r.name);
        }
    }
    fn running_addresses(&mut self, container: usize, networks: &[usize]) -> Vec<Ipv4Addr> {
        let value = self.owned(container);
        assert!(
            value["State"]["Running"] == true && value["State"]["Status"] == "running",
            "attachment actual running state"
        );
        let map = value["NetworkSettings"]["Networks"].as_object().unwrap();
        assert_eq!(map.len(), networks.len());
        networks
            .iter()
            .map(|network| {
                let r = &self.resources[*network];
                let endpoint = &map[&r.name];
                assert_eq!(endpoint["NetworkID"], r.id.as_deref().unwrap());
                let text = endpoint["IPAddress"].as_str().unwrap();
                let ip: Ipv4Addr = text
                    .parse()
                    .unwrap_or_else(|_| panic!("closed attachment IPv4"));
                assert!(
                    ip.is_private() && text == ip.to_string(),
                    "attachment canonical private endpoint IPv4"
                );
                ip
            })
            .collect()
    }
    fn retained_aliases(
        &mut self,
        container: usize,
        network: usize,
        expected: &[String],
        forbidden: &str,
    ) {
        let value = self.owned(container);
        let endpoint = &value["NetworkSettings"]["Networks"][&self.resources[network].name];
        let aliases = endpoint["Aliases"].as_array().unwrap();
        assert!(
            expected
                .iter()
                .all(|name| aliases.iter().any(|a| a.as_str() == Some(name.as_str())))
                && !aliases.iter().any(|a| a.as_str() == Some(forbidden)),
            "attachment retained per-network authored aliases"
        );
    }
    fn effects(&mut self, peer: usize, unique: &str, shared: &str, ip: Ipv4Addr, side: EffectSide) {
        let role = DiagnosticRole::resource(&self.resources[peer].role);
        let [
            ownership,
            resolver_stage,
            unique_dns,
            shared_dns,
            unique_http,
            shared_http,
            direct_http,
        ] = side.stages();
        self.work_stage(role, ownership);
        let _ = self.owned(peer);
        let id = self.resources[peer].id.as_ref().unwrap().clone();
        self.work_stage(role, resolver_stage);
        let resolver = self.cli(
            &[
                "exec".into(),
                id.clone(),
                "cat".into(),
                "/etc/resolv.conf".into(),
            ],
            false,
        );
        assert!(
            resolver
                .split(|b| *b == b'\n')
                .any(|line| line == b"nameserver 127.0.0.11"),
            "attachment embedded DNS premise"
        );
        for (alias, dns_stage, http_stage) in [
            (unique, unique_dns, unique_http),
            (shared, shared_dns, shared_http),
        ] {
            self.work_stage(role, dns_stage);
            let answer = self.cli(
                &[
                    "exec".into(),
                    id.clone(),
                    "nslookup".into(),
                    "-type=A".into(),
                    format!("{alias}."),
                    "127.0.0.11".into(),
                ],
                false,
            );
            assert!(
                exact_a(&answer, alias, ip),
                "attachment exact complete scoped A answer"
            );
            self.work_stage(role, http_stage);
            let body = self.cli(
                &[
                    "exec".into(),
                    id.clone(),
                    "wget".into(),
                    "-Y".into(),
                    "off".into(),
                    "-T".into(),
                    "2".into(),
                    "-qO-".into(),
                    format!("http://{alias}:8080/"),
                ],
                false,
            );
            assert_eq!(body, CANARY.as_bytes().to_vec());
        }
        self.work_stage(role, direct_http);
        let body = self.cli(
            &[
                "exec".into(),
                id,
                "wget".into(),
                "-Y".into(),
                "off".into(),
                "-T".into(),
                "2".into(),
                "-qO-".into(),
                format!("http://{ip}:8080/"),
            ],
            false,
        );
        assert_eq!(body, CANARY.as_bytes().to_vec());
    }
    fn role(&mut self, role: &str) -> Value {
        let diagnostic_role = DiagnosticRole::resource(role);
        self.work_stage(diagnostic_role, WorkStage::RequestPlan);
        let names: Vec<_> = SLOTS
            .iter()
            .map(|slot| Resource::new(&self.token, role, slot, false).name)
            .collect();
        let primary_alias = format!("na-{}-{role}-primary", self.token);
        let secondary_alias = format!("na-{}-{role}-secondary", self.token);
        let shared = format!("na-{}-{role}-shared", self.token);
        let primary_aliases = vec![primary_alias.clone(), shared.clone()];
        let secondary_aliases = vec![secondary_alias.clone(), shared.clone()];
        let expected = expected_requests(
            &self.api,
            &self.image,
            &self.token,
            &names,
            &primary_aliases,
            &secondary_aliases,
        );
        let rendered = if role == "rendered" {
            let requests = rendered_requests(
                self.facts.as_ref().unwrap(),
                &self.image,
                &self.token,
                &names,
                &primary_aliases,
                &secondary_aliases,
            );
            assert_eq!(requests, expected);
            Some(requests)
        } else {
            None
        };
        let request = |i| rendered.as_ref().map(|r| &r[i]);
        self.work_stage(diagnostic_role, WorkStage::PrimaryNetworkCreate);
        let a = self.create_network(role, SLOTS[0], request(0));
        self.work_stage(diagnostic_role, WorkStage::SecondaryNetworkCreate);
        let b = self.create_network(role, SLOTS[1], request(1));
        self.work_stage(diagnostic_role, WorkStage::NetworkLabels);
        for network in [a, b] {
            let value = self.owned(network);
            assert_eq!(value["Labels"], labels(&self.token));
            assert!(
                value["Internal"] == false && value["EnableIPv6"] == false,
                "attachment ordinary bridge only"
            );
        }
        self.work_stage(diagnostic_role, WorkStage::ServerCreate);
        let server = self.create_container(role, SLOTS[2], a, &primary_aliases, request(2));
        self.work_stage(diagnostic_role, WorkStage::ServerStart);
        self.start(server);
        self.work_stage(diagnostic_role, WorkStage::PrimaryReadback);
        let primary_before = self.running_addresses(server, &[a]);
        assert_eq!(primary_before.len(), 1);
        self.membership(a, &[server]);
        self.membership(b, &[]);
        self.retained_aliases(server, a, &primary_aliases, &secondary_alias);
        self.work_stage(diagnostic_role, WorkStage::SecondaryConnect);
        self.connect(server, b, &secondary_aliases, request(3));
        self.work_stage(diagnostic_role, WorkStage::ConnectedReadback);
        let connected = self.running_addresses(server, &[a, b]);
        assert!(
            connected[0] != connected[1],
            "attachment separate server endpoint addresses"
        );
        self.work_stage(diagnostic_role, WorkStage::PrimaryPeerCreate);
        let first = self.create_container(role, SLOTS[3], a, &[], request(4));
        self.work_stage(diagnostic_role, WorkStage::PrimaryPeerStart);
        self.start(first);
        self.work_stage(diagnostic_role, WorkStage::SecondaryPeerCreate);
        let second = self.create_container(role, SLOTS[4], b, &[], request(5));
        self.work_stage(diagnostic_role, WorkStage::SecondaryPeerStart);
        self.start(second);
        self.work_stage(diagnostic_role, WorkStage::TopologyReadback);
        let peer_a = self.running_addresses(first, &[a])[0];
        let peer_b = self.running_addresses(second, &[b])[0];
        assert!(
            peer_a != connected[0] && peer_b != connected[1] && peer_a != peer_b,
            "attachment distinct scoped peer premises"
        );
        self.retained_aliases(server, a, &primary_aliases, &secondary_alias);
        self.retained_aliases(server, b, &secondary_aliases, &primary_alias);
        self.membership(a, &[server, first]);
        self.membership(b, &[server, second]);
        self.effects(
            first,
            &primary_alias,
            &shared,
            connected[0],
            EffectSide::Primary,
        );
        self.effects(
            second,
            &secondary_alias,
            &shared,
            connected[1],
            EffectSide::Secondary,
        );
        self.work_stage(diagnostic_role, WorkStage::FinalReadback);
        assert_eq!(self.running_addresses(server, &[a, b]), connected);
        assert_eq!(self.running_addresses(first, &[a]), vec![peer_a]);
        assert_eq!(self.running_addresses(second, &[b]), vec![peer_b]);
        self.membership(a, &[server, first]);
        self.membership(b, &[server, second]);
        for network in [a, b] {
            assert_eq!(self.owned(network)["Labels"], labels(&self.token));
        }
        // A caught role-cleanup failure is not a failure of the last work step.
        self.work_site = None;
        assert!(
            self.cleanup(CleanupOrigin::Role),
            "attachment role verified cleanup"
        );
        self.work_stage(diagnostic_role, WorkStage::RoleRecord);
        let resources: Vec<_> = [a,b,server,first,second].into_iter().map(|i| {
            let r = &self.resources[i]; let mut value = json!({"slot":r.slot,"kind":if r.network {"network"} else {"container"},
                "id":r.id,"name":r.name,"owner":self.token,"configured":"passed","cleanup":"absent"});
            if !r.network { value["image"] = json!(self.image); } value
        }).collect();
        json!({"role":role,"request_check":if role=="oracle" {"independent_cli"} else {"literal_rendered"},"resources":resources,
            "checks":{"primary_only":"passed","secondary_connected":"passed","labels":"passed","aliases":"passed","running":"passed","membership":"passed",
                "primary":{"unique_dns":"passed","shared_dns":"passed","named_http":"passed","shared_http":"passed","direct_http":"passed"},
                "secondary":{"unique_dns":"passed","shared_dns":"passed","named_http":"passed","shared_http":"passed","direct_http":"passed"}},"cleanup":"absent"})
    }
}

fn labels(token: &str) -> Value {
    json!({OWNER:token,"io.dockerlens.attach.simple":"bridge","io.dockerlens.attach.empty":"","io.dockerlens.attach.escaped":SPECIAL})
}
fn expected_requests(
    api: &str,
    image: &str,
    token: &str,
    names: &[String],
    primary: &[String],
    secondary: &[String],
) -> Vec<Value> {
    assert_eq!(names.len(), 5);
    let prefix = format!("/v{api}");
    let create = |index: usize, network: usize, aliases: &[String]| {
        let endpoint = if aliases.is_empty() {
            json!({})
        } else {
            json!({"Aliases":aliases})
        };
        json!({"method":"POST","path":format!("{prefix}/containers/create?name={}",names[index]),
            "body":{"Image":image,"Cmd":["sh","-c",if index == 2 {SERVER} else {PEER}],"Labels":{OWNER:token},
                "HostConfig":{"NetworkMode":names[network]},"NetworkingConfig":{"EndpointsConfig":{(names[network].clone()):endpoint}}}})
    };
    vec![
        json!({"method":"POST","path":format!("{prefix}/networks/create"),"body":{"Name":names[0],"Driver":"bridge","Labels":labels(token)}}),
        json!({"method":"POST","path":format!("{prefix}/networks/create"),"body":{"Name":names[1],"Driver":"bridge","Labels":labels(token)}}),
        create(2, 0, primary),
        json!({"method":"POST","path":format!("{prefix}/networks/{}/connect",names[1]),"body":{"Container":names[2],"EndpointConfig":{"Aliases":secondary}}}),
        create(3, 0, &[]),
        create(4, 1, &[]),
    ]
}
fn identity(name: &str) -> TargetIdentity {
    TargetIdentity::new(name.as_bytes().to_vec()).unwrap()
}
fn attachment(network: usize, aliases: &[String]) -> NetworkAttachmentIntent {
    NetworkAttachmentIntent {
        network: ResourceRef::new(network as u64),
        aliases: aliases
            .iter()
            .map(|name| NetworkAlias::new(name.as_bytes().to_vec()).unwrap())
            .collect(),
        ipv4_address: None,
        ipv6_address: None,
    }
}
fn attachment_intent(
    image: &str,
    token: &str,
    names: &[String],
    primary: &[String],
    secondary: &[String],
) -> TargetIntent {
    let mut resources = Vec::new();
    for (index, name) in names[..2].iter().enumerate() {
        let mut create = NetworkCreate::bridge();
        create.labels = labels(token)
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| {
                NetworkLabel::new(
                    key.as_bytes().to_vec(),
                    value.as_str().unwrap().as_bytes().to_vec(),
                )
                .unwrap()
            })
            .collect();
        resources.push(TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(index as u64),
            identity: identity(name),
            role: NetworkRole::Declared,
            source: NetworkSource::Create(create),
        }));
    }
    for (index, name) in names.iter().enumerate().take(5).skip(2) {
        let settings = ContainerSettings {
            labels: vec![
                ContainerLabel::new(OWNER.as_bytes().to_vec(), token.as_bytes().to_vec()).unwrap(),
            ],
            ..Default::default()
        };
        let networks = match index {
            2 => vec![attachment(0, primary), attachment(1, secondary)],
            3 => vec![attachment(0, &[])],
            _ => vec![attachment(1, &[])],
        };
        resources.push(TargetResource::Container(Box::new(ContainerIntent {
            reference: ResourceRef::new(index as u64),
            identity: identity(name),
            image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
            environment: vec![],
            ports: vec![],
            mounts: vec![],
            networks,
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Exec(
                ["sh", "-c", if index == 2 { SERVER } else { PEER }]
                    .into_iter()
                    .map(|arg| Argument::new(arg.as_bytes().to_vec()).unwrap())
                    .collect(),
            ),
            healthcheck: None,
            restart: None,
            settings,
        })));
    }
    TargetIntent::new(resources).unwrap()
}
fn rendered_requests(
    source: &DaemonFacts,
    image: &str,
    token: &str,
    names: &[String],
    primary: &[String],
    secondary: &[String],
) -> Vec<Value> {
    render_intent(
        source,
        &attachment_intent(image, token, names, primary, secondary),
        &[
            Capability::StandaloneContainer,
            Capability::BridgeNetwork,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::NetworkLabels,
            Capability::NetworkAliases,
            Capability::NetworkMultipleAttachment,
        ],
    )
}

fn render_intent(
    source: &DaemonFacts,
    intent: &TargetIntent,
    capabilities: &[Capability],
) -> Vec<Value> {
    let mut facts = source.clone();
    let scope = CapabilityScope {
        observation_id: facts.observation_id,
        release: facts.release.clone().unwrap(),
        api_version: facts.api_version.unwrap(),
        mode: facts.mode,
    };
    facts.capabilities = capabilities
        .iter()
        .copied()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: Some(scope.clone()),
        })
        .collect();
    let supported = ValidatedCapabilities::new(&facts)
        .unwrap_or_else(|_| panic!("attachment scoped native facts"));
    let graph = DockerPlanner
        .plan(intent, &supported)
        .unwrap_or_else(|_| panic!("attachment native test-only plan"));
    let artifact = DockerApiRenderer
        .render(&graph)
        .unwrap_or_else(|_| panic!("attachment sealed native renderer"));
    assert!(
        artifact.bytes().len() <= 64 * 1024,
        "attachment bounded inert requests"
    );
    artifact
        .bytes()
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_slice(line)
                .unwrap_or_else(|_| panic!("closed attachment rendered request JSON"))
        })
        .collect()
}

fn exact_a(bytes: &[u8], alias: &str, expected: Ipv4Addr) -> bool {
    if bytes.len() > 8192 || expected == Ipv4Addr::new(127, 0, 0, 11) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut server = false;
    let mut named = false;
    let mut answers = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(value) = line.strip_prefix("Server:") {
            if server || value.trim() != "127.0.0.11" {
                return false;
            }
            server = true;
            continue;
        }
        if let Some(value) = line.strip_prefix("Name:") {
            if !server
                || !value
                    .trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(alias)
            {
                return false;
            }
            named = true;
            continue;
        }
        if line.starts_with("Address") {
            let Some((head, value)) = line.split_once(':') else {
                return false;
            };
            if head != "Address"
                && !head.strip_prefix("Address ").is_some_and(|number| {
                    number.bytes().all(|b| b.is_ascii_digit()) && !number.is_empty()
                })
            {
                return false;
            }
            let words: Vec<_> = value.split_whitespace().collect();
            if !named {
                if !server
                    || words.len() != 1
                    || !matches!(words[0], "127.0.0.11" | "127.0.0.11:53" | "127.0.0.11#53")
                {
                    return false;
                }
                continue;
            }
            if words.is_empty()
                || words.len() > 2
                || words
                    .get(1)
                    .is_some_and(|name| !name.trim_end_matches('.').eq_ignore_ascii_case(alias))
            {
                return false;
            }
            let Ok(ip) = words[0].parse::<Ipv4Addr>() else {
                return false;
            };
            if ip != expected || words[0] != ip.to_string() {
                return false;
            }
            answers.push(ip);
        } else if !(line.is_empty()
            || line == "Non-authoritative answer:"
            || line == "Authoritative answer:")
        {
            return false;
        }
    }
    server && named && answers == [expected]
}

fn held_directory(path: &Path) -> File {
    assert!(
        path.is_absolute() && path.canonicalize().ok().as_deref() == Some(path),
        "attachment canonical private parent"
    );
    let before =
        fs::symlink_metadata(path).unwrap_or_else(|_| panic!("attachment private parent metadata"));
    let uid = fs::metadata("/proc/self").unwrap().uid();
    assert!(
        before.is_dir() && before.uid() == uid && before.mode() & 0o7777 == 0o700,
        "attachment owner-private parent"
    );
    let held = File::open(path).unwrap_or_else(|_| panic!("attachment held private parent"));
    let after = held.metadata().unwrap();
    assert_eq!(
        (before.dev(), before.ino(), before.uid(), before.mode()),
        (after.dev(), after.ino(), after.uid(), after.mode())
    );
    held
}
fn publish(path: &Path, directory: &Path, filename: &str, proof: &Value) {
    assert_eq!(path, directory.join(filename));
    let held = held_directory(directory);
    let parent = held.metadata().unwrap();
    let bytes = serde_json::to_vec(proof).unwrap();
    assert!(bytes.len() <= 16 * 1024, "attachment proof byte bound");
    let selected = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd())).join(filename);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(selected)
        .unwrap_or_else(|_| panic!("attachment exclusive proof creation"));
    let before = output.metadata().unwrap();
    assert!(
        before.is_file()
            && before.uid() == parent.uid()
            && before.nlink() == 1
            && before.mode() & 0o7777 == 0o600,
        "attachment regular private proof"
    );
    let completed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        output
            .write_all(&bytes)
            .unwrap_or_else(|_| panic!("attachment private proof write"));
        output.sync_all().unwrap();
        let after = output.metadata().unwrap();
        let named = fs::symlink_metadata(path).unwrap();
        assert_eq!(
            (
                before.dev(),
                before.ino(),
                before.uid(),
                before.mode(),
                before.nlink()
            ),
            (
                after.dev(),
                after.ino(),
                after.uid(),
                after.mode(),
                after.nlink()
            )
        );
        assert_eq!(
            (
                after.dev(),
                after.ino(),
                after.uid(),
                after.mode(),
                after.nlink(),
                after.len()
            ),
            (
                named.dev(),
                named.ino(),
                named.uid(),
                named.mode(),
                named.nlink(),
                named.len()
            )
        );
        assert_eq!(after.len(), bytes.len() as u64);
        let parent_after = fs::symlink_metadata(directory).unwrap();
        assert_eq!(
            (parent.dev(), parent.ino(), parent.uid(), parent.mode()),
            (
                parent_after.dev(),
                parent_after.ino(),
                parent_after.uid(),
                parent_after.mode()
            )
        );
        assert_eq!(directory.canonicalize().unwrap(), directory);
    }))
    .is_ok();
    if !completed {
        let _ = output.set_len(0);
    }
    assert!(completed, "attachment complete proof publication");
}

#[test]
#[ignore = "requires the exact isolated upstream Engine harness"]
fn live_network_attachments_match_engine() {
    crate::native_profile::require_current();
    let mut run = Run::new();
    let mut roles = Vec::new();
    let passed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run.observe_context();
        eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_oracle");
        roles.push(run.role("oracle"));
        eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_rendered");
        roles.push(run.role("rendered"));
        run.work_stage(DiagnosticRole::Rendered, WorkStage::OuterReadback);
        assert_eq!(
            run.outer_snapshot(false, true).unwrap(),
            run.context["outer"]
        );
    }))
    .is_ok();
    if !passed {
        run.record_work_failure();
    }
    eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup");
    let cleaned = run.cleanup(CleanupOrigin::Terminal);
    assert!(
        passed && cleaned && !run.mutation_uncertain && !run.cleanup_uncertain,
        "attachment complete assertions and exact cleanup required"
    );
    assert!(
        run.remaining() > Duration::from_secs(2),
        "attachment publication deadline"
    );
    let proof = json!({"schema_version":1,"contract":CONTRACT,"context":run.context,"roles":roles,"shapes":SHAPES,
        "cleanup":{"outcome":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    publish(
        &run.path,
        &run.directory,
        "network-attachments-v1.json",
        &proof,
    );
    run.finished = true;
    eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_evidence");
}

#[test]
fn attachment_transport_local_api_and_wrapper_controls() {
    const FIXTURE: &str = "DOCKERLENS_ATTACHMENT_LOCAL_TRANSPORT_FIXTURE";
    const SELECTED: &str = "native_network_attachment_tests::live_network_attachments_match_engine";
    if let Ok(mode) = std::env::var(FIXTURE) {
        // This subprocess owns no native resources and contacts only its private
        // local socket. Keep the real API/capture/assertion and libtest path.
        let directory = PathBuf::from(required("DOCKERLENS_ATTACHMENT_LOCAL_DIRECTORY"));
        let handle = std::thread::Builder::new()
            .name(SELECTED.into())
            .spawn(move || {
                let mut run = Run {
                    rich: false,
                    token: String::new(),
                    lane: String::new(),
                    mode: DaemonMode::Rootful,
                    api: "1.41".into(),
                    release: String::new(),
                    package: String::new(),
                    image: String::new(),
                    outer_image: String::new(),
                    outer_id: String::new(),
                    outer_name: String::new(),
                    socket: directory
                        .join("PRIVATE_ATTACHMENT_CANARY.sock")
                        .to_str()
                        .unwrap()
                        .into(),
                    path: directory.join("unused"),
                    directory,
                    candidate: String::new(),
                    elevated: false,
                    deadline: Instant::now() + Duration::from_secs(120),
                    epoch: SystemTime::now() + Duration::from_secs(120),
                    work_calls: 0,
                    work_bytes: 0,
                    cleanup_calls: 0,
                    cleanup_bytes: 0,
                    resources: Vec::new(),
                    facts: None,
                    context: Value::Null,
                    mutation_uncertain: false,
                    cleanup_uncertain: false,
                    transport_failure_reported: false,
                    finished: true,
                    diagnostic_role: DiagnosticRole::Context,
                    work_site: None,
                    cleanup_site: None,
                    rendered_delete_failure: None,
                    first_failures: FirstFailures::default(),
                };
                eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_oracle");
                let work = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if mode != "cleanup" {
                        run.api(false, "GET", "/version", None);
                    }
                }));
                // A second real API call runs even after the work assertion panics.
                // The marker is private and must never escape the projector.
                fs::write(run.directory.join("cleanup-attempted"), b"yes").unwrap();
                eprintln!("DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup");
                let cleanup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run.api(true, "GET", "/version", None);
                }));
                if let Err(original) = work {
                    std::panic::resume_unwind(original);
                }
                if let Err(original) = cleanup {
                    std::panic::resume_unwind(original);
                }
            })
            .unwrap();
        if let Err(original) = handle.join() {
            std::panic::resume_unwind(original);
        }
        return;
    }
    let directory =
        std::env::temp_dir().join(format!("dl-attachment-transport-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let cargo = directory.join("cargo");
    fs::write(&cargo, format!(
        "#!/bin/sh\ncase \" $* \" in *' --list '*) printf '%s: test\\n' '{SELECTED}';; *) exec \"$DOCKERLENS_ATTACHMENT_LOCAL_BINARY\" --exact native_network_attachment_tests::attachment_transport_local_api_and_wrapper_controls --nocapture;; esac\n"
    )).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&cargo, fs::Permissions::from_mode(0o700)).unwrap();
    for mode in ["work", "cleanup", "success"] {
        let server = if mode == "success" {
            let listener = std::os::unix::net::UnixListener::bind(
                directory.join("PRIVATE_ATTACHMENT_CANARY.sock"),
            )
            .unwrap();
            listener.set_nonblocking(true).unwrap();
            Some(std::thread::spawn(move || {
                for _ in 0..2 {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::WouldBlock
                                    && Instant::now() < deadline =>
                            {
                                std::thread::sleep(Duration::from_millis(5))
                            }
                            Err(_) => panic!("local fixture accept"),
                        }
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        assert!(request.len() < 4096);
                        let mut byte = [0];
                        stream.read_exact(&mut byte).unwrap();
                        request.push(byte[0]);
                    }
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 27\r\nConnection: close\r\n\r\nPRIVATE_ATTACHMENT_CANARY!!").unwrap();
                }
            }))
        } else {
            None
        };
        let output = Command::new("bash")
            .args([
                "scripts/run-exact-native-test.sh",
                "native_network_attachment",
                "live_network_attachments_match_engine",
            ])
            .env(FIXTURE, mode)
            .env("DOCKERLENS_ATTACHMENT_LOCAL_DIRECTORY", &directory)
            .env(
                "DOCKERLENS_ATTACHMENT_LOCAL_BINARY",
                std::env::current_exe().unwrap(),
            )
            .env(
                "PATH",
                format!("{}:{}", directory.display(), required("PATH")),
            )
            .output()
            .unwrap();
        if let Some(server) = server {
            server.join().unwrap();
        }
        let stderr = String::from_utf8(output.stderr).unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(directory.join("cleanup-attempted").exists());
        fs::remove_file(directory.join("cleanup-attempted")).unwrap();
        assert!(
            !stderr.contains("PRIVATE_ATTACHMENT_CANARY")
                && !stdout.contains("PRIVATE_ATTACHMENT_CANARY")
        );
        assert!(!stderr.contains(directory.to_str().unwrap()));
        if mode == "success" {
            assert!(output.status.success());
            assert!(stderr.is_empty());
        } else {
            assert!(!output.status.success());
            assert!(stderr.contains("failed (exit 101)"));
            assert!(stderr.contains(&format!("phase={mode} exit=7")));
            assert_eq!(stderr.matches("DOCKERLENS_NATIVE_TRANSPORT:").count(), 1);
            if mode == "work" {
                let assertion_line = include_str!("native_network_attachment_tests.rs")
                    .lines()
                    .position(|line| line.trim() == "\"attachment API transport must complete\"")
                    .unwrap()
                    - 1;
                assert!(stderr.contains(&format!(
                    "DOCKERLENS_NATIVE_PANIC: source=native_network_attachment_tests line={assertion_line} column=9"
                )));
            }
        }
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn attachment_transport_retains_first_work_and_cleanup_status() {
    let mut reported = false;
    let work = std::process::ExitStatus::from_raw(28 << 8);
    let cleanup = std::process::ExitStatus::from_raw(15);
    assert_eq!(
        first_transport_failure(&mut reported, false, &work),
        Some("DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=work exit=28".to_owned())
    );
    assert!(first_transport_failure(&mut reported, true, &cleanup).is_none());
    reported = false;
    assert_eq!(
        first_transport_failure(&mut reported, true, &cleanup),
        Some("DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=cleanup signal=15".to_owned())
    );
    assert!(first_transport_failure(&mut reported, false, &work).is_none());
}

#[test]
fn attachment_transport_success_does_not_consume_first_failure() {
    let mut reported = false;
    assert!(
        first_transport_failure(&mut reported, false, &std::process::ExitStatus::from_raw(0))
            .is_none()
    );
    assert!(!reported);
    assert_eq!(
        first_transport_failure(&mut reported, false, &std::process::ExitStatus::from_raw(255 << 8)),
        Some("DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=work exit=255".to_owned())
    );
}

#[test]
fn attachment_transport_reports_actual_signal_or_unavailable_without_guessing() {
    for (command, expected) in [("exit 28", "exit=28"), ("kill -TERM $$", "signal=15")] {
        let status = Command::new("sh").args(["-c", command]).status().unwrap();
        let mut reported = false;
        assert_eq!(
            first_transport_failure(&mut reported, false, &status),
            Some(format!(
                "DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=work {expected}"
            ))
        );
    }
    for (raw, expected) in [
        (
            64,
            "DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=work signal=64",
        ),
        (
            65,
            "DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=work status=unavailable",
        ),
        (
            0x7f,
            "DOCKERLENS_NATIVE_TRANSPORT: source=native_network_attachment_tests phase=work status=unavailable",
        ),
    ] {
        let mut reported = false;
        assert_eq!(
            first_transport_failure(
                &mut reported,
                false,
                &std::process::ExitStatus::from_raw(raw)
            ),
            Some(expected.to_owned())
        );
        assert!(reported);
    }
}

#[test]
fn attachment_acquisition_versions_require_nonempty_exact_capture_and_decoder() {
    let version = |minor| ApiVersion::new(std::num::NonZeroU16::new(1).unwrap(), minor);
    for expected in [version(41), version(49)] {
        assert!(exact_acquisition_versions(
            &[expected],
            &[expected],
            expected
        ));
        assert!(exact_acquisition_versions(
            &[expected, expected],
            &[expected],
            expected
        ));
        assert!(!exact_acquisition_versions(&[], &[expected], expected));
        assert!(!exact_acquisition_versions(&[], &[], expected));
        assert!(!exact_acquisition_versions(&[expected], &[], expected));
        assert!(!exact_acquisition_versions(
            &[expected],
            &[expected, expected],
            expected
        ));
        for wrong in [
            version(40),
            version(41),
            version(48),
            version(49),
            version(50),
            version(56),
            ApiVersion::new(std::num::NonZeroU16::new(2).unwrap(), expected.minor),
        ] {
            if wrong == expected {
                continue;
            }
            assert!(!exact_acquisition_versions(&[wrong], &[wrong], expected));
            assert!(!exact_acquisition_versions(
                &[expected, wrong],
                &[expected, wrong],
                expected
            ));
            assert!(!exact_acquisition_versions(
                &[wrong, expected],
                &[wrong, expected],
                expected
            ));
            assert!(!exact_acquisition_versions(
                &[expected, wrong],
                &[expected],
                expected
            ));
            assert!(!exact_acquisition_versions(&[expected], &[wrong], expected));
        }
    }
}

#[test]
fn attachment_dns_requires_complete_scoped_singleton_and_excludes_resolver() {
    let expected = Ipv4Addr::new(172, 22, 0, 2);
    let valid = b"Server: 127.0.0.11\nAddress: 127.0.0.11:53\n\nNon-authoritative answer:\nName: Shared.\nAddress: 172.22.0.2\n";
    assert!(exact_a(valid, "shared", expected));
    for invalid in [
        "Server: 127.0.0.11\nAddress: 127.0.0.11:53\n",
        "Server: 127.0.0.11\nName: foreign\nAddress: 172.22.0.2\n",
        "Server: 127.0.0.11\nName: shared\nAddress: 172.22.0.20\n",
        "Server: 127.0.0.11\nName: shared\nAddress: 172.22.0.2\nAddress: 172.23.0.2\n",
        "Server: 127.0.0.11\nName: shared\nAddress: 172.22.0.2\nAddress: 172.22.0.2\n",
        "Server: 127.0.0.11\nName: shared\nAddress: 127.0.0.11\n",
        "Server: 127.0.0.11\nName: shared\nAddress: 172.22.0.2 protected-secret\n",
        "Server: 127.0.0.11\nName: shared\nAddress: 172.22.0.2\n*** lookup failed\n",
    ] {
        assert!(!exact_a(invalid.as_bytes(), "shared", expected));
    }
}

#[test]
fn attachment_literal_wire_is_independent_and_contains_only_requested_groups() {
    let token = "Ab12Cd34";
    let image =
        "private/image:1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let names: Vec<_> = SLOTS
        .iter()
        .map(|slot| Resource::new(token, "rendered", slot, false).name)
        .collect();
    let primary = vec!["primary-app".into(), "shared".into()];
    let secondary = vec!["secondary-app".into(), "shared".into()];
    let facts = DaemonFacts {
        observation_id: crate::version::ObservationId::fresh().unwrap(),
        release: crate::version::EngineRelease::new("20.10.5".into()),
        api_version: Some(crate::version::ApiVersion::new(
            std::num::NonZeroU16::new(1).unwrap(),
            41,
        )),
        minimum_api_version: None,
        mode: DaemonMode::Rootless,
        capabilities: vec![],
    };
    let actual = rendered_requests(&facts, image, token, &names, &primary, &secondary);
    assert_eq!(
        actual,
        expected_requests("1.41", image, token, &names, &primary, &secondary)
    );
    assert_eq!(actual.len(), 6);
    assert_eq!(
        actual[2]["body"]["NetworkingConfig"]["EndpointsConfig"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        actual[3]["body"]["EndpointConfig"],
        json!({"Aliases":secondary})
    );
    assert!(!actual.iter().any(|v| v["body"].get("IPAM").is_some()
        || v["body"].get("Options").is_some()
        || v["body"].get("EnableIPv6").is_some()));
}

#[test]
fn attachment_output_capacity_refuses_before_io_and_preserves_cleanup() {
    use std::cell::Cell;

    let starts = Cell::new(0);
    let start = || starts.set(starts.get() + 1);
    let limit = 4 * 1024 * 1024;
    for (used, cap) in [
        (limit - 127, 64),
        (limit - 1, 1),
        (limit, 1),
        (usize::MAX, 1),
        (1, usize::MAX),
        (limit + 1, 1),
        (0, 0),
    ] {
        assert!(with_output_capacity(used, cap, start).is_none());
        assert_eq!(starts.get(), 0);
    }
    assert!(with_output_capacity(limit - 128, 64, start).is_some());
    assert_eq!(starts.get(), 1);
    let work_used = limit;
    let cleanup_used = 0;
    assert!(with_output_capacity(work_used, 64, start).is_none());
    assert_eq!(starts.get(), 1);
    assert!(with_output_capacity(cleanup_used, 64 * 1024, start).is_some());
    assert_eq!(starts.get(), 2);
    assert_eq!((work_used, cleanup_used), (limit, 0));
    assert!(with_output_capacity(limit - 131072, 65536, start).is_some());
    assert_eq!(starts.get(), 3);
}

#[test]
fn attachment_cleanup_budget_and_creation_collision_remain_independent() {
    assert_eq!(cleanup_reserve(5, 5), Duration::from_secs(45));
    assert_eq!(cleanup_reserve(10, 5), Duration::from_secs(55));
    let pending = Resource::new("Ab12Cd34", "oracle", "server", false);
    assert!(!pending.live && pending.id.is_none());
    assert!(canonical(&"a".repeat(64), 64));
    assert!(!canonical(&"A".repeat(64), 64));
    assert!(!pin("private/image:latest"));
}

#[test]
fn attachment_first_work_and_cleanup_survive_caught_panics_drop_and_later_attempts() {
    struct CleanupOnDrop<'a> {
        first: &'a mut FirstFailures,
        site: CleanupSite,
    }
    impl Drop for CleanupOnDrop<'_> {
        fn drop(&mut self) {
            let _ = self.first.cleanup_failed(self.site);
        }
    }
    let work = WorkSite {
        role: DiagnosticRole::Oracle,
        stage: WorkStage::PrimaryUniqueDns,
    };
    let cleanup = CleanupSite {
        origin: CleanupOrigin::Role,
        role: DiagnosticRole::Oracle,
        operation: CleanupOperation::Ownership,
        slot: DiagnosticSlot::Server,
    };
    let mut first = FirstFailures::default();
    let caught = std::panic::catch_unwind(|| panic!("synthetic attachment work failure"));
    assert!(caught.is_err());
    assert_eq!(first.work_failed(Some(work)), Some(work));
    let caught = std::panic::catch_unwind(|| panic!("synthetic attachment cleanup failure"));
    assert!(caught.is_err());
    assert_eq!(first.cleanup_failed(cleanup), Some(cleanup));
    let later = CleanupSite {
        origin: CleanupOrigin::Drop,
        operation: CleanupOperation::Delete,
        ..cleanup
    };
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _drop = CleanupOnDrop {
            first: &mut first,
            site: later,
        };
        panic!("synthetic later cleanup failure");
    }));
    assert!(caught.is_err());
    assert_eq!(
        first.cleanup_failed(CleanupSite {
            origin: CleanupOrigin::Terminal,
            ..later
        }),
        None
    );
    assert_eq!(
        first.work_failed(Some(WorkSite {
            role: DiagnosticRole::Rendered,
            stage: WorkStage::FinalReadback
        })),
        None
    );
    assert_eq!((first.work, first.cleanup), (Some(work), Some(cleanup)));
    let mut output = Vec::new();
    first.work.unwrap().write(&mut output).unwrap();
    first.cleanup.unwrap().write(&mut output).unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        concat!(
            "DOCKERLENS_NATIVE_ATTACHMENT_WORK: role=oracle stage=primary_unique_dns\n",
            "DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: origin=role role=oracle operation=ownership slot=server\n"
        )
    );
}

#[test]
fn attachment_cleanup_only_first_failure_never_becomes_a_work_failure() {
    for (operation, token) in [
        (CleanupOperation::OuterOwnership, "outer_ownership"),
        (CleanupOperation::Inspect, "inspect"),
        (CleanupOperation::Status, "status"),
        (CleanupOperation::Ownership, "ownership"),
        (CleanupOperation::Delete, "delete"),
        (CleanupOperation::NameAbsence, "name_absence"),
        (CleanupOperation::IdAbsence, "id_absence"),
    ] {
        let site = CleanupSite {
            origin: CleanupOrigin::Role,
            role: DiagnosticRole::Rendered,
            operation,
            slot: DiagnosticSlot::SecondaryPeer,
        };
        let mut first = FirstFailures::default();
        assert_eq!(first.cleanup_failed(site), Some(site));
        // Role cleanup suspends the work site before its aggregate assertion.
        assert_eq!(first.work_failed(None), None);
        for origin in [
            CleanupOrigin::Terminal,
            CleanupOrigin::Drop,
            CleanupOrigin::Role,
        ] {
            assert_eq!(
                first.cleanup_failed(CleanupSite {
                    origin,
                    operation: CleanupOperation::Delete,
                    ..site
                }),
                None
            );
        }
        assert_eq!((first.work, first.cleanup), (None, Some(site)));
        let mut output = Vec::new();
        site.write(&mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: origin=role role=rendered operation={token} slot=secondary_peer\n"
            )
        );
    }
}

#[test]
fn attachment_work_classification_and_effect_steps_are_closed() {
    for (role, stage, expected) in [
        (
            DiagnosticRole::Context,
            WorkStage::Acquisition,
            "role=context stage=acquisition",
        ),
        (
            DiagnosticRole::Oracle,
            WorkStage::ServerCreate,
            "role=oracle stage=server_create",
        ),
        (
            DiagnosticRole::Rendered,
            WorkStage::SecondarySharedHttp,
            "role=rendered stage=secondary_shared_http",
        ),
    ] {
        let site = WorkSite { role, stage };
        let mut first = FirstFailures::default();
        assert_eq!(first.work_failed(Some(site)), Some(site));
        assert_eq!(
            first.work_failed(Some(WorkSite {
                role: DiagnosticRole::Context,
                stage: WorkStage::OuterContext
            })),
            None
        );
        let mut output = Vec::new();
        site.write(&mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("DOCKERLENS_NATIVE_ATTACHMENT_WORK: {expected}\n")
        );
    }
    assert_eq!(
        EffectSide::Primary.stages().map(WorkStage::token),
        [
            "primary_peer_ownership",
            "primary_resolver",
            "primary_unique_dns",
            "primary_shared_dns",
            "primary_unique_http",
            "primary_shared_http",
            "primary_direct_http"
        ]
    );
    assert_eq!(
        EffectSide::Secondary.stages().map(WorkStage::token),
        [
            "secondary_peer_ownership",
            "secondary_resolver",
            "secondary_unique_dns",
            "secondary_shared_dns",
            "secondary_unique_http",
            "secondary_shared_http",
            "secondary_direct_http"
        ]
    );
}

#[test]
fn attachment_diagnostic_write_failure_does_not_reset_first_failure() {
    struct Refused;
    impl Write for Refused {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("synthetic diagnostic refusal"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let site = WorkSite {
        role: DiagnosticRole::Oracle,
        stage: WorkStage::PrimaryUniqueHttp,
    };
    let mut first = FirstFailures::default();
    assert!(
        first
            .work_failed(Some(site))
            .unwrap()
            .write(&mut Refused)
            .is_err()
    );
    assert_eq!(
        first.work_failed(Some(WorkSite {
            stage: WorkStage::SecondaryDirectHttp,
            ..site
        })),
        None
    );
    assert_eq!(first.work, Some(site));
    assert!(first.cleanup.is_none());
}

#[test]
fn rich_rendered_server_delete_uses_only_the_owned_role_window() {
    let mut server = Resource::new("Ab12Cd34", "rendered", "server", true);
    server.id = Some("a".repeat(64));
    server.live = true;
    let owned = [server.clone()];
    let window = CaptureWindow::cleanup_delete(true, CleanupOrigin::Role, &owned, 0);
    assert_eq!(
        window,
        CaptureWindow::RenderedServerDelete { tail_calls: 4 }
    );
    assert_eq!((window.curl_seconds(), window.term_after()), ("1", "1.25s"));

    for (rich, origin) in [
        (false, CleanupOrigin::Role),
        (true, CleanupOrigin::Terminal),
        (true, CleanupOrigin::Drop),
    ] {
        assert_eq!(
            CaptureWindow::cleanup_delete(rich, origin, &owned, 0),
            CaptureWindow::Cleanup
        );
    }
    for ineligible in [
        Resource {
            role: "oracle".into(),
            ..server.clone()
        },
        Resource {
            slot: "primary_peer".into(),
            ..server.clone()
        },
        Resource {
            network: true,
            ..server.clone()
        },
        Resource {
            id: None,
            ..server.clone()
        },
        Resource {
            live: false,
            ..server.clone()
        },
        Resource {
            deleted: true,
            ..server
        },
    ] {
        assert_eq!(
            CaptureWindow::cleanup_delete(true, CleanupOrigin::Role, &[ineligible], 0),
            CaptureWindow::Cleanup
        );
    }
    for (cleanup, curl, term) in [(true, "0.5", "0.75s"), (false, "2", "3s")] {
        let standard = CaptureWindow::standard(cleanup);
        assert_eq!(
            (standard.curl_seconds(), standard.term_after()),
            (curl, term)
        );
        assert!(standard.admits_spawn(|| panic!("standard calls use the existing deadline check")));
    }
}

#[test]
fn rich_rendered_server_delete_reserves_its_tail_before_spawn() {
    let mut resources = Vec::new();
    for role in ["oracle", "rendered"] {
        for (index, slot) in rich::SLOTS.into_iter().enumerate() {
            let mut item = Resource::new("Ab12Cd34", role, slot, true);
            item.id = Some(format!("{index:064x}"));
            item.live = role == "rendered";
            item.deleted = role == "oracle";
            resources.push(item);
        }
    }
    let server = 8;
    let peer = 9;
    // At most 52 charged one-second slots plus this half-second and the
    // original publication floor fit under the existing 55s admission.
    let history = resources.len();
    let live = history / 2;
    let first_calls = 2 + 6 * live;
    let last_calls = 2 + 2 * live + 4 * history;
    let charged_calls = first_calls + last_calls;
    let api_calls = charged_calls - 4; // Two outer reads and two Docker charges.
    let cap = cleanup_reserve(history, live);
    assert_eq!(cap, Duration::from_secs(55));
    assert_eq!((first_calls, last_calls), (32, 52));
    assert!(Duration::from_secs(last_calls as u64 + 2 - 1) + RENDERED_SERVER_DELETE_BOUND < cap);
    assert!(charged_calls < 160);
    assert!(api_calls * 2 * (16 * 1024 + 8) + 2 * (2 * 65536 + 65536) < OUTPUT_BUDGET);

    for peer_failed in [false, true] {
        resources[peer].deleted = !peer_failed;
        // A failed peer stays live, but its loop iteration has already
        // passed. A missing bridge ID still needs room for a later ID read.
        resources[5].id = None;
        for (already_deleted, tail_calls, boundary_ms) in [(false, 46, 49_500), (true, 44, 47_500)]
        {
            resources[6].deleted = already_deleted;
            let window =
                CaptureWindow::cleanup_delete(true, CleanupOrigin::Role, &resources, server);
            assert_eq!(window, CaptureWindow::RenderedServerDelete { tail_calls });
            let cutoff = Duration::from_millis(boundary_ms);
            assert!(window.admits_spawn(|| cutoff + Duration::from_millis(1)));
            assert!(!window.admits_spawn(|| cutoff));
            assert!(!window.admits_spawn(|| cutoff - Duration::from_millis(1)));
            assert!(!window.admits_spawn(|| Duration::from_secs(2)));
            // A successful request or a failure at the hard limit spends
            // the same reservation. Both leave the full tail plus 2s.
            assert_eq!(
                cutoff - RENDERED_SERVER_DELETE_BOUND,
                Duration::from_secs(tail_calls as u64 + 2)
            );
        }
    }
    // Even after the extended request has failed, Drop uses the old
    // standard window, so the extra time cannot be charged twice.
    assert_eq!(
        CaptureWindow::cleanup_delete(true, CleanupOrigin::Drop, &resources, server),
        CaptureWindow::Cleanup
    );
}

#[test]
fn rich_rendered_server_delete_detail_classifies_existing_results() {
    use std::process::ExitStatus;

    for (status, expected) in [
        (0, RenderedDeleteFailure::MalformedHttp),
        (28 << 8, RenderedDeleteFailure::Exit(28)),
        (124 << 8, RenderedDeleteFailure::Exit(124)),
        (255 << 8, RenderedDeleteFailure::Exit(255)),
        (9, RenderedDeleteFailure::Signal(9)),
        (127, RenderedDeleteFailure::Unknown),
    ] {
        assert_eq!(
            RenderedDeleteFailure::after_capture(ExitStatus::from_raw(status)),
            expected
        );
    }
    for (code, suffix, expected) in [
        (204, b"204".as_slice(), None),
        (404, b"404", Some(RenderedDeleteFailure::Http(404))),
        (409, b"409", Some(RenderedDeleteFailure::Http(409))),
        (503, b"503", Some(RenderedDeleteFailure::Http(503))),
        (0, b"000", Some(RenderedDeleteFailure::Unknown)),
        (600, b"600", Some(RenderedDeleteFailure::Unknown)),
        (409, b"+409", Some(RenderedDeleteFailure::MalformedHttp)),
    ] {
        assert_eq!(RenderedDeleteFailure::after_http(code, suffix), expected);
    }
    for (detail, expected) in [
        (RenderedDeleteFailure::PreIo, "result=pre_io"),
        (RenderedDeleteFailure::Capture, "result=capture"),
        (RenderedDeleteFailure::Exit(124), "exit=124"),
        (RenderedDeleteFailure::Signal(15), "signal=15"),
        (
            RenderedDeleteFailure::MalformedHttp,
            "result=malformed_http",
        ),
        (RenderedDeleteFailure::Http(409), "http=409"),
        (RenderedDeleteFailure::Unknown, "result=unknown"),
    ] {
        let mut output = Vec::new();
        detail.write(&mut output).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "DOCKERLENS_NATIVE_DELETE_DETAIL: origin=role role=rendered operation=delete slot=server {expected}\n"
            )
        );
    }
}

#[test]
fn rich_disconnect_is_limited_to_the_held_same_role_secondary_and_server() {
    fn held(role: &str, slot: &str, ch: &str) -> Resource {
        let mut resource = Resource::new("Ab12Cd34", role, slot, true);
        resource.id = Some(ch.repeat(64));
        resource.live = true;
        resource
    }
    let network = held("oracle", "secondary_network", "a");
    let primary = held("oracle", "primary_network", "b");
    let server = held("oracle", "server", "c");
    let peer = held("oracle", "primary_peer", "d");
    let other_server = held("rendered", "server", "e");
    let mut deleted = held("oracle", "server", "f");
    deleted.live = false;
    deleted.deleted = true;
    let members = [server, peer, other_server, deleted];
    let path = format!("/v1.41/networks/{}/disconnect", "a".repeat(64));
    let body = json!({"Container":"c".repeat(64),"Force":false});
    let allowed = |path: &str, body: Option<&Value>| {
        rich_disconnect_allowed(&network, &members, "/v1.41", path, body)
    };
    assert!(allowed(&path, Some(&body)));
    assert!(!allowed(&path, None));
    for wrong in [
        json!({"Container":"d".repeat(64),"Force":false}),
        json!({"Container":"e".repeat(64),"Force":false}),
        json!({"Container":"f".repeat(64),"Force":false}),
        json!({"Container":"c".repeat(64),"Force":true}),
        json!({"Container":"c".repeat(64)}),
        json!({"Container":"c".repeat(64),"Force":false,"Extra":false}),
    ] {
        assert!(!allowed(&path, Some(&wrong)));
    }
    assert!(!allowed(
        "/v1.41/networks/dl-nr-Ab12Cd34-oracle-secondary-network/disconnect",
        Some(&body)
    ));
    let primary_path = format!("/v1.41/networks/{}/disconnect", "b".repeat(64));
    assert!(!rich_disconnect_allowed(
        &primary,
        &members,
        "/v1.41",
        &primary_path,
        Some(&body)
    ));
}
