//! Independent live probes admit an observed target context only for this daemon.
//! This test-only executor applies a closed set of inert renderer requests.

use std::fs;
use std::io::{Read, Write};
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::acquisition::{
    Endpoint, Limits, NativeId, ReadRequest, RootKind, SelectionReason, Selector, acquire,
};
use crate::decoder::decode_capture;
use crate::evidence::CaptureRoute;
use crate::native_network_tests::UniqueDiagnosticJson;
use crate::observation::ResourceRef;
use crate::target::{
    Argument, ContainerIntent, ContainerLabel, ContainerSettings, DockerApiRenderer, DockerPlanner,
    EnvironmentAssignment, Healthcheck, ImageCommand, ImageReference, Mount,
    NetworkAttachmentIntent, NetworkCreate, NetworkIntent, NetworkRole, NetworkSource, Planner,
    PortBinding, Protocol, Renderer, RestartPolicy, TargetIdentity, TargetIntent, TargetResource,
};
use crate::version::{
    ApiVersion, Capability, CapabilityFact, CapabilityScope, CapabilityState, DaemonMode,
    EngineBuild, FactProvenance, TargetCapabilities, TargetCapabilityCatalog,
    TargetProfileIdentity, ValidatedCapabilities,
};
use serde_json::{Value, json};

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("native harness must supply {name}"))
}

fn acquisition_api_from_exchanges(
    exchanges: impl IntoIterator<Item = (bool, Option<ApiVersion>)>,
) -> Result<ApiVersion, &'static str> {
    let mut negotiated = None;
    for (unversioned_request, version) in exchanges {
        if unversioned_request {
            if version.is_some() {
                return Err("unversioned request carried an API version");
            }
            continue;
        }
        let version = version.ok_or("versioned request omitted its API version")?;
        if negotiated.is_some_and(|previous| previous != version) {
            return Err("versioned requests used mixed API versions");
        }
        negotiated = Some(version);
    }
    negotiated.ok_or("capture contains no versioned request")
}

#[test]
fn acquisition_api_uses_versioned_capture_requests_and_fails_closed() {
    let advertised = ApiVersion::new(NonZeroU16::new(1).unwrap(), 56);
    let negotiated = ApiVersion::new(NonZeroU16::new(1).unwrap(), 49);
    assert_eq!(
        acquisition_api_from_exchanges([
            (true, None),
            (false, Some(negotiated)),
            (false, Some(negotiated))
        ]),
        Ok(negotiated)
    );
    assert_ne!(advertised, negotiated);
    assert!(acquisition_api_from_exchanges([(true, None)]).is_err());
    assert!(acquisition_api_from_exchanges([(true, None), (false, None)]).is_err());
    assert!(
        acquisition_api_from_exchanges([
            (true, None),
            (false, Some(negotiated)),
            (false, Some(advertised))
        ])
        .is_err()
    );
    assert!(
        acquisition_api_from_exchanges([(true, Some(advertised)), (false, Some(negotiated))])
            .is_err()
    );
}

fn direct_body(name: &str) -> Value {
    let path = PathBuf::from(required("NATIVE_CAPTURE_DIR")).join(name);
    let status = fs::read_to_string(path.with_extension("status")).expect("direct API status");
    assert_eq!(status.trim(), "200");
    serde_json::from_slice(&fs::read(path).expect("direct API body")).expect("native JSON")
}

fn api(method: &str, path: &str, body: Option<&Value>) -> (u16, Vec<u8>) {
    target_api(None, method, path, body)
}

fn target_api_failure(code: Option<i32>, output: &[u8]) -> &'static str {
    match code {
        Some(22) => {
            let footer = output
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map(|split| &output[split + 1..]);
            match footer {
                Some(b"400") => "http_bad_request",
                Some(b"403") => "http_forbidden",
                Some(b"404") => "http_not_found",
                Some(b"409") => "http_conflict",
                Some([b'5', b'0'..=b'9', b'0'..=b'9']) => "http_server",
                _ => "http_rejected",
            }
        }
        Some(7) => "connect",
        Some(28) => "timeout",
        Some(_) => "curl_nonzero",
        None => "signal",
    }
}

fn target_api(
    stage: Option<&'static str>,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Vec<u8>) {
    assert!(path.starts_with("/v") || path == "/version");
    let socket = required("NATIVE_ENGINE_SOCKET");
    let mut command = Command::new("curl");
    command.args(["-fsS", "--max-time", "15", "--unix-socket", &socket]);
    command.args(["-X", method, "-H", "Content-Type: application/json"]);
    if body.is_some() {
        command.args(["--data-binary", "@-"]);
        command.stdin(Stdio::piped());
    } else if method == "POST" {
        command.args(["--data-binary", ""]);
    }
    command.args(["-w", "\n%{http_code}", &format!("http://localhost{path}")]);
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = command.spawn().expect("test-only curl available");
    if let Some(body) = body {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(serde_json::to_string(body).unwrap().as_bytes())
            .expect("write bounded synthetic request");
    }
    let output = child.wait_with_output().expect("Engine API response");
    if let Some(stage) = stage.filter(|_| !output.status.success()) {
        let exit = target_api_failure(output.status.code(), &output.stdout);
        eprintln!("DOCKERLENS_NATIVE_TARGET_RENDER: stage={stage} exit={exit}");
    }
    assert!(
        output.status.success(),
        "test-only Engine API request failed"
    );
    let split = output
        .stdout
        .iter()
        .rposition(|byte| *byte == b'\n')
        .expect("HTTP status marker");
    let status = std::str::from_utf8(&output.stdout[split + 1..])
        .unwrap()
        .parse()
        .expect("numeric HTTP status");
    (status, output.stdout[..split].to_vec())
}

const INNER_DOCKER_TIMEOUT: Duration = Duration::from_secs(60);

fn inner_docker_command(args: &[&str]) -> Command {
    let outer = required("NATIVE_OUTER_CONTAINER_ID");
    let mut command = Command::new(crate::native_outer_test_command::timeout_program());
    command.arg(INNER_DOCKER_TIMEOUT.as_secs().to_string());
    if required("NATIVE_PODMAN_USE_SUDO") == "1" {
        command.args(["sudo", "-n"]);
        command.args(crate::native_outer_test_command::prefix());
    } else {
        command.args(crate::native_outer_test_command::prefix());
    }
    command.args([
        "exec",
        &outer,
        "docker",
        "-H",
        "unix:///dockerlens-native/docker.sock",
    ]);
    command.args(args);
    command
}

fn inner_docker(args: &[&str]) -> Vec<u8> {
    target_inner_docker(None, args)
}

fn target_cli_failure(code: Option<i32>) -> &'static str {
    match code {
        // The outer timer and nested clients share the status channel.
        Some(124) => "exit_124",
        Some(125) => "exit_125",
        Some(126 | 127) => "exit_126_or_127",
        Some(137) => "exit_137",
        Some(_) => "cli_nonzero",
        None => "signal",
    }
}

const TCP_STDERR_LIMIT: usize = 8192;

fn complete_tcp_stderr(mut stderr: impl Read) -> Option<Vec<u8>> {
    let mut retained = Some(Vec::new());
    let mut chunk = [0_u8; 4096];
    loop {
        let count = match stderr.read(&mut chunk) {
            Ok(0) => return retained,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if let Some(bytes) = &mut retained {
            if count <= TCP_STDERR_LIMIT - bytes.len() {
                bytes.extend_from_slice(&chunk[..count]);
            } else {
                // Keep draining the original pipe, but never classify a prefix or tail.
                retained = None;
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TcpStderr(&'static str, Option<&'static str>);

// Only classify the terminal cause of a complete OCI-create frame. As in the
// startup probes, the labels describe reported errors, not the host cause.
fn oci_create_detail(message: &str) -> Option<&'static str> {
    let message = message.strip_suffix('.').unwrap_or(message);
    let message = message.strip_suffix(": unknown").unwrap_or(message);
    let (context, cause) = message.rsplit_once(": ").unwrap_or(("", message));
    let operation = context.rsplit(": ").next().unwrap_or("");
    match (operation, cause) {
        (
            "unable to spawn stage-1" | "failed to spawn stage-1",
            "resource temporarily unavailable" | "EAGAIN",
        ) => Some("stage1_eagain"),
        (
            "unable to spawn stage-2" | "failed to spawn stage-2",
            "resource temporarily unavailable" | "EAGAIN",
        ) => Some("stage2_eagain"),
        (
            "unable to spawn stage-1" | "failed to spawn stage-1",
            "operation not permitted" | "permission denied",
        ) => Some("stage1_permission"),
        (
            "unable to spawn stage-2" | "failed to spawn stage-2",
            "operation not permitted" | "permission denied",
        ) => Some("stage2_permission"),
        (
            "can't get final child's PID from pipe" | "unable to get final child pid from pipe",
            "EOF" | "unexpected end of file",
        ) => Some("final_pid_pipe_eof"),
        (
            "can't get final child's PID from pipe" | "unable to get final child pid from pipe",
            "connection reset by peer",
        ) => Some("final_pid_pipe_reset"),
        ("read init-p", "EOF" | "unexpected end of file") => Some("init_pipe_eof"),
        ("read init-p", "connection reset by peer") => Some("init_pipe_reset"),
        (_, "resource temporarily unavailable" | "EAGAIN") => Some("resource_unavailable"),
        (_, "too many open files" | "too many open files in system" | "EMFILE" | "ENFILE") => {
            Some("file_descriptors")
        }
        (_, "cannot allocate memory") => Some("memory"),
        (_, "no space left on device" | "disk quota exceeded") => Some("storage"),
        (_, "operation not permitted" | "permission denied") => Some("permission"),
        (_, "invalid argument") => Some("invalid_argument"),
        _ => None,
    }
}

fn classify_tcp_stderr(stderr: Option<&[u8]>) -> TcpStderr {
    let Some(stderr) = stderr else {
        return TcpStderr("unavailable", None);
    };
    if stderr.is_empty() {
        return TcpStderr("empty", None);
    }
    let Ok(stderr) = std::str::from_utf8(stderr) else {
        return TcpStderr("unavailable", None);
    };
    if !stderr
        .bytes()
        .all(|byte| matches!(byte, b'\n' | b' '..=b'~'))
    {
        return TcpStderr("unavailable", None);
    }
    let Some(message) = stderr.strip_suffix('\n') else {
        return TcpStderr("unavailable", None);
    };
    let message = message
        .strip_suffix("\n\nRun 'docker run --help' for more information")
        .or_else(|| message.strip_suffix("\nSee 'docker run --help'."))
        .unwrap_or(message);
    if message.contains('\n') {
        return TcpStderr("unclassified", None);
    }
    let message = message.strip_prefix("docker: ").unwrap_or(message);
    if message == "Cannot connect to the Docker daemon at unix:///dockerlens-native/docker.sock. Is the docker daemon running?"
        || message == "permission denied while trying to connect to the docker API at unix:///dockerlens-native/docker.sock"
        || message
            .strip_prefix("failed to connect to the docker API at unix:///dockerlens-native/docker.sock; check if the path is correct and if the daemon is running: ")
            .is_some_and(|detail| !detail.trim().is_empty())
    {
        return TcpStderr("inner_socket", None);
    }
    let Some(response) = message.strip_prefix("Error response from daemon: ") else {
        return TcpStderr("unclassified", None);
    };
    if response.trim().is_empty() {
        return TcpStderr("unclassified", None);
    }
    let task = response
        .strip_prefix("failed to create task for container: ")
        .unwrap_or(response);
    let runtime = task
        .strip_prefix("failed to create shim task: ")
        .unwrap_or(task);
    if let Some(detail) = runtime
        .strip_prefix("OCI runtime create failed: ")
        .filter(|detail| !detail.trim().is_empty())
    {
        return TcpStderr("oci_create", oci_create_detail(detail));
    }
    for (prefix, category) in [
        ("OCI runtime start failed: ", "oci_start"),
        ("OCI runtime exec failed: ", "oci_exec"),
    ] {
        if runtime
            .strip_prefix(prefix)
            .is_some_and(|detail| !detail.trim().is_empty())
        {
            return TcpStderr(category, None);
        }
    }
    if runtime != response && !runtime.trim().is_empty() {
        return TcpStderr("containerd_task", None);
    }
    TcpStderr("daemon_response", None)
}

fn target_tcp_output(mut command: Command) -> (Output, Option<TcpStderr>) {
    let started = Instant::now();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("isolated inner Docker CLI");
    let stderr = child.stderr.take().expect("private TCP probe stderr");
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(complete_tcp_stderr(stderr));
    });
    let output = child.wait_with_output().expect("isolated inner Docker CLI");
    let category = (output.status.code() == Some(125)).then(|| {
        let remaining = INNER_DOCKER_TIMEOUT
            .saturating_sub(started.elapsed())
            .min(Duration::from_secs(2));
        let stderr = receiver.recv_timeout(remaining).ok().flatten();
        classify_tcp_stderr(stderr.as_deref())
    });
    (output, category)
}

fn target_inner_docker(stage: Option<&'static str>, args: &[&str]) -> Vec<u8> {
    let mut command = inner_docker_command(args);
    let (output, stderr_category) = if stage == Some("tcp_read") {
        target_tcp_output(command)
    } else {
        command.stderr(Stdio::null());
        (command.output().expect("isolated inner Docker CLI"), None)
    };
    if let Some(stage) = stage.filter(|_| !output.status.success()) {
        let exit = target_cli_failure(output.status.code());
        match stderr_category {
            Some(TcpStderr(category, Some(detail))) => eprintln!(
                "DOCKERLENS_NATIVE_TARGET_RENDER: stage={stage} exit={exit} stderr={category} detail={detail}"
            ),
            Some(TcpStderr(category, None)) => eprintln!(
                "DOCKERLENS_NATIVE_TARGET_RENDER: stage={stage} exit={exit} stderr={category}"
            ),
            None => eprintln!("DOCKERLENS_NATIVE_TARGET_RENDER: stage={stage} exit={exit}"),
        }
    }
    assert!(
        output.status.success(),
        "independent inner Docker probe failed"
    );
    output.stdout
}

#[test]
fn rendered_target_failure_uses_only_closed_status_categories() {
    let response: &[u8] = b"private body\n500\n403";
    assert_eq!(target_api_failure(Some(22), response), "http_forbidden");
    for (response, expected) in [
        ("\n400", "http_bad_request"),
        ("\n404", "http_not_found"),
        ("\n409", "http_conflict"),
        ("\n503", "http_server"),
        ("\n401", "http_rejected"),
        ("500", "http_rejected"),
        ("\n500 private-path", "http_rejected"),
        ("\n5xx", "http_rejected"),
        ("\n500\n", "http_rejected"),
    ] {
        assert_eq!(target_api_failure(Some(22), response.as_bytes()), expected);
    }
    for (status, expected) in [
        (Some(7), "connect"),
        (Some(28), "timeout"),
        (Some(52), "curl_nonzero"),
        (None, "signal"),
    ] {
        assert_eq!(target_api_failure(status, response), expected);
    }
    for (status, expected) in [
        (Some(1), "cli_nonzero"),
        (Some(124), "exit_124"),
        (Some(125), "exit_125"),
        (Some(126), "exit_126_or_127"),
        (Some(127), "exit_126_or_127"),
        (Some(137), "exit_137"),
        (None, "signal"),
    ] {
        assert_eq!(target_cli_failure(status), expected);
    }
}

#[test]
fn rendered_tcp_stderr_requires_complete_finite_docker_frames() {
    let response = "docker: Error response from daemon: ";
    for (private, expected) in [
        (
            "failed to create task for container: failed to create shim task: OCI runtime create failed: /private/create",
            "oci_create",
        ),
        ("OCI runtime start failed: /private/start", "oci_start"),
        ("OCI runtime exec failed: /private/exec", "oci_exec"),
        (
            "failed to create shim task: /private/socket",
            "containerd_task",
        ),
        (
            "failed to read /private/OCI runtime exec failed: details",
            "daemon_response",
        ),
    ] {
        let line = format!("{response}{private}\n\nRun 'docker run --help' for more information\n");
        assert_eq!(
            classify_tcp_stderr(Some(line.as_bytes())),
            TcpStderr(expected, None)
        );
    }
    let socket = b"permission denied while trying to connect to the docker API at unix:///dockerlens-native/docker.sock\n";
    assert_eq!(
        classify_tcp_stderr(Some(socket)),
        TcpStderr("inner_socket", None)
    );
    for text in [
        b"wget: /private/OCI runtime create failed: opaque\n".as_slice(),
        b"docker: Error response from daemon: OCI runtime create failed: /private/secret\nsecond conflicting record\n",
        b"Error response from daemon: \n",
    ] {
        assert_eq!(classify_tcp_stderr(Some(text)), TcpStderr("unclassified", None));
    }
    assert_eq!(
        classify_tcp_stderr(Some(
            b"Error response from daemon: failed to create task for container: \n"
        )),
        TcpStderr("daemon_response", None)
    );
    for malformed in [
        b"unterminated".as_slice(),
        b"docker: Error response from daemon: OCI runtime create failed: x\0y\n",
        b"bad \xff encoding\n",
        b"docker: Error response from daemon: OCI runtime exec failed: x\r\n",
    ] {
        assert_eq!(
            classify_tcp_stderr(Some(malformed)),
            TcpStderr("unavailable", None)
        );
    }
    assert_eq!(classify_tcp_stderr(Some(b"")), TcpStderr("empty", None));
    assert_eq!(classify_tcp_stderr(None), TcpStderr("unavailable", None));

    let bytes = vec![b'x'; TCP_STDERR_LIMIT];
    assert_eq!(complete_tcp_stderr(bytes.as_slice()).unwrap(), bytes);
    let mut overflow = std::io::Cursor::new(vec![b'x'; TCP_STDERR_LIMIT + 10_000]);
    assert!(complete_tcp_stderr(&mut overflow).is_none());
    assert_eq!(overflow.position() as usize, overflow.get_ref().len());
}

#[test]
fn rendered_tcp_oci_create_details_are_closed_terminal_causes() {
    for (private, detail) in [
        (
            "runc create failed: unable to start container process: unable to spawn stage-1: resource temporarily unavailable: unknown",
            "stage1_eagain",
        ),
        (
            "runc create failed: failed to spawn stage-2: EAGAIN: unknown.",
            "stage2_eagain",
        ),
        (
            "unable to spawn stage-1: operation not permitted",
            "stage1_permission",
        ),
        (
            "failed to spawn stage-2: permission denied",
            "stage2_permission",
        ),
        (
            "runc create failed: unable to start container process: can't get final child's PID from pipe: EOF: unknown",
            "final_pid_pipe_eof",
        ),
        (
            "unable to get final child pid from pipe: connection reset by peer",
            "final_pid_pipe_reset",
        ),
        (
            "unable to start container process: read init-p: EOF",
            "init_pipe_eof",
        ),
        ("read init-p: connection reset by peer", "init_pipe_reset"),
        (
            "fork/exec /private/runner/secret: resource temporarily unavailable",
            "resource_unavailable",
        ),
        (
            "open /private/runner/secret: too many open files",
            "file_descriptors",
        ),
        (
            "create /private/runner/secret: cannot allocate memory",
            "memory",
        ),
        (
            "create /private/runner/secret: no space left on device",
            "storage",
        ),
        (
            "apply /private/runner/secret: operation not permitted",
            "permission",
        ),
        (
            "read /private/runner/secret: invalid argument",
            "invalid_argument",
        ),
    ] {
        let line = format!(
            "docker: Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: {private}\n\nRun 'docker run --help' for more information\n"
        );
        assert_eq!(
            classify_tcp_stderr(Some(line.as_bytes())),
            TcpStderr("oci_create", Some(detail)),
        );
    }
    for private in [
        "read /private/resource temporarily unavailable/data",
        "read /private/runner/secret: operation not permitted by synthetic-secret",
        "unable to spawn stage-1: resource temporarily unavailable: daemon-specific suffix",
        "prefix read init-p: EOF",
        "unable to spawn stage-2: permission denied: appended field",
        "unknown /private/runner/secret",
    ] {
        let line = format!(
            "Error response from daemon: OCI runtime create failed: {private}\nSee 'docker run --help'.\n"
        );
        assert_eq!(
            classify_tcp_stderr(Some(line.as_bytes())),
            TcpStderr("oci_create", None)
        );
    }
    assert_eq!(
        classify_tcp_stderr(Some(
            b"Error response from daemon: OCI runtime start failed: read init-p: EOF\n"
        )),
        TcpStderr("oci_start", None),
    );
}

#[test]
fn rendered_tcp_command_preserves_real_status_and_stdout() {
    for (code, expected) in [
        (0, None),
        (124, None),
        (125, Some(TcpStderr("oci_create", Some("init_pipe_eof")))),
    ] {
        let (input, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"parent input\n").unwrap();
        drop(writer);
        let mut command = Command::new("/bin/sh");
        command.stdin(input);
        command.args([
            "-c",
            "if IFS= read -r line; then exit 90; fi; printf 'native-tcp-canary\\n'; printf 'docker: Error response from daemon: OCI runtime create failed: /private/secret: read init-p: EOF\\n' >&2; exit \"$1\"",
            "inert-probe",
            &code.to_string(),
        ]);
        let (output, category) = target_tcp_output(command);
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(output.stdout, b"native-tcp-canary\n");
        assert!(output.stderr.is_empty());
        assert_eq!(category, expected);
    }
}

fn bounded_error_tail(mut stderr: impl Read) -> Vec<u8> {
    const LIMIT: usize = 8192;
    let mut tail = Vec::with_capacity(LIMIT);
    let mut chunk = [0_u8; 4096];
    loop {
        let count = match stderr.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        tail.extend_from_slice(&chunk[..count]);
        if tail.len() > LIMIT {
            tail.drain(..tail.len() - LIMIT);
        }
    }
    tail
}

fn start_failure_category(stderr: &[u8]) -> &'static str {
    let message = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if message.contains("uidmap") || message.contains("newuidmap") {
        "uidmap"
    } else if message.contains("user namespace") || message.contains("userns") {
        "userns"
    } else if message.contains("cgroup") {
        "cgroup"
    } else if message.contains("network")
        || message.contains("iptables")
        || message.contains("slirp")
    {
        "network"
    } else if message.contains("mount") || message.contains("overlay") || message.contains("fuse") {
        "mount"
    } else if message.contains("no space left") || message.contains("quota") {
        "storage"
    } else if message.contains("runc") || message.contains("oci runtime") {
        "runtime"
    } else if message.contains("permission denied") || message.contains("operation not permitted") {
        "permission"
    } else {
        "unclassified"
    }
}

fn start_failure_reason(stderr: &[u8]) -> &'static str {
    let message = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if message.contains("operation not permitted") {
        "operation_not_permitted"
    } else if message.contains("permission denied") {
        "permission_denied"
    } else if message.contains("invalid argument") {
        "invalid_argument"
    } else if message.contains("read-only file system") || message.contains("read-only filesystem")
    {
        "read_only_filesystem"
    } else if message.contains("no such file or directory") || message.contains("not found") {
        "not_found"
    } else if message.contains("timed out") || message.contains("timeout") {
        "timeout"
    } else {
        "unclassified"
    }
}

enum TargetStartRole {
    Source,
    VolumeReadOnly,
}

impl TargetStartRole {
    fn failure(&self, exit: &str) {
        let role = match self {
            Self::Source => "source",
            Self::VolumeReadOnly => "volume_ro",
        };
        eprintln!("DOCKERLENS_NATIVE_TARGET_START: role={role} exit={exit}");
    }
}

fn start_native_source(role: TargetStartRole, container_id: &str) {
    let mut command = inner_docker_command(&["start", container_id]);
    command.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap_or_else(|_| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_exec");
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_reason_unclassified");
        role.failure("spawn");
        panic!("isolated inner Docker start probe unavailable");
    });
    let stderr = child.stderr.take().expect("bounded Docker start stderr");
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(bounded_error_tail(stderr));
    });
    let status = child.wait().unwrap_or_else(|_| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_exec");
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_reason_unclassified");
        role.failure("wait");
        panic!("isolated inner Docker start probe wait failed");
    });
    let error_tail = match receiver.recv_timeout(Duration::from_secs(2)) {
        Ok(tail) => tail,
        Err(RecvTimeoutError::Timeout) => {
            eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_timeout");
            eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_reason_timeout");
            role.failure("capture_timeout");
            panic!("isolated inner Docker start stderr did not close");
        }
        Err(RecvTimeoutError::Disconnected) => {
            eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_exec");
            eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_reason_unclassified");
            role.failure("capture_failed");
            panic!("isolated inner Docker start probe read failed");
        }
    };
    if !status.success() {
        let category = if status.code() == Some(124) {
            "timeout"
        } else {
            start_failure_category(&error_tail)
        };
        let reason = if status.code() == Some(124) {
            "timeout"
        } else {
            start_failure_reason(&error_tail)
        };
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_{category}");
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_start_reason_{reason}");
        role.failure(target_cli_failure(status.code()));
        panic!("independent inner Docker start failed");
    }
}

#[test]
fn start_failure_classifier_is_closed_and_uses_bounded_private_input() {
    let category = start_failure_category(b"protected-secret: cgroup: operation not permitted");
    assert_eq!(category, "cgroup");
    assert!(!category.contains("protected-secret"));
    let reason = start_failure_reason(b"protected-secret: mount: operation not permitted");
    assert_eq!(reason, "operation_not_permitted");
    assert!(!reason.contains("protected-secret"));
    for (message, expected) in [
        ("permission denied", "permission_denied"),
        ("invalid argument", "invalid_argument"),
        ("read-only file system", "read_only_filesystem"),
        ("no such file or directory", "not_found"),
        ("timed out", "timeout"),
    ] {
        assert_eq!(
            start_failure_reason(format!("protected-secret: {message}").as_bytes()),
            expected
        );
    }
    assert_eq!(
        start_failure_category(b"protected-secret only"),
        "unclassified"
    );
    assert_eq!(
        start_failure_reason(b"protected-secret only"),
        "unclassified"
    );
    assert_eq!(start_failure_category(&[0xff, 0xfe]), "unclassified");
    assert_eq!(start_failure_reason(&[0xff, 0xfe]), "unclassified");
    let mut oversized = vec![b'x'; 16_384];
    oversized.extend_from_slice(b"protected-secret user namespace");
    let tail = bounded_error_tail(oversized.as_slice());
    assert_eq!(tail.len(), 8192);
    assert_eq!(start_failure_category(&tail), "userns");
}

#[test]
fn start_error_tail_wait_has_a_deadline_if_a_writer_remains_open() {
    let (mut writer, reader) = UnixStream::pair().unwrap();
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(bounded_error_tail(reader));
    });
    writer.write_all(b"protected-secret").unwrap();
    assert!(matches!(
        receiver.recv_timeout(Duration::from_millis(20)),
        Err(RecvTimeoutError::Timeout)
    ));
    drop(writer);
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(1)).unwrap(),
        b"protected-secret"
    );
}

// Test-only independent evidence from the outer container's own /proc view.
// Neither the harness lane name nor a missing /info marker establishes rootful mode.
fn dockerd_effective_uid() -> u32 {
    let outer = required("NATIVE_OUTER_CONTAINER_ID");
    let mut command = Command::new(crate::native_outer_test_command::timeout_program());
    command.arg("15");
    if required("NATIVE_PODMAN_USE_SUDO") == "1" {
        command.args(["sudo", "-n"]);
        command.args(crate::native_outer_test_command::prefix());
    } else {
        command.args(crate::native_outer_test_command::prefix());
    }
    command.args([
        "exec",
        &outer,
        "sh",
        "-ec",
        r#"count=0; effective=
for status in /proc/[0-9]*/status; do
  [ -f "$status" ] || continue
  IFS= read -r comm < "${status%/status}/comm" || continue
  [ "$comm" = dockerd ] || continue
  count=$((count + 1))
  while read -r key real uid saved filesystem; do
    if [ "$key" = Uid: ]; then effective=$uid; break; fi
  done < "$status"
done
printf '%s:%s\n' "$count" "$effective""#,
    ]);
    command.stderr(Stdio::null());
    let output = command.output().unwrap_or_else(|_| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_uid_probe_failed");
        panic!("isolated dockerd UID probe failed");
    });
    if !output.status.success() {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_uid_probe_failed");
        panic!("dockerd UID probe failed");
    }
    let result = std::str::from_utf8(&output.stdout).unwrap_or_else(|_| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_uid_shape");
        panic!("dockerd UID probe was not UTF-8");
    });
    let (count, effective) = result.trim().split_once(':').unwrap_or_else(|| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_uid_shape");
        panic!("dockerd UID probe shape");
    });
    if count != "1" {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_uid_count");
        panic!("expected exactly one inner dockerd");
    }
    if effective.is_empty() || !effective.bytes().all(|byte| byte.is_ascii_digit()) {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_uid_shape");
        panic!("dockerd effective UID is not numeric");
    }
    effective.parse().unwrap_or_else(|_| {
        eprintln!("DOCKERLENS_NATIVE_CHECK: target_uid_shape");
        panic!("bounded numeric dockerd effective UID");
    })
}

fn assert_all_interface_binding(container: &Value, key: &str, host_port: &str) {
    let bindings = container["HostConfig"]["PortBindings"][key]
        .as_array()
        .expect("explicit native port bindings");
    assert!(!bindings.is_empty());
    for binding in bindings {
        assert_eq!(binding["HostPort"], host_port);
        assert!(matches!(
            binding["HostIp"].as_str(),
            None | Some("") | Some("0.0.0.0") | Some("::")
        ));
    }
}

fn assert_mount(container: &Value, kind: &str, destination: &str, name: Option<&str>, rw: bool) {
    let mount = container["Mounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mount| mount["Type"] == kind && mount["Destination"] == destination)
        .expect("native mount shape");
    assert_eq!(mount["RW"], rw);
    if let Some(name) = name {
        assert_eq!(mount["Name"], name);
    }
}

fn probe_traffic(container_id: &str, tcp: u16, udp: u16, rendered: bool) {
    let image = required("NATIVE_FIXTURE_IMAGE");
    let tcp_url = format!("http://127.0.0.1:{tcp}/index.html");
    let tcp_output = target_inner_docker(
        rendered.then_some("tcp_read"),
        &[
            "run",
            "--rm",
            "--network",
            "host",
            &image,
            "wget",
            "-qO-",
            &tcp_url,
        ],
    );
    assert_eq!(tcp_output.as_slice(), b"native-tcp-canary\n");

    let send = format!("printf native-udp-canary | nc -u -w 1 127.0.0.1 {udp}");
    target_inner_docker(
        rendered.then_some("udp_send"),
        &[
            "run",
            "--rm",
            "--network",
            "host",
            &image,
            "sh",
            "-c",
            &send,
        ],
    );
    for _ in 0..10 {
        let received = target_inner_docker(
            rendered.then_some("udp_read"),
            &[
                "exec",
                container_id,
                "sh",
                "-c",
                "cat /data/udp-received 2>/dev/null || true",
            ],
        );
        if received.as_slice() == b"native-udp-canary" {
            return;
        }
        thread::sleep(Duration::from_secs(1));
    }
    panic!("published UDP traffic did not reach the isolated test container");
}

fn argument(value: &str) -> Argument {
    Argument::new(value.as_bytes().to_vec()).unwrap()
}

enum TargetVariant<'a> {
    BindReadWrite,
    ExistingVolume(&'a str),
    Restart(RestartPolicy),
}

fn report_unexpected_target_status(stage: Option<&str>, status: u16, expected: u16) {
    if let Some(stage) = stage.filter(|_| status != expected) {
        eprintln!("DOCKERLENS_NATIVE_TARGET_RENDER: stage={stage} exit=unexpected_status");
    }
}

fn render_and_inspect_variant(
    name: &str,
    image: &str,
    api_version: &str,
    capabilities: &TargetCapabilities<'_>,
    mounts: Vec<Mount>,
    variant: TargetVariant<'_>,
) -> (String, Value) {
    let (bind_rw, existing_volume, restart) = match variant {
        TargetVariant::BindReadWrite => (true, None, None),
        TargetVariant::ExistingVolume(volume) => (false, Some(volume), None),
        TargetVariant::Restart(policy) => (false, None, Some(policy)),
    };
    let mut resources = Vec::new();
    if let Some(volume) = existing_volume {
        resources.push(TargetResource::Volume {
            reference: ResourceRef::new(2),
            identity: TargetIdentity::new(volume.as_bytes().to_vec()).unwrap(),
            labels: vec![],
        });
    }
    resources.push(TargetResource::Container(Box::new(ContainerIntent {
        reference: ResourceRef::new(3),
        identity: TargetIdentity::new(name.as_bytes().to_vec()).unwrap(),
        image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
        environment: vec![],
        ports: vec![],
        mounts,
        networks: vec![],
        entrypoint: ImageCommand::Inherit,
        command: ImageCommand::Exec(vec![argument("sh"), argument("-c"), argument("sleep 30")]),
        healthcheck: None,
        restart,
        settings: ContainerSettings::default(),
    })));
    let intent = TargetIntent::new(resources).unwrap();
    let graph = DockerPlanner
        .plan(&intent, capabilities)
        .expect("native variant plans");
    let artifact = DockerApiRenderer
        .render(&graph)
        .expect("native variant renders");
    let lines: Vec<Value> = artifact
        .bytes()
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("rendered variant JSON"))
        .collect();
    assert_eq!(lines.len(), if existing_volume.is_some() { 2 } else { 1 });
    if let Some(volume) = existing_volume {
        assert_eq!(lines[0]["method"], "POST");
        assert_eq!(lines[0]["path"], format!("/v{api_version}/volumes/create"));
        assert_eq!(lines[0]["body"], json!({"Name": volume}));
        // The primary rendered request already created this exact volume.
    }
    let container = lines.last().unwrap();
    let expected_path = format!("/v{api_version}/containers/create?name={name}");
    assert_eq!(container["method"], "POST");
    assert_eq!(container["path"], expected_path);
    assert_eq!(container["body"]["Image"], image);
    let stage = bind_rw.then_some("bind_rw_create");
    let (status, response) = target_api(stage, "POST", &expected_path, Some(&container["body"]));
    report_unexpected_target_status(stage, status, 201);
    assert_eq!(status, 201, "Engine accepts rendered variant");
    let created: Value = serde_json::from_slice(&response).unwrap();
    let id = created["Id"]
        .as_str()
        .expect("variant container ID")
        .to_owned();
    let stage = bind_rw.then_some("bind_rw_inspect");
    let (status, response) = target_api(
        stage,
        "GET",
        &format!("/v{api_version}/containers/{id}/json"),
        None,
    );
    report_unexpected_target_status(stage, status, 200);
    assert_eq!(status, 200);
    (id, serde_json::from_slice(&response).unwrap())
}

const TARGET_HEALTH_OWNER: &str = "io.dockerlens.native-run";
const HEALTH_RETIRE_RESERVE: Duration = Duration::from_secs(14);
const SOURCE_STOP_RESERVE: Duration = Duration::from_secs(10);
const HEALTH_RETIRE_ID_READBACK_RESERVE: Duration = Duration::from_secs(9);
const TARGET_READBACK_RESERVE: Duration = Duration::from_secs(5);

fn canonical_target_health_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_target_health_owner(owner: &str) -> bool {
    owner.len() == 8 && owner.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn target_health_created_id(raw: &[u8]) -> Option<String> {
    let UniqueDiagnosticJson(created) = serde_json::from_slice(raw).ok()?;
    let id = created["Id"].as_str()?;
    canonical_target_health_id(id).then(|| id.to_owned())
}

struct TargetHealthWitness<'a> {
    id: &'a str,
    name: &'a str,
    owner: &'a str,
    image: &'a str,
    image_id: &'a str,
}

impl TargetHealthWitness<'_> {
    fn inspect(&self, raw: &[u8]) -> Option<Value> {
        let UniqueDiagnosticJson(inspected) = serde_json::from_slice(raw).ok()?;
        (inspected["Id"] == self.id
            && inspected["Name"] == format!("/{}", self.name)
            && inspected["Image"] == self.image_id
            && inspected["Config"]["Image"] == self.image
            && inspected["Config"]["Labels"][TARGET_HEALTH_OWNER] == self.owner)
            .then_some(inspected)
    }

    fn retire(
        &self,
        api_version: &str,
        completed: &[u8],
        status: impl FnMut(&str, &str, Duration) -> Option<[u8; 3]>,
    ) -> bool {
        self.retire_owned(
            api_version,
            completed,
            &format!("dl-native-cmd-probe-{}", self.owner),
            status,
        )
    }

    fn retire_rendered(
        &self,
        api_version: &str,
        completed: &[u8],
        status: impl FnMut(&str, &str, Duration) -> Option<[u8; 3]>,
    ) -> bool {
        self.retire_owned(
            api_version,
            completed,
            &format!("dl-target-{}-box", self.owner),
            status,
        )
    }

    fn retire_owned(
        &self,
        api_version: &str,
        completed: &[u8],
        expected_name: &str,
        mut status: impl FnMut(&str, &str, Duration) -> Option<[u8; 3]>,
    ) -> bool {
        if !matches!(api_version, "1.41" | "1.56")
            || !canonical_target_health_id(self.id)
            || !valid_target_health_owner(self.owner)
            || self.name != expected_name
            || !self
                .inspect(completed)
                .is_some_and(|row| row["State"]["Health"]["Status"] == "healthy")
        {
            return false;
        }
        let base = format!("/v{api_version}/containers");
        status(
            "DELETE",
            &format!("{base}/{}?force=1", self.id),
            HEALTH_RETIRE_RESERVE,
        ) == Some(*b"204")
            && status(
                "GET",
                &format!("{base}/{}/json", self.id),
                HEALTH_RETIRE_ID_READBACK_RESERVE,
            ) == Some(*b"404")
            && status(
                "GET",
                &format!("{base}/{}/json", self.name),
                TARGET_READBACK_RESERVE,
            ) == Some(*b"404")
    }
}

fn target_health_time_left(deadline: Duration, now: Duration, reserve: Duration) -> bool {
    deadline
        .checked_sub(now)
        .is_some_and(|remaining| remaining >= reserve)
}

fn target_cleanup_clock() -> Option<Duration> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
}

fn target_sequence_timer(
    deadline: Duration,
    reserve: Duration,
    select: impl FnOnce() -> Option<&'static str>,
    now: impl FnOnce() -> Option<Duration>,
) -> Option<&'static str> {
    let timer = select()?;
    target_health_time_left(deadline, now()?, reserve).then_some(timer)
}

fn target_cleanup_timer(deadline: Duration, reserve: Duration) -> Option<&'static str> {
    // Select before reserving the full mutation and readback sequence. The
    // strict path is root-protected and reused only for that sequence.
    target_sequence_timer(
        deadline,
        reserve,
        crate::native_outer_test_command::try_timeout_program,
        target_cleanup_clock,
    )
}

fn prepare_target_command(
    deadline: Duration,
    reserve: Duration,
    prepare: impl FnOnce() -> Command,
    now: impl FnOnce() -> Option<Duration>,
) -> Option<Command> {
    let command = prepare();
    target_health_time_left(deadline, now()?, reserve).then_some(command)
}

fn target_status_command(timer: &str, socket: &str, method: &str, path: &str) -> Command {
    // Same exact status-only absence semantics as the other owned fixtures.
    // HTTP 404 is a successful transport result, and no response body is used.
    let mut command = Command::new(timer);
    command
        .args([
            "--kill-after=1",
            "3",
            "curl",
            "-q",
            "--noproxy",
            "*",
            "-sS",
            "--max-time",
            "2",
            "--unix-socket",
            socket,
            "-X",
            method,
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            &format!("http://localhost{path}"),
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn target_health_cleanup_status(
    timer: &str,
    deadline: Duration,
    socket: &str,
    method: &str,
    path: &str,
    reserve: Duration,
) -> Option<[u8; 3]> {
    let output = prepare_target_command(
        deadline,
        reserve,
        || target_status_command(timer, socket, method, path),
        target_cleanup_clock,
    )?
    .output()
    .ok()?;
    if !output.status.success() {
        return None;
    }
    output.stdout.try_into().ok()
}

struct TargetSourceWitness<'a> {
    id: &'a str,
    owner: &'a str,
    image: &'a str,
    image_id: &'a str,
    network_id: &'a str,
    volume_name: &'a str,
}

impl TargetSourceWitness<'_> {
    fn matches_state(&self, api: &str, raw: &[u8], running: bool) -> bool {
        let Ok(UniqueDiagnosticJson(inspected)) = serde_json::from_slice(raw) else {
            return false;
        };
        let network_name = format!("dl-{}-net", self.owner);
        let Some(network) = inspected["NetworkSettings"]["Networks"][&network_name].as_object()
        else {
            return false;
        };
        // Debian's 1.41 stop clears the operational endpoint data while
        // keeping NetworkID and the named mount in the inspect response.
        let allow_network_name_only = api == "1.56" && !running;
        let network_matches = match network.get("NetworkID") {
            Some(Value::String(id)) => {
                id == self.network_id || (allow_network_name_only && id.is_empty())
            }
            None => allow_network_name_only,
            _ => false,
        };
        let volume_matches = api != "1.41"
            || inspected["Mounts"].as_array().is_some_and(|mounts| {
                mounts.iter().any(|mount| {
                    mount["Type"] == "volume"
                        && mount["Name"] == self.volume_name
                        && mount["Destination"] == "/data"
                })
            });
        inspected["Id"] == self.id
            && inspected["Name"] == format!("/dl-{}-box", self.owner)
            && inspected["Image"] == self.image_id
            && inspected["Config"]["Image"] == self.image
            && inspected["Config"]["Labels"]["io.dockerlens.fixture"] == "synthetic"
            && inspected["Config"]["Labels"]["com.docker.compose.project"] == "source-app"
            && inspected["State"]["Running"] == running
            && inspected["State"]["Restarting"] == false
            && inspected["State"]["Status"] == if running { "running" } else { "exited" }
            && network_matches
            && volume_matches
    }

    fn quiesce(
        &self,
        lane: &str,
        api: &str,
        captured: &[u8],
        stop: impl FnOnce(&str) -> Option<[u8; 3]>,
        inspect: impl FnOnce(&str) -> Option<Vec<u8>>,
    ) -> bool {
        if !matches!(
            (lane, api),
            ("upstream-rootless", "1.56") | ("debian11-rootless", "1.41")
        ) || !valid_target_health_owner(self.owner)
            || !canonical_target_health_id(self.id)
            || !self.matches_state(api, captured, true)
        {
            return false;
        }
        let base = format!("/v{api}/containers/{}", self.id);
        stop(&format!("{base}/stop?t=1")) == Some(*b"204")
            && inspect(&format!("{base}/json"))
                .is_some_and(|body| self.matches_state(api, &body, false))
    }
}

fn target_source_readback_command(timer: &str, socket: &str, path: &str) -> Command {
    let mut command = Command::new(timer);
    command
        .args([
            "--kill-after=1",
            "3",
            "curl",
            "-q",
            "--noproxy",
            "*",
            "-fsS",
            "--max-time",
            "2",
            "--unix-socket",
            socket,
            "-w",
            "\n%{http_code}",
            &format!("http://localhost{path}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn target_source_readback(
    timer: &str,
    deadline: Duration,
    socket: &str,
    path: &str,
) -> Option<Vec<u8>> {
    const LIMIT: u64 = 65536;
    let mut child = prepare_target_command(
        deadline,
        TARGET_READBACK_RESERVE,
        || target_source_readback_command(timer, socket, path),
        target_cleanup_clock,
    )?
    .spawn()
    .ok()?;
    let mut data = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(LIMIT + 1)
        .read_to_end(&mut data);
    let status = child.wait().ok()?;
    if read.is_err() || !status.success() || data.len() as u64 > LIMIT {
        return None;
    }
    data.strip_suffix(b"\n200").map(<[u8]>::to_vec)
}

#[test]
fn target_cleanup_checks_each_launch_after_selection_and_setup() {
    let millis = Duration::from_millis;
    let deadline = millis(30_000);
    let socket = "/inert/inner.sock";
    let path = "/v1.56/containers/inert/json";
    for (mutation, reserves) in [
        (
            "DELETE",
            &[
                HEALTH_RETIRE_RESERVE,
                HEALTH_RETIRE_ID_READBACK_RESERVE,
                TARGET_READBACK_RESERVE,
            ][..],
        ),
        ("POST", &[SOURCE_STOP_RESERVE, TARGET_READBACK_RESERVE][..]),
    ] {
        for (selection_room_ms, setup_ms, launches) in [
            (2000, 1, 0),                // Selection fits. Setup makes the mutation too late.
            (1999, 0, 0),                // The full sequence no longer fits after selection.
            (2250, 250, reserves.len()), // Exact mutation boundary, then bounded readbacks.
        ] {
            let reserve = reserves[0];
            let before_selection = deadline - reserve - millis(selection_room_ms);
            let now = std::cell::Cell::new(before_selection);
            let probes = std::cell::Cell::new(0);
            let timer = target_sequence_timer(
                deadline,
                reserve,
                || {
                    probes.set(probes.get() + 1);
                    now.set(now.get() + millis(2000));
                    Some("/usr/bin/timeout")
                },
                || Some(now.get()),
            );
            let mut observed = 0;
            if let Some(timer) = timer {
                for (index, required) in reserves.iter().enumerate() {
                    let command = prepare_target_command(
                        deadline,
                        *required,
                        || {
                            let command = if index == 0 {
                                target_status_command(timer, socket, mutation, path)
                            } else if mutation == "POST" {
                                target_source_readback_command(timer, socket, path)
                            } else {
                                target_status_command(timer, socket, "GET", path)
                            };
                            now.set(now.get() + millis(setup_ms));
                            command
                        },
                        || Some(now.get()),
                    );
                    if command.is_none() {
                        break;
                    }
                    observed += 1;
                    now.set(now.get() + millis(4000));
                }
            }
            assert_eq!(probes.get(), 1);
            assert_eq!(
                observed, launches,
                "{mutation}, {selection_room_ms}, {setup_ms}"
            );
        }
    }

    for (reserve, prepare) in [
        (
            HEALTH_RETIRE_ID_READBACK_RESERVE,
            (|| target_status_command("/usr/bin/timeout", "/inert.sock", "GET", "/inert"))
                as fn() -> Command,
        ),
        (
            TARGET_READBACK_RESERVE,
            (|| target_source_readback_command("/usr/bin/timeout", "/inert.sock", "/inert"))
                as fn() -> Command,
        ),
    ] {
        assert!(
            prepare_target_command(deadline, reserve, prepare, || Some(deadline - reserve))
                .is_some()
        );
        assert!(
            prepare_target_command(deadline, reserve, prepare, || Some(
                deadline - reserve + millis(1)
            ))
            .is_none()
        );
    }
}

#[test]
fn completed_source_quiesce_only_stops_the_captured_listener_and_keeps_its_id() {
    let witness = TargetSourceWitness {
        id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        owner: "Ab12Cd34",
        image: "docker.io/library/busybox:synthetic@sha256:example",
        image_id: "sha256:example",
        network_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        volume_name: "dl-Ab12Cd34-vol",
    };
    let baseline = json!({
        "Id": witness.id, "Name": "/dl-Ab12Cd34-box", "Image": witness.image_id,
        "Config": {"Image": witness.image, "Labels": {
            "io.dockerlens.fixture": "synthetic", "com.docker.compose.project": "source-app"
        }},
        "State": {"Running": true, "Restarting": false, "Status": "running"},
        "NetworkSettings": {"Networks": {"dl-Ab12Cd34-net": {"NetworkID": witness.network_id}}},
        "Mounts": [{"Type": "volume", "Name": witness.volume_name, "Destination": "/data"}]
    });
    let raw = serde_json::to_vec(&baseline).unwrap();
    let mut exited = baseline.clone();
    exited["State"] = json!({"Running": false, "Restarting": false, "Status": "exited"});
    let mut by_name = exited.clone();
    by_name["NetworkSettings"]["Networks"]["dl-Ab12Cd34-net"] = json!({});
    let mut empty_id = exited.clone();
    empty_id["NetworkSettings"]["Networks"]["dl-Ab12Cd34-net"]["NetworkID"] = json!("");
    for stopped in [exited.clone(), by_name, empty_id] {
        let calls = std::cell::RefCell::new(Vec::new());
        assert!(witness.quiesce(
            "upstream-rootless",
            "1.56",
            &raw,
            |path| {
                calls.borrow_mut().push(path.to_owned());
                Some(*b"204")
            },
            |path| {
                calls.borrow_mut().push(path.to_owned());
                Some(serde_json::to_vec(&stopped).unwrap())
            }
        ));
        assert_eq!(
            calls.into_inner(),
            [
                format!("/v1.56/containers/{}/stop?t=1", witness.id),
                format!("/v1.56/containers/{}/json", witness.id),
            ]
        );
    }

    for (field, value) in [
        ("/Id", json!("foreign")),
        ("/Name", json!("/dl-other-box")),
        ("/Image", json!("sha256:foreign")),
        ("/Config/Image", json!("foreign")),
        ("/Config/Labels/io.dockerlens.fixture", json!("decoy")),
        ("/Config/Labels/com.docker.compose.project", Value::Null),
        ("/State/Restarting", json!(true)),
        (
            "/NetworkSettings/Networks/dl-Ab12Cd34-net/NetworkID",
            json!(""),
        ),
    ] {
        let mut foreign = baseline.clone();
        *foreign.pointer_mut(field).unwrap() = value;
        assert!(!witness.quiesce(
            "upstream-rootless",
            "1.56",
            &serde_json::to_vec(&foreign).unwrap(),
            |_| panic!("foreign source must not be stopped"),
            |_| panic!("foreign source must not be read")
        ));
    }
    let mut duplicated = raw.clone();
    duplicated.splice(1..1, b"\"Id\":\"foreign\",".iter().copied());
    assert!(!witness.quiesce(
        "upstream-rootless",
        "1.56",
        &duplicated,
        |_| panic!("duplicate source must not be stopped"),
        |_| panic!("duplicate source must not be read")
    ));
    for (lane, api) in [
        ("upstream-rootless", "1.41"),
        ("debian11-rootless", "1.56"),
        ("debian11-rootless", "1.40"),
        ("upstream-rootful", "1.56"),
        ("debian11-rootful", "1.41"),
    ] {
        assert!(!witness.quiesce(
            lane,
            api,
            &raw,
            |_| panic!("unexpected profile must not be contacted"),
            |_| panic!("unexpected profile must not be contacted")
        ));
    }
    for (lane, api) in [("upstream-rootless", "1.56"), ("debian11-rootless", "1.41")] {
        let stopped = serde_json::to_vec(&exited).unwrap();
        assert!(witness.quiesce(
            lane,
            api,
            &raw,
            |path| {
                assert_eq!(path, format!("/v{api}/containers/{}/stop?t=1", witness.id));
                Some(*b"204")
            },
            |path| {
                assert_eq!(path, format!("/v{api}/containers/{}/json", witness.id));
                Some(stopped)
            }
        ));
        for status in [None, Some(*b"304"), Some(*b"404"), Some(*b"500")] {
            assert!(!witness.quiesce(
                lane,
                api,
                &raw,
                |_| status,
                |_| { panic!("unconfirmed stop must short circuit") }
            ));
        }
        for (field, value) in [
            ("/Id", json!("foreign")),
            ("/State/Running", json!(true)),
            ("/State/Status", json!("dead")),
            ("/State/Restarting", json!(true)),
            (
                "/NetworkSettings/Networks/dl-Ab12Cd34-net/NetworkID",
                Value::Null,
            ),
        ] {
            let mut foreign = exited.clone();
            *foreign.pointer_mut(field).unwrap() = value;
            assert!(!witness.quiesce(
                lane,
                api,
                &raw,
                |_| Some(*b"204"),
                |_| { Some(serde_json::to_vec(&foreign).unwrap()) }
            ));
        }
        for unreadable in [None, Some(b"{".to_vec())] {
            assert!(!witness.quiesce(lane, api, &raw, |_| Some(*b"204"), |_| unreadable));
        }
    }
    for (field, value) in [
        ("/Mounts", Value::Null),
        ("/Mounts/0/Name", json!("foreign")),
        (
            "/NetworkSettings/Networks/dl-Ab12Cd34-net/NetworkID",
            json!(""),
        ),
    ] {
        let mut incomplete = exited.clone();
        *incomplete.pointer_mut(field).unwrap() = value;
        assert!(!witness.quiesce(
            "debian11-rootless",
            "1.41",
            &raw,
            |_| Some(*b"204"),
            |_| { Some(serde_json::to_vec(&incomplete).unwrap()) }
        ));
    }
}

fn inert_target_health_witness() -> TargetHealthWitness<'static> {
    TargetHealthWitness {
        id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        name: "dl-native-cmd-probe-Ab12Cd34",
        owner: "Ab12Cd34",
        image: "docker.io/library/busybox:synthetic@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        image_id: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    }
}

fn inert_target_health_inspect(witness: &TargetHealthWitness<'_>) -> Value {
    json!({
        "Id":witness.id,"Name":format!("/{}", witness.name),"Image":witness.image_id,
        "Config":{"Image":witness.image,"Labels":{(TARGET_HEALTH_OWNER):witness.owner}},
        "State":{"Health":{"Status":"healthy"}}
    })
}

#[test]
fn target_health_retirement_authenticates_the_completed_witness_before_mutation() {
    let witness = inert_target_health_witness();
    for malformed in [
        witness.id[..63].to_owned(),
        "A".repeat(64),
        "a/../json".to_owned(),
    ] {
        assert!(
            target_health_created_id(&serde_json::to_vec(&json!({"Id":malformed})).unwrap())
                .is_none()
        );
    }
    assert_eq!(
        target_health_created_id(
            &serde_json::to_vec(&json!({"Id":witness.id,"Warnings":[]})).unwrap()
        ),
        Some(witness.id.to_owned())
    );
    let duplicate_create = format!(r#"{{"Id":"{}","Id":"{}"}}"#, witness.id, witness.id);
    assert!(target_health_created_id(duplicate_create.as_bytes()).is_none());

    let owned = inert_target_health_inspect(&witness);
    for changed in [
        ("Id", json!("b".repeat(64))),
        ("Name", json!("/other")),
        ("Image", json!("sha256:different")),
        (
            "Config",
            json!({"Image":witness.image,"Labels":{(TARGET_HEALTH_OWNER):"Other123"}}),
        ),
        (
            "Config",
            json!({"Image":"another:tag","Labels":{(TARGET_HEALTH_OWNER):witness.owner}}),
        ),
        ("State", json!({"Health":{"Status":"starting"}})),
        ("State", json!({"Health":null})),
    ] {
        let mut inspect = owned.clone();
        inspect[changed.0] = changed.1;
        assert!(!witness.retire(
            "1.56",
            &serde_json::to_vec(&inspect).unwrap(),
            |_, _, _| panic!("mutation on a foreign or incomplete witness")
        ));
    }
    let raw = owned.to_string();
    let ambiguous = raw.replace(
        r#""io.dockerlens.native-run":"Ab12Cd34""#,
        r#""io.dockerlens.native-run":"Other123","io.dockerlens.native-run":"Ab12Cd34""#,
    );
    assert_ne!(raw, ambiguous);
    assert!(
        !witness.retire("1.56", ambiguous.as_bytes(), |_, _, _| panic!(
            "mutation on an ambiguous witness"
        ))
    );
    assert!(!witness.retire("1.99", raw.as_bytes(), |_, _, _| panic!(
        "mutation on a foreign API"
    )));
    assert!(
        !TargetHealthWitness {
            name: "dl-native-cmd-probe-Other123",
            ..witness
        }
        .retire("1.56", raw.as_bytes(), |_, _, _| panic!(
            "mutation on a foreign name"
        ))
    );
}

#[test]
fn target_health_retirement_is_one_id_delete_and_two_exact_absence_reads() {
    let witness = inert_target_health_witness();
    let inspected = serde_json::to_vec(&inert_target_health_inspect(&witness)).unwrap();
    for api in ["1.41", "1.56"] {
        let requests = [
            (
                "DELETE",
                format!("/v{api}/containers/{}?force=1", witness.id),
            ),
            ("GET", format!("/v{api}/containers/{}/json", witness.id)),
            ("GET", format!("/v{api}/containers/{}/json", witness.name)),
        ];
        for (answers, accepted, count) in [
            ([Some(*b"204"), Some(*b"404"), Some(*b"404")], true, 3),
            ([None, Some(*b"404"), Some(*b"404")], false, 1),
            ([Some(*b"404"), Some(*b"404"), Some(*b"404")], false, 1),
            ([Some(*b"204"), Some(*b"200"), Some(*b"404")], false, 2),
            ([Some(*b"204"), Some(*b"404"), Some(*b"200")], false, 3),
            ([Some(*b"204"), Some(*b"404"), None], false, 3),
        ] {
            let reserves = [
                HEALTH_RETIRE_RESERVE,
                HEALTH_RETIRE_ID_READBACK_RESERVE,
                TARGET_READBACK_RESERVE,
            ];
            let mut observed = 0;
            assert_eq!(
                witness.retire(api, &inspected, |method, path, reserve| {
                    assert_eq!(
                        (method, path),
                        (requests[observed].0, requests[observed].1.as_str())
                    );
                    assert_eq!(reserve, reserves[observed]);
                    observed += 1;
                    answers[observed - 1]
                }),
                accepted
            );
            assert_eq!(observed, count);
        }
    }
    let expiry = Duration::from_secs(30);
    assert!(target_health_time_left(
        expiry,
        Duration::from_secs(16),
        HEALTH_RETIRE_RESERVE
    ));
    assert!(!target_health_time_left(
        expiry,
        Duration::from_millis(16_001),
        HEALTH_RETIRE_RESERVE
    ));
    assert!(!target_health_time_left(
        expiry,
        Duration::from_secs(31),
        HEALTH_RETIRE_RESERVE
    ));
}

#[test]
fn rendered_retirement_requires_exact_healthy_ownership_and_verifies_absence() {
    let witness = TargetHealthWitness {
        name: "dl-target-Ab12Cd34-box",
        ..inert_target_health_witness()
    };
    let healthy = inert_target_health_inspect(&witness);
    for (field, replacement) in [
        ("Id", json!("b".repeat(64))),
        ("Name", json!("/dl-target-Other123-box")),
        ("Image", json!("sha256:different")),
        ("Config", json!({"Image": witness.image, "Labels": {}})),
        ("State", json!({"Health": {"Status": "starting"}})),
    ] {
        let mut changed = healthy.clone();
        changed[field] = replacement;
        assert!(
            !witness.retire_rendered("1.41", changed.to_string().as_bytes(), |_, _, _| {
                panic!("must not mutate a foreign or incomplete rendered witness")
            })
        );
    }

    let mut requests = Vec::new();
    assert!(
        witness.retire_rendered("1.56", healthy.to_string().as_bytes(), |method, path, _| {
            requests.push((method.to_owned(), path.to_owned()));
            Some(if method == "DELETE" { *b"204" } else { *b"404" })
        })
    );
    assert_eq!(
        requests,
        [
            (
                "DELETE".to_owned(),
                format!("/v1.56/containers/{}?force=1", witness.id)
            ),
            (
                "GET".to_owned(),
                format!("/v1.56/containers/{}/json", witness.id)
            ),
            (
                "GET".to_owned(),
                format!("/v1.56/containers/{}/json", witness.name)
            ),
        ]
    );
    assert!(
        !witness.retire("1.56", healthy.to_string().as_bytes(), |_, _, _| {
            panic!("rendered container cannot be retired as the health witness")
        })
    );
}

#[test]
#[ignore = "requires isolated rootful/rootless inner Engine and exact test-only resources"]
fn live_target_render_matches_engine() {
    crate::native_profile::require_current();
    let socket = PathBuf::from(required("NATIVE_ENGINE_SOCKET"));
    let source_id = required("NATIVE_CONTAINER_ID");
    let api_version = required("NATIVE_API_VERSION");
    let source_volume = required("NATIVE_VOLUME_NAME");
    let source_network = required("NATIVE_NETWORK_ID");
    let source = direct_body("container.json");
    let network = direct_body("network.json");
    let volume = direct_body("volume.json");
    let info = direct_body("info.json");
    let version = direct_body("version.json");

    // These are independently authored CLI resources and raw Engine GETs, not
    // success claims copied from the DockerLens renderer or an environment flag.
    assert_eq!(source["Id"], source_id);
    assert_eq!(network["Id"], source_network);
    assert_eq!(network["Driver"], "bridge");
    assert_eq!(volume["Name"], source_volume);
    assert_eq!(volume["Driver"], "local");
    assert_eq!(version["ApiVersion"], api_version);
    assert_eq!(version["Version"], required("NATIVE_ENGINE_VERSION"));
    let observed_rootless = info["Rootless"] == true
        || info["SecurityOptions"].as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item.as_str().is_some_and(|value| {
                    value == "name=rootless" || value.starts_with("name=rootless,")
                })
            })
        });
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_daemon_uid");
    let effective_uid = dockerd_effective_uid();
    if observed_rootless {
        if effective_uid == 0 {
            eprintln!("DOCKERLENS_NATIVE_CHECK: target_rootless_uid_zero");
            panic!("rootless dockerd must be unprivileged");
        }
    } else {
        if effective_uid != 0 {
            eprintln!("DOCKERLENS_NATIVE_CHECK: target_rootful_uid_nonzero");
            panic!("rootful dockerd must run as root");
        }
    }
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_mode");
    let lane_mode = required("NATIVE_DAEMON_MODE");
    assert!(
        matches!(lane_mode.as_str(), "rootful" | "rootless"),
        "closed native daemon mode"
    );
    assert_eq!(observed_rootless, lane_mode == "rootless");
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_ports");
    assert_all_interface_binding(&source, "8080/tcp", "18080");
    assert_all_interface_binding(&source, "8081/udp", "18081");
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_mounts");
    assert_mount(&source, "volume", "/data", Some(&source_volume), true);
    assert_mount(&source, "bind", "/readonly", None, false);
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_settings");
    assert_eq!(source["HostConfig"]["RestartPolicy"]["Name"], "on-failure");
    assert_eq!(
        source["HostConfig"]["RestartPolicy"]["MaximumRetryCount"],
        3
    );
    assert_eq!(source["Config"]["Entrypoint"], json!(["/bin/sh"]));
    assert_eq!(
        source["Config"]["Healthcheck"]["Test"],
        json!(["CMD-SHELL", "true"])
    );
    let source_env = source["Config"]["Env"].as_array().unwrap();
    assert!(source_env.iter().any(|entry| entry == "EMPTY="));
    assert!(source_env.iter().any(|entry| entry == "QUOTED=a\"b\\c"));
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_traffic");
    start_native_source(TargetStartRole::Source, &source_id);
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_traffic_probe");
    probe_traffic(&source_id, 18080, 18081, false);
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_health_create");
    let outer_name = required("NATIVE_OUTER_CONTAINER");
    let run_id = outer_name
        .strip_prefix("dl-native-")
        .filter(|token| valid_target_health_owner(token))
        .expect("exact health probe owner token");
    let image = required("NATIVE_FIXTURE_IMAGE");
    assert!(
        image
            .rsplit_once("@sha256:")
            .is_some_and(
                |(name, digest)| name.starts_with("docker.io/library/busybox:")
                    && canonical_target_health_id(digest)
            ),
        "pinned health probe fixture image"
    );
    let image_id = source["Image"]
        .as_str()
        .filter(|id| {
            id.strip_prefix("sha256:")
                .is_some_and(canonical_target_health_id)
        })
        .expect("canonical independently inspected source image ID");
    let cmd_probe_name = format!("dl-native-cmd-probe-{run_id}");
    let cmd_probe = json!({
        "Image": image.clone(),
        "Cmd": ["sh", "-c", "sleep 30"],
        "Labels": {(TARGET_HEALTH_OWNER): run_id},
        "Healthcheck": {"Test": ["CMD", "/bin/true"], "Interval": 1_000_000_000_i64,
                        "Timeout": 1_000_000_000_i64, "Retries": 2}
    });
    let (status, created) = api(
        "POST",
        &format!("/v{api_version}/containers/create?name={cmd_probe_name}"),
        Some(&cmd_probe),
    );
    assert_eq!(status, 201);
    let cmd_probe_id =
        target_health_created_id(&created).expect("canonical independent health probe ID");
    assert!(
        cmd_probe_id != source_id && cmd_probe_id != required("NATIVE_OUTER_CONTAINER_ID"),
        "independent health witness ID distinct from retained fixtures"
    );
    let witness = TargetHealthWitness {
        id: &cmd_probe_id,
        name: &cmd_probe_name,
        owner: run_id,
        image: &image,
        image_id,
    };
    let (status, inspected) = api(
        "GET",
        &format!("/v{api_version}/containers/{cmd_probe_id}/json"),
        None,
    );
    assert_eq!(status, 200);
    let inspected = witness
        .inspect(&inspected)
        .expect("exact health probe ownership before start");
    assert_eq!(
        inspected["Config"]["Healthcheck"]["Test"],
        json!(["CMD", "/bin/true"])
    );
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_health_start");
    let (status, _) = api(
        "POST",
        &format!("/v{api_version}/containers/{cmd_probe_id}/start"),
        None,
    );
    assert_eq!(status, 204);
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_health_wait");
    let mut completed_health_inspect = None;
    for _ in 0..10 {
        let (status, body) = api(
            "GET",
            &format!("/v{api_version}/containers/{cmd_probe_id}/json"),
            None,
        );
        assert_eq!(status, 200);
        let inspected = witness
            .inspect(&body)
            .expect("exact health probe ownership while waiting");
        if inspected["State"]["Health"]["Status"] == "healthy" {
            completed_health_inspect = Some(body);
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    let completed =
        completed_health_inspect.expect("independent exec-form health probe did not pass");
    let deadline = Duration::from_secs(
        required("NATIVE_TARGET_HEALTH_DEADLINE_EPOCH")
            .parse()
            .expect("original target invocation deadline"),
    );
    let timer = target_cleanup_timer(deadline, HEALTH_RETIRE_RESERVE)
        .expect("native health retirement requires a trusted timer and bounded time inside the original invocation");
    let engine_socket = required("NATIVE_ENGINE_SOCKET");
    // This is the last consumer of the independent healthy witness. A failed
    // retirement unwinds to the original outer owner without an inner retry.
    assert!(
        witness.retire(&api_version, &completed, |method, path, reserve| {
            target_health_cleanup_status(timer, deadline, &engine_socket, method, path, reserve)
        }),
        "independent health witness retirement could not be verified"
    );

    eprintln!("DOCKERLENS_NATIVE_CHECK: read_only_acquire");
    let capture = acquire(
        &Endpoint::unix_socket(socket),
        Selector::ContainerIds(vec![NativeId::new(source_id.clone()).unwrap()]),
        Limits {
            max_requests: 16,
            max_selected_resources: 2,
            max_expansions: 6,
            max_response_bytes: 8 * 1024 * 1024,
            max_total_bytes: 16 * 1024 * 1024,
            max_elapsed: Duration::from_secs(30),
        },
        &AtomicBool::new(false),
    )
    .expect("live bounded read-only acquisition");
    eprintln!("DOCKERLENS_NATIVE_CHECK: read_only_route");
    assert_eq!(capture.route(), CaptureRoute::ExplicitUnixSocket);
    eprintln!("DOCKERLENS_NATIVE_CHECK: read_only_status");
    assert!(
        capture
            .exchanges()
            .iter()
            .all(|exchange| exchange.status().code() == 200)
    );
    eprintln!("DOCKERLENS_NATIVE_CHECK: read_only_decode");
    let decoded = decode_capture(&capture).expect("native source inventory");
    eprintln!("DOCKERLENS_NATIVE_CHECK: read_only_daemon");
    assert_eq!(capture.observation_id(), decoded.observation_id);
    let mut facts = decoded.version.daemon;
    assert_eq!(facts.observation_id, capture.observation_id());
    assert_eq!(
        facts.release.as_ref().unwrap().as_str(),
        required("NATIVE_ENGINE_VERSION")
    );
    eprintln!("DOCKERLENS_NATIVE_CHECK: read_only_mode");
    if observed_rootless {
        assert_eq!(facts.mode, DaemonMode::Rootless);
    } else {
        assert_ne!(facts.mode, DaemonMode::Rootless);
        // /info may omit Rootless on a rootful daemon. The independent
        // single-process effective UID probe above supplies test-only mode
        // evidence; keep the observed release, API and observation ID intact.
        facts.mode = DaemonMode::Rootful;
    }
    eprintln!("DOCKERLENS_NATIVE_CHECK: read_only_api");
    let observed_api = facts.api_version.expect("observed exact daemon API");
    assert_eq!(
        format!("{}.{}", observed_api.major, observed_api.minor),
        api_version
    );
    let acquisition_api =
        acquisition_api_from_exchanges(capture.exchanges().iter().map(|exchange| {
            (
                matches!(exchange.request(), ReadRequest::DaemonVersion),
                exchange.api_version(),
            )
        }))
        .expect("capture must bind one consistent negotiated acquisition API");

    let lane = required("NATIVE_LANE");
    if matches!(lane.as_str(), "upstream-rootless" | "debian11-rootless") {
        // Later owners still reacquire the source by ID. Stop its completed
        // listeners before making the rendered service, retaining the object.
        let [root] = capture.selected_roots() else {
            panic!("exact source capture root required")
        };
        assert!(root.kind == RootKind::Container && root.reason == SelectionReason::ExactId);
        let mut inspections = capture.exchanges().iter().filter(|exchange| {
            matches!(exchange.request(), ReadRequest::InspectContainer(id) if id.as_str() == source_id)
        });
        let inspected = inspections.next().expect("exact source inspect required");
        assert!(inspections.next().is_none() && inspected.resource() == Some(root.resource));
        let source_witness = TargetSourceWitness {
            id: &source_id,
            owner: run_id,
            image: &image,
            image_id,
            network_id: &source_network,
            volume_name: &source_volume,
        };
        let timer = target_cleanup_timer(deadline, SOURCE_STOP_RESERVE)
            .expect("native source stop requires a trusted timer and bounded readback time");
        assert!(
            source_witness.quiesce(
                &lane,
                &api_version,
                inspected.body().as_bytes(),
                |path| target_health_cleanup_status(
                    timer,
                    deadline,
                    &engine_socket,
                    "POST",
                    path,
                    SOURCE_STOP_RESERVE
                ),
                |path| target_source_readback(timer, deadline, &engine_socket, path),
            ),
            "completed source fixture stop could not be verified"
        );
    }

    let target_network = format!("dl-target-{run_id}-net");
    let target_volume = format!("dl-target-{run_id}-vol");
    let target_container = format!("dl-target-{run_id}-box");
    let service = "httpd -f -p 8080 -h /readonly & nc -u -l -p 8081 > /data/udp-received & wait";
    let intent = TargetIntent::new(vec![
        TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(target_network.as_bytes().to_vec()).unwrap(),
            role: NetworkRole::Declared,
            source: NetworkSource::Create(NetworkCreate::bridge()),
        }),
        TargetResource::Volume {
            reference: ResourceRef::new(2),
            identity: TargetIdentity::new(target_volume.as_bytes().to_vec()).unwrap(),
            labels: vec![],
        },
        TargetResource::Container(Box::new(ContainerIntent {
            reference: ResourceRef::new(3),
            identity: TargetIdentity::new(target_container.as_bytes().to_vec()).unwrap(),
            image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
            environment: vec![
                EnvironmentAssignment::new(b"EMPTY".to_vec(), Vec::new()).unwrap(),
                EnvironmentAssignment::new(b"QUOTED".to_vec(), b"a\"b\\c".to_vec()).unwrap(),
            ],
            ports: vec![
                PortBinding {
                    host: NonZeroU16::new(18090).unwrap(),
                    container: NonZeroU16::new(8080).unwrap(),
                    protocol: Protocol::Tcp,
                }
                .into(),
                PortBinding {
                    host: NonZeroU16::new(18091).unwrap(),
                    container: NonZeroU16::new(8081).unwrap(),
                    protocol: Protocol::Udp,
                }
                .into(),
            ],
            mounts: vec![
                Mount::bind(
                    required("NATIVE_BIND_SOURCE").into_bytes(),
                    b"/readonly".to_vec(),
                    true,
                )
                .unwrap(),
                Mount::volume(ResourceRef::new(2), b"/data".to_vec(), false).unwrap(),
            ],
            networks: vec![NetworkAttachmentIntent {
                network: ResourceRef::new(1),
                aliases: vec![],
                ipv4_address: None,
                ipv6_address: None,
            }],
            entrypoint: ImageCommand::Exec(vec![argument("/bin/sh")]),
            command: ImageCommand::Exec(vec![argument("-c"), argument(service)]),
            healthcheck: Some(
                Healthcheck::new(
                    vec![argument("/bin/true")],
                    NonZeroU64::new(1_000_000_000).unwrap(),
                    NonZeroU64::new(1_000_000_000).unwrap(),
                    NonZeroU32::new(2).unwrap(),
                )
                .unwrap(),
            ),
            restart: Some(RestartPolicy::OnFailure { maximum_retries: 3 }),
            settings: ContainerSettings {
                labels: vec![
                    ContainerLabel::new(
                        TARGET_HEALTH_OWNER.as_bytes().to_vec(),
                        run_id.as_bytes().to_vec(),
                    )
                    .unwrap(),
                ],
                ..ContainerSettings::default()
            },
        })),
    ])
    .unwrap();

    let planner = DockerPlanner;
    let absent = ValidatedCapabilities::new(&facts).expect("observed daemon identity");
    assert!(
        planner.plan(&intent, &absent).is_err(),
        "unknown capability must not plan"
    );

    let scope = CapabilityScope {
        observation_id: capture.observation_id(),
        release: facts.release.clone().unwrap(),
        api_version: observed_api,
        mode: facts.mode,
    };
    facts.capabilities = [
        Capability::StandaloneContainer,
        Capability::NamedVolume,
        Capability::BridgeNetwork,
        Capability::PortPublish,
        Capability::BindMount,
        Capability::EnvironmentAssignment,
        Capability::Command,
        Capability::Entrypoint,
        Capability::Healthcheck,
        Capability::RestartPolicy,
        Capability::ContainerLabels,
    ]
    .into_iter()
    .map(|capability| CapabilityFact {
        capability,
        state: CapabilityState::Available,
        provenance: FactProvenance::NativeConformance,
        scope: Some(scope.clone()),
    })
    .collect();
    let mut without_port = facts.clone();
    without_port
        .capabilities
        .retain(|fact| fact.capability != Capability::PortPublish);
    let denied = ValidatedCapabilities::new(&without_port).expect("scoped partial native facts");
    assert!(matches!(
        planner.plan(&intent, &denied),
        Err(crate::target::PlanningError::MissingCapability {
            capability: Capability::PortPublish,
            ..
        })
    ));
    // Keep the observation-scoped check separate from the public offline
    // catalogue. Its acquisition API can differ from the rendering API.
    let observed = ValidatedCapabilities::new(&facts).expect("exact observed conformance scope");
    planner
        .plan(&intent, &observed)
        .expect("probed shapes plan in observed scope");
    let (api_major, api_minor) = api_version
        .split_once('.')
        .expect("native advertised API version");
    let rendering_api = ApiVersion::new(
        NonZeroU16::new(api_major.parse().expect("native API major")).expect("nonzero API"),
        api_minor.parse().expect("native API minor"),
    );
    let identity = TargetProfileIdentity::new(
        EngineBuild::Upstream,
        facts.release.clone().expect("observed Engine release"),
        rendering_api,
        acquisition_api,
        rendering_api,
        facts.mode,
    )
    .expect("native target identity");
    let catalog = TargetCapabilityCatalog::reviewed();
    let admitted = catalog
        .resolve_identity(&identity)
        .expect("exact native target must be reviewed");
    let graph = planner
        .plan(&intent, &admitted)
        .expect("probed shapes plan");
    let artifact = DockerApiRenderer
        .render(&graph)
        .expect("inert native requests");
    assert!(!format!("{artifact:?}").contains("a\"b\\c"));

    let lines: Vec<Value> = artifact
        .bytes()
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("rendered JSON record"))
        .collect();
    assert_eq!(lines.len(), 3);
    let expected_creates = [
        ("network_create", format!("/v{api_version}/networks/create")),
        ("volume_create", format!("/v{api_version}/volumes/create")),
        (
            "container_create",
            format!("/v{api_version}/containers/create?name={target_container}"),
        ),
    ];
    let mut target_id = None;
    for (record, (stage, expected_path)) in lines.iter().zip(expected_creates) {
        assert_eq!(record["method"], "POST");
        assert_eq!(record["path"], expected_path);
        assert_eq!(record.as_object().unwrap().len(), 3);
        let (status, response) =
            target_api(Some(stage), "POST", &expected_path, Some(&record["body"]));
        assert_eq!(status, 201, "Engine must create the test-only resource");
        if expected_path.contains("containers/create") {
            let created =
                target_health_created_id(&response).expect("canonical rendered container ID");
            assert!(
                created != source_id
                    && created != cmd_probe_id
                    && created != required("NATIVE_OUTER_CONTAINER_ID"),
                "rendered container ID distinct from other fixtures"
            );
            target_id = Some(created);
        } else {
            let _: Value = serde_json::from_slice(&response).expect("native create response");
        }
    }
    let target_id = target_id.expect("rendered container created");
    let (status, response) = target_api(
        Some("network_lookup"),
        "GET",
        &format!("/v{api_version}/networks/{target_network}"),
        None,
    );
    assert_eq!(status, 200);
    let target_network_body: Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(target_network_body["Name"], target_network);
    assert_eq!(target_network_body["Driver"], "bridge");
    let (status, response) = target_api(
        Some("volume_lookup"),
        "GET",
        &format!("/v{api_version}/volumes/{target_volume}"),
        None,
    );
    assert_eq!(status, 200);
    let target_volume_body: Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(target_volume_body["Name"], target_volume);
    assert_eq!(target_volume_body["Driver"], "local");
    let (status, _) = target_api(
        Some("container_start"),
        "POST",
        &format!("/v{api_version}/containers/{target_id}/start"),
        None,
    );
    assert_eq!(status, 204, "test-only container starts");
    probe_traffic(&target_id, 18090, 18091, true);
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_network_attach");
    let (status, response) = api(
        "GET",
        &format!("/v{api_version}/networks/{target_network}"),
        None,
    );
    assert_eq!(status, 200);
    let attached_network: Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(
        attached_network["Containers"][target_id.as_str()]["Name"],
        target_container,
        "rendered container must attach to the declared bridge network"
    );
    let (status, response) = api(
        "GET",
        &format!("/v{api_version}/containers/{target_id}/json"),
        None,
    );
    assert_eq!(status, 200);
    let observed: Value = serde_json::from_slice(&response).expect("target inspect JSON");
    assert_eq!(observed["HostConfig"]["NetworkMode"], target_network);
    assert_all_interface_binding(&observed, "8080/tcp", "18090");
    assert_all_interface_binding(&observed, "8081/udp", "18091");
    assert_mount(&observed, "volume", "/data", Some(&target_volume), true);
    assert_mount(&observed, "bind", "/readonly", None, false);
    assert_eq!(
        observed["Config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| *entry == "EMPTY=")
            .count(),
        1
    );
    assert!(
        observed["Config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry == "QUOTED=a\"b\\c")
    );
    assert_eq!(observed["Config"]["Entrypoint"], json!(["/bin/sh"]));
    assert_eq!(observed["Config"]["Cmd"], json!(["-c", service]));
    assert_eq!(
        observed["Config"]["Healthcheck"]["Test"],
        json!(["CMD", "/bin/true"])
    );
    assert_eq!(
        observed["HostConfig"]["RestartPolicy"]["Name"],
        "on-failure"
    );
    assert_eq!(
        observed["HostConfig"]["RestartPolicy"]["MaximumRetryCount"],
        3
    );
    let bind_data = inner_docker(&["exec", &target_id, "cat", "/readonly/index.html"]);
    assert_eq!(bind_data.as_slice(), b"native-tcp-canary\n");
    let mut readonly_bind_write = inner_docker_command(&[
        "exec",
        &target_id,
        "sh",
        "-c",
        "printf blocked > /readonly/blocked",
    ]);
    readonly_bind_write
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    assert_eq!(
        readonly_bind_write
            .status()
            .expect("read-only bind write probe")
            .code(),
        Some(1),
        "read-only bind mount must reject a container write"
    );
    let mut completed_rendered = None;
    for _ in 0..10 {
        let (status, response) = api(
            "GET",
            &format!("/v{api_version}/containers/{target_id}/json"),
            None,
        );
        assert_eq!(status, 200);
        let current: Value = serde_json::from_slice(&response).unwrap();
        if current["State"]["Health"]["Status"] == "healthy" {
            completed_rendered = Some(response);
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    let completed = completed_rendered.expect("rendered exec-form healthcheck must become healthy");
    let rendered_witness = TargetHealthWitness {
        id: &target_id,
        name: &target_container,
        owner: run_id,
        image: &image,
        image_id,
    };
    // All rendered-server effects are complete. Keep the separately used
    // source, target network and target volume for the following checks.
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_rendered_retire");
    let timer = target_cleanup_timer(deadline, HEALTH_RETIRE_RESERVE);
    assert!(
        timer.is_some_and(|timer| {
            rendered_witness.retire_rendered(&api_version, &completed, |method, path, reserve| {
                target_health_cleanup_status(timer, deadline, &engine_socket, method, path, reserve)
            })
        }),
        "rendered server retirement could not be verified"
    );

    // Exercise renderer branches that the primary container does not cover.
    // Direct Engine inspection and live mount behavior are independent oracles.
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_bind_rw");
    let bind_rw_name = format!("dl-target-{run_id}-bind-rw");
    let (bind_rw_id, bind_rw) = render_and_inspect_variant(
        &bind_rw_name,
        &image,
        &api_version,
        &admitted,
        vec![
            Mount::bind(
                required("NATIVE_BIND_SOURCE").into_bytes(),
                b"/writable".to_vec(),
                false,
            )
            .unwrap(),
        ],
        TargetVariant::BindReadWrite,
    );
    assert_mount(&bind_rw, "bind", "/writable", None, true);
    let stage = Some("bind_rw_start");
    let (status, _) = target_api(
        stage,
        "POST",
        &format!("/v{api_version}/containers/{bind_rw_id}/start"),
        None,
    );
    report_unexpected_target_status(stage, status, 204);
    assert_eq!(status, 204);
    inner_docker(&[
        "exec",
        &bind_rw_id,
        "sh",
        "-c",
        "printf native-rw-canary > /writable/rw-canary",
    ]);
    assert_eq!(
        fs::read(
            PathBuf::from(required("NATIVE_CAPTURE_DIR")).join("socket/native-bind/rw-canary")
        )
        .unwrap(),
        b"native-rw-canary"
    );

    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_volume_ro");
    let volume_ro_name = format!("dl-target-{run_id}-volume-ro");
    let (volume_ro_id, volume_ro) = render_and_inspect_variant(
        &volume_ro_name,
        &image,
        &api_version,
        &admitted,
        vec![Mount::volume(ResourceRef::new(2), b"/readonly-volume".to_vec(), true).unwrap()],
        TargetVariant::ExistingVolume(&target_volume),
    );
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_volume_ro_created");
    assert_mount(
        &volume_ro,
        "volume",
        "/readonly-volume",
        Some(&target_volume),
        false,
    );
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_volume_ro_inspected");
    // This API-created variant uses the independent CLI start probe so a
    // failed older rootless Engine start yields a closed failure category.
    start_native_source(TargetStartRole::VolumeReadOnly, &volume_ro_id);
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_volume_ro_started");
    inner_docker(&[
        "exec",
        &volume_ro_id,
        "sh",
        "-c",
        "test -d /readonly-volume",
    ]);
    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_volume_ro_accessible");
    let mut write_probe = inner_docker_command(&[
        "exec",
        &volume_ro_id,
        "sh",
        "-c",
        "printf blocked > /readonly-volume/blocked",
    ]);
    write_probe.stdout(Stdio::null()).stderr(Stdio::null());
    let write_status = write_probe
        .status()
        .expect("read-only volume write probe")
        .code();
    let write_category = match write_status {
        Some(0) => "target_shape_volume_ro_write_zero",
        Some(1) => "target_shape_volume_ro_write_one",
        _ => "target_shape_volume_ro_write_other",
    };
    eprintln!("DOCKERLENS_NATIVE_CHECK: {write_category}");
    assert_eq!(
        write_status,
        Some(1),
        "read-only named volume must reject a container write"
    );

    eprintln!("DOCKERLENS_NATIVE_CHECK: target_shape_restart");
    for (suffix, policy, expected_name, expected_retries) in [
        ("restart-no", RestartPolicy::No, "no", 0),
        ("restart-always", RestartPolicy::Always, "always", 0),
        (
            "restart-unless-stopped",
            RestartPolicy::UnlessStopped,
            "unless-stopped",
            0,
        ),
        (
            "restart-unlimited",
            RestartPolicy::OnFailure { maximum_retries: 0 },
            "on-failure",
            0,
        ),
    ] {
        let name = format!("dl-target-{run_id}-{suffix}");
        let (_, inspected) = render_and_inspect_variant(
            &name,
            &image,
            &api_version,
            &admitted,
            vec![],
            TargetVariant::Restart(policy),
        );
        assert_eq!(
            inspected["HostConfig"]["RestartPolicy"]["Name"],
            expected_name
        );
        assert_eq!(
            inspected["HostConfig"]["RestartPolicy"]["MaximumRetryCount"],
            expected_retries
        );
    }

    // The private shape file is written only after every native assertion above
    // has passed. The emitter accepts only this closed shape map.
    let shapes = json!({
        "StandaloneContainer": ["StandaloneCreate"],
        "NamedVolume": ["NamedVolumeCreate", "NamedVolumeMountReadWrite", "NamedVolumeMountReadOnly"],
        "BridgeNetwork": ["BridgeNetworkCreate", "BridgeNetworkAttach"],
        "PortPublish": ["FixedTcpPort", "FixedUdpPort"],
        "BindMount": ["BindMountReadWrite", "BindMountReadOnly"],
        "EnvironmentAssignment": ["EnvironmentValue", "EnvironmentEmptyValue"],
        "Command": ["ExecCommand"],
        "Entrypoint": ["ExecEntrypoint"],
        "Healthcheck": ["ExecHealthcheck"],
        "RestartPolicy": ["RestartNo", "RestartAlways", "RestartUnlessStopped",
                          "RestartOnFailureUnlimited", "RestartOnFailureLimited"]
    });
    fs::write(
        required("NATIVE_SHAPES_PATH"),
        serde_json::to_vec(&shapes).unwrap(),
    )
    .expect("write closed private shape evidence");
}
