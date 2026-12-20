//! Bounded classification of the original Engine START error body, never its cause.

use super::supplementary_diagnostic::HttpError;
use serde::Deserializer;
use serde::de::{Error, MapAccess, Visitor};
use std::cell::Cell;
use std::fmt;
use std::io::Write;

#[derive(Clone, Copy)]
struct KernelScope {
    owner: usize,
    index: usize,
    case: &'static str,
    observed: bool,
}

thread_local! {
    static KERNEL: Cell<Option<KernelScope>> = const { Cell::new(None) };
}

pub(super) struct KernelStart;

impl KernelStart {
    // The kernel caller enters only after its original create/bind has verified
    // the exact ID/name/run/image reference. The scope lasts ONE original START.
    pub(super) fn for_owner(owner: usize, index: usize, case: &'static str) -> Self {
        KERNEL.with(|slot| {
            assert!(slot.get().is_none(), "one original kernel START scope");
            slot.set(Some(KernelScope {
                owner,
                index,
                case,
                observed: false,
            }));
        });
        Self
    }
}

impl Drop for KernelStart {
    fn drop(&mut self) {
        KERNEL.with(|slot| slot.set(None));
    }
}

pub(super) fn http_scope(owner: usize, index: usize) -> bool {
    super::supplementary_diagnostic::http_scope(owner, index)
        || KERNEL.with(|slot| {
            slot.get().is_some_and(|scope| {
                scope.owner == owner && scope.index == index && !scope.observed
            })
        })
}

#[derive(Clone, Copy)]
pub(super) struct StartError {
    http: HttpError,
    runtime_detail: Option<&'static str>,
}

impl StartError {
    pub(super) fn unavailable(envelope: &'static str) -> Self {
        Self {
            http: HttpError::unavailable(envelope),
            runtime_detail: None,
        }
    }
}

pub(super) fn observe_http_start(owner: usize, index: usize, status: u16, error: StartError) {
    let StartError {
        http: error,
        runtime_detail,
    } = error;
    super::supplementary_diagnostic::observe_http_start(owner, index, status, error);
    if status == 204 {
        return;
    }
    KERNEL.with(|slot| {
        let Some(mut scope) = slot.get() else { return };
        if scope.owner != owner || scope.index != index || scope.observed { return; }
        scope.observed = true;
        slot.set(Some(scope));
        let case = scope.case;
        let role = if index.is_multiple_of(2) { "oracle" } else { "rendered" };
        // Core attribution is independent of optional response classification.
        // No ID, request/error bytes or user payload are retained or printed.
        let _ = writeln!(std::io::stderr(), "DOCKERLENS_NATIVE_KERNEL_START: slot={index} case={case} role={role} op=start expected=204 actual={status}");
        let class = if error.class == "unavailable" { "unclassified" } else { error.class };
        let reason = if error.reason == "unavailable" { "unclassified" } else { error.reason };
        let envelope = error.envelope;
        let (label, detail) = runtime_detail
            .filter(|_| (400..=599).contains(&status))
            .map_or(("", ""), |detail| (" runtime_detail=", detail));
        let _ = writeln!(std::io::stderr(), "DOCKERLENS_NATIVE_KERNEL_START_DETAIL: slot={index} case={case} role={role} op=start expected=204 actual={status} envelope={envelope} class={class} reason={reason}{label}{detail}");
    });
}

struct Message;

impl<'de> Visitor<'de> for Message {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("one Engine message string")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<String, A::Error> {
        if map.next_key::<String>()?.as_deref() != Some("message") {
            return Err(A::Error::custom("unavailable Engine envelope"));
        }
        let message = map.next_value::<String>()?;
        if map.next_key::<String>()?.is_some() {
            return Err(A::Error::custom("ambiguous Engine envelope"));
        }
        Ok(message)
    }
}

// These labels describe complete runtime reports. Host limits require independent evidence.
fn runtime_detail(message: &str) -> Option<&'static str> {
    let message = message
        .strip_prefix("failed to create task for container: failed to create shim task: ")
        .or_else(|| message.strip_prefix("failed to create shim task: "))
        .unwrap_or(message);
    let message = message.strip_prefix("OCI runtime create failed: ")?;
    let message = message
        .strip_prefix("runc create failed: ")
        .unwrap_or(message);
    let message = message
        .strip_prefix("unable to start container process: ")
        .unwrap_or(message);
    let message = message.strip_suffix('.').unwrap_or(message);
    let message = message.strip_suffix(": unknown").unwrap_or(message);
    let (operation, reason) = message.rsplit_once(": ").unwrap_or(("", message));

    match (operation, reason) {
        ("fork" | "clone", "EAGAIN" | "resource temporarily unavailable") => Some("fork_eagain"),
        ("fork" | "clone", "permission denied" | "operation not permitted") => {
            Some("fork_permission")
        }
        ("fork/exec /proc/self/exe", "EAGAIN" | "resource temporarily unavailable")
        | (
            "unable to spawn stage-1" | "unable to spawn stage-2",
            "EAGAIN" | "resource temporarily unavailable" | "Resource temporarily unavailable",
        ) => Some("spawn_eagain"),
        ("", "EAGAIN" | "resource temporarily unavailable") => Some("resource_unavailable"),
        ("can't get final child's PID from pipe", "EOF" | "unexpected end of file") => {
            Some("final_pid_pipe_eof")
        }
        (
            "can't get final child's PID from pipe"
            | "can't get final child's PID from pipe: read init-p",
            "connection reset by peer",
        ) => Some("final_pid_pipe_reset"),
        _ => None,
    }
}

pub(super) fn classify(body: &[u8]) -> StartError {
    if body.len() > 65_536 {
        return StartError::unavailable("oversized");
    }
    if body.iter().all(u8::is_ascii_whitespace) {
        return StartError::unavailable("empty");
    }
    let mut decoder = serde_json::Deserializer::from_slice(body);
    let message = match decoder.deserialize_map(Message) {
        Ok(message) => message,
        Err(error) => {
            return StartError::unavailable(if error.is_data() {
                "invalid_shape"
            } else {
                "invalid_json"
            });
        }
    };
    if decoder.end().is_err() {
        return StartError::unavailable("invalid_json");
    }
    if message.trim().is_empty()
        || message
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return StartError::unavailable("invalid_shape");
    }
    let lower = message.to_ascii_lowercase();
    let mentions = |terms: &[&str]| terms.iter().any(|term| lower.contains(term));
    let class = if mentions(&[
        "newuidmap",
        "newgidmap",
        "uid_map",
        "gid_map",
        "uidmap",
        "gidmap",
    ]) {
        "uidmap"
    } else if mentions(&[
        "setgroups",
        "supplementary group",
        "find group",
        "group file",
        "setup user",
        "find user",
        "user lookup",
    ]) {
        "identity"
    } else if mentions(&["user namespace", "userns"]) {
        "userns"
    } else if mentions(&["cgroup", "pids.max"]) {
        "cgroup"
    } else if mentions(&["network", "iptables", "nftables", "slirp", "rootlesskit"]) {
        "network"
    } else if mentions(&["no space left", "quota exceeded"]) {
        "storage"
    } else if mentions(&["mount", "overlay", "fuse"]) {
        "mount"
    } else if mentions(&["oci runtime", "runc", "containerd", "failed to create task"]) {
        "runtime"
    } else if mentions(&["permission denied", "operation not permitted"]) {
        "permission"
    } else {
        "unclassified"
    };
    let reason = if mentions(&["operation not permitted"]) {
        "operation_not_permitted"
    } else if mentions(&["permission denied"]) {
        "permission_denied"
    } else if mentions(&["invalid argument"]) {
        "invalid_argument"
    } else if mentions(&[
        "no such file or directory",
        "not found",
        "no matching entries",
    ]) {
        "not_found"
    } else if mentions(&[
        "no space left",
        "quota exceeded",
        "resource temporarily unavailable",
        "cannot allocate memory",
        "out of memory",
        "too many open files",
    ]) {
        "resource_exhausted"
    } else if mentions(&["timed out", "timeout"]) {
        "timeout"
    } else {
        "unclassified"
    };
    StartError {
        http: HttpError {
            envelope: "message",
            class,
            reason,
        },
        runtime_detail: if class == "runtime" {
            runtime_detail(&message)
        } else {
            None
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn kernel_start_scope_is_once_owned_and_cleared_on_success_or_unwind() {
        let error = StartError::unavailable("empty");
        let scope = KernelStart::for_owner(71, 13, "forward_one_only");
        assert!(http_scope(71, 13));
        assert!(!http_scope(72, 13) && !http_scope(71, 12));
        observe_http_start(72, 13, 500, error);
        observe_http_start(71, 12, 500, error);
        observe_http_start(71, 13, 204, error);
        assert!(http_scope(71, 13));
        observe_http_start(71, 13, 500, error);
        assert!(!http_scope(71, 13), "same operation cannot emit twice");
        drop(scope);
        assert!(!http_scope(71, 13));
        assert!(
            std::panic::catch_unwind(|| {
                let _scope = KernelStart::for_owner(71, 0, "omitted");
                panic!("original work failure");
            })
            .is_err()
        );
        assert!(!http_scope(71, 0), "no scope survives into cleanup");
    }

    struct SocketDirectory(std::path::PathBuf);
    impl Drop for SocketDirectory {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn stage_until_start(index: usize) {
        for current in 0..=index {
            if current == 6 {
                super::super::supplementary_diagnostic::stage(0, "group_database");
            }
            for operation in [
                "absence_lookup",
                if current.is_multiple_of(2) {
                    "create_cli"
                } else {
                    "create_rendered"
                },
                "bind_inspect",
                "start",
                "inspect_before",
                "prepare",
                "collect",
                "inspect_after",
            ] {
                super::super::supplementary_diagnostic::stage(current, operation);
                if current == index && operation == "start" {
                    return;
                }
            }
        }
    }

    fn real_start(index: usize, status: u16, body: &[u8], bind_owner: bool) -> Option<String> {
        use super::super::supplementary_diagnostic as observer;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory_path = std::env::temp_dir().join(format!(
            "dl-sg-http-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory_path)
            .unwrap();
        let directory = SocketDirectory(directory_path);
        let socket = directory.0.join("engine.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let response = format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        let body = body.to_vec();
        let expected_bytes = body.len() + 4;
        let server = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(3);
            let mut connection = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < end, "inert HTTP request deadline");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("inert HTTP accept: {error}"),
                }
            };
            connection
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                connection.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 8192);
            }
            connection.write_all(&response).unwrap();
            connection.write_all(&body).unwrap();
            request
        });
        let mut run = super::super::default_effect::allowlist_fixture("upstream-rootless");
        run.socket = socket.to_str().unwrap().into();
        run.ids = vec![None; 11];
        run.ids[index] = Some("a".repeat(64));
        let owner = std::ptr::from_ref(&run).addr();
        let guard = observer::Run::for_owner(if bind_owner {
            owner
        } else {
            owner.wrapping_add(1)
        });
        stage_until_start(index);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::super::start(&run, index)
        }));
        std::assert_eq!(result.is_err(), status != 204);
        if let Err(payload) = result {
            std::assert_eq!(
                payload.downcast_ref::<&str>().copied(),
                Some("closed health metadata equality failed")
            );
        }
        std::assert_eq!(run.calls.get(), 1, "no diagnostic runtime request");
        std::assert_eq!(run.bytes.get(), expected_bytes);
        let observed = observer::observed_http_line();
        drop(guard);
        assert!(
            observer::observed_http_line().is_none(),
            "scope cleared before cleanup"
        );
        let request = server.join().unwrap();
        assert!(
            request.starts_with(
                format!(
                    "POST /v1.56/containers/{}/start HTTP/1.1\r\n",
                    "a".repeat(64)
                )
                .as_bytes()
            )
        );
        assert!(
            request
                .windows(b"Content-Length: 0".len())
                .any(|part| part == b"Content-Length: 0")
        );
        observed
    }

    #[test]
    fn engine_start_observation_real_shared_path_preserves_status_case_and_role() {
        for index in 0..10 {
            let row = real_start(
                index,
                500,
                br#"{"message":"cgroup: operation not permitted PRIVATE_CANARY"}"#,
                true,
            )
            .unwrap();
            assert!(row.contains("op=start site=lifecycle_start expected=204 actual=500 envelope=message class=cgroup reason=operation_not_permitted"));
            assert!(row.contains(if index.is_multiple_of(2) {
                "role=oracle"
            } else {
                "role=rendered"
            }));
            assert!(row.contains(
                [
                    "case=omitted",
                    "case=one",
                    "case=pair",
                    "case=named",
                    "case=mixed"
                ][index / 2]
            ));
            assert!(!row.contains("PRIVATE_CANARY"));
        }
        for status in [400, 403, 404, 409, 503] {
            assert!(
                real_start(
                    0,
                    status,
                    br#"{"message":"setgroups: invalid argument"}"#,
                    true
                )
                .unwrap()
                .contains(&format!(
                    "actual={status} envelope=message class=identity reason=invalid_argument"
                ))
            );
        }
    }

    #[test]
    fn engine_start_observation_real_path_success_unavailable_and_wrong_owner() {
        assert!(real_start(0, 204, b"", true).is_none());
        assert!(real_start(0, 200, b"{}", true).unwrap().ends_with(
            "actual=200 envelope=not_error_status class=unavailable reason=unavailable"
        ));
        assert!(real_start(0, 500, br#"{"message":"PRIVATE_CANARY"}"#, false).is_none());
        assert!(real_start(0, 304, b"", true).unwrap().ends_with(
            "actual=304 envelope=not_error_status class=unavailable reason=unavailable"
        ));
        assert!(
            real_start(0, 500, b"not JSON PRIVATE_CANARY", true)
                .unwrap()
                .ends_with("actual=500 envelope=invalid_json class=unavailable reason=unavailable")
        );
    }

    #[test]
    fn runtime_detail_recognizes_only_closed_reported_operations() {
        let cases = [
            ("fork: EAGAIN", "unclassified", Some("fork_eagain")),
            (
                "clone: resource temporarily unavailable",
                "resource_exhausted",
                Some("fork_eagain"),
            ),
            (
                "fork: operation not permitted",
                "operation_not_permitted",
                Some("fork_permission"),
            ),
            (
                "unable to spawn stage-2: resource temporarily unavailable",
                "resource_exhausted",
                Some("spawn_eagain"),
            ),
            (
                "fork/exec /proc/self/exe: resource temporarily unavailable",
                "resource_exhausted",
                Some("spawn_eagain"),
            ),
            (
                "resource temporarily unavailable",
                "resource_exhausted",
                Some("resource_unavailable"),
            ),
            (
                "can't get final child's PID from pipe: EOF",
                "unclassified",
                Some("final_pid_pipe_eof"),
            ),
            (
                "can't get final child's PID from pipe: connection reset by peer",
                "unclassified",
                Some("final_pid_pipe_reset"),
            ),
            ("OCI runtime create failed", "unclassified", None),
            (
                "fork: EAGAIN or permission denied",
                "permission_denied",
                None,
            ),
            (
                "unknown operation: resource temporarily unavailable",
                "resource_exhausted",
                None,
            ),
            (
                "fork/exec /private/runner/secret: resource temporarily unavailable",
                "resource_exhausted",
                None,
            ),
            ("fork: EAGAIN\nadditional record", "unclassified", None),
        ];
        for (detail, reason, runtime_detail) in cases {
            let frame = format!(
                "failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: {detail}: unknown."
            );
            let body = serde_json::to_vec(&serde_json::json!({"message":frame})).unwrap();
            let observed = classify(&body);
            std::assert_eq!(observed.http.reason, reason);
            std::assert_eq!(observed.runtime_detail, runtime_detail);
        }
        let body = br#"{"message":"OCI runtime create failed: fork: EAGAIN","message":"OCI runtime create failed: fork: EAGAIN"}"#;
        assert!(classify(body).runtime_detail.is_none());
        let body = br#"{"message":"fork: EAGAIN"}"#;
        assert!(classify(body).runtime_detail.is_none());
    }
    #[test]
    fn runtime_detail_matches_named_init_read_and_stage_libc_forms() {
        for (detail, stock_reason, expected) in [
            (
                "can't get final child's PID from pipe: read init-p: connection reset by peer",
                "unclassified",
                Some("final_pid_pipe_reset"),
            ),
            (
                "unable to spawn stage-1: Resource temporarily unavailable",
                "resource_exhausted",
                Some("spawn_eagain"),
            ),
            (
                "unable to spawn stage-2: Resource temporarily unavailable",
                "resource_exhausted",
                Some("spawn_eagain"),
            ),
            (
                "can't get final child's PID from pipe: read /private/runner/init-p: connection reset by peer",
                "unclassified",
                None,
            ),
            (
                "can't get final child's PID from pipe: read init-parent: connection reset by peer",
                "unclassified",
                None,
            ),
            (
                "can't get final child's PID from pipe: read init-p: EOF",
                "unclassified",
                None,
            ),
            (
                "unable to spawn stage-3: Resource temporarily unavailable",
                "resource_exhausted",
                None,
            ),
            (
                "unable to start init: unable to spawn stage-2: Resource temporarily unavailable",
                "resource_exhausted",
                None,
            ),
            (
                "unable to spawn stage-2: RESOURCE temporarily unavailable",
                "resource_exhausted",
                None,
            ),
            (
                "fork/exec /proc/self/exe: Resource temporarily unavailable",
                "resource_exhausted",
                None,
            ),
        ] {
            let frame = format!(
                "failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: {detail}: unknown."
            );
            let body = serde_json::to_vec(&serde_json::json!({"message":frame})).unwrap();
            let observed = classify(&body);
            std::assert_eq!(observed.http.envelope, "message");
            std::assert_eq!(observed.http.class, "runtime");
            std::assert_eq!(observed.http.reason, stock_reason);
            std::assert_eq!(observed.runtime_detail, expected);
        }
    }

    #[test]
    fn engine_start_observation_closes_envelopes_and_preserves_actionable_pairs() {
        for (body, envelope) in [
            (b"".as_slice(), "empty"),
            (b"{", "invalid_json"),
            (b"[]", "invalid_shape"),
            (b"{}", "invalid_shape"),
            (br#"{"message":1}"#, "invalid_shape"),
            (br#"{"message":"a","message":"b"}"#, "invalid_shape"),
            (br#"{"message":"a","secret":"b"}"#, "invalid_shape"),
            (br#"{"message":"a"}tail"#, "invalid_json"),
            (br#"{"message":"\u0000"}"#, "invalid_shape"),
        ] {
            let observed = classify(body);
            std::assert_eq!(observed.http, HttpError::unavailable(envelope));
            assert!(observed.runtime_detail.is_none());
        }
        std::assert_eq!(
            classify(&vec![b'x'; 65_537]).http,
            HttpError::unavailable("oversized")
        );
        for (message, class, reason) in [
            (
                "OCI runtime error:\nsetgroups: operation not permitted",
                "identity",
                "operation_not_permitted",
            ),
            (
                "newgidmap: permission denied",
                "uidmap",
                "permission_denied",
            ),
            (
                "user namespace: invalid argument",
                "userns",
                "invalid_argument",
            ),
            (
                "cgroup pids.max: resource temporarily unavailable",
                "cgroup",
                "resource_exhausted",
            ),
            ("network: timed out", "network", "timeout"),
            ("disk quota exceeded", "storage", "resource_exhausted"),
            ("mount: no such file or directory", "mount", "not_found"),
            ("OCI runtime create failed", "runtime", "unclassified"),
            ("permission denied", "permission", "permission_denied"),
            ("PRIVATE_CANARY", "unclassified", "unclassified"),
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"message":message})).unwrap();
            std::assert_eq!(
                classify(&body).http,
                HttpError {
                    envelope: "message",
                    class,
                    reason
                }
            );
        }
    }
}
