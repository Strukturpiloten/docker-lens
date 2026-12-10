//! Inert HTTP controls through the real bind, START and once-only cleanup.

use super::*;
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixListener;

fn prefix(index: usize) {
    for current in 0..=index {
        if current == 6 {
            group_stage(0, "group_database");
            eprintln!("DOCKERLENS_NATIVE_CHECK: supplementary_groups_capture");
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
            group_stage(current, operation);
            if current == index && operation == "bind_inspect" {
                return;
            }
        }
    }
}

pub(super) fn observe(variant: &str, index: usize) -> (String, Box<dyn std::any::Any + Send>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "dl-sg-materialization-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let socket = directory.join("engine.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut run = super::super::default_effect::allowlist_fixture("upstream-rootless");
    run.names = (0..11).map(|i| format!("dl-sg-A1B2C3D4-{i}")).collect();
    run.ids = vec![None; 11];
    run.attempted = vec![false; 11];
    run.socket = socket.to_str().unwrap().into();
    let id = "a".repeat(64);
    let image_id = format!("sha256:{}", "c".repeat(64));
    let image = json!({"id":image_id});
    let mut bound = json!({"Id":id,"Name":format!("/{}",run.names[index]),
        "Image":image_id,"Config":{"Image":run.base,"User":"12345:3456","Cmd":["sh","-c",GROUP_PROCESS],"Labels":{(OWNER):run.run}},
        "HostConfig":{"GroupAdd":requested_groups(index)},
        "State":{"Status":"created","Running":false,"Dead":false,"OOMKilled":false,"Error":""}});
    match variant {
        "image" => bound["Image"] = json!(format!("sha256:{}", "d".repeat(64))),
        "user" => bound["Config"]["User"] = json!("0:0"),
        "command" => bound["Config"]["Cmd"] = json!(["sh", "-c", "PRIVATE_PAYLOAD"]),
        "groups" => bound["HostConfig"]["GroupAdd"] = json!(["PRIVATE_GROUP"]),
        "missing" => {
            bound.as_object_mut().unwrap().remove("Image");
            bound["Config"].as_object_mut().unwrap().remove("User");
            bound["Config"]["Cmd"] = Value::Null;
            bound["HostConfig"]["GroupAdd"] = json!([1]);
        }
        "omitted_null" => bound["HostConfig"]["GroupAdd"] = Value::Null,
        "omitted_missing" => {
            bound["HostConfig"]
                .as_object_mut()
                .unwrap()
                .remove("GroupAdd");
        }
        _ => {}
    }
    let mut after = bound.clone();
    after["State"]["Error"] =
        json!("PRIVATE_STATE_ERROR OCI runtime failure or another explanation");
    match variant {
        "foreign_id" => after["Id"] = json!("e".repeat(64)),
        "foreign_owner" => after["Config"]["Labels"][OWNER] = json!("FOREIGN_OWNER"),
        "foreign_name" => after["Name"] = json!("/FOREIGN_NAME"),
        "foreign_image_ref" => after["Config"]["Image"] = json!("FOREIGN_IMAGE"),
        "empty_error" => after["State"]["Error"] = json!(""),
        "missing_state" => after["State"] = Value::Null,
        "finite_state" => {
            after["State"] =
                json!({"Status":"exited","Running":false,"Dead":true,"OOMKilled":true,"Error":""})
        }
        _ => {}
    }
    let first_owned = !matches!(
        variant,
        "foreign_id"
            | "foreign_owner"
            | "foreign_name"
            | "foreign_image_ref"
            | "absent"
            | "http_error"
    );
    let name_path = format!("/v1.56/containers/{}/json", run.names[index]);
    let id_path = format!("/v1.56/containers/{id}/json");
    let mut replies = vec![
        ("GET", name_path.clone(), 200, bound),
        (
            "POST",
            format!("/v1.56/containers/{id}/start"),
            500,
            json!({"message":"OCI runtime create failed PRIVATE_ENGINE_MESSAGE"}),
        ),
        (
            "GET",
            name_path.clone(),
            if variant == "absent" {
                404
            } else if variant == "http_error" {
                500
            } else {
                200
            },
            after.clone(),
        ),
    ];
    if first_owned {
        replies.extend([
            ("GET", id_path.clone(), 200, after),
            (
                "DELETE",
                format!("/v1.56/containers/{id}?force=1"),
                204,
                Value::Null,
            ),
            ("GET", id_path.clone(), 404, Value::Null),
            ("GET", name_path.clone(), 404, Value::Null),
        ]);
    }
    for _ in 0..2 {
        replies.extend([
            ("GET", id_path.clone(), 404, Value::Null),
            ("GET", name_path.clone(), 404, Value::Null),
        ]);
    }
    let expected_calls = replies.len();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(8);
        for (method, path, status, body) in replies {
            let mut connection = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "inert inspect deadline");
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => panic!("inert inspect accept"),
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
                assert!(request.len() < 8192, "bounded inert inspect request");
            }
            assert!(
                request.starts_with(format!("{method} {path} HTTP/1.1\r\n").as_bytes()),
                "exact existing inspect/start/delete request"
            );
            let body = if status == 204 {
                vec![]
            } else {
                serde_json::to_vec(&body).unwrap()
            };
            let response = format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            connection.write_all(response.as_bytes()).unwrap();
            connection.write_all(&body).unwrap();
        }
    });
    let owner = std::ptr::from_ref(&run).addr();
    eprintln!("DOCKERLENS_NATIVE_CHECK: supplementary_groups_context");
    let diagnostic = supplementary_diagnostic::Run::for_owner(owner);
    eprintln!("DOCKERLENS_NATIVE_CHECK: supplementary_groups_effects");
    prefix(index);
    let value = bind(&mut run, index, &id);
    run.attempted[index] = true;
    observe_group_binding(&run, index, &id, &image, &value);
    group_stage(index, "start");
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| start(&run, index)));
    assert!(failed.is_err(), "original START still fails");
    drop(diagnostic);
    let diagnostic_cleanup = supplementary_diagnostic::Cleanup::for_owner(owner);
    eprintln!("DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup");
    let (disposition, _) = cleanup_range(&mut run, index..index + 1);
    assert!(
        disposition
            == if first_owned || variant == "absent" {
                CleanupDisposition::VerifiedAbsent
            } else {
                CleanupDisposition::OuterTeardownRequired
            },
        "original cleanup disposition"
    );
    let row = supplementary_diagnostic::observed_materialization_line().unwrap();
    diagnostic_cleanup.emit();
    assert!(
        supplementary_diagnostic::observed_materialization_line().is_none(),
        "cleanup observer cleared"
    );
    assert!(
        run.calls.get() == expected_calls,
        "no extra diagnostic request"
    );
    server.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    for private in [
        "PRIVATE_",
        "FOREIGN_",
        id.as_str(),
        image_id.as_str(),
        "12345:3456",
        GROUP_PROCESS,
    ] {
        assert!(!row.contains(private), "materialization redaction");
    }
    (row, failed.unwrap_err())
}

#[test]
fn supplementary_materialization_real_existing_inspects_and_refusals() {
    // The real bind also checks the immutable outer identity. Give only this
    // inert subprocess a fixed nonmatching fixture value; never mutate ambient
    // process environment while other libtest threads run.
    if std::env::var_os("DOCKERLENS_INERT_MATERIALIZATION").is_none() {
        let selected = "native_health_metadata_tests::lifecycle::supplementary_groups::materialization_tests::supplementary_materialization_real_existing_inspects_and_refusals";
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", selected, "--nocapture"])
            .env("DOCKERLENS_INERT_MATERIALIZATION", "1")
            .env("NATIVE_OUTER_CONTAINER_ID", "b".repeat(64))
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "inert bind/start/cleanup subprocess failed"
        );
        return;
    }
    for variant in [
        "matched",
        "image",
        "user",
        "command",
        "groups",
        "missing",
        "foreign_id",
        "foreign_owner",
        "foreign_name",
        "foreign_image_ref",
        "absent",
        "http_error",
        "empty_error",
        "missing_state",
        "finite_state",
        "omitted_null",
        "omitted_missing",
    ] {
        let (row, _original) = observe(
            variant,
            if variant.starts_with("omitted_") {
                0
            } else {
                7
            },
        );
        if matches!(variant, "image" | "user" | "command" | "groups") {
            assert!(
                row.contains(&format!("{variant}=mismatch")),
                "individual comparison mismatch"
            );
        } else if variant == "missing" {
            assert!(
                row.contains(
                    "image=unavailable user=unavailable command=unavailable groups=unavailable"
                ),
                "unavailable pre-bind evidence"
            );
        } else {
            assert!(
                row.contains("image=match user=match command=match groups=match"),
                "exact original materialization"
            );
        }
        if variant.starts_with("foreign_") {
            assert!(row.contains("cleanup=identity_mismatch state=unavailable running=unavailable dead=unavailable oom=unavailable error=unavailable reason=unavailable"),"foreign state must stay unavailable");
        } else if matches!(variant, "absent" | "http_error") {
            assert!(
                row.contains("cleanup=unavailable state=unavailable"),
                "unobserved cleanup state"
            );
        } else if variant == "finite_state" {
            assert!(
                row.contains(
                    "state=exited running=false dead=true oom=true error=empty reason=none"
                ),
                "finite authenticated state"
            );
        } else if variant == "missing_state" {
            assert!(row.contains("cleanup=owned state=unavailable running=unavailable dead=unavailable oom=unavailable error=unavailable reason=unavailable"),"missing state stays unavailable");
        } else if variant == "empty_error" {
            assert!(
                row.ends_with("error=empty reason=none"),
                "actual empty state error"
            );
        } else {
            assert!(
                row.ends_with("error=unclassified reason=unclassified"),
                "ambiguous state text remains unknown"
            );
        }
    }
}
