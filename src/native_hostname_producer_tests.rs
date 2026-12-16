//! Inert serialized resolver observations checked by the strict Python reader.

use super::super::super::{PRIVATE_PROOF_LIMIT, private_proof_bytes};
use super::*;

#[test]
fn resolver_receipts_round_trip_to_the_strict_private_reader() {
    let run = "Ab12Cd34";
    let image = format!(
        "docker.io/library/busybox:synthetic@sha256:{}",
        "b".repeat(64)
    );
    let image_id = format!("sha256:{}", "d".repeat(64));
    let mut child = Command::new("python3")
        .args([
            "-I",
            "-S",
            "-B",
            "-c",
            "import runpy, sys; runpy.run_path(sys.argv[1])['check_producer_records'](sys.stdin)",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/test_native_hostname_proof.py"
            ),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the offline hostname proof consumer");
    {
        let mut input = child.stdin.take().unwrap();
        for api in ["1.41", "1.56"] {
            for omitted in [None, Some(Value::Null), Some(json!([]))] {
                let mut slot = 4;
                let cases: Vec<_> = RESOLVER_CASES
                    .into_iter()
                    .enumerate()
                    .map(|(case, (name, roles))| {
                        let (mut host_config, resolv, host_rows) = match case {
                            0 => (
                                json!({"Dns":["192.0.2.53"],"ExtraHosts":["fixture-v4.local:192.0.2.10"]}),
                                "nameserver 192.0.2.53\n",
                                "192.0.2.10 fixture-v4.local\n",
                            ),
                            1 => (
                                json!({"Dns":["2001:4860:4860::8888"],"ExtraHosts":["fixture-v6.local:2001:db8::10"]}),
                                "nameserver 2001:4860:4860::8888\n",
                                "2001:db8::10 fixture-v6.local\n",
                            ),
                            2 => (
                                json!({"Dns":["2001:db8::53","192.0.2.53"]}),
                                "nameserver 2001:0DB8:0:0::53\nnameserver 192.0.2.53\n",
                                "",
                            ),
                            3 => (
                                json!({"ExtraHosts":["fixture-ordered-v6.local:2001:db8::10","fixture-ordered-v4.local:192.0.2.10"]}),
                                "nameserver 192.0.2.54\n",
                                "2001:0DB8:0:0::10 fixture-ordered-v6.local\n192.0.2.10 fixture-ordered-v4.local\n",
                            ),
                            _ => unreachable!(),
                        };
                        if let Some(empty) = &omitted {
                            if case == 2 {
                                host_config["ExtraHosts"] = empty.clone();
                            } else if case == 3 {
                                host_config["Dns"] = empty.clone();
                            }
                        }
                        let containers: Vec<_> = roles
                            .iter()
                            .map(|role| {
                                slot += 1;
                                let id = format!("{slot:064x}");
                                let hostname = expected_hostname(&id, None);
                                let inspected = json!({
                                    "Id":id,"Name":format!("/dl-resolver-{run}-{name}-{role}"),
                                    "Config":{"Image":image,"Labels":{(OWNER):run}},
                                    "Image":image_id,
                                    "HostConfig":host_config,
                                    "State":{"StartedAt":"2026-10-18T10:00:00.000000001Z"},
                                });
                                let configured = resolver_configured(&inspected, case)
                                    .expect("valid configured lists");
                                let hosts = format!(
                                    "{FIXTURE_LOCALHOST}{host_rows}172.17.0.2 {hostname}\n"
                                );
                                let files = resolver_file_observations(
                                    case, resolv.as_bytes(), hosts.as_bytes(), &hostname,
                                )
                                .expect("valid ordered guest readbacks");
                                resolver_receipt(role, api, &inspected, configured, files)
                            })
                            .collect();
                        json!({"case":name,"containers":containers})
                    })
                    .collect();
                assert_eq!(slot, OWNER_SLOTS);
                let bytes = private_proof_bytes(&json!(cases), PRIVATE_PROOF_LIMIT);
                input.write_all(&bytes).unwrap();
                input.write_all(b"\n").unwrap();
            }
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success() && output.stdout.is_empty() && output.stderr.is_empty(),
        "strict reader refused or leaked synthetic resolver evidence: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
