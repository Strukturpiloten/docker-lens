//! Hostname-v1 semantics with mandatory private-v2 resolver source observations.
//! Product rendering and catalogue stay inert.
//! Reuses the existing private fixture budgets, ownership and terminal cleanup.

use super::super::HOSTNAME_CHILD;
use super::super::ProofTarget;
use super::*;
use crate::target::{ContainerHostname, ExtraHost};
use crate::version::{EngineRelease, ObservationId};
use std::collections::BTreeSet;
use std::net::IpAddr;

const CONTRACT: &str = "hostname-v1";
const FILENAME: &str = "hostname-v2.json";
const CASES: [&str; 2] = ["omitted", "explicit"];
const HOST_PROCESS: &str = "while :; do sleep 1; done";
const RESOLVER_CASES: [(&str, &[&str]); 4] = [
    ("ipv4", &["oracle", "rendered"]),
    ("ipv6", &["oracle", "rendered"]),
    ("dns_only", &["rendered"]),
    ("extra_hosts_only", &["rendered"]),
];
const RESOLVER_CONTRACT: &str = "resolver-files-v2";
const RESOLVER_FILE_LIMIT: usize = 4096;
const OWNER_SLOTS: usize = 10;
const CLEANUP_CALLS_PER_SLOT: usize = 5 + 2 * 2;
const OWNER_CLEANUP_CALLS: usize = OWNER_SLOTS * CLEANUP_CALLS_PER_SLOT;
const CLEANUP_ENVELOPE: usize = 8192 + 2048;
const OWNER_CLEANUP_BYTES: usize = OWNER_CLEANUP_CALLS * CLEANUP_ENVELOPE;

#[derive(Clone, Copy)]
struct ChildScope {
    case: &'static str,
    role: &'static str,
}

impl ChildScope {
    fn during<T>(self, operation: &'static str, action: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                HOSTNAME_CHILD.with(|scope| scope.set(None));
            }
        }
        HOSTNAME_CHILD.with(|scope| {
            assert!(scope.get().is_none(), "one hostname child operation");
            scope.set(Some((self.case, self.role, operation)));
        });
        let _reset = Reset;
        action()
    }
}

fn authored_hostname(run: &str, case: usize) -> Option<String> {
    (case == 1).then(|| format!("dl-hostname-{run}"))
}

fn expected_hostname(id: &str, authored: Option<&str>) -> String {
    assert!(identifier(id), "canonical hostname fixture ID");
    authored.map_or_else(|| id[..12].to_owned(), str::to_owned)
}

fn process_hostname_matches(bytes: &[u8], expected: &str) -> bool {
    bytes == format!("{expected}\n").as_bytes()
}

fn create(run: &mut HealthRun, index: usize, scope: ChildScope) {
    assert!(
        scope
            .during("name_absent", || run.inspect(&run.names[index], false))
            .0
            == 404,
        "hostname name initially absent"
    );
    let authored = authored_hostname(&run.run, index / 2);
    if index.is_multiple_of(2) {
        let mut args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
        ];
        if let Some(hostname) = authored {
            args.extend(["--hostname".into(), hostname]);
        }
        args.extend([
            run.base.clone(),
            "sh".into(),
            "-c".into(),
            HOST_PROCESS.into(),
        ]);
        run.attempted[index] = true;
        let output = scope.during("create", || docker(run, &args));
        let id = std::str::from_utf8(&output)
            .ok()
            .and_then(|value| value.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("closed hostname CLI create output"));
        scope.during("bind_owner", || bind(run, index, id));
        return;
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
            ["sh", "-c", HOST_PROCESS]
                .map(|value| Argument::new(value.as_bytes().to_vec()).unwrap())
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings: ContainerSettings {
            labels: vec![
                ContainerLabel::new(OWNER.as_bytes().to_vec(), run.run.as_bytes().to_vec())
                    .unwrap(),
            ],
            hostname: authored
                .as_ref()
                .map(|value| ContainerHostname::new(value.as_bytes().to_vec()).unwrap()),
            ..ContainerSettings::default()
        },
    };
    let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
    // Existing crate-private test-only scope, never a fabricated public reviewed
    // profile or product planner bypass. Public hostname capability stays absent.
    let graph = DockerPlanner
        .plan(
            &intent,
            &ValidatedCapabilities::new(run.facts.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
    let request: Value =
        serde_json::from_slice(DockerApiRenderer.render(&graph).unwrap().bytes()).unwrap();
    let path = format!("/v{}/containers/create?name={}", run.api, run.names[index]);
    let mut body = json!({"Image":run.base,"Cmd":["sh","-c",HOST_PROCESS],"Labels":{(OWNER):run.run},"HostConfig":{}});
    if let Some(hostname) = authored {
        body["Hostname"] = json!(hostname);
    }
    assert!(
        request == json!({"method":"POST","path":path,"body":body}),
        "independently authored hostname request"
    );
    run.attempted[index] = true;
    let (status, value) = scope.during("create", || {
        run.api("POST", &path, Some(&request["body"]), false)
    });
    assert!(status == 201, "hostname create accepted");
    let id = value["Id"]
        .as_str()
        .unwrap_or_else(|| panic!("canonical hostname create ID"));
    scope.during("bind_owner", || bind(run, index, id));
}

fn observe(run: &mut HealthRun, index: usize, scope: ChildScope, image: &Value) -> Value {
    create(run, index, scope);
    let id = run.ids[index].clone().unwrap();
    let authored = authored_hostname(&run.run, index / 2);
    let expected = expected_hostname(&id, authored.as_deref());
    let (status, configured) = scope.during("configured", || run.inspect(&id, false));
    assert!(
        status == 200 && owned(run, &configured, index, Some(&id)),
        "hostname configured ownership"
    );
    assert!(
        configured["Config"]["Hostname"] == expected,
        "hostname configured readback"
    );
    scope.during("start", || start(run, index));
    let (status, before) = scope.during("running_before", || run.inspect(&id, false));
    assert!(
        status == 200 && owned(run, &before, index, Some(&id)) && running(&before),
        "hostname running before effect"
    );
    assert!(
        before["Image"] == image["id"] && before["Config"]["Hostname"] == expected,
        "hostname running identity"
    );
    // The borrowed image must actually supply hostname. Any missing applet,
    // permission, runtime or transport failure is refusal, never a skipped cell.
    let output = scope.during("hostname", || {
        docker(run, &["exec".into(), id.clone(), "hostname".into()])
    });
    assert!(
        process_hostname_matches(&output, &expected),
        "hostname process effect"
    );
    let process = std::str::from_utf8(&output)
        .unwrap()
        .strip_suffix('\n')
        .unwrap();
    let (status, after) = scope.during("running_after", || run.inspect(&id, false));
    assert!(
        status == 200 && owned(run, &after, index, Some(&id)) && running(&after),
        "hostname running after effect"
    );
    assert!(
        after["Image"] == image["id"]
            && after["Config"]["Hostname"] == expected
            && before["State"]["StartedAt"] == after["State"]["StartedAt"],
        "hostname stable process identity"
    );
    let started = before["State"]["StartedAt"]
        .as_str()
        .unwrap_or_else(|| panic!("hostname started timestamp"));
    assert!(
        timestamp_ns(started).is_some_and(|value| value > 0),
        "hostname started clock"
    );
    json!({"role":if index.is_multiple_of(2) {"oracle"} else {"rendered"},
        "id":id,"name":run.names[index],"owner":run.run,"image":run.base,"image_id":image["id"],
        "wire":if index.is_multiple_of(2) {"independent_cli"} else {"literal_rendered"},"cli_api":run.api,
        "request_hostname":authored.unwrap_or_else(|| "omitted".into()),
        "configured_hostname":before["Config"]["Hostname"],"process_hostname":process,"started_at":started,
        "running_before":true,"running_after":true,"restart_count":0,"cleanup":"absent"})
}

fn resolver_container_settings(case: usize) -> ContainerSettings {
    let (dns, hosts): (&[&str], &[(&str, &str)]) = match case {
        0 => (&["192.0.2.53"], &[("fixture-v4.local", "192.0.2.10")]),
        1 => (
            &["2001:4860:4860::8888"],
            &[("fixture-v6.local", "2001:db8::10")],
        ),
        2 => (&["2001:db8::53", "192.0.2.53"], &[]),
        3 => (
            &[],
            &[
                ("fixture-ordered-v6.local", "2001:db8::10"),
                ("fixture-ordered-v4.local", "192.0.2.10"),
            ],
        ),
        _ => panic!("closed resolver case"),
    };
    ContainerSettings {
        dns: dns.iter().map(|value| value.parse().unwrap()).collect(),
        extra_hosts: hosts
            .iter()
            .map(|(name, address)| ExtraHost {
                name: ContainerHostname::new(name.as_bytes().to_vec()).unwrap(),
                address: address.parse().unwrap(),
            })
            .collect(),
        ..ContainerSettings::default()
    }
}

// Complete literal requests are independent of the typed planner fixture.
fn resolver_host_config(case: usize) -> Value {
    match case {
        0 => json!({"Dns":["192.0.2.53"],"ExtraHosts":["fixture-v4.local:192.0.2.10"]}),
        1 => json!({"Dns":["2001:4860:4860::8888"],"ExtraHosts":["fixture-v6.local:2001:db8::10"]}),
        2 => json!({"Dns":["2001:db8::53","192.0.2.53"]}),
        3 => {
            json!({"ExtraHosts":["fixture-ordered-v6.local:2001:db8::10","fixture-ordered-v4.local:192.0.2.10"]})
        }
        _ => panic!("closed resolver case"),
    }
}

// The actual unlabelled fixture is shared by native and offline paths.
// Ownership labels remain a separate native bookkeeping overlay.
fn resolver_container(name: &str, image: &str, case: usize) -> ContainerIntent {
    ContainerIntent {
        reference: ResourceRef::new(1),
        identity: TargetIdentity::new(name.as_bytes().to_vec()).unwrap(),
        image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
        environment: vec![],
        ports: vec![],
        mounts: vec![],
        networks: vec![],
        entrypoint: ImageCommand::Inherit,
        command: ImageCommand::Exec(
            ["sh", "-c", HOST_PROCESS]
                .map(|value| Argument::new(value.as_bytes().to_vec()).unwrap())
                .into(),
        ),
        healthcheck: None,
        restart: None,
        settings: resolver_container_settings(case),
    }
}

fn resolver_create(run: &mut HealthRun, index: usize, case: usize, scope: ChildScope) {
    assert!(
        scope
            .during("name_absent", || run.inspect(&run.names[index], false))
            .0
            == 404,
        "resolver name initially absent"
    );
    if scope.role == "oracle" {
        // Preserve the original independently authored CLI singleton pairs.
        let (dns, host) = match case {
            0 => ("192.0.2.53", "fixture-v4.local:192.0.2.10"),
            1 => ("2001:4860:4860::8888", "fixture-v6.local:2001:db8::10"),
            _ => panic!("closed resolver CLI scope"),
        };
        let args = vec![
            "create".into(),
            "--name".into(),
            run.names[index].clone(),
            "--label".into(),
            format!("{OWNER}={}", run.run),
            "--dns".into(),
            dns.into(),
            "--add-host".into(),
            host.into(),
            run.base.clone(),
            "sh".into(),
            "-c".into(),
            HOST_PROCESS.into(),
        ];
        run.attempted[index] = true;
        let output = scope.during("create", || docker(run, &args));
        let id = std::str::from_utf8(&output)
            .ok()
            .and_then(|value| value.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("closed resolver CLI create output"));
        scope.during("bind_owner", || bind(run, index, id));
        return;
    }
    let mut container = resolver_container(&run.names[index], &run.base, case);
    container
        .settings
        .labels
        .push(ContainerLabel::new(OWNER.as_bytes().to_vec(), run.run.as_bytes().to_vec()).unwrap());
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
    assert!(
        request
            == json!({"method":"POST","path":path,"body":{
        "Image":run.base,"Cmd":["sh","-c","while :; do sleep 1; done"],
        "Labels":{(OWNER):run.run},"HostConfig":resolver_host_config(case)}}),
        "independently authored resolver request"
    );
    run.attempted[index] = true;
    let (status, value) = scope.during("create", || {
        run.api("POST", &path, Some(&request["body"]), false)
    });
    assert!(status == 201, "resolver create accepted");
    let id = value["Id"]
        .as_str()
        .unwrap_or_else(|| panic!("canonical resolver create ID"));
    scope.during("bind_owner", || bind(run, index, id));
}

fn resolver_lines(bytes: &[u8]) -> Option<Vec<Vec<&str>>> {
    if bytes.len() > RESOLVER_FILE_LIMIT
        || !bytes.is_ascii()
        || bytes
            .iter()
            .any(|byte| byte.is_ascii_control() && !matches!(*byte, b'\n' | b'\t'))
    {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if text.lines().count() > 64 {
        return None;
    }
    text.lines()
        .map(|line| {
            let fields: Vec<_> = line.split('#').next()?.split_ascii_whitespace().collect();
            (fields.len() <= 16 && fields.iter().all(|field| field.len() <= 255)).then_some(fields)
        })
        .collect()
}

fn resolver_domain(value: &str) -> bool {
    if value == "." {
        return true;
    }
    let name = value.strip_suffix('.').unwrap_or(value);
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn resolver_options(fields: &[&str]) -> bool {
    let mut seen = BTreeSet::new();
    fields.iter().all(|field| {
        let (name, number) = field
            .split_once(':')
            .map_or((*field, None), |(name, number)| (name, Some(number)));
        if !seen.insert(name) {
            return false;
        }
        match (name, number) {
            ("edns0" | "trust-ad" | "rotate", None) => true,
            ("ndots" | "timeout" | "attempts", Some(number)) => {
                number.parse::<u8>().ok().is_some_and(|value| {
                    value.to_string() == number
                        && match name {
                            "ndots" => value <= 15,
                            "timeout" => (1..=30).contains(&value),
                            "attempts" => (1..=5).contains(&value),
                            _ => false,
                        }
                })
            }
            _ => false,
        }
    })
}

fn resolver_nameservers(bytes: &[u8]) -> Option<Vec<String>> {
    let mut servers = Vec::new();
    for fields in resolver_lines(bytes)? {
        match fields.first().copied() {
            None => {}
            Some("nameserver") if fields.len() == 2 => {
                servers.push(fields[1].parse::<IpAddr>().ok()?.to_string())
            }
            Some("domain") if fields.len() == 2 && resolver_domain(fields[1]) => {}
            Some("search")
                if fields.len() >= 2 && fields[1..].iter().all(|value| resolver_domain(value)) => {}
            Some("options") if fields.len() >= 2 && resolver_options(&fields[1..]) => {}
            // This finite fixture grammar does not support sortlist or other
            // directives. Refuse rather than silently accept unchecked syntax.
            _ => return None,
        }
    }
    Some(servers)
}

fn resolver_host_matches(bytes: &[u8], targets: &[&str], own_hostname: &str) -> Option<Vec<Value>> {
    let mut matches = Vec::new();
    let mut non_fixture = BTreeSet::new();
    for fields in resolver_lines(bytes)? {
        if fields.is_empty() {
            continue;
        }
        let address = fields[0].parse::<IpAddr>().ok()?.to_string();
        let aliases = &fields[1..];
        if aliases.is_empty()
            || !aliases
                .iter()
                .all(|name| *name != "." && resolver_domain(name))
        {
            return None;
        }
        if let Some(target) = targets
            .iter()
            .find(|target| aliases.iter().any(|name| name.eq_ignore_ascii_case(target)))
        {
            // Include even a case-equivalent alias when checking for ambiguity.
            if aliases != [*target] {
                return None;
            }
            matches.push(json!({"address":address,"names":aliases}));
            continue;
        }
        // Only Docker's static rows and this container's generated hostname
        // may remain outside the checked fixture records.
        let standard = match (address.as_str(), aliases) {
            ("127.0.0.1", ["localhost"])
            | ("::1", ["localhost", "ip6-localhost", "ip6-loopback"])
            | ("fe00::", ["ip6-localnet"])
            | ("ff00::", ["ip6-mcastprefix"])
            | ("ff02::1", ["ip6-allnodes"])
            | ("ff02::2", ["ip6-allrouters"]) => true,
            _ => aliases == [own_hostname],
        };
        if !standard || !non_fixture.insert(address) {
            return None;
        }
    }
    non_fixture.contains("127.0.0.1").then_some(matches)
}

fn resolver_configured(value: &Value, case: usize) -> Option<[&[Value]; 2]> {
    let expected = resolver_host_config(case);
    let config = value["HostConfig"].as_object()?;
    let read = |key| {
        // An unauthored slice can be omitted, nil or empty. Preserve any
        // authored array only after comparison with the independent literal.
        let observed = match config.get(key) {
            None | Some(Value::Null) => &[][..],
            Some(value) => value.as_array()?.as_slice(),
        };
        let authored = match expected.get(key) {
            None => &[][..],
            Some(value) => value.as_array()?.as_slice(),
        };
        (observed == authored).then_some(observed)
    };
    Some([read("Dns")?, read("ExtraHosts")?])
}

fn resolver_file_observations(
    case: usize,
    resolv: &[u8],
    hosts: &[u8],
    own_hostname: &str,
) -> Option<(Option<Vec<String>>, Vec<Value>)> {
    let nameservers = resolver_nameservers(resolv)?;
    let (expected_servers, targets, expected_hosts): (&[&str], &[&str], Value) = match case {
        0 => (
            &["192.0.2.53"],
            &["fixture-v4.local"],
            json!([{"address":"192.0.2.10","names":["fixture-v4.local"]}]),
        ),
        1 => (
            &["2001:4860:4860::8888"],
            &["fixture-v6.local"],
            json!([{"address":"2001:db8::10","names":["fixture-v6.local"]}]),
        ),
        2 => (&["2001:db8::53", "192.0.2.53"], &[], json!([])),
        3 => (
            &[],
            &["fixture-ordered-v6.local", "fixture-ordered-v4.local"],
            json!([{"address":"2001:db8::10","names":["fixture-ordered-v6.local"]},
                     {"address":"192.0.2.10","names":["fixture-ordered-v4.local"]}]),
        ),
        _ => return None,
    };
    let host_matches = resolver_host_matches(hosts, targets, own_hostname)?;
    if host_matches != *expected_hosts.as_array()? {
        return None;
    }
    // Host-only fixtures can have inherited DNS. Parse the bounded file
    // but retain no inherited addresses or configured-DNS claim.
    if expected_servers.is_empty() {
        Some((None, host_matches))
    } else {
        (nameservers == expected_servers).then_some((Some(nameservers), host_matches))
    }
}

fn resolver_receipt(
    role: &str,
    api: &str,
    inspected: &Value,
    [dns, extra_hosts]: [&[Value]; 2],
    (nameservers, host_matches): (Option<Vec<String>>, Vec<Value>),
) -> Value {
    let wire = match role {
        "oracle" => "independent_cli",
        "rendered" => "literal_rendered",
        _ => panic!("closed resolver role"),
    };
    // These identities belong to the running inspect already checked against
    // the created ID, expected name, owner and borrowed image.
    let name = inspected["Name"]
        .as_str()
        .and_then(|value| value.strip_prefix('/'))
        .unwrap_or_else(|| panic!("canonical resolver name"));
    let started = inspected["State"]["StartedAt"]
        .as_str()
        .unwrap_or_else(|| panic!("resolver started timestamp"));
    assert!(
        timestamp_ns(started).is_some_and(|value| value > 0),
        "resolver started clock"
    );
    json!({"role":role,"id":inspected["Id"],"name":name,
        "owner":inspected["Config"]["Labels"][OWNER],"image":inspected["Config"]["Image"],
        "image_id":inspected["Image"],"wire":wire,"cli_api":api,
        "configured_dns":dns,"configured_extra_hosts":extra_hosts,
        "nameservers":nameservers,"host_matches":host_matches,"started_at":started,
        "running_before":true,"running_after":true,"restart_count":0,"cleanup":"absent"})
}

fn resolver_observe(
    run: &mut HealthRun,
    index: usize,
    case: usize,
    scope: ChildScope,
    image: &Value,
) -> Value {
    resolver_create(run, index, case, scope);
    let id = run.ids[index].clone().unwrap();
    let own_hostname = expected_hostname(&id, None);
    let (status, configured) = scope.during("configured", || run.inspect(&id, false));
    assert!(
        status == 200
            && owned(run, &configured, index, Some(&id))
            && resolver_configured(&configured, case).is_some(),
        "resolver configured ownership and values"
    );
    scope.during("start", || start(run, index));
    let (status, before) = scope.during("running_before", || run.inspect(&id, false));
    let configured = resolver_configured(&before, case);
    assert!(
        status == 200
            && owned(run, &before, index, Some(&id))
            && running(&before)
            && before["Image"] == image["id"]
            && before["Config"]["Hostname"] == own_hostname
            && configured.is_some(),
        "resolver running before file observation"
    );
    // A sentinel byte distinguishes an exact bounded file from truncation.
    // Missing applets, permissions and command failures refuse the lane.
    let resolv = scope.during("resolv", || {
        docker(
            run,
            &[
                "exec".into(),
                id.clone(),
                "head".into(),
                "-c".into(),
                (RESOLVER_FILE_LIMIT + 1).to_string(),
                "/etc/resolv.conf".into(),
            ],
        )
    });
    let hosts = scope.during("hosts", || {
        docker(
            run,
            &[
                "exec".into(),
                id.clone(),
                "head".into(),
                "-c".into(),
                (RESOLVER_FILE_LIMIT + 1).to_string(),
                "/etc/hosts".into(),
            ],
        )
    });
    let files = resolver_file_observations(case, &resolv, &hosts, &own_hostname)
        .unwrap_or_else(|| panic!("independently expected resolver file records"));
    let (status, after) = scope.during("running_after", || run.inspect(&id, false));
    assert!(
        status == 200
            && owned(run, &after, index, Some(&id))
            && running(&after)
            && after["Image"] == image["id"]
            && resolver_configured(&after, case).is_some()
            && before["State"]["StartedAt"] == after["State"]["StartedAt"],
        "resolver stable running identity and values"
    );
    resolver_receipt(scope.role, &run.api, &before, configured.unwrap(), files)
}

fn observe_and_retire(
    run: &mut HealthRun,
    index: usize,
    reserved: &mut (usize, usize),
    retirement_uncertain: &mut bool,
    observe: impl FnOnce(&mut HealthRun) -> Value,
) -> Value {
    assert!(!run.attempted.iter().any(|attempted| *attempted));
    let observation = observe(run);
    if index + 1 == OWNER_SLOTS {
        return observation;
    }

    // Only the captured values and globally registered identity survive the
    // slot. Later proof comparisons do not touch the live container.
    *retirement_uncertain = true;
    let (calls, bytes) = (run.calls.get(), run.bytes.get());
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::WorkReservedRetirement {
        ordinary: (calls - reserved.0, bytes - reserved.1),
        terminal_calls: CLEANUP_CALLS_PER_SLOT,
    });
    let disposition = cleanup_range(run, index..index + 1).0;
    let captured = run.bytes.get() - bytes;
    assert!(
        disposition == CleanupDisposition::VerifiedAbsent
            && run.calls.get() - calls == CLEANUP_CALLS_PER_SLOT
            && (1..=CLEANUP_CALLS_PER_SLOT * CLEANUP_ENVELOPE).contains(&captured),
        "exact owner-verified hostname work retirement"
    );
    reserved.0 += CLEANUP_CALLS_PER_SLOT;
    reserved.1 += captured;
    run.attempted[index] = false;
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::WorkAfterReservedRetirement {
        reserved: *reserved,
    });
    *retirement_uncertain = false;
    observation
}

fn combined_cleanup_room(backend: SourceOuterBackend, calls: usize, bytes: usize) -> bool {
    // Existing lifecycle cleanup: five known-ID removal calls, then two
    // ID/name absence rounds per slot. The envelope is capture_room's existing
    // cleanup stdout/stderr caps, not an additional allowance.
    OWNER_CLEANUP_CALLS <= CLEANUP_CALLS
        && OWNER_CLEANUP_BYTES <= CLEANUP_BYTES
        && calls
            .checked_add(OWNER_CLEANUP_CALLS)
            .zip(bytes.checked_add(OWNER_CLEANUP_BYTES))
            .is_some_and(|(calls, bytes)| backend.final_snapshot_room(calls, bytes, 2))
}

#[test]
#[ignore = "requires the isolated native Engine harness"]
fn live_hostname_matches_engine() {
    crate::native_profile::require_current();
    let target = ProofTarget::new_for("NATIVE_HOSTNAME_PROOF_PATH", FILENAME);
    let mut run = HealthRun::new_for(
        "NATIVE_HOSTNAME_CANDIDATE_SHA",
        "NATIVE_HOSTNAME_DEADLINE_EPOCH",
    );
    run.names = CASES
        .into_iter()
        .flat_map(|case| {
            ["oracle", "rendered"].map(|role| format!("dl-host-{}-{case}-{role}", run.run))
        })
        .collect();
    let run_id = &run.run;
    run.names
        .extend(RESOLVER_CASES.into_iter().flat_map(|(case, roles)| {
            roles
                .iter()
                .map(move |role| format!("dl-resolver-{run_id}-{case}-{role}"))
        }));
    assert_eq!(run.names.len(), OWNER_SLOTS);
    run.ids = vec![None; OWNER_SLOTS];
    run.attempted = vec![false; OWNER_SLOTS];
    let backend = source_outer_backend();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    eprintln!("DOCKERLENS_NATIVE_CHECK: hostname_context");
    let owner = ChildScope {
        case: "context",
        role: "outer",
    }
    .during("snapshot", || BoundOuterCleanupOwner::bind(&run));
    let mut retirement_uncertain = false;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let outer = owner.snapshot.clone();
        let daemon_uid = ChildScope {
            case: "context",
            role: "daemon",
        }
        .during("context_checks", || run.context());
        let image = ChildScope {
            case: "context",
            role: "image",
        }
        .during("snapshot", || image_snapshot(&run));
        assert!(
            image["config"]["Volumes"].is_null() || image["config"]["Volumes"] == json!({}),
            "borrowed fixture has no automatic mounts"
        );
        let facts = run.facts.as_mut().unwrap();
        let scope = facts.capabilities[0].scope.clone();
        facts.capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::ContainerHostname,
            Capability::DnsServers,
            Capability::ExtraHosts,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: scope.clone(),
        })
        .collect();
        let mut cases = Vec::new();
        let mut reserved = (0, 0);
        let mut index = 0;
        for (case, name) in CASES.into_iter().enumerate() {
            eprintln!("DOCKERLENS_NATIVE_CHECK: hostname_effects");
            let containers = ["oracle", "rendered"].map(|role| {
                let proof = observe_and_retire(
                    &mut run,
                    index,
                    &mut reserved,
                    &mut retirement_uncertain,
                    |run| observe(run, index, ChildScope { case: name, role }, &image),
                );
                index += 1;
                proof
            });
            cases.push(json!({"case":name,"authored_hostname":authored_hostname(&run.run, case),"containers":containers}));
        }
        let mut resolver_cases = Vec::new();
        for (case, (name, roles)) in RESOLVER_CASES.into_iter().enumerate() {
            eprintln!("DOCKERLENS_NATIVE_CHECK: hostname_effects");
            let containers: Vec<_> = roles
                .iter()
                .map(|&role| {
                    let proof = observe_and_retire(
                        &mut run,
                        index,
                        &mut reserved,
                        &mut retirement_uncertain,
                        |run| {
                            resolver_observe(
                                run,
                                index,
                                case,
                                ChildScope { case: name, role },
                                &image,
                            )
                        },
                    );
                    index += 1;
                    proof
                })
                .collect();
            resolver_cases.push(json!({"case":name,"containers":containers}));
        }
        assert_eq!(index, OWNER_SLOTS);
        assert_eq!(reserved.0, OWNER_CLEANUP_CALLS - CLEANUP_CALLS_PER_SLOT);
        assert!(
            combined_cleanup_room(
                backend,
                run.calls.get() - reserved.0,
                run.bytes.get() - reserved.1
            ),
            "combined cleanup and final ordinary snapshot reserve"
        );
        run.finish_borrowed_work();
        (outer, daemon_uid, image, cases, resolver_cases, reserved)
    }));
    let before_cleanup = (run.calls.get(), run.bytes.get());
    eprintln!("DOCKERLENS_NATIVE_CHECK: hostname_cleanup");
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(Instant::now()));
    let disposition = if retirement_uncertain {
        CleanupDisposition::OuterTeardownRequired
    } else {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cleanup(&mut run)))
            .unwrap_or(CleanupDisposition::OuterTeardownRequired)
    };
    terminal_cleanup(&mut run, &owner, disposition);
    let (outer, daemon_uid, image, cases, resolver_cases, reserved) =
        require_verified_result(result, disposition);
    let (cleanup_calls, cleanup_bytes) = run.begin_borrowed_final(
        Instant::now(),
        before_cleanup.0 - reserved.0,
        before_cleanup.1 - reserved.1,
    );
    assert!(
        cleanup_calls == OWNER_CLEANUP_CALLS && cleanup_bytes <= OWNER_CLEANUP_BYTES,
        "exact closed hostname and resolver cleanup accounting"
    );
    assert!(
        !run.image_attempted && run.derived_id.is_none(),
        "borrowed hostname image never owned"
    );
    // Final child captures must still fit before the original 46-second
    // margin. Publication retains the full original absolute deadline.
    let publication_deadline = run.deadline;
    run.deadline -= BorrowedOwnerPhase::CLEANUP;
    eprintln!("DOCKERLENS_NATIVE_CHECK: hostname_final");
    let final_image = ChildScope {
        case: "final",
        role: "image",
    }
    .during("snapshot", || image_snapshot(&run));
    assert!(final_image == image, "hostname borrowed image unchanged");
    let final_outer = ChildScope {
        case: "final",
        role: "outer",
    }
    .during("snapshot", || outer_context(&run));
    assert!(final_outer == outer, "hostname outer unchanged");
    let ordinary_calls =
        96 + usize::from(run.lane.starts_with("debian11-")) + 2 * backend.snapshot_extra_calls();
    assert!(
        run.calls.get() == ordinary_calls + OWNER_CLEANUP_CALLS
            && run.bytes.get() <= MAX_BYTES - CLEANUP_BYTES,
        "bounded hostname and resolver terminal accounting"
    );
    let proof = json!({"schema_version":2,"contract":CONTRACT,"context":{
        "candidate_sha":run.candidate,"run_id":run.run,"lane":run.lane,"engine_release":run.engine,
        "rendering_api":run.api,"acquisition_api":if run.lane.starts_with("debian11-") {"1.41"} else {"1.49"},
        "mode":if run.mode == DaemonMode::Rootless {"rootless"} else {"rootful"},
        "docker_package":if run.lane.starts_with("debian11-") {"20.10.5+dfsg1-1+deb11u2"} else {""},
        "fixture_image":run.base,"daemon_uid":daemon_uid,"outer":outer},
        "capability_admission":[],"catalogue_admission":false,
        "borrowed_image":{"id":image["id"],"identity":"unchanged","removal":"not_owned"},"cases":cases,
        "resolver":{"contract":RESOLVER_CONTRACT,"cases":resolver_cases},
        "cleanup":{"containers":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    eprintln!("DOCKERLENS_NATIVE_CHECK: hostname_evidence");
    target.publish_before(&proof, publication_deadline);
}

#[test]
fn hostname_effect_and_default_controls_are_exact_and_private() {
    let id = "a".repeat(64);
    assert_eq!(authored_hostname("Ab12Cd34", 0), None);
    assert_eq!(
        authored_hostname("Ab12Cd34", 1).as_deref(),
        Some("dl-hostname-Ab12Cd34")
    );
    assert_eq!(expected_hostname(&id, None), "aaaaaaaaaaaa");
    assert_eq!(
        expected_hostname(&id, Some("dl-hostname-Ab12Cd34")),
        "dl-hostname-Ab12Cd34"
    );
    assert!(process_hostname_matches(
        b"dl-hostname-Ab12Cd34\n",
        "dl-hostname-Ab12Cd34"
    ));
    for value in [
        b"foreign\n".as_slice(),
        b"dl-hostname-Ab12Cd34",
        b"dl-hostname-Ab12Cd34\nextra",
        b"dl-hostname-Ab12Cd34\r\n",
    ] {
        assert!(!process_hostname_matches(value, "dl-hostname-Ab12Cd34"));
    }
}

fn resolver_offline_facts(minor: u16, mode: DaemonMode) -> DaemonFacts {
    let observation_id = ObservationId::fresh().unwrap();
    let release = EngineRelease::new(if minor == 41 {
        "20.10.5+dfsg1".into()
    } else {
        "29.8.1".into()
    })
    .unwrap();
    let api_version = ApiVersion::new(NonZeroU16::new(1).unwrap(), minor);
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
        capabilities: [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::DnsServers,
            Capability::ExtraHosts,
        ]
        .into_iter()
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
fn unlabelled_resolver_requests_require_only_the_authored_facts_in_all_four_profiles() {
    for minor in [41, 56] {
        for mode in [DaemonMode::Rootful, DaemonMode::Rootless] {
            for case in 0..RESOLVER_CASES.len() {
                let fixture = resolver_container("resolver-fixture", "busybox-fixture", case);
                assert!(
                    fixture.settings.labels.is_empty(),
                    "unlabelled shared fixture"
                );
                let intent =
                    TargetIntent::new(vec![TargetResource::Container(Box::new(fixture))]).unwrap();
                for withheld in [
                    None,
                    Some(Capability::StandaloneContainer),
                    Some(Capability::Command),
                    Some(Capability::DnsServers),
                    Some(Capability::ExtraHosts),
                ] {
                    let mut facts = resolver_offline_facts(minor, mode);
                    facts
                        .capabilities
                        .retain(|fact| Some(fact.capability) != withheld);
                    let graph =
                        DockerPlanner.plan(&intent, &ValidatedCapabilities::new(&facts).unwrap());
                    let allowed = match withheld {
                        None => true,
                        Some(Capability::DnsServers) => case == 3,
                        Some(Capability::ExtraHosts) => case == 2,
                        _ => false,
                    };
                    if allowed {
                        let request: Value = serde_json::from_slice(
                            DockerApiRenderer.render(&graph.unwrap()).unwrap().bytes(),
                        )
                        .unwrap();
                        assert!(
                            request
                                == json!({"method":"POST",
                            "path":format!("/v1.{minor}/containers/create?name=resolver-fixture"),
                            "body":{"Image":"busybox-fixture","Cmd":["sh","-c","while :; do sleep 1; done"],
                                "HostConfig":resolver_host_config(case)}})
                        );
                    } else {
                        assert!(graph.is_err(), "withheld authored capability must refuse");
                    }
                }
            }
        }
    }
}

#[test]
fn resolver_extra_hosts_reject_conflicts_but_preserve_legal_spelling_and_order() {
    let extra_host = |name: &str, address: &str| ExtraHost {
        name: ContainerHostname::new(name.as_bytes().to_vec()).unwrap(),
        address: address.parse().unwrap(),
    };
    for (first, alias, second) in [
        ("192.0.2.10", "FiXtUrE.local", "192.0.2.11"),
        ("2001:db8::10", "FiXtUrE.local", "2001:db8::11"),
        ("2001:db8::10", "FiXtUrE.local", "192.0.2.10"),
        ("192.0.2.10", "fixture.local", "192.0.2.10"),
    ] {
        let mut fixture = resolver_container("resolver-proof", "busybox-fixture", 0);
        fixture.settings.dns.clear();
        fixture.settings.extra_hosts = vec![
            extra_host("fixture.local", first),
            extra_host(alias, second),
        ];
        assert!(matches!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(fixture))]),
            Err(crate::target::IntentError::DuplicateContainerSetting)
        ));
    }
    let mut fixture = resolver_container("resolver-proof", "busybox-fixture", 0);
    fixture.settings.dns.clear();
    fixture.settings.extra_hosts = vec![
        extra_host("FiXtUrE.local", "2001:0DB8:0:0::10"),
        extra_host("another.local", "192.0.2.10"),
        extra_host("fixture.local", "2001:db8::10"),
    ];
    let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(fixture))]).unwrap();
    let facts = resolver_offline_facts(56, DaemonMode::Rootful);
    let graph = DockerPlanner
        .plan(&intent, &ValidatedCapabilities::new(&facts).unwrap())
        .unwrap();
    let request: Value =
        serde_json::from_slice(DockerApiRenderer.render(&graph).unwrap().bytes()).unwrap();
    assert_eq!(
        request["body"]["HostConfig"],
        json!({
            "ExtraHosts":["FiXtUrE.local:2001:db8::10","another.local:192.0.2.10","fixture.local:2001:db8::10"]
        })
    );
}

const FIXTURE_LOCALHOST: &str = "127.0.0.1 localhost\n";

#[test]
fn resolver_file_records_are_complete_bounded_and_unambiguous() {
    for bad in [
        b"nameserver\n".as_slice(),
        b"nameserver bad\n",
        b"nameserver 192.0.2.53 extra\n",
        b"nameserverx 192.0.2.53\n",
        b"nameserver 192.0.2.53\r\n",
        b"nameserver 192.0.2.53\0",
    ] {
        assert!(resolver_nameservers(bad).is_none());
    }
    let dns = b"# comment\nnameserver 2001:db8::53\nnameserver 192.0.2.53\noptions ndots:0\n";
    assert!(
        resolver_file_observations(2, dns, FIXTURE_LOCALHOST.as_bytes(), "0123456789ab").is_some()
    );
    for bad in [
        "nameserver 192.0.2.53\nnameserver 2001:db8::53\n",
        "nameserver 2001:db8::53\n",
        "nameserver 2001:db8::53\nnameserver 192.0.2.53\nnameserver 192.0.2.53\n",
        "nameserver 2001:db8::53\nnameserver 192.0.2.54\n",
    ] {
        assert!(
            resolver_file_observations(
                2,
                bad.as_bytes(),
                FIXTURE_LOCALHOST.as_bytes(),
                "0123456789ab"
            )
            .is_none()
        );
    }
    for bad in [
        "",
        "192.0.2.10 fixture-ordered-v4.local\n",
        "192.0.2.10 fixture-ordered-v4.local\n2001:db8::10 fixture-ordered-v6.local\n",
        "2001:db8::11 fixture-ordered-v6.local\n192.0.2.10 fixture-ordered-v4.local\n",
        "2001:db8::10 fixture-ordered-v6.local\n192.0.2.10 fixture-ordered-v4.local\n192.0.2.10 fixture-ordered-v4.local\n",
        "2001:db8::10 fixture-ordered-v6.local\n192.0.2.10 fixture-ordered-v4.local\n192.0.2.11 unrequested.local\n",
    ] {
        let hosts = format!("{FIXTURE_LOCALHOST}{bad}");
        assert!(resolver_file_observations(3, dns, hosts.as_bytes(), "0123456789ab").is_none());
    }
    let hosts = format!(
        "{FIXTURE_LOCALHOST}2001:0DB8:0:0::10 fixture-ordered-v6.local\n192.0.2.10 fixture-ordered-v4.local\n172.17.0.2 0123456789ab\n"
    );
    let (observed_servers, observed_hosts) =
        resolver_file_observations(3, dns, hosts.as_bytes(), "0123456789ab").unwrap();
    assert!(
        observed_servers.is_none(),
        "inherited DNS must not be copied"
    );
    assert_eq!(observed_hosts.len(), 2);
    assert!(resolver_file_observations(2, dns, hosts.as_bytes(), "0123456789ab").is_none());
    assert!(
        resolver_file_observations(3, b"nameserver invalid\n", hosts.as_bytes(), "0123456789ab")
            .is_none()
    );
    assert!(resolver_lines(&vec![b' '; RESOLVER_FILE_LIMIT]).is_some());
    assert!(resolver_lines(&vec![b' '; RESOLVER_FILE_LIMIT + 1]).is_none());
    assert!(resolver_lines(&[255]).is_none());
    assert!(resolver_lines("\n".repeat(65).as_bytes()).is_none());
    assert!(resolver_lines("x ".repeat(17).as_bytes()).is_none());
    assert!(resolver_lines("x".repeat(256).as_bytes()).is_none());
}

#[test]
fn resolver_configured_lists_accept_only_empty_or_omitted_unauthored_fields() {
    for (case, field) in [(2, "ExtraHosts"), (3, "Dns")] {
        let mut config = json!({"HostConfig":resolver_host_config(case)});
        assert!(resolver_configured(&config, case).is_some());
        for empty in [Value::Null, json!([])] {
            config["HostConfig"][field] = empty;
            assert!(resolver_configured(&config, case).is_some());
        }
        for unsolicited in [json!(false), json!(""), json!(["unrelated"])] {
            config["HostConfig"][field] = unsolicited;
            assert!(resolver_configured(&config, case).is_none());
        }
    }
}

#[path = "native_hostname_producer_tests.rs"]
mod producer_controls;

#[test]
fn resolver_hosts_reject_case_variant_targets_in_both_address_families() {
    for (target, address, spelling, conflicting) in [
        ("fixture-v4.local", "192.0.2.10", "192.0.2.10", "192.0.2.11"),
        (
            "fixture-v6.local",
            "2001:db8::10",
            "2001:0DB8:0:0:0:0:0:0010",
            "2001:db8::11",
        ),
    ] {
        let parse = |rows: &str| {
            let file = format!("{FIXTURE_LOCALHOST}{rows}");
            resolver_host_matches(file.as_bytes(), &[target], "0123456789ab")
        };
        let variant = target.to_ascii_uppercase();
        let correct = format!("{spelling}\t{target}\n");
        let conflicting_row = format!("{conflicting} {variant}\n");
        let expected = Some(vec![json!({"address": address, "names": [target]})]);
        assert_eq!(
            parse(&format!(
                "::1 localhost ip6-localhost ip6-loopback\n{correct}# {variant}\n"
            )),
            expected
        );
        for ambiguous in [
            format!("{correct}{conflicting_row}"),
            format!("{conflicting_row}{correct}"),
            format!("{correct}{conflicting} unrelated {variant}\n"),
            format!("{correct}{spelling} {variant}\n"),
            format!("{spelling} {variant}\n"),
            format!("{spelling} {target} {variant}\n"),
        ] {
            assert!(
                parse(&ambiguous).is_none(),
                "case-variant target must refuse the file"
            );
        }
        for unproved in [
            format!("{correct}{correct}"),
            format!("{conflicting} {target}\n"),
        ] {
            assert_ne!(parse(&unproved), expected);
        }
    }
}

#[test]
fn valid_target_host_cannot_hide_malformed_or_unrelated_rows() {
    let valid = format!(
        "{FIXTURE_LOCALHOST}::1 localhost ip6-localhost ip6-loopback\n2001:db8::10 fixture-v6.local\n172.17.0.3 0123456789ab\n"
    );
    let parse =
        |file: &str| resolver_host_matches(file.as_bytes(), &["fixture-v6.local"], "0123456789ab");
    assert_eq!(
        parse(&valid),
        Some(vec![
            json!({"address":"2001:db8::10","names":["fixture-v6.local"]})
        ])
    );
    for bad in [
        "bad fixture-v6.local",
        "2001:db8::10",
        "2001:db8::10 fixture-v6.local alias",
        "192.0.2.10 prefix-fixture-v6.local",
        "192.0.2.10 unrelated.local",
        "127.0.0.1 /path",
        "127.0.0.1 -bad.example",
        "127.0.0.1 bad-.example",
        "127.0.0.1 bad..example",
        "127.0.0.1 .",
        "127.0.0.1 bad_name",
        "127.0.0.1 localhost /path",
        "127.0.0.1 localhost extra.local",
        "172.17.0.3 0123456789ab",
    ] {
        assert!(parse(&format!("{valid}{bad}\n")).is_none());
    }
}

#[test]
fn valid_nameserver_cannot_hide_malformed_or_unsupported_surrounding_directives() {
    let expected = Some(vec!["192.0.2.53".to_owned()]);
    for directive in [
        "domain one.example",
        "domain .",
        "domain one.example.",
        "search one.example two.example.",
        "search .",
        "options ndots:0",
        "options ndots:15 timeout:30 attempts:5",
        "options edns0 trust-ad rotate",
    ] {
        let file = format!("# bounded fixture\nnameserver 192.0.2.53\n{directive}\n");
        assert_eq!(resolver_nameservers(file.as_bytes()), expected);
    }
    for directive in [
        "domain",
        "domain one.example two.example",
        "domain -one.example",
        "domain one..example",
        "domain one_.example",
        "search",
        "search good.example bad..example",
        "options",
        "options unknown",
        "options edns0:1",
        "options ndots:bad",
        "options ndots:16",
        "options ndots:00",
        "options timeout:0",
        "options timeout:31",
        "options attempts:0",
        "options attempts:6",
        "options ndots:0 ndots:1",
        "options trust-ad trust-ad",
        "sortlist not-an-address",
        "sortlist 192.0.2.0/255.255.255.0",
    ] {
        let file = format!("nameserver 192.0.2.53\n{directive}\n");
        assert!(
            resolver_nameservers(file.as_bytes()).is_none(),
            "valid required nameserver cannot mask malformed or unsupported directive"
        );
    }
    let long_label = format!("domain {}.example", "a".repeat(64));
    let file = format!("nameserver 192.0.2.53\n{long_label}\n");
    assert!(
        resolver_nameservers(file.as_bytes()).is_none(),
        "bounded domain labels"
    );
}

#[test]
fn combined_owner_reserves_cleanup_and_final_snapshots_without_new_allowances() {
    let removal_and_absence_calls = OWNER_SLOTS * (5 + 2 * 2);
    assert_eq!(removal_and_absence_calls, 90);
    assert_eq!(OWNER_CLEANUP_BYTES, 921_600);
    for (backend, calls, bytes) in [
        (SourceOuterBackend::Podman, 208, 1_028_068),
        (SourceOuterBackend::Docker, 207, 962_532),
    ] {
        assert!(combined_cleanup_room(backend, calls, bytes));
        assert!(!combined_cleanup_room(backend, calls + 1, bytes));
        assert!(!combined_cleanup_room(backend, calls, bytes + 1));
        assert!(!combined_cleanup_room(backend, usize::MAX, 0));
        assert!(!combined_cleanup_room(backend, 0, usize::MAX));
        assert!(!combined_cleanup_room(
            backend,
            MAX_CALLS - CLEANUP_CALLS,
            0
        ));
        assert!(!combined_cleanup_room(
            backend,
            0,
            MAX_BYTES - CLEANUP_BYTES
        ));
        // Actual complete success-call accounting includes both context image
        // inspections, both outer snapshots and all 86 fixture calls.
        for package_read in [0, 1] {
            let ordinary = 96 + package_read + 2 * backend.snapshot_extra_calls();
            assert!(ordinary + removal_and_absence_calls < MAX_CALLS - CLEANUP_CALLS);
        }
    }
    for unknown in ["", "Docker", "unknown"] {
        assert!(SourceOuterBackend::parse(unknown).is_none());
    }
    assert!(!capture_room(MAX_CALLS - CLEANUP_CALLS, 0, false));
    assert!(capture_room(MAX_CALLS - CLEANUP_CALLS, 0, true));
    assert!(!capture_room(MAX_CALLS, 0, true));
    assert!(!capture_room(0, MAX_BYTES, true));
}
