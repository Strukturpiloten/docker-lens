//! Finite rich-bridge and static endpoint controls inside the existing call 6.
use super::*;
use crate::acquisition::{Budget, ReadRequest};
use crate::decoder::{DecodedInventory, NetworkAttachment, NetworkObservation};
use crate::evidence::{HttpStatus, ProtectedValue};
use crate::observation::{Availability, Observed, Origin};
use crate::target::{
    NetworkAddress, NetworkIpam, NetworkIpamDriver, NetworkIpamPool, NetworkSubnet,
};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU16;

pub(super) const FILENAME: &str = "network-rich-bridge-v2.json";
const CONTRACT: &str = "network-rich-bridge-v2";
const NETWORK_READS: usize = 4;
const MAX_INSPECT_BYTES: usize = 16 * 1024;
const NETWORK_READ_WINDOW: Duration = Duration::from_secs(6);
const SLOTS: [&str; 4] = [
    "primary_network",
    "secondary_network",
    "server",
    "primary_peer",
];

#[derive(Clone, Copy)]
struct Bridge {
    v4: &'static str,
    gateway4: &'static str,
    range4: Option<&'static str>,
    v6: &'static str,
    gateway6: &'static str,
    explicit_driver: bool,
}

const BRIDGES: [Bridge; 2] = [
    Bridge {
        v4: "10.243.241.0",
        gateway4: "10.243.241.1",
        range4: None,
        v6: "fd00:dead:beef:61::",
        gateway6: "fd00:dead:beef:61::1",
        explicit_driver: true,
    },
    Bridge {
        v4: "10.243.242.0",
        gateway4: "10.243.242.1",
        range4: Some("10.243.242.128"),
        v6: "fd00:dead:beef:62::",
        gateway6: "fd00:dead:beef:62::1",
        explicit_driver: false,
    },
];

// Each family is authored once in container create and once in a subsequent
// ordinary network connect. The other family is deliberately omitted.
const ADDRESSES: [[&str; 2]; 2] = [
    ["10.243.241.20", "fd00:dead:beef:62::20"],
    ["fd00:dead:beef:61::21", "10.243.242.230"],
];

const MEMBER_BODIES: [&str; 2] = ["rich-bridge-server", "rich-bridge-peer"];

pub(super) fn member_command(slot: &str) -> [&'static str; 5] {
    let body = match slot {
        "server" => MEMBER_BODIES[0],
        "primary_peer" => MEMBER_BODIES[1],
        _ => panic!("closed rich bridge member slot"),
    };
    [
        "sh",
        "-c",
        r#"printf '%s' "$1" >/tmp/index.html; httpd -f -p 8080 -h /tmp"#,
        "dl-rich-member",
        body,
    ]
}

pub(super) fn name(token: &str, role: &str, slot: &str) -> String {
    assert!(matches!(role, "oracle" | "rendered") && SLOTS.contains(&slot));
    format!("dl-nr-{token}-{role}-{}", slot.replace('_', "-"))
}

impl Bridge {
    fn cidrs(self) -> [String; 2] {
        [format!("{}/24", self.v4), format!("{}/64", self.v6)]
    }

    fn ipam(self) -> NetworkIpam {
        let pools = [(self.v4, self.gateway4, 24), (self.v6, self.gateway6, 64)]
            .into_iter()
            .map(|(subnet, gateway, bits)| NetworkIpamPool {
                subnet: NetworkSubnet::new(NetworkAddress::new(subnet).unwrap(), bits).unwrap(),
                gateway: Some(NetworkAddress::new(gateway).unwrap()),
                ip_range: self.range4.filter(|_| bits == 24).map(|range| {
                    NetworkSubnet::new(NetworkAddress::new(range).unwrap(), 25).unwrap()
                }),
                auxiliary_addresses: Vec::new(),
            })
            .collect();
        NetworkIpam {
            driver: self.explicit_driver.then_some(NetworkIpamDriver::Default),
            pools,
        }
    }

    fn range(self) -> Option<String> {
        self.range4.map(|address| format!("{address}/25"))
    }

    fn matches_ipam(self, value: &NetworkObservation) -> bool {
        let [v4, v6] = self.cidrs();
        let range = self.range();
        let Some(pools) = value.ipam_configs.value() else {
            return false;
        };
        value.ipam_configs.availability == Availability::Present
            && value.ipam_configs.origin == Origin::Effective
            && text_is(&value.driver, Origin::Effective, "bridge")
            && text_is(&value.ipam_driver, Origin::Effective, "default")
            && effective_true(&value.internal)
            && effective_true(&value.enable_ipv6)
            && pools.len() == 2
            && [
                (v4, self.gateway4, range.as_deref()),
                (v6, self.gateway6, None),
            ]
            .into_iter()
            .all(|(cidr, gateway, expected_range)| {
                pools.iter().any(|pool| {
                    text_is(&pool.subnet, Origin::Effective, &cidr)
                        && text_is(&pool.gateway, Origin::Effective, gateway)
                        && expected_range.map_or_else(
                            || omitted(&pool.ip_range),
                            |range| text_is(&pool.ip_range, Origin::Effective, range),
                        )
                })
            })
    }

    fn contains_dynamic(self, address: IpAddr) -> bool {
        if let (IpAddr::V4(address), Some(range)) = (address, self.range4) {
            let start: Ipv4Addr = range.parse().unwrap();
            return u32::from(address) >> 7 == u32::from(start) >> 7
                && self.contains(IpAddr::V4(address));
        }
        self.contains(address)
    }

    fn contains(self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => {
                let base: Ipv4Addr = self.v4.parse().unwrap();
                address.octets()[..3] == base.octets()[..3]
                    && (2..255).contains(&address.octets()[3])
            }
            IpAddr::V6(address) => {
                let base: Ipv6Addr = self.v6.parse().unwrap();
                address.segments()[..4] == base.segments()[..4]
                    && address != base
                    && address != self.gateway6.parse::<Ipv6Addr>().unwrap()
            }
        }
    }
}

fn intent(token: &str, image: &str, names: &[String; 4]) -> TargetIntent {
    let mut resources = Vec::new();
    for (index, bridge) in BRIDGES.into_iter().enumerate() {
        let mut create = NetworkCreate::bridge();
        create.internal = true;
        create.enable_ipv6 = true;
        create.ipam = Some(bridge.ipam());
        create.labels =
            vec![NetworkLabel::new(OWNER.as_bytes().to_vec(), token.as_bytes().to_vec()).unwrap()];
        resources.push(TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(index as u64),
            identity: identity(&names[index]),
            role: NetworkRole::Declared,
            source: NetworkSource::Create(create),
        }));
    }
    for (index, pair) in ADDRESSES.into_iter().enumerate() {
        let mut networks = Vec::new();
        for (network, address) in pair.into_iter().enumerate() {
            let addr: IpAddr = address.parse().unwrap();
            let mut item = attachment(network, &[]);
            let value = NetworkAddress::new(address).unwrap();
            match addr {
                IpAddr::V4(_) => item.ipv4_address = Some(value),
                IpAddr::V6(_) => item.ipv6_address = Some(value),
            }
            networks.push(item);
        }
        resources.push(TargetResource::Container(Box::new(ContainerIntent {
            reference: ResourceRef::new((index + 2) as u64),
            identity: identity(&names[index + 2]),
            image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
            environment: vec![],
            ports: vec![],
            mounts: vec![],
            networks,
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Exec(
                member_command(SLOTS[index + 2])
                    .into_iter()
                    .map(|arg| Argument::new(arg.as_bytes().to_vec()).unwrap())
                    .collect(),
            ),
            healthcheck: None,
            restart: None,
            settings: ContainerSettings {
                labels: vec![
                    ContainerLabel::new(OWNER.as_bytes().to_vec(), token.as_bytes().to_vec())
                        .unwrap(),
                ],
                ..Default::default()
            },
        })));
    }
    TargetIntent::new(resources).unwrap()
}

fn literal(api: &str, token: &str, image: &str, names: &[String; 4]) -> Vec<Value> {
    let request = |path: String, body: Value| json!({"method":"POST","path":format!("/v{api}/{path}"),"body":body});
    let bridge = |i: usize, ipam: Value| {
        request(
            "networks/create".into(),
            json!({"Name":names[i],"Driver":"bridge","Internal":true,"EnableIPv6":true,"IPAM":ipam,"Labels":{OWNER:token}}),
        )
    };
    let create = |i: usize, canary: &str, ipam: Value| {
        request(
            format!("containers/create?name={}", names[i]),
            json!({"Image":image,
               "Cmd":["sh","-c",r#"printf '%s' "$1" >/tmp/index.html; httpd -f -p 8080 -h /tmp"#,"dl-rich-member",canary],
               "Labels":{OWNER:token},
               "HostConfig":{"NetworkMode":names[0]},"NetworkingConfig":{"EndpointsConfig":{(&names[0]):{"IPAMConfig":ipam}}}}),
        )
    };
    let connect = |i: usize, ipam: Value| {
        request(
            format!("networks/{}/connect", names[1]),
            json!({"Container":names[i],"EndpointConfig":{"IPAMConfig":ipam}}),
        )
    };
    vec![
        bridge(
            0,
            json!({"Driver":"default","Config":[
                {"Subnet":"10.243.241.0/24","Gateway":"10.243.241.1"},
                {"Subnet":"fd00:dead:beef:61::/64","Gateway":"fd00:dead:beef:61::1"}
            ]}),
        ),
        bridge(
            1,
            json!({"Config":[
                {"Subnet":"10.243.242.0/24","Gateway":"10.243.242.1","IPRange":"10.243.242.128/25"},
                {"Subnet":"fd00:dead:beef:62::/64","Gateway":"fd00:dead:beef:62::1"}
            ]}),
        ),
        create(
            2,
            "rich-bridge-server",
            json!({"IPv4Address":"10.243.241.20"}),
        ),
        connect(2, json!({"IPv6Address":"fd00:dead:beef:62::20"})),
        create(
            3,
            "rich-bridge-peer",
            json!({"IPv6Address":"fd00:dead:beef:61::21"}),
        ),
        connect(3, json!({"IPv4Address":"10.243.242.230"})),
    ]
}

fn render(facts: &DaemonFacts, token: &str, image: &str, names: &[String; 4]) -> Vec<Value> {
    render_intent(
        facts,
        &intent(token, image, names),
        &[
            Capability::StandaloneContainer,
            Capability::BridgeNetwork,
            Capability::NetworkInternal,
            Capability::NetworkIpv6,
            Capability::NetworkIpam,
            Capability::NetworkIpamDriver,
            Capability::NetworkLabels,
            Capability::NetworkMultipleAttachment,
            Capability::NetworkStaticAddress,
            Capability::ContainerLabels,
            Capability::Command,
        ],
    )
}

fn cli_addresses(address: &str) -> (&'static str, String) {
    let flag = if address.parse::<IpAddr>().unwrap().is_ipv6() {
        "--ip6"
    } else {
        "--ip"
    };
    (flag, address.into())
}

fn create(
    run: &mut Run,
    role: &str,
    slot: &str,
    mut argv: Vec<String>,
    wire: Option<&Value>,
) -> usize {
    let index = run.add(role, slot);
    assert_eq!(run.inspect(index, false).0, 404);
    run.resources[index].live = true;
    let id = if let Some(wire) = wire {
        let (status, data) = run.api(
            false,
            "POST",
            wire["path"].as_str().unwrap(),
            Some(&wire["body"]),
        );
        assert_eq!(status, 201);
        serde_json::from_slice::<Value>(&data).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned()
    } else {
        argv.push(format!("{OWNER}={}", run.token));
        if run.resources[index].network {
            argv.push(run.resources[index].name.clone());
        } else {
            argv.extend([
                "--name".into(),
                run.resources[index].name.clone(),
                run.image.clone(),
            ]);
            argv.extend(member_command(slot).map(str::to_owned));
        }
        String::from_utf8(run.cli(&argv, true))
            .unwrap()
            .trim_end_matches('\n')
            .to_owned()
    };
    run.bind(index, &id);
    index
}

fn endpoint_matches(endpoint: &Value, id: &str, authored: &str, bridge: Bridge) -> bool {
    let requested = &endpoint["IPAMConfig"];
    let v6 = authored.parse::<IpAddr>().unwrap().is_ipv6();
    let (configured, omitted, assigned) = if v6 {
        ("IPv6Address", "IPv4Address", "GlobalIPv6Address")
    } else {
        ("IPv4Address", "IPv6Address", "IPAddress")
    };
    endpoint["NetworkID"] == id
        && requested[configured] == authored
        && requested
            .get(omitted)
            .is_none_or(|value| value.is_null() || value == "")
        && endpoint[assigned] == authored
        && ["IPAddress", "GlobalIPv6Address"].into_iter().all(|key| {
            endpoint[key]
                .as_str()
                .and_then(|value| value.parse::<IpAddr>().ok())
                .is_some_and(|address| {
                    address.is_ipv6() == (key == "GlobalIPv6Address")
                        && if key == assigned {
                            bridge.contains(address)
                        } else {
                            bridge.contains_dynamic(address)
                        }
                })
        })
}

#[derive(PartialEq, Eq)]
struct EndpointSnapshot {
    id: String,
    addresses: [IpAddr; 2],
}

fn endpoints(
    run: &Run,
    observed: &Value,
    networks: &[usize],
    addresses: &[&str],
) -> Vec<EndpointSnapshot> {
    let links = observed["NetworkSettings"]["Networks"].as_object().unwrap();
    assert!(
        observed["State"]["Running"] == true
            && observed["RestartCount"] == 0
            && links.len() == networks.len(),
        "rich bridge holds exact active endpoint roster"
    );
    networks
        .iter()
        .enumerate()
        .map(|(i, index)| {
            let resource = &run.resources[*index];
            let link = &links[&resource.name];
            assert!(
                endpoint_matches(
                    link,
                    resource.id.as_deref().unwrap(),
                    addresses[i],
                    BRIDGES[i]
                ),
                "rich bridge configured and effective addresses differ from requested family"
            );
            let id = link["EndpointID"].as_str().unwrap_or_default();
            assert!(
                canonical(id, 64) && link["IPPrefixLen"] == 24 && link["GlobalIPv6PrefixLen"] == 64,
                "rich bridge exact container endpoint identity and prefixes"
            );
            EndpointSnapshot {
                id: id.into(),
                addresses: ["IPAddress", "GlobalIPv6Address"]
                    .map(|key| link[key].as_str().unwrap().parse().unwrap()),
            }
        })
        .collect()
}

fn effective_true(value: &Observed<bool>) -> bool {
    value.availability == Availability::Present
        && value.origin == Origin::Effective
        && value.value() == Some(&true)
}

fn text_is(value: &Observed<ProtectedValue>, origin: Origin, expected: &str) -> bool {
    value.availability == Availability::Present
        && value.origin == origin
        && value
            .value()
            .is_some_and(|text| text.as_bytes() == expected.as_bytes())
}

fn omitted(value: &Observed<ProtectedValue>) -> bool {
    value.origin == Origin::Effective
        && match (value.availability, value.value()) {
            (Availability::Missing | Availability::Null, None) => true,
            (Availability::Empty, Some(text)) => text.as_bytes().is_empty(),
            _ => false,
        }
}

fn typed_endpoint_matches(
    link: &NetworkAttachment,
    network: &Resource,
    authored: &str,
    raw: &EndpointSnapshot,
) -> bool {
    let (requested, unconfigured) = if authored.contains(':') {
        (&link.requested_ipv6_address, &link.requested_ipv4_address)
    } else {
        (&link.requested_ipv4_address, &link.requested_ipv6_address)
    };
    text_is(
        &link.network_id,
        Origin::RuntimeAssigned,
        network.id.as_deref().unwrap(),
    ) && text_is(requested, Origin::Effective, authored)
        && omitted(unconfigured)
        && text_is(
            &link.ip_address,
            Origin::RuntimeAssigned,
            &raw.addresses[0].to_string(),
        )
        && text_is(
            &link.ipv6_address,
            Origin::RuntimeAssigned,
            &raw.addresses[1].to_string(),
        )
}

fn decode_inspect(request: ReadRequest, api: ApiVersion, inspected: &Value) -> DecodedInventory {
    let mut budget = Budget::new(Limits {
        max_requests: 1,
        max_selected_resources: 1,
        max_expansions: 1,
        max_response_bytes: 2 * MAX_INSPECT_BYTES,
        max_total_bytes: 2 * MAX_INSPECT_BYTES,
        max_elapsed: Duration::from_secs(1),
    })
    .expect("bounded rich bridge inspect replay");
    budget
        .record_request(request, Some(ResourceRef::new(1)), Some(api))
        .expect("rich bridge bound inspect request");
    let body = serde_json::to_vec(inspected).expect("rich bridge inspect serialization");
    budget
        .read_response(HttpStatus::new(200).unwrap(), body.as_slice())
        .expect("rich bridge bounded inspect bytes");
    let capture = budget
        .into_capture()
        .expect("rich bridge complete container replay");
    decode_capture(&capture).unwrap_or_else(|_| panic!("rich bridge typed inspect"))
}

fn check_typed_container(
    run: &Run,
    member: usize,
    inspected: &Value,
    networks: [usize; 2],
    authored: [&str; 2],
    endpoints: &[EndpointSnapshot],
) {
    // Replay the already authenticated final native inspect. The genuine typed
    // network acquisition below uses only the two exact owned network IDs.
    let api = api_version(&run.api);
    let id = run.resources[member].id.as_ref().unwrap();
    let inventory = decode_inspect(
        ReadRequest::InspectContainer(NativeId::new(id.clone()).unwrap()),
        api,
        inspected,
    );
    let [container] = inventory.containers.as_slice() else {
        panic!("one rich bridge typed container");
    };
    assert!(text_is(&container.id, Origin::RuntimeAssigned, id));
    let links = container
        .networks
        .value()
        .expect("rich bridge typed endpoint roster");
    assert_eq!(links.len(), networks.len());
    for (i, network) in networks.into_iter().enumerate() {
        let network = &run.resources[network];
        let link = links
            .iter()
            .find(|item| item.name.as_bytes() == network.name.as_bytes());
        assert!(
            link.is_some_and(|link| typed_endpoint_matches(
                link,
                network,
                authored[i],
                &endpoints[i]
            )),
            "rich bridge typed requested and runtime endpoints"
        );
    }
}

fn api_version(version: &str) -> ApiVersion {
    let minor = version.strip_prefix("1.").unwrap().parse().unwrap();
    ApiVersion::new(NonZeroU16::new(1).unwrap(), minor)
}

fn network_member_matches(value: &Value, name: &str, endpoint: &EndpointSnapshot) -> bool {
    value["Name"] == name
        && value["EndpointID"] == endpoint.id
        && value["IPv4Address"] == format!("{}/24", endpoint.addresses[0])
        && value["IPv6Address"] == format!("{}/64", endpoint.addresses[1])
}

fn check_networks(
    run: &mut Run,
    networks: [usize; 2],
    members: [usize; 2],
    endpoints: [&[EndpointSnapshot]; 2],
) {
    let live = run
        .resources
        .iter()
        .filter(|resource| resource.live)
        .count();
    let reserve = cleanup_reserve(run.resources.len(), live);
    assert!(
        run.remaining() > reserve + NETWORK_READ_WINDOW + Duration::from_secs(1),
        "rich bridge owned network acquisition reserve"
    );
    let bytes = NETWORK_READS * MAX_INSPECT_BYTES;
    run.work_calls += NETWORK_READS;
    run.work_bytes += bytes;
    assert!(run.work_calls <= 200 && run.work_bytes <= 4 * 1024 * 1024);
    let ids = networks.map(|index| run.resources[index].id.as_ref().unwrap().clone());
    let capture = acquire(
        &Endpoint::unix_socket(PathBuf::from(&run.socket)),
        Selector::NetworkIds(
            ids.iter()
                .map(|id| NativeId::new(id.clone()).unwrap())
                .collect(),
        ),
        Limits {
            max_requests: NETWORK_READS,
            max_selected_resources: 2,
            max_expansions: 2,
            max_response_bytes: MAX_INSPECT_BYTES,
            max_total_bytes: bytes,
            max_elapsed: NETWORK_READ_WINDOW,
        },
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|_| panic!("rich bridge owned network acquisition"));
    let inventory = decode_capture(&capture).unwrap_or_else(|_| panic!("rich bridge typed IPAM"));
    let api = api_version(run.context["acquisition_api"].as_str().unwrap());
    assert_eq!(capture.route(), CaptureRoute::ExplicitUnixSocket);
    assert_eq!(capture.exchanges().len(), NETWORK_READS);
    assert_eq!(inventory.networks.len(), networks.len());
    assert_eq!(inventory.observation_id, capture.observation_id());
    assert_eq!(inventory.version.requested_api_versions, vec![api]);
    assert!(
        inventory
            .version
            .daemon
            .release
            .as_ref()
            .is_some_and(|release| release.as_str() == run.release)
    );
    for (i, index) in networks.into_iter().enumerate() {
        let resource = &run.resources[index];
        let id = &ids[i];
        let observed = inventory
            .networks
            .iter()
            .find(|item| text_is(&item.id, Origin::RuntimeAssigned, id))
            .expect("rich bridge exact typed network");
        assert!(
            text_is(&observed.name, Origin::Effective, &resource.name)
                && BRIDGES[i].matches_ipam(observed),
            "rich bridge typed effective driver and exact authored IPAM"
        );
        let exchange = capture.exchanges().iter().find(|exchange| {
            exchange.api_version() == Some(api) && matches!(
                exchange.request(), ReadRequest::InspectNetwork(lookup) if lookup.as_str() == id
            )
        }).expect("rich bridge exact held network request");
        let body: Value = serde_json::from_slice(exchange.body().as_bytes())
            .unwrap_or_else(|_| panic!("rich bridge private held network JSON"));
        assert!(
            run.authenticate(index, &body),
            "rich bridge held network owner"
        );
        let peers = body["Containers"]
            .as_object()
            .expect("rich bridge active membership map");
        assert_eq!(peers.len(), members.len());
        assert!(
            members.iter().zip(endpoints).all(|(member, links)| {
                let member = &run.resources[*member];
                peers
                    .get(member.id.as_ref().unwrap())
                    .is_some_and(|peer| network_member_matches(peer, &member.name, &links[i]))
            }),
            "rich bridge matching active endpoint IDs and address prefixes"
        );
    }
}

fn check_secondary_traffic(member_ids: [String; 2], mut fetch: impl FnMut(&[String]) -> Vec<u8>) {
    // Pair each client with the other member's authored address and canary.
    let peers = ADDRESSES.into_iter().zip(MEMBER_BODIES).rev();
    for (member_id, (peer, expected_body)) in member_ids.into_iter().zip(peers) {
        let address: IpAddr = peer[1].parse().unwrap();
        let body = fetch(&[
            "exec".into(),
            member_id,
            "wget".into(),
            "-Y".into(),
            "off".into(),
            "-T".into(),
            "2".into(),
            "-qO-".into(),
            format!("http://{}/", std::net::SocketAddr::new(address, 8080)),
        ]);
        assert_eq!(body, expected_body.as_bytes());
    }
}

fn role(run: &mut Run, role: &str) -> Value {
    let names = SLOTS.map(|slot| name(&run.token, role, slot));
    let rendered = if role == "rendered" {
        let requests = render(run.facts.as_ref().unwrap(), &run.token, &run.image, &names);
        assert_eq!(requests, literal(&run.api, &run.token, &run.image, &names));
        Some(requests)
    } else {
        None
    };
    let request = |i: usize| rendered.as_ref().map(|value| &value[i]);
    let mut networks = [0; 2];
    for (i, bridge) in BRIDGES.into_iter().enumerate() {
        let [v4, v6] = bridge.cidrs();
        let mut cli = vec![
            "network".into(),
            "create".into(),
            "--driver".into(),
            "bridge".into(),
            "--internal".into(),
            "--ipv6".into(),
        ];
        if bridge.explicit_driver {
            cli.extend(["--ipam-driver".into(), "default".into()]);
        }
        cli.extend([
            "--subnet".into(),
            v4,
            "--gateway".into(),
            bridge.gateway4.into(),
        ]);
        if let Some(range) = bridge.range() {
            cli.extend(["--ip-range".into(), range]);
        }
        cli.extend([
            "--subnet".into(),
            v6,
            "--gateway".into(),
            bridge.gateway6.into(),
            "--label".into(),
        ]);
        networks[i] = create(run, role, SLOTS[i], cli, request(i));
    }

    let mut members = Vec::new();
    for (i, addresses) in ADDRESSES.into_iter().enumerate() {
        let (flag, addr) = cli_addresses(addresses[0]);
        let primary_id = run.resources[networks[0]].id.as_ref().unwrap().clone();
        let cli = vec![
            "container".into(),
            "create".into(),
            "--network".into(),
            primary_id,
            flag.into(),
            addr,
            "--label".into(),
        ];
        // The helper places the owner label and exact --name before the pinned image.
        let server = create(run, role, SLOTS[i + 2], cli, request(2 + 2 * i));
        run.start(server);
        let primary = run.owned(server);
        let primary_links = endpoints(run, &primary, &networks[..1], &addresses[..1]);
        let secondary_id = run.resources[networks[1]].id.as_ref().unwrap().clone();
        let server_id = run.resources[server].id.as_ref().unwrap().clone();
        let (flag, addr) = cli_addresses(addresses[1]);
        if let Some(wire) = request(3 + 2 * i) {
            assert_eq!(
                run.api(
                    false,
                    "POST",
                    wire["path"].as_str().unwrap(),
                    Some(&wire["body"])
                )
                .0,
                200
            );
        } else {
            let _ = run.cli(
                &[
                    "network".into(),
                    "connect".into(),
                    flag.into(),
                    addr,
                    secondary_id,
                    server_id,
                ],
                true,
            );
        }
        let connected = run.owned(server);
        let connected_links = endpoints(run, &connected, &networks, &addresses);
        assert!(
            primary_links[0] == connected_links[0],
            "rich bridge primary endpoint remains exact through connect"
        );
        members.push(server);
    }
    let members: [usize; 2] = members.try_into().expect("rich bridge fixed member roster");
    let [first, second] = std::array::from_fn(|i| {
        let inspected = run.owned(members[i]);
        let links = endpoints(run, &inspected, &networks, &ADDRESSES[i]);
        check_typed_container(run, members[i], &inspected, networks, ADDRESSES[i], &links);
        links
    });
    let unique: std::collections::HashSet<_> =
        first.iter().chain(&second).map(|item| &item.id).collect();
    assert_eq!(unique.len(), 4);
    for (left, right) in first.iter().zip(&second) {
        assert!(
            left.addresses[0] != right.addresses[0] && left.addresses[1] != right.addresses[1],
            "rich bridge effective addresses must differ per endpoint"
        );
    }
    check_networks(run, networks, members, [&first, &second]);
    let member_ids = members.map(|member| run.resources[member].id.as_ref().unwrap().clone());
    check_secondary_traffic(member_ids, |args| run.cli(args, false));
    let bind = run.outer_snapshot(false, true).unwrap();
    assert_eq!(bind, run.context["outer"]);
    assert!(
        run.cleanup(CleanupOrigin::Role),
        "rich bridge verified exact cleanup"
    );
    let resources = networks
        .into_iter()
        .chain(members)
        .map(|index| {
            let item = &run.resources[index];
            json!({"slot":item.slot,"name":item.name,"id":item.id,"owner":run.token})
        })
        .collect::<Vec<_>>();
    json!({"role":role,"request_check":if role == "oracle" {"independent_cli"} else {"literal_rendered"},
           "resources":resources,"bridges":["explicit_default","omitted_default"],
           "static_cases":[["ipv4_create","ipv6_connect"],["ipv6_create","ipv4_connect"]],
           "omitted_family":"runtime_assigned_in_owned_pool",
           "checks":{"typed_ipam":"exact_v4_v6_subnets_gateways_and_v4_range",
                     "range_allocation":"secondary_omitted_v4_in_authored_range",
                     "endpoint_readback":"typed_and_matching_id_addresses_prefixes_on_both_bridges",
                     "secondary_http":"literal_authored_ipv4_and_ipv6"},
           "cleanup":"absent"})
}

pub(crate) fn verify() {
    // All operations share call 6's original GNU timeout and cutoff epoch.
    let mut run = Run::new_for(true);
    run.observe_context();
    let oracle = role(&mut run, "oracle");
    let rendered = role(&mut run, "rendered");
    assert!(!run.cleanup_uncertain && !run.mutation_uncertain);
    assert!(run.resources.iter().all(|item| !item.live && item.deleted));
    assert!(
        run.remaining() > Duration::from_secs(2),
        "rich bridge publication deadline"
    );
    let proof = json!({"schema_version":2,"contract":CONTRACT,"context":run.context,"roles":[oracle,rendered],
                       "cleanup":{"outcome":"absent","rounds":2,"outstanding":0,"uncertain":false}});
    publish(&run.path, &run.directory, FILENAME, &proof);
    run.finished = true;
}

#[test]
fn rich_wire_covers_both_apis_and_omits_exactly_one_family_per_operation() {
    let token = "Ab12Cd34";
    let image =
        "private/image:1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let names = SLOTS.map(|slot| name(token, "rendered", slot));
    for (api, release) in [(41, "20.10.5"), (56, "29.8.1")] {
        for mode in [DaemonMode::Rootful, DaemonMode::Rootless] {
            let facts = DaemonFacts {
                observation_id: crate::version::ObservationId::fresh().unwrap(),
                release: crate::version::EngineRelease::new(release.into()),
                api_version: Some(ApiVersion::new(std::num::NonZeroU16::new(1).unwrap(), api)),
                minimum_api_version: None,
                mode,
                capabilities: vec![],
            };
            let actual = render(&facts, token, image, &names);
            assert_eq!(actual, literal(&format!("1.{api}"), token, image, &names));
            assert!(actual[1]["body"]["IPAM"].get("Driver").is_none());
        }
    }
}

#[test]
fn rich_secondary_fetches_require_the_other_members_body() {
    let expected = [
        [
            "exec",
            "server-id",
            "wget",
            "-Y",
            "off",
            "-T",
            "2",
            "-qO-",
            "http://10.243.242.230:8080/",
        ],
        [
            "exec",
            "peer-id",
            "wget",
            "-Y",
            "off",
            "-T",
            "2",
            "-qO-",
            "http://[fd00:dead:beef:62::20]:8080/",
        ],
    ];
    let client_bodies = [
        b"rich-bridge-server".as_slice(),
        b"rich-bridge-peer".as_slice(),
    ];
    for wrong in [None, Some(0), Some(1)] {
        let mut observed = Vec::new();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check_secondary_traffic(["server-id".to_owned(), "peer-id".to_owned()], |args| {
                let index = observed.len();
                observed.push(args.to_vec());
                let responder = if wrong == Some(index) {
                    index
                } else {
                    1 - index
                };
                client_bodies[responder].to_vec()
            });
        }));
        assert_eq!(outcome.is_err(), wrong.is_some());
        assert_eq!(observed.len(), wrong.map_or(2, |index| index + 1));
        for (request, expected) in observed.iter().zip(expected) {
            assert_eq!(request, &expected);
        }
    }
}

#[test]
fn rich_endpoint_requires_static_retention_and_separate_dynamic_peer() {
    let id = "exact-owned-network";
    let mut observation = json!({
        "NetworkID":id,"IPAMConfig":{"IPv4Address":"10.243.241.20"},
        "IPAddress":"10.243.241.20","GlobalIPv6Address":"fd00:dead:beef:61::22"
    });
    let static4 = "10.243.241.20";
    assert!(endpoint_matches(&observation, id, static4, BRIDGES[0]));
    observation["GlobalIPv6Address"] = json!("fd00:dead:beef:62::22");
    assert!(!endpoint_matches(&observation, id, static4, BRIDGES[0]));
    observation["GlobalIPv6Address"] = json!("fd00:dead:beef:61::22");
    observation["IPAMConfig"]["IPv6Address"] = json!("fd00:dead:beef:61::22");
    assert!(!endpoint_matches(&observation, id, static4, BRIDGES[0]));
    let copy = json!({
        "NetworkID":id,"IPAMConfig":{"IPv6Address":"fd00:dead:beef:62::20"},
        "IPAddress":"10.243.242.135","GlobalIPv6Address":"fd00:dead:beef:62::20"
    });
    assert!(endpoint_matches(
        &copy,
        id,
        "fd00:dead:beef:62::20",
        BRIDGES[1]
    ));
    assert!(!endpoint_matches(
        &copy,
        "different-network",
        "fd00:dead:beef:62::20",
        BRIDGES[1]
    ));
}

#[test]
fn rich_sequential_roles_keep_the_existing_cleanup_reservation() {
    let history = 2 * SLOTS.len();
    let live = SLOTS.len();
    // Includes both repeated name/ID rounds for all resources, the hosted
    // accounting charge and the real outer ownership check.
    let first_cleanup_calls = 2 + 6 * live;
    let second_cleanup_calls = 2 + 2 * live + 4 * history;
    assert_eq!(first_cleanup_calls + second_cleanup_calls, 68);
    assert!(cleanup_reserve(history, live) > Duration::from_secs(second_cleanup_calls as u64));
    assert!(live <= 5 && first_cleanup_calls + second_cleanup_calls < 160);
}

#[test]
fn rich_typed_ipam_requires_exact_range_and_separate_dynamic_allocation() {
    let id = "b".repeat(64);
    let decode = |value: &Value| {
        decode_inspect(
            ReadRequest::InspectNetwork(NativeId::new(id.clone()).unwrap()),
            api_version("1.41"),
            value,
        )
    };
    let correct = json!({
        "Id": &id, "Name": "secondary", "Driver": "bridge", "EnableIPv6": true, "Internal": true,
        "IPAM": {"Driver": "default", "Config": [
            {"Subnet": "fd00:dead:beef:62::/64", "Gateway": "fd00:dead:beef:62::1"},
            {"Subnet": "10.243.242.0/24", "Gateway": "10.243.242.1", "IPRange": "10.243.242.128/25"}
        ]}
    });
    let config = BRIDGES[1];
    let actual = decode(&correct);
    assert!(config.matches_ipam(&actual.networks[0]));
    for (pool, key, wrong) in [
        (1, "IPRange", json!("10.243.242.0/25")),
        (1, "IPRange", Value::Null),
        (0, "IPRange", json!("fd00:dead:beef:62::/80")),
        (1, "Subnet", json!("10.243.242.0/25")),
        (0, "Gateway", json!("fd00:dead:beef:62::2")),
    ] {
        let mut incorrect = correct.clone();
        incorrect["IPAM"]["Config"][pool][key] = wrong;
        assert!(!config.matches_ipam(&decode(&incorrect).networks[0]));
    }
    for (value, within) in [
        ("10.243.242.127", false),
        ("10.243.242.128", true),
        ("10.243.242.254", true),
        ("10.243.242.255", false),
        ("10.243.241.130", false),
        ("fd00:dead:beef:62::3", true),
    ] {
        assert_eq!(config.contains_dynamic(value.parse().unwrap()), within);
    }
}

#[test]
fn rich_active_network_members_require_matching_endpoint_and_both_prefixes() {
    let endpoint = EndpointSnapshot {
        id: "c".repeat(64),
        addresses: [
            "10.243.242.230".parse().unwrap(),
            "fd00:dead:beef:62::20".parse().unwrap(),
        ],
    };
    let correct = json!({
        "Name":"member","EndpointID":&endpoint.id,
        "IPv4Address":"10.243.242.230/24","IPv6Address":"fd00:dead:beef:62::20/64"
    });
    assert!(network_member_matches(&correct, "member", &endpoint));
    for (key, wrong) in [
        ("Name", json!("unrelated")),
        ("EndpointID", json!("d".repeat(64))),
        ("IPv4Address", json!("10.243.242.230/25")),
        ("IPv6Address", json!("fd00:dead:beef:62::21/64")),
        ("IPv6Address", Value::Null),
    ] {
        let mut incorrect = correct.clone();
        incorrect[key] = wrong;
        assert!(!network_member_matches(&incorrect, "member", &endpoint));
    }
}
