//! Finite rich-bridge and static endpoint controls inside the existing call 6.
use super::*;
use crate::acquisition::{Budget, ReadRequest};
use crate::decoder::{DecodedInventory, NetworkAttachment, NetworkObservation};
use crate::evidence::{HttpStatus, ProtectedValue};
use crate::observation::{Availability, Observed, Origin};
use crate::target::{
    NetworkAddress, NetworkAlias, NetworkAuxAddress, NetworkIpam, NetworkIpamDriver,
    NetworkIpamPool, NetworkSubnet,
};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU16;

pub(super) const FILENAME: &str = "network-rich-bridge-v5.json";
const CONTRACT: &str = "network-rich-bridge-v5";
const NETWORK_READS: usize = 4;
const MAX_INSPECT_BYTES: usize = 16 * 1024;
const NETWORK_READ_WINDOW: Duration = Duration::from_secs(6);
pub(super) const SLOTS: [&str; 5] = [
    "primary_network",
    "secondary_network",
    "ordinary_network",
    "server",
    "primary_peer",
];
const ORDINARY: usize = 2;
const ORDINARY_API_CALLS: usize = 5;
const ORDINARY_CLI_CALLS: usize = 5;
const RECONNECT_API_CALLS: usize = 4;
const RECONNECT_CLI_BOUND: usize = 3; // One connect and two HTTP reads.
const API_STREAM_BYTES: usize = MAX_INSPECT_BYTES + 8;
const CLI_STREAM_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct Bridge {
    v4: &'static str,
    gateway4: &'static str,
    range4: Option<(&'static str, u8)>,
    v6: &'static str,
    gateway6: &'static str,
    range6: Option<(&'static str, u8)>,
    auxiliary: [Option<Auxiliary>; 2],
    internal: bool,
    explicit_driver: bool,
}

#[derive(Clone, Copy)]
struct Auxiliary {
    name: &'static str,
    address: &'static str,
    sole_free: &'static str,
}

const BRIDGES: [Bridge; 3] = [
    Bridge {
        v4: "10.243.241.0",
        gateway4: "10.243.241.1",
        range4: Some(("10.243.241.128", 31)),
        v6: "fd00:dead:beef:61::",
        gateway6: "fd00:dead:beef:61::1",
        range6: Some(("fd00:dead:beef:61::100", 127)),
        auxiliary: [
            Some(Auxiliary {
                name: "reserved-v4",
                address: "10.243.241.128",
                sole_free: "10.243.241.129",
            }),
            Some(Auxiliary {
                name: "reserved-v6",
                address: "fd00:dead:beef:61::100",
                sole_free: "fd00:dead:beef:61::101",
            }),
        ],
        internal: true,
        explicit_driver: true,
    },
    Bridge {
        v4: "10.243.242.0",
        gateway4: "10.243.242.1",
        range4: Some(("10.243.242.128", 25)),
        v6: "fd00:dead:beef:62::",
        gateway6: "fd00:dead:beef:62::1",
        range6: None,
        auxiliary: [None; 2],
        internal: true,
        explicit_driver: false,
    },
    Bridge {
        v4: "10.243.243.0",
        gateway4: "10.243.243.1",
        range4: None,
        v6: "fd00:dead:beef:63::",
        gateway6: "fd00:dead:beef:63::1",
        range6: Some(("fd00:dead:beef:63:1000::", 80)),
        auxiliary: [None; 2],
        internal: false,
        explicit_driver: false,
    },
];

// Retain the split-family internal create/connect cases. On the ordinary
// bridge both members request IPv4 only, so their IPv6 addresses are allocated.
const ADDRESSES: [[&str; 3]; 2] = [
    ["10.243.241.20", "fd00:dead:beef:62::20", "10.243.243.20"],
    ["fd00:dead:beef:61::21", "10.243.242.230", "10.243.243.21"],
];

const MEMBER_BODIES: [&str; 2] = ["rich-bridge-server", "rich-bridge-peer"];
const SECONDARY_DUAL: [&str; 2] = ["10.243.242.231", "fd00:dead:beef:62::22"];

pub(super) fn secondary_connect_matches(slot: &str, endpoint: &Value) -> bool {
    match slot {
        "server" => {
            *endpoint == json!({"IPAMConfig":{"IPv6Address":ADDRESSES[0][1]}})
                || *endpoint
                    == json!({"IPAMConfig":{
                    "IPv4Address":SECONDARY_DUAL[0],"IPv6Address":SECONDARY_DUAL[1]}})
        }
        "primary_peer" => *endpoint == json!({"IPAMConfig":{"IPv4Address":ADDRESSES[1][1]}}),
        _ => false,
    }
}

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

pub(super) fn ordinary_connect_matches(slot: &str, endpoint: &Value) -> bool {
    let member = match slot {
        "server" => 0,
        "primary_peer" => 1,
        _ => return false,
    };
    *endpoint == json!({"IPAMConfig":{"IPv4Address":ADDRESSES[member][ORDINARY]}})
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
            .zip(self.ranges())
            .zip(self.auxiliary)
            .map(
                |(((subnet, gateway, bits), ip_range), auxiliary)| NetworkIpamPool {
                    subnet: NetworkSubnet::new(NetworkAddress::new(subnet).unwrap(), bits).unwrap(),
                    gateway: Some(NetworkAddress::new(gateway).unwrap()),
                    ip_range,
                    auxiliary_addresses: auxiliary
                        .into_iter()
                        .map(|reserved| NetworkAuxAddress {
                            name: NetworkAlias::new(reserved.name.as_bytes().to_vec()).unwrap(),
                            address: NetworkAddress::new(reserved.address).unwrap(),
                        })
                        .collect(),
                },
            )
            .collect();
        NetworkIpam {
            driver: self.explicit_driver.then_some(NetworkIpamDriver::Default),
            pools,
        }
    }

    fn ranges(self) -> [Option<NetworkSubnet>; 2] {
        [self.range4, self.range6].map(|range| {
            range.map(|(address, prefix)| {
                NetworkSubnet::new(NetworkAddress::new(address).unwrap(), prefix).unwrap()
            })
        })
    }

    fn cli(self) -> Vec<String> {
        let [v4, v6] = self.cidrs();
        let mut args = vec![
            "network".into(),
            "create".into(),
            "--driver".into(),
            "bridge".into(),
        ];
        if self.internal {
            args.push("--internal".into());
        }
        args.push("--ipv6".into());
        if self.explicit_driver {
            args.extend(["--ipam-driver".into(), "default".into()]);
        }
        for (((subnet, gateway), range), auxiliary) in [(v4, self.gateway4), (v6, self.gateway6)]
            .into_iter()
            .zip(self.ranges())
            .zip(self.auxiliary)
        {
            args.extend([
                "--subnet".into(),
                subnet,
                "--gateway".into(),
                gateway.into(),
            ]);
            if let Some(range) = range {
                args.extend([
                    "--ip-range".into(),
                    format!("{}/{}", range.address().value(), range.prefix()),
                ]);
            }
            if let Some(reserved) = auxiliary {
                args.extend([
                    "--aux-address".into(),
                    format!("{}={}", reserved.name, reserved.address),
                ]);
            }
        }
        args.push("--label".into());
        args
    }

    fn matches_ipam(self, value: &NetworkObservation) -> bool {
        let [v4, v6] = self.cidrs();
        let range = self.ranges().map(|range| {
            range.map(|range| format!("{}/{}", range.address().value(), range.prefix()))
        });
        let Some(pools) = value.ipam_configs.value() else {
            return false;
        };
        value.ipam_configs.availability == Availability::Present
            && value.ipam_configs.origin == Origin::Effective
            && text_is(&value.driver, Origin::Effective, "bridge")
            && text_is(&value.ipam_driver, Origin::Effective, "default")
            && effective_bool(&value.internal, self.internal)
            && effective_bool(&value.enable_ipv6, true)
            && pools.len() == 2
            && [
                (v4, self.gateway4, range[0].as_deref()),
                (v6, self.gateway6, range[1].as_deref()),
            ]
            .into_iter()
            .zip(self.auxiliary)
            .all(|((cidr, gateway, expected_range), auxiliary)| {
                pools.iter().any(|pool| {
                    text_is(&pool.subnet, Origin::Effective, &cidr)
                        && text_is(&pool.gateway, Origin::Effective, gateway)
                        && expected_range.map_or_else(
                            || omitted(&pool.ip_range),
                            |range| text_is(&pool.ip_range, Origin::Effective, range),
                        )
                        && auxiliary.is_none_or(|reserved| {
                            pool.auxiliary_addresses.origin == Origin::Effective
                                && pool.auxiliary_addresses.value().is_some_and(|values| {
                                    matches!(values.as_slice(), [value]
                                        if value.key.as_bytes() == reserved.name.as_bytes()
                                            && text_is(&value.value, Origin::Effective, reserved.address))
                                })
                        })
                })
            })
    }

    fn contains_dynamic(self, address: IpAddr) -> bool {
        let family = usize::from(address.is_ipv6());
        self.contains(address)
            && self.ranges()[family].is_none_or(|range| {
                range.contains(NetworkAddress::new(&address.to_string()).unwrap())
            })
            // These fixed primary subpools have exactly two slots. The fresh
            // default allocator reserves the lower one and has one legal result.
            && self.auxiliary[family]
                .is_none_or(|reserved| address == reserved.sole_free.parse::<IpAddr>().unwrap())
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

fn intent_resources(
    token: &str,
    image: &str,
    names: &[String; 5],
    reconnect: bool,
) -> Vec<TargetResource> {
    let mut resources = Vec::new();
    for (index, bridge) in BRIDGES.into_iter().enumerate() {
        let mut create = NetworkCreate::bridge();
        create.internal = bridge.internal;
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
            if reconnect && index == 0 && network == 1 {
                item.ipv4_address = Some(NetworkAddress::new(SECONDARY_DUAL[0]).unwrap());
                item.ipv6_address = Some(NetworkAddress::new(SECONDARY_DUAL[1]).unwrap());
            }
            networks.push(item);
        }
        resources.push(TargetResource::Container(Box::new(ContainerIntent {
            reference: ResourceRef::new((index + 3) as u64),
            identity: identity(&names[index + 3]),
            image: ImageReference::new(image.as_bytes().to_vec()).unwrap(),
            environment: vec![],
            ports: vec![],
            mounts: vec![],
            networks,
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Exec(
                member_command(SLOTS[index + 3])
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
    resources
}

fn literal(api: &str, token: &str, image: &str, names: &[String; 5]) -> Vec<Value> {
    let request = |path: String, body: Value| json!({"method":"POST","path":format!("/v{api}/{path}"),"body":body});
    let bridge = |i: usize, internal: bool, ipam: Value| {
        let mut body = json!({"Name":names[i],"Driver":"bridge","EnableIPv6":true,"IPAM":ipam,
                              "Labels":{OWNER:token}});
        if internal {
            body["Internal"] = json!(true);
        }
        request("networks/create".into(), body)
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
    let connect = |network: usize, i: usize, ipam: Value| {
        request(
            format!("networks/{}/connect", names[network]),
            json!({"Container":names[i],"EndpointConfig":{"IPAMConfig":ipam}}),
        )
    };
    vec![
        bridge(
            0,
            true,
            json!({"Driver":"default","Config":[
                {"Subnet":"10.243.241.0/24","Gateway":"10.243.241.1","IPRange":"10.243.241.128/31",
                 "AuxiliaryAddresses":{"reserved-v4":"10.243.241.128"}},
                {"Subnet":"fd00:dead:beef:61::/64","Gateway":"fd00:dead:beef:61::1","IPRange":"fd00:dead:beef:61::100/127",
                 "AuxiliaryAddresses":{"reserved-v6":"fd00:dead:beef:61::100"}}
            ]}),
        ),
        bridge(
            1,
            true,
            json!({"Config":[
                {"Subnet":"10.243.242.0/24","Gateway":"10.243.242.1","IPRange":"10.243.242.128/25"},
                {"Subnet":"fd00:dead:beef:62::/64","Gateway":"fd00:dead:beef:62::1"}
            ]}),
        ),
        bridge(
            2,
            false,
            json!({"Config":[
                {"Subnet":"10.243.243.0/24","Gateway":"10.243.243.1"},
                {"Subnet":"fd00:dead:beef:63::/64","Gateway":"fd00:dead:beef:63::1",
                 "IPRange":"fd00:dead:beef:63:1000::/80"}
            ]}),
        ),
        create(
            3,
            "rich-bridge-server",
            json!({"IPv4Address":"10.243.241.20"}),
        ),
        connect(1, 3, json!({"IPv6Address":"fd00:dead:beef:62::20"})),
        connect(2, 3, json!({"IPv4Address":"10.243.243.20"})),
        create(
            4,
            "rich-bridge-peer",
            json!({"IPv6Address":"fd00:dead:beef:61::21"}),
        ),
        connect(1, 4, json!({"IPv4Address":"10.243.242.230"})),
        connect(2, 4, json!({"IPv4Address":"10.243.243.21"})),
    ]
}

fn render(
    facts: &DaemonFacts,
    token: &str,
    image: &str,
    names: &[String; 5],
    reconnect: bool,
) -> Vec<Value> {
    render_intent(
        facts,
        &TargetIntent::new(intent_resources(token, image, names, reconnect)).unwrap(),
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

fn reconnect_literal(api: &str, names: &[String; 5]) -> Value {
    json!({"method":"POST","path":format!("/v{api}/networks/{}/connect",names[1]),
           "body":{"Container":names[3],"EndpointConfig":{"IPAMConfig":{
               "IPv4Address":"10.243.242.231","IPv6Address":"fd00:dead:beef:62::22"}}}})
}

fn reconnect_cli(network: &str, member: &str) -> Vec<String> {
    [
        "network",
        "connect",
        "--ip",
        SECONDARY_DUAL[0],
        "--ip6",
        SECONDARY_DUAL[1],
        network,
        member,
    ]
    .map(str::to_owned)
    .into()
}

fn cli_addresses(address: &str) -> (&'static str, String) {
    let flag = if address.parse::<IpAddr>().unwrap().is_ipv6() {
        "--ip6"
    } else {
        "--ip"
    };
    (flag, address.into())
}

fn create(run: &mut Run, role: &str, slot: &str, argv: Vec<String>, wire: Option<&Value>) -> usize {
    let index = run.add(role, slot);
    create_registered(run, index, argv, wire);
    index
}

fn create_registered(run: &mut Run, index: usize, mut argv: Vec<String>, wire: Option<&Value>) {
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
            argv.extend(member_command(&run.resources[index].slot).map(str::to_owned));
        }
        String::from_utf8(run.cli(&argv, true))
            .unwrap()
            .trim_end_matches('\n')
            .to_owned()
    };
    run.bind(index, &id);
}

fn single_family(address: &str) -> [Option<&str>; 2] {
    if address.parse::<IpAddr>().unwrap().is_ipv6() {
        [None, Some(address)]
    } else {
        [Some(address), None]
    }
}

fn endpoint_matches(
    endpoint: &Value,
    id: &str,
    authored: [Option<&str>; 2],
    bridge: Bridge,
) -> bool {
    endpoint["NetworkID"] == id
        && [
            ("IPv4Address", "IPAddress"),
            ("IPv6Address", "GlobalIPv6Address"),
        ]
        .into_iter()
        .zip(authored)
        .all(|((configured, assigned), expected)| {
            let requested = &endpoint["IPAMConfig"];
            let configured_matches = if let Some(expected) = expected {
                requested[configured] == expected && endpoint[assigned] == expected
            } else {
                requested
                    .get(configured)
                    .is_none_or(|value| value.is_null() || value == "")
            };
            configured_matches
                && endpoint[assigned]
                    .as_str()
                    .and_then(|value| value.parse::<IpAddr>().ok())
                    .is_some_and(|address| {
                        address.is_ipv6() == (assigned == "GlobalIPv6Address")
                            && if expected.is_some() {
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

fn running_links(observed: &Value, count: usize) -> &serde_json::Map<String, Value> {
    let links = observed["NetworkSettings"]["Networks"].as_object().unwrap();
    assert!(
        observed["State"]["Running"] == true
            && observed["RestartCount"] == 0
            && links.len() == count,
        "rich bridge holds exact active endpoint roster"
    );
    links
}

fn endpoint_snapshot(
    link: &Value,
    network: &Resource,
    authored: [Option<&str>; 2],
    bridge: Bridge,
) -> EndpointSnapshot {
    assert!(
        endpoint_matches(link, network.id.as_deref().unwrap(), authored, bridge),
        "rich bridge configured and effective addresses differ from requested families"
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
}

fn endpoints(
    run: &Run,
    observed: &Value,
    networks: &[usize],
    addresses: &[&str],
) -> Vec<EndpointSnapshot> {
    let links = running_links(observed, networks.len());
    networks
        .iter()
        .enumerate()
        .map(|(i, index)| {
            let network = &run.resources[*index];
            endpoint_snapshot(
                &links[&network.name],
                network,
                single_family(addresses[i]),
                BRIDGES[i],
            )
        })
        .collect()
}

fn effective_bool(value: &Observed<bool>, expected: bool) -> bool {
    value.availability == Availability::Present
        && value.origin == Origin::Effective
        && value.value() == Some(&expected)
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
    authored: [Option<&str>; 2],
    raw: &EndpointSnapshot,
) -> bool {
    text_is(
        &link.network_id,
        Origin::RuntimeAssigned,
        network.id.as_deref().unwrap(),
    ) && [&link.requested_ipv4_address, &link.requested_ipv6_address]
        .into_iter()
        .zip(authored)
        .all(|(value, expected)| {
            expected.map_or_else(
                || omitted(value),
                |expected| text_is(value, Origin::Effective, expected),
            )
        })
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
    networks: &[usize],
    authored: &[[Option<&str>; 2]],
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
    for (i, &network) in networks.iter().enumerate() {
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
        let links = endpoints.map(|links| &links[i]);
        check_network_members(run, &body, members, links);
    }
}

fn check_network_members(
    run: &Run,
    body: &Value,
    members: [usize; 2],
    links: [&EndpointSnapshot; 2],
) {
    let peers = body["Containers"]
        .as_object()
        .expect("rich bridge active membership map");
    assert_eq!(peers.len(), members.len());
    assert!(
        members.into_iter().zip(links).all(|(member, link)| {
            let member = &run.resources[member];
            peers
                .get(member.id.as_ref().unwrap())
                .is_some_and(|peer| network_member_matches(peer, &member.name, link))
        }),
        "rich bridge matching active endpoint IDs and address prefixes"
    );
}

fn fetch_peer(
    member_id: &str,
    address: IpAddr,
    expected_body: &str,
    fetch: &mut impl FnMut(&[String]) -> Vec<u8>,
) {
    let body = fetch(&[
        "exec".into(),
        member_id.into(),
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

fn check_peer_traffic(
    member_ids: &[String; 2],
    addresses: [IpAddr; 2],
    mut fetch: impl FnMut(&[String]) -> Vec<u8>,
) {
    // Only validated peer addresses and distinct opposite bodies are used.
    let peers = addresses.into_iter().zip(MEMBER_BODIES).rev();
    for (member_id, (address, expected_body)) in member_ids.iter().zip(peers) {
        fetch_peer(member_id, address, expected_body, &mut fetch);
    }
}

fn check_reconnect_traffic(
    peer_id: &str,
    server_addresses: [IpAddr; 2],
    mut fetch: impl FnMut(&[String]) -> Vec<u8>,
) {
    for address in server_addresses {
        fetch_peer(peer_id, address, MEMBER_BODIES[0], &mut fetch);
    }
}

fn connect(run: &mut Run, network: usize, member: usize, address: &str, wire: Option<&Value>) {
    if let Some(wire) = wire {
        assert_eq!(
            run.api(
                false,
                "POST",
                wire["path"].as_str().unwrap(),
                Some(&wire["body"])
            )
            .0,
            200,
        );
    } else {
        let (flag, address) = cli_addresses(address);
        let _ = run.cli(
            &[
                "network".into(),
                "connect".into(),
                flag.into(),
                address,
                run.resources[network].id.as_ref().unwrap().clone(),
                run.resources[member].id.as_ref().unwrap().clone(),
            ],
            true,
        );
    }
}

fn phase_fits(
    remaining: Duration,
    history: usize,
    work_calls: usize,
    work_bytes: usize,
    snapshot_extra: usize,
    [api_calls, cli_calls]: [usize; 2],
) -> bool {
    let calls = api_calls + cli_calls + 1; // Include final outer readback.
    let bytes = 2 * (api_calls * API_STREAM_BYTES + (cli_calls + 1) * CLI_STREAM_BYTES)
        + snapshot_extra * CLI_STREAM_BYTES;
    let reserve = cleanup_reserve(history, SLOTS.len());
    let windows = Duration::from_millis(calls as u64 * 3250) + Duration::from_secs(1);
    remaining > reserve + windows
        && work_calls <= 200 - calls - snapshot_extra
        && work_bytes <= OUTPUT_BUDGET - bytes
}

const ORDINARY_AND_RECONNECT: [usize; 2] = [
    ORDINARY_API_CALLS + RECONNECT_API_CALLS,
    ORDINARY_CLI_CALLS + RECONNECT_CLI_BOUND,
];
const RECONNECT: [usize; 2] = [RECONNECT_API_CALLS, RECONNECT_CLI_BOUND];

fn check_ordinary_bridge(
    run: &mut Run,
    ordinary: usize,
    internal: [usize; 2],
    members: [usize; 2],
    member_ids: &[String; 2],
    old_links: [&[EndpointSnapshot]; 2],
    requests: [Option<&Value>; 3],
) -> [Vec<EndpointSnapshot>; 2] {
    // Keep room for both phases, the final outer read, and full cleanup.
    assert!(
        phase_fits(
            run.remaining(),
            run.resources.len(),
            run.work_calls,
            run.work_bytes,
            crate::native_outer_test_command::snapshot_extra_calls(),
            ORDINARY_AND_RECONNECT,
        ),
        "ordinary bridge and secondary reconnect work and cleanup reserve"
    );
    let [bridge, server, peer] = requests;
    create_registered(run, ordinary, BRIDGES[ORDINARY].cli(), bridge);
    let networks = [internal[0], internal[1], ordinary];
    let observed: [Vec<EndpointSnapshot>; 2] = std::array::from_fn(|i| {
        let addresses = &ADDRESSES[i];
        connect(
            run,
            ordinary,
            members[i],
            addresses[ORDINARY],
            [server, peer][i],
        );
        let inspected = run.owned(members[i]);
        let links = endpoints(run, &inspected, &networks, addresses);
        assert!(
            links[..ORDINARY] == *old_links[i],
            "ordinary connect preserved both internal endpoints"
        );
        check_typed_container(
            run,
            members[i],
            &inspected,
            &networks,
            &ADDRESSES[i].map(single_family)[..networks.len()],
            &links,
        );
        links
    });
    let links = observed.each_ref().map(|item| &item[ORDINARY]);
    assert!(
        links[0].addresses[1] != links[1].addresses[1]
            && links[0].id != links[1].id
            && old_links
                .into_iter()
                .flatten()
                .all(|previous| links.iter().all(|link| link.id != previous.id)),
        "ordinary bridge distinct owned endpoints and allocations"
    );

    // Decode the very same bounded, owned network response used for
    // membership. No extra daemon path, discovery or widened acquisition.
    let body = run.owned(ordinary);
    let id = run.resources[ordinary].id.as_ref().unwrap();
    let typed = decode_inspect(
        ReadRequest::InspectNetwork(NativeId::new(id.clone()).unwrap()),
        api_version(&run.api),
        &body,
    );
    let [network] = typed.networks.as_slice() else {
        panic!("one rich ordinary bridge");
    };
    assert!(
        text_is(&network.id, Origin::RuntimeAssigned, id)
            && text_is(
                &network.name,
                Origin::Effective,
                &run.resources[ordinary].name
            )
            && BRIDGES[ORDINARY].matches_ipam(network),
        "ordinary bridge exact effective IPv6 range"
    );
    check_network_members(run, &body, members, links);
    check_peer_traffic(member_ids, links.map(|link| link.addresses[1]), |args| {
        run.cli(args, false)
    });
    observed
}

fn retained_server_links(
    run: &Run,
    links: &serde_json::Map<String, Value>,
    networks: [usize; 3],
    previous: &[EndpointSnapshot],
) {
    for i in [0, ORDINARY] {
        let network = &run.resources[networks[i]];
        assert!(
            endpoint_snapshot(
                &links[&network.name],
                network,
                single_family(ADDRESSES[0][i]),
                BRIDGES[i],
            ) == previous[i],
            "secondary reconnect preserves the primary and ordinary endpoints"
        );
    }
}

fn check_secondary_reconnect(
    run: &mut Run,
    networks: [usize; 3],
    members: [usize; 2],
    member_ids: &[String; 2],
    previous: &[Vec<EndpointSnapshot>; 2],
    wire: Option<&Value>,
) {
    assert!(
        phase_fits(
            run.remaining(),
            run.resources.len(),
            run.work_calls,
            run.work_bytes,
            crate::native_outer_test_command::snapshot_extra_calls(),
            RECONNECT,
        ),
        "secondary reconnect work and cleanup reserve"
    );
    let secondary = networks[1];
    let secondary_id = run.resources[secondary].id.as_ref().unwrap().clone();
    assert_eq!(
        run.api(
            false,
            "POST",
            &format!("/v{}/networks/{secondary_id}/disconnect", run.api),
            Some(&json!({"Container":member_ids[0],"Force":false})),
        )
        .0,
        200
    );
    let detached = run.owned(members[0]);
    let remaining = running_links(&detached, 2);
    assert!(
        !remaining.contains_key(&run.resources[secondary].name),
        "secondary endpoint absent after owned disconnect"
    );
    retained_server_links(run, remaining, networks, &previous[0]);

    if let Some(wire) = wire {
        assert_eq!(
            run.api(
                false,
                "POST",
                wire["path"].as_str().unwrap(),
                Some(&wire["body"]),
            )
            .0,
            200
        );
    } else {
        run.cli(&reconnect_cli(&secondary_id, &member_ids[0]), true);
    }
    let attached = run.owned(members[0]);
    let current = running_links(&attached, 3);
    retained_server_links(run, current, networks, &previous[0]);
    let authored = [
        single_family(ADDRESSES[0][0]),
        SECONDARY_DUAL.map(Some),
        single_family(ADDRESSES[0][ORDINARY]),
    ];
    let observed: [EndpointSnapshot; 3] = std::array::from_fn(|i| {
        let network = &run.resources[networks[i]];
        endpoint_snapshot(&current[&network.name], network, authored[i], BRIDGES[i])
    });
    let server = &observed[1];
    let peer = &previous[1][1];
    assert!(
        server.addresses[0] != peer.addresses[0]
            && server.addresses[1] != peer.addresses[1]
            && previous.iter().enumerate().all(|(member, links)| links
                .iter()
                .enumerate()
                .all(|(i, link)| (member == 0 && i == 1) || link.id != server.id)),
        "dual-static secondary endpoint differs from the held peer and all other active endpoints"
    );
    check_typed_container(run, members[0], &attached, &networks, &authored, &observed);
    let secondary_body = run.owned(secondary);
    check_network_members(run, &secondary_body, members, [server, peer]);
    check_reconnect_traffic(&member_ids[1], server.addresses, |args| {
        run.cli(args, false)
    });
}

fn role(run: &mut Run, role: &str) -> Value {
    let names = SLOTS.map(|slot| name(&run.token, role, slot));
    let (rendered, reconnect) = if role == "rendered" {
        let facts = run.facts.as_ref().unwrap();
        let requests = render(facts, &run.token, &run.image, &names, false);
        assert_eq!(requests, literal(&run.api, &run.token, &run.image, &names));
        let reconnected = render(facts, &run.token, &run.image, &names, true);
        let mut expected = requests.clone();
        expected[4] = reconnect_literal(&run.api, &names);
        assert_eq!(reconnected, expected);
        let reconnect = reconnected.into_iter().nth(4).unwrap();
        (Some(requests), Some(reconnect))
    } else {
        (None, None)
    };
    let request = |i: usize| rendered.as_ref().map(|value| &value[i]);
    let networks: [usize; 2] =
        std::array::from_fn(|i| create(run, role, SLOTS[i], BRIDGES[i].cli(), request(i)));
    // Register the ordinary bridge before the members so reverse cleanup
    // removes the members first, even if a connect or later read fails.
    let ordinary = run.add(role, SLOTS[ORDINARY]);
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
        let server = create(run, role, SLOTS[i + 3], cli, request(3 + 3 * i));
        run.start(server);
        let primary = run.owned(server);
        let primary_links = endpoints(run, &primary, &networks[..1], &addresses[..1]);
        connect(run, networks[1], server, addresses[1], request(4 + 3 * i));
        let connected = run.owned(server);
        let connected_links = endpoints(run, &connected, &networks, &addresses[..ORDINARY]);
        assert!(
            primary_links[0] == connected_links[0],
            "rich bridge primary endpoint remains exact through connect"
        );
        members.push(server);
    }
    let members: [usize; 2] = members.try_into().expect("rich bridge fixed member roster");
    let [first, second] = std::array::from_fn(|i| {
        let inspected = run.owned(members[i]);
        let addresses = &ADDRESSES[i][..ORDINARY];
        let links = endpoints(run, &inspected, &networks, addresses);
        check_typed_container(
            run,
            members[i],
            &inspected,
            &networks,
            &ADDRESSES[i].map(single_family)[..networks.len()],
            &links,
        );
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
    check_peer_traffic(
        &member_ids,
        ADDRESSES.map(|pair| pair[1].parse().unwrap()),
        |args| run.cli(args, false),
    );
    let prior = check_ordinary_bridge(
        run,
        ordinary,
        networks,
        members,
        &member_ids,
        [&first, &second],
        [request(2), request(5), request(8)],
    );
    check_secondary_reconnect(
        run,
        [networks[0], networks[1], ordinary],
        members,
        &member_ids,
        &prior,
        reconnect.as_ref(),
    );
    let bind = run.outer_snapshot(false, true).unwrap();
    assert_eq!(bind, run.context["outer"]);
    eprintln!("DOCKERLENS_NATIVE_RICH: phase={role}_cleanup");
    assert!(
        run.cleanup(CleanupOrigin::Role),
        "rich bridge verified exact cleanup"
    );
    let resources = networks
        .into_iter()
        .chain([ordinary])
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
                     "secondary_http":"literal_authored_ipv4_and_ipv6",
                     "ordinary_ipv6":"owned_non_internal_bridge_literal_opposite_peer_http",
                     "ipv6_range_allocation":"ordinary_omitted_v6_in_authored_range",
                     "secondary_dual_static":"owned_reconnect_both_configured_runtime_and_opposite_peer_http",
                     "auxiliary_allocation":"primary_v4_v6_reserved_lower_exact_sole_free"},
           "cleanup":"absent"})
}

pub(crate) fn verify() {
    // All operations share call 6's original GNU timeout and cutoff epoch.
    eprintln!("DOCKERLENS_NATIVE_RICH: phase=context");
    let mut run = Run::new_for(true);
    run.observe_context();
    eprintln!("DOCKERLENS_NATIVE_RICH: phase=oracle");
    run.diagnostic_role = DiagnosticRole::Oracle;
    let oracle = role(&mut run, "oracle");
    eprintln!("DOCKERLENS_NATIVE_RICH: phase=rendered");
    run.diagnostic_role = DiagnosticRole::Rendered;
    let rendered = role(&mut run, "rendered");
    eprintln!("DOCKERLENS_NATIVE_RICH: phase=final");
    assert!(!run.cleanup_uncertain && !run.mutation_uncertain);
    assert!(run.resources.iter().all(|item| !item.live && item.deleted));
    assert!(
        run.remaining() > Duration::from_secs(2),
        "rich bridge publication deadline"
    );
    let proof = json!({"schema_version":5,"contract":CONTRACT,"context":run.context,"roles":[oracle,rendered],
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
            let actual = render(&facts, token, image, &names, false);
            assert_eq!(actual, literal(&format!("1.{api}"), token, image, &names));
            assert!(actual[1]["body"]["IPAM"].get("Driver").is_none());
            let mut expected = literal(&format!("1.{api}"), token, image, &names);
            expected[4] = reconnect_literal(&format!("1.{api}"), &names);
            assert_eq!(render(&facts, token, image, &names, true), expected);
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
            check_peer_traffic(
                &["server-id".to_owned(), "peer-id".to_owned()],
                [
                    "fd00:dead:beef:62::20".parse().unwrap(),
                    "10.243.242.230".parse().unwrap(),
                ],
                |args| {
                    let index = observed.len();
                    observed.push(args.to_vec());
                    let responder = if wrong == Some(index) {
                        index
                    } else {
                        1 - index
                    };
                    client_bodies[responder].to_vec()
                },
            );
        }));
        assert_eq!(outcome.is_err(), wrong.is_some());
        assert_eq!(observed.len(), wrong.map_or(2, |index| index + 1));
        for (request, expected) in observed.iter().zip(expected) {
            assert_eq!(request, &expected);
        }
    }
}

#[test]
fn rich_reconnect_cli_and_http_require_both_literal_families_and_other_body() {
    assert_eq!(
        reconnect_cli("secondary-id", "server-id"),
        [
            "network",
            "connect",
            "--ip",
            "10.243.242.231",
            "--ip6",
            "fd00:dead:beef:62::22",
            "secondary-id",
            "server-id",
        ]
    );
    let addresses = ["10.243.242.231", "fd00:dead:beef:62::22"].map(|ip| ip.parse().unwrap());
    let urls = [
        "http://10.243.242.231:8080/",
        "http://[fd00:dead:beef:62::22]:8080/",
    ];
    for wrong in [None, Some(0), Some(1)] {
        let mut calls = 0;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check_reconnect_traffic("peer-id", addresses, |args| {
                let i = calls;
                calls += 1;
                assert_eq!(
                    args,
                    [
                        "exec", "peer-id", "wget", "-Y", "off", "-T", "2", "-qO-", urls[i]
                    ]
                );
                if wrong == Some(i) {
                    b"rich-bridge-peer".to_vec()
                } else {
                    b"rich-bridge-server".to_vec()
                }
            });
        }));
        assert_eq!(result.is_err(), wrong.is_some());
        assert_eq!(calls, wrong.map_or(2, |i| i + 1));
    }
}

#[test]
fn rich_dual_static_requires_both_configured_and_runtime_addresses() {
    let member = "a".repeat(64);
    let mut network = Resource::new("Ab12Cd34", "oracle", "secondary_network", true);
    network.id = Some("b".repeat(64));
    let observation = json!({
        "NetworkID":network.id,"EndpointID":"c".repeat(64),
        "IPAMConfig":{"IPv4Address":"10.243.242.231","IPv6Address":"fd00:dead:beef:62::22"},
        "IPAddress":"10.243.242.231","GlobalIPv6Address":"fd00:dead:beef:62::22",
        "IPPrefixLen":24,"GlobalIPv6PrefixLen":64
    });
    let authored = SECONDARY_DUAL.map(Some);
    let snapshot = endpoint_snapshot(&observation, &network, authored, BRIDGES[1]);
    let raw = |value: &Value| {
        endpoint_matches(value, network.id.as_deref().unwrap(), authored, BRIDGES[1])
    };
    let typed = |value: &Value, api: &str| {
        let inspect =
            json!({"Id":member,"NetworkSettings":{"Networks":{(network.name.clone()):value}}});
        let inventory = decode_inspect(
            ReadRequest::InspectContainer(NativeId::new(member.clone()).unwrap()),
            api_version(api),
            &inspect,
        );
        let links = inventory.containers[0].networks.value().unwrap();
        typed_endpoint_matches(&links[0], &network, authored, &snapshot)
    };
    assert!(raw(&observation));
    let expected_request = json!({"IPAMConfig":observation["IPAMConfig"]});
    assert!(secondary_connect_matches("server", &expected_request));
    assert!(!secondary_connect_matches(
        "primary_peer",
        &expected_request
    ));
    assert!(!secondary_connect_matches(
        "server",
        &json!({
            "IPAMConfig":observation["IPAMConfig"],"Aliases":["unexpected"],
        })
    ));
    for api in ["1.41", "1.56"] {
        assert!(typed(&observation, api));
        for (field, wrong) in [
            ("/NetworkID", json!("foreign")),
            ("/IPAMConfig/IPv4Address", Value::Null),
            ("/IPAMConfig/IPv6Address", Value::Null),
            ("/IPAddress", json!("10.243.242.230")),
            ("/GlobalIPv6Address", json!("fd00:dead:beef:62::20")),
        ] {
            let mut stale = observation.clone();
            *stale.pointer_mut(field).unwrap() = wrong;
            assert!(!raw(&stale) && !typed(&stale, api));
        }
    }
}

#[test]
fn rich_endpoint_requires_static_retention_and_separate_dynamic_peer() {
    let id = "exact-owned-network";
    let mut observation = json!({
        "NetworkID":id,"IPAMConfig":{"IPv4Address":"10.243.241.20"},
        "IPAddress":"10.243.241.20","GlobalIPv6Address":"fd00:dead:beef:61::101"
    });
    let static4 = "10.243.241.20";
    assert!(endpoint_matches(
        &observation,
        id,
        single_family(static4),
        BRIDGES[0]
    ));
    observation["GlobalIPv6Address"] = json!("fd00:dead:beef:62::22");
    assert!(!endpoint_matches(
        &observation,
        id,
        single_family(static4),
        BRIDGES[0]
    ));
    observation["GlobalIPv6Address"] = json!("fd00:dead:beef:61::101");
    observation["IPAMConfig"]["IPv6Address"] = json!("fd00:dead:beef:61::101");
    assert!(!endpoint_matches(
        &observation,
        id,
        single_family(static4),
        BRIDGES[0]
    ));
    let copy = json!({
        "NetworkID":id,"IPAMConfig":{"IPv6Address":"fd00:dead:beef:62::20"},
        "IPAddress":"10.243.242.135","GlobalIPv6Address":"fd00:dead:beef:62::20"
    });
    assert!(endpoint_matches(
        &copy,
        id,
        single_family("fd00:dead:beef:62::20"),
        BRIDGES[1]
    ));
    assert!(!endpoint_matches(
        &copy,
        "different-network",
        single_family("fd00:dead:beef:62::20"),
        BRIDGES[1]
    ));
}

#[test]
fn rich_ordinary_bridge_requires_exact_range_non_internal_and_dynamic_ipv6() {
    let bridge = BRIDGES[ORDINARY];
    assert_eq!(
        bridge.cli(),
        [
            "network",
            "create",
            "--driver",
            "bridge",
            "--ipv6",
            "--subnet",
            "10.243.243.0/24",
            "--gateway",
            "10.243.243.1",
            "--subnet",
            "fd00:dead:beef:63::/64",
            "--gateway",
            "fd00:dead:beef:63::1",
            "--ip-range",
            "fd00:dead:beef:63:1000::/80",
            "--label"
        ],
    );
    let id = "b".repeat(64);
    let decode = |value: &Value| {
        decode_inspect(
            ReadRequest::InspectNetwork(NativeId::new(id.clone()).unwrap()),
            api_version("1.41"),
            value,
        )
    };
    let correct = json!({
        "Id": &id, "Name": "ordinary", "Driver": "bridge", "EnableIPv6": true, "Internal": false,
        "IPAM": {"Driver": "default", "Config": [
            {"Subnet": "10.243.243.0/24", "Gateway": "10.243.243.1"},
            {"Subnet": "fd00:dead:beef:63::/64", "Gateway": "fd00:dead:beef:63::1",
             "IPRange": "fd00:dead:beef:63:1000::/80"}
        ]}
    });
    let accepted = |value: &Value| bridge.matches_ipam(&decode(value).networks[0]);
    assert!(accepted(&correct));
    for (field, wrong) in [
        ("/Internal", json!(true)),
        ("/Internal", Value::Null),
        ("/EnableIPv6", json!(false)),
        ("/IPAM/Config/1/IPRange", json!("fd00:dead:beef:63::/64")),
        ("/IPAM/Config/1/IPRange", Value::Null),
    ] {
        let mut bad = correct.clone();
        *bad.pointer_mut(field).unwrap() = wrong;
        assert!(!accepted(&bad));
    }
    let endpoint = json!({
        "NetworkID":&id, "IPAMConfig":{"IPv4Address":"10.243.243.20"},
        "IPAddress":"10.243.243.20","GlobalIPv6Address":"fd00:dead:beef:63:1000::5",
    });
    let check =
        |value: &Value| endpoint_matches(value, &id, single_family("10.243.243.20"), bridge);
    assert!(check(&endpoint));
    for (field, wrong) in [
        ("/GlobalIPv6Address", json!("fd00:dead:beef:63::5")),
        ("/GlobalIPv6Address", json!("fd00:dead:beef:63:1001::5")),
        ("/GlobalIPv6Address", json!("fd00:dead:beef:64:1000::5")),
    ] {
        let mut bad = endpoint.clone();
        *bad.pointer_mut(field).unwrap() = wrong;
        assert!(!check(&bad));
    }
    let mut authored = endpoint.clone();
    authored["IPAMConfig"]["IPv6Address"] = authored["GlobalIPv6Address"].clone();
    assert!(!check(&authored));
    assert!(ordinary_connect_matches(
        "server",
        &json!({"IPAMConfig":endpoint["IPAMConfig"]})
    ));
    assert!(!ordinary_connect_matches(
        "primary_peer",
        &json!({"IPAMConfig":endpoint["IPAMConfig"]})
    ));
    assert!(!ordinary_connect_matches(
        "server",
        &json!({"IPAMConfig":authored["IPAMConfig"]})
    ));
}

#[test]
fn rich_ordinary_peer_requests_use_both_held_dynamic_addresses_and_opposite_bodies() {
    let ids = ["server-id".to_owned(), "peer-id".to_owned()];
    let addresses =
        ["fd00:dead:beef:63:1000::5", "fd00:dead:beef:63:1000::6"].map(|ip| ip.parse().unwrap());
    let expected = [
        "http://[fd00:dead:beef:63:1000::6]:8080/",
        "http://[fd00:dead:beef:63:1000::5]:8080/",
    ];
    let bodies = [
        b"rich-bridge-server".as_slice(),
        b"rich-bridge-peer".as_slice(),
    ];
    for wrong in [None, Some(0), Some(1)] {
        let mut calls = 0;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check_peer_traffic(&ids, addresses, |args| {
                let i = calls;
                calls += 1;
                assert_eq!(
                    args,
                    [
                        "exec",
                        &ids[i],
                        "wget",
                        "-Y",
                        "off",
                        "-T",
                        "2",
                        "-qO-",
                        expected[i]
                    ]
                );
                bodies[if wrong == Some(i) { i } else { 1 - i }].to_vec()
            });
        }));
        assert_eq!(result.is_err(), wrong.is_some());
        assert_eq!(calls, wrong.map_or(2, |i| i + 1));
    }
}

#[test]
fn rich_phases_require_complete_work_and_cleanup_reservation() {
    for (phase, history, threshold_ms, charges, bytes) in [
        (ORDINARY_AND_RECONNECT, 5, 104_500, 18, 1_474_704),
        (ORDINARY_AND_RECONNECT, 10, 114_500, 18, 1_474_704),
        (RECONNECT, 5, 72_000, 8, 655_424),
        (RECONNECT, 10, 82_000, 8, 655_424),
    ] {
        for extra in [0, 1] {
            let boundary = Duration::from_millis(threshold_ms);
            let above = boundary + Duration::from_millis(1);
            let calls = 200 - charges - extra;
            let bytes = OUTPUT_BUDGET - bytes - extra * 65_536;
            assert!(phase_fits(above, history, calls, bytes, extra, phase));
            assert!(!phase_fits(boundary, history, calls, bytes, extra, phase));
            assert!(!phase_fits(above, history, calls + 1, bytes, extra, phase));
            assert!(!phase_fits(above, history, calls, bytes + 1, extra, phase));
        }
    }
}

#[test]
fn rich_sequential_roles_keep_the_existing_cleanup_reservation() {
    let history = 2 * SLOTS.len();
    let live = SLOTS.len();
    // Includes both repeated name/ID rounds for all resources, the hosted
    // accounting charge and the real outer ownership check.
    let first_cleanup_calls = 2 + 6 * live;
    let second_cleanup_calls = 2 + 2 * live + 4 * history;
    assert_eq!(first_cleanup_calls + second_cleanup_calls, 84);
    assert!(cleanup_reserve(history, live) > Duration::from_secs(second_cleanup_calls as u64));
    assert!(live <= 5 && first_cleanup_calls + second_cleanup_calls < 160);
}

#[test]
fn rich_primary_auxiliary_observation_requires_both_literal_reservations() {
    let bridge = BRIDGES[0];
    assert_eq!(
        bridge.cli(),
        [
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--ipv6",
            "--ipam-driver",
            "default",
            "--subnet",
            "10.243.241.0/24",
            "--gateway",
            "10.243.241.1",
            "--ip-range",
            "10.243.241.128/31",
            "--aux-address",
            "reserved-v4=10.243.241.128",
            "--subnet",
            "fd00:dead:beef:61::/64",
            "--gateway",
            "fd00:dead:beef:61::1",
            "--ip-range",
            "fd00:dead:beef:61::100/127",
            "--aux-address",
            "reserved-v6=fd00:dead:beef:61::100",
            "--label",
        ],
    );
    let id = "b".repeat(64);
    let response = json!({
        "Id": &id, "Name": "primary", "Driver": "bridge", "EnableIPv6": true, "Internal": true,
        "IPAM": {"Driver": "default", "Config": [
            {"Subnet": "10.243.241.0/24", "Gateway": "10.243.241.1", "IPRange": "10.243.241.128/31",
             "AuxiliaryAddresses": {"reserved-v4": "10.243.241.128"}},
            {"Subnet": "fd00:dead:beef:61::/64", "Gateway": "fd00:dead:beef:61::1",
             "IPRange": "fd00:dead:beef:61::100/127",
             "AuxiliaryAddresses": {"reserved-v6": "fd00:dead:beef:61::100"}}
        ]}
    });
    for api in ["1.41", "1.56"] {
        let matches = |value: &Value| {
            let observed = decode_inspect(
                ReadRequest::InspectNetwork(NativeId::new(id.clone()).unwrap()),
                api_version(api),
                value,
            );
            bridge.matches_ipam(&observed.networks[0])
        };
        assert!(matches(&response));
        for (pool, wrong) in [
            (0, json!({})),
            (0, json!({"reserved-v4":"10.243.241.129"})),
            (1, json!({"other":"fd00:dead:beef:61::100"})),
            (
                1,
                json!({"reserved-v6":"fd00:dead:beef:61::100","extra":"fd00:dead:beef:61::101"}),
            ),
        ] {
            let mut mutated = response.clone();
            mutated["IPAM"]["Config"][pool]["AuxiliaryAddresses"] = wrong;
            assert!(!matches(&mutated));
        }
    }
}

#[test]
fn rich_primary_dynamic_family_must_be_the_sole_free_slot() {
    let bridge = BRIDGES[0];
    let id = "primary-owned";
    let cases = [
        (
            "10.243.241.20",
            "IPv4Address",
            "IPAddress",
            "GlobalIPv6Address",
            "fd00:dead:beef:61::101",
            "fd00:dead:beef:61::100",
            "fd00:dead:beef:61::102",
        ),
        (
            "fd00:dead:beef:61::21",
            "IPv6Address",
            "GlobalIPv6Address",
            "IPAddress",
            "10.243.241.129",
            "10.243.241.128",
            "10.243.241.130",
        ),
    ];
    for (authored, configured, assigned, dynamic, free, reserved, outside) in cases {
        let mut endpoint =
            json!({"NetworkID":id,"IPAMConfig":{(configured):authored},(assigned):authored});
        for (address, accepted) in [(free, true), (reserved, false), (outside, false)] {
            endpoint[dynamic] = json!(address);
            assert_eq!(
                endpoint_matches(&endpoint, id, single_family(authored), bridge),
                accepted
            );
        }
    }
}

#[test]
fn rich_primary_planner_refuses_each_reserved_static_address() {
    let token = "Ab12Cd34";
    let image =
        "private/image:1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let names = SLOTS.map(|slot| name(token, "rendered", slot));
    for (family, occupied) in [(4, "10.243.241.128"), (6, "fd00:dead:beef:61::100")] {
        let mut resources = intent_resources(token, image, &names, false);
        let TargetResource::Container(container) = &mut resources[3] else {
            unreachable!();
        };
        let address = Some(NetworkAddress::new(occupied).unwrap());
        if family == 4 {
            container.networks[0].ipv4_address = address;
        } else {
            container.networks[0].ipv6_address = address;
        }
        assert_eq!(
            TargetIntent::new(resources).unwrap_err(),
            crate::target::IntentError::InvalidNetworkAttachment,
        );
    }
    assert!(TargetIntent::new(intent_resources(token, image, &names, false)).is_ok());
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
