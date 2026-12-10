//! Explicit standalone intent, capability-gated planning, and inert Engine requests.
//!
//! Nothing in this module contacts a daemon, executes a request, or writes a file.

#[path = "target_modules/container.rs"]
mod container;
#[path = "target_modules/graph.rs"]
mod graph;
#[path = "target_modules/intent.rs"]
mod intent;
#[path = "target_modules/network.rs"]
mod network;
#[path = "target_modules/prerequisite.rs"]
mod prerequisite;
#[path = "target_modules/render.rs"]
mod render;
#[path = "target_modules/volume.rs"]
mod volume;

pub use crate::observation::BindRelabel;
pub use container::{
    Argument, ContainerHostname, ContainerIntent, ContainerLabel, ContainerSettings,
    ContainerToken, ContainerUser, DeviceMapping, DevicePermissions, EnvironmentAssignment,
    ExtraHost, HealthTest, Healthcheck, HostBinding, ImageCommand, ImageReference, LogConfig,
    LogDriver, MemoryLimit, Mount, MountSource, PidsLimit, PortBinding, PortHostIp, PortHostPort,
    PortPublication, Protocol, RestartPolicy, SecurityOption, TmpfsOptions, Ulimit, UlimitValue,
    UserNamespaceMode, WorkingDirectory,
};
pub use graph::{
    DockerPlanner, Operation, OperationAction, OperationGraph, OperationNode, OperationStep,
    OperationStepAction, OperationStepId, Planner, PlanningCapabilitySet, PlanningContext,
    PlanningError, TargetField, TargetKind,
};
pub use intent::{IntentError, Orchestration, TargetIdentity, TargetIntent, TargetResource};
pub use network::{
    BridgeOption, NetworkAddress, NetworkAlias, NetworkAttachmentIntent, NetworkAuxAddress,
    NetworkCreate, NetworkDriver, NetworkIntent, NetworkIpam, NetworkIpamDriver, NetworkIpamPool,
    NetworkLabel, NetworkRole, NetworkSource, NetworkSubnet,
};
pub use prerequisite::{
    DestinationPidsAssessment, DestinationPidsPrerequisiteError, NetworkPrerequisiteError,
};
pub use render::{
    BindRelabelCondition, BindSourceCondition, BindSourcePrerequisite, CompleteArtifactError,
    DestinationPidsPrerequisite, DockerApiRenderer, NetworkPrerequisite, RenderError,
    RenderedArtifact, Renderer, VolumePrerequisite,
};
pub use volume::VolumeLabel;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observation::ResourceRef;
    use crate::version::{
        ApiVersion, CapabilityEvidenceKey, CapabilityFact, CapabilityScope, CapabilityState,
        DaemonFacts, DaemonMode, EngineRelease, FactProvenance, NativeCapabilityShape,
        NativeEvidenceLane, NativeEvidenceReference, ObservationId, TargetCapabilityCatalog,
        TargetCapabilityFact, TargetCapabilityRecord,
    };
    use crate::version::{Capability, TargetProfile, ValidatedCapabilities};
    use std::num::{NonZeroU16, NonZeroU32, NonZeroU64};

    fn facts(api_minor: u16, mode: DaemonMode, available: &[Capability]) -> DaemonFacts {
        let observation_id = ObservationId::fresh().unwrap();
        let release = EngineRelease::new("20.10.24".into()).unwrap();
        let api_version = ApiVersion::new(NonZeroU16::new(1).unwrap(), api_minor);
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

    fn bridge(reference: u64, name: &[u8]) -> TargetResource {
        TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(reference),
            identity: TargetIdentity::new(name.to_vec()).unwrap(),
            role: NetworkRole::Declared,
            source: NetworkSource::Create(NetworkCreate::bridge()),
        })
    }

    fn attachment(reference: u64) -> NetworkAttachmentIntent {
        NetworkAttachmentIntent {
            network: ResourceRef::new(reference),
            aliases: Vec::new(),
            ipv4_address: None,
            ipv6_address: None,
        }
    }

    fn complete_intent() -> TargetIntent {
        let nz16 = |value| NonZeroU16::new(value).unwrap();
        TargetIntent::new(vec![
            TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(3),
                identity: TargetIdentity::new(b"app".to_vec()).unwrap(),
                image: ImageReference::new(b"registry/app:1".to_vec()).unwrap(),
                environment: vec![
                    EnvironmentAssignment::new(b"TOKEN".to_vec(), b"secret\"\\\nvalue".to_vec())
                        .unwrap(),
                ],
                ports: vec![
                    PortBinding {
                        host: nz16(8080),
                        container: nz16(80),
                        protocol: Protocol::Tcp,
                    }
                    .into(),
                ],
                mounts: vec![Mount::volume(ResourceRef::new(2), b"/data".to_vec(), false).unwrap()],
                networks: vec![attachment(1)],
                entrypoint: ImageCommand::Exec(vec![Argument::new(b"/bin/app".to_vec()).unwrap()]),
                command: ImageCommand::Exec(vec![Argument::new(b"--serve".to_vec()).unwrap()]),
                healthcheck: Some(
                    Healthcheck::new(
                        vec![Argument::new(b"/bin/health".to_vec()).unwrap()],
                        NonZeroU64::new(1_000_000_000).unwrap(),
                        NonZeroU64::new(500_000_000).unwrap(),
                        NonZeroU32::new(3).unwrap(),
                    )
                    .unwrap(),
                ),
                restart: Some(RestartPolicy::OnFailure { maximum_retries: 2 }),
                settings: ContainerSettings::default(),
            })),
            TargetResource::Volume {
                reference: ResourceRef::new(2),
                identity: TargetIdentity::new(b"app_data".to_vec()).unwrap(),
                labels: vec![],
            },
            bridge(1, b"app_net"),
        ])
        .unwrap()
    }

    const ALL_SETTINGS: &[Capability] = &[
        Capability::StandaloneContainer,
        Capability::NamedVolume,
        Capability::BridgeNetwork,
        Capability::PortPublish,
        Capability::EnvironmentAssignment,
        Capability::Command,
        Capability::Entrypoint,
        Capability::Healthcheck,
        Capability::RestartPolicy,
    ];

    #[test]
    fn created_volume_labels_require_separate_capability_and_render_exact_bytes() {
        let intent = TargetIntent::new(vec![TargetResource::Volume {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"app_data".to_vec()).unwrap(),
            labels: vec![
                VolumeLabel::new(b"io.boxferry.owner".to_vec(), b"fixture".to_vec()).unwrap(),
                VolumeLabel::new(b"private-key".to_vec(), b"private\"\\\nvalue".to_vec()).unwrap(),
            ],
        }])
        .unwrap();
        let unlabelled_facts = facts(41, DaemonMode::Rootful, &[Capability::NamedVolume]);
        let unlabelled_caps = ValidatedCapabilities::new(&unlabelled_facts).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &unlabelled_caps).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::VolumeLabels,
                capability: Capability::VolumeLabels,
            }
        );
        assert_eq!(
            NativeCapabilityShape::required_for(Capability::VolumeLabels),
            Some(&[NativeCapabilityShape::VolumeCreateLabels][..])
        );
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::NamedVolume, Capability::VolumeLabels],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        assert_eq!(
            artifact.bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/volumes/create\",\"body\":{\"Name\":\"app_data\",\"Labels\":{\"io.boxferry.owner\":\"fixture\",\"private-key\":\"private\\\"\\\\\\nvalue\"}}}\n"
        );
        let complete: serde_json::Value =
            serde_json::from_slice(&artifact.complete_bytes().unwrap()).unwrap();
        assert_eq!(
            complete["requests"][0]["body"]["Labels"],
            serde_json::json!({
                "io.boxferry.owner":"fixture", "private-key":"private\"\\\nvalue"
            })
        );
        for hidden in [
            format!("{intent:?}"),
            format!("{graph:?}"),
            format!("{artifact:?}"),
        ] {
            assert!(!hidden.contains("private"));
        }
        let unlabelled = TargetIntent::new(vec![TargetResource::Volume {
            reference: ResourceRef::new(2),
            identity: TargetIdentity::new(b"app_data".to_vec()).unwrap(),
            labels: vec![],
        }])
        .unwrap();
        let unlabelled_graph = DockerPlanner.plan(&unlabelled, &unlabelled_caps).unwrap();
        let unlabelled_artifact = DockerApiRenderer.render(&unlabelled_graph).unwrap();
        assert_eq!(
            unlabelled_artifact.bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/volumes/create\",\"body\":{\"Name\":\"app_data\"}}\n"
        );
    }

    fn external_volume_intent() -> TargetIntent {
        TargetIntent::new(vec![
            TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(2),
                identity: TargetIdentity::new(b"consumer".to_vec()).unwrap(),
                image: ImageReference::new(b"image:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![],
                mounts: vec![
                    Mount::volume(ResourceRef::new(1), b"/persistent-data".to_vec(), true).unwrap(),
                ],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: None,
                settings: ContainerSettings::default(),
            })),
            TargetResource::ExternalVolume {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"destination_existing_secret".to_vec()).unwrap(),
            },
        ])
        .unwrap()
    }

    #[test]
    fn external_volume_is_ordered_prerequisite_with_exact_mount_and_no_create_request() {
        let intent = external_volume_intent();
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[
                Capability::VolumeExternalReference,
                Capability::StandaloneContainer,
                Capability::NamedVolume,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        assert_eq!(
            graph.nodes()[1].operation.action,
            OperationAction::RequireExisting
        );
        assert_eq!(
            graph.steps()[1].action,
            OperationStepAction::RequireExisting(TargetKind::Volume)
        );
        assert_eq!(graph.steps()[0].depends_on, vec![graph.steps()[1].id]);
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        assert_eq!(
            artifact.bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=consumer\",\"body\":{\"Image\":\"image:1\",\"HostConfig\":{\"Mounts\":[{\"Type\":\"volume\",\"Source\":\"destination_existing_secret\",\"Target\":\"/persistent-data\",\"ReadOnly\":true}]}}}\n"
        );
        assert!(artifact.network_prerequisites().is_empty());
        assert_eq!(artifact.volume_prerequisites().len(), 1);
        assert_eq!(
            artifact.volume_prerequisites()[0].reference,
            ResourceRef::new(1)
        );
        assert_eq!(
            artifact.volume_prerequisites()[0].identity(),
            b"destination_existing_secret"
        );
        for value in [
            format!("{intent:?}"),
            format!("{graph:?}"),
            format!("{artifact:?}"),
            format!("{:?}", artifact.volume_prerequisites()[0]),
        ] {
            assert!(!value.contains("destination_existing_secret"));
            assert!(!value.contains("persistent-data"));
        }
    }

    #[test]
    fn external_volume_rejects_unadmitted_or_unbound_dependency_and_conflicting_name() {
        let intent = external_volume_intent();
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::StandaloneContainer, Capability::NamedVolume],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::VolumeExternalReference,
                capability: Capability::VolumeExternalReference,
            }
        );
        assert_eq!(
            TargetIntent::new(vec![
                TargetResource::Volume {
                    reference: ResourceRef::new(1),
                    identity: TargetIdentity::new(b"same_name".to_vec()).unwrap(),
                    labels: vec![],
                },
                TargetResource::ExternalVolume {
                    reference: ResourceRef::new(2),
                    identity: TargetIdentity::new(b"same_name".to_vec()).unwrap(),
                },
            ])
            .unwrap_err(),
            IntentError::DuplicateResource
        );

        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[
                Capability::VolumeExternalReference,
                Capability::StandaloneContainer,
                Capability::NamedVolume,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let forged = vec![
            OperationNode {
                operation: Operation {
                    resource: ResourceRef::new(1),
                    kind: TargetKind::Volume,
                    action: OperationAction::Create,
                },
                depends_on: vec![],
            },
            OperationNode {
                operation: Operation {
                    resource: ResourceRef::new(2),
                    kind: TargetKind::Container,
                    action: OperationAction::Create,
                },
                depends_on: vec![ResourceRef::new(1)],
            },
        ];
        assert_eq!(
            OperationGraph::new(&intent, &capabilities, forged).unwrap_err(),
            PlanningError::InvalidDependency
        );
        let unbound = vec![
            OperationNode {
                operation: Operation {
                    resource: ResourceRef::new(2),
                    kind: TargetKind::Container,
                    action: OperationAction::Create,
                },
                depends_on: vec![],
            },
            OperationNode {
                operation: Operation {
                    resource: ResourceRef::new(1),
                    kind: TargetKind::Volume,
                    action: OperationAction::RequireExisting,
                },
                depends_on: vec![],
            },
        ];
        assert_eq!(
            OperationGraph::new(&intent, &capabilities, unbound).unwrap_err(),
            PlanningError::DependencyMismatch {
                resource: ResourceRef::new(2),
                dependency: ResourceRef::new(1),
                expected: TargetKind::Volume,
            }
        );
        let missing =
            TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(2),
                identity: TargetIdentity::new(b"consumer".to_vec()).unwrap(),
                image: ImageReference::new(b"image:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![],
                mounts: vec![Mount::volume(ResourceRef::new(1), b"/data".to_vec(), false).unwrap()],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: None,
                settings: ContainerSettings::default(),
            }))])
            .unwrap();
        assert_eq!(
            DockerPlanner.plan(&missing, &capabilities).unwrap_err(),
            PlanningError::InvalidDependency
        );
    }

    #[test]
    fn minimal_container_request_has_exact_inert_shape() {
        let facts = facts(41, DaemonMode::Rootful, &[Capability::StandaloneContainer]);
        let capabilities = ValidatedCapabilities::new(&facts).unwrap();
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"example".to_vec()).unwrap(),
                image: ImageReference::new(b"image:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![],
                mounts: vec![],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: None,
                settings: ContainerSettings::default(),
            }))])
            .unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        assert_eq!(
            artifact.bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=example\",\"body\":{\"Image\":\"image:1\",\"HostConfig\":{}}}\n"
        );
    }

    #[test]
    fn network_seam_preserves_the_exact_inert_request() {
        let facts = facts(41, DaemonMode::Rootful, &[Capability::BridgeNetwork]);
        let capabilities = ValidatedCapabilities::new(&facts).unwrap();
        let intent = TargetIntent::new(vec![bridge(1, b"private_net")]).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        assert_eq!(
            DockerApiRenderer.render(&graph).unwrap().bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/networks/create\",\"body\":{\"Name\":\"private_net\",\"Driver\":\"bridge\"}}\n"
        );
    }

    #[test]
    fn complete_target_renders_ordered_native_requests_without_executing() {
        let facts = facts(41, DaemonMode::Rootless, ALL_SETTINGS);
        let capabilities = ValidatedCapabilities::new(&facts).unwrap();
        let intent = complete_intent();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        assert_eq!(
            graph.nodes()[0].depends_on,
            vec![ResourceRef::new(1), ResourceRef::new(2)]
        );
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let output = std::str::from_utf8(artifact.bytes()).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("/v1.41/volumes/create"));
        assert!(lines[1].contains("/v1.41/networks/create"));
        assert!(lines[2].contains("/v1.41/containers/create?name=app"));
        assert!(lines[2].contains("\"Image\":\"registry/app:1\""));
        assert!(lines[2].contains("\"PortBindings\":{\"80/tcp\":[{\"HostPort\":\"8080\"}]"));
        assert!(lines[2].contains("\"Type\":\"volume\",\"Source\":\"app_data\""));
        assert!(lines[2].contains("\"EndpointsConfig\":{\"app_net\":{}}"));
        assert!(lines[2].contains("\"Test\":[\"CMD\",\"/bin/health\"]"));
        assert!(
            lines[2]
                .contains("\"RestartPolicy\":{\"Name\":\"on-failure\",\"MaximumRetryCount\":2}")
        );
        assert!(lines[2].contains("TOKEN=secret\\\"\\\\\\nvalue"));
        assert!(!output.contains("TOKEN=secret\"\\\nvalue"));
        let complete: serde_json::Value =
            serde_json::from_slice(&artifact.complete_bytes().unwrap()).unwrap();
        let expected_requests: Vec<serde_json::Value> = lines
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(complete["requests"], serde_json::json!(expected_requests));
        assert_eq!(complete["requests"][0]["path"], "/v1.41/volumes/create");
        assert_eq!(complete["requests"][1]["path"], "/v1.41/networks/create");
        assert_eq!(
            complete["requests"][2]["path"],
            "/v1.41/containers/create?name=app"
        );
        assert_eq!(complete["prerequisites"], serde_json::json!([]));
        for protected in ["secret", "registry/app:1", "app_net", "TOKEN"] {
            assert!(!format!("{graph:?} {artifact:?}").contains(protected));
        }
    }

    #[test]
    fn each_setting_requires_its_own_exact_capability() {
        let intent = complete_intent();
        let expected = [
            (Capability::PortPublish, TargetField::Port),
            (Capability::EnvironmentAssignment, TargetField::Environment),
            (Capability::Command, TargetField::Command),
            (Capability::Entrypoint, TargetField::Entrypoint),
            (Capability::Healthcheck, TargetField::Healthcheck),
            (Capability::RestartPolicy, TargetField::Restart),
        ];
        for (missing, field) in expected {
            let available: Vec<_> = ALL_SETTINGS
                .iter()
                .copied()
                .filter(|item| *item != missing)
                .collect();
            let facts = facts(41, DaemonMode::Rootful, &available);
            let capabilities = ValidatedCapabilities::new(&facts).unwrap();
            assert_eq!(
                DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
                PlanningError::MissingCapability {
                    resource: ResourceRef::new(3),
                    field,
                    capability: missing,
                }
            );
        }
    }

    #[test]
    fn bind_mount_udp_and_empty_environment_value_are_exact() {
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::BindMount,
                Capability::PortPublish,
                Capability::EnvironmentAssignment,
                Capability::RestartPolicy,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"dns".to_vec()).unwrap(),
                image: ImageReference::new(b"dns:1".to_vec()).unwrap(),
                environment: vec![EnvironmentAssignment::new(b"EMPTY".to_vec(), vec![]).unwrap()],
                ports: vec![
                    PortBinding {
                        host: NonZeroU16::new(5353).unwrap(),
                        container: NonZeroU16::new(53).unwrap(),
                        protocol: Protocol::Udp,
                    }
                    .into(),
                ],
                mounts: vec![
                    Mount::bind(b"/host/config".to_vec(), b"/etc/config".to_vec(), true).unwrap(),
                ],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: Some(RestartPolicy::UnlessStopped),
                settings: ContainerSettings::default(),
            }))])
            .unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let body = std::str::from_utf8(artifact.bytes()).unwrap();
        assert!(body.contains("\"Env\":[\"EMPTY=\"]"));
        assert!(body.contains("\"53/udp\":[{\"HostPort\":\"5353\"}]"));
        assert!(body.contains("\"Type\":\"bind\",\"Source\":\"/host/config\",\"Target\":\"/etc/config\",\"ReadOnly\":true"));
        assert!(body.contains("\"Name\":\"unless-stopped\""));

        let without_bind = facts(
            41,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::PortPublish,
                Capability::EnvironmentAssignment,
                Capability::RestartPolicy,
            ],
        );
        let unsupported = ValidatedCapabilities::new(&without_bind).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &unsupported).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::BindMount,
                capability: Capability::BindMount,
            }
        );
    }

    #[test]
    fn on_failure_zero_means_unlimited_and_overflow_is_rejected() {
        let make = |maximum_retries| {
            TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"worker".to_vec()).unwrap(),
                image: ImageReference::new(b"worker:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![],
                mounts: vec![],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: Some(RestartPolicy::OnFailure { maximum_retries }),
                settings: ContainerSettings::default(),
            }))])
        };
        let intent = make(0).unwrap();
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::StandaloneContainer, Capability::RestartPolicy],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        assert!(
            std::str::from_utf8(artifact.bytes())
                .unwrap()
                .contains("\"RestartPolicy\":{\"Name\":\"on-failure\",\"MaximumRetryCount\":0}")
        );
        assert_eq!(
            make(i32::MAX as u32 + 1).unwrap_err(),
            IntentError::InvalidRestart
        );
    }

    #[test]
    fn target_api_version_and_dependencies_fail_closed() {
        let intent = complete_intent();
        let old = facts(40, DaemonMode::Rootless, ALL_SETTINGS);
        let capabilities = ValidatedCapabilities::new(&old).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::UnsupportedApi {
                actual: ApiVersion::new(NonZeroU16::new(1).unwrap(), 40),
                minimum: ApiVersion::new(NonZeroU16::new(1).unwrap(), 41),
            }
        );
        let current = facts(41, DaemonMode::Rootless, ALL_SETTINGS);
        let capabilities = ValidatedCapabilities::new(&current).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let mut nodes = graph.nodes().to_vec();
        nodes[0].depends_on.pop();
        assert_eq!(
            OperationGraph::new(&intent, &capabilities, nodes).unwrap_err(),
            PlanningError::DependencyMismatch {
                resource: ResourceRef::new(3),
                dependency: ResourceRef::new(2),
                expected: TargetKind::Volume,
            }
        );
        let missing =
            TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(3),
                identity: TargetIdentity::new(b"app".to_vec()).unwrap(),
                image: ImageReference::new(b"image:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![],
                mounts: vec![
                    Mount::volume(ResourceRef::new(99), b"/data".to_vec(), false).unwrap(),
                ],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: None,
                settings: ContainerSettings::default(),
            }))])
            .unwrap();
        assert_eq!(
            DockerPlanner.plan(&missing, &capabilities).unwrap_err(),
            PlanningError::InvalidDependency
        );
    }

    #[test]
    fn rootless_low_host_port_is_rejected_even_with_generic_publish_claim() {
        let facts = facts(
            41,
            DaemonMode::Rootless,
            &[Capability::StandaloneContainer, Capability::PortPublish],
        );
        let capabilities = ValidatedCapabilities::new(&facts).unwrap();
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(4),
                identity: TargetIdentity::new(b"web".to_vec()).unwrap(),
                image: ImageReference::new(b"web:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![
                    PortBinding {
                        host: NonZeroU16::new(987).unwrap(),
                        container: NonZeroU16::new(80).unwrap(),
                        protocol: Protocol::Tcp,
                    }
                    .into(),
                ],
                mounts: vec![],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: None,
                settings: ContainerSettings::default(),
            }))])
            .unwrap();
        let error = DockerPlanner.plan(&intent, &capabilities).unwrap_err();
        assert_eq!(
            error,
            PlanningError::RestrictedPort {
                resource: ResourceRef::new(4),
                mode: DaemonMode::Rootless,
            }
        );
        assert!(!format!("{error:?}").contains("987"));
    }

    #[test]
    fn invalid_target_values_are_rejected_without_echoing_them() {
        assert_eq!(
            TargetIdentity::new(b"-flag".to_vec()).unwrap_err(),
            IntentError::InvalidIdentity
        );
        assert_eq!(
            Argument::new(b"bad\0argument".to_vec()).unwrap_err(),
            IntentError::InvalidArgument
        );
        assert_eq!(
            Mount::bind(b"relative".to_vec(), b"/target".to_vec(), false).unwrap_err(),
            IntentError::InvalidMount
        );
        assert_eq!(
            Healthcheck::new(
                vec![],
                NonZeroU64::new(1).unwrap(),
                NonZeroU64::new(1).unwrap(),
                NonZeroU32::new(1).unwrap()
            )
            .unwrap_err(),
            IntentError::InvalidHealthcheck
        );
        assert_eq!(
            Healthcheck::new(
                vec![Argument::new(b"health".to_vec()).unwrap()],
                NonZeroU64::new(i64::MAX as u64 + 1).unwrap(),
                NonZeroU64::new(1_000_000).unwrap(),
                NonZeroU32::new(1).unwrap()
            )
            .unwrap_err(),
            IntentError::InvalidHealthcheck
        );
        assert_eq!(
            Healthcheck::new(
                vec![Argument::new(b"health".to_vec()).unwrap()],
                NonZeroU64::new(999_999).unwrap(),
                NonZeroU64::new(1_000_000).unwrap(),
                NonZeroU32::new(1).unwrap()
            )
            .unwrap_err(),
            IntentError::InvalidHealthcheck
        );
        assert_eq!(
            Healthcheck::new(
                vec![Argument::new(Vec::new()).unwrap()],
                NonZeroU64::new(1_000_000).unwrap(),
                NonZeroU64::new(1_000_000).unwrap(),
                NonZeroU32::new(1).unwrap()
            )
            .unwrap_err(),
            IntentError::InvalidHealthcheck
        );
        assert_eq!(
            Healthcheck::new(
                vec![Argument::new(b"health".to_vec()).unwrap()],
                NonZeroU64::new(1_000_000).unwrap(),
                NonZeroU64::new(999_999).unwrap(),
                NonZeroU32::new(1).unwrap()
            )
            .unwrap_err(),
            IntentError::InvalidHealthcheck
        );
    }

    #[test]
    fn target_intent_is_explicit_and_sensitive_data_stays_out_of_debug() {
        let container = ContainerIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"private-app".to_vec()).unwrap(),
            image: ImageReference::new(b"private-registry/app:1".to_vec()).unwrap(),
            environment: vec![
                EnvironmentAssignment::new(b"PASSWORD".to_vec(), b"private-secret".to_vec())
                    .unwrap(),
            ],
            ports: vec![],
            mounts: vec![],
            networks: vec![],
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Inherit,
            healthcheck: None,
            restart: None,
            settings: ContainerSettings::default(),
        };
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let debug = format!("{intent:?}");
        for sensitive in [
            "private-app",
            "private-registry",
            "PASSWORD",
            "private-secret",
        ] {
            assert!(!debug.contains(sensitive));
        }
        assert_eq!(intent.resources().len(), 1);
    }

    #[test]
    fn malformed_and_duplicate_intent_is_rejected() {
        assert_eq!(
            TargetIntent::new_with_orchestration(vec![], Orchestration::Swarm).unwrap_err(),
            IntentError::UnsupportedOrchestration
        );
        assert_eq!(TargetIntent::new(vec![]).unwrap_err(), IntentError::Empty);
        assert_eq!(
            EnvironmentAssignment::new(b"A=B".to_vec(), vec![]).unwrap_err(),
            IntentError::InvalidEnvironment
        );
        let make = || bridge(7, b"network");
        assert_eq!(
            TargetIntent::new(vec![make(), make()]).unwrap_err(),
            IntentError::DuplicateResource
        );
        assert_eq!(
            TargetIntent::new(vec![
                TargetResource::Volume {
                    reference: ResourceRef::new(1),
                    identity: TargetIdentity::new(b"shared".to_vec()).unwrap(),
                    labels: vec![],
                },
                TargetResource::Volume {
                    reference: ResourceRef::new(2),
                    identity: TargetIdentity::new(b"shared".to_vec()).unwrap(),
                    labels: vec![],
                },
            ])
            .unwrap_err(),
            IntentError::DuplicateResource
        );
    }

    #[test]
    fn operation_graph_rejects_missing_dependencies_and_cycles() {
        let mut daemon = DaemonFacts {
            observation_id: ObservationId::fresh().unwrap(),
            release: EngineRelease::new("20.10.24".into()),
            api_version: Some(ApiVersion::new(NonZeroU16::new(1).unwrap(), 41)),
            minimum_api_version: None,
            mode: DaemonMode::Rootless,
            capabilities: vec![],
        };
        // Fabricated test facts exercise graph checks; they are not native evidence.
        let scope = CapabilityScope {
            observation_id: daemon.observation_id,
            release: daemon.release.clone().unwrap(),
            api_version: daemon.api_version.unwrap(),
            mode: daemon.mode,
        };
        for capability in [
            Capability::BridgeNetwork,
            Capability::NamedVolume,
            Capability::StandaloneContainer,
        ] {
            daemon.capabilities.push(CapabilityFact {
                capability,
                state: CapabilityState::Available,
                provenance: FactProvenance::NativeConformance,
                scope: Some(scope.clone()),
            });
        }
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let intent = TargetIntent::new(vec![
            bridge(1, b"network"),
            TargetResource::Volume {
                reference: ResourceRef::new(2),
                identity: TargetIdentity::new(b"volume".to_vec()).unwrap(),
                labels: vec![],
            },
            TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(3),
                identity: TargetIdentity::new(b"container".to_vec()).unwrap(),
                image: ImageReference::new(b"image:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![],
                mounts: vec![],
                networks: vec![],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: None,
                settings: ContainerSettings::default(),
            })),
        ])
        .unwrap();
        let node = |reference: u64, kind: TargetKind, depends_on: Vec<u64>| OperationNode {
            operation: Operation {
                resource: ResourceRef::new(reference),
                kind,
                action: OperationAction::Create,
            },
            depends_on: depends_on.into_iter().map(ResourceRef::new).collect(),
        };
        let network = || node(1, TargetKind::Network, vec![]);
        let volume = || node(2, TargetKind::Volume, vec![]);
        let container = || node(3, TargetKind::Container, vec![1, 2]);
        assert!(matches!(
            OperationGraph::new(&intent, &capabilities, vec![network(), volume()]),
            Err(PlanningError::InvalidDependency)
        ));
        assert!(matches!(
            OperationGraph::new(
                &intent,
                &capabilities,
                vec![
                    node(1, TargetKind::Container, vec![]),
                    volume(),
                    container()
                ]
            ),
            Err(PlanningError::InvalidDependency)
        ));
        assert!(matches!(
            OperationGraph::new(
                &intent,
                &capabilities,
                vec![node(1, TargetKind::Network, vec![3]), volume(), container()]
            ),
            Err(PlanningError::Cycle)
        ));
        let graph = OperationGraph::new(
            &intent,
            &capabilities,
            vec![network(), volume(), container()],
        )
        .unwrap();
        assert_eq!(graph.nodes().len(), 3);
        assert!(std::ptr::eq(graph.intent(), &intent));
        assert!(matches!(graph.context(), PlanningContext::Observed(_)));
        let all_facts = daemon.capabilities.clone();
        for missing in [
            Capability::BridgeNetwork,
            Capability::NamedVolume,
            Capability::StandaloneContainer,
        ] {
            daemon.capabilities = all_facts
                .iter()
                .filter(|fact| fact.capability != missing)
                .cloned()
                .collect();
            let incomplete = ValidatedCapabilities::new(&daemon).unwrap();
            assert!(matches!(
                OperationGraph::new(&intent, &incomplete, vec![network(), volume(), container()]),
                Err(PlanningError::MissingCapability { .. })
            ));
        }
    }

    #[test]
    fn offline_target_context_is_retained_without_live_observation() {
        let api = ApiVersion::new(NonZeroU16::new(1).unwrap(), 41);
        let identity = crate::version::TargetProfileIdentity::new(
            crate::version::EngineBuild::Upstream,
            EngineRelease::new("29.8.1".into()).unwrap(),
            ApiVersion::new(NonZeroU16::new(1).unwrap(), 50),
            ApiVersion::new(NonZeroU16::new(1).unwrap(), 49),
            api,
            DaemonMode::Rootless,
        )
        .unwrap();
        let profile = TargetProfile::new(identity, CapabilityEvidenceKey::sha256([7; 32]).unwrap());
        // Fabricated test record; the production catalog admits only reviewed records.
        let catalog = TargetCapabilityCatalog::from_test_records(vec![TargetCapabilityRecord {
            profile: profile.clone(),
            evidence: NativeEvidenceReference::new(
                NativeEvidenceLane::UpstreamRootless,
                "https://github.com/Strukturpiloten/docker-lens/actions/runs/123/attempts/1".into(),
                "0123456789abcdef0123456789abcdef01234567".into(),
                NativeEvidenceLane::UpstreamRootless.artifact_name().into(),
                profile.evidence_key().clone(),
                profile.evidence_key().clone(),
            )
            .unwrap(),
            capabilities: vec![TargetCapabilityFact {
                capability: Capability::NamedVolume,
                state: CapabilityState::Available,
            }],
            admitted_shapes: NativeCapabilityShape::required_for(Capability::NamedVolume)
                .unwrap()
                .to_vec(),
        }])
        .unwrap();
        let capabilities = catalog.resolve(&profile).unwrap();
        assert!(PlanningCapabilitySet::supports(
            &capabilities,
            Capability::NamedVolume
        ));
        let intent = TargetIntent::new(vec![TargetResource::Volume {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"private-volume".to_vec()).unwrap(),
            labels: vec![],
        }])
        .unwrap();
        let graph = OperationGraph::new(
            &intent,
            &capabilities,
            vec![OperationNode {
                operation: Operation {
                    resource: ResourceRef::new(1),
                    kind: TargetKind::Volume,
                    action: OperationAction::Create,
                },
                depends_on: vec![],
            }],
        )
        .unwrap();
        assert_eq!(graph.context(), &PlanningContext::Target(profile));
        assert!(!format!("{graph:?}").contains("private-volume"));
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let requests = std::str::from_utf8(artifact.bytes()).unwrap();
        assert!(requests.contains("/v1.41/volumes/create"));
        assert!(!requests.contains("/v1.49/"));
        assert_eq!(artifact.context(), Some(graph.context()));
        let complete: serde_json::Value =
            serde_json::from_slice(&artifact.complete_bytes().unwrap()).unwrap();
        assert_eq!(complete["schema_version"], 1);
        assert_eq!(complete["context"]["kind"], "target");
        assert_eq!(
            complete["context"]["build"],
            serde_json::json!({"kind":"upstream"})
        );
        assert_eq!(complete["context"]["engine_release"], "29.8.1");
        assert_eq!(complete["context"]["advertised_api_version"], "1.50");
        assert_eq!(complete["context"]["acquisition_api_version"], "1.49");
        assert_eq!(complete["context"]["rendering_api_version"], "1.41");
        assert_eq!(complete["context"]["daemon_mode"], "rootless");
        assert_eq!(complete["context"]["evidence_sha256"], "07".repeat(32));
        assert_eq!(complete["requests"][0]["path"], "/v1.41/volumes/create");
        assert_eq!(complete["prerequisites"], serde_json::json!([]));
    }

    fn expanded_network_intent() -> TargetIntent {
        let v4 = NetworkSubnet::new(NetworkAddress::new("10.25.0.0").unwrap(), 24).unwrap();
        let v6 = NetworkSubnet::new(NetworkAddress::new("fd00:25::").unwrap(), 64).unwrap();
        let mut create = NetworkCreate::bridge();
        create.internal = true;
        create.enable_ipv6 = true;
        create.ipam = Some(NetworkIpam {
            driver: Some(NetworkIpamDriver::Default),
            pools: vec![
                NetworkIpamPool {
                    subnet: v4,
                    gateway: Some(NetworkAddress::new("10.25.0.1").unwrap()),
                    ip_range: Some(
                        NetworkSubnet::new(NetworkAddress::new("10.25.0.128").unwrap(), 25)
                            .unwrap(),
                    ),
                    auxiliary_addresses: vec![NetworkAuxAddress {
                        name: NetworkAlias::new(b"gateway".to_vec()).unwrap(),
                        address: NetworkAddress::new("10.25.0.2").unwrap(),
                    }],
                },
                NetworkIpamPool {
                    subnet: v6,
                    gateway: None,
                    ip_range: None,
                    auxiliary_addresses: vec![],
                },
            ],
        });
        create.options = vec![
            BridgeOption::Mtu(NonZeroU32::new(1400).unwrap()),
            BridgeOption::InterContainerCommunication(false),
            BridgeOption::IpMasquerade(false),
            BridgeOption::HostBindingIp(NetworkAddress::new("127.0.0.1").unwrap()),
        ];
        create.labels =
            vec![NetworkLabel::new(b"owner".to_vec(), b"application".to_vec()).unwrap()];
        TargetIntent::new(vec![
            TargetResource::Network(NetworkIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"private_net".to_vec()).unwrap(),
                role: NetworkRole::ApplicationDefault,
                source: NetworkSource::Create(create),
            }),
            TargetResource::Network(NetworkIntent {
                reference: ResourceRef::new(2),
                identity: TargetIdentity::new(b"edge".to_vec()).unwrap(),
                role: NetworkRole::Declared,
                source: NetworkSource::External {
                    expected_driver: NetworkDriver::Bridge,
                    expected_internal: None,
                },
            }),
            TargetResource::Container(Box::new(ContainerIntent {
                reference: ResourceRef::new(3),
                identity: TargetIdentity::new(b"app".to_vec()).unwrap(),
                image: ImageReference::new(b"image:1".to_vec()).unwrap(),
                environment: vec![],
                ports: vec![],
                mounts: vec![],
                networks: vec![
                    NetworkAttachmentIntent {
                        network: ResourceRef::new(1),
                        aliases: vec![NetworkAlias::new(b"private-app".to_vec()).unwrap()],
                        ipv4_address: Some(NetworkAddress::new("10.25.0.10").unwrap()),
                        ipv6_address: None,
                    },
                    NetworkAttachmentIntent {
                        network: ResourceRef::new(2),
                        aliases: vec![NetworkAlias::new(b"edge-app".to_vec()).unwrap()],
                        ipv4_address: None,
                        ipv6_address: None,
                    },
                ],
                entrypoint: ImageCommand::Inherit,
                command: ImageCommand::Inherit,
                healthcheck: None,
                restart: None,
                settings: ContainerSettings::default(),
            })),
        ])
        .unwrap()
    }

    const EXPANDED_NETWORK_CAPABILITIES: &[Capability] = &[
        Capability::BridgeNetwork,
        Capability::StandaloneContainer,
        Capability::NetworkExternalReference,
        Capability::NetworkInternal,
        Capability::NetworkIpv6,
        Capability::NetworkIpam,
        Capability::NetworkIpamDriver,
        Capability::NetworkOptions,
        Capability::NetworkLabels,
        Capability::NetworkAliases,
        Capability::NetworkStaticAddress,
        Capability::NetworkMultipleAttachment,
    ];

    fn static_container(
        reference: u64,
        name: &[u8],
        network: u64,
        address: &str,
    ) -> TargetResource {
        TargetResource::Container(Box::new(ContainerIntent {
            reference: ResourceRef::new(reference),
            identity: TargetIdentity::new(name.to_vec()).unwrap(),
            image: ImageReference::new(b"image:1".to_vec()).unwrap(),
            environment: vec![],
            ports: vec![],
            mounts: vec![],
            networks: vec![NetworkAttachmentIntent {
                network: ResourceRef::new(network),
                aliases: vec![],
                ipv4_address: Some(NetworkAddress::new(address).unwrap()),
                ipv6_address: None,
            }],
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Inherit,
            healthcheck: None,
            restart: None,
            settings: ContainerSettings::default(),
        }))
    }

    #[test]
    fn typed_topology_renders_create_then_connect_and_retains_external_prerequisite() {
        let intent = expanded_network_intent();
        let daemon = facts(41, DaemonMode::Rootful, EXPANDED_NETWORK_CAPABILITIES);
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        assert_eq!(graph.steps().len(), 4);
        assert_eq!(
            graph.steps()[1].action,
            OperationStepAction::RequireExisting(TargetKind::Network)
        );
        assert_eq!(
            graph.steps()[3].action,
            OperationStepAction::ConnectNetwork {
                network: ResourceRef::new(2),
                attachment_index: 1,
            }
        );
        assert_eq!(graph.steps()[3].id.ordinal, 1);
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let lines: Vec<_> = std::str::from_utf8(artifact.bytes())
            .unwrap()
            .lines()
            .collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("/v1.41/networks/create"));
        assert!(lines[0].contains("\"Internal\":true,\"EnableIPv6\":true"));
        assert!(lines[0].contains("\"Subnet\":\"10.25.0.0/24\""));
        assert!(lines[0].contains("\"IPAM\":{\"Driver\":\"default\""));
        assert!(lines[0].contains("\"IPRange\":\"10.25.0.128/25\""));
        assert!(lines[0].contains("com.docker.network.driver.mtu"));
        assert!(lines[0].contains("\"Labels\":{\"owner\":\"application\"}"));
        assert!(lines[1].contains("/v1.41/containers/create?name=app"));
        assert!(lines[1].contains("\"Aliases\":[\"private-app\"]"));
        assert!(lines[1].contains("\"IPv4Address\":\"10.25.0.10\""));
        assert!(lines[2].contains("/v1.41/networks/edge/connect"));
        assert!(lines[2].contains("\"Container\":\"app\""));
        assert!(lines[2].contains("\"Aliases\":[\"edge-app\"]"));
        assert_eq!(artifact.network_prerequisites().len(), 1);
        assert_eq!(
            artifact.network_prerequisites()[0].reference,
            ResourceRef::new(2)
        );
        assert_eq!(artifact.network_prerequisites()[0].identity(), b"edge");
        assert_eq!(
            artifact.network_prerequisites()[0].expected_driver,
            NetworkDriver::Bridge
        );
        for protected in [
            "private_net",
            "private-app",
            "edge-app",
            "edge",
            "10.25.0.0",
            "10.25.0.1",
            "10.25.0.2",
            "10.25.0.10",
            "fd00:25::",
            "127.0.0.1",
            "owner",
            "application",
        ] {
            assert!(
                !format!(
                    "{intent:?} {graph:?} {artifact:?} {:?}",
                    artifact.network_prerequisites()
                )
                .contains(protected)
            );
        }
        assert_eq!(
            format!("{:?}", NetworkAddress::new("10.25.0.1").unwrap()),
            "NetworkAddress([redacted])"
        );
        assert_eq!(
            format!(
                "{:?}",
                NetworkSubnet::new(NetworkAddress::new("10.25.0.0").unwrap(), 24).unwrap()
            ),
            "NetworkSubnet([redacted])"
        );
    }

    #[test]
    fn network_intent_rejects_invalid_or_unsupported_topology() {
        assert_eq!(
            NetworkAlias::new(vec![]).unwrap_err(),
            IntentError::InvalidNetworkAlias
        );
        let invalid_alias = NetworkAlias::new(b"private/secret".to_vec()).unwrap_err();
        assert!(!format!("{invalid_alias:?}").contains("private/secret"));
        assert_eq!(
            NetworkSubnet::new(NetworkAddress::new("10.25.0.1").unwrap(), 24).unwrap_err(),
            IntentError::InvalidNetworkSubnet
        );
        let unsupported = TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"host".to_vec()).unwrap(),
            role: NetworkRole::Declared,
            source: NetworkSource::Create(NetworkCreate {
                driver: NetworkDriver::Host,
                ..NetworkCreate::bridge()
            }),
        });
        assert_eq!(
            TargetIntent::new(vec![unsupported]).unwrap_err(),
            IntentError::InvalidNetworkDriver
        );
        let nonbridge_external = TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"edge".to_vec()).unwrap(),
            role: NetworkRole::Declared,
            source: NetworkSource::External {
                expected_driver: NetworkDriver::Overlay,
                expected_internal: None,
            },
        });
        assert_eq!(
            TargetIntent::new(vec![nonbridge_external]).unwrap_err(),
            IntentError::InvalidNetworkDriver
        );
        let default_network = |reference, name: &[u8]| {
            TargetResource::Network(NetworkIntent {
                reference: ResourceRef::new(reference),
                identity: TargetIdentity::new(name.to_vec()).unwrap(),
                role: NetworkRole::ApplicationDefault,
                source: NetworkSource::External {
                    expected_driver: NetworkDriver::Bridge,
                    expected_internal: None,
                },
            })
        };
        assert_eq!(
            TargetIntent::new(vec![
                default_network(1, b"first"),
                default_network(2, b"second"),
            ])
            .unwrap_err(),
            IntentError::DuplicateDefaultNetwork
        );
        let invalid_ipam = TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"private".to_vec()).unwrap(),
            role: NetworkRole::Declared,
            source: NetworkSource::Create(NetworkCreate {
                ipam: Some(NetworkIpam {
                    driver: None,
                    pools: vec![],
                }),
                ..NetworkCreate::bridge()
            }),
        });
        assert_eq!(
            TargetIntent::new(vec![invalid_ipam]).unwrap_err(),
            IntentError::InvalidNetworkIpam
        );
        let pool = NetworkIpamPool {
            subnet: NetworkSubnet::new(NetworkAddress::new("10.25.0.0").unwrap(), 24).unwrap(),
            gateway: Some(NetworkAddress::new("10.25.0.1").unwrap()),
            ip_range: None,
            auxiliary_addresses: vec![],
        };
        let overlap = NetworkIpamPool {
            subnet: NetworkSubnet::new(NetworkAddress::new("10.25.0.128").unwrap(), 25).unwrap(),
            gateway: None,
            ip_range: None,
            auxiliary_addresses: vec![],
        };
        let network_with = |pools| {
            TargetResource::Network(NetworkIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"private".to_vec()).unwrap(),
                role: NetworkRole::Declared,
                source: NetworkSource::Create(NetworkCreate {
                    ipam: Some(NetworkIpam {
                        driver: None,
                        pools,
                    }),
                    ..NetworkCreate::bridge()
                }),
            })
        };
        assert_eq!(
            TargetIntent::new(vec![network_with(vec![pool, overlap])]).unwrap_err(),
            IntentError::InvalidNetworkIpam
        );
        let pool = NetworkIpamPool {
            subnet: NetworkSubnet::new(NetworkAddress::new("10.25.0.0").unwrap(), 24).unwrap(),
            gateway: Some(NetworkAddress::new("10.25.0.1").unwrap()),
            ip_range: None,
            auxiliary_addresses: vec![NetworkAuxAddress {
                name: NetworkAlias::new(b"reserved".to_vec()).unwrap(),
                address: NetworkAddress::new("10.25.0.1").unwrap(),
            }],
        };
        assert_eq!(
            TargetIntent::new(vec![network_with(vec![pool])]).unwrap_err(),
            IntentError::InvalidNetworkIpam
        );
        let pool = NetworkIpamPool {
            subnet: NetworkSubnet::new(NetworkAddress::new("10.25.0.0").unwrap(), 24).unwrap(),
            gateway: Some(NetworkAddress::new("10.25.0.1").unwrap()),
            ip_range: None,
            auxiliary_addresses: vec![],
        };
        assert_eq!(
            TargetIntent::new(vec![
                network_with(vec![pool]),
                static_container(2, b"first", 1, "10.25.0.10"),
                static_container(3, b"second", 1, "10.25.0.10"),
            ])
            .unwrap_err(),
            IntentError::DuplicateNetworkAddress
        );
        let external = TargetResource::Network(NetworkIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"edge".to_vec()).unwrap(),
            role: NetworkRole::Declared,
            source: NetworkSource::External {
                expected_driver: NetworkDriver::Bridge,
                expected_internal: None,
            },
        });
        assert_eq!(
            TargetIntent::new(vec![external, static_container(2, b"app", 1, "10.25.0.10"),])
                .unwrap_err(),
            IntentError::InvalidNetworkAttachment
        );
        let duplicate = TargetResource::Container(Box::new(ContainerIntent {
            reference: ResourceRef::new(3),
            identity: TargetIdentity::new(b"app".to_vec()).unwrap(),
            image: ImageReference::new(b"image:1".to_vec()).unwrap(),
            environment: vec![],
            ports: vec![],
            mounts: vec![],
            networks: vec![attachment(1), attachment(1)],
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Inherit,
            healthcheck: None,
            restart: None,
            settings: ContainerSettings::default(),
        }));
        assert_eq!(
            TargetIntent::new(vec![duplicate]).unwrap_err(),
            IntentError::DuplicateNetworkAttachment
        );
    }

    #[test]
    fn ipv4_pool_slots_are_checked_for_gateways_auxiliary_and_static_addresses() {
        let subnet = NetworkSubnet::new(NetworkAddress::new("10.25.0.0").unwrap(), 24).unwrap();
        let network = |gateway, auxiliary_addresses| {
            TargetResource::Network(NetworkIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"private".to_vec()).unwrap(),
                role: NetworkRole::Declared,
                source: NetworkSource::Create(NetworkCreate {
                    ipam: Some(NetworkIpam {
                        driver: None,
                        pools: vec![NetworkIpamPool {
                            subnet,
                            gateway,
                            ip_range: None,
                            auxiliary_addresses,
                        }],
                    }),
                    ..NetworkCreate::bridge()
                }),
            })
        };
        for address in ["10.25.0.0", "10.25.0.255"] {
            let address = NetworkAddress::new(address).unwrap();
            assert_eq!(
                TargetIntent::new(vec![network(Some(address), vec![])]).unwrap_err(),
                IntentError::InvalidNetworkIpam
            );
            assert_eq!(
                TargetIntent::new(vec![network(
                    None,
                    vec![NetworkAuxAddress {
                        name: NetworkAlias::new(b"reserved".to_vec()).unwrap(),
                        address,
                    }],
                )])
                .unwrap_err(),
                IntentError::InvalidNetworkIpam
            );
            assert_eq!(
                TargetIntent::new(vec![
                    network(None, vec![]),
                    static_container(2, b"app", 1, &address.value().to_string()),
                ])
                .unwrap_err(),
                IntentError::InvalidNetworkAttachment
            );
        }
    }

    #[test]
    fn narrow_ipv4_subnets_keep_their_host_slots_without_native_admission() {
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::BridgeNetwork, Capability::NetworkIpam],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        for (base, prefix, addresses) in [
            ("10.25.0.0", 31, ["10.25.0.0", "10.25.0.1"]),
            ("10.25.0.7", 32, ["10.25.0.7", "10.25.0.7"]),
        ] {
            let subnet = NetworkSubnet::new(NetworkAddress::new(base).unwrap(), prefix).unwrap();
            for address in addresses {
                assert!(subnet.contains_usable_host(NetworkAddress::new(address).unwrap()));
            }
            let intent = TargetIntent::new(vec![TargetResource::Network(NetworkIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"private".to_vec()).unwrap(),
                role: NetworkRole::Declared,
                source: NetworkSource::Create(NetworkCreate {
                    ipam: Some(NetworkIpam {
                        driver: None,
                        pools: vec![NetworkIpamPool {
                            subnet,
                            gateway: None,
                            ip_range: None,
                            auxiliary_addresses: vec![],
                        }],
                    }),
                    ..NetworkCreate::bridge()
                }),
            })])
            .unwrap();
            assert_eq!(
                DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
                PlanningError::UnsupportedNetworkIpam {
                    resource: ResourceRef::new(1),
                }
            );
        }
        for prefix in [31, 32] {
            let intent = TargetIntent::new(vec![TargetResource::Network(NetworkIntent {
                reference: ResourceRef::new(1),
                identity: TargetIdentity::new(b"private".to_vec()).unwrap(),
                role: NetworkRole::Declared,
                source: NetworkSource::Create(NetworkCreate {
                    ipam: Some(NetworkIpam {
                        driver: None,
                        pools: vec![NetworkIpamPool {
                            subnet: NetworkSubnet::new(
                                NetworkAddress::new("10.25.0.0").unwrap(),
                                24,
                            )
                            .unwrap(),
                            gateway: None,
                            ip_range: Some(
                                NetworkSubnet::new(
                                    NetworkAddress::new("10.25.0.10").unwrap(),
                                    prefix,
                                )
                                .unwrap(),
                            ),
                            auxiliary_addresses: vec![],
                        }],
                    }),
                    ..NetworkCreate::bridge()
                }),
            })])
            .unwrap();
            assert!(DockerPlanner.plan(&intent, &capabilities).is_ok());
        }
        let ordinary = NetworkSubnet::new(NetworkAddress::new("10.25.0.0").unwrap(), 24).unwrap();
        assert!(!ordinary.contains_usable_host(NetworkAddress::new("10.25.0.0").unwrap()));
        assert!(!ordinary.contains_usable_host(NetworkAddress::new("10.25.0.255").unwrap()));
        assert!(ordinary.contains_usable_host(NetworkAddress::new("10.25.0.1").unwrap()));
    }

    #[test]
    fn network_capabilities_and_api_boundaries_fail_closed() {
        let intent = expanded_network_intent();
        for (missing, resource, field) in [
            (Capability::NetworkInternal, 1, TargetField::NetworkInternal),
            (Capability::NetworkIpv6, 1, TargetField::NetworkIpv6),
            (Capability::NetworkIpam, 1, TargetField::NetworkIpam),
            (
                Capability::NetworkIpamDriver,
                1,
                TargetField::NetworkIpamDriver,
            ),
            (Capability::NetworkOptions, 1, TargetField::NetworkOptions),
            (Capability::NetworkLabels, 1, TargetField::NetworkLabels),
            (
                Capability::NetworkExternalReference,
                2,
                TargetField::NetworkExternalReference,
            ),
            (
                Capability::NetworkMultipleAttachment,
                3,
                TargetField::NetworkMultipleAttachment,
            ),
            (Capability::NetworkAliases, 3, TargetField::NetworkAliases),
            (
                Capability::NetworkStaticAddress,
                3,
                TargetField::NetworkStaticAddress,
            ),
        ] {
            let available: Vec<_> = EXPANDED_NETWORK_CAPABILITIES
                .iter()
                .copied()
                .filter(|capability| *capability != missing)
                .collect();
            let daemon = facts(41, DaemonMode::Rootful, &available);
            let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
            assert_eq!(
                DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
                PlanningError::MissingCapability {
                    resource: ResourceRef::new(resource),
                    field,
                    capability: missing,
                }
            );
        }
        let missing_multi: Vec<_> = EXPANDED_NETWORK_CAPABILITIES
            .iter()
            .copied()
            .filter(|capability| *capability != Capability::NetworkMultipleAttachment)
            .collect();
        let daemon = facts(41, DaemonMode::Rootless, &missing_multi);
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(3),
                field: TargetField::NetworkMultipleAttachment,
                capability: Capability::NetworkMultipleAttachment,
            }
        );
        let daemon = facts(40, DaemonMode::Rootful, EXPANDED_NETWORK_CAPABILITIES);
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert!(matches!(
            DockerPlanner.plan(&intent, &capabilities),
            Err(PlanningError::UnsupportedApi { .. })
        ));
        let catalog = TargetCapabilityCatalog::reviewed();
        for profile in catalog.profiles() {
            let capabilities = catalog.resolve(profile).unwrap();
            assert!(capabilities.supports(Capability::NetworkMultipleAttachment));
            assert!(capabilities.supports(Capability::NetworkInternal));
            assert!(capabilities.supports(Capability::NetworkExternalReference));
        }
    }

    fn bare_container() -> ContainerIntent {
        ContainerIntent {
            reference: ResourceRef::new(1),
            identity: TargetIdentity::new(b"app".to_vec()).unwrap(),
            image: ImageReference::new(b"image:1".to_vec()).unwrap(),
            environment: vec![],
            ports: vec![],
            mounts: vec![],
            networks: vec![],
            entrypoint: ImageCommand::Inherit,
            command: ImageCommand::Inherit,
            healthcheck: None,
            restart: None,
            settings: ContainerSettings::default(),
        }
    }

    #[test]
    fn command_clear_requires_explicit_exec_entrypoint_without_leaking_intent() {
        for entrypoint in [ImageCommand::Inherit, ImageCommand::Clear] {
            let mut container = bare_container();
            container.image = ImageReference::new(b"private.example/image:1".to_vec()).unwrap();
            container.entrypoint = entrypoint;
            container.command = ImageCommand::Clear;
            let error = TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
                .unwrap_err();
            assert_eq!(error, IntentError::CommandClearRequiresEntrypoint);
            assert!(!format!("{error:?}").contains("private.example"));
        }
        let mut container = bare_container();
        container.entrypoint = ImageCommand::Exec(vec![]);
        container.command = ImageCommand::Clear;
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidArgument
        );
        let mut container = bare_container();
        container.entrypoint = ImageCommand::Exec(vec![Argument::new(Vec::new()).unwrap()]);
        container.command = ImageCommand::Clear;
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidArgument
        );
    }

    #[test]
    fn explicit_entrypoint_with_clear_command_is_an_exact_gated_candidate() {
        let mut container = bare_container();
        container.entrypoint =
            ImageCommand::Exec(vec![Argument::new(b"/bin/private-entry".to_vec()).unwrap()]);
        container.command = ImageCommand::Clear;
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::StandaloneContainer, Capability::Entrypoint],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::CommandClear,
                capability: Capability::CommandClear,
            }
        );
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::CommandClear,
                Capability::Entrypoint,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        assert_eq!(
            artifact.bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=app\",\"body\":{\"Image\":\"image:1\",\"Entrypoint\":[\"/bin/private-entry\"],\"Cmd\":[],\"HostConfig\":{}}}\n"
        );
        assert!(!format!("{intent:?} {graph:?} {artifact:?}").contains("/bin/private-entry"));
    }

    #[test]
    fn inherited_entrypoint_and_exec_command_remain_renderable() {
        let mut container = bare_container();
        container.command = ImageCommand::Exec(vec![Argument::new(b"/bin/echo".to_vec()).unwrap()]);
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::StandaloneContainer, Capability::Command],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        assert_eq!(
            artifact.bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=app\",\"body\":{\"Image\":\"image:1\",\"Cmd\":[\"/bin/echo\"],\"HostConfig\":{}}}\n"
        );
    }

    #[test]
    fn explicit_entrypoint_and_inherited_command_omit_native_cmd() {
        let mut container = bare_container();
        container.entrypoint =
            ImageCommand::Exec(vec![Argument::new(b"/bin/custom-entry".to_vec()).unwrap()]);
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::StandaloneContainer, Capability::Entrypoint],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        assert_eq!(
            artifact.bytes(),
            b"{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=app\",\"body\":{\"Image\":\"image:1\",\"Entrypoint\":[\"/bin/custom-entry\"],\"HostConfig\":{}}}\n"
        );
    }

    #[test]
    fn typed_port_publications_preserve_exposure_scope_and_repeated_bindings() {
        let mut container = bare_container();
        container.ports = vec![
            PortPublication::exposed(NonZeroU16::new(80).unwrap(), Protocol::Tcp),
            PortPublication::published(
                NonZeroU16::new(443).unwrap(),
                Protocol::Tcp,
                vec![
                    HostBinding {
                        host_ip: PortHostIp::Address("127.0.0.1".parse().unwrap()),
                        host_port: PortHostPort::Fixed(NonZeroU16::new(8443).unwrap()),
                    },
                    HostBinding {
                        host_ip: PortHostIp::Address("::1".parse().unwrap()),
                        host_port: PortHostPort::Fixed(NonZeroU16::new(8444).unwrap()),
                    },
                ],
            )
            .unwrap(),
            PortPublication::published(
                NonZeroU16::new(53).unwrap(),
                Protocol::Udp,
                vec![HostBinding {
                    host_ip: PortHostIp::Unspecified,
                    host_port: PortHostPort::Ephemeral,
                }],
            )
            .unwrap(),
        ];
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let facts = facts(
            49,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::PortPublish,
                Capability::PortExposeOnly,
                Capability::PortHostIpv4,
                Capability::PortHostIpv6,
                Capability::PortMultipleBindings,
                Capability::PortEphemeral,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&facts).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let request: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
        let body = &request["body"];
        assert_eq!(body["ExposedPorts"]["80/tcp"], serde_json::json!({}));
        assert!(body["HostConfig"]["PortBindings"].get("80/tcp").is_none());
        assert_eq!(
            body["HostConfig"]["PortBindings"]["443/tcp"],
            serde_json::json!([
                {"HostIp":"127.0.0.1","HostPort":"8443"},
                {"HostIp":"::1","HostPort":"8444"}
            ])
        );
        assert_eq!(
            body["HostConfig"]["PortBindings"]["53/udp"],
            serde_json::json!([{"HostPort":""}])
        );
        for sensitive in ["127.0.0.1", "::1", "8443"] {
            assert!(!format!("{intent:?} {graph:?} {artifact:?}").contains(sensitive));
        }
    }

    #[test]
    fn fixed_host_port_conflicts_span_containers_but_disjoint_addresses_and_protocols_do_not() {
        let published = |reference: u64, address: PortHostIp, protocol: Protocol| {
            let mut container = bare_container();
            container.reference = ResourceRef::new(reference);
            container.identity =
                TargetIdentity::new(format!("app{reference}").into_bytes()).unwrap();
            container.ports = vec![
                PortPublication::published(
                    NonZeroU16::new(80).unwrap(),
                    protocol,
                    vec![HostBinding {
                        host_ip: address,
                        host_port: PortHostPort::Fixed(NonZeroU16::new(8080).unwrap()),
                    }],
                )
                .unwrap(),
            ];
            TargetResource::Container(Box::new(container))
        };
        let loopback: PortHostIp = PortHostIp::Address("127.0.0.1".parse().unwrap());
        let other: PortHostIp = PortHostIp::Address("127.0.0.2".parse().unwrap());
        for (left, right) in [(loopback, loopback), (PortHostIp::Unspecified, loopback)] {
            assert_eq!(
                TargetIntent::new(vec![
                    published(1, left, Protocol::Tcp),
                    published(2, right, Protocol::Tcp),
                ])
                .unwrap_err(),
                IntentError::DuplicatePort
            );
        }
        TargetIntent::new(vec![
            published(1, loopback, Protocol::Tcp),
            published(2, other, Protocol::Tcp),
        ])
        .unwrap();
        TargetIntent::new(vec![
            published(1, loopback, Protocol::Tcp),
            published(2, loopback, Protocol::Udp),
        ])
        .unwrap();
    }

    #[test]
    fn host_ip_requires_its_own_fact_and_conflicting_bindings_fail_early() {
        let scoped = || HostBinding {
            host_ip: PortHostIp::Address("127.0.0.1".parse().unwrap()),
            host_port: PortHostPort::Fixed(NonZeroU16::new(8080).unwrap()),
        };
        let mut container = bare_container();
        container.ports = vec![
            PortPublication::published(NonZeroU16::new(80).unwrap(), Protocol::Tcp, vec![scoped()])
                .unwrap(),
        ];
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let daemon = facts(
            41,
            DaemonMode::Rootful,
            &[Capability::StandaloneContainer, Capability::PortPublish],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::PortHostIpv4,
                capability: Capability::PortHostIpv4,
            }
        );
        let mut conflict = bare_container();
        conflict.ports = vec![
            PortPublication::published(NonZeroU16::new(80).unwrap(), Protocol::Tcp, vec![scoped()])
                .unwrap(),
            PortPublication::published(
                NonZeroU16::new(81).unwrap(),
                Protocol::Tcp,
                vec![HostBinding {
                    host_ip: PortHostIp::Unspecified,
                    host_port: PortHostPort::Fixed(NonZeroU16::new(8080).unwrap()),
                }],
            )
            .unwrap(),
        ];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(conflict))]).unwrap_err(),
            IntentError::DuplicatePort
        );
    }

    #[test]
    fn protected_metadata_clear_command_and_shell_health_render_as_distinct_shapes() {
        let mut container = bare_container();
        container.command = ImageCommand::Clear;
        container.entrypoint =
            ImageCommand::Exec(vec![Argument::new(b"/bin/app".to_vec()).unwrap()]);
        container.healthcheck = Some(
            Healthcheck::configured(
                HealthTest::Shell(Argument::new(b"test -f /private/ready".to_vec()).unwrap()),
                Some(NonZeroU64::new(1_000_000_000).unwrap()),
                Some(NonZeroU64::new(2_000_000_000).unwrap()),
                Some(NonZeroU32::new(3).unwrap()),
            )
            .unwrap()
            .with_start_period(5_000_000_000)
            .unwrap()
            .with_start_interval(1_000_000_000)
            .unwrap(),
        );
        container.settings.labels =
            vec![ContainerLabel::new(b"private.owner".to_vec(), b"secret".to_vec()).unwrap()];
        container.settings.user = Some(ContainerUser::new(b"1000:1000".to_vec()).unwrap());
        container.settings.working_dir =
            Some(WorkingDirectory::new(b"/private/work".to_vec()).unwrap());
        container.settings.hostname =
            Some(ContainerHostname::new(b"private-host".to_vec()).unwrap());
        container.settings.read_only_rootfs = Some(true);
        container.settings.init = Some(false);
        container.settings.stop_signal = Some(Argument::new(b"SIGTERM".to_vec()).unwrap());
        container.settings.stop_timeout_seconds = Some(20);
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let expected = &[
            Capability::StandaloneContainer,
            Capability::CommandClear,
            Capability::Entrypoint,
            Capability::HealthShell,
            Capability::HealthStartPeriod,
            Capability::HealthStartInterval,
            Capability::ContainerLabels,
            Capability::ContainerUser,
            Capability::ContainerWorkdir,
            Capability::ContainerHostname,
            Capability::ReadOnlyRootfs,
            Capability::ContainerInit,
            Capability::StopSignal,
            Capability::StopTimeout,
        ];
        let missing: Vec<_> = expected
            .iter()
            .copied()
            .filter(|item| *item != Capability::HealthStartInterval)
            .collect();
        let daemon = facts(41, DaemonMode::Rootful, &missing);
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::HealthStartInterval,
                capability: Capability::HealthStartInterval,
            }
        );
        let daemon = facts(49, DaemonMode::Rootful, expected);
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let request: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
        let body = &request["body"];
        assert_eq!(body["Cmd"], serde_json::json!([]));
        assert_eq!(body["Entrypoint"], serde_json::json!(["/bin/app"]));
        assert_eq!(
            body["Healthcheck"]["Test"],
            serde_json::json!(["CMD-SHELL", "test -f /private/ready"])
        );
        assert_eq!(body["Healthcheck"]["StartPeriod"], 5_000_000_000_u64);
        assert_eq!(body["Healthcheck"]["StartInterval"], 1_000_000_000_u64);
        assert_eq!(body["Labels"]["private.owner"], "secret");
        assert_eq!(body["User"], "1000:1000");
        assert_eq!(body["WorkingDir"], "/private/work");
        assert_eq!(body["Hostname"], "private-host");
        assert_eq!(body["StopSignal"], "SIGTERM");
        assert_eq!(body["StopTimeout"], 20);
        assert_eq!(body["HostConfig"]["ReadonlyRootfs"], true);
        assert_eq!(body["HostConfig"]["Init"], false);
        for protected in [
            "private.owner",
            "secret",
            "1000:1000",
            "/private/work",
            "private-host",
            "ready",
        ] {
            assert!(!format!("{intent:?} {graph:?} {artifact:?}").contains(protected));
        }
    }

    #[test]
    fn disabled_health_and_clear_entrypoint_are_not_inherited() {
        assert_eq!(
            Healthcheck::configured(
                HealthTest::Disabled,
                Some(NonZeroU64::new(1_000_000).unwrap()),
                None,
                None,
            )
            .unwrap_err(),
            IntentError::InvalidHealthcheck
        );
        let mut container = bare_container();
        container.entrypoint = ImageCommand::Clear;
        container.healthcheck =
            Some(Healthcheck::configured(HealthTest::Disabled, None, None, None).unwrap());
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let daemon = facts(
            49,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::EntrypointClear,
                Capability::HealthDisabled,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let request: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
        assert_eq!(request["body"]["Entrypoint"], serde_json::json!([]));
        assert!(request["body"].get("Cmd").is_none());
        assert_eq!(
            request["body"]["Healthcheck"]["Test"],
            serde_json::json!(["NONE"])
        );
    }

    fn with_reviewed_settings(available: &[Capability]) -> TargetCapabilityCatalog {
        let mut records = crate::reviewed_catalog::records();
        for record in &mut records {
            for &capability in available {
                record.capabilities.push(TargetCapabilityFact {
                    capability,
                    state: CapabilityState::Available,
                });
                record
                    .admitted_shapes
                    .extend_from_slice(NativeCapabilityShape::required_for(capability).unwrap());
            }
        }
        TargetCapabilityCatalog::from_test_records(records).unwrap()
    }

    fn settings_body(
        intent: &TargetIntent,
        capabilities: &impl PlanningCapabilitySet,
    ) -> serde_json::Value {
        let graph = DockerPlanner.plan(intent, capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let request: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
        request["body"].clone()
    }

    #[test]
    fn reviewed_memory_is_limited_to_the_measured_finite_request_and_explicit_zero() {
        let catalog = with_reviewed_settings(&[Capability::MemoryLimit]);
        let finite = |bytes| MemoryLimit::Bytes(NonZeroU64::new(bytes).unwrap());
        let intent = |limit| {
            let mut container = bare_container();
            container.settings.memory_limit = limit;
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap()
        };
        let unsupported = PlanningError::MissingCapability {
            resource: ResourceRef::new(1),
            field: TargetField::MemoryLimit,
            capability: Capability::MemoryLimit,
        };
        for profile in catalog.profiles() {
            let capabilities = catalog.resolve(profile).unwrap();
            for (limit, expected) in [
                (MemoryLimit::Unlimited, 0),
                (finite(67_108_864), 67_108_864),
            ] {
                assert_eq!(
                    settings_body(&intent(Some(limit)), &capabilities)["HostConfig"]["Memory"],
                    serde_json::json!(expected)
                );
            }
            assert!(
                settings_body(&intent(None), &capabilities)["HostConfig"]
                    .get("Memory")
                    .is_none()
            );
            for bytes in [6_291_456, 67_108_863, 67_108_865, i64::MAX as u64] {
                assert_eq!(
                    DockerPlanner
                        .plan(&intent(Some(finite(bytes))), &capabilities)
                        .unwrap_err(),
                    unsupported
                );
            }
        }
    }

    #[test]
    fn reviewed_logging_preserves_only_the_measured_driver_and_exact_option_requests() {
        let catalog =
            with_reviewed_settings(&[Capability::LogConfig, Capability::LogOptionMaxSize]);
        let drivers_only = with_reviewed_settings(&[Capability::LogConfig]);
        let ordinary = facts(
            41,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::LogConfig,
                Capability::LogOptionMaxSize,
            ],
        );
        let ordinary = ValidatedCapabilities::new(&ordinary).unwrap();
        let intent = |config| {
            let mut container = bare_container();
            container.settings.log_config = config;
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
        };
        let config = |driver, max_size: Option<&str>| LogConfig {
            driver,
            options: max_size
                .map(|size| {
                    ContainerLabel::new(b"max-size".to_vec(), size.as_bytes().to_vec()).unwrap()
                })
                .into_iter()
                .collect(),
        };
        let unsupported = PlanningError::MissingCapability {
            resource: ResourceRef::new(1),
            field: TargetField::LogOptionMaxSize,
            capability: Capability::LogOptionMaxSize,
        };
        for profile in catalog.profiles() {
            let capabilities = catalog.resolve(profile).unwrap();
            let drivers_only = drivers_only.resolve(profile).unwrap();
            assert!(
                settings_body(&intent(None).unwrap(), &capabilities)["HostConfig"]
                    .get("LogConfig")
                    .is_none()
            );
            for (driver, name) in [
                (LogDriver::JsonFile, "json-file"),
                (LogDriver::Local, "local"),
                (LogDriver::None, "none"),
            ] {
                let intent = intent(Some(config(driver, None))).unwrap();
                assert_eq!(
                    settings_body(&intent, &drivers_only)["HostConfig"]["LogConfig"],
                    serde_json::json!({"Type": name, "Config": {}})
                );
            }
            for size in ["64k", "1m", "1g"] {
                let intent = intent(Some(config(LogDriver::JsonFile, Some(size)))).unwrap();
                assert_eq!(
                    settings_body(&intent, &capabilities)["HostConfig"]["LogConfig"],
                    serde_json::json!({"Type": "json-file", "Config": {"max-size": size}})
                );
                assert_eq!(
                    DockerPlanner.plan(&intent, &drivers_only).unwrap_err(),
                    unsupported
                );
            }
            for size in ["63k", "2m", "064k", "1000k"] {
                let intent = intent(Some(config(LogDriver::JsonFile, Some(size)))).unwrap();
                assert_eq!(
                    DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
                    unsupported
                );
                assert_eq!(
                    settings_body(&intent, &ordinary)["HostConfig"]["LogConfig"]["Config"]["max-size"],
                    serde_json::json!(size)
                );
            }
        }
        for driver in [LogDriver::Local, LogDriver::None] {
            assert_eq!(
                intent(Some(config(driver, Some("1m")))).unwrap_err(),
                IntentError::InvalidContainerSetting
            );
        }
    }

    #[test]
    fn reviewed_entrypoint_clear_accepts_both_authored_command_cases_after_selection() {
        let reviewed = TargetCapabilityCatalog::reviewed();
        let with_entrypoint_clear = with_reviewed_settings(&[Capability::EntrypointClear]);
        for command in [None, Some(["/bin/command", "explicit-command"])] {
            let mut container = bare_container();
            container.entrypoint = ImageCommand::Clear;
            if let Some(argv) = command {
                container.command = ImageCommand::Exec(
                    argv.map(|arg| Argument::new(arg.as_bytes().to_vec()).unwrap())
                        .into(),
                );
            }
            let intent =
                TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
            for profile in reviewed.profiles() {
                let historical = reviewed.resolve(profile).unwrap();
                let selected = with_entrypoint_clear.resolve(profile).unwrap();
                assert_eq!(
                    DockerPlanner.plan(&intent, &historical).unwrap_err(),
                    PlanningError::MissingCapability {
                        resource: ResourceRef::new(1),
                        field: TargetField::EntrypointClear,
                        capability: Capability::EntrypointClear,
                    }
                );
                let body = settings_body(&intent, &selected);
                assert_eq!(body["Entrypoint"], serde_json::json!([]));
                if let Some(argv) = command {
                    assert_eq!(body["Cmd"], serde_json::json!(argv));
                } else {
                    assert!(body.get("Cmd").is_none());
                }
            }
        }
    }

    #[test]
    fn typed_tmpfs_resources_and_runtime_settings_render_only_with_scoped_facts() {
        let mut container = bare_container();
        container.mounts = vec![
            Mount::tmpfs(
                b"/private/tmp".to_vec(),
                false,
                TmpfsOptions {
                    size_bytes: NonZeroU64::new(4096),
                    mode: Some(0o700),
                },
            )
            .unwrap(),
        ];
        container.settings.memory_limit =
            Some(MemoryLimit::Bytes(NonZeroU64::new(67_108_864).unwrap()));
        container.settings.pids_limit = Some(PidsLimit::Unlimited);
        container.settings.shm_size_bytes = NonZeroU64::new(65536);
        container.settings.ulimits = vec![Ulimit {
            name: ContainerToken::new(b"nofile".to_vec()).unwrap(),
            soft: UlimitValue::Value(1024),
            hard: UlimitValue::Value(2048),
        }];
        container.settings.devices = vec![DeviceMapping {
            host_path: WorkingDirectory::new(b"/dev/private0".to_vec()).unwrap(),
            container_path: WorkingDirectory::new(b"/dev/inside0".to_vec()).unwrap(),
            permissions: DevicePermissions {
                read: true,
                write: false,
                create: false,
            },
        }];
        container.settings.cap_add =
            vec![ContainerToken::new(b"NET_BIND_SERVICE".to_vec()).unwrap()];
        container.settings.cap_drop = vec![ContainerToken::new(b"SYS_ADMIN".to_vec()).unwrap()];
        container.settings.security_options = vec![SecurityOption::NoNewPrivileges(true)];
        container.settings.sysctls =
            vec![ContainerLabel::new(b"net.ipv4.ip_forward".to_vec(), b"0".to_vec()).unwrap()];
        container.settings.group_add = vec![ContainerUser::new(b"27".to_vec()).unwrap()];
        container.settings.dns = vec!["127.0.0.53".parse().unwrap()];
        container.settings.extra_hosts = vec![ExtraHost {
            name: ContainerHostname::new(b"private-db".to_vec()).unwrap(),
            address: "10.0.0.2".parse().unwrap(),
        }];
        container.settings.log_config = Some(LogConfig {
            driver: LogDriver::JsonFile,
            options: vec![ContainerLabel::new(b"max-size".to_vec(), b"10m".to_vec()).unwrap()],
        });
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let facts = facts(
            49,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::TmpfsMount,
                Capability::MemoryLimit,
                Capability::PidsLimit,
                Capability::ShmSize,
                Capability::Ulimits,
                Capability::UlimitNofile,
                Capability::DeviceMappings,
                Capability::LinuxCapabilities,
                Capability::CapAddNetBindService,
                Capability::CapDropSysAdmin,
                Capability::SecurityOptions,
                Capability::Sysctls,
                Capability::SysctlIpv4Forward,
                Capability::SupplementaryGroups,
                Capability::DnsServers,
                Capability::ExtraHosts,
                Capability::LogConfig,
                Capability::LogOptionMaxSize,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&facts).unwrap();
        let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let request: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
        let host = &request["body"]["HostConfig"];
        assert_eq!(host["Mounts"][0]["Type"], "tmpfs");
        assert_eq!(
            host["Mounts"][0]["TmpfsOptions"],
            serde_json::json!({"SizeBytes":4096,"Mode":448})
        );
        assert_eq!(host["Memory"], 67_108_864);
        assert_eq!(host["PidsLimit"], -1);
        assert_eq!(host["ShmSize"], 65_536);
        assert_eq!(
            host["Ulimits"][0],
            serde_json::json!({"Name":"nofile","Soft":1024,"Hard":2048})
        );
        assert_eq!(host["Devices"][0]["CgroupPermissions"], "r");
        assert_eq!(host["CapAdd"], serde_json::json!(["NET_BIND_SERVICE"]));
        assert_eq!(host["CapDrop"], serde_json::json!(["SYS_ADMIN"]));
        assert_eq!(
            host["SecurityOpt"],
            serde_json::json!(["no-new-privileges:true"])
        );
        assert_eq!(host["Sysctls"]["net.ipv4.ip_forward"], "0");
        assert_eq!(host["GroupAdd"], serde_json::json!(["27"]));
        assert_eq!(host["Dns"], serde_json::json!(["127.0.0.53"]));
        assert_eq!(
            host["ExtraHosts"],
            serde_json::json!(["private-db:10.0.0.2"])
        );
        assert_eq!(
            host["LogConfig"],
            serde_json::json!({"Type":"json-file","Config":{"max-size":"10m"}})
        );
        for protected in [
            "/dev/private0",
            "NET_BIND_SERVICE",
            "private-db",
            "10.0.0.2",
            "127.0.0.53",
        ] {
            assert!(!format!("{intent:?} {graph:?} {artifact:?}").contains(protected));
        }
    }

    #[test]
    fn memory_limit_rejects_below_linux_floor_and_signed_overflow_without_clamping() {
        // Literal bounds are independent of the validator's implementation.
        for bytes in [
            1,
            1_048_576,
            6_000_000,
            6_291_455,
            9_223_372_036_854_775_808,
            u64::MAX,
        ] {
            let mut container = bare_container();
            container.settings.memory_limit =
                Some(MemoryLimit::Bytes(NonZeroU64::new(bytes).unwrap()));
            assert_eq!(
                TargetIntent::new(vec![TargetResource::Container(Box::new(container))])
                    .unwrap_err(),
                IntentError::InvalidContainerSetting
            );
        }
    }

    #[test]
    fn memory_limit_finite_boundaries_render_literal_bytes_without_rounding() {
        // In particular, the value one byte above the floor is not page-aligned.
        for (bytes, expected_json) in [
            (6_291_456, "6291456"),
            (6_291_457, "6291457"),
            (67_108_864, "67108864"),
            (9_223_372_036_854_775_807, "9223372036854775807"),
        ] {
            let mut container = bare_container();
            container.settings.memory_limit =
                Some(MemoryLimit::Bytes(NonZeroU64::new(bytes).unwrap()));
            let intent =
                TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
            let daemon = facts(
                41,
                DaemonMode::Rootful,
                &[Capability::StandaloneContainer, Capability::MemoryLimit],
            );
            let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
            let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
            let artifact = DockerApiRenderer.render(&graph).unwrap();
            let expected = format!(
                "{{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=app\",\"body\":{{\"Image\":\"image:1\",\"HostConfig\":{{\"Memory\":{expected_json}}}}}}}\n"
            );
            assert_eq!(artifact.bytes(), expected.as_bytes());
        }
    }

    #[test]
    fn memory_limit_omission_and_explicit_unlimited_render_distinct_requests() {
        for (requested, expected) in [
            (None, b"{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=app\",\"body\":{\"Image\":\"image:1\",\"HostConfig\":{}}}\n".as_slice()),
            (Some(MemoryLimit::Unlimited), b"{\"method\":\"POST\",\"path\":\"/v1.41/containers/create?name=app\",\"body\":{\"Image\":\"image:1\",\"HostConfig\":{\"Memory\":0}}}\n".as_slice()),
        ] {
            let mut container = bare_container();
            container.settings.memory_limit = requested;
            let intent =
                TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
            let mut available = vec![Capability::StandaloneContainer];
            if requested.is_some() {
                available.push(Capability::MemoryLimit);
            }
            let daemon = facts(41, DaemonMode::Rootful, &available);
            let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
            let graph = DockerPlanner.plan(&intent, &capabilities).unwrap();
            let artifact = DockerApiRenderer.render(&graph).unwrap();
            assert_eq!(artifact.bytes(), expected);
        }
    }

    #[test]
    fn memory_limit_finite_and_explicit_unlimited_still_require_separate_capability() {
        for requested in [
            MemoryLimit::Bytes(NonZeroU64::new(67_108_864).unwrap()),
            MemoryLimit::Unlimited,
        ] {
            let mut container = bare_container();
            container.settings.memory_limit = Some(requested);
            let intent =
                TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
            let daemon = facts(41, DaemonMode::Rootful, &[Capability::StandaloneContainer]);
            let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
            assert_eq!(
                DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
                PlanningError::MissingCapability {
                    resource: ResourceRef::new(1),
                    field: TargetField::MemoryLimit,
                    capability: Capability::MemoryLimit,
                }
            );
            let catalog = TargetCapabilityCatalog::reviewed();
            for profile in catalog.profiles() {
                let capabilities = catalog.resolve(profile).unwrap();
                assert_eq!(
                    DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
                    PlanningError::MissingCapability {
                        resource: ResourceRef::new(1),
                        field: TargetField::MemoryLimit,
                        capability: Capability::MemoryLimit,
                    }
                );
            }
        }
    }

    #[test]
    fn exact_reviewed_nofile_pairs_do_not_require_unlimited() {
        let advertised_api = ApiVersion::new(NonZeroU16::new(1).unwrap(), 56);
        let acquisition_api = ApiVersion::new(NonZeroU16::new(1).unwrap(), 49);
        let identity = crate::version::TargetProfileIdentity::new(
            crate::version::EngineBuild::Upstream,
            EngineRelease::new("29.8.1".into()).unwrap(),
            advertised_api,
            acquisition_api,
            advertised_api,
            DaemonMode::Rootless,
        )
        .unwrap();
        let profile = TargetProfile::new(identity, CapabilityEvidenceKey::sha256([7; 32]).unwrap());
        let target = |groups: &[Capability], admitted_shapes| {
            TargetCapabilityCatalog::from_test_records(vec![TargetCapabilityRecord {
                profile: profile.clone(),
                evidence: NativeEvidenceReference::new(
                    NativeEvidenceLane::UpstreamRootless,
                    "https://github.com/Strukturpiloten/docker-lens/actions/runs/123/attempts/1"
                        .into(),
                    "0123456789abcdef0123456789abcdef01234567".into(),
                    NativeEvidenceLane::UpstreamRootless.artifact_name().into(),
                    profile.evidence_key().clone(),
                    profile.evidence_key().clone(),
                )
                .unwrap(),
                capabilities: groups
                    .iter()
                    .map(|&capability| TargetCapabilityFact {
                        capability,
                        state: CapabilityState::Available,
                    })
                    .collect(),
                admitted_shapes,
            }])
        };
        use Capability::{StandaloneContainer, UlimitNofile, Ulimits};
        use NativeCapabilityShape::{StandaloneCreate, UlimitsFinite, UlimitsUnlimited};
        let exact_groups = [StandaloneContainer, UlimitNofile];
        let exact_shapes = vec![StandaloneCreate, NativeCapabilityShape::UlimitNofile];
        let finite_catalogue = target(&exact_groups, exact_shapes.clone()).unwrap();
        let finite = finite_catalogue.resolve(&profile).unwrap();
        assert!(finite.supports(UlimitNofile));
        assert!(!finite.supports(Ulimits));

        let mut incomplete = exact_shapes;
        incomplete.push(UlimitsFinite);
        let full_groups = [StandaloneContainer, UlimitNofile, Ulimits];
        assert!(matches!(
            target(&full_groups, incomplete.clone()),
            Err(crate::version::CapabilityError::IncompleteEvidenceShapes)
        ));
        incomplete.push(UlimitsUnlimited);
        let full_catalogue = target(&full_groups, incomplete).unwrap();
        let full = full_catalogue.resolve(&profile).unwrap();
        let observed_facts = facts(49, DaemonMode::Rootless, &exact_groups);
        let observed = ValidatedCapabilities::new(&observed_facts).unwrap();
        let reviewed_catalogue = TargetCapabilityCatalog::reviewed();

        use UlimitValue::{Unlimited, Value};
        for (soft, hard, expected_soft, expected_hard, is_measured_finite) in [
            (Value(64), Value(128), 64, 128, true),
            (Value(128), Value(128), 128, 128, true),
            (Value(64), Value(256), 64, 256, false),
            (Value(64), Unlimited, 64, -1, false),
            (Unlimited, Unlimited, -1, -1, false),
        ] {
            let mut container = bare_container();
            container.settings.ulimits.push(Ulimit {
                name: ContainerToken::new(b"nofile".to_vec()).unwrap(),
                soft,
                hard,
            });
            let intent =
                TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
            let missing = PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::Ulimits,
                capability: Ulimits,
            };
            assert_eq!(DockerPlanner.plan(&intent, &observed).unwrap_err(), missing);
            for current in reviewed_catalogue.profiles() {
                let caps = reviewed_catalogue.resolve(current).unwrap();
                assert_eq!(DockerPlanner.plan(&intent, &caps).unwrap_err(), missing);
            }

            let graph = DockerPlanner.plan(&intent, &full).unwrap();
            let artifact = DockerApiRenderer.render(&graph).unwrap();
            let rendered: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
            assert_eq!(
                rendered["body"]["HostConfig"]["Ulimits"],
                serde_json::json!([{"Name":"nofile","Soft":expected_soft,"Hard":expected_hard}])
            );
            let finite_graph = DockerPlanner.plan(&intent, &finite);
            if is_measured_finite {
                let finite_artifact = DockerApiRenderer.render(&finite_graph.unwrap()).unwrap();
                assert_eq!(finite_artifact.bytes(), artifact.bytes());
            } else {
                assert_eq!(finite_graph.unwrap_err(), missing);
            }
        }
    }

    #[test]
    fn reviewed_device_mapping_is_bound_to_the_owned_read_shape() {
        let api = ApiVersion::new(NonZeroU16::new(1).unwrap(), 56);
        let acquisition = ApiVersion::new(NonZeroU16::new(1).unwrap(), 49);
        let identity = crate::version::TargetProfileIdentity::new(
            crate::version::EngineBuild::Upstream,
            EngineRelease::new("29.8.1".into()).unwrap(),
            api,
            acquisition,
            api,
            DaemonMode::Rootless,
        )
        .unwrap();
        let profile = TargetProfile::new(identity, CapabilityEvidenceKey::sha256([8; 32]).unwrap());
        let lane = NativeEvidenceLane::UpstreamRootless;
        let groups = [Capability::StandaloneContainer, Capability::DeviceMappings];
        let synthetic = TargetCapabilityCatalog::from_test_records(vec![TargetCapabilityRecord {
            profile: profile.clone(),
            evidence: NativeEvidenceReference::new(
                lane,
                "https://github.com/Strukturpiloten/docker-lens/actions/runs/123/attempts/1".into(),
                "0123456789abcdef0123456789abcdef01234567".into(),
                lane.artifact_name().into(),
                profile.evidence_key().clone(),
                profile.evidence_key().clone(),
            )
            .unwrap(),
            capabilities: groups
                .iter()
                .map(|&capability| TargetCapabilityFact {
                    capability,
                    state: CapabilityState::Available,
                })
                .collect(),
            admitted_shapes: vec![
                NativeCapabilityShape::StandaloneCreate,
                NativeCapabilityShape::DeviceMappings,
            ],
        }])
        .unwrap();
        let target = synthetic.resolve(&profile).unwrap();
        let observed_facts = facts(49, DaemonMode::Rootless, &groups);
        let observed = ValidatedCapabilities::new(&observed_facts).unwrap();
        let catalogue = TargetCapabilityCatalog::reviewed();

        let mapping = |host: &[u8], target: &[u8], access: &[u8]| DeviceMapping {
            host_path: WorkingDirectory::new(host.to_vec()).unwrap(),
            container_path: WorkingDirectory::new(target.to_vec()).unwrap(),
            permissions: DevicePermissions {
                read: access.contains(&b'r'),
                write: access.contains(&b'w'),
                create: access.contains(&b'm'),
            },
        };
        let measured = || mapping(b"/dev/null", b"/dev/native-null", b"r");
        let intent = |devices| {
            let mut container = bare_container();
            container.settings.devices = devices;
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap()
        };
        let missing = PlanningError::MissingCapability {
            resource: ResourceRef::new(1),
            field: TargetField::DeviceMappings,
            capability: Capability::DeviceMappings,
        };
        let omitted = intent(vec![]);
        let graph = DockerPlanner.plan(&omitted, &target).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let rendered: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
        assert!(rendered["body"]["HostConfig"].get("Devices").is_none());
        let exact = intent(vec![measured()]);
        let graph = DockerPlanner.plan(&exact, &target).unwrap();
        let artifact = DockerApiRenderer.render(&graph).unwrap();
        let rendered: serde_json::Value = serde_json::from_slice(artifact.bytes()).unwrap();
        assert_eq!(
            rendered["body"]["HostConfig"]["Devices"],
            serde_json::json!([{
                "PathOnHost": "/dev/null",
                "PathInContainer": "/dev/native-null",
                "CgroupPermissions": "r"
            }])
        );
        for profile in catalogue.profiles() {
            let capabilities = catalogue.resolve(profile).unwrap();
            assert_eq!(
                DockerPlanner.plan(&exact, &capabilities).unwrap_err(),
                missing
            );
        }

        for devices in [
            vec![mapping(b"/dev/alternate", b"/dev/native-null", b"r")],
            vec![mapping(b"/dev/null", b"/dev/alternative", b"r")],
            vec![mapping(b"/dev/null", b"/dev/native-null", b"rw")],
            vec![mapping(b"/dev/null", b"/dev/native-null", b"rm")],
            vec![mapping(b"/dev/null", b"/dev/native-null", b"w")],
            vec![measured(), mapping(b"/dev/null", b"/dev/alternative", b"r")],
        ] {
            let unmeasured = intent(devices);
            assert_eq!(
                DockerPlanner.plan(&unmeasured, &target).unwrap_err(),
                missing
            );
            assert!(DockerPlanner.plan(&unmeasured, &observed).is_ok());
        }
    }

    #[test]
    fn invalid_resource_limits_and_user_namespace_fail_closed() {
        let mut container = bare_container();
        container.settings.memory_limit = Some(MemoryLimit::Bytes(
            NonZeroU64::new(i64::MAX as u64 + 1).unwrap(),
        ));
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidContainerSetting
        );
        let mut container = bare_container();
        container.settings.ulimits = vec![Ulimit {
            name: ContainerToken::new(b"nofile".to_vec()).unwrap(),
            soft: UlimitValue::Value(2048),
            hard: UlimitValue::Value(1024),
        }];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidContainerSetting
        );
        let mut container = bare_container();
        container.settings.userns_mode = Some(UserNamespaceMode::Host);
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let daemon = facts(49, DaemonMode::Rootful, &[Capability::StandaloneContainer]);
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::UserNamespace,
                capability: Capability::UserNamespace,
            }
        );
    }

    #[test]
    fn container_setting_constructors_and_duplicate_fields_reject_bad_intent() {
        assert_eq!(
            PortPublication::published(NonZeroU16::new(80).unwrap(), Protocol::Tcp, vec![])
                .unwrap_err(),
            IntentError::InvalidPort
        );
        assert_eq!(
            ContainerHostname::new(b"host:bad".to_vec()).unwrap_err(),
            IntentError::InvalidContainerHostname
        );
        assert_eq!(
            Mount::tmpfs(
                b"/tmp".to_vec(),
                false,
                TmpfsOptions {
                    size_bytes: None,
                    mode: Some(0o10000)
                },
            )
            .unwrap_err(),
            IntentError::InvalidMount
        );
        let mut container = bare_container();
        container.command = ImageCommand::Exec(vec![]);
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidArgument
        );
        let mut container = bare_container();
        container.settings.labels = vec![
            ContainerLabel::new(b"private".to_vec(), b"one".to_vec()).unwrap(),
            ContainerLabel::new(b"private".to_vec(), b"two".to_vec()).unwrap(),
        ];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::DuplicateContainerLabel
        );
    }

    #[test]
    fn security_and_ulimit_contradictions_are_rejected() {
        let mut container = bare_container();
        container.settings.security_options = vec![
            SecurityOption::NoNewPrivileges(true),
            SecurityOption::NoNewPrivileges(false),
        ];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::DuplicateContainerSetting
        );
        let mut container = bare_container();
        container.settings.ulimits = vec![Ulimit {
            name: ContainerToken::new(b"nofile".to_vec()).unwrap(),
            soft: UlimitValue::Unlimited,
            hard: UlimitValue::Value(1024),
        }];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidContainerSetting
        );
        let mut container = bare_container();
        container.settings.ulimits = vec![Ulimit {
            name: ContainerToken::new(b"nofile".to_vec()).unwrap(),
            soft: UlimitValue::Value(1024),
            hard: UlimitValue::Unlimited,
        }];
        TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
    }

    #[test]
    fn named_runtime_options_need_their_own_facts_and_unknown_keys_fail_closed() {
        let mut container = bare_container();
        container.settings.log_config = Some(LogConfig {
            driver: LogDriver::JsonFile,
            options: vec![ContainerLabel::new(b"max-size".to_vec(), b"10m".to_vec()).unwrap()],
        });
        let intent =
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap();
        let daemon = facts(
            49,
            DaemonMode::Rootful,
            &[Capability::StandaloneContainer, Capability::LogConfig],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        assert_eq!(
            DockerPlanner.plan(&intent, &capabilities).unwrap_err(),
            PlanningError::MissingCapability {
                resource: ResourceRef::new(1),
                field: TargetField::LogOptionMaxSize,
                capability: Capability::LogOptionMaxSize,
            }
        );
        let daemon = facts(
            49,
            DaemonMode::Rootful,
            &[
                Capability::StandaloneContainer,
                Capability::LogConfig,
                Capability::LogOptionMaxSize,
            ],
        );
        let capabilities = ValidatedCapabilities::new(&daemon).unwrap();
        DockerPlanner.plan(&intent, &capabilities).unwrap();

        let mut container = bare_container();
        container.settings.log_config = Some(LogConfig {
            driver: LogDriver::JsonFile,
            options: vec![ContainerLabel::new(b"max-file".to_vec(), b"3".to_vec()).unwrap()],
        });
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidContainerSetting
        );
        let mut container = bare_container();
        container.settings.cap_add = vec![ContainerToken::new(b"SYS_ADMIN".to_vec()).unwrap()];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidContainerSetting
        );
        let mut container = bare_container();
        container.settings.ulimits = vec![Ulimit {
            name: ContainerToken::new(b"nproc".to_vec()).unwrap(),
            soft: UlimitValue::Value(100),
            hard: UlimitValue::Value(200),
        }];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidContainerSetting
        );
        let mut container = bare_container();
        container.settings.sysctls = vec![
            ContainerLabel::new(b"net.ipv4.conf.all.forwarding".to_vec(), b"1".to_vec()).unwrap(),
        ];
        assert_eq!(
            TargetIntent::new(vec![TargetResource::Container(Box::new(container))]).unwrap_err(),
            IntentError::InvalidContainerSetting
        );
    }
}
