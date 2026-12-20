//! Native Docker Engine contracts.
//!
//! This crate reads a bounded explicit Unix-socket endpoint, decodes protected
//! captures, and plans inert standalone targets. It never applies a plan.
//! Native conformance evidence is required before a release can pass.
//!
//! The public contract can be assembled without contacting a daemon:
//!
//! ```
//! use docker_lens::acquisition::{Endpoint, Limits, NativeId, Selector};
//! use docker_lens::observation::ResourceRef;
//! use docker_lens::target::{ContainerIntent, ContainerSettings, ImageCommand, ImageReference, TargetIdentity, TargetIntent, TargetResource};
//! use std::time::Duration;
//!
//! let endpoint = Endpoint::unix_socket("/run/user/1000/docker.sock".into());
//! let selector = Selector::ContainerIds(vec![NativeId::new("example-id".into()).unwrap()]);
//! let limits = Limits {
//!     max_requests: 8, max_selected_resources: 2, max_expansions: 2,
//!     max_response_bytes: 1024, max_total_bytes: 4096,
//!     max_elapsed: Duration::from_secs(5),
//! }.validate().unwrap();
//! let intent = TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
//!     reference: ResourceRef::new(1),
//!     identity: TargetIdentity::new(b"example".to_vec()).unwrap(),
//!     image: ImageReference::new(b"example:1".to_vec()).unwrap(),
//!     environment: vec![],
//!     ports: vec![],
//!     mounts: vec![],
//!     networks: vec![],
//!     entrypoint: ImageCommand::Inherit,
//!     command: ImageCommand::Inherit,
//!     healthcheck: None,
//!     restart: None,
//!     settings: ContainerSettings::default(),
//! }))]).unwrap();
//! assert!(endpoint.path().is_absolute());
//! assert!(matches!(selector, Selector::ContainerIds(_)));
//! assert_eq!(limits.max_requests, 8);
//! assert_eq!(intent.resources().len(), 1);
//! ```

#![forbid(unsafe_code)]

pub mod acquisition;
pub mod decoder;
pub mod evidence;
pub mod finding;
pub mod observation;
pub mod resource_support;
pub mod target;
pub mod version;

mod reviewed_catalog;

// Only the crate's own test build can construct observed positive capabilities.
// The ignored live test runs by exact name in the isolated native harness.
#[cfg(test)]
mod native_bind_relabel_tests;
#[cfg(test)]
mod native_daemon_uid;
#[cfg(test)]
mod native_external_network_tests;
#[cfg(test)]
mod native_health_metadata_tests;
#[cfg(test)]
mod native_identity_tests;
#[cfg(test)]
mod native_network_attachment_tests;
#[cfg(test)]
mod native_network_tests;
#[cfg(test)]
mod native_outer_test_command;
#[cfg(test)]
mod native_port_tests;
#[cfg(test)]
mod native_target_tests;
#[cfg(test)]
mod native_volume_label_tests;
#[cfg(test)]
mod native_volume_tests;
