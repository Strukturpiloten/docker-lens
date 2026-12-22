# Architecture decisions

- [0070: Upstream native qualification profiles](0070-upstream-profile-qualification.md)
  selects two active profiles and preserves historical evidence.

Durable native boundaries and evidence/admission contracts:

- [0001: Native boundaries](0001-native-boundaries.md)
- [0002: Capture and offline target profiles](0002-capture-and-offline-target-profiles.md)
- [0003: Inert standalone targets](0003-inert-standalone-targets.md)
- [0004: Maintained native Engine images](0004-maintained-native-engine-images.md)
  Active profile scope follows [ADR 0070](0070-upstream-profile-qualification.md).
- [0005: Standalone migration checkpoint](0005-standalone-migration-checkpoint.md)
- [0006: Typed standalone networks](0006-typed-standalone-networks.md)
- [0007: Typed standalone containers](0007-typed-standalone-containers.md)
- [0008: External volume prerequisites](0008-external-volume-prerequisites.md)
- [0009: Complete inert artifact](0009-complete-inert-artifact.md)
- [0010: Created volume labels](0010-created-volume-labels.md)
- [0011: Network membership observation](0011-network-membership-observation.md)
- [0012: Candidate volume-label admission](0012-candidate-volume-label-admission.md)
- [0013: Parameterized container identity](0013-parameterized-container-identity.md)
- [0014: Reviewed identity cohort](0014-reviewed-identity-cohort.md)
- [0015: Bind-relabel intent](0015-bind-relabel-intent.md)
- [0016: Reviewed application cohort](0016-reviewed-application-cohort.md)
- [0017: External-network internal expectation](0017-external-network-internal-expectation.md)
- [0018: Reviewed external-network cohort](0018-reviewed-external-network-cohort.md)
- [0019: Reviewed configured stop-signal cohort](0019-reviewed-stop-signal-cohort.md)
- [0020: Seed trusted shared validation policy](0020-trusted-shared-validation-policy.md)

ADR 0019 selects only the complete StopSignal singleton beyond ADR 0018's
retained groups for candidate rehearsal. ADR 0017's None/false/true, conditional
schema-3 and pure snapshot boundaries remain; fresh final-candidate sixteen-test
native and actual consumer gates still block ready/merge/main admission and
release. Historical evidence and earlier obligations are preserved.

- [0021: Seed the trusted shared reader](0021-shared-automation-bootstrap.md)
- [0022: Shared development automation](0022-shared-development-automation.md)

- [0023: Development and published API checks](0023-development-and-published-api-checks.md)
  Active profile scope follows [ADR 0070](0070-upstream-profile-qualification.md).
- [0024: Protected DockerLens crate publication](0024-protected-crate-publication.md)
