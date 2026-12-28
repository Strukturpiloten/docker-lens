# Changelog

## Unreleased

## [0.2.0]

### Consumer changes

- Read bounded Docker Engine observations using explicitly selected container
  IDs, names, prefixes or labels, network IDs, and volume names. The decoder
  preserves request-bound identities, selected roots, runtime settings,
  network membership and IPAM, and volume configuration. Engine observations
  do not establish who authored the configuration.
- Plan standalone container settings, multiple network attachments, and
  external network and volume prerequisites as inert data. Review the
  [complete artifact](docs/complete-artifact.md) to retain its prerequisite and
  operation ordering. Request-only bytes omit the prerequisites.
- Target intent accepts authored finite `MemoryLimit::Bytes` values from 6 MiB
  through `i64::MAX` bytes, inclusive. Out-of-range values return
  `IntentError::InvalidContainerSetting`. Omission leaves `HostConfig.Memory`
  unset. Planning an explicit memory limit requires `Capability::MemoryLimit`.
  Both active reviewed profiles withhold `MemoryLimit`. Native selector 30 uses
  64 MiB for its finite controls. Where the capability is available,
  `MemoryLimit::Unlimited` renders `HostConfig.Memory` as zero.
- Debian 11 Engine profiles are retired for 0.2.0. The active profiles are
  upstream Engine 29.8.1 rootful and rootless.
- Device mappings are deferred from 0.2.0. The product capability catalogue
  withholds `DeviceMappings`. Follow
  [issue #344](https://github.com/Strukturpiloten/docker-lens/issues/344)
  for future support.
- Finite rootless PIDs settings require `Capability::PidsLimit`, which both
  active reviewed profiles withhold. Where the capability is admitted, rendering
  a finite limit adds a typed unresolved destination prerequisite. Use
  `RenderedArtifact::destination_pids_prerequisites()` and assess against a
  caller-selected destination capture. Compatible reported metadata leaves
  delegation and enforcement unverified. See the
  [destination contract](docs/destination-pids-prerequisite.md).
- For callers of the development logging API, `json-file` `max-size` now
  rejects a leading plus sign and sizes that either Engine would round or
  overflow. Write `1m` for `+1m`. Use decimal digits followed by `k`, `m`
  or `g`. After decimal scaling, the byte count must be positive, fit in a
  signed 64-bit integer, and be exactly representable in binary64. See the
  [logging size contract](docs/native-logging-contract.md#authored-max-size-validation).
- In the development container API, an `ExtraHosts` list that assigns different
  addresses to case variants of the same hostname now returns
  `IntentError::DuplicateContainerSetting`. Use a distinct hostname for each
  such mapping.
- Rust 1.98.1 is the minimum, up from 1.85.0. The exact `serde_json`
  requirement changes from `=1.0.149` to `=1.0.157`. If your manifest excludes
  1.0.157, update its constraint and regenerate the lockfile.

### Migrating Rust consumers from 0.1.0

| Changed contract | Migration |
| --- | --- |
| Additional fields on public structs | Supply `Operation.action` with `Create` or `RequireExisting` as appropriate. Give `ContainerIntent` explicit `settings` and `networks`. Update hand-built `DecodedInventory`, `ContainerObservation`, `NetworkAttachment`, `NetworkObservation`, `VolumeObservation` and `MountObservation` literals for the new fields. Prefer decoded observations and retain missing facts when constructing test inputs. |
| Resource support on decoded versions | Use the decoder for captured reports. When constructing `DecodedVersion` by hand, set the new `resource_support` field using the same observation ID as the inventory and daemon facts. |
| Enum numeric casts | Numeric cast values changed on the fieldless enums `Capability`, `IntentError` and `TargetField`. Map named variants explicitly when assigning application values. Decode stored old ordinals using the 0.1.0 mapping before migrating data. |
| Network resource shape | Construct and match `TargetResource::Network(NetworkIntent)`. Provide its role and `NetworkSource::Create` or `NetworkSource::External`. Review an external network as a destination prerequisite. |
| Volume resource labels | Supply `labels` when constructing `TargetResource::Volume`, using an empty vector when none are authored. Match the field when you need it or use `..`. |
| New variants on exhaustive enums | Update matches on `Selector`, `MountSource`, `Capability`, `TargetField`, `FieldPath`, `TargetResource`, `AcquisitionError`, `IntentError` and `PlanningError`. In particular, handle `ExternalVolume` as an existing-resource requirement and `Tmpfs` as a separate mount source. |
| Healthcheck accessor | Replace `target::Healthcheck::command()` with `target::Healthcheck::test()`. Match `HealthTest::Exec`, `Shell` and `Disabled`; only the exec form is an argument vector. |
| Container network field | Replace `ContainerIntent.network` with `networks`, a collection of `NetworkAttachmentIntent` values. Preserve each attachment's identity, aliases and requested addresses. |
| Container ports | Convert each fixed `PortBinding` with `PortPublication::from` to preserve its port numbers and protocol with an unspecified host IP. |
| Container entrypoint and command | Use `ImageCommand::Inherit` for the previous `None` and `ImageCommand::Exec` for the previous argument vector. |

The published 0.1.0 API had no resource-support types. If your application
already retains memory and swap reports, carry their values, availability, and
origin into the new field. Start with
`ResourceSupportObservation::missing(observation_id)` if you have no reports.
When you have only memory and swap reports, the PIDs limit and cgroup fields
can stay missing.

```rust
use docker_lens::{
    observation::Observed,
    resource_support::ResourceSupportObservation,
    version::ObservationId,
};

fn resource_support(
    observation_id: ObservationId,
    memory_limit: Observed<bool>,
    swap_limit: Observed<bool>,
) -> ResourceSupportObservation {
    ResourceSupportObservation {
        memory_limit,
        swap_limit,
        ..ResourceSupportObservation::missing(observation_id)
    }
}
```

Use `assess(observation_id)` to interpret these reports within their scope.
Callers upgrading from an unreleased development revision that constructed
either resource-support struct must account for the new `pids_limit`,
`cgroup_driver` and `cgroup_version` fields. Prefer `assess` over constructing
`ResourceSupportAssessment` by hand. For synthetic assessments, use each
field's typed `Unknown` variant when its report is unavailable.

Native proof and failure-context sources cover configured lifecycle, identity,
network, PIDs, nofile, device, memory, capability and logging cases. Source
coverage does not qualify a candidate’s Engine lanes or a downstream
application. The exact-candidate native and downstream gates remain required.

## Development checkpoints before 0.2.0

- Project complete stop timeout, init, read-only rootfs and tmpfs groups into
  raw lane evidence. Project health start interval only on upstream lanes,
  retaining the exact Debian negative and the existing reviewed catalogue.
- Project disabled health in current raw lane evidence after both roles
  retain the explicit `NONE` configuration and pass the same-start,
  health-state and sentinel controls. Validate the combined raw receipt
  separately from reviewed evidence.

- Refine test-only PIDs matching failures through a closed 73-site observation
and report finite nofile stderr-capture availability reasons. Preserve legacy marker
acceptance, work/cleanup diagnostic separation, guards, budgets and successful proofs;
source diagnostics grant no capability or native acceptance.
- Validate authored finite container memory as exact bytes from 6 MiB through
signed maximum; reject smaller positive limits and overflow without rounding.
Omitted memory stays distinct from explicit unlimited/zero; requested memory
remains separately capability-gated, and observed source values stay unchanged. This restores an unmerged target
validation correction, not native memory enforcement or capability admission.

- Add bounded discovery and explicit selection by canonical container or
  network ID, volume name, container name, name prefix, or label. Captures retain
  opaque selected-root references and reasons; discovery can return protected
  list metadata without inspecting containers.

- Expand protected typed container runtime, mount, network and IPAM observations,
  including request-bound container and network identities and active endpoint
  membership. These are snapshot evidence, not proof of authored ownership.

- Add capability-gated standalone `ContainerSettings` and typed network intent
  and attachments, including bridge, internal and external networks, IPAM,
  aliases and static addresses. Unsupported shapes and profiles fail closed;
  planning and rendering remain inert.

- Represent existing named volumes as explicit prerequisites, and preserve
  protected labels for newly created volumes. Consumers must review complete
  artifact obligations; an external volume is not implicitly created.

- Update public struct and enum construction for the expanded model: supply
  `ContainerIntent.settings` and typed networks, use the
  `TargetResource::Network` tuple form and volume labels, and account for
  `DecodedInventory` provenance fields and `DecodedVersion.resource_support`.

- Extend the test-only PIDs27 source to validate domain, domain-threaded and
  threaded cgroup roles, local leader membership and typed ancestor chains.
  Its private `pids-v2` proof carries the observed types and is checked by
  independent readers; root framing and worker/controller protocols remain v1.
  The source outcome remains unadmitted. Fresh exact-candidate four-lane PIDs27
  qualification and cleanup, nofile28, and consumer acceptance remain pending.

- Select the independently reviewed guarded CommandClear source cohort for
  candidate rehearsal on the four exact profiles. It requires an explicit Exec
  entrypoint; EntrypointClear remains withheld. Fresh final-candidate native
  and consumer gates remain required before production admission or release.

- Align the exact JSON parser dependency with the current reviewed consumer
  graph at `serde_json =1.0.154`. Keep registry integrity and require fresh native
  qualification; this dependency change adds no capability or release admission.

- Prepare the preserved nofile producer, strict reader and custody controls as
  registered test-only source. Keep default private proofs at16KiB and allow
  only the explicit bounded nofile path up to512KiB. Do not invoke canonical28
  before unresolved PIDs27, emit a public nofile result or admit a capability.

- Recover preserved ShmSize, numeric supplementary-group DAC and diagonal
  kernel-setting proofs as mandatory calls 24–26 with separate owner scopes,
  strict post-call/emitter readers and selected-backend accounting. Preserve
  existing first 23 calls, #125 API, maintained profile policy and original
  resource/deadline/cleanup bounds. Add only closed unadmitted observations;
  PIDs/nofile, fresh native qualification and milestone completion remain due.

- Decode `/info` PIDs limit, cgroup driver and cgroup version as independently
  available observation-scoped reports. Missing, null, empty and redacted values
  remain distinct; malformed present types fail with value-free errors. Public
  `ResourceSupportObservation` struct literals must supply the added fields or
  use `missing(observation_id)`.

- Recover the inert finite-rootless-PIDs destination obligation. Complete
  artifacts retain schema-4 prerequisites;
  pure destination assessment remains delegation/enforcement-unverified.
  Preserve existing capability gates, request bytes and schema 1/2/3 output when
  the new obligation is absent. No native or catalogue admission is implied.

- Maintain the scoped per-job GitHub-runner AppArmor userns profile for the owned
  outer-Docker upstream-rootless fixture in the three existing native workflows.
  Require exact task label/custody and proven profile removal after the complete
  native sequence before ordinary evidence and success; failures and cancellation
  remain failures. Preserve local-host policy, other lanes, budgets and historical
  experimental evidence. Fresh candidate validation remains required; no
  cgroup/PIDs authority, capability admission or release is claimed.

- Recover command/entrypoint-clear as mandatory invocation 23 after hostname's
  strict reader, outside both lifecycle cleanup-token scopes. Retain nonempty
  image defaults, four paired process effects and dedicated once-only cleanup;
  reuse selected-backend snapshot charging and original limits. Require the
  complete private proof in the harness and emitter, projecting only a closed
  unadmitted observation at that checkpoint. ADRs 0036 and 0037 subsequently
  selected the guarded CommandClear source cohort described above; fresh
  qualification remains pending.
- Recover the committed hostname producer and strict private reader as mandatory
  invocation 22, with independent harness/emitter validation and a separate
  one-child cleanup-owner scope. Preserve all first 21 requirements, budgets,
  backend accounting and experimental non-acceptance. Only a closed unadmitted
  observation is emitted; no hostname capability, raw shape-map or catalogue
  admission is added at that checkpoint. Calls 24–27 have since been recovered
  as source; fresh qualification, nofile28 and consumer gates remain pending.
- Recover the preserved health-interval configuration boundary and lifecycle
  default/zero effects as mandatory calls 20 and 21, with strict private proof
  validation and closed unadmitted observations. Preserve the original nineteen,
  current topology/diagnostics/pins/cleanup and experimental non-acceptance.
  The full preserved 28-call inventory and exact-candidate qualification remain
  pending; this stage adds no raw capability or catalogue admission.

- Raise the minimum supported Rust version from 1.85.0 to 1.98.1, matching the
  pinned development toolchain. Consumers must upgrade Rust before building.
- Select ADR 0019's authenticated configured stop-signal source cohort for
  candidate rehearsal only: add the complete StopSignal singleton while retaining
  every prior group and historical byte, at Debian 30 capabilities/47 shapes and
  upstream 31/49. Preserve absent-field rendering, Debian IPv6 negatives,
  HealthStartInterval withholding and unverified SELinux obligations. Fresh
  final-candidate complete/sixteen-test four-lane and all actual volume/bind/
  desired-external consumer gates still block ready/merge/main admission/release;
  no application or native-final-candidate qualification is claimed.

- Implement a separate `stop-signal-v1` source-proof producer, strict private
  validator and mandatory native-harness check for CLI/rendered symbolic TERM/INT
  PID1 trap effects. Preserve historical health proof, borrowed BusyBox identity
  and historical admission. Offline definitions do not establish native support;
  ADR 0019 separately selects independently authenticated source evidence for
  candidate rehearsal, with fresh final-candidate and consumer gates still pending.

- Project the first bounded bind-test panic location before cleanup, preserving
  causal stage and nonzero failure. Suppress later aggregate sites and private
  messages; emit a fixed unavailable result when no causal location exists.
  This is diagnostic instrumentation, not an underlying native-behavior fix.

- Select ADR 0018's authenticated external-network source cohort for candidate
  rehearsal: Debian 29 capabilities/46 shapes and upstream 30/48. Admit only
  the complete external Internal false/true group beyond the prior groups;
  preserve None, inert schemas 1/2/3, snapshot boundaries and all historical bytes.
  Fresh final-candidate complete/native and actual volume/bind consumer gates
  remain required before ready/merge; no application or release claim follows.

- Wire the separate external-network Internal source proof as the fifteenth
  canonical native test; require strict private proof before projecting its
  complete false/true raw group. Preserve emitter arguments, sealed admission
  and historical evidence. ADR 0018 separately selects the reviewed source group;
  fresh final-candidate execution remains required.

- Add capability-unadmitted external-network internal expectations and conditional
  complete-artifact schema 3. Preserve absent/default schemas and request bytes;
  add pure observation-scoped snapshot matching with closed failures and no I/O.
  ADR 0018 separately admits reviewed source evidence for candidate rehearsal.

- Reject dollar-bearing image references with the existing value-free invalid-image
  error, without interpolation or environment reads. Explicit image bytes remain
  unchanged; no native capability, request schema, or compatibility claim is added.

- Select ADR 0016's coherent reviewed source cohort for pre-merge rehearsal:
  Debian 28 capabilities/44 shapes and upstream 29/46, with IPv6 ports
  upstream-only. Preserve historical evidence; fresh final-candidate gates,
  all six authored-fixture volume rehearsals and actual Nextcloud/Supabase
  bind-consumer review still gate merge/main/release.
- Admit complete shared/private read-only and read-write bind configured-retention
  groups. Schema-2 prerequisites preserve protected container association,
  source-review obligations and unverified SELinux conditions; ordinary schema-1
  and request representations remain unchanged. This does not claim relabel effects
  or complete application acceptance.
- Select the separately reviewed #88 parameterized identity source cohort:
  exactly sixteen capabilities and twenty-six shapes on four exact profiles,
  adding only user and working-directory singleton groups. Preserve all prior
  evidence bytes, unsupported groups and protected diagnostics. ADR 0014
  requires fresh final-candidate native/complete gates and the retained six
  authored-fixture volume-only consumer rehearsal before merge/main/release;
  source evidence is not arbitrary-image startup or application acceptance.
- Extend the separate native identity proof to ten independent CLI/renderer
  pairs, non-default named principals, new-directory creation and attributed
  account/path failures. Validate a bounded private v2 contract before mapping
  the two singleton raw identity groups; preserve historical v1 non-admission
  evidence and the reviewed catalogue. Fresh exact-source four-lane proof and
  independently reviewed capability admission remain pending.
- Reject malformed authored user/group selectors using canonical bounded IDs
  and portable ASCII names, and require single principals for supplementary
  groups. Preserve protected errors and shared absolute-path behavior. This
  intentional syntax tightening does not admit any new native capability;
  expanded parameterized proof and exact-profile admission remain pending.
- Prepare the bounded #49 candidate label cohort from independently reviewed
  #70 source evidence for pre-merge volume-only consumer rehearsal. ADR 0012
  explicitly supersedes ADR 0010's sequencing only; production merge/main/release
  still require fresh exact-final-candidate four-lane native proof, independently
  reviewed six-authored-fixture consumer rehearsal and complete gates. No
  labelled-volume release, application acceptance or full migration is claimed.
- Keep Linux Unix-socket acquisition waiting on a full listener queue until
  its bounded deadline or caller cancellation, rather than misclassifying
  socket2 timeout polling's disconnected-socket hangup as terminal I/O failure.
  Retry with fresh nonblocking sockets and bounded backoff; restore blocking
  only after successful connection. Preserve other Unix transport behavior,
  terminal I/O failures, HTTP framing, privacy, budgets and the public API.
  Add independent saturated-queue, cancellation, refusal and delayed-drain
  HTTP controls; these are not Engine compatibility or peer-authentication claims.
- Admit only the reviewed #68 external-volume, external-network and internal
  bridge singleton groups on the four exact profiles, preserving historical
  evidence. At that checkpoint volume labels and other topology/runtime groups remained unadmitted;
  final-candidate native gates and consumer milestones remain separate.
- Define three bounded prerequisite groups for future raw native evidence after
  complete validated volume, volume-label and network proofs. This does not
  admit reviewed catalogue capabilities; fresh four-lane runs, independent
  review and the required consumer gates remain pending.
- Preserve observation-scoped `/info` memory and swap support reports as
  independently available typed fields. Pure assessment distinguishes reported
  unavailable, reported available but unverified, and unknown without granting
  target capabilities or proving resource enforcement.
- Define an independent native source assertion against the existing direct
  `/info` oracle and a closed non-admission evidence marker. This adds no request
  or capability; passing native runs and independent review remain required.
