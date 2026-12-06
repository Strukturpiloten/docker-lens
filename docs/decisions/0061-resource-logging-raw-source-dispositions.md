# ADR 0061: Project finite resource, device and logging fixture dispositions

Status: later source contract for independent review. Exact-current native
qualification and catalogue decisions remain separate.

## Decision

After the existing held-file readers validate the exact independently supplied
candidate, lane, version, mode, owner and context, the emitter adds the closed
`resource_logging_source` and `device_mapping_source` sections to the current
raw lane manifest. Both carry `source_admission: raw_source_only` and
`catalogue_admission: unadmitted`.

### Resource and logging section

`resource_logging_source` has contract `resource-logging-native-source-v2`
and contains the following four sections.

- Memory retains separate omitted, explicit zero and finite 64 MiB cases.
  The two no-leaf-cap controls completed the bounded write. The finite case
  requires the leaf pressure, bound child victim and matching Engine OOM
  evidence specified in [ADR 0048](0048-inner-memory-native-source-proof.md).
- PIDs retains finite 16 leaf enforcement and reuse, finite 64 higher
  capacity and reuse, and explicit unlimited CREATE's observed null with
  higher capacity and reuse. Null denotes the observation of the owned
  fixture, without an inverse mapping to authored intent.
  [ADR 0044](0044-typed-pids-source-and-proof-v2.md) ·
  [ADR 0052](0052-controlled-pids-create-observations.md)
- Nofile retains the finite 64/128 and 128/128 EMFILE cases and the two
  independently verified unlimited-case outcomes. Each unlimited case has
  its own closed choice of exact effect, finite kernel normalization or
  specific nofile START refusal. The reader supplies the label after the
  original case agreement, accounting and cleanup predicates pass. The
  numeric normalization and captured diagnostic remain private. The
  immediate CLI still uses the original invocation and status-only result.
  [ADR 0045](0045-canonical-nofile-source-integration.md) ·
  [ADR 0056](0056-nofile-case-bridge-proof-schema-2.md)
- Logging binds private schema 2 `logging-v2.json`. The eleven ordered slots
  retain the three original CLI/rendered pairs for json-file `1m`,
  local and none. Five added slots cover omission on both roles and rendered
  explicit empty options, `max-size=64k` and `max-size=1g`. The omitted pair
  requires a separate pre-create observation of the daemon's json-file
  default and exact empty effective options before start and after wait.
  The producer keeps authored omission distinct from explicit empty
  configuration. Each slot checks exact configured retention and the
  prescribed one-shot logs result. [Logging contract](../native-logging-contract.md)

The logging subsection carries `contract: logging-v2` and seven closed labels.
`json_file_omitted` records `default_configured_and_canary_read`.
`json_file_empty`, `json_file_max_size_64k`, `json_file_max_size_1m`,
`json_file_max_size_1g` and `local` record `configured_and_canary_read`.
`none` records `configured_and_read_refused`. The sizes denote exact
configured strings. Rotation, size enforcement, durability, other drivers
and broad daemon default behavior remain outside the fixture.

For reviewed target planning, memory requires its existing capability and
accepts only explicit zero or 64 MiB. Logging keeps its driver and option
capability checks. Only json-file accepts options, and its reviewed
`max-size` values are the exact strings `64k`, `1m` and `1g`. Omitted fields
stay omitted. These additional planning checks apply to resolved reviewed
profiles. Intent validation and observed capability planning keep their
existing contracts. Catalogue selection remains separate.

### Device mapping section

[ADR 0066](0066-device-mapping-release-deferral.md) adds a separate current
raw outcome for the exact upstream rootless paired refusal. The following
positive field and proof shape remain compatible with historical evidence.

`device_mapping_source` has contract `device-mapping-v1`, scope
`owned_dev_null_read_mapping_only` and outcome
`configured_read_permission_and_held_character_fd_eof`. The two owned
CLI/rendered cases verify `/dev/null:/dev/native-null:r`, exact configured
read permission, nonsymlink character identity and zero bytes at EOF through
a held descriptor. That scope leaves writes, device creation, other devices
and general enforcement outside the fixture.
[Device mapping contract](../native-device-mapping-contract.md)

## Relationship to earlier decisions

- [ADR 0050](0050-logging-native-source-proof.md) defines the six original
  controls in **Decision**. This decision adds five slots within the same
  logging invocation and owner. It extends **Actual outcome and closed
  refusal** only with the measured json-file default for the omitted pair.
  In **Custody, budgets and acceptance**, it replaces private schema 1
  `logging-v1` for current runs with private schema 2 `logging-v2` and
  extends the public-field restriction only for the closed raw logging
  subsection above.
- [ADR 0047](0047-device-mapping-native-source-proof.md) restricts public
  schema change in **Decision** and keeps device data private in **Boundaries
  and verification**. This decision extends only those clauses to permit the
  fixed `device_mapping_source` disposition after the same
  `device-mapping-v1` reader succeeds. The existing private device proof
  still owns the case and all supporting measurements.

## Custody and qualification

The lane envelope still binds the profile and uses the existing 19-argument
emitter. Readers keep private custody and the existing file modes.
The immediate readers are mandatory even without emission. The emitter
revalidates their independently bound inputs and non-admitting result.
The projections contain only closed case and outcome labels. Runtime IDs,
paths, streams, canaries, kernel samples and diagnostic text stay in private
custody. Unknown, incomplete or stale proof refuses emission. The historical
reviewed schema root and records retain their existing contract.

The canonical 32 invocations retain eleven delegated owners and the existing
budgets, deadlines, pins and cleanup contracts. These two sections add no
entries to `capability_outcome` or `admitted_shapes` and grant no compiled
catalogue admission. A refusal or normalization label describes its measured
fixture only. Exact-candidate four-lane qualification, measured resource fit
and verified cleanup remain pending. A separate independent catalogue decision
requires the genuine exact-profile receipts.
