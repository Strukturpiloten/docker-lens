# ADR 0060: ShmSize and supplementary groups raw-source projection

Status: test source implementation. Fresh four-lane qualification and reviewed
catalogue selection are pending.

The [standalone migration ledger](../standalone-migration-ledger.md) calls for
typed `HostConfig.ShmSize` and `HostConfig.GroupAdd` with verified effects.
Each capability has one required shape in `NativeCapabilityShape`. The current
native fixture sets cover those two singleton groups within the following
finite scope.

| Raw capability | Exact required shape | Verified fixture scope |
| --- | --- | --- |
| `ShmSize` | `ShmSize` | Omission as an observed control, explicit 1 MiB and 2 MiB, independent CLI and rendered cases, exact configured and decoded bytes, distinct private IPC namespaces, retained canaries and bounded native tmpfs saturation. |
| `SupplementaryGroups` | `SupplementaryGroups` | Omitted, one numeric group and a pair, independently authored CLI and rendered cases, effective nonroot PID1 groups, zero effective capabilities and the exact matrix of permitted and denied file writes. |

[ShmSize](../native-shm-size-contract.md) and
[supplementary groups](../native-supplementary-groups-contract.md) retain their
private v1 proofs. The emitter invokes both existing strict readers with the
independently supplied lane, candidate, backend and ownership context.
It requires their exact closed results with empty capability admission and
false catalogue admission. Missing, stale, partial or failed effect and cleanup
evidence refuses the whole manifest. The ordinary suite still requires both
readers at invocations 24 and 25 even when evidence emission is disabled.

The current raw manifest requires
`shm_size_supplementary_groups_projection_contract` set to
`shm-size-supplementary-groups-native-source-v1`, both ordered singletons,
and their exact scoped outcomes with `source_admission: raw_source_only` and
`catalogue_admission: unadmitted`. It carries no private receipt details.
With the earlier resolver, lifecycle and health groups, the raw maps contain
40 groups and 64 shapes on Debian and 42 groups and 68 shapes on upstream.
The historical reviewed schema root, compiled catalogue and all historical
artifacts keep their existing contracts.

The observed shared-memory default establishes the omission control for those
fixtures. Explicit zero and other IPC modes require separate evidence.
Named supplementary groups, authored clearing, image account resolution and
host GID mappings are outside the measured numeric nonroot cases. Those
boundaries remain relevant to the broader migration ledger.

The 19-argument emitter, 32 native invocations, deadlines, ownership, runtime
policy and operational pins remain as reviewed. Exact-candidate native results,
whole-lane cleanup, source and artifact authentication, and independent
review are required before catalogue selection or downstream acceptance.
