# ADR 0058: Disabled health raw-source projection

Status: implementation contract for test-only source evidence. Four-lane qualification and
reviewed catalogue selection are pending.

## Context

The [core migration ledger](../standalone-migration-ledger.md) requires preserving
the explicit Docker `Config.Healthcheck.Test=["NONE"]` branch. The current native
health invocation already exercises an independent CLI `--no-healthcheck` oracle
and the ordinary typed renderer against the same owned image with an inherited
failing shell health check. [ADR 0016](0016-reviewed-application-cohort.md)
selected a historical catalogue cohort that excludes disabled health.

## Decision

Version the private proof as `health-metadata-v2`. Preserve the existing four
cases, ordered roles, pin and lane bindings, work budget, deadline, reservations
and cleanup. Record the observed singleton `["NONE"]` from the exact inspect
result for each disabled role. Both reads bind the same started process and
require a running container with no health state and no health sentinel. The
inherited case continues to prove the sentinel can actually be created by the
health command. Neither an inherited omission nor a different health test can
stand for explicit disable.

After the independent reader validates the complete fresh private proof,
`health-disabled-native-source-v1` associates exactly `HealthDisabled` with
`DisabledHealthcheck` in the raw lane maps. Its closed outcome records
`source_admission=raw_source_only` and `catalogue_admission=unadmitted`. The
emitter requires an explicit expected projection version and exact matching maps.
Older private proofs and raw records cannot supply the new group. No private
health command, timestamps, role IDs or sentinel paths enter this projection.

## Consequences

The full current raw receipt validates under `$defs.current_native_lane_manifest`
in [the evidence schema](../native-evidence.schema.json). It combines the
ADR 0057 lifecycle groups with the health singleton and guarded CommandClear,
for 36 capabilities/58 shapes on Debian and 38/62 upstream. The schema root
still describes the historical reviewed envelope. Validating a raw receipt
does not attest execution, cleanup or review.

The canonical suite still has 32 native invocations. The projection preserves
ADR 0016's admitted cohort and historical records, and it changes no public
library API, renderer, dependency or operational pin. DockerLens must pass
complete exact-source validation and all four genuine lanes with verified
cleanup and aggregate, followed by separate independent catalogue review.
