# ADR 0057: Project complete lifecycle groups into raw source evidence

Status: implementation contract for #122. Fresh native qualification and
independently reviewed catalogue selection remain pending.

## Exact projection

Reuse the finite projection in [PR #123](https://github.com/Strukturpiloten/docker-lens/pull/123).
Its source `a251748de3a61f9dc3d735e670ce3ea461ee0a30` passed the 21-call
[four-lane campaign](https://github.com/Strukturpiloten/docker-lens/actions/runs/39124651853/attempts/1).
That run establishes historical source semantics. The current 32-call
candidate requires fresh evidence at its own exact SHA and attempt.

After all current mandatory readers complete, add only the following ordered
groups to raw `capability_outcome` and `admitted_shapes`.

| Group | Required shapes | Lanes and complementary proof |
| --- | --- | --- |
| StopTimeout | StopTimeoutZero, StopTimeoutPositive | All four, positive TERM behavior and omitted/zero effects. |
| ContainerInit | ContainerInitTrue, ContainerInitFalse | All four, omitted/false/true and PID1 indirection only. |
| ReadOnlyRootfs | ReadOnlyRootfsTrue, ReadOnlyRootfsFalse | All four, diagonal omitted/false/true and write/EROFS. |
| TmpfsMount | TmpfsMountReadWrite, TmpfsMountReadOnly, TmpfsMountOptions | All four, the two explicit option tuples and both access modes. |
| HealthStartInterval | HealthStartIntervalZero, HealthStartIntervalPositive | Upstream rootful and rootless, positive timing, zero/default timing and configuration controls. |

Preserve the exact Debian negative in all three health observations.
`health_start_interval_not_effective_on_selected_api`, the representation
reader's exact CLI unknown-flag outcome, and
`health_start_interval_unsupported_legacy_field` cannot authorize a positive
group. Accepted unknown JSON and legacy cadence supply only the bounded
negative. An upstream success requires the exact effective, default-equivalent
and configuration outcomes. Neither API number nor omission alone selects
the mapping.

## Custody and scope

The five private readers retain their closed files, independent Engine, API,
candidate, lane, run, mode, owner and fixture context, actual effects and
cleanup checks. A partial, contradictory or stale result fails without
writing evidence. The 19-argument emitter, 32-call roster, native producers,
deadlines, cleanup owners and failure semantics stay intact. The preceding
exact check of the existing raw maps runs before the finite lifecycle
addition. Final lane success still requires outer cleanup and the fresh
aggregate.

Current lane records carry `lifecycle_source_projection_contract` with value
`lifecycle-native-source-v1`. The five existing public outcome objects carry
`admission: raw_source_only` and `catalogue_admission: unadmitted`. Their
bounded outcome vocabulary is specified by the additive
`lifecycle_source_projection` definition in the native evidence schema.
Private protocols preserve their original markers. No fixture details,
private bodies, IDs or timestamps are copied into the projection.

The lifecycle groups add four capabilities/nine shapes to each Debian raw
map and five/eleven to each upstream raw map. On the ADR 0037 canonical
baseline this produces 35/57 and 37/61, respectively. The combined projection
also includes ADR 0058's disabled health singleton, for current raw maps of
36/58 and 38/62. The compiled reviewed catalogue still selects ADR 0037 at
31/48 and 32/50. Historical raw and reviewed
records, provenance and their acceptance stay byte-exact. A subsequent
catalogue decision must bind independently reviewed original raw artifacts to
that run's tested SHA. The admission commit and final main commit require
their own exact-candidate validation and downstream evidence under ADR 0037.

Local, main Check, reviewed native dispatch and Release continue to use the
same canonical harness. BoxFerry still consumes reviewed profiles and pins.
ComposeLens, PodmanLens, QuadletLens and the website have no raw emitter
consumer. Existing Renovate extraction still owns the five image tag/digest
pairs in the unchanged coordinator. The native image group keeps updates
disabled pending reviewed replacement. No workflow, operational pin,
manager path or dependency changes.
