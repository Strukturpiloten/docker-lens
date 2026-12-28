# Verification

## Active native qualification

[ADR 0070](decisions/0070-upstream-profile-qualification.md) requires exact
upstream Engine 29.8.1 rootful and rootless qualification. Both profiles must
complete all 32 selectors, mandatory independent readers and whole-lane
cleanup. Missing or failed evidence fails the aggregate. Trusted admission,
complete, package and published API gates remain separate. Earlier four-lane
and Debian statements and receipts below describe historical checkpoints and
do not establish qualification of a changed candidate. API negotiation and
negative controls remain unchanged.

## Explicit logging source invocation 32

[ADR 0050](decisions/0050-logging-native-source-proof.md) places logging after
the capabilities reader in the 32-invocation, eleven-owner sequence. The
[logging contract](native-logging-contract.md) tests the six original
CLI/rendered json-file `1m`, local and none slots, the added omitted pair and
the rendered empty, `64k` and `1g` slots. Omission requires an independent
read of the daemon's json-file default before creation. Configured options
must match before start and after wait.

The private schema-2 `logging-v2.json` reader requires a zero container wait
status for every slot. The log read must return one exact canary line or, for
none, the exact status-1 unreadable-driver diagnostic. The reader checks the
original stream framing and 99 cleanup
captures, including both ID/name absence rounds. The immediate reader runs
without publication. The emitter repeats validation and exposes only the
finite labels in `resource_logging_source` under
`resource-logging-native-source-v2` and
[ADR 0061](decisions/0061-resource-logging-raw-source-dispositions.md).
The fresh exact-candidate run on both upstream profiles, measured byte and time
fit, and verified cleanup remain pending.

## Named capabilities private v2 evaluation

[ADR 0068](decisions/0068-named-capabilities-private-retirement.md) versions
the private selector 31 schedule and receipt for evaluation. Its immediate
reader precedes selector 32, and the emitter independently repeats validation.
Actual byte and time fit, verified cleanup and fresh exact-candidate two-profile
qualification remain pending. The public raw outcome and eligibility are
unchanged.

## Historical named capabilities source invocation 31

[ADR 0049](decisions/0049-named-capabilities-native-source-proof.md) and the
[named-capabilities contract](native-capabilities-contract.md) append eleven
idle controls after the unchanged 30/read prefix, with 32 invocations and eleven
delegated owners. Independent CLI zero/add-back and ALL/minus controls establish
transitions; the three unmodified product artifacts establish exact configured
retention and consistent namespace-local kernel state against measured defaults.
The mandatory private reader recomputes raw evidence without public projection
or admission. Complete final-source review/gates and fresh exact-candidate
time and output fit and cleanup on both 32-invocation profiles remain pending.
Logging32 follows capabilities31/read under ADR 0050.

## Inner memory source invocation 30

[ADR 0048](decisions/0048-inner-memory-native-source-proof.md) and the
[memory contract](native-memory-contract.md) append memory30 after the complete
unchanged original 29/readers, with nine delegated owners. Six CLI/rendered
omitted/finite 64 MiB/zero controls use one supervisor and one bound allocation
child, real live leaf-local pressure/victim counters, a processed OOM event before
parent release and the genuine final Engine flag. Private guest root `/` is valid;
hidden ancestors remain unobserved. Actual child 137 and supervisor-propagated
parent 137 are distinct. Swap is confined to the owned outer with Podman's
cgroup-v2 `memory.swap.max=0` setting or Docker's equal 4 GiB memory/memory-swap
limits. Baseline and every live report require actual zero at the held, bound
outer cgroup; host-wide SwapTotal may be positive. The six inner requests still
omit MemorySwap, and measured ancestor headroom remains mandatory.
[ADR 0061](decisions/0061-resource-logging-raw-source-dispositions.md) adds
finite memory case dispositions to current raw evidence after strict validation;
capability and catalogue admission remain unchanged. Complete final-source gates,
independent review and fresh execution, fit and cleanup on both upstream profiles
remain pending. Capabilities31 source follows
under ADR 0049; logging32/read follows under ADR 0050.


## Device mapping source invocation 29

[ADR 0047](decisions/0047-device-mapping-native-source-proof.md) appends the
[finite device proof](native-device-mapping-contract.md) after unchanged
PIDs27/read and nofile28/read. Both owned roles must retain exactly the
configured `/dev/null:/dev/native-null:r` mapping. A successful START requires
the held character-device descriptor read with zero bytes at EOF. On the exact
upstream rootless profile only, both roles may instead independently reproduce
the device-bind ENOENT under [ADR 0066](decisions/0066-device-mapping-release-deferral.md).
The mandatory private reader rechecks context, the paired effects or refusal,
and cleanup even without emission. The emitter repeats those checks before
projecting the fixed `device_mapping_source` outcome. Exact-candidate
two-profile evidence and measured cleanup remain required. DeviceMappings and
its BoxFerry promotion are outside 0.2.0 scope. Future support is tracked in
[issue #344](https://github.com/Strukturpiloten/docker-lens/issues/344).

## Expanded invocation 22 verification

The current [hostname/resolver contract](native-hostname-contract.md) and
[ADR 0046](decisions/0046-hostname-resolver-source-proof-v2.md) expand
invocation 22 under its existing owner. The four hostname controls and four
paired resolver fixtures retain their coverage. Two additional rendered fixtures
test independently authored, ordered DNS-only and ExtraHosts-only lists. Private
schema 2/hostname-v2.json requires both sections and the resolver-files-v2 contract. [ADR 0059](decisions/0059-resolver-raw-source-projection.md)
projects the two complete resolver groups into current raw evidence after full
proof validation. Hostname-v1, the 19-argument emitter interface and the reviewed
catalogue keep their existing contracts. [ADR 0060](decisions/0060-shm-size-supplementary-groups-raw-source-projection.md)
requires both finite ShmSize and supplementary groups singletons in the current
raw manifest after the existing strict readers succeed.
The original 29 invocation names and readers retain their order; memory30 now
appends a ninth owner scope under ADR 0048. Resolver failure can prevent reaching PIDs27.
PIDs27/read and nofile28/read must succeed before device29/read and memory30/read. Earlier qualification is not reusable;
source checks and actual combined native byte/time fit remain pending. No resolver
connectivity, IPv6-network, application-acceptance or publication claim follows.


## Canonical nofile28 verification boundary

[ADR 0045](decisions/0045-canonical-nofile-source-integration.md) preserves the
first 27 calls and immediate strict PIDs reader before one nofile child and its
mandatory 12-fact reader. The reader runs even without public evidence, and the
emitter independently repeats validation using the selected outer backend and
external context. A missing or invalid nofile proof prevents any output. The
19-argument ABI, capability maps, historical reviewed envelope, catalogue and
capability admission remain unchanged. ADR 0061 adds the two independently
validated unlimited-case dispositions to the current raw schema. Finite,
exact-unlimited, finite-normalized and specifically attributable known-ID
start-refusal outcomes remain distinct.
[ADR 0056](decisions/0056-nofile-case-bridge-proof-schema-2.md) requires schema 2 at
the same private filename and refuses stale schema 1. Independent controls bind
the default plus two owned unlimited-case bridges, all eight case/role roots,
optional membership/endpoint-ID availability and every cross-case outcome pair.
Per-bridge setup/cleanup and actual acquisition measurements reconcile under the
original global caps. Whole-map absence creates no observed endpoint or request;
captured summaries require real supporting entries. Actual counters must equal
8+N expansions/10+N GETs for N supported captured networks, with eleven the ceiling. This revision changes no public alias-rejection policy.

Focused synthetic controls exercise order, PIDs fail-fast behavior, separate
owner scope, once-bound deadline, bounded/token-free diagnostics, all four lanes
and both outer backends, reader custody/context/refusal and unchanged emission.
They do not execute a native fixture. Independent review, complete final-edit
gates, fresh exact-candidate evidence for all 32 invocations on both upstream
profiles, actual proof/time/output
fit and original lane EXIT cleanup remain required. Rootless PIDs/delegation and
hosted-runtime prerequisites are mandatory; nofile cannot be run around them.
Historical 26/27-call receipts do not qualify this changed candidate, BoxFerry
applications, release or publication.

## Typed source rollout and private proof v2

[ADR 0044](decisions/0044-typed-pids-source-and-proof-v2.md) wires actual local
leader membership, complete domain/thread-root/threaded role and parent checks,
and private proof v2 with independent Rust and Python validation. Root framing
and worker/controller protocols remain v1. The production-selected source uses
fixed-sibling topology/discovery helpers; no test provider is selectable.

The complete authored IPC transcript covers both discoveries, six mixed typed
worker chains, all 24 samples, and finalization after worker removal. Both one-
and three-task daemon models fit the unchanged budgets; these simulated kernel,
Engine and clock facts do not establish native qualification or general fitting
bounds. See the [measured envelope](native-pids-threaded-contract.md#current-typed-source-authored-envelope).
Complete final-source gates, independent review, fresh native evidence on both
upstream profiles and whole-lane cleanup remain mandatory. Rootless systemd/delegation remains a
separate prerequisite; no package release is requested yet.

## Current launcher PIDs prerequisite

The canonical launcher checks its already-queried inner cgroup metadata before
the first native invocation: cgroup v2 for all lanes, systemd for rootless, and
systemd or cgroupfs for rootful. Unavailable and malformed metadata have distinct
closed refusals, without raw query values. Refusal retains the existing EXIT
cleanup owner and cannot skip the requirement or produce successful evidence.
Rootless lanes need a systemd-backed fixture; none/v2 remains incompatible.

`tests/test_native_pids_prerequisite.py` exercises the actual launcher block
with inert query stubs, independent literal supported/refused fixtures, failed
queries with plausible output, privacy canaries and an executable EXIT trap.
It also pins the original ordered 27-call prefix and its mandatory placement before workload and
prebuild. These hermetic checks establish no delegation or enforcement. The
Rust context remains authoritative, including `PidsLimit`; complete final-source
and fresh exact-candidate qualification on both upstream profiles remain required. Run
`40517600553` failed before that context in upstream-rootful and both rootless
lanes; early metadata refusal neither explains those failures nor repairs them.

The launcher remains the canonical local/main/reviewed-PR/Release consumer.
No operational pin, dependency, download, workflow or pin location changes;
existing Renovate image extraction, ownership, grouping and approvals remain.

## Current PIDs27 source gate

A separate bounded BIND observation records a named operation escaping by
exception after bootstrap returns and through the complete pending reply. Its25
legacy worker sites retain their original records without an exception field.
Seven host-group sites refine the initial mountinfo read, mount selection,
ancestry walk, leaf files, group verification, root metadata and included nodes.
Only these new sites require a closed `e` tag for the direct escaping exception:
11 reviewed errno names from exact builtin OSError types, `other_os`,
`unclassified`, or the local declared unsupported-events category at root/nodes.
The tag never identifies a root cause or reads a hidden translated exception.
Custom subclasses remain unclassified without exception-property reads; handled
optional-file errors followed by success emit nothing and do not taint success.
Opaque internal cleanup can supersede work and supplies only its own direct tag.

All32 sites share the original first-attempt slot. The legacy outer-cgroup and
host-ancestry sites remain fallbacks when no refined record is observed. The
single optional callback propagates explicitly only along configured outer-group
acquisition; default-None calls keep their old one-argument delegation and do no
classification. No global observer routing or START reactivation is added.
Legacy records stay at most47 ASCII bytes before LF (48 including LF), with the
original63-byte parser guard. New host records are at most71 bytes before LF
(72 including LF); only their emission/writer capacity and parser guard change.
There is no extra source read, syscall, resource charge, deadline, wait or retry.
START remains stopped after READY. Binding activation does not cover the gap
before bootstrap returns and does not prove handler entry from Rust phase alone.

BIND reuses the sole1024-byte EOF-validating stderr reader, typed single slot,
original retirement and one nonblocking snapshot. START/BIND conflicts suppress
both site observations before phase selection. It projects only same-stream
failed exact-PIDs pids-eof/bind-eof or pids-read/bind-reset companions. Missing,
late, malformed or conflicting data remains unobserved; no extra read/wait/channel
or raw fallback is added. Later ConfirmRuntime, measurement and outer disposal
are outside BIND. Inert controls preserve original call/budget order, exception
identity and neutral opaque-cleanup meaning; they do not identify a native cause.
No dependency/pin or other product consumer is changed; downstream whole-source
authorization and fresh exact-source native qualification remain separate.

Constructor I/O observations include closed `kind=eof` at the original
zero-byte exact-read refusal, separately from recvmsg errno categories. Original
`pids-eof`, frame/ancillary checks and expected successful terminal EOF remain
unchanged. Startup detail may project only with same-stream failed exact-PIDs
`pids-eof` plus `ready/eof`, or the existing `pids-read` plus `ready/reset` pair.
The sole bounded stderr reader, EOF validation, original retirement and one
nonblocking snapshot remain unchanged; absent/late/invalid data stays unobserved.
Rust controls cover partial READY/frame EOF, constructor phases, expected-success
EOF and first-fault retention; inert wrapper controls cover pairing, conflicts,
positive contradictions and privacy. EOF is neither an errno nor an explanation
of helper refusal. A next startup site is known only after fresh native evidence.

The [finite sudo credential correction](decisions/0042-sudo-monitor-uid-shape.md)
has inert full-guard controls in `tests/test_native_pids_supervisor.py`. They
independently enumerate root/peer/foreign UID vectors and roles, verify the exact
additional sudo shape still needs the fixed executable and valid ancestry,
reject PPid/process/credential/namespace/time/liveness drift, and preserve source
call order/counts and the eight-link bound. These authored process fixtures do
not execute sudo or establish the actual hosted UID tuple, role or version.
The existing one-time executable witness remains explicit; passing controls do
not prove PIDs27, native compatibility or capability admission.

The current coordinator appends the [original-owner PIDs experiment](native-pids-owner.md)
as invocation 27 after the unchanged first 26 calls and kernel reader. A bounded
static prebuild precedes its original live deadline; the immediate independent
reader is mandatory even without optional evidence emission. It separately
checks actual private artifact/source/raw-tool hashes and static ELF structure.
The emitter repeats the reader and adds only an unadmitted source outcome.
No PidsLimit capability or catalogue grant follows. Pure checks and source
integration do not qualify a lane: complete final-source checks, genuine fresh
exact-candidate 32-invocation runs on both upstream profiles, original lane EXIT
cleanup and independent
review remain due. Nofile28 follows only a successful PIDs27 and strict reader. Historical first26 run
claims below remain unchanged and cannot qualify the new candidate.

## Guarded CommandClear source qualification and candidate rehearsal

[ADR 0036](decisions/0036-command-clear-native-source-projection.md) adds only
CommandClear/[ClearCommand] to complete existing raw maps after all four controls
and the exact ordered private-reader return. Closed public version
`command-clear-native-source-v1` separates `raw_source_only` from catalogue
`unadmitted`, under the unchanged explicit Exec-entrypoint guard. EntrypointClear
and adjacent families remain withheld. [ADR 0037](decisions/0037-reviewed-command-clear-cohort.md)
separately selects CommandClear on sealed profiles for candidate rehearsal only.
The explicit Exec-entrypoint guard remains mandatory. No private ABI,
19-argument emitter, 26-call order, native I/O,
budget, cleanup, runtime or pin changes.

Canonical controls compare independent literal full baseline-plus-singleton maps
on all lanes, including Debian IPv6 negatives. Explicit identity-v1 and synthetic
fully observed port contexts retain previous behavior. Executable validation
rejects unknown/mixed versions, fields/types/status/scope, contradictory maps,
partial/duplicate/wrong shapes and neighbors. Private proof/ordered-return controls
require refusal before publication and no private-value leakage. Accepting policy
rejects unselected new-family and legacy-grant injections; exact source/run/hash/
file-set/raw-envelope equality remains mandatory. The disconnected raw subset
does not change the reviewed-record root or replace accepting validation.

Native26 run 40104150853/attempt 1 at 5fef54d supplies semantic prerequisites only.
Source run40119803977/attempt1 independently qualifies exact source a36e42fb/tree77aee09d
through all26 ordered calls on all four lanes, not the later admission head.
The [sanitized source receipt](evidence/command-clear-independent-review-40119803977.json)
binds the original raw bytes and four reviewed envelopes. Its tier is independent
retained metadata/ZIP/log evidence and source assertions, not new live API or
permission-response authentication. Original bytes stay unchanged. On the exact
final commit, all 32 checks must pass in both upstream profiles. Final-edit
complete/package checks, independent review and downstream acceptance remain due.
ADR 0019's trusted-harness/public-projection tier and ADR 0012's actual
consumer obligations remain. No private-payload replay or
application acceptance is claimed.

## Recovered nofile source and bounded canonical integration

The [nofile contract](native-nofile-contract.md) retains its ignored producer,
private reader and custody/accounting controls. ADR 0045 now wires canonical28
and mandatory emitter validation; ADR 0061 adds its bounded case dispositions
to current raw evidence without catalogue admission. PIDs27
and its strict immediate reader remain required before nofile. Default private
proofs stay at 16KiB; only nofile's explicit publisher/reader selects at most
512KiB, retaining the separate 64KiB metadata ceiling, exclusive publication,
stable no-follow reads and held-directory custody. Synthetic bounds and source
controls are not native effect evidence or a bypass for unresolved prerequisites.

## Historical v1 source-only calls 24–26 recovery

The earlier source recovery established 26 exact invocations. Preserved
`shm-size-v1`, `supplementary-groups-v1` and `kernel-settings-v1` follow the
unchanged first 23, each in a separate one-child owner scope and each followed
immediately by its strict private reader, even without evidence emission. Five
owner scopes retain the original five-child block, hostname alone and the three
new children. Command-clear stays outside all scopes. The maintained profile
policy, AppArmor acceptance boundaries and #125 public contract are unchanged.

Paired producer/reader/backend controls require exact Podman Debian/upstream
ordinary calls 75/74 for Shm/groups and 71/70 for kernel; Docker is 77/76 and
73/72. Pending-final preflight reserves one extra Docker call/65,536 bytes;
the final two-snapshot ledger includes two extras and 131,072 bytes. Ordinary
byte floors are 524,289 Podman / 655,361 Docker with unchanged 2-MiB upper bound.
Missing or unknown backend refuses; the proof cannot select its own accounting.
The shared actual snapshot charge owner is unchanged. Pure Rust boundary tests
exercise checked pending reserves; Python literal controls exercise both
backends, all lanes, custody, malformed/partial proofs, exact wrapper selection,
private diagnostics and unchanged capability maps. Kernel controls retain full
body accounting, two exact owned reads before deletion, unknown-ID refusal and
the strict successful cleanup ceiling. These are synthetic controls, not native
qualification or proof of real timing/body-size fit. Main owns final integrated
complete gates and fresh exact-candidate native qualification on both upstream
profiles.

PIDs27/nofile28, extra authority/broker machinery and new capability admission
remain outside this recovery. The preceding 23-call checkpoint descriptions
below preserve their historical scope and do not qualify the changed source.

## Private kernel settings v4 comparison

[ADR 0069](decisions/0069-kernel-settings-slot-eight-retirement.md) defines the
v4 comparison with the early slot 8 continuity read and separately verified
retirement before slot 13. The remaining five reads follow capture C. Both
strict readers require v4, and native qualification and measured fit remain
pending. Current raw `kernel_settings_contract` is `kernel-settings-v4` with
the matching current raw schema and exact tests. Historical receipts retain
their version-matched schemas. The earlier v3 schedule is retained below.

## Historical private kernel settings v3 evaluation

Invocation 26 previously used private `kernel-settings-v3` for evaluation.
Its immediate reader and emitter revalidation were mandatory. The three diagonal cases precede the four
singly authored cases. The 7/6/1 captures, two verified Work retirements and
six post-capture continuity reads retain the same owner and 32-call roster.
See the [kernel settings contract](native-kernel-settings-contract.md) and
[ADR 0067](decisions/0067-kernel-settings-seven-six-one.md). At that historical
checkpoint, exact-source four-profile qualification, actual fit and verified
cleanup remained pending.

## Recovered destination-PIDs contract

The separate [#125 contract](destination-pids-prerequisite.md) restores scoped
PIDs/cgroup reports, explicit-destination pure assessment and unresolved schema-4
obligations from preserved committed source. Independent source review is not
compilation or native qualification. Its controls cover report availability,
origin, scope, exact lexical classification, privacy, destination/API failures,
finite/absent/unlimited/rootful behavior, capability refusal, prerequisite order
and literal legacy artifact bytes. Test-local facts do not change reviewed
profiles; compatible metadata still proves neither delegation nor enforcement.
Final integrated complete gates, downstream struct-literal/schema-reader checks
and separate native authority/effect evidence remain required.

## Bounded #31 source recovery: first twenty-three invocations

This recovery checkpoint required twenty-three exact ignored invocations. It kept
the original nineteen in order and restored the existing
`health-start-interval-boundary-v1` and `lifecycle-default-effects-v1` closures as
calls 20 and 21. These include their independent request/effect/legacy-negative
oracles, strict private readers, original deadlines/resource caps, registered
identity ledgers and authenticated cleanup/terminal handoff. Only closed
unadmitted observations enter the manifest; raw capabilities and the compiled
catalogue remain unchanged. No duplicate producer or new image/tool is added.

Recovery uses preserved committed source: boundary `f73fd928...`, default/zero
effects `ed445233...`, and the exact original-run-bound absence allowance
`14827e26...`, retained in the historical `cead64a...` 21-call closure and later
`f406cb22...` 28-call checkout. Hostname is recovered from that committed source
as call 22, followed by preserved command-clear as call 23. The unrelated
transport/broker, catalogue and calls 24–28 are not
imported. Historical run `39121741122`
informs recovery but cannot qualify the changed source. Source22's topology,
closed diagnostics, current pins and cleanup-status fixes are preserved. The
maintained scoped runner-profile policy below supersedes only the experimental
non-acceptance barrier; native observations remain capability-unadmitted.
The complete 28-call inventory was still pending at this checkpoint, which
granted no admission or release authority.

The four recovered proof/wiring Python modules independently cover configuration
versus scheduling effects, exact Debian CLI refusal, null/missing/type semantics,
actual zero/default effects, strict context/custody, original budgets, privacy
and cleanup failure propagation. Existing emitter fixtures now supply both
mandatory private proofs; missing/partial/stale proofs refuse the manifest.
Rust controls exercise the same composed run-bound absence predicate as the
real request path, including rejection of GET bodies. Fresh final-edit complete
and exact-candidate native gates plus independent review remain required.

The [hostname contract](native-hostname-contract.md) requires both omitted and
explicit CLI/rendered requests, ID-derived default hostname, configured and
actual process readback, unchanged borrowed image/outer identity and verified
cleanup. The first five-child owner scope remains at positions 16–20; a separate
one-child scope owns call 22. Its strict reader always runs immediately, before
maintained profile finalization and optional emitter. The emitter independently
revalidates the fixed private child with its existing nineteen arguments and
adds only a closed `hostname_contract`/`hostname_outcomes` observation marked
unadmitted. No ContainerHostname capability, raw shape-map or catalogue admission
is added. Missing, malformed, stale, cross-context or failed-effect proof refuses
publication. The original 180-second deadline, 400 calls/4 MiB aggregate and
16 KiB private proof cap remain unchanged, including selected-backend snapshot
charging. Offline proof/custody/wrapper/emitter controls are not native evidence.

Checkpoint descriptions retain their historical cohort counts. The current
required invocation ledger has thirty-two calls.

The [command-clear contract](native-command-clear-contract.md) retains both
nonempty image defaults and four independent CLI/rendered cases, including the
entrypoint-only control. Actual PID1 marker and complete NUL cmdline bytes are
required alongside configured vectors and native running state. Dedicated
cleanup remains attempted-before-work and once-only, with verified cleanup
required before proof publication. A private pure Drop guard preserves ordinary
health cleanup when delegation is false; its four-state inert controls disarm
before assertions and never invoke cleanup. The outer snapshot alone adopts the
current selected prefix and pre-I/O Docker extra call/65,536-byte charge for each
of its two snapshots, within original limits. Invocation 23 is outside both owner
token scopes and its strict inline twelve-fact reader always runs before the
maintained profile finalization or optional emitter. Both reader consumers require the exact
two-shape tuple. That checkpoint's emitter added only an unadmitted outcome;
ADR 0036 now adds the guarded raw-source singleton, not catalogue admission.
The nineteen arguments and all current limits stay unchanged. No offline control
establishes native effects or cleanup completion.

The declared minimum is Rust 1.98.1. `Cargo.toml` supplies that minimum for
Clippy and `scripts/check-msrv.sh`. `rust-toolchain.toml` selects Rust 1.101.0
for development commands. The scaffold policy tests check the toolchain floor
and MSRV failure propagation through the shared local, PR/main, native-dispatch,
and release offline gate. Earlier verification records below retain the Rust
versions used at those checkpoints.

## Shared development automation

[ADR 0022](decisions/0022-shared-development-automation.md) activates the
[staged shared mechanics](shared-automation.md) after ADR 0020's trusted policy
and the separate manifest/service seed. PR/queue selection reads the trusted
base; unknown and policy changes remain complete. The single Required CI gate
rejects unexpected skips and preserves offline-only PRs and mandatory native main
lanes. Main-only prerequisite diagnostics and exact-reviewed native dispatch
retain their existing boundaries. Shared tooling does not qualify the pending
Docker #127 hosted-backend rollout or expand product compatibility.

## Explicit hosted outer Docker backend

The [canonical test-only outer runtime](native-outer-runtime.md) defaults to
Podman locally. The Check, reviewed native dispatcher and reusable release
validator select Docker explicitly in their hosted native jobs.
It verifies local rootful daemon/service/listener identity (including systemd
activation), private CLI configuration, actual versions and owned inner resources.
Docker-specific listing, data ownership, logging and removal are not Podman prefix
substitutions. Four image pins/inner modes, all required tests, source/candidate
admission, budgets and cleanup boundaries remain unchanged. The narrow legacy-main
dispatcher policy is documented there; no actor or main-only gate is relaxed.
Definitions and mocked controls do not establish Docker-backend compatibility.
Fresh exact-candidate complete and two-profile gates remain required.

The maintained [GitHub-runner userns prerequisite](native-outer-runtime.md#maintained-github-runner-upstream-rootless-userns-prerequisite)
applies only to the owned upstream-rootless fixture in the exact admitted
hosted native contexts, including the main dispatch of `release.yml` through
its call to `release-validation.yml`. Its hermetic controls exercise
selection/custody, config-suppressed no-cache compile/add/remove, uncertain
mutation/creation retention, effective-label bracketing and independent profile
cleanup. Linux fake-client integration exercises the actual fixed bridge under
its original process-group owner, including TERM-resistant descendants, early
EOF, soft-deadline expiry and late begin output that must not resume creation.
Exact listing-vector, malformed/duplicate state, closed receipt, malformed absence
and closed failure-stage controls cover this profile projection. They
invoke no policy parser, Docker/Podman or native guest and establish no hosted
prerequisite or compatibility fact. Positive controls require the complete exact
native sequence and verified-label/removed-profile cleanup record before ordinary
receipt publication and success. Negative controls preserve native failure and
cancellation and block acceptance for missing completion, invalid/incomplete
receipts, retained custody, resource/profile cleanup or publication failure.

The earlier AppArmor parser 4.0.1 controls model separate category-specific
warning enablement and fatal severity. Compile and add explicitly select both
for ABI, rule-downgraded and rule-not-enforced while retaining other warning
defaults. Synthetic compiler-mask controls cover the severity-only ABI and
downgrade counterexample, refusal before loading, a warning-free lifecycle and
the separate rule-not-enforced fatal path. These controls execute no parser or
policy. The separate BoxFerry Ubuntu 24 consumer still uses parser 4.0.1.
Current DockerLens Ubuntu 26 requires parser 5.0.2.

Main push, trusted-main PR dispatch and standalone exact-main release validation
retain their event, ref, actor and candidate guards. When `release.yml` is
dispatched on main, its same-commit call to `release-validation.yml` runs the
`native-conformance` matrix with the caller's `release.yml@refs/heads/main`
workflow identity and inherited `workflow_dispatch` event. Both release routes
require an exact current-main candidate SHA. Native compatibility requires fresh
integrated complete and native gates. Cgroup/PIDs authority and product
capability admission require their own evidence.

Publication controls also exercise the original aggregate cutoff after storage
sampling stops: declining remaining allowances, expired starts, late zero,
hanging Git identity/status commands and a TERM-resistant fake Python publisher.
The final success path independently refuses an expired cutoff. These are
hermetic process/deadline controls, not native or hosted profile evidence.

Historical experiment records below retain their original non-acceptance status.
Campaign `40083118218` passed four nineteen-test sequences with effective-label
verification and profile removal, but upstream-rootless deliberately failed its
former experimental terminal barrier. That evidence does not qualify this changed
maintained candidate; no fresh ordinary native acceptance is claimed here.

## Strict CLI-positive internal-network precontrol

Campaign `39988715765`, attempt 1, is failed evidence: both Debian lanes passed
nineteen tests; both upstream lanes passed six and stopped at the mandatory
topology assertion at original `src/native_network_tests.rs:6277`. The first
rejected predicate is unavailable in its closed logs. The stage does not prove
overlap, CLI egress failure, rendered traffic behavior, timeout or AppArmor
causality; the later positive controls and blocking probes were not reached.
Panic-time internal cleanup reported pass. The upstream-rootless AppArmor
experiment remains unadmitted, and no ordinary acceptance or release claim follows.

The diagnostic-only first-refusal projection is checked by
`tests/test_native_inner_topology_diagnostic.py`: isolated fake-cargo controls
exercise every independent closed reason, malformed/CR/ANSI/prefix/suffix and
protected canaries, duplicate/conflicting lines, exact test/stage failure-only
scope, zero-selected refusal, original status-101 reporting/wrapper-status-1 and
cleanup markers. Static checks retain original predicate order, one evaluation,
static best-effort bytes and nineteen native invocations. Rust topology controls
independently check first-refusal competing defects, schema versus actual
overlap, mixed-family input, a second outer pool, containing `/0`, inside `/32`,
adjacent/outside pools and failing-writer assertion/unwind preservation. The
diagnostic itself changes no acceptance/schema, query, timing, cleanup, AppArmor
or pin; the subsequent builtin-only correction is recorded separately below.
These are synthetic checks, not native compatibility evidence or a diagnosis of
the failed campaign; fresh exact-candidate gates and independent review remain
necessary.

Campaign `40037061335`, attempt 1, passed nineteen tests in both Debian lanes;
both upstream lanes passed six before the first `builtin_pools` refusal. The
closed reason identifies neither the builtin nor its Config shape/value and
does not prove null, overlap, a connectivity failure or an AppArmor cause.
Those source-21 results do not validate the subsequently changed source.

The separately source-supported no-pool serialization correction accepts only
an explicitly present null or empty-array Config for the already validated
host/host and none/null builtins. Independent Rust cases cover all four null/[]
permutations, missing versus null for both builtins, nonempty/scalar/object
refusals, exact driver/name pairs, ID/scope/IPAM metadata and first-refusal
ordering. Every retained bridge still rejects missing, null, empty or malformed
IPAM, and actual overlap keeps its existing category. The Python predicate-order
and scope controls recognize only this builtin exception; sanitizer privacy,
failure status, cleanup and nineteen invocations are unchanged. The exact
versioned source/license/provenance is in [dependency policy](dependency-policy.md).
Synthetic controls and the reference review are not native compatibility
evidence; fresh complete/native gates and independent review remain required.

The [maintained allocation/topology contract](native-outer-runtime.md) adds a
hosted-Docker-only outer reservation with mandatory bounded host preflight and
post-create pool/endpoint validation. Local Podman remains automatic. A mandatory
single inner network snapshot, after four proof bridges but before peers,
requires the exact eleven retained bridges plus canonical host/none exceptions;
the three test-6 controls intentionally removed by original assertions do not
belong in that set. Whole valid mixed-family IPAM passes; every inner IPv4 pool
must be disjoint from every actual outer IPv4 pool. With four cleanup
liabilities, the snapshot requires 68 seconds before its single strict timer
selection and 63 seconds after selection and command setup, within the original
180-second deadline.

`tests/test_native_network_topology.py` covers closed host/address/route schemas,
point-to-point prefix semantics, default gateways/prefsrc/multipath/table 253,
unknown forms, complete backend pool projection, private publication and exact
receipt schemas. Fake-only real GNU-timeout/CaptureContext controls exercise
TERM-resistant descendants, late EOF and inherited cancellation while retaining
the original owner; their shortened synthetic timer proves no native behavior.
Rust topology tests cover exact retained/held-role identity sets, mixed families,
partial/malformed pools, second-pool overlap, strict response caps/status/duplicate
JSON and private no-follow reads. Existing attachment fixtures supply complete
mandatory context while retaining prior failure/privacy/timer/AppArmor assertions.
These synthetic checks do not qualify a lane, identify a route cause, admit the
temporary experiment or replace fresh final-candidate complete/native gates.

Host-preflight refusal diagnostics have independent fixed-phase/privacy controls:
success stays silent, malformed captures and cancellation retain their original
refusal/owner, and stderr failure cannot suppress the hold or divert a line to
stdout. Real fake-client GNU-timeout controls check the line is flushed before
the existing KILL fallback, including resistant descendants and late EOF. The
source-established `NO-CARRIER` formatter flag additionally has an independent
inactive-UP positive fixture and colliding-prefix/`noprefixroute`, unknown-flag
and duplicate-flag negatives. No interface's addresses are skipped because of
state or flags. Campaign `39974464569` established only that all four native
lanes refused host preflight before native invocations; neither that flag nor
another predicate can be attributed as the first failure from those logs.

Optional IPv4 address `metric` controls independently accept 0, 100 and
UINT32_MAX, including DHCP-style metadata with `NO-CARRIER`, and refuse negative,
overflow, boolean, string, null and floating-point values. Local/broad-prefix,
peer-prefix/local `/32`, broadcast and `noprefixroute` overlaps still refuse;
adjacent disjoint prefixes pass. Unknown address keys, including `proto` and
`protocol`, remain unsupported. Route controls distinguish actual destination,
gateway, preferred-source and multipath overlap from malformed/noncanonical
schemas. Only an actual existing interval intersection in the corresponding
parse phase selects `addresses_overlap` or `routes_overlap`; neither label
promises later metadata validation. Generic parse refusal, cancellation and
non-parse failures keep their original phases. Controls retain the fixed command
and shared-deadline ledger, original owner and original exception identity after
the hold, including diagnostic I/O failure behavior. The real fake-client
GNU-timeout controls remain unchanged. Campaign `39982331551` passed offline but
all four lanes refused at `addresses_parse` before any native test invocation;
the first field/predicate and cause remain unknown. These source-backed changes
still require fresh exact-final-candidate complete and native gates.

The same existing `live_internal_network_blocks_external_egress` test now first
requires an independent CLI-created client on the already CLI-created ordinary
bridge to return exact sidecar `proof-egress`, before the original rendered
ordinary-bridge external probe. It uses the same image, run label, single-homed
custody assertion, proxy-disabled two-second wget and six-second CLI owner.
The mutable cleanup ledger registers the new name before create. With nine
liabilities, 105 seconds cover cleanup, including one fresh strict timer
selection for the bounded cleanup pass. An eight-second CLI operation needs
118 seconds before its own strict probe and 113 seconds after the probe and
command setup. These thresholds fit within the original 180-second deadline.
Only an exact body-free run/API-bound GET inspect/404 name and the closed
`network_internal_cli_control` stage are added. Structural, negative-admission,
ownership, budget and fake-sanitizer tests do not establish native behavior;
all old assertions, nineteen invocations, cleanup and experimental non-acceptance
remain mandatory. No dependencies, pins, manager paths or native workflows change;
the existing five-image Renovate extraction/group/manual-review rules still apply.

Historical failed campaign `39942288063` had nineteen passing rootful tests and
both rootless lanes failing the original rendered ordinary control. Its captured
Debian reports were all true; upstream reported IPv4 forwarding true with bridge
reports unavailable. It did not run this new independent CLI behavior control and
establishes no cause. In a new run, CLI failure stops before that rendered-control
probe, so it cannot show both controls failing. CLI success followed by rendered
failure still does not establish renderer causality because daemon-selected IPAM
differs. Fresh final-candidate complete and two-profile native gates remain required;
no new native evidence is claimed.

The earlier CLI-positive failure also has a capture-only retained-fixture subnet
observation, documented in [the runtime contract](native-outer-runtime.md).
Pure Rust tests cover canonical identity, exact selection/root and attachment,
coherent actual request APIs (including 1.49 rather than advertised 1.56), the
stopped-container missing/empty-ID name fallback with matching metadata,
failure-only exact argv, strict whole-IPAM boundaries, unavailable evidence,
recursive duplicate keys and incomplete/trailing bodies. Hermetic
`tests/test_native_fixture_subnet.py` controls run the actual closed sanitizer
with fake cargo only, checking privacy, near misses, original failure/stage and
cleanup markers, success suppression and unchanged acquisition bounds. These
tests do not establish overlap in a native lane, routing cause or compatibility;
fresh complete and two-profile native gates remain required. No new capture,
native invocation, runtime resource, dependency, pin or Renovate path is added.

## Hosted prerequisite diagnostic

Failure-only guest HTTP controls also distinguish missing/non-executable tools,
loader failure and closed curl-exit categories from HTTP status using one bounded
frame under the original owner. The fixed cleanup-inspection frontend has
independent fake controls for canonical query vectors, real nonzero/signal
statuses, both stream counts, malformed/overflow/partial capture, private cleanup
and cancellation. Actual GNU-timeout tests use only fake clients and verify the
original eight-second TERM/two-second KILL ownership with resistant clients;
they launch no native daemon or host-policy change. Legacy kernel-window and
AppArmor capture consumers retain their separate regression coverage. These
synthetic results never establish hosted executable availability, a networking
cause, successful native cleanup or compatibility.

Failure-only native diagnostics also have bounded, synthetic regression coverage:
the [kernel window](native-rootless-kernel-window.md) and the owned inner Engine's
[default-bridge subnet observation](native-outer-runtime.md) preserve original
failures, fixed budgets and cleanup. Neither diagnostic establishes a cause or
replaces fresh exact-candidate validation on both upstream profiles.
The coordinator's optional post-failure guest HTTP-status observation additionally
has synthetic fixed-argv, status/cap, lane-budget, BOOTTIME, cancellation and
direct-client EOF controls. It preserves the original failed test status and
bypasses original cancellation. Explicit child cancellation exits through the
existing EXIT cleanup owner even when SIGINT was inherited as ignored from an
asynchronous gate; synthetic controls verify its cleanup receipt and no resumed
test progression. Its timer envelopes reuse the admitted direct
client's privilege boundary: they do not bound pre-timer sudo/PAM startup or
prove universal process disposal. A completed HTTP status is not an exact body,
cause, route, cleanup or native-acceptance proof; all original complete/native
gates and lane/job disposal obligations remain unchanged.

The same existing reader/timeout owner now projects three pre-test captured
inner Engine `/info` network reports, adding no request, exec, namespace entry or
timer. Synthetic controls cover true/false/missing/null and wrong-type reports,
duplicate/nested/nonfinite/malformed/over-cap JSON, private directory and regular
file custody (including accepted 0644 inside 0700, refused links/FIFOs/writable
files), caller ownership, read stability and protected-value non-disclosure.
A complete missing-curl frame can still expose these captured reports; invalid
snapshot data does not erase valid HTTP/curl status. Conversely, true snapshot
fields cannot bypass original client failure, cancellation, watchdog, remaining
budget or late BOOTTIME refusal. The two HTTP/curl log records keep their meaning;
one separate closed `PRE_TEST_NETWORK_REPORT` record explicitly identifies old
reported booleans, never current sysctls, routes/effects, cause or acceptance.
Guard/owner refusal retains the original two unavailable records only, with no
new network marker; unavailable snapshot fields are emitted only after the
complete result passes all original guards.
All nineteen native tests, exact guards and experimental non-acceptance remain
unchanged. Failed campaign `39935157094` (rootless failure after six passing
tests; Debian later guest curl HTTP 200 and upstream curl absent) establishes no
cause; rootful nineteen-test success does not qualify these changed bytes.

The separate [hosted prerequisite diagnostic](hosted-prerequisite-diagnostic.md)
is a main-only no-input dispatch in Check. It checks out the dispatch's immutable
SHA and collects only bounded package/helper/unit metadata and hashes, with no
native daemon query, package/service mutation or native suite execution. Its
sanitized JSON is always unadmitted; missing/partial/unavailable observations and
installed hashes are not publisher integrity, compatibility or a provisioner
prerequisite approval. The maintainer's live branch-rules read for #129 requires
the exact `Required CI` context with strict up-to-date policy; only the existing
aggregate's display name changes to match it. Job ID, dependencies, normal
PR/push failure propagation, nineteen-test native cohort and release gates remain
unchanged. All diagnostic dispatches exclude scaffold; only main's diagnostic
event excludes aggregate, while another ref fails closed.
Actual hosted sampling and independent artifact review are required after merge;
definitions/fake controls alone establish no hosted prerequisite facts.

## Historical hosted zero-swap boot trial

The retired [hosted zero-swap boot trial](hosted-zero-swap-trial.md) was a
fixed protected-main manual dispatch. It observed a disposable KVM guest, its
rootful Docker peer and the effective constraints of one owned Debian
container. The result belongs to the infrastructure trial and carries its own
cleanup status. Native producers, independent readers, compatibility
qualification and release gates use their existing evidence and workflows.

## Mandatory runtime-cohort source observations

The retained runtime-cohort foundation supplied nineteen exact invocations before
the two source-recovery additions described above. It retains the
original first seventeen in order and adds the separate eighteenth
`native_health_metadata_tests::lifecycle::runtime_filesystem::live_runtime_filesystem_matches_engine`
and nineteenth
`native_health_metadata_tests::lifecycle::tmpfs_effect::live_tmpfs_effects_match_engine`.
They are test-only lifecycle children, not product executors. Each receives its
explicit candidate SHA and fixed private proof path, with its own original
once-created 180-second invocation deadline. No retry or counter/deadline reset
is added; the outer watchdog and existing command/resource limits remain.

The eighteen-container `runtime-filesystem-v2` proof pairs independent CLI and
literal rendered requests for all nine Init/ReadonlyRootfs omitted/false/true
cells. Each option retains its own authored omission or literal boolean.
Its init claim is only actual PID1 indirection: the authored worker is PID1/PPID0
without init, and PID>1/PPID1 with init. It proves neither zombie reaping nor
general signal behavior. Actual rootfs writes outside mounts must roundtrip a
fixed canary for omitted/false; true requires native C-locale EROFS and no file.
The producer's explicit exec intent uses the existing test-local Command fact
alongside the independently observed context. The fixture establishes no
behavior for arbitrary images and grants no compiled capability.

The historical eight-container `tmpfs-effect-v1` proof covers explicit
1 MiB/0700 and 2 MiB/0750 tuples with independent ordinary CLI and literal-checked
rendered requests, both writable and read-only. The prospective
`tmpfs-effect-v2` call keeps those tuples and eight cleanup slots. Separate
owned destinations in those same containers cover both options omitted,
1 MiB size only and 0750 mode only, each with matching writable and read-only
partners. Each destination is inspected as a separate tmpfs mount. The exact
producer decodes the same request-bound inspections before and after the
guest probes. For authored fields the typed size and mode must be present
with effective origin and equal the original literal values. For omitted
fields both native JSON and typed availability must preserve omission.
Legacy tmpfs strings and active mount modes are separate observations.

BusyBox statfs, inode ownership and mode, a single matching mount-table
row and a C-locale write check establish each effective observation.
An authored size must match configured and guest capacity, with exact-size
saturation and native ENOSPC for writable mounts. With size omitted the
writable check roundtrips only a short canary. Read-only mounts require native
EROFS and the file to remain absent. When either option is omitted, its actual
guest value is recorded separately and must match between paired roles.
The proof carries no platform default size or mode forward as authored intent.

Both hosted Docker and the supported local Podman wrapper use the same
exact test and immediate read-only proof validation before another native
selector runs. Cleanup keeps the original eight owner slots, per-command
caps and two absence rounds. Each of the first seven fixtures is verified
absent after its final configured inspection and before the next CREATE.
The final fixture uses terminal cleanup. Pair comparisons use the retained
observations. Work, cleanup and authenticated readback use the
existing 112/46/22-second reservations under the original 180-second cutoff.
The raw source coverage grants no new catalogue or numeric option domain.
Native qualification of this increment still requires fresh evidence for
both active upstream profiles. Zero/special modes, unaligned sizes, arbitrary path
interactions and kernel-selected default numbers remain outside the claim.

Configured `HostConfig.Mounts[].ReadOnly` accepts a missing key only for an
expected false value, matching Moby v20.10.5's `api/types/mount/mount.go`
`ReadOnly bool` with `json:",omitempty"` (Apache-2.0 upstream source; no source
copied). A present value must be the matching JSON boolean; null, malformed
values, or absence for expected true refuse. This serialization distinction
does not change literal rendered-request equality, active `RW`, or any actual
filesystem/write/cleanup assertion. The failed run's fixed panic marker alone
does not establish which value was returned; fresh native lanes remain required.

Both borrow only the unchanged harness-pinned BusyBox image and the lifecycle
owner/cleanup ledger. The ledgers use dynamic exact-name/ID allowlists and
borrowed-image ownership.
Runtime filesystem retires the first seven observed slots within ordinary
work, using 63 calls with cleanup-sized captures. Terminal cleanup of the
other eleven slots uses 99 calls. Both use the same two independent ID/name
readback rounds after immediate removal verification. Retired IDs and names
remain bound and cannot be reused. An uncertain retirement requires outer
teardown before any further inner work. The invocation leaves 46 seconds for
terminal cleanup and 22 seconds for final identity authentication within one
180-second cutoff. The ordinary bound is 289–292 captures across the lane
and backend combinations, including final reads, and 2 MiB. Terminal cleanup
uses the original 100-call and 2 MiB reserve. Native elapsed time and captured
bytes must be verified on each actual lane.
The held runtime filesystem reader requires monotonic start and end offsets
for every slot, including the last post-write recheck. Retirement must fall
between slots seven and eight on the same Work clock. Work ends at the
terminal cleanup transition. Cleanup and the final identity reads share the
remaining absolute deadline, with their original separate reserves.
The retained Engine UTC span must fit within measured Work. It remains a
separate observation from the local monotonic offsets. Proof publication
checks the real final cutoff after the recorded authentication.
Tmpfs retirement and terminal cleanup use the original 72 reserved calls
(40 owner/removal operations and 32 reads across two ID/name absence rounds).
The 63 early calls must fit within Work. The last nine retain the terminal
window. Arithmetic leaves both call and byte capacity for a terminal pass.
Actual phase timings require native measurement. Uncertain retirement hands
off to the bound outer container/storage owner without an inner retry.
Final borrowed-image and outer snapshots are ordinary proof work, not cleanup
reads or renewed budgets. Genuine lanes must retain room for those reads.

All three fixed owner-private proofs are mandatory before any manifest can be
written. The harness also reads the runtime filesystem proof before starting
invocation 19, even without public evidence output. The emitter keeps its
nineteen-positional-argument protocol, derives
fixed filenames from the existing private capture directory and supplies context
independently from trusted canonical harness facts and observed daemon UID; a
proof never supplies its own oracle. New raw-only fields are closed
`runtime_filesystem_contract`/`runtime_filesystem_outcomes` and
`tmpfs_effect_contract`/`tmpfs_effect_outcomes`. Under
[ADR 0057](decisions/0057-lifecycle-raw-source-projection.md) these carry
`admission: raw_source_only` and `catalogue_admission: unadmitted`.
The raw runtime projection exposes only the omitted/false/true vocabulary,
the independent matrix and PID 1 scope. It contains no IDs, native bytes,
timestamps or payloads. [ADR 0063](decisions/0063-independent-init-rootfs-source-matrix.md)
records the current contract and its verified-cleanup requirements.
The exact three filesystem groups enter the current raw maps after the
mandatory readers. Historical evidence and sealed catalogues remain unchanged.
Missing, failed or ambiguous proof refuses publication. Definitions and
synthetic controls do not establish native qualification.

## Mandatory lifecycle source observations

DockerLens #114 wires `lifecycle-v1` as the seventeenth mandatory exact ignored
test. Its six unique owned BusyBox containers borrow the existing pinned image;
they neither build nor remove an image. Positive StopTimeout values 1s and 5s
each have independent CLI/rendered cases: ready PID1 TERM traps delay 3s, ordinary
`docker stop ID` has no timeout/signal override, and native stopped state, marker,
exit 137/41 and monotonic/native timing must agree. HealthStartInterval compares
a rendered explicit positive 1s request with an omitted CLI control. Each
container's own StartedAt anchors an early [3.3,4)s and later [9,12)s snapshot;
genuine failing marker/exit-1 health attempts, not inspect values alone, prove
the effect. The Debian-only bounded negative requires accepted literal request,
absent/zero readback, zero early attempts and real later attempts on both cases.
Readback requires a Config.Healthcheck object: only an absent StartInterval field
or integer zero counts as zero; explicit null and malformed values are rejected.
Refusal, partial evidence, clock disagreement or jitter ambiguity fails closed.

This proof supplies the positive cases. The default-effect reader independently
supplies StopTimeout omission and zero effects and the health zero/default
boundary. The separate configuration reader supplies the exact Debian CLI
refusal and upstream representation outcomes. The emitter projects the full
StopTimeout group on all lanes and both HealthStartInterval shapes only on
upstream. The exact negative outcome stays mandatory on Debian. See
[ADR 0057](decisions/0057-lifecycle-raw-source-projection.md) for the closed
raw projection and separate reviewed evidence requirements.

The wrapper retains its nineteen-argument emitter protocol and original
180-second invocation deadline, exposes only fixed lifecycle diagnostics, and
preserves the first observation failure. Only the five lifecycle-family invocations
receive the canonical outer-cleanup owner token. An uncertain inner cleanup requests
outer teardown and fails; its marker never proves completed teardown. The EXIT
owner now binds outer/sidecar creation IDs, rechecks ID/name/run ownership, removes
only those IDs with immediate stop, and verifies both ID/name absence. Data-volume
cleanup rechecks the original Name/Driver/Mountpoint/CreatedAt/run-label fingerprint.
Unknown ownership, presence, mutation or readback retains private evidence and
fails without retry. Unverified container removal also retains its network/data
volume; failed provisioning with no trustworthy creation identity is deliberately
reported for operator review rather than deleted by a recovered name. Existing
privilege-correct eight-second command timers and watchdog remain; additional
finite binding/readback requests are not a renewed inner cleanup budget.

This integration has source-only Python/mocked-transport and syntax coverage;
native qualification is pending. Full final-edit gates, fresh authenticated
exact-head full 32-invocation evidence on both upstream profiles, independent review, and required
BoxFerry consumer rehearsals remain mandatory. No runtime cleanup completion,
capability admission, full migration acceptance or release is claimed.

Local execution and `.github/workflows/check.yml`, `native-validation.yml` and
`release-validation.yml` all consume the same canonical harness. BoxFerry derives
reviewed pins but does not invoke this private harness; other Lens products and
the website have no consumer. At that checkpoint, read-only Renovate review confirmed the
five image version/digest references, `scripts/native-conformance.sh` extraction,
`DockerLens native conformance images` grouping and disabled automerge. Cargo,
toolchain and Action managers remain unchanged. No software/dependency/pin or
manager is added, changed, moved or removed by this integration.

## Mandatory configured stop-signal source proof

DockerLens #112 adds the separate sixteenth exact ignored test defined by
[stop-signal-v1](native-stop-signal-contract.md). Independent CLI/rendered explicit
SIGTERM/SIGINT pairs require actual ready PID1 traps, distinct exits 41/42,
bounded stop without a per-stop signal override, exact inspected configuration
and stopped state, native timing, owned-container cleanup with two absence rounds,
and unchanged borrowed pinned BusyBox identity. No derived image is created or
deleted. Shared health transport/context/cleanup limits and the historical
health-metadata-v1 contract remain unchanged.

The first #112 source attempt, run `38102515211`, failed every lane and establishes
no native proof. Upstream stopped at the strict full-ID stdout assertion; Debian
reached the SIGINT case without an available sanitized panic location. The common
`docker stop -t 3 ID` spelling avoids Docker 28+'s deprecated `--time` alias, but
the retained log does not establish the differing stdout or Debian root cause.
Fixed case/role/operation diagnostics now retain the last step before cleanup;
the trap process, exact exits 41/42, full-ID equality, ownership and timing checks
are unchanged. Only a fresh independently reviewed native run can resolve the
remaining hypotheses. No failed run or diagnostic marker grants admission.

The second attempt, run `38104683718`, also failed all four lanes. Each retained
last operation marker named rendered SIGINT causality, followed by cleanup
without a cleanup-unverified marker or proof. This neither proves completion
of causality checks nor identifies their failure: the earlier wrapper stopped
source-location extraction at cleanup and could hide post-cleanup attestation
failures. Static inspection found that final image/outer
snapshots used the cleanup read class despite being ordinary proof work. Its
8-KiB stdout cap differed from the identical initial reads' 65,550-byte cap.
Both final snapshots now use the initial ordinary-work class, retaining all
shared stream caps and cleanup reserves. A synthetic 9-KiB stream/reserve
regression covers this mismatch, and closed lifecycle diagnostics distinguish
post-observation failures while preserving the first failure and native privacy.
The actual native payload sizes and second run's root cause remain unconfirmed;
only fresh exact-head execution and independent review can establish them.

Only complete private proof adds the existing StopSignal singleton to raw
emission: Debian lanes expect 30/47 capability/shape counts and upstream 31/49.
Authenticated source run `38106164571`, attempt 1, passed all sixteen exact tests
once/in-order on all four lanes and independent strict public-projection review.
[ADR 0019](decisions/0019-reviewed-stop-signal-cohort.md) selects only that
singleton beyond the retained groups, at those exact sealed counts. The
sanitized receipt establishes trusted-harness assertions/closed success logs,
not direct private-proof inspection, independent host inventory or separately
retained effect values. Every historical record remains byte-exact. This is
candidate rehearsal only: fresh final-edit complete gates, authenticated
exact-final-candidate 32-invocation proof on both upstream profiles and independent review,
all six actual authored-fixture volume-only rehearsals and actual
Nextcloud/Supabase bind/desired-external consumers remain required before
ready/merge/main admission or release. Old source/consumer receipts grant no
exemption; no application or full migration acceptance follows.

All local/main/dispatch/release consumers retain the canonical harness and
nineteen-argument emitter protocol. Read-only Renovate review confirms unchanged
five-image extraction, Cargo/toolchain/Action ownership, grouping and approvals;
no pin, dependency, manager or extraction path changed. Other Lens products and
the website have no consumer of this private Docker proof. BoxFerry owns its
separate admission/producer-receipt and application-consumer boundaries.

## Mandatory external-network prerequisite source proof

[The new private contract](native-external-network-contract.md) defines an ignored
test-only producer and strict validator for independently CLI-created ordinary
and internal external-network prerequisites. It requires actual capture scope,
literal acquisition/advertised API distinctions, expected/opposite assessment,
empty request streams, ownership and two verified absence rounds before private
proof publication. Offline controls are authored and establish no native proof.
The canonical harness requires this fifteenth test after configured binds and
before emission, preserving all fourteen preceding invocations. The exact runner
requires one ignored library-test success, preserves causal failure before
cleanup and filters output to fixed stages and bounded source locations.
The emitter's nineteen-positional-argument protocol remains unchanged: it
requires the fixed private proof and independently derives expected context from
canonical harness facts and the observed dockerd UID. Invalid or absent proof
refuses the whole manifest. Only the complete false/true raw group and fixed
contract/ordered-probes public projection are added; disconnected schema
definitions leave the reviewed root and historical records unchanged.
Authenticated source run `37788762974`, attempt 1, passed all fifteen exact tests
on all four lanes and strict public projection review. ADR 0018 selected only its
complete external expectation group beyond the prior admissions: historical
counts were Debian 29/46 and upstream 30/48. ADR 0019 retains every group/field
and adds only StopSignal. This source enables candidate rehearsal,
not final-candidate qualification. Fresh final-edit complete and authenticated
exact-final-candidate native gates on both upstream profiles, independent review and fresh
ADR 0012/0016/0018 six actual authored-fixture volume rehearsals plus actual
Nextcloud/Supabase bind consumers remain required before ready/merge.

Local execution, `check.yml` main push, `native-validation.yml` reviewed-PR
dispatch and `release-validation.yml` all invoke `scripts/native-conformance.sh`;
no consumer workflow definition changes. At that checkpoint, read-only Renovate review confirmed the
unique native-image regex extracted the five tag/digest
pairs, with unchanged grouping and manual approval. Cargo/toolchain/Action
ownership and extraction remain unchanged; no dependency, runtime, downloaded
tool or Action pin is added, moved or changed. Other Lens products and the website
do not consume this Docker-only private proof. BoxFerry's profile/producer-receipt
and application-consumer contracts remain separate and no Lens depends on it.

## Mandatory configured-bind source proof

The exact runner separately projects only the first selected bind-test panic
before the first exact cleanup marker: fixed `native_bind_relabel_tests` basename,
positive line (at most six digits) and column (at most four). Later cleanup or
aggregate assertions cannot replace that causal site. If unavailable, a fixed
`location=unavailable` diagnostic is emitted. Thread labels/IDs, panic messages,
asserted values, absolute paths and private native output remain suppressed.
Modern optional thread IDs are recognized but never printed. Failure, causal
stage, all preceding fifteen test invocations, timeout and cleanup semantics stay unchanged;
these diagnostics grant no capability or successful result.

This addresses diagnostic incompleteness after main run `37796227350` at
`4889ea116eaffaeebdf87ee1850f5ab51bf04292` failed upstream-rootless at
`bind_relabel_rendered` (exit 101). The failed evidence is retained; existing
output identifies neither cause nor transience. The prospective diagnosis is
`./scripts/native-conformance.sh upstream-rootless` at the independently reviewed
exact diagnostic candidate, with fresh private evidence and existing bounded
rootful outer/rootless inner setup. A definition or fake-runner control is not
a diagnosis run or fix. Any identified underlying cause requires a separate
reviewed change; semantic assertions must not be weakened.

Local/main/reviewed-dispatch/release consumers still invoke the same canonical
harness and exact runner. Readback of Renovate confirms the same unique native
image/toolchain extraction, Cargo/Action ownership, grouping and approvals;
no pin, manager, path, dependency or workflow changes are introduced. Other
Lens products and the website do not consume this Docker-only runner.

The canonical local/main/reviewed-PR/release harness additionally requires
`native_bind_relabel_tests::live_bind_relabel_configuration_matches_engine`
as its fourteenth mandatory test. The
[bind-relabel-config-v1 contract](native-bind-relabel-contract.md) independently
checks CLI/rendered shared/private read-write/read-only configuration, fresh
explicit capture/typed decoding, and exact owned-container/source cleanup.
Synthetic sources stay inside the run-owned outer data volume, never host binds
or shared fixtures. The configured mode proves no SELinux effect or enforcement.

The canonical harness observes the single dockerd effective UID separately,
through a fixed read-only query with a root-owned eight-second timeout, bounded
stdout/stderr and closed failure handling. Its UID is private context, not a
software pin; it cannot be supplied by the proof itself. The emitter derives
all expected context from those harness facts and requires the complete private
four-case/two-role proof before emitting only two configured-retention groups,
four ordered markers and an explicitly unverified SELinux effect. With preceding
source producers excluding the later external-network group, raw counts are
Debian 28/44 and upstream 29/46. ADR 0016's historical coherent source cohort
remains immutable; ADR 0018 selects the later independently reviewed complete
external expectation cohort. Fresh final-candidate and consumer gates remain.

Conditional complete-artifact schema 2 retains bind-source and SELinux
obligations; default schema-1 bytes stay unchanged. BoxFerry's consumer and six
application gates remain separate, and no Lens depends on it. Other Lens
products/website do not consume this Docker-only private protocol. No package,
image, Action, toolchain or extraction path changes; existing unique Renovate
ownership/grouping/approval rules remain effective. Python/core utilities are
existing runner tools, not newly downloaded dependencies. No native or consumer
qualification is claimed until final complete gates and fresh independently
authenticated exact-head execution on both upstream profiles pass.

## Mandatory network attachment source proof

The canonical harness adds
`native_network_attachment_tests::live_network_attachments_match_engine` after
all twelve prior mandatory tests. The
[network-attachments-v1 contract](native-network-attachment-contract.md)
requires independently authored CLI/rendered roles, literal request ordering,
primary-only membership before secondary connect, both networks' active maps,
direct labels/aliases, network-scoped unique/shared singleton DNS answers and
named/direct HTTP canaries. Both roles recheck running state and topology after
effects. Five run-owned resources are cleaned before the other role starts;
whole-test time/request/byte limits reserve cleanup capacity and require two
verified ID/name absence rounds before exclusive private proof publication.

Failure-only attachment diagnostics now latch the first closed work boundary
separately from the first cleanup boundary (role/terminal/Drop and static slot/
operation). Existing caught failures, later cleanup and generic markers cannot
replace those records; cleanup-only failure does not invent a work cause. The
exact wrapper rejects malformed/unknown/suffixed/duplicate records and exports
only the closed family for the exact failed test, preserving legacy markers and
numeric status. Pure Rust and fake-Cargo controls check first-cause retention,
privacy and unrelated/success-path suppression. The first internal cause of
failed run 40113370193 remains unknown; no assertion, expected effect, cleanup
attempt, resource/stream/time limit, native I/O, proof ABI, emitter order, pin or
capability changes. Final complete gates and fresh exact-candidate native review
remain required; diagnostic tests are not a fix or qualification claim.

For selector 6's rich network contract, the first rendered-server role
cleanup failure at DELETE can carry one closed detail from the original
attempt. It distinguishes pre-I/O admission refusal, capture refusal, a
bounded waited exit or signal, malformed HTTP, a framed non-204 HTTP status,
or unknown. The exact failed-test projector requires the detail adjacent to
its first cleanup row. A termination status alone leaves request delivery
and removal uncertain. The existing 204 requirement, exact absence reads,
cleanup order, budgets and proof reader still apply.

Advertised/rendered API and actual acquisition request API remain distinct:
upstream 1.56 versus 1.49, Debian 1.41 for both. The decoder and actual capture
exchanges must agree with the exact acquisition expectation, not merely each
other. The outer ID/image/owner/data-volume/socket and bounded setup are
independently verified; the emitter derives its expected context from canonical
harness facts rather than reading the proof back as its own oracle.

Only a complete owner-private proof projects the fixed contract and four ordered
source markers. Complete future raw groups are NetworkLabels, NetworkAliases
(both primary/secondary), and NetworkMultipleAttachment. The old 22 network
markers cannot replace the new effect/ownership/cleanup proof. No IPv6, IPAM,
static address, options, NAT or additional internal/external group is promoted.
With current parameterized identity, health and port proof, future raw counts
are Debian 26 capabilities/40 shapes and upstream 27/42; counts alone are not
evidence. These were intermediate producer counts. ADR 0016 now selects only
complete groups from the coherent source cohort; historical bytes and later
final-candidate/consumer gates remain mandatory.

Local/main/reviewed-PR/release native consumers share the same canonical harness.
BoxFerry consumer/application acceptance remains separate, and other Lens
products/website do not consume this Docker-only private protocol. No Lens
depends on BoxFerry. No dependency, operational image/toolchain/Action pin or
extraction path changes: the enabled Cargo manager and existing five-image,
toolchain and Action managers retain unique ownership, grouping and approval
rules. Historical evidence remains excluded from operational updates.

The changed admission candidate remains unqualified until final complete gates, fresh exact-head
native execution and authenticated independent review pass. No publication,
deployment, platform/Swarm expansion or application acceptance is authorized.

## Mandatory health and metadata source proof

The canonical native harness requires
`native_health_metadata_tests::live_health_metadata_matches_engine` in every
exact Debian/upstream rootful/rootless lane. The original
[health-metadata-v1 contract](native-health-metadata-contract.md) supplied the
independently reviewed groups selected under ADR 0016. The current private
producer and reader use health-metadata-v2 under
[ADR 0058](decisions/0058-disabled-health-raw-source-projection.md).

Independent CLI/rendered pairs prove direct container-label retention, shell
health execution, actual failed checks during positive grace, explicit zero
without inherited positive grace, early-success termination of grace,
recovery/regression, and inherited/disabled controls. Positive regression
requires both failed completions and the observed unhealthy state before the
same actual StartedAt + 20-second boundary. Late-only failures cannot qualify.
Time, request and response-byte caps reserve cleanup capacity inside the same
aggregate budgets; work exhaustion never resets the ledger. Derived images,
the seed and every owned container need exact identity/ownership and two final
absence rounds before exclusive private proof publication.

The current emitter reads the complete owner-private proof. Both disabled roles
must carry the literal singleton `["NONE"]` from inspect. The producer
checks the same start, running state and no sentinel on both reads, with the
separate inherited positive control. The raw HealthDisabled singleton joins
the previous health groups. The combined CommandClear, health and lifecycle
receipt has 38 groups/62 shapes on Debian and 40/66 upstream, including the
two complete resolver groups from ADR 0059. Validate the
complete unmodified raw receipt with
`#/$defs/current_native_lane_manifest` in the
[native evidence schema](native-evidence.schema.json). This entrypoint is
for canonical parameterized-identity lanes with the prescribed IPv6 outcomes.
The reviewed-envelope root, archived health-metadata-v1 records and selected
catalogue keep their existing acceptance. Exact-run and consumer gates
remain mandatory.

Local execution, main Check, reviewed-PR native dispatch and Release validation
share the unchanged canonical `scripts/native-conformance.sh` entrypoint.
BoxFerry consumes sealed admission and runs its own consumer/application gates;
other Lens products and the website do not consume this private Docker proof.
There is no Lens product dependency on BoxFerry. No image/action/toolchain pin
or extraction location is added or moved. The new dev-only libc 0.2.189 pin
uses the already locked version/checksum and Renovate's enabled Cargo manager;
see [dependency policy](dependency-policy.md). Ownership at that checkpoint covered the
five native image references, Cargo/toolchain and Action pins;
historical evidence remains outside operational managers.

The changed admission candidate is unqualified until complete gates, fresh exact-head native
execution and authenticated independent review pass. It does not establish
application readiness, SELinux effects, release or deployment approval.

The complete inert review artifact has offline exact-byte, schema, order,
privacy, context-binding, and fail-closed opaque-artifact tests. These verify
serialization, not destination existence, data migration, or native Engine
compatibility. See [the conditional version 1/2 format](complete-artifact.md),
[ADR 0009](decisions/0009-complete-inert-artifact.md) and
[ADR 0015](decisions/0015-bind-relabel-intent.md).

DockerLens #94's authored offline bind-relabel controls cover all four literal
`ro,z`/`rw,z`/`ro,Z`/`rw,Z` request forms at API 1.41 and 1.56 with test-local
rootful/rootless facts. They also cover unchanged schema-1 bytes, conditional
schema-2 obligations, mixed structured mounts and external-volume ordering,
bind-only/colon/duplicate refusal, missing capability/API/mode boundaries,
bounded source decoding and value-free unsupported capture findings. These
also cover Mode/RW conflicts in both directions, unavailable-field controls,
lexical destination collisions across all mount domains, preserved authored
bytes and distinct-path positives. The reviewed-record root vocabulary now recognizes both configured-retention
bind capabilities and all four shapes. Vocabulary-only definitions grant no
admission; root enum parity with Rust remains checked. At the historical four-profile
checkpoint, ADR 0016 admitted only the exact independently reviewed complete
bind groups. Historical evidence stays unchanged and fresh final-candidate
configured-retention qualification on both upstream profiles remains required.
No SELinux effect proof was executed;
actual labeling/enforcement requires separately suitable host conditions and
evidence, not a passing mode-inspection check on SELinux-disabled CI.

For Rust changes, `./scripts/format-lint.sh --fix` provides local formatting and lint feedback.
The target-module checkpoint has an exact network request regression alongside
the existing container and graph tests. These offline checks preserve the
0.1.0 contract; they do not prove new migration shapes or native compatibility.
The typed-network offline cases exercise create/external separation, multiple
attachment request order, alias and IPAM encoding, redacted prerequisites,
invalid topology, missing capabilities and the API floor. The #31 negative
cases for overlapping IPAM pools, subnet-base and broadcast gateway/auxiliary/
static addresses, and static-address collisions are offline library-policy
rejections before any Engine request. IPv4 `/31` and `/32` bridge parent subnets
remain an explicit planning rejection; this extension does not establish their
Engine behavior on any API or daemon mode.
For native assertion failures, the exact-test wrapper may expose the selected
native test's fixed source basename and bounded numeric line/column. It does not
print the assertion message, compared values, thread name, or absolute build
path. The location is diagnostic only and never changes a failed outcome.
The CLI network oracle also emits only its closed create/inspect/assert phase
and, on a failed command, a closed exit and stderr category. Native stdout and
stderr are bounded independently to 8 KiB; raw bytes remain private. A category
such as a disabled firewall identifies a failure to investigate, not permission
to skip the assertion or admit an unsupported result as positive evidence.
Before creating run-owned resources, the canonical native harness requires the
host `br_netfilter` module and both `bridge-nf-call-iptables` and
`bridge-nf-call-ip6tables` to read back as `1`. Already-ready hosts need no
load. Local, unknown, and other untrusted environments perform read-only
checks and fail if a prerequisite is absent or disabled. Only a positively
identified GitHub-hosted Linux `native-conformance` job for this repository on
trusted `main` push or workflow dispatch may attempt only
`sudo -n timeout --signal=TERM --kill-after=2s 10s modprobe br_netfilter`;
the root-owned timeout bounds that exact module load, and the helper then
requires the same readback. A separate outer deadline is only a fallback:
an unprivileged runner cannot necessarily signal sudo's root process group.
These environment values prevent accidental local mutation, not impersonation by a
root caller. The harness never changes sysctls, unloads modules, installs
packages, changes forwarding policy, or treats the host check as proof of the
inner daemon's network behavior. Failures expose closed categories, not
subprocess output. This bounded prerequisite does not relax any native test.
On a failed edge-side DNS positive, the network test may create one exact
run-owned diagnostic peer. Its closed summary distinguishes resolver setup,
default/explicit/dotted A lookups, named/direct-IP HTTP and cleanup without
exposing daemon output. Optional probes respect the exact runner's 180-second
deadline, reserve cleanup/reporting time and cannot turn the failed positive
into a pass. A timeout before the failure branch may prevent any summary;
SIGKILL or host failure can prevent cleanup. No retry or diagnostic result
establishes compatibility without the original assertion passing.

The native #31 network test uses an independent Docker CLI bridge oracle,
direct Engine GETs, an externally seeded bridge, and test-only application of
the inert renderer requests. It checks two rendered network creates, ordered
secondary connects, per-network alias DNS and traffic, static IPv6 peer traffic,
bridge-interface MTU, and the unchanged external network identity. Isolation
uses separate backend-only and edge-only CLI peers: each positive local DNS
control explicitly queries the IPv4 A record and checks an exact parsed answer
for the inspected endpoint IPv4, excluding the resolver's address and partial
matches, before local HTTP succeeds. Each DNS oracle verifies the peer's embedded
resolver configuration and queries `127.0.0.11` explicitly. The isolation
fixtures are distinct, running, single-network peers with canonical inspected
IDs and distinct IPv4 addresses. Both carry the literal `edge-sentinel` alias;
from each peer, an absolute A query to the embedded resolver must contain the
complete named answer set of exactly that peer's inspected IP, with no extra,
foreign, malformed, or truncated answer. Named HTTP to the shared alias must
return distinct local canary bodies, and backend-to-edge direct-IP HTTP must
still fail. Ordinary unqualified named HTTP for rendered app aliases remains
a separate positive traffic check. This proves collision-scoped local alias
selection and route isolation, not unshadowed `NXDOMAIN` or all DNS-forwarding
behavior. Run `36504139504` observed Debian rootful `cli_resolver/other/other`
for an unshadowed foreign-name query on the internal backend. That closed
result did not prove either forwarding or an alias leak, and no timeout is
accepted as isolation success. Collision failures expose only fixed-category
diagnostics from bounded CLI output. A dual-homed app's edge IP is not an
isolation oracle. Closed DNS and HTTP markers distinguish each stage. The
executor allows only the run-owned network and
container names, including exact `networks/{id}/connect` paths. The separate closed
`network_probes` manifest field retains the original nineteen network renderer
shapes and appends `NetworkBridgeIccDisabled`,
`NetworkBridgeMasqueradeEnabled`, and `NetworkCreateLabelsValueDomain` only
after the exact ignored test passes; these three added markers do not extend
`admitted_shapes`, catalog capabilities, or a compatibility claim. IPAM fields,
labels, masquerade and host-binding options have request/inspect checks, not
independent kernel-behavior proof. Matched control bridges differ only in ICC;
both have independently healthy same-bridge peers, with the same direct-IP
inter-peer HTTP probe succeeding when enabled and failing when disabled. This
uses no external DNS or Internet dependency. Both
masquerade values are accepted and inspectable, but this does not prove their
routing or NAT effect. Representative empty and non-ASCII/escaped network-label
values are checked through independent CLI and inert-rendered creates and Engine
inspects; this does not prove every key or length boundary.
The separate ignored internal-network proof gets its own 180-second bound after
the general network test. It compares independently CLI-created bridges with
matched inert requests sent to Engine, then checks direct Engine inspect values.
The rendered internal and ordinary bridges both enable ICC and masquerade; their
single-homed peers must each have healthy same-bridge HTTP. A task-owned BusyBox
HTTP sidecar and the nested Docker daemon attach to one separate outer
bridge with distinct private IPv4 addresses and network namespaces. The ordinary
peer must fetch the sidecar by direct IPv4 before and after the internal peer
fails to fetch that same address. The sidecar is not in the inner Docker host
namespace: traffic from inner bridges crosses Docker's FORWARD path. No public
Internet or DNS result is involved. Sidecar setup failures expose only closed
phases, error categories, and a fixed canary-write stage. A successful write-stage
marker proves only that the health file was written, not that HTTP started or
that the permission text came from the sidecar rather than the selected outer
backend logs query.
The HTTP document root contains only the synthetic canary. Private httpd stderr
is captured outside that root with owner-only permissions, capped at 8 KiB or
less by a checked file-size limit in the HTTP process subshell, and removed
on exit. Supported shells use 512-byte or 1-KiB limit units; neither can exceed
that cap. Limit setup failure prevents HTTP startup and fails the lane.
A unique, exact closed cause marker from a nonzero httpd return takes precedence
over unrelated outer backend logs-query errors. Missing applets and shell errors
remain distinct causes. Missing, conflicting, or malformed cause markers do not
establish an attributed cause. These
diagnostics preserve sidecar privileges and cannot turn a failed lane into
positive network evidence.
A panic-time inner cleanup attempt separately reports a closed pass/fail result.
Neither marker prints native output or turns a failed lane into evidence.
A positive ordinary-bridge control and a blocked internal
probe are both required independently; reachable internal traffic fails the
proof even when all request and inspect fields match.
The negative HTTP probe requires a successful Docker exec carrying a fixed
`blocked` result from the running peer, with the control fetching the exact
canary again afterward. Outer command timeouts and Docker exec failures cannot
count as blocked traffic. Every proof operation reserves time for bounded
label-verified cleanup within the 180-second runner deadline. Failed removals
stay in the cleanup ledger for a retry, and only an exact direct Engine 404
clears an uncertain resource. Only after the live assertions and verified
cleanup does the test
replace the private network probe file with a closed positive shape result.
The manifest emitter rejects a missing, negative, malformed, oversized, or
symlinked result; a valid result adds `NetworkInternal` and its sole
`InternalBridgeNetworkCreate` shape to raw lane evidence. The separate reviewed
#68 cohort below admits only that singleton internal-network group; original
historical evidence remains unchanged. This test adds no dependency, image,
action, or tool pin,
so Renovate extraction and ownership need no change.
The three option/label additions remain non-admission evidence, and the historical nineteen
names and manifests are unchanged. IPv4 `/31` and `/32` bridge parents remain
rejected by planning, independent of any Engine acceptance behavior.
The typed-container offline regressions cover exact grouped `PortBindings`
and `ExposedPorts` bodies, host-IP privacy, wildcard conflicts, ephemeral
allocation requests, command/entrypoint inheritance and clearing, shell and
disabled health, timing, metadata, tmpfs, and runtime settings. Command clear
with an inherited or cleared entrypoint fails intent validation; only an
explicit exec entrypoint plus clear command reaches capability-gated inert
rendering. This candidate is not a native clear claim. These are local contract
tests only. #31's independent native assertions must check
resulting loopback and IPv6 exposure, repeated/dynamic assignments, mount
access, process identity, health behavior, and resource/security outcomes in
each claimed mode and API. `StartInterval` needs exact native support and a
1.41 negative boundary before any catalog admission; no generic introduction
floor is inferred from Compose documentation.
Run `./scripts/check-all.sh --check` when complete offline validation is needed. It covers format,
Clippy, a locked all-target check under the minimum Rust release declared by
`Cargo.toml`, unit and documentation tests, policy tests, and documentation build.
The MSRV check installs the exact official Rust distribution through rustup
when it is not already available, with `--no-self-update` to leave the separately
managed rustup executable unchanged. This per-invocation flag preserves compiler
distribution verification and avoids manager self-update dependence on the
current `CARGO_HOME`. Installation or compiler-check failure stops the gate.
Reviewed native dispatch and release validation run this complete offline gate.
`--fix` runs the same checks after formatting. The VS Code task calls the fast
format/lint script. Ordinary local PR preparation uses
[changed-file checks](shared-automation.md#local-and-hosted-checks), with local
tests and full local CI optional. Protected Required CI still enforces the
trusted plan. PR checks remain offline. Main, reviewed native dispatch, and
exact-candidate release qualification retain their required evidence.

The active native workflow lanes are `upstream-rootful` and
`upstream-rootless`, each with an owned outer container, inner Docker daemon,
storage volume and independent hosted job. Engine 29.8.1 is matched exactly.
The rootless lane runs a rootless inner daemon.

The #28 selector and typed-observation fixtures are offline contract checks.
The separate ignored `live_network_membership_matches_engine` native test runs
after the existing selector test and before evidence emission. It creates two
exact run-labelled active peers on the owned bridge, acquires only one exact
container ID, and compares protected typed membership to direct network GETs
before and after acquisition. The unselected peer must not gain a container
inspect request. After stopping that peer it repeats the comparison to the
actual Engine response without assuming that stopped peers remain listed.
Only successful assertions and verified fixture cleanup append
`NetworkActiveMembership`, `NetworkStoppedMembershipBoundary`, and
`ContainerInspectIdOracle` to the sixteen baseline source probes. The last
marker follows comparisons of the protected container inspect ID with both the
canonical narrowed-selection request ID and the direct inspect `Id` for exact
ID, name, prefix, and label selectors. The emitter requires all nineteen; a
failure cannot emit partial source evidence. These are source-observation
checks, not ownership, atomic-snapshot, or target-capability admission.
Both active profiles still require genuine passing runs and independent review
before compatibility claims.
They cover protected predicate replay closure, canonical list identities,
inspect response binding (including network-name fallback), explicit resource
roots, typed inspected network IDs distinct from fallback names and empty
endpoint IDs, and effective user namespace availability. Offline decoder tests
cover the typed container ID's runtime origin, privacy, and fail-closed invalid
identity cases, while a matching noncanonical caller-assembled capture remains
accepted; acquisition tests retain the four-request narrowed-name path.
The network-inspect membership fixtures additionally check protected canonical
container-ID keys, entry versus `Name` availability, the 4096-entry bound,
malformed-value diagnostics, and an unselected active member that does not
expand container inspection. These are pure decoder contracts, not proof of
Engine behavior. Independent source proof must compare a selected and an
unselected active attachment, then a stopped-peer boundary, against direct
network-inspect responses in both active lanes. A stopped peer's absence
from an active snapshot cannot establish that no other resource is shared.
They do not extend reviewed profile claims until fresh independent native tests
cover each new source shape on the exact versions and daemon modes.

The #31 source test runs after the harness creates a selected container, a
decoy, and a separate two-loopback-binding port fixture in the same isolated
daemon. It checks discovery names, labels, and image, exact ID and name,
shorter literal prefix, label, explicit-all, and exact network and volume
roots against direct Engine GET oracles and fixed CLI fixture settings. The
Compose-style project label remains advisory metadata. Narrow selectors must
never inspect unrelated containers. The test checks exact host IPs and both
bindings, selected identity, mounts, environment, health, restart, and the
origins and availability of selected effective and runtime-assigned fields.
Offline tests retain exhaustive missing, null, empty, and redacted boundary
coverage; the native source list claims only the fields it asserts.
The lane manifest records an exact closed `source_probes` list only after this
ignored test passes; it contains no native values and does not add target
capability admissions. Existing reviewed manifests and the reviewed catalog
remain historical evidence for their original shapes. The new assertions need
genuine runs on both active profiles before a source compatibility claim.

The source test's `DaemonResourceSupportOracle` assertion compares typed
`MemoryLimit` and `SwapLimit` reports with the already saved independent direct
`/info` response. It reuses the existing acquisition, checks effective origin,
independent boolean/unavailable states, matching capture scope and rejection of
another capture's scope, and adds no request. Reported false stays bounded
source-environment evidence; true stays available but unverified, even when
separate effect evidence fails. Missing, null and explicit redaction remain
unknown. Neither the assertion nor its closed marker proves enforcement or
adds a capability or admitted shape. The baseline list contains the original
fifteen markers plus this new marker; membership completion retains its three
markers, and the emitter rejects the old eighteen-marker list. Historical
reviewed evidence bytes and catalogue admission remain unchanged. These are
new assertion definitions: genuine passing exact-candidate runs on both
upstream profiles and
independent review are still required before source compatibility is claimed.
The direct oracle and acquisition are separate observations in time; matching
capture identity correlates typed evidence, not authentication or an atomic
snapshot. Offline helper tests check classification and value-free rejection
only. No operational pin or Renovate extraction path changes are introduced.

The created-volume label probe is a separate exact ignored library test,
`native_volume_label_tests::live_created_volume_labels_match_engine`. Each lane
runs it before manifest emission and reads its private, bounded
`NATIVE_VOLUME_LABEL_PROBES_PATH` file. The manifest records only the closed
`volume_label_probes` names: `VolumeCreateLabels`, `VolumeLabelInspect`,
`VolumeLabelPersistence`, and `VolumeLabelOwnershipCleanup`. These markers
alone are non-admission evidence; only independently reviewed complete lane
records can add `VolumeLabels` / `VolumeCreateLabels`. The bounded #49
candidate cohort below enables pre-merge rehearsal, not production clearance.
Native compatibility still requires genuine passing lanes and independent
review of the exact candidate evidence.

Each lane reads live Engine API version, info, container, network, and volume
responses. The harness creates only synthetic test resources and stores live
responses in a private temporary directory. The Rust integration test checks
bounded capture decoding without writing responses to the repository or CI
log. A rootful `/info` response without affirmative mode evidence remains
`Unknown` in the decoder. The target conformance test independently checks
that exactly one inner `dockerd` has effective UID zero for rootful or nonzero
for rootless, and requires positive rootless `/info` evidence before using a
test-local mode fact for planning. The gate also requires #10's live acquisition
test and an independent `native_target` test of #12's rendered request shapes
against Engine behavior.
The latter first checks independently created CLI resources and direct API
responses, including TCP/UDP traffic, before admitting capabilities scoped to
#10's actual observation. It applies only three allowlisted POST endpoint kinds
inside the isolated test daemon and checks the resulting resources, traffic,
mounts, environment, command, health, and restart behavior. Decoder-only
fixtures cannot establish this evidence. Native compatibility claims require
genuine passing lanes and independently reviewed evidence for the exact scope.

The target conformance test lives in `src/native_target_tests.rs` under
`#[cfg(test)]`; the exact-name runner selects its single ignored library test.
This lets the isolated harness use the crate-private scoped-fact validator
without exposing a public way to manufacture positive planning capabilities.
The module is included by the crate's `src/**` package rule but has no runtime
effect in a published library build. After its shape-specific assertions pass,
the test writes a private closed shape list. The manifest emitter checks that
list against the full catalog admission set before declaring positive outcomes.

### Historical Debian guest fixture

The Debian guest images were listed in the historical native pin inventory.
Each contains native docker.io 20.10.5+dfsg1-1+deb11u2; the harness checks
that installed package revision separately from /version. The upstream
images contain Engine 29.8.1. No lane installs packages at runtime. Debian 11
is a historical compatibility baseline, not current security support.
The Debian rootless image needs --oom-score-adj=0 on its privileged rootful
outer container on both backends for nested workloads. This lane explicitly
disables AppArmor for that already-privileged outer container only. The Debian
rootless lane additionally mounts its
task-owned outer data-root volume with suid,dev. Controlled independent CLI
probes showed the historical runc could not start a read-only named-volume
container when that outer mount instead had nosuid,nodev. The harness checks
the effective mount flags before native tests. The other three lanes keep their
default volume options. Admitted hosted upstream-rootless runs use the
[owned AppArmor profile](native-outer-runtime.md). The other AppArmor options
remain unchanged. Independent native runs must pass with these configurations.
The historical lane's requirements do not authorize broadening other lanes'
configuration.

Only `debian11-rootless` passes `--storage-driver=vfs` to its inner Docker
launcher, and the harness requires `Driver=vfs` in the existing bounded
`/info` capture. The other three lanes receive no driver override. This is a
test-store choice, not a production recommendation. VFS deep-copies layer
contents instead of using copy-on-write, increasing storage and execution costs;
the existing disk, memory, CPU and time limits still fail closed. This is a
historical storage-harness baseline, not HTTP-404, host-transport, or BoxFerry
readiness/product evidence; a separate removal control requires positive
exact-full-ID CLI inventory, successful native `rm`, successful empty exact-ID
re-inventory, and fresh server version/API facts.

### Active local lane execution

Run one active upstream lane with ./scripts/native-conformance.sh <lane> locally on Linux with
rootful Podman through passwordless sudo, at least 8 GiB free, and access
to the pinned GHCR and BusyBox manifests. The script caps the nested daemon
at 4 GiB storage, 4 GiB memory, two CPUs and 512 processes. It bounds the
outer image pull to three minutes, monitors space during it, and prevents an
implicit second pull. The image's native launcher starts a Unix-socket
daemon. The harness binds a second Unix socket at `/dockerlens-native` into
its private temporary directory for explicit, local-only capture and requires
a host-side `/_ping` before proceeding. This path stays outside the rootless
launcher's `/run` copy-up. It exposes no TCP daemon port. The synthetic bind
fixture is writable inside this task-private directory so the rootless mapped
UID can exercise the rendered read-write bind mount. The separate read-only
bind assertion therefore tests mount behavior independently of host ownership.

All three harness curl sites (readiness polling, the final readiness check and
the direct API GET helper) use first-option `-q` and literal `--noproxy '*'`.
This disables default curl configuration and proxy routing for the existing
explicit Unix-socket requests, without changing executable selection, inherited
environment, URLs, request counts, limits, startup cadence, privileges or cleanup.
Offline fake-client regressions check complete argv and nonzero invocation counts
for each site, including the final readiness fallback and native/status failures.
They neither diagnose historical failures nor establish native or release evidence.

The canonical harness continues to serve local execution, `check.yml` main push,
`native-validation.yml` reviewed dispatch and `release-validation.yml` exact-main
dispatch. At that checkpoint, Renovate's native-image manager uniquely extracted the
five image/fixture tag-and-digest pairs; its paths, grouping and approvals
need no edit. BoxFerry's frozen producer receipt and script-digest catalogue binding
remain unchanged: adopting a revised harness source separately requires an explicit
consumer contract or a new independently verified producer build and receipt, not a
hash-only refresh.

Every image declares a Docker data-root VOLUME. Podman disables automatic image
volumes; Docker validates and overrides the sole declared data volume. Both mount
exactly one task-labeled named volume at
the declared data root. It checks the mounted volume after launch; an
unexpected anonymous or extra volume fails the lane. A watchdog checks the
owned volume and selected outer storage every five seconds. It retries failed `du` or
`df` measurements at most twice, one second apart, to tolerate disappearing
overlay paths during traversal. Both measurements still run on each attempt,
and any measured volume above 4 GiB, free space below 2 GiB, or elapsed time
above 30 minutes terminates the lane immediately, even if that measurement's
command also reported a traversal error. Persistent command errors
and malformed measurements also terminate it with fixed reason markers;
raw measurement paths and command errors are suppressed. The normal
ownership-checked cleanup then runs. This isolated nesting setup does not
demonstrate compatibility with restrictive data-root mount flags or an
enforcing outer AppArmor profile. Failure diagnostics show the exact native test,
exit status, numeric libtest summary, fixed native marker, and closed
acquisition-error category where applicable. Daemon startup failures show
bounded container state and a fixed category. Raw daemon logs and API
responses remain private; unknown failures are unclassified. The read-only
volume shape uses fixed phase and write-exit-category markers to pinpoint
failures without publishing daemon responses or volume contents. Its
API-created container uses the independent CLI start probe to report both a
closed component category and a separate closed errno/reason token for a
failed start before checking the live read-only mount behavior.

After every required native Rust test passes, a workflow lane writes one
sanitized JSON manifest containing the exact candidate SHA, image
tag and digest, observed Engine release and advertised API bounds, the
selected acquisition API, rendering API, reported containerd and runc
component versions, daemon mode, installed Debian
package revision where applicable, and the ten tested target capability
names and the closed renderer shapes exercised by the target test. Acquisition
selects at most API 1.49 even if the daemon advertises
a newer API; rendering uses the observed advertised API. The workflow
uploads only this JSON as dockerlens-native-<lane>, with a fixed <lane>.json
filename. Artifact upload failure fails the lane. A reviewer must bind
the exact artifact bytes, run attempt, and candidate SHA before adding
positive catalog evidence. No local harness definition or green offline
check creates that evidence. The manifest records Engine identity and tested
shapes, not outer mount or AppArmor settings; the reviewed exact-candidate
harness and genuine passing lane run must establish those test conditions.
It deletes its exact named container, volume, and temporary files after
success, failure, or catchable termination. SIGKILL, host failure, or hard
runner shutdown can prevent cleanup; inspect the printed exact names and
`io.dockerlens.native-run` labels before manual removal. Never global-prune.
The validation-only `scripts/native-presence.py` helper gives preflight and
cleanup a closed `present`/0, `absent`/1, `unknown`/2 protocol. Only an actual
completed native exit 0 or 1 with completely empty combined stdout and stderr
proves presence or absence. Warnings (including exit 0), diagnostics on exit 1,
other exits, timeout, cancellation, overflow or unverified group termination
are unknown. The helper streams into private mode-0600 evidence with a combined
16 KiB cap, observes exit without reaping the group leader, then terminates its
group and verifies teardown before classifying. The helper and its outer
timeout share the Podman client's root privileges where sudo is used. A separate
six-second timeout with a two-second kill fallback bounds the actual client
inside its teardown group, even if the helper is killed.
This applies to the daemon container, sidecar, network and volume, including
all positive absence readbacks and generated-name preflight. The existing inner
Docker exact-name cleanup listing uses the same helper: only completed empty
exit 0 on both streams establishes absence. No query or mutation is added.
Unknown presence retains the private run directory for manual review, attempts
label-verified removal where possible, and fails teardown even when later
readback succeeds. Raw diagnostics never reach logs. Mocked regression tests
exercise these outcomes without launching a native runtime; they establish no
new compatibility or capability admission.
Each cleanup command retains its eight-second deadline and two-second kill
fallback; for elevated Podman the timeout also runs under sudo so it can signal
the root-owned client. Only a task-named container with the matching run label
is removed with `--force --time 0`: Podman's default ten-second stop grace
otherwise exceeds that command budget. The daemon container and sidecar are
removed before their exact network and data volume, which are never force-removed.
Removal errors expose closed categories, with raw Podman output suppressed.
The success summary is printed only after all cleanup and absence readbacks
pass; a manifest written earlier is not passing lane evidence by itself.

Release validation checks the supplied full SHA against current `main`, runs
the complete gate, runs both active native lanes independently, then rechecks
current `main`. Its aggregate gate fails on any failed, skipped, or cancelled
job. There is no publication or deployment job. Both active native lanes run on
main push and exact-candidate release validation. Automatic PR and merge-group
checks follow the trusted offline plan and report offline-only evidence. The
existing `check-gate` aggregate emits the stable `Required CI`
check context on PR and main events. Its `always()` aggregate still requires
offline success plus the expected PR-native skip or main-native success; failed,
cancelled or unexpected skipped results refuse. In the historical #13 harness workflow, the trusted-main
validation-only dispatcher was used against its
exact reviewed draft head; passing PR CI alone is not native compatibility
evidence. The main-push and release native gates remain mandatory after merge.
Their time and resource budgets need review after genuine hosted runs. A lane
definition is not a compatibility claim until its native evidence passes.

The validation-only `Reviewed native validation` dispatcher is bootstrapped
before the #13 native suite. It does not make the still-failing release gate
pass or establish compatibility on its own. With the dispatcher on trusted
`main`, a maintainer can review the exact head and bounded native
harness of an open, same-repository PR (including a draft), set `pr_number`
and `reviewed_sha` to its number and full lowercase 40-character head SHA,
then run:

```sh
gh workflow run native-validation.yml --ref main \
  -f "pr_number=$pr_number" -f "expected_sha=$reviewed_sha"
```

The dispatcher requires current write/maintain/admin permissions for both the
original and rerun actors, validates the current PR head and repository identity,
runs the exact candidate's complete offline gate, and only then runs the two
exact upstream native lanes from that SHA, `upstream-rootful` and
`upstream-rootless`. Each lane rechecks admission from
trusted `main` before candidate checkout, including when only one job is rerun.
The final aggregate fails if admission, offline checks, any lane, or the final
PR-head and actor recheck fails or is skipped. API uncertainty, including a
token that cannot read collaborator permissions, fails closed and must not be
bypassed. No PR event triggers this privileged workflow. It does not merge,
publish, release, or deploy. A draft PR stays unmergeable during validation;
after both active lanes genuinely pass, review the exact head and mark it ready
before applying ordinary required-check and mergeability rules. For #13,
its native script remains only in the candidate branch until its own
implementation is verified and merged.
Record the manual run URL and exact candidate SHA in the PR: the dispatch
runs on `main` and is not an automatic required check on the PR head.

DockerLens [#42](https://github.com/Strukturpiloten/docker-lens/issues/42)
owns the canonical reviewed-PR admission script. With `EXPECTED_REPOSITORY`
absent, it retains DockerLens's native-validation repository policy. A trusted
workflow may set literal `EXPECTED_REPOSITORY=Strukturpiloten/boxferry` when
BoxFerry application validation invokes an immutable DockerLens commit
checkout; the event repository, open PR's head and base full names and numeric
IDs, and both actors must then all match BoxFerry. Unknown values and CLI
arguments are rejected before any API request. BoxFerry
[#369](https://github.com/Strukturpiloten/boxferry/issues/369) owns the
immutable consumer pin and manual-review `github-digest` Renovate ownership;
this producer change adds no pin or native workflow gate. Both consumers need
independent validation before the shared admission rollout is complete. This
helper never admits a release or publication operation.

The intended client platform is Linux. Mac client compatibility is not
validated by this scaffold. There is no macOS or Windows runner requirement.

The fake Unix-socket acquisition tests verify request framing, privacy,
deadlines, cancellation, and budget failures without a Docker daemon.
`tests/acquisition_backlog.rs` adds Linux-only full-listener-queue controls:
retained real filler connections and a separate fresh nonblocking admission
prove saturation before deadline and pre/pending-cancellation assertions.
An unlistened bound socket remains a terminal I/O failure. Successful HTTP
controls cover both immediate admission and eventual admission after a delayed
drain of the counted fillers. Each fixture uses an exclusively created private
directory, owns its descriptors and threads, bounds completion and joins only
finished threads, and checks recorded directory/socket identities before exact,
nonrecursive cleanup, including on assertion failure. Unverified worker
termination or replaced resources preserve the fixture and fail cleanup.

Linux AF_UNIX queue saturation is retried using fresh nonblocking sockets with
backoff bounded by the remaining deadline and the existing 100 ms cancellation
interval. Blocking mode is restored only after successful admission. Other Unix
platforms retain their existing timeout-connect path; this is not new macOS
validation. These controls neither contact nor authenticate an Engine, and do
not replace the complete and exact-candidate native gates on both upstream profiles.

At this transport checkpoint, Renovate's Cargo manager owned the existing
`Cargo.toml` socket2 `=0.6.5` pin and its lockfile resolution. The change
required no dependency, pin, extraction path, shared gate or manager update.
The declared MSRV at that checkpoint was Rust 1.85.

The ignored `live_read_only_acquisition_matches_oracle` test is invoked only by the
isolated native Engine harness. It reads that harness's explicit socket and
private direct-API oracle files to compare selected container, network, volume,
version, and mode semantics. A fake-socket pass is not rootful or rootless
Engine compatibility evidence.

The ignored `live_existing_volume_prerequisite_matches_engine` library test
adds a separate, exact native lane check for ADR 0008's existing named-volume
target. It seeds a task-owned, labeled volume, checks the rendered external
prerequisite and exact read-only/read-write mount requests, and verifies seeded
data access, write rejection on the read-only mount, and persistence after a
consumer container is removed and recreated. A missing volume must fail the
harness's direct Engine GET preflight before any rendered POST; Engine container
creation can otherwise create a missing named volume implicitly. The test
uses only synthetic resources and label-verified cleanup. Each passing lane
records six closed `volume_probes` in its sanitized manifest, sourced from a
bounded private test file; raw volume names, data, and API responses remain
private. These probes are non-admission evidence: they do not modify the
historical reviewed catalog or its schema, establish that an arbitrary
destination volume exists or is populated, or authorize copying or applying
data. Fresh, independently reviewed rootful and rootless runs on every claimed
Engine profile remain necessary before an existing-volume compatibility claim.

DockerLens #49 adds a separate ignored `live_created_volume_labels_match_engine`
test for created-volume labels. Offline tests enforce protected key/value,
count, aggregate-byte, duplicate and exact-wire boundaries, including unchanged
unlabelled requests and label-free external prerequisites. The native probe
compares an independent CLI-created volume with the inert labelled request,
including empty and non-ASCII/escaped values, then checks direct Engine inspect
labels, data persistence across task-owned containers, ownership labels and
exact cleanup. Its closed results are not catalogue admission: both exact
upstream lanes must pass and be independently reviewed before an exact
capability claim. Historical unlabelled `NamedVolume`
evidence cannot prove `VolumeLabels`.

The evidence emitter's bounded #31 prerequisite checkpoint maps complete,
validated existing native proof files to exactly three additional raw groups:
`VolumeExternalReference` to `ExternalVolumeReference` after all six volume
probes, `VolumeLabels` to `VolumeCreateLabels` after all four volume-label
probes, and `NetworkExternalReference` to `ExternalNetworkReference` after all
twenty-two network probes and the separate passing internal proof. The existing
`NetworkInternal` group remains separate. Missing, partial, duplicate, unknown,
or failed proof inputs reject the complete manifest; no probe name alone
admits a capability. This changes only future raw `capability_outcome` and
`admitted_shapes` emission, not the source nineteen-marker set, historical
records, schema or reviewed catalogue. Earlier #67 raw records did not emit
these three groups and cannot be retroactively treated as having admitted
them. Fresh exact-candidate runs on both active profiles, independent review and separate
new-cohort admission remain required. ADR 0012 explicitly supersedes ADR 0010's
sequencing clause to permit sealed candidate records for pre-merge rehearsal;
the six actual BoxFerry authored fixture volume-only mappings and consumer
rehearsal still gate production merge/main/release, alongside fresh final-candidate
two-profile native proof and complete gates. Those gates remain pending. No arbitrary
destination prerequisite, data availability, application compatibility or
release is established by this checkpoint. No native request, operational pin,
dependency or Renovate extraction path changes are introduced.

## Bounded container process identity proof (#74)

[ADR 0013](decisions/0013-parameterized-container-identity.md) bounds authored
user/group syntax and defines the expanded parameterized proof required before
identity capability admission. The historical proof described below remains
numeric-only non-admission evidence. #86's expanded ten-pair source proof
passed all four lanes in run `37439627551`, attempt 1. Candidate sealed
selection was governed by ADR 0014; ADR 0016 now selects the coherent
application cohort and retains all final-candidate and consumer gates.

The version-2 producer/consumer seam is documented in
[parameterized identity proof](native-identity-contract.md). The canonical check
now contains the ten pairs, while the historical numeric-only v1 record below
retains its original meaning. Only complete validated v2 proof can map the two
singleton raw identity groups; this does not automatically change sealed catalogue admission
or establish a passing native run.

### Historical v1 proof (retained non-admission contract)

At the #74 checkpoint, the exact ignored `live_container_process_identity_matches_engine` test was a
separate tenth mandatory native check; none of the existing nine checks is
removed, filtered, retried, or made optional. Its only authored setting shape
is numeric container user `1000:1000` and the already-existing `/tmp` directory
in the unchanged pinned BusyBox fixture. An independently authored Docker CLI
create and the ordinary crate-private sealed planner/inert renderer each create
one labelled container. Direct Engine inspection checks both Config fields,
the command and inherited entrypoint before either starts. Their actual PID1
workload runs `id -u`, `id -g`, and `pwd -P`; exact output must be numeric
`1000`, numeric `1000`, and `/tmp`, followed by inspected exited state, not
running, and exit code zero. Docker exec with a user override is not an identity
oracle. Rootful/rootless daemon mode and exact Engine/API context are checked
separately: the container process account is not the daemon or host account,
even where their numeric values coincide. This proves no named-user/group
lookup, arbitrary directory creation or ownership, supplementary groups,
host-mapped UID, or general user-namespace guarantee.

Each role is bound through its exact run-owned name and literal ownership
label to a distinct canonical immutable ID. Cleanup revalidates that binding,
deletes by ID only, and requires genuine direct Engine 404s for both names and
both IDs twice. A failed assertion, timeout, unresolved ownership or cleanup
failure cannot produce positive proof. Bounded commands share the runner
deadline, reserve cleanup time, and keep native stdout/stderr private; closed
markers and selected numeric panic locations alone may reach logs. Abrupt
SIGKILL or host failure can prevent cleanup and is not positive evidence.

Only after every assertion and cleanup succeeds does the test create a fresh
mode-0600 private proof bound to candidate SHA, lane, daemon mode, rendering API
and run token. The emitter requires one bounded regular owner-private,
single-link, non-symlink file, exact fields and marker order, distinct IDs,
exact names/owner, and every configured/runtime/cleanup result. Missing,
partial, failed, duplicate-key, stale, malformed or unbound files reject the
entire manifest. This is trusted-harness provenance, not cryptographic
attestation against a privileged writer able to replace a valid proof.

Future sanitized manifests add only the closed `identity_probes` group:
`ContainerUser`, `ContainerWorkdir`, `ContainerNumericUidGid`,
`ContainerProcessWorkingDirectory`, and `ContainerIdentityOwnershipCleanup`.
Raw IDs, names, owner labels and run tokens are not emitted. These markers do
not extend `capability_outcome`, `admitted_shapes`, production capabilities or
the reviewed catalogue. The schema's reviewed-record root remains unchanged;
dedicated `$defs` describe the separate raw group and private proof. Historical
evidence is preserved byte-for-byte. Fresh exact-head success on both upstream profiles and
independent review are still required; this source checkpoint claims neither
native compatibility nor #39 completion. In particular, #39 / PR #73's failed
run [`37218370132`](https://github.com/Strukturpiloten/docker-lens/actions/runs/37218370132)
remains failed, with its resource/device assertions and cleanup requirements
unchanged. No cgroup/device workaround or production admission is delivered.

The canonical harness is shared by DockerLens local/main/dispatch/Release
native execution; the offline gates also exercise its regression tests. The
consumer audit found no external raw-manifest parser: BoxFerry reads the
digest-bound reviewed records and sealed catalogue and owns its receipts and
application tests; other workflows transport/upload artifact bytes. No
cross-repository API or consumer edits are needed. All five existing native
image/fixture pins remain in `scripts/native-conformance.sh`, with unchanged
Renovate ownership, extraction paths, grouping and approvals; no dependency,
downloaded tool, or operational definition is added or moved.

## Ports-only native proof preparation (#39)

`native_port_tests::live_port_publications_match_engine` is a new ignored,
test-only extraction of the repository-authored `7345ea3` port assertions, not
the unrelated broad container-settings suite. Separate IPv4, fixed IPv6,
ephemeral IPv6 and repeated-ephemeral functions retain all eight port markers,
independent CLI creates, literal request comparisons, ordinary sealed planning,
configured/runtime inspections, TCP and UDP canaries, and exact kernel-refusal
loopback isolation. UDP controls exercise both oracle and rendered fixtures.
Each completed fixture now uses the existing exact-ID ownership-checked removal
before the next independent fixture is created: fixed IPv4 and fixed IPv6
rendered fixtures close at the end of their assertions, while dynamic IPv6 and
repeated-ephemeral IPv4 close the oracle after capturing its independent outcome
or both host-address traffic probes, then close the rendered fixture after its
own checks. Both bindings within a repeated-binding fixture remain simultaneous.
Deletion still revalidates canonical ID, name, run label and image, requires
direct ID/name 404 readbacks, and leaves the created ledger intact for the final
two absence rounds. Failed assertions unwind to cleanup; they never delete early
and continue. Pure fake-Engine trace controls exercise this same removal path,
assertions-before-delete, failure interruption and idempotent absence checks.
These fixture-isolation definitions preserve all eight shapes, TCP/UDP,
exposed-only and namespace checks and existing budgets; they are not native
qualification or permission to retry, force allocations or admit a boundary.
Context uses genuine bounded acquisition/decode scope, direct and CLI Engine
facts, and one live inner dockerd's effective UID. On the exact Debian 11
rootless profile, a coherent multiple-process scan can be resolved by proving
which daemon owns the listening descriptor for the run's mounted socket.
The host holds the socket node across the HTTP, CLI and acquisition checks.
The outer snapshot matches the recorded container identity, including its
start time, within two seconds. Its private capture accepts the canonical
65,536-byte JSON limit and one framing newline. It accounts for the backend's
snapshot calls and charges captured bytes, including overflow detection, to
the port selector's existing budgets.
The bounded guest check joins that node to a stable service generation and
process, verifies its listener and executable, and returns the observed numeric
effective UID privately. The selector checks its deadline after the final socket
and process identity reads. A missing, changed, late or ambiguous result retains
the original refusal and separate cleanup. After a successful exact port test,
the wrapper emits a closed marker if this branch was exercised. The
[shared UID checks](#debian-rootless-serving-daemon-in-shared-uid-checks) use their
own observation and original budgets. The reused outer-namespace helper retains
immutable outer identity and its held namespace FD. Before
identity publication or namespace entry, that exact FD's kernel device/inode
must differ from the helper's host/self network namespace. A name, label or
bridge intent is not a substitute; unavailable/equal identities fail closed.
The approved first-option `curl -q` keeps default client configuration disabled.

The initial `NATIVE_PORT_PROBES_PATH` contract is a fresh, exclusive,
owner-private regular file directly under validated `NATIVE_CAPTURE_DIR`.
Its bounded schema-1 `dockerlens-native-port-probes` record binds candidate,
lane, actual `engine_release`, rendering API and mode, plus the private exact
run token and `cleanup: absent`. Its nested schema-1 `probes` contains ordered
`positive` and `expected_negative` collections whose mutually exclusive union
is exactly all eight shapes. Only fixed/ephemeral IPv6 in the two exact Debian
lanes may retain the existing independently controlled
`nested_default_bridge_ipv6_unavailable` or
`nested_default_bridge_ipv6_runtime_binding_absent` reasons. These are observed
boundaries, not passes or availability claims; upstream negatives, unknown
reasons, duplicates, missing shapes and overlaps reject the entire proof.
Independent IPv4, repeated-binding, exposed-only and ephemeral positives remain
positive without promoting the negative IPv6 group. Every other requested group
still needs every required shape positive before capability admission.

The file is written only after all actual assertions and ID/name/label-verified
cleanup with genuine name/ID absence readbacks. The canonical runner requires
this eleventh ignored test by exact name before manifest emission, preserving
the exact-one execution check and 180-second deadline. The emitter validates
the private direct-child file, directory identity, owner/mode, stable bounded
bytes, full context and complete outcomes before writing any lane manifest.
Ordered `port_probes` shape/outcome/reason entries survive sanitization;
private run and cleanup context is stripped. Future raw manifests additionally
map only these explicit complete positive groups after the bound port proof
passes validation, matching `NativeCapabilityShape::required_for`:

| Raw capability | Required observed port shapes |
| --- | --- |
| `PortHostIpv4` | `FixedIpv4HostPort`, `EphemeralIpv4HostPort` |
| `PortHostIpv6` | `FixedIpv6HostPort`, `EphemeralIpv6HostPort` |
| `PortMultipleBindings` | `MultipleFixedPortBindings`, `MultipleEphemeralPortBindings` |
| `PortExposeOnly` | `ExposedOnlyPort` |
| `PortEphemeral` | `EphemeralHostPort` |

Either prescribed Debian negative for either IPv6 member withholds the entire
`PortHostIpv6` group while retaining the other four complete positive groups.
It does not label Docker IPv6 universally unsupported. Missing, duplicated,
unknown, reordered or malformed proof still rejects the entire manifest;
there is no partial-evidence fallback or generic probe-to-capability promotion.
Legacy identity proof v1 adds no identity group: future raw output contains
18/19 groups and 30/32 shapes without/with the complete IPv6 group. Complete
parameterized identity proof v2 alone adds `ContainerUser`/`ContainerWorkdir`,
giving 20/21 groups and 32/34 shapes. The baseline ten-group proof input,
historical raw/reviewed JSON remain unchanged. These intermediate mappings
did not themselves admit groups; ADR 0016 now selects the independently
authenticated coherent application source cohort. The historical tests covered
both identity versions and all four then-current lanes, complete groups,
prescribed negatives, and fail-closed
counterfactuals. These are source-evidence definitions, not reviewed admission.
Capability admission remains
separate and pending; neither an explicit boundary nor a missing file is a
positive capability or IPv4-unavailable result. The shared deadline reserves cleanup time; unknown
failures, untested/partial results, cancellation, uncertain mutation or cleanup
cannot publish a proof. Rootless low-port, missing-capability and API-floor checks are
pure pre-I/O boundaries, not native reachability evidence.

On a failed port invocation, the exact-test wrapper preserves the last closed
port progress stage before cleanup separately from the cleanup/unverified marker.
It projects the first selected-thread panic outside the optional IPv6 follow-up
scope from the port test's fixed source basename to bounded numeric line/column
only. Constant internal begin/end markers bracket the existing caught follow-up
checks; their panics cannot replace the subsequent HTTP assertion's location.
The projection waits for the complete scope stream: nested, unmatched,
malformed or unfinished scopes suppress every source site and report only a
fixed invalid-scope diagnostic. A later wrapper or Drop panic cannot replace
the first eligible location. This location and the pre-cleanup stage narrow the
failure; retained diagnostic families are observations, not universal root-cause
claims. Strict full-line finite grammars retain at most one
diagnostic per API transport/status, CLI, HTTP, namespace, IPv6 state/boundary,
isolation and runtime-binding family. Unknown fields/enums, raw values, secret
suffixes and other test targets cannot pass this port diagnostic boundary.
Primary and Drop cleanup attempts separately report only `pass`, `fail` or
`panic`, remaining reserve (`exhausted`: at most one whole second; `low`: two
through forty; `reserved`: more than forty), and mutation `clear`/`uncertain`.
These are observations after each existing cleanup attempt, not new allocations,
retries, evidence or proof of remaining resources. Deadlines, exact ownership,
repeated genuine absence checks, assertion outcomes and admission stay unchanged;
raw test, controller and runtime output remains private.

Failed API diagnostics separately retain the first closed action/phase/exit for
probe and cleanup, distinguishing curl's request timeout from the outer command
timeout and signals without printing a route, ID or response. Only a transport
failure starting the exact registered repeated-ephemeral IPv4 CLI oracle enables
an optional version GET and that same immutable ID's inspect GET. This uses a
test-only guarded seam into the existing acquisition transport, not subprocess
capture or another HTTP client; product acquisition behavior is unchanged.
The two reads share one monotonic window of at most four seconds, each clipped
to at most two seconds and the remaining original deadline before its forty-second
cleanup reserve. Insufficient time reserve skips the observations without new
I/O. The original 512-command/8-MiB retained-output counters are untouched on
every diagnostic path; this failure-only allowance separately admits at most
two GETs and charges a conservative whole-wire bound before each read. That
bound derives from the canonical 16-KiB header/body and 64-byte chunk-line caps,
bounded trailers and the longest 163-byte allowed request. The aggregate
envelope is the original budgets plus this separate two-read allowance,
not a claim that every budget is unchanged. This avoids spending cleanup
counter space: its conservative known-resource byte envelope would not fit in
the original 8 MiB even without diagnostics. Canonical framing, cancellation and terminal
time checks cover complete framing and JSON classification; no child, drain,
kill-grace or reap budget is introduced. An optional caught panic stays inside
the same closed diagnostic scope and cannot replace the original failed API
assertion. Only fixed responsiveness, exact identity, container state and
primary/secondary allocation cardinalities and `allocation_relation` are emitted.
That relation is `same` or `different` only when the already-read, owned
`8085/tcp` response has exactly two bindings: one canonical nonzero decimal
allocation for each of `127.0.0.1` and `127.0.0.2`. Missing, malformed, foreign-address or
duplicate or zero-padded entries retain `unknown`; no further I/O or time allowance
is added.
This compares observed numerical allocations, not effective RootlessKit/proxy
behavior or the cause of a failed start. A foreign or partial
identity cannot authorize further observations; malformed/late results remain
unknown. The same numerical port on different host addresses is valid and is
never rejected by this diagnostic. No readback clears mutation uncertainty,
retries start/delete, changes existing timeouts/assertions, creates an unsupported
outcome or permits a proof after the original failure.

The independently reviewed, nonqualifying isolated CLI reproduction recorded
in [#83's observation](https://github.com/Strukturpiloten/docker-lens/issues/83#issuecomment-6037955983)
completed one repeated-ephemeral IPv4 START in 16,919 ms on Debian 11 rootless
Engine 20.10.5 / API 1.41. The container ran with two different numerical host
allocations and RootlessKit 0.14.2's builtin driver listed two rows. Private logs
contained the fixed `Timed out proxy starting` marker and no address-in-use
marker. This is one fresh-daemon diagnostic observation, not the full native
sequence, capability evidence or a universal cause. Reviewed exact Debian
`libnetwork/portmapper/proxy.go` source has a 16-second docker-proxy readiness
timeout/recovery path that can outlive the prior eight-second client cutoff.
RootlessKit v0.14.2's reviewed wrapper source supports investigation of an
allocation/reservation collision, but that explanation remains a hypothesis.
No oracle source is copied or translated into the implementation.

**Historical Debian-only START allowance.** The following bound applied to the
retired Debian profile and remains preserved for its original evidence.

Only non-cleanup POST START requests for the exact registered canonical IDs and
names of `multi-dynamic-oracle` and `multi-dynamic-rendered` get curl/outer
ceilings of 24/26 seconds, and only after the independently verified
`debian11-rootless` context records matching rootless capture facts, API 1.41
and exact Engine 20.10.5 release text. The context's already accepted
`20.10.5+dfsg1` spelling requires that same exact spelling in the captured facts;
lane/environment declarations alone cannot enable the allowance. Other methods,
fixtures, profiles and cleanup retain eight/ten-second ceilings. Both extended
limits are clipped to the remaining original 180-second deadline, preserving
forty seconds for cleanup, the existing one-second KILL grace, and a further
one-second setup/reporting margin. Full 24/26 limits require 68 whole seconds
remaining; at 45 seconds the clipped limits are 1/3, and less time submits no
request. Curl remains two seconds below its outer timer. Limits are recomputed
after optional private record publication before request I/O.

All eight shape outcomes, traffic and exact assertions, command/byte caps,
original 180-second deadline, existing four-second two-GET follow-up and separate
four-second parent observer remain mandatory and unchanged. There is no START
retry, unsupported reclassification, capability/catalogue or pin change. The
private diagnostic window accepts at most 27 seconds only for its already
authenticated Debian rootless / API 1.41 oracle phase and exact name; every
other lane retains eleven seconds. Overlong, mismatched, future, reversed or
stale windows still fail closed under the same cutoff. Fresh complete gates,
independent review and all exact-final-candidate native lanes remain pending
before qualification of this timeout correction.

Only that same registered canonical repeated-ephemeral IPv4 CLI oracle's
non-cleanup POST start can also create a best-effort private start-window
record. `NATIVE_PORT_START_DIAGNOSTIC_PATH` is a mode-0600, single-link direct
child of the separate mode-0700 `$run_dir/diagnostics` directory, outside the
direct native proof inputs. The closed record binds run, lane, exact candidate,
immutable outer ID and name, created ID and name, API, phase, and the original
180-second cutoff. It starts immediately before capture and is finalized only
on that original curl/command timeout, recording the actual POST failure end.
Failure to publish or finalize leaves the optional observation unavailable;
it cannot affect the original request, assertions, eight port shapes, existing
four-second two-GET follow-up, forty-second inner cleanup reserve, or proof.

Before the existing outer run, the caller exclusively pre-creates a no-follow,
mode-0600 `diagnostics/daemon.log` and holds its original descriptor. Only the
daemon outer container gets the explicit `k8s-file` driver, that exact path,
and a 1-MiB maximum-size setting. The existing authorized setup privilege
inspection serializes the full object with `{{json .}}`, then reads canonical
ID, exact name, native-run label, observed image digest and log driver/path;
its ID must equal the actual creation ID. Mandatory `HostConfig.Privileged`
boolean validation remains separate from optional log registration.
The digest must equal the immutable digest in the expected image pin; normalized
image display names never substitute for digest integrity. Successful local
registration binds those facts to the original file's device/inode/UID/mode/link
count and a nonempty bounded startup-prefix digest in a separate private record.
Missing or mismatched facts leave the optional observation unavailable.

The parent captures only the final exact port wrapper's status. On failure,
before outer EXIT cleanup, the stdlib-only helper reads only the held local file,
in either caller mode, with no sudo, Podman, daemon query or privilege handoff.
Registration must match the exact Rust POST window's immutable outer identity
and run/lane context. Both private records reject missing/pending/stale inputs,
duplicate keys, unknown fields, oversized files, symlinks, owner/mode/link
mismatches, path/file drift, future timestamps and reversed windows. The file
snapshot has a 64-KiB total log-input cap, independent of the 1-MiB storage cap:
larger logs are unavailable rather than tail-sampled as complete. Original
descriptor and named-path metadata, prefix, and stable before/after metadata
must all match. Replacement/rotation, ownership changes, truncation/prefix drift,
concurrent writes, malformed timestamps and incomplete CRI records fail closed.
The observer never reads a replacement file or repairs its permissions.

Only complete timestamped CRI stdout/stderr records inside the actual start
through actual POST failure end enter classification. More than 80 eligible
records yields closed unavailability rather than silently dropping an early
failure; startup, post-failure and cleanup records are excluded.
Rootless trace lines are classified rather than discarded; only fixed `source`,
`category` and `collector` enums leave the boundary. No raw messages, traces, IDs,
ports, timestamps, runtime errors or diagnostic files enter manifests or evidence
archives. Categories identify observations for investigation, not attributed causes.

This separate failure-only observation has at most four seconds inside the
remaining existing parent 30-minute active budget, including helper
initialization, private record validation, file collection, classification and
TERM/KILL/reap. The parent conservatively requires five remaining whole seconds,
checks the existing watchdog, and uses Linux BOOTTIME readings before collection
and before accepting output; the helper checks BOOTTIME and a shared monotonic
deadline. The 3.5-second TERM timeout and 0.25-second KILL fallback share the
file reader's caller privileges, including ordinary non-root hosted invocations.
Normal native harness sudo behavior and workflow privileges remain unchanged.
Late, cancelled,
nonzero, oversized or
incomplete results remain uncertainty and cannot turn the original failure into
a pass. The original wrapper status is retained even if diagnostics fail, and
outer EXIT cleanup still runs. No parent budget is reset or extended. The hosted
35-minute timeout supplies no promised five-minute cleanup reserve: the existing
parent watchdog has no aggregate protected cleanup reserve, and SIGKILL or host
failure can still prevent cleanup or any diagnostic.

A bounded local Podman 6.0.2 probe preserved a caller-owned mode-0600 file's
inode for small `k8s-file` stdout/stderr and confirmed the configured driver/path
and immutable image digest. A 64-KiB overflow probe instead replaced the inode
with a different-owner mode-0640 file. The observer explicitly refuses that
rotation behavior without reading the new file or changing permissions. These
local observations do not establish hosted availability or universal Podman
behavior; fresh hosted execution must establish whether a usable source exists.

Run `37609069502` failed all four lanes before native tests because the setup
Go template projected `.Id`, which hosted Podman 4.9 could not evaluate. That is
a harness regression, not Docker compatibility evidence. The existing inspect
query now serializes the complete JSON object rather than depending on Go field
spellings; JSON's `Id` key still requires exact creation-ID matching. The offline
fixture rejects the unsafe `.Id` projection and supplies a full JSON snapshot
with normalized display name, exact digest and log configuration. Missing image
digest metadata refuses optional registration while mandatory privilege checks
and native assertions continue. This is authored fake coverage; hosted JSON
image-digest availability and the changed harness remain unverified until a
fresh exact-candidate run passes. No ImageID fallback or integrity relaxation
is introduced.

Run `37447905139` observed only a Debian 11 rootless timeout at this oracle's
POST start, followed by responsive version GET and a timed-out same-object
inspect. State, bindings and cleanup remained uncertain. That observation does
not establish a cause, an unsupported boundary, or positive native evidence;
fresh exact-candidate passing lanes and independent review remain required.

Run `37625002155` again failed only Debian 11 rootless at the repeated-ephemeral
oracle's existing 24-second POST-start limit; the other three lanes passed.
This retained failure does not identify a cause or qualify the changed
fixture-isolation candidate. Fresh exact-candidate passing lanes and independent
review remain required; no product capability, pin or catalogue record changes.

The existing main, reviewed-PR native dispatcher and Release validation workflows
all consume `scripts/native-conformance.sh`; that canonical definition now
requires the port proof in every exact lane. No new workflow, dependency,
downloaded tool, image/version/digest pin, extraction path or manager is added
or moved. Existing native script pins retain their Renovate ownership, grouping
and approvals; historical records and catalogue admission stay unchanged.
The failed-start helper is a DockerLens-only consumer of the canonical native
harness; it introduces no BoxFerry dependency. At that checkpoint, verified Renovate manager paths
owned the five image references in `scripts/native-conformance.sh`
and the unchanged toolchain and Action references; the new stdlib helper adds
no operational pin, manager, extraction path, grouping or approval change.
Genuine exact-candidate native evidence remains integrator-owned and pending.
The #91 raw-port mapping has the same canonical consumer path: local execution,
`check.yml` main push, `native-validation.yml` reviewed-PR dispatch and
`release-validation.yml` all call `scripts/native-conformance.sh`, which invokes
`scripts/native-evidence.py` only after the exact native tests pass. Lens products
still have no BoxFerry dependency, and BoxFerry consumer gates remain separate.
The changed Python mapping adds no operational pin or shared workflow definition;
the native-image manager at that checkpoint owned the five
tag/digest pairs in `scripts/native-conformance.sh`. Its extraction paths,
grouping and approvals and the existing Cargo/toolchain/Action managers need no
change. Fresh complete gates, exact-head native validation on both upstream profiles, independent
evidence review and any required later consumer/admission work remain pending.
Offline helper, emitter, harness and Rust controls do not establish native compatibility,
BoxFerry application acceptance, #39 completion or a release. Historical
evidence and all earlier worktrees remain unchanged.

## Historical Debian rootless serving daemon in shared UID checks

Health context and its callers, network attachment (selector 13), bind relabel
(14), and external network (15) continue to require a fresh numeric effective UID
consistent with the independently observed daemon mode. Their original
singleton check remains in use. In the exact Debian 11 rootless fixture, an
eligible scan of two to eight daemon matches can also be resolved within the
existing UID command. After a complete, stable guest roster, the held run-owned
socket must join the verified listening process and service generation.
The launcher binds the outer process generation at the original inspection.
Attachment, bind relabel and external network also corroborate it with their
existing outer snapshot. A missing, changed, late or ambiguous join cannot
resolve multiple matches.

Only the multiple path uses the added guest time check. The three-second owners
retain their original TERM/KILL deadlines, capture budgets and cleanup reserves.
The private joined frame supplies the same effective UID fact. Bind relabel
still uses it for the source boundary, and external network still compares it
to the independent startup UID. The startup singleton and selectors 5, rich 6
and 27 keep their existing checks. No proof schema, admission or gate changes.

Branch-specific evidence is limited to selector 11. Its exact-test wrapper
prints `port_serving_listener_verified` when a successful port test exercised
that listener join. A later selector's success or complete proof does not
distinguish the singleton check from a multiple-process join. It therefore
does not establish that a multiple occurred or that a join completed within
a three-second owner's budget.

## Reviewed target-profile records

The candidate selects the eighth source cohort from
[run `40119803977`, attempt 1](https://github.com/Strukturpiloten/docker-lens/actions/runs/40119803977/attempts/1),
source `a36e42fbaeee6585c954948c9fe3a8686d86018b`, tree
`77aee09deede1d13b23ccaccc04b5cc54f7314a2`, under
[ADR 0037](decisions/0037-reviewed-command-clear-cohort.md). Trusted-main dispatcher
`b2870473551c45a4987fa2d27bd5dee9d2dd7ee5` is distinct. Its
[provenance](evidence/command-clear-cohort-40119803977.json) binds all four original
ZIP/raw/envelope identities and the independently authored receipt. Complete exact
maps add only CommandClear/[ClearCommand] to the prior baseline: Debian31/48 and
upstream32/50. Counts summarize exact sets; they are not authority. Raw metadata
stays `raw_source_only` / catalogue `unadmitted`; only explicit reviewed envelope
selection grants the bounded candidate claim. Family validation is mandatory even
when fields are absent, under fixed source/run/version/identity-v2/canonical-port
context. EntrypointClear, all neighboring families, Debian IPv6 negatives and
unverified SELinux obligations stay unchanged. All seven earlier cohorts remain
byte-exact. The source run's 26 invocations are historical. The final candidate
requires complete and package gates, all 32 invocations on both active upstream
profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md), and
actual consumer gates.

The historical seventh source cohort came from
[run `38106164571`, attempt 1](https://github.com/Strukturpiloten/docker-lens/actions/runs/38106164571/attempts/1),
source `ef8b40c2d392c3983a3ebdc54730812352fe6b39`, under
[ADR 0019](decisions/0019-reviewed-stop-signal-cohort.md). Trusted-main dispatcher
`dd8c29435ff7734a567eb1ed4cda7d422d946bcb` is a separate identity. Its
[sanitized provenance](evidence/stop-signal-cohort-38106164571.json) binds four
authenticated archive/raw/envelope digests, seven successful jobs and the
independently supplied review receipt. Every lane passed sixteen exact tests
once/in-order. Only the complete StopSignal singleton is added: Debian 30/47
and upstream 31/49. Debian IPv6 negatives, HealthStartInterval withholding and
unverified SELinux effects remain unchanged. All six earlier cohorts remain
byte-exact; fresh final-candidate and actual consumer gates remain mandatory.

The historical sixth source cohort came from
[run `37788762974`, attempt 1](https://github.com/Strukturpiloten/docker-lens/actions/runs/37788762974/attempts/1),
source `133f2857dac77c60aa79eab1a473c5749fd459ab`, under
[ADR 0018](decisions/0018-reviewed-external-network-cohort.md). Dispatcher
`3742f1136e7921260ffab149ffb47dfecea522d4` remains a separate trusted-main
identity. [Sanitized provenance](evidence/external-network-cohort-37788762974.json)
binds successful API jobs, all four authenticated archive digests and genuine
raw/reviewed member hashes. Every lane passed fifteen mandatory tests and
cleanup, with independent primary/Sol source and public projection review.
No private proof, log body, native resource identity or credentials are stored.
The sole new capability is the complete external expectation false/true group;
Debian admits 29/46 and upstream 30/48, retaining prescribed Debian IPv6 negatives.
No other group is promoted. Snapshot assessment, schemas 1/2/3, protected values,
zero external-only requests and configured bind obligations remain unchanged.

All five earlier cohorts, including the following application source cohort,
remain byte-exact. Its historical fourteen-test run is not rewritten:

The fifth coherent source cohort came from
[run `37706460127`, attempt 1](https://github.com/Strukturpiloten/docker-lens/actions/runs/37706460127/attempts/1),
executed source `6df951eb9e112becf8124fe9f8624b1df0dfbf2e`, under
[ADR 0016](decisions/0016-reviewed-application-cohort.md). Trusted dispatcher
`719aeedf58f81a578b27649a81a2f26065115374` is a distinct workflow identity.
[Public provenance](evidence/application-cohort-37706460127.json) records the
independently authenticated API run/job/artifact identities, ZIP digests,
raw-member/reviewed-envelope hashes and independent source review. All fourteen
exact tests passed per source lane, and strict public projections passed review.
This establishes trusted harness execution and sanitized public projections,
not direct private-proof inspection or SELinux effects.

That historical selection retained sixteen/twenty-six groups/shapes and added only
complete common port, health/metadata, network attachment and configured-bind
retention groups: exactly Debian 28/44 and upstream 29/46. Only upstream adds
the complete IPv6 port group; either prescribed Debian negative withholds it.
Old twenty-two network markers, /info reports and health controls never admit
IPAM/options/static addresses/network IPv6, resource/device/init, disabled
health or start-interval groups. Identity is not arbitrary-image startup or
host UID mapping; bind configuration is not relabel effect evidence.

This is pre-merge candidate rehearsal admission. Production merge/main/release
still require complete final-edit gates, fresh 32-invocation proof on both upstream profiles
on the final candidate, fresh all six actual authored fixture volume-only consumer
rehearsals required by ADR 0012, and fresh reviewed BoxFerry consumption of
the actual authored Nextcloud/Supabase binds and desired external expectations.
Neither source run nor old #104 receipts can qualify a
changed admission candidate. #31/#343/#366 and full migration remain open.

All four earlier raw/reviewed cohorts stay byte-exact: original run
`36451790131` (10/20), #68 `37209363801` (13/23), #70 `37214738475` (14/24)
and #88 `37439627551` (16/26), each attempt 1. Together with application source
`37706460127`, these are the five earliest cohorts. External-network source
`37788762974` and StopSignal source `38106164571` complete the seven retained
historical cohorts before the eighth cohort. The original ADR 0037 source cohort
retains all four identities, with four raw members and four reviewed envelopes
under the existing digest paths. [ADR 0070](decisions/0070-upstream-profile-qualification.md)
currently selects only that cohort's two upstream records for the active catalogue.

Records conform to [the schema](native-evidence.schema.json) and bind lane,
build/package, Engine, advertised/acquisition/rendering APIs, mode, source SHA
and run attempt. Compiled exact per-lane sets, complete `required_for` groups,
and linked raw available groups must agree. Missing/duplicate lanes, partial
groups, wrong-group shapes, nonpositive outcomes and wrong source/mode/API/
evidence fail closed. Schema/parser vocabulary, markers and caller facts alone
grant no claim. Downloaded ZIP hashes matched independent API digests; each
single named raw member is retained byte-for-byte under its SHA-256 name.
New reviewed schema-1 envelopes use compact UTF-8 JSON with a trailing newline;
their separate content hashes become evidence keys without self-reference.

Python regressions pin all eight cohorts, exact active selection, source
projections, complete groups and Debian IPv6 negatives. Public Rust controls
exercise every new group with sealed profiles, request order, protected values
and all mixed schema-3/source/SELinux obligations. Existing schema-1/2/request behavior
stays unchanged apart from selected context/evidence keys.

No dependency, image, workflow, toolchain or extraction-path changes. Readback
of `renovate.json` confirms unique existing Cargo/GitHub Actions ownership and
toolchain/five-image regex managers. Grouping/approval rules stay unchanged;
historical evidence remains outside operational update streams.

`native_manifest_artifact_name` identifies the run's per-lane artifact;
`native_manifest_sha256` is the SHA-256 of its sanitized JSON manifest
emitted by the native harness after success; that manifest contains observed
image, package, runtime, API, and capability outcomes, without captured user
or daemon values. The proposed record lists each capability and the specific
request shapes its native test admitted. A generic successful lane does not
authorize every shape of a capability.

The #13 artifact is named `dockerlens-native-<lane>` and contains exactly
`<lane>.json`. Its fixed metadata includes the image tag and digest, actual
Engine release and maximum/minimum APIs, negotiated acquisition and rendering
APIs, Debian package revision where applicable, containerd/runc component
versions when reported, and the ten tested capability outcomes. Keep the
manifest bytes available for independent digest verification.

For the initial Debian 11 lane, the record must name the `docker.io` package in
the `debian11` distribution at revision `20.10.5+dfsg1-1+deb11u2`, with
reported Engine `20.10.5+dfsg1` and all three API dimensions at 1.41. The
upstream lane is limited to Engine 29.8.1; its API values must come from the
run. A positive catalog fact requires every closed renderer shape for its
capability. In particular, `PortPublish` requires separate fixed TCP and UDP
evidence, named volumes require create and both mount access modes, and restart
policy requires all four variants including limited and unlimited on-failure.
Any untested shape leaves that entire capability unadmitted. The #13 manifest's
coarse `capability_outcome` alone cannot fill `admitted_shapes`; reviewers must
trace each claimed shape to native assertions in the exact run. Unsupported
`HostNetwork` and `UserNamespace` cannot become positive catalog facts.

After independently checking the run, lane result, candidate SHA, native
manifest digest and fields, review the proposed record and preserve its exact
UTF-8 bytes in the repository. Compute SHA-256 over those bytes; that digest is
the catalog's `CapabilityEvidenceKey`. The digest is deliberately outside the
record, avoiding a self-reference. The public `NativeEvidenceReference`
retrieves the source run, candidate, native manifest digest and record digest
for an admitted profile. Its constructor checks only syntax and cannot add a
catalog entry. A checked-in historical native run can establish source
evidence for a later catalog commit; each changed candidate and release still
needs fresh complete checks and native validation. Never substitute the historical
source SHA for the final candidate SHA or infer an API version from a release
label. Public resolver and inert rendering tests cover the admitted records.

## EXIT-trap cleanup command status

`tests/test_native_cleanup_command_status.py` extracts the real cleanup wrapper,
outer command owner and removal classifier, then calls only a fake client from
a genuine EXIT trap. Direct and command-substitution controls cover original
job statuses 0, 1 and 101 against client statuses 0, 7, 124, 130 and 143 for both
Docker and the unchanged Podman path. They independently assert the client result,
closed removal classification, original shell exit and exactly one client call.
Timeout/cancellation numbers here are returned statuses, not elapsed timeouts or
delivered signals; existing deadline and cancellation tests remain separate.

An isolated run with actual Bash 5.2.21 reproduced the Docker branch's bare
`return` selecting the pre-trap status instead of the preceding command status.
The same baseline controls passed on actual Bash 5.3.20. Explicitly returning
`"$?"` preserves the command result on both; a Bash 5.3-only run cannot demonstrate
the original defect, and a compatibility setting is not a substitute for the
actual older interpreter. The committed tests use host Bash without downloads
or version-based skips; private runs can select an already-available interpreter
without adding an operational dependency. These are local fake-client observations,
not proof of the executed shell version or root cause of a historical hosted run,
successful native cleanup, native acceptance, or changes to the pending runtime's
qualification requirements.


## Host GNU timer selection (#295)

The existing process-lifetime, cancellation, descendant-absence, private-file and
publication-cutoff controls use the same explicit GNU timer selector as host
production callers. Their expected statuses and time bounds remain intact.
Ordinary unittest discovery includes selector refusal/custody/identity controls;
CI emits the selected fixed system path and version without collecting private
arguments. Focused red/green provider comparison is source verification only.
It does not establish the exact historical hosted executable or replace fresh
complete and native gates. The documentation task retains its 1020-second
policy budget for complete unittest discovery and the whitespace check. The
separate MSRV task retains its 900-second budget.

Current image pins are listed under [active native image ownership](dependency-policy.md#active-native-image-ownership).
