# Original-owner PIDs27 experiment

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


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
Complete final-source gates, independent review, fresh native evidence on both upstream profiles
and whole-lane cleanup remain mandatory. Rootless systemd/delegation remains a
separate prerequisite; no package release is requested yet.

The Linux-only test module `src/native_pids_tests.rs` supplies canonical native
invocation 27, followed immediately by the independent `native_pids_proof.py`
reader. This is test-only source infrastructure. It does not admit PidsLimit,
establish arbitrary destination delegation, execute generated product output,
or qualify an unrun lane. Prepared nofile 28 remains outside this change.

[ADR 0041](decisions/0041-original-owner-pids-experiment.md) adopts the integration
seams in [ADR 0040](decisions/0040-pids-runtime-source-session.md). Linux validation
does not add macOS native testing or Windows support. The public library keeps
its unsafe-code prohibition and has no new executor or public transport API.

## Closed measurement refusal diagnostics

Baseline run 41274026896 at exact 10cf passes the first 26 native invocations in
both rootful lanes, then PIDs27 returns a private measurement refusal. The
preceding pids_context marker does not identify which measurement check failed.
Issue #157 preserves only the existing static error code after terminal cleanup,
using a separate 78-code packaged measurement registry. The original 32-code
constructor/setup registry and its API remain unchanged.

Only the exact selected PIDs test may emit a failure-only
`DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=<closed-code>` line. The Rust
producer maps unknown values to unclassified; the wrapper validates original
private capture bytes and the exact registry integrity before projection.
Unknown, injected, duplicate, truncated, mixed-family or foreign-selector records
cannot supply a phase; any measurement prefix contradicts success. No native
values, IDs, paths, exception text or raw frames cross this boundary.

The inventory covers context, control/artifact, request creation, worker/root
protocol, measured validation and acquisition helpers reachable from measure.
OuterFinalize and its pids-shutdown code are after measurement and excluded.
Existing workload, failure/cleanup dominance, predicates, receipts, 32-invocation
order, eleven native owners and all time/output/resource bounds remain fixed.
The registry is test-only under src/**; existing Cargo package inclusion covers
it, with no manifest, dependency, software pin or Renovate manager change.

Both rootless baseline lanes separately refuse the deliberate systemd fixture
prerequisite; the actual upstream-rootless Ubuntu24 legacy SDK verifies its
label and removes its profile. This diagnostic establishes no kernel cause,
PIDs support, fixture repair, host migration or native qualification. Final
independent review/complete gates and fresh exact-source native evidence remain
due before diagnosing the actual rootful measurement code.

### First measurement EOF caller

Issue #172 adds an optional suffix to the existing `code=pids-eof` refusal only:
`caller=locate_batch|sample|seal_measurements slot=<fixed-slot-or-none> phase=<fixed-phase-or-none>`.
This describes the caller request awaiting a reply. EOF does not establish that the source
entered that operation or identify a kernel, topology, budget or exception cause. No source-side
cause or stderr category is inferred.

The original exact-read EOF latches the first non-cleanup measurement caller. Sample retains
only one of the six existing slot enums and before, at_limit, after_failure, control or
after_release; after_failure is finite16-only and control belongs to the other slots. The two
other callers require slot/phase none. An unknown first caller remains unknown; subsequent
requests and cleanup cannot replace it. Constructor phases and their original diagnostics stay
separate, as does successful terminal EOF. No diagnostic is emitted for successful work.

The immutable snapshot is projected only after the existing terminal cleanup and only alongside
the original pids-eof error. The original error, registry/hash and cleanup handoff remain intact.
Missing context retains bare pids-eof. The original private-capture parser requires one complete,
closed record after the cleanup marker; wrong-code/slot/phase combinations, unknown fields,
duplicates, mixed families, foreign selectors, truncation and success contradictions cannot
supply caller context. Configured Unlimited predicate10 now correlates a passing bit with null,
without a minus_one fallback; the actual CREATE guard is unchanged.

This adds only in-memory observation plumbing at existing request/read boundaries. It adds no
request, read, retry, IPC, clock, probe, collector, deadline or resource allowance and changes no
successful wire/proof/reader bytes, measurement predicate, public API or admission. The canonical
32 invocations, owner scopes and operational pins stay unchanged; existing Renovate ownership
needs no new extraction path, pin, grouping or approval rule. Focused synthetic/socket controls
are not fresh native qualification or verified cleanup.

### Configured-fixture witness

[ADR 0052](decisions/0052-controlled-pids-create-observations.md) corrects the controlled CREATE
readback expectation using exact-version Engine source review: nonpositive CREATE PidsLimit is
normalized to a nullable pointer, so these two independently authored, identity-bound Unlimited
CREATE slots require explicit null. Missing never aliases null; finite 16/64 and every other
guard remain exact. This test-specific readback contract does not interpret unknown public source
null as authored unlimited intent or prove an actual unlimited kernel effect. CLI argv and the
independent complete API literal still request numeric -1. UPDATE is outside this correction.

Physical case creation visits the existing rendered/API controls first, at logical
indices 3, 4, 5, then CLI controls 0, 1, 2. Each original configured-state guard
still fails immediately; no worker starts unless all six cases pass. Definitions
are restored to logical order 0 through 5 before the first start. Slot identities,
indexed ownership/attempted flags, subsequent starts, measurements, proof order,
strict value checks and witness schema remain unchanged. This ordering can expose
the independent API unlimited control before a CLI unlimited refusal; it does not
interpret null as explicit unlimited or establish PIDs enforcement.

Successful execution uses the same six creations/inspects and call budget. A
failure can consume more of that existing six-case budget than a CLI-first
failure did. The original absolute deadline, call/byte/resource limits, cleanup
reserves and teardown owner remain authoritative; no probe or runtime command is
added and no reserve is renewed. Fresh native execution must establish actual fit.

Run 41281982479 at exact candidate 946be4f returned
`pids-configured-fixture` in both rootful lanes. That code alone does not reveal
which of the six slots or configured-state predicates failed. It occurs after
creation and the by-name ownership bind, at the later by-ID inspect guard,
before starting any of the six workers. It does not identify a PIDs enforcement
failure or justify treating null as explicit false.

For this code only, the existing measurement marker may append one closed
suffix, in fixed order: `slot`, `checks`, `shapes`, `lengths`. The complete line
is at most 320 ASCII bytes inside the unchanged private capture ceiling. Bare
measurement lines retain their 96-byte limit and the same 78-code registry/hash.
The six slot values are `cli16`, `cli64`, `cli_unlimited`, `rendered16`,
`rendered64`, and `rendered_unlimited`.

`checks` contains exactly fourteen bits, left to right; 1 means the original
predicate matched. All are evaluated against the same already-fetched immutable
inspect response, including checks after the first mismatch:

1. HTTP status equals 200.
2. Returned ID has canonical syntax.
3. Returned ID equals the created ID.
4. Name equals the owned name.
5. Configured image equals the borrowed image.
6. Original owner label equals the current run.
7. Running is boolean false.
8. PIDs experiment label equals the current run.
9. PIDs slot label equals the fixed slot.
10. PidsLimit is explicitly present: exact numeric 16/64 for finite slots, or JSON null for
    the two owned Unlimited CREATE slots. Outbound request intent remains numeric -1.
11. Init is explicit boolean false.
12. Entrypoint equals the authored one-element array.
13. Cmd equals the authored three-element array.
14. RestartCount equals numeric zero.

`shapes` contains twelve comma-separated enums in this order: Id, Name,
Config.Image, original owner label, State.Running, PIDs experiment label, PIDs
slot label, HostConfig.PidsLimit, HostConfig.Init, Config.Entrypoint, Config.Cmd,
RestartCount. A missing nested path is `missing`; explicit null is `null`.
The remaining closed classes are `false`, `true`, `zero`, `minus_one`, `sixteen`,
`sixty_four`, `integer` (all other integers), `number` (non-integer JSON number
representation), `string`, `array`, and `object`. These are categories, never
arbitrary observed values. `lengths` contains two bits for an Entrypoint array
of length one and a Cmd array of length three, respectively.

The private witness retains only the slot enum, boolean arrays and shape enums.
It adds no daemon, clock, filesystem, process or controller read and changes no
acceptance predicate. It carries no inspect clone, ID/name/image, labels,
argv, run/nonce, deadline or exception text. The original failure branch emits
it only after terminal cleanup. An unavailable witness or all-passing check set leaves the original bare phase
and failure intact; an all-passing witness cannot accompany a configured-fixture
refusal.

The existing exact-selector private-capture parser reconstructs only this fixed
suffix for this one code. Missing, unknown, duplicated, reordered, truncated or
wrong-cardinality metadata cannot project; mixed observation families, foreign
selectors and any success contradiction retain their original refusal rules.
No new diagnostic family, capability, collector, runtime authority, workload,
budget, cleanup rule, dependency, pin or Renovate ownership is introduced.
Independently authored inspect mutations cover every predicate and simultaneous
failures; wrapper controls cover the fixed vocabulary and failure/cleanup
precedence. These are source controls, not native qualification. Fresh exact
native observations are still required to identify the actual discrepancy.

## Launcher prerequisites

The launcher reuses its existing inner cgroup version and driver queries to
refuse an incompatible fixture before any of the 27 native invocations or the
PIDs prebuild. Cgroup v2 is necessary in every lane. Rootless lanes require a
systemd-backed fixture; rootful lanes permit systemd or cgroupfs. Query failure,
missing metadata and malformed metadata produce closed, value-free errors and
retain the original lane EXIT cleanup owner. No new probe or fixture repair is
performed, and the original invocation order, budgets and prebuild gate remain.

Passing this check establishes only necessary reported metadata. The original
Rust `PidsSession::context` still requires `PidsLimit` and the complete context;
actual delegation, attribution, enforcement and cleanup require the unchanged
experiment and independent reader. Rootless none/v2 cannot qualify PIDs27.
The early refusal does not provide a successful native lane or a fallback.

## Custody and the original budget

The original `HealthRun` retains its immutable 180-second terminal deadline,
400-call/4-MiB parent capture ceiling and 100-call/2-MiB cleanup reserve. Ordinary
work stops before its original 46-second cleanup reserve. Root and controller
protocols derive a single monotonic deadline from that owner; neither creates a
new workload window. Destructors retain this deadline and never authorize a new
runtime or a guessed process identifier.

Before root acquisition, the actual selected outer runtime is inspected through
the original actor's canonical bridge. Its exact CID/labels, running state,
restart count, runtime StartedAt and private cgroup-namespace configuration are
retained. Actual host `/proc/PID/stat` start ticks are measured separately.
The second observation is a second actual inspection after root acquisition,
before confirmation; it is not a clone reported as a measurement. A third actual
inspection follows inner cleanup. All three must agree.
The final inspection uses the cleanup capture limit. The same bounded bridge
reads the original outer snapshot and performs the selected backend's image
binding before forwarding only the custody fields required by PIDs. Both
namespace field spellings, when present, and mount and network shape still
reach the existing checks. Launcher argv and unrelated inspect fields are
discarded by the bridge. Query counts, deadlines and reservations are unchanged.

The privileged source receives one caller-private capture-directory descriptor
over an exclusively owned socketpair. SCM_RIGHTS is accepted only for that
bootstrap. Every inbound Rust read, including EOF, uses safe `rustix::recvmsg`
with no ancillary capacity and rejects truncation or other unexpected flags.
The fixed source request vocabulary cannot select a command, PID list, kernel
path or source-provider implementation. Runtime reverse reservations debit the
original parent's call/body budget before acknowledgment and before HTTP I/O.

The root source and external source reads share fixed limits of 32 MiB and
65,536 physical operations. External file/copy/proc/nonce costs are preflighted
before reads; root binding reserves those costs from the same ceiling. This
reservation is accounting, not authentication or a claim the root performed
the caller's I/O. Root output plus stderr stays within 64 KiB, canonical owner
input within 8 KiB, and frames within 16 KiB. Final source totals, descriptor
reservations and actual received output bytes are checked before acceptance.

The build receipt has a separate bounded prebuild deadline before invocation 27.
It never counts as the live source experiment or renews its deadline. Existing
Cargo owns the exact dev-only `rustix` and `sha2` declarations and Cargo.lock
integrity; the Cargo manager already covers Cargo.toml/Cargo.lock. No duplicate
Renovate manager, new download pin, runtime image or historical-fixture update
is needed. Maintained version policy still applies to future changes.

## One inert executable, six controlled cases

The static witness is built without execution and retains exact candidate,
compiler/toolchain, architecture, Cargo/source hashes, optimization/linker flags,
ELF and bounded installed-tool/consumed-CRT provenance. GCC's reported native
target remains raw. Only the exact same CPU's standard GNU Linux triples and
the explicit SUSE/Red Hat suffixless GNU aliases are accepted; there is no ABI
or architecture fallback. OS wrapper hashes do not attest their interpreter or
the entire implementation closure, which remains explicitly unresolved.

The same artifact implements the fixed outer-guest controller. It runs outside
the six inner enforcement leaves, accepts only Prepare/Event/Seal/Close, and
has no fork, exec, runtime API or cgroup write. It creates six private FIFO
directories for `cli16`, `cli64`, `cli_unlimited`, `rendered16`, `rendered64`,
`rendered_unlimited`. Rootful fixture data uses UID 0; rootless uses UID 1000.

The controller copies its own executable once to an owned guest path. Every
source read, destination write and readback read is precharged in fixed chunks
of at most 65,536 bytes, with two charged EOF probes. Short or interrupted
operations refuse without retries. The closed `dockerlens-pids-copy-io-v1`
receipt distinguishes requested reserved bytes from actual read/write bytes and
operations. It must match the original owner's preflight. The writable file
handle is explicitly closed before reopening the same version read-only;
otherwise Linux can reject execution with ETXTBSY. Host caller UID 1001 does not
become an invented guest daemon UID or a reason to change source ownership.

Both independently authored CLI cases and literal-checked rendered requests
create finite 16, finite 64 and unlimited leaves, with explicit `Init=false`.
Workers are single-threaded PID1, with finite 16 holding 15 children before an
actual failed fork returns Linux EAGAIN. Higher-capacity controls hold 32
children without the failed fork. All release and successfully reuse capacity.
The original owner's four measured barriers per case bind exact task/start
identities and namespace PID/TGID mappings to actual worker children.

Attribution requires the same complete controller chain and root exemption,
leaf local-enforcer increment 1 only at the actual finite 16 failed attempt,
unchanged ancestor local events, hierarchical propagation and ancestor/global
headroom. Endpoint pairs preserve dynamic ancestor/global observations rather
than claiming an atomic global freeze. Actual worker kernel identity and
RLIMIT_NPROC match the root source; finite NPROC is allowed when corroborated.
Configuration, counts or EAGAIN alone never establish causal PIDs enforcement.

An independently bounded, read-only product acquisition of all six exact IDs
must retain each actual effective limit observation, including explicit null. Its body and
conservative transport bounds are debited before I/O; the old uncharged general context acquisition is not
reused. Native test capability claims remain private to the renderer experiment.

The nested `measured.decoded` acquisition contract is schema_version 2 with discriminator
`pids-create-observations-v2`. Its closed `observations` map contains exactly the six bound IDs;
each row has availability, value and origin. Actual finite rows are present/16 or present/64,
and controlled Unlimited CREATE rows are null/JSON-null, all effective. The production decoder
is unchanged: Null has no value and remains distinct from Missing; no authored -1 is inserted.
The independent reader rejects absent/unknown versions, scalar legacy maps, mixed/extra fields,
unknown/mismatched IDs, missing values and contradictory availability/origin/value states. Outer
pids-v2/schema2 and all measured effects remain unchanged. Historical candidate-bound records
are retained, never relabelled or silently upgraded. Current reading requires this nested version.

## Cleanup and independent reading

After all measurements and actual root seal, inner cleanup stops only known
owned IDs, requires intended worker zero exit, removes those IDs and checks
ID/name absence in two rounds. Unknown create replies and uncertain mutations
authorize only the already-bound lane owner, never a lookup/retry mutation.
Controller Close requires original stdin EOF, verified owned FIFO/copy cleanup,
reply EOF and successful supervised exit. Root finalization likewise requires
closed held source descriptors, final acknowledgment, EOF and supervised exit.
Early setup failures retain spawned-child ownership rather than detaching it.

The producer retains the first unverified cleanup check while continuing the
same bounded removal and absence operations. After the existing teardown
handoff it emits one fixed cleanup refusal with measurement state, operation,
and outcome. An earlier measurement refusal or panic retains its own
diagnostic. A caught panic in a later operation cannot replace the first
cleanup failure. The exact PIDs invocation sends libtest output and direct
owner writes to the same bounded private capture in order. The wrapper
requires the ordered cleanup and handoff markers and a failed invocation to
project the closed record. Duplicates, invalid combinations, and records on a
successful invocation cannot supply cleanup context.

The stop command uses `docker stop -t 2` with the exact owned full ID and
requires one stdout line containing that ID. In amd64 probes of the four
pinned images, both CLI versions sent the same Engine `stop?t=2` request
with `-t`. With the deprecated `--time` spelling, Docker CLI 29.8.1
prepended a warning to stdout even on a successful Engine reply. The
short flag avoids that warning while keeping the strict stdout check.
The hosted failure recorded only that the original reply was invalid.
[Docker CLI 29.8.1 stop](https://github.com/docker/cli/blob/v29.8.1/cli/command/container/stop.go)
[Docker CLI 20.10.5 stop](https://github.com/docker/cli/blob/v20.10.5/cli/command/container/stop.go)

Worker wait still requires exact zero plus a newline. For a successful CLI
invocation the refusal distinguishes a canonical nonzero exit line, an empty
reply, and malformed bytes. A CLI command panic is a separate outcome.
Controller Close distinguishes refusal before a valid acknowledgment,
failure while waiting for output EOF, and failure while observing child exit
or checking its captured diagnostics. An EOF before acknowledgment conveys
only the observed reply boundary. Guest custody, guest cleanup, and natural
child termination require separate observations. The record carries no raw
wait status, command output, or container identifiers.

A full six-worker pass debits four parent calls per stop and exit verification,
five per normal removal, four across the two ID/name readback rounds, and one
for controller Close, for 79 altogether. The 78 command captures each reserve
room for 8,192 stdout and 2,048 stderr bytes before launch and then debit the
captured lengths. Their maximum combined charge is 798,720 bytes. Close uses
the controller's existing 64-KiB reservation. On hosted Docker the later final
outer snapshot and process check add three parent calls and at most 75,776
bytes. This path fits the 100-call and 2-MiB cleanup reserves. All cleanup work
shares the 46-second window. The command timer clips to eight seconds before
its one-second kill grace, and Close uses the original deadline with its
two-second margin.

Case 27 retains the outer daemon for the following prepared case 28. Only the
original lane EXIT finalizer and fresh aggregate can establish eventual outer
and data-volume removal. An `outer_teardown_owner` string is descriptive context,
not removal evidence. SIGKILL or host death can prevent automatic cleanup;
uncertain cleanup cannot produce a successful PIDs proof or native admission.

The default private proof bound for other source families stays 16 KiB. Only
this explicit publisher/reader uses 128 KiB. The independent reader requires the
caller-private stable 0600 file, exact independently supplied harness context,
all six worker/control cases, actual copy receipt and complete accounting and
cleanup fields. It separately rereads the private prebuild/raw records/current
source with bounded no-follow descriptors and hashes, and independently parses
the static ELF program headers without executing anything. These post-test
reader reads are bounded validation I/O, not original root-source measurements.
Every object is closed; missing fields, duplicates, bool-as-integer values,
cross-context receipts, inconsistent counters and partial controls refuse.

The immediate reader always runs, including when optional public evidence is
disabled. The evidence emitter repeats it without changing its nineteen-argument
ABI and exposes only a closed unadmitted source outcome. Pure tests, prebuilds,
source review and a passing reader do not replace the complete repository gate,
genuine exact-candidate 32-invocation runs on both upstream profiles, final cleanup, independent review and
eventual downstream qualification. No release or compatibility claim follows
from source integration alone.
