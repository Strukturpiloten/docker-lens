# Inner memory native source contract

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


[ADR 0048](decisions/0048-inner-memory-native-source-proof.md) appends memory30
only after the unchanged original 29, including PIDs27/read, nofile28/read and
device29/read. Nine delegated owners retain the existing lane EXIT cleanup.
This is a private, non-admitting source proof. Fresh complete and two-profile
native qualification remain required; no actual memory run is claimed here.

## Independent intent and controlled effect

Six fresh containers borrow the existing pinned BusyBox image: ordered CLI and
literal-rendered pairs for omission, finite 67108864 bytes, and explicit0. The
entire rendered request must equal independently authored expected JSON. Omission
has no Memory field; zero has literal Memory: 0. No MemorySwap, OOMKillDisable,
score adjustment, extra product field, inner privilege, image or pin is added.
Existing #147 memory bounds, decoder, renderer and capability gates are unchanged.
The same exact two-process fixture runs in every case.

The borrowed image check authenticates its ID and digest, then requires no
volumes, no entrypoint wrapper and the default root user. Debian API 1.41
returns an empty `Config.User` for the pinned image. API 1.56 omits an unset
image `Config.User`; an explicit null still fails. Container inspections
require an explicit default-root user value, and readiness measures UID 0.
Both Engines omit unset `HostConfig.Init` on container inspect. The CLI
projection records that omission as null and retains explicit false. True
and other JSON types fail. The other required inspect fields still bind the
container identity and configuration.

The proof claims observed direct leaf-local memory pressure and the actual bound
allocation-child victim, under the sampled visible context. It does not establish
that the leaf was the unique cause of every concurrent event or exclude arbitrary
hidden/global interference. Local oom_kill counts victims of any OOM killer;
local max and oom deltas provide the separate pressure-origin evidence.

## Two processes, two barriers and actual wait

PID1 is a fixed BusyBox shell supervising exactly one child shell. The child
installs USR1 handling before readiness, then waits with builtins and execs
`dd if=/dev/zero of=/dev/null bs=100663296 count=1`. No allocation payload is
captured. PID1 initially waits on a builtin flag; its first USR1 only sets that
flag. PID1 then ignores further USR1, forwards one release to its bound child,
and performs one actual wait. Shell wait diagnostics stay in a bounded private
fixture file, so a shell-generated Killed line is not mistaken for allocator
output; the actual numeric wait status remains mandatory. Release cannot interrupt that wait and masquerade
as child exit 137. No background worker or sleep remains in the workload beyond
the one explicitly owned child.

PID1 installs its final USR2 handler before publishing child status. Builtin
bound/held markers follow the foreground publication helpers' completion, so
observers cannot accept a file while its helper is still a cgroup member.
A completed temporary readiness exec binds actual PID/start, namespace, child
PPid 1, UID 0, exact child argv/executable and no inherited entrypoint/init wrapper.
Only after that observer finishes may the outer reader require exactly the two
bound members. The post-pressure observation waits outside the workload, reads
the fixed private child-result file through the bound parent's root, then
requires exactly the same surviving parent as the sole member. Parent death,
missing status, interrupted wait, group kill or unknown membership fails.

Exec preserves the child's PID/start identity by process semantics. No direct
post-exec child PID sample is claimed. After counter/event checks, USR2 lets PID1
propagate the child's status. Parent exit 137 is explicitly supervisor-propagated
child status, not evidence that the kernel killed PID1.

## Actual cgroup2 and private-root observations

Canonical PIDs27 already requires cgroup2. This slice implements only that source
contract; it introduces no cgroup-v1 portability framework or PIDs machinery.
A fixed root read-only actor executes inside the exact authenticated owned outer.
It selects numeric UID 0 through the existing outer bridge and requires actual
effective UID and GID 0 before reading procfs. The bridge accepts a UID only.
The memory collector uses this route for the baseline and every live sample.
It correlates the workload's completed readiness observation with bounded outer
proc reads, actual memory-controller membership, PID namespaces and start ticks.
The live memory leaf and each immediate visible ancestor are read through held
directory descriptors. Reports are at most 4096 bytes; paths, mount rows, process
scan 512 and visible depth 8 are bounded and ambiguous views fail.

An independently authenticated raw outer inspection requires private cgroupns and
binds actual outer PID/start/configuration. The guest mount-root object `/` is
valid and may have a finite actual limit. Its identity, namespaces and real
memory.max/current/events.local files are retained. PID1's current membership
may instead be init.scope; it does not select the root object. Ancestors above
this private root remain unobserved, never unbounded. The observed root limit
must corroborate the authenticated configured4 GiB outer; that setting alone is
not a kernel observation or a workload Memory proof.

A mount root displayed as `/` is relative to the observed view. A private or
delegated view may expose a non-root cgroup at that path. The true hierarchy
root lacks `cgroup.type` and the required local memory interface. It cannot
supply the required 4 GiB observation. A mount row reporting another root
refuses before collection. Each held visible node must report the complete
`domain` record. The same check applies to the baseline mount root, every
workload leaf, and each visible ancestor. A threaded domain or a threaded or
invalid node cannot establish this memory-domain chain. [Kernel cgroup v2 core interface](https://docs.kernel.org/admin-guide/cgroup-v2.html#core-interface-files) · [Kernel cgroup namespace views](https://docs.kernel.org/admin-guide/cgroup-v2.html#the-root-and-views)

The DockerLens Debian 11 and upstream rootful fixtures start their pinned daemons
in the `init.scope` child of the outer container's private cgroup. This startup
sequence requires the owner key `io.dockerlens.native-run` and the guest
directory `/dockerlens-native`. PID 1 verifies the cgroup2 filesystem magic
(`0x63677270`), the mountinfo entry rooted at `/`, the domain type, the 4 GiB
and 512-PID limits, and its own sole membership. It moves itself into
`init.scope`, verifies the root is empty, and enables the memory controller
there. The nested runtime can then create a separate memory domain for each
workload. PID 1 executes the original daemon launcher with its socket argument.
The upstream launcher also receives `--feature time-namespaces=false`.
The collector checks every visible node and the reader requires the actual
limits, local counters, headroom and zero swap at the bound outer root.
A fresh native run must verify both runtime placement and workload effects.

Finite leaves require actual memory.max = 67108864. Omitted/zero leaves require
actual local max and agreement on the same observed visible inherited limits.
Finite inherited capacity is compatible with unlimited/no authored leaf cap.
Before release, every observed finite strict ancestor has measured current usage
and checked limit-minus-usage headroom at least 100663296 bytes. There is no 512 MiB
threshold or universal support-memory bound. Swap is confined to the owned outer:
local privileged Podman uses `--cgroup-conf=memory.swap.max=0`, and hosted Docker
uses `--memory=4g --memory-swap=4g`. The fixed reader holds the actual private
root descriptor, reads `memory.swap.max` and requires canonical zero in the
baseline and every live sample. Its device/inode must match the independently
bound outer root and the observed ancestor chain. Missing, unlimited, nonzero,
malformed or mismatched observations fail closed. This ancestor limit bounds all
inner descendants without authoring an inner MemorySwap request. Host-wide
`SwapTotal` may be positive and is no longer an acceptance condition. MemorySwap
inspect defaults remain observed metadata, never authored Memory semantics.

## Live local pressure, victim, event and Engine flag

Both snapshots require observed leaf memory.oom.group = 0, without writes or OOM
protection. While PID1 remains alive, finite cases require real child wait137,
positive leaf-local max and oom deltas and exactly one new oom_kill victim.
The leaf must remain present with the same identity/limit; a vanished leaf cannot
pass. Omitted/zero controls require actual child wait0 and one complete96 MiB
record, independently parsed from full records in/out, with no local pressure or
victim increment. Exit0, partial records or a printed success marker are insufficient.

All observed strict ancestors retain identities/limits and unchanged local
pressure/victim counters. Hierarchical memory.events is never substituted for
memory.events.local; a leaf OOM may legitimately propagate hierarchical events.
The collector recognizes the optional `sock_throttled` row, which counts network
socket throttling in that cgroup. It applies the same canonical decimal,
20-digit limit and duplicate-key checks as for other known rows. Unknown rows
still fail. Only `max`, `oom` and `oom_kill` are retained and compared for
pressure and victim evidence. [Kernel cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files)

Counter resets, a wrong scope, extra victim or changing ancestry fails. These are
sampled observations, not an atomic or whole-host resource attestation.

The producer queries the same daemon's exact-CID, container-type, oom-filtered
bounded events after the child result and live counter readback. Native clocks
and caller UTC/monotonic brackets bind the fixed event window. Finite cases need
one genuine matching OOM event before final parent release; positives need none.
Only then is PID1 released and waited. Final inspect must retain actual expected
exit, identity/start and genuine OOMKilled true for finite cases, false for
positives. Old Engine ordering leaving the flag false remains a failed lane.

## Exact reserved accounting

Counts below are HealthRun captured-command/accounting charges. Fixed collector
captures contain bounded read-only field operations; counts do not claim one
kernel read or Engine request per capture. All stdout and stderr bytes are charged;
these are captured bytes, not measured total wire traffic.

| Stage | Captures/charges | Successful captured-byte reservation |
| --- | --- | --- |
| Bound owner, context, borrowed image, independent raw outer | 9 upstream /10 Debian plus two selected Docker extras | Base captures at 73742 each; each Docker extra 65536 |
| One initial visible-root baseline | 1 small |8192 |
| Each of six controls |15 small |15*8192 |
| Final daemon health |1 full |73742 |
| Final borrowed image and outer |2 full plus one Docker extra |2*73742 plus65536 on Docker |
| Cleanup |36 separate |36*(8192+2048)=368640 |

Each 15-step slot is: fresh name, create, owned configured projection, start,
completed readiness, running projection, pre-pressure sample, allocation release,
live post-child sample/result, logs, pre-release native event clock, exact events,
final parent release, parent wait, terminal projection. There are91 small captures.

| Lane family / selected backend | Ordinary charges | Successful ordinary-byte ceiling |
| --- | --- | --- |
| Upstream /Podman |103 |1630376 |
| Debian /Podman |104 |1704118 |
| Upstream /Docker |106 |1826984 |
| Debian /Docker |107 |1900726 |

A checked pre-mutation guard reserves all pending small work and final ordinary
snapshots. The existing pending-final guard remains before cleanup. Each small
capture checks the actual call and captured-byte delta<=8192; inspect/report
outputs are separately bounded. Unexpected output fails and retains cleanup.
No time/counter resets or borrowed cleanup capacity occur. The existing180-second
exact deadline,46-second reserve, 300-call/2 MiB ordinary and 100-call/2 MiB cleanup,
400-call/4 MiB aggregate and 1800-second lane ceiling remain unchanged. Context
acquisition keeps its separate 16-request/2 MiB/15-second bound. Native actual fit,
including the whole 30-call lane, remains unmeasured.

## Bounded failure attribution before the first effect

On context failure the exact memory child freezes one closed operation and
already-observed command outcome before its separate cleanup. The operation
identifies each shared context command, acquisition and facts validation, the
borrowed image and outer readbacks, reservation, baseline command or baseline
report validation. A waited status can identify zero exit, nonzero exit or
signal. Stream limits and a command result that was never observed have their
own outcome. When both streams fit their limits, a baseline exit of 2 with the
exact bridge refusal message can supply the `bridge_refused` hint. A guest
stage hint requires a failed baseline command and exactly one occurrence of the
guest marker family in stderr, on a complete line naming a known stage. Both
hints describe observed bytes. The writer's identity and guest entry remain
unverified. No raw command output, environment, paths, evidence values or
cleanup outcome are projected in that work record.

The baseline selects only the visible mount root. Its type-check hint can
distinguish an unavailable file, an unexpected object, a failed bounded byte
read, the three documented non-domain records, or other bytes. An unavailable
file does not establish the underlying errno or prove that the visible root
is the true hierarchy root. The existing legacy `node_type` hint stays readable.
Type-check failures during live samples still stop the collector before any
complete report can be accepted.
The parser and resource predicates remain fail-closed.

## Private custody, readers and qualification

`memory-limits-v1.json` is one stable caller-private direct child, regular 0600,
owned by the current UID, singly linked and nonsymlink, under held 0700 directory
custody, with an explicit 65536-byte ceiling. Existing publisher/reader custody is
reused. The closed schema binds candidate/run/lane, APIs, mode/UID, selected
backend/outer/image, all six ordered roles, raw hash-bound reports, both actual
process/outcome kinds, real counters/events/flag, timing/bytes and verified cleanup.
Rebinding a hash cannot legitimize false semantic evidence.

The exact wrapper and immediate twelve-argument reader are mandatory even when
public emission is off. The unchanged nineteen-argument emitter revalidates and
requires the exact typed three-key non-admitting result.
[ADR 0061](decisions/0061-resource-logging-raw-source-dispositions.md) adds only
closed fixture dispositions to the later raw manifest. Unknown IDs or process/outcome
state require the existing verified outer teardown path; known terminal objects
are removed with ownership checks and two ID/name absence rounds. The borrowed
image never becomes owned or removed and both final snapshots must agree.

Only the upstream 32 MiB fixture case in [issue #312](https://github.com/Strukturpiloten/docker-lens/issues/312)
is deferred. Selector 30 still requires independent CLI and rendered omission,
finite 64 MiB and zero controls, including the supervised 64 MiB OOM proof and
reader. PIDs coverage and verified cleanup remain mandatory.

Focused component, semantic, actual-shell/fake-dd, custody, privacy, counter,
barrier, context and strict-roster controls are source evidence only. Fresh complete
checks, independent review and real upstream/API1.56 rootful and rootless
whole 32-invocation runs must establish genuine outcomes and cleanup.
Named capability add/drop, logging, catalogue admission, BoxFerry application
acceptance and publication remain separate open obligations.

Kernel counter/namespace meanings were checked against the official Linux
[cgroup2 documentation](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)
and upstream Linux v6.12 memcg event definitions (GPL-2.0 source reference only).
No upstream implementation or binary was copied or redistributed. The oracle
remains the already pinned BusyBox 1.37.0 fixture and exact contextual Docker CLI/
Engine versions, under their existing provenance/license records; new tests
execute only a fake nonallocating dd and never qualify those native binaries.
