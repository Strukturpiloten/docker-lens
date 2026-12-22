# No-new-privileges and IPv4 forwarding source proof

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


## Private v4 comparison

[ADR 0069](decisions/0069-kernel-settings-slot-eight-retirement.md) records the
private v4 comparison. After capture B and verified retirement of slot 7, the
original exact continuity read verifies slot 8 against its acquired generation
and owned running state. Its separate nine-call Work retirement must then be
verified before any slot 13 operation. After capture C, continuity reads cover
slots 6, 9, 10, 11 and 12 in order. All 14 IDs and effects, all seven role
pairs, the exact slot 6 carry and original acquisitions remain required. Slot 8
no longer runs with slot 13 and its continuity witness ends earlier.

The v4 receipt uses the fixed lossless acquisition arrays, explicit slot rows,
two continuity byte totals and slot 13 open time defined by ADR 0069. It has no
v3 fallback. The immediate reader and emitter independently validate the v4
receipt before evidence publication. Nine calls move to Work and ten occur
earlier than slot 13 because the original slot 8 read also moves earlier.
Successful terminal cleanup covers six slots and 54 calls. Existing bounds and
first-failure handoff remain unchanged. Actual byte and time fit and fresh
exact-candidate native qualification remain pending. Current raw provenance is
`kernel_settings_contract` value `kernel-settings-v4`, applied atomically with
the current raw schema and exact tests. Historical receipts retain their own
version-matched schemas, and no capability or catalogue admission changes.

## Historical private v3 successor

[ADR 0067](decisions/0067-kernel-settings-seven-six-one.md) recorded the
`kernel-settings-v3` private source contract for evaluation. The following
present-tense details describe that historical v3 schedule. The 14 original effects and
bindings retain their order through slot 12. Real captures select slots 0–6,
7–12 and 13, with Work retirement of 0–5 after the first capture and slot 7
after the second. Slot 7 retirement must be verified before CREATE of slot 13.
The peak changes from eight live fixtures to seven. Slot 6 stays live throughout,
and slots 8–12 remain live through slot 13. All seven role pairs run together.
Only slots 7 and 13 no longer run together. Terminal cleanup owns slots 6 and 8–13.

Each fixture binds a positive Engine PID and exact, valid positive StartedAt
across running and stable inspections and its acquisition. After the third
capture, six ordinary exact-ID reads check slots 6, 8, 9, 10, 11 and 12 in
order against their original acquired live generation and full owned running
state. The producer binds the actual responses to exact IDs. The independent
reader compares fixed ordered generation pairs and timings and recomputes the
ID digest. The same bridge is checked across direct observations, all three
captures and those six reads. Final snapshots do not carry the inner bridge. A failed continuity read
is a Work failure and does not prevent unconditional terminal cleanup.

The three captures perform 23 exchanges with nonrefundable reservations of
16, 10 and 6 requests. They share the original 512 KiB and ten seconds, and
the full 512 KiB body reservation stays charged. Their expansion counts are
8, 7 and 2. Each observes its own version, info and joined bridge. Successful
Work retirements cost 54 and 9 calls, and successful terminal cleanup costs 63.
Ordinary totals including continuity are 211/212 upstream/Debian on Podman
and 213/214 on Docker. Existing per-body, framing, byte, call, cleanup and
elapsed limits remain in force. Namespace reservations are released only after
verified retirement, and IDs remain registered. The compact receipt stores six
implicit-order five-element continuity rows and one aggregate actual byte delta.
Each continuity read uses ordinary per-I/O admission, and its aggregate bytes
are counted once in the ordinary ledger. Fixed acquisition route, decode and body
metadata appear once in `acquisition_limits`, and each capture independently
enforces them. The private v3 reader and emitter independently validate
continuity, retirement, chronology and accounting. Private
`kernel-settings-v3.json` uses `schema_version` 3 and retains the 16 KiB bound.
Its public `kernel_settings_contract` value was `kernel-settings-v3`.
The public raw scope and eligibility remain unchanged. No v2 fallback
qualified the live v3 proof. At that historical checkpoint, fresh exact-candidate
four-profile qualification, actual fit, verified cleanup and independent review
remained pending.

## Original failed START attribution

Invocation 26 scopes each original START only after the existing exact created
ID/name/run/image-reference binding. A failed parsed HTTP status retains its
actual zero-based slot, case, role, operation and required 204. The existing
bounded error-body callback and classifier supply optional closed envelope,
class and reason fields from that same response. Unknown, absent or malformed
messages remain explicitly unclassified; text categories are observations of
the response, not measured runtime causes or errno. No raw message, ID, argv or
user payload is printed or retained by this diagnostic.

For the upstream-rootless slot 13 START hypothesis, the same error body can
also yield a closed `runtime_detail`. Exact final-child PID read reports
distinguish EOF from connection reset, including the fixed `read init-p`
reset form. Exact stage-1 and stage-2 spawn reports can identify EAGAIN
wording. These labels describe what the Engine reported. Identifying the
resource or cgroup that enforced a limit requires independent evidence.
An absent, malformed or incompatible runtime detail leaves the original
status and any validated envelope, class and reason unaltered.

The ordinary wrapper reads its original bounded, private raw capture and
requires the exact selected one-test failure, first shared START assertion and
payload, source line/column, complete libtest roster and fixed phase chronology.
The v4 slot-13 prefix is
`effects,capture,retire,effects,capture,retire,slot8_continuity,retire,effects`.
The continuity marker follows its successful bound read. The earlier v3 prefix
ended after the first post-B retirement and the following effects marker.
The marker is `kernel_settings_slot8_continuity` and is emitted only after the
joined read. The following retirement marker denotes entry, and retirement must
commit before final effects or any slot 13 operation. Both original START and
wait projections require this prefix. The earlier slot prefixes and private
output scope remain unchanged. Serial and parallel nocapture
layouts are supported. Missing, conflicting, malformed or misplaced optional
detail yields unclassified without erasing a valid original status. Invalid core
scope, chronology, duplicate core rows, truncated output or enclosing timeout
refuse attribution while preserving the original native failure and cleanup.
Success is silent. The one-call scope clears on success or unwind before cleanup.
The diagnostic adds no Engine request, START retry, deadline or response budget.
The 204 assertion, original effects and per-slot cleanup proof remain fixed.
The cleanup schedule changes as described above. Selector 25 keeps
its existing precise output and exact shared assertion site.

## Historical v2 source contract

The following describes the previous v2 proof, not the v3 schedule.

`kernel-settings-v2` was the mandatory invocation 26. It retains
the v1 diagonal controls and adds these separately authored CLI and renderer
pairs, in order after the original three.

| Case | SecurityOpt | Sysctls |
| --- | --- | --- |
| `nnp_false_only` | `no-new-privileges:false` | omitted |
| `nnp_true_only` | `no-new-privileges:true` | omitted |
| `forward_zero_only` | omitted | `net.ipv4.ip_forward=0` |
| `forward_one_only` | omitted | `net.ipv4.ip_forward=1` |

Omission stays observable rather than acquiring a default expectation. Each fixture
still verifies the exact created fields, actual PID 1 and bound exec child's
NoNewPrivs, and matching IPv4 forwarding reads in the owned network namespace.
Only the expressly authored field has a required Boolean or forwarding value.
The CLI flags, independently authored complete Engine request, and typed intent
keep each omitted member absent. The guest programs perform the same readbacks
and executable/argv/namespace checks described below. No broader settings or
interactions acquire a positive result.

Each acquisition captures and decodes seven exact fixture IDs. A selected
container inspect consumes one expansion and its related default bridge
consumes one more, so eight selected containers with a bridge cannot fit the
unchanged eight-expansion limit. The first acquisition includes the original
six controls and the first independently authored CLI fixture. Retire only
the original six, keep the seventh fixture live, then create the other seven
for the second acquisition. All seven CLI/rendered pairs and their effect
checks remain intact across the two acquisitions.

Work retirement and terminal cleanup use the original pre-delete exact
ownership reads, one precise delete, immediate ID/name absence and two final
ID/name absence rounds. Failed work retirement goes directly to the existing
authenticated outer owner. The holder's namespace identities stay reserved
across retirement. Only verified-retired namespaces can become reusable.
Container IDs remain distinct across both acquisitions.

Each acquisition has a 16-request reservation and the original response and
transport bounds. Seven container requests, version, info and the joined
default bridge require exactly ten exchanges under the eight-expansion limit.
Each acquired container body must match its exact read request and the two
earlier owned and running inspections, including the borrowed image, stable
PID, configured command and settings, absence of mounts and canonical bridge
attachment. The capture requires one bridge inspect with that exact ID,
name and driver. Duplicate JSON members, duplicate or omitted resources, and
other relations refuse the proof. The private reader recomputes each ordered
ID digest from the fixture slots and matches both captured bridge IDs to the
default bridge from the preceding direct inspections. Each digest hashes the
concatenated 64-character lowercase IDs with a line feed after each ID.
The measured first batch
charge leaves only its unused share of 512 KiB and ten seconds for the second
batch. The six-slot retirement uses
54 captures during Work; terminal cleanup uses 72, below the original
100-call reserve. Conservative retirement and terminal byte bounds are
1,339,392 and 1,785,856, respectively, including two consumed ownership bodies
per slot. Both retain ordinary 2 MiB, cleanup 2 MiB and aggregate 4 MiB limits.
The ordinary totals are 196/197 upstream/Debian on Podman and 198/199 on Docker,
including the work retirement, both acquisition reservations and final reads.
The one 180-second owner deadline has up to 112 seconds for Work and retirement,
46 for terminal cleanup and 22 for final reads and proof publication. The held
reader checks measured phase offsets and the actual acquisition intervals. These
limits describe historical resource capacity. Fresh elapsed, body, cleanup and
effect evidence remains required for both active profiles.

The v2 private child was `kernel-settings-v2.json`. Its mandatory child
reader and emitter required v2. The retained raw scope
`diagonal_and_independently_authored_fields` enumerates six authored cells and
leaves the baseline separately observed. A `null` in a raw authored-cell
descriptor denotes an omitted input. Capture, context and live details remain
private. The compiled catalogue and historical v1 observations retain their
existing evidence and scope. [ADR 0064](decisions/0064-independent-kernel-settings-source.md)

## Retained v1 diagonal contract and custody history

`kernel-settings-v1` was recovered mandatory invocation 26. It retains
closed unadmitted source observations and no selected catalogue admission. The kernel-local
cleanup repair changes no shared transport/helper, private proof protocol,
registration, unadmitted projection, catalogue, product API, workflow, operational pin,
dependency or ADR. No native resources are launched by its pure mocked-transport
or syntax controls. Fresh exact-candidate qualification on both active profiles
and independent review remain required. Host capture stays deferred.

### Finite configured and actual boundaries

Six owned containers borrow only the unchanged pinned BusyBox image. Three
ordered diagonal cases have independently authored CLI/rendered pairs:

| Case | Authored no-new-privileges | Authored net.ipv4.ip_forward |
| --- | --- | --- |
| Omitted | No SecurityOpt member | No Sysctls member |
| false_zero | Explicit false | Explicit string `0` |
| true_one | Explicit true | Explicit string `1` |

Only these diagonal combinations are tested, not Cartesian combinations or
general security effects. Existing typed `SecurityOption::NoNewPrivileges` and
the existing finite sysctl validation/rendering are used with crate-private
test-local capabilities. Independent CLI uses explicit
`--security-opt no-new-privileges:false/true` and
`--sysctl net.ipv4.ip_forward=0/1`. The complete independent literal request
contains matching SecurityOpt strings and Sysctls map, or omits both fields.
Literal equality precedes submission. No CLI output authors renderer expectations.

Direct native configuration checks exact ID/name/run/image, command and argv,
live state without OOM/restarts, no authored mounts and default/bridge networking.
Missing, null and empty omitted native options/maps remain distinct through
acquisition/decoding. Explicit values require the complete exact native fields.
Omitted controls retain their actual observed NNP and forwarding bits. They do
not promise universal daemon/kernel defaults or authored clearing semantics.

Explicit NNP false requires actual kernel zero. A host/daemon-inherited one
that cannot be cleared **fails the entire proof**. It cannot count as false,
support, a legacy negative, an unsupported disposition or a successful fallback.
Explicit true must show one; forwarding must show exactly zero/one as authored.
No host policy change, SYS_ADMIN escalation, capability addition/removal,
setpriv/prctl workaround, sysctl write from a test process or namespace entry is
used to obtain the expected result. Only the owned container creation asks the
Engine to configure its private namespace.

### Actual PID1 and genuine exec inheritance

The same long-lived PID1 shell runs in all cases and independently reads its
own `/proc/1/status` NoNewPrivs, its namespaced IPv4 forwarding file and network/
PID namespace identities before and after a child launch. It forks a background
subshell that explicitly execs `/bin/sh` with a separate child program and unique
fixture token. PID1 retains `$!`, verifies the child and later waits for it.
Neither parent nor child is a final-command optimization or an ambiguous exec
observer from the daemon. The child remains alive and independently reports its
actual PID/PPID, NoNewPrivs, forwarding and namespace identities.

After those reads the exec child blocks in the shell's builtin `read`, using
its standard input opened read/write on its own mode-0600 FIFO beneath the original
private `/tmp/dl-ks` directory. FIFO creation/type/open/read failures remain
nonzero failures; readiness is published only after the descriptor is established.
Keeping its write end open prevents an idle EOF loop. Input can only wake the
same shell into another read; it cannot release a fixture or replace its process.
This removes the idle loop's additional external `sleep` worker while retaining
the same genuine exec child, exact argv/executable binding, parent wait, and all
required live containers/namespaces. It reuses child standard input rather than
retaining an additional numbered descriptor. The FIFO is not a host mount or
an Engine object; original owned container removal closes and removes it.
No exact exhausted host resource is inferred from this fixture reduction.

PID1 independently checks child executable inode against `/bin/sh`, exact
NUL-delimited argv/token and `/proc/<child>/status` PID/PPID/NoNewPrivs. A separate
root exec corroborates the same live parent/child facts, executable/argv and
namespaces; it is never the only kernel-state oracle. Both argv checks stream the
expected NUL-terminated arguments directly into a binary `cmp` against procfs;
no NUL is stored in a shell variable or normalized to a newline. This preserves
argument boundaries even when the child program contains newlines. Pure controls
demonstrate the old newline-normalization collision and reject boundary drift.
Parent is PID1/PPID0,
child is distinct PID>1/PPID1. Actual NoNewPrivs must agree before/after and
persist across that genuine exec. All forwarding reads and all per-kind namespace
readbacks must agree. Dead/stale/unbound children, wrong executable/argv, differing
bits or daemon-exec-only observations refuse proof.

Six simultaneously owned container network namespaces and PID namespaces must
be unique per kind, and differ from independently read outer harness namespace
identities. Cross-kind numeric identifiers are not mixed into one identity set.
Outer namespace identities are rechecked unchanged after cleanup, alongside
borrowed-image and outer-context snapshots. No outside namespace is mutated.
This proves those finite bits and inheritance, not setuid prevention, arbitrary
application behavior, general security isolation or unrelated sysctls.

### Acquisition, budgets and cleanup

One real Unix-socket acquisition selects all six exact canonical IDs after
effects. The product decoder must retain matching effective SecurityOpt/Sysctls
availability and exact configured bytes, alongside exact request-bound IDs,
Engine/API/context and capture observation binding. Existing public observation
types suffice; no caller-authored positive profile or product API extension.

Charge 16 request units/512 KiB response-body allowance before I/O in the
original HealthRun counters. Limits remain six selected resources, eight
expansions, 128 KiB per response body, 512 KiB total bodies and at most ten seconds
within original remaining time minus 46 seconds. Acquisition APIs are 1.41 on
Debian/1.49 upstream, distinct from rendering/fixture CLI 1.41/1.56. Rootless
must be positively decoded; rootful Unknown is retained separately with the
independently bound rootful context, never promoted from missing evidence.

This is body-only accounting, not measured socket wire totals. Existing separate
transport bounds remain 16 KiB response headers, 64-byte chunk lines, two-byte
chunk payload CRLF and 16 KiB final trailer line, under the same elapsed bound.
Actual wire bytes are explicitly unmeasured. Initial context acquisition keeps
its separate 16-request/2-MiB-body/15-second bound; no hidden per-container repeat.

Keep the once-created absolute 180-second deadline, 400-call/4-MiB captured-output
and reserved-body envelope, 100-call/2-MiB cleanup reserve, 46-second ordinary-work
cutoff and original per-command timers. Seven ordinary captures per fixture,
context, initial/final outer namespace reads, final ordinary snapshots and the
16-unit batch reservation yield 70 upstream/71 Debian Podman ordinary units (72/73 on Docker). Actual
ordinary bytes must fit 2 MiB. Six-slot cleanup still requires exactly54 captures
and at most552960 charged bytes, including two full ID/name absence rounds.
The charge now conservatively includes consumed ownership-inspect bodies as
well as actual captured projection/output bytes, as detailed below. Positive
cleanup must finish within46 seconds; total execution must finish within180
seconds. These counts do not prove actual native timing.

The inherited exact-owned borrowed-image ledger, authenticated outer cleanup
owner, one-shot cleanup and terminal handler remain authoritative. Uncertainty
preserves failure, requests the existing authenticated outer teardown where
needed and refuses publication. A handoff is not completed teardown. No derived
image, second cleanup owner or unsafe Drop retry is introduced.

#### Kernel-local ownership projection and complete-body accounting

Campaign39142780962 passed the first25 invocations on each of four lanes, then
failed kernel invocation26. The wrapper preserves the first panic; independent
source diagnosis placed it in `HealthRun::capture`'s per-stream limit, not the
aggregate4MiB assertion. No earlier configured/acquisition panic was selected.
Cleanup ownership GETs previously allowed65536-byte HTTP bodies but forwarded
the whole body through8192-byte cleanup stdout. Long duplicated Cmd/Args are a
plausible source of that mismatch; actual campaign response lengths were not
measured, so this is not a proven payload-length diagnosis or native repair claim.

Only the kernel child uses `scripts/native_kernel_cleanup.py` for its two
ownership GETs per fixture. It calls the existing `native-unix-http.py`
`request()` API directly, preserving its actual `(status, complete body bytes)`
contract. Method is fixed GET, paths are bounded exact1.41/1.56 container-inspect
paths and Rust retains the original request allowlist. The existing explicit
socket,7-second HTTP timeout,65536-byte response body, request/header/framing
bounds and `run.timer(true,false)` absolute-deadline behavior remain unchanged.
There is no Docker CLI oracle substitution, alternate HTTP parser, shortened
native command, body minification workaround, retry or enlarged stream budget.

The helper validates the entire consumed native JSON, including ignored fields,
before projecting only actual status, consumed body-byte count, Id, Name,
Config.Image and Config.Labels[owner]. Duplicate keys anywhere, nonfinite
numbers, malformed UTF-8/JSON, unpaired surrogates, malformed required fields,
oversize bodies/projections and unknown statuses fail with one closed diagnostic
and no native payload. Actual200 projects the four ownership fields; actual404
requires a valid closed native error object and projects no ownership object.
Other HTTP errors, malformed transport frames, timeouts and unknown operations
remain nonpositive. Native response bodies and unused labels/argv never reach
the projected stdout.

Projection shape is not ownership authority. The unchanged `owned` predicate
must match the exact run/name/image and the already-bound canonical ID at BOTH
the name lookup and immediate ID lookup before an ID-only DELETE. Outer-ID and
cross-slot alias exclusions remain. No created ID is recovered from a name:
a six-slot local guard rejects any attempted slot with a missing or
noncanonical ID before any inner lookup or mutation. It requests the existing
authenticated outer handoff through the unchanged terminal handler, preserves
the original failure and disables incompatible Drop retry. A handoff is not
completed teardown. Shared historical cleanup is not modified.

Before each projected GET, capacity must cover the full65536-byte body plus
the existing8192 stdout/2048 stderr envelope within the original aggregate
budget. The runner precharges the full body allowance before I/O. Only a valid
complete closed helper frame can reconcile its unused reservation to the actual
consumed-body count; checked arithmetic preserves every actual captured stdout/
stderr byte. This is reconciliation of unconsumed reservation, not a reset or
reuse of actual consumed budget. On capture/framing/status/type/oversize/unknown
failure, the entire body reservation remains charged conservatively. Bodies
are counted even though they were consumed inside the helper rather than sent
through captured stdout. Header/framing wire bytes are still separately bounded
by the existing transport and are not measured by this body-only addition.

DELETE and all absence readbacks remain on the existing transport. On the
complete path there are12 projected ownership GETs,6 deletes,12 immediate
ID/name absence GETs and24 GETs across two further complete ID/name absence
rounds: still54 calls. The private proof reader is unchanged and still demands
`cleanup_calls=54`, `cleanup_bytes<=54*(8192+2048)=552960`, the original cleanup
reserve and verified terminal absence. The stricter consumed-body-plus-output
charge must ALSO fit that unchanged final limit. Passing an individual65536-byte
synthetic projection or its pre-I/O capacity check is not proof that a whole
native run fits; if the aggregate final charge or original timing fails, no
positive private proof may be published. No limits are silently raised.

Pure controls cover large complete synthetic inspect bodies,65536/65537 body
boundaries, full-body accounting, private constant errors, malformed/duplicate/
nonfinite/type/status/frame refusals, composed name/ID ownership rejection and
unknown-created-ID guard ordering. Rust guard/accounting unit controls require
later primary compilation/execution. Python callback/ownership expectations and
source controls are not claims of executing Rust cleanup, real native effects,
actual lengths or successful cleanup. The helper's transport is mocked, not an
ambient or experimental host daemon. Fresh full-candidate native execution is
required; earlier25 successes cannot qualify these changed bytes.

### Private proof, provenance and remaining work

The fixed direct child `kernel-settings-v1.json` is published only after all
effects, acquisition, verified cleanup and final snapshots. The stable held
no-follow/single-link 0600 reader requires the independently supplied canonical
0700 capture directory, closed typed schemas, duplicate-key/range checks, ordered
roles, exact context, independent namespace identities and complete accounting.
Private IDs/kernel reports/argv/readback bytes never enter public diagnostics;
only fixed `kernel_settings_*` markers are emitted. Empty capability admission
and false catalogue admission are mandatory. Missing or failed proof is not
evidence of an unsupported platform.

The strict CLI takes twelve independent harness facts: capture directory,
candidate SHA, run token, lane, Engine release, rendering API, daemon mode,
Debian package (empty upstream), fixture image, outer image, outer ID and daemon
UID. Success prints nothing. The canonical child retains its separately bound
candidate/proof path, original deadline, dedicated outer-owner scope and fixed
proof validation even without public emission under this contract. The cleanup repair
changes neither its closed unadmitted projection nor the nineteen-argument emitter ABI.

Official Docker CLI docs were queried through Context7 `/docker/cli` on
2026-10-18: `man/docker-run.1.md` documents `--security-opt`, namespaced `--sysctl`
and exclusion of network sysctls with host networking. That documentation does
not establish explicit false handling or inherited NNP clearance; real kernel
proof is required. Reference: [docker run](https://docs.docker.com/reference/cli/docker/container/run/).
Docker CLI repository source is Apache-2.0. No oracle source/documentation
implementation is copied or mechanically translated. Native oracle remains
the existing canonical harness, Debian docker.io 20.10.5+dfsg1-1+deb11u2 and
upstream Engine 29.8.1, with existing BusyBox/image provenance and pins. No
binary or private proof payload is redistributed; no Renovate extraction changes.

Rust formatting/compilation, coherent main-owned integration, complete gates,
fresh exact-candidate native evidence on both active profiles and independent
review remain
required. No application, full migration, release, publication or deployment
acceptance follows from this source-only preparation.

### Selected-backend recovery accounting

The independently selected backend is supplied by canonical `NATIVE_OUTER_ENGINE`,
separately from the proof and its unchanged context. Only exact `podman` and
`docker` are accepted. Missing, unknown, case-modified or malformed selectors
fail closed; there is no Podman fallback. Pure readers require an explicit
`outer_backend` keyword; their twelve-argument CLI and the nineteen-argument
emitter validate that separate canonical environment fact.

Podman ordinary totals are exactly 71 Debian / 70 upstream; Docker totals are
exactly 73 Debian / 72 upstream. Each existing Docker outer snapshot charges
one additional call and 65,536 bytes before I/O. The two snapshots therefore
contribute two calls and 131,072 bytes in the final ledger, without new or
duplicate charges. Ordinary-byte floors are 524,289 Podman and 655,361 Docker;
the 2,097,152-byte ceiling is unchanged.

At the batch-acquisition preflight the initial snapshot charge is already
spent. Reserve only the pending final snapshot's extra one call / 65,536 bytes
for Docker, alongside three existing ordinary envelopes of 73,742 bytes.
All additions are checked before I/O; neither the initial extra charge nor the
cleanup reserve is borrowed or counted twice. Existing proof/context schemas,
deadlines, body/stream/proof caps, once-only cleanup and protected-value
boundaries remain unchanged.

This historical recovered source extended the then-mandatory sequence to 26 calls in
five owner scopes: the original five children, hostname alone, then one scope
per new family. Command-clear remains outside every owner scope. Mandatory
strict readers run immediately after each new child, even without emission,
and before the AppArmor non-acceptance barrier. Fresh exact-final-candidate
32-invocation qualification on both active profiles and independent review remain
required.
There is no reviewed catalogue admission or native compatibility claim.
