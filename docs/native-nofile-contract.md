# Diagonal nofile source-only contract

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


The current packet is **private schema 2** under
[ADR 0056](decisions/0056-nofile-case-bridge-proof-schema-2.md). Its fixed filename
and contract/status remain `nofile-v1.json` / `nofile-v1`; current readers reject
schema 1. Two owned unlimited-case bridges isolate independently variable outcomes,
while all four finite fixtures retain the original default bridge. Historical
schema-1 evidence is preserved and cannot qualify this revised source.

Current memory30 under [ADR 0048](decisions/0048-inner-memory-native-source-proof.md)
follows complete PIDs27/read, nofile28/read and device29/read.
[ADR 0049](decisions/0049-named-capabilities-native-source-proof.md) appends
capabilities31/read after memory30/read.
[ADR 0050](decisions/0050-logging-native-source-proof.md) adds logging32/read:
32 invocations and eleven owners. All nofile behavior below remains fixed.

`nofile-v1` is canonical test-only invocation 28 under
[ADR 0045](decisions/0045-canonical-nofile-source-integration.md). Its producer
was recovered from committed `f406cb22efc53fc7df04c24ea44a9ecd7900f41b` without
that checkout's later coordinator, broker or catalogue changes. Historical
ADR 0028 remains provenance, not adoption of that runtime rewrite.

All original 27 calls, the fixed PIDs witness prebuild and immediate strict
PIDs27 reader must succeed before the separate one-child nofile owner scope.
The exact producer remains ignored outside the canonical harness. Its wrapper
forwards one original 180-second deadline without renewal; the 46-second
cleanup reserve, eight-slot ID guard, bounded captures and once-only handoff
remain unchanged. The existing 12-fact private reader runs immediately even
without evidence emission, and the emitter repeats validation with independent
external context and the separately selected outer backend. The immediate
reader keeps the original three-key result (`contract: nofile-v1`, empty
`capability_admission`, false `catalogue_admission`).
[ADR 0061](decisions/0061-resource-logging-raw-source-dispositions.md) adds an
emitter-only result with the two closed unlimited-case dispositions.

Strict PIDs/delegation and hosted-runtime prerequisites cannot be skipped or
weakened to run nofile. Original lane EXIT cleanup remains mandatory. Source
wiring and synthetic controls do not prove native execution or qualification;
independent review, complete final-source gates and fresh exact-candidate
32-invocation evidence on both upstream profiles remain pending. No raw admission, catalogue,
19-argument emitter ABI, product API/version or software pin is changed. The
explicitly versioned fixture adds two bridge lifecycles and changes the
inspect-expansion cap from ten to eleven; every original global cap remains.

A separately reviewed exact lane may select `UlimitNofile` for the
soft64/hard128 and soft128/hard128 pairs only after both produce exact finite
EMFILE evidence. A compiled lane without that reviewed group still refuses both
pairs. Other finite pairs, or either unlimited input, still require both
`Ulimits` and `UlimitNofile`. The `Ulimits` group requires genuinely exact
finite and unlimited shapes. Each unlimited normalization or specific start
refusal remains a valid source disposition and cannot satisfy that group.
Observed capability planning still requires both groups for every nofile input.
Test-local capabilities permit inert rendering of existing typed requests
only. Every private proof retains empty capability admission and false
catalogue admission.

## Eight borrowed fixtures and truthful outcomes

Four ordered cases each have independent CLI and complete literal-rendered
roles: soft64/hard128; soft128/hard128; soft64/unlimited hard; unlimited
soft/hard. CLI requests explicitly supply both limits; rendered requests
independently contain one `HostConfig.Ulimits` entry with `Name: nofile`, finite
integers and signed `-1` for authored unlimited. Full request equality precedes
rendered submission. Neither role is generated from the other's serialization.
Each route stores the same two repository-owned actor strings once, in the
fixture-only `DOCKERLENS_NOFILE_PARENT` and `DOCKERLENS_NOFILE_WORKER` assignments.
Docker inspect duplicates the short bootstrap and fixture name in `Args` and
`Config.Cmd`. The bootstrap execs the parent shell as PID 1 with the original
name and worker program arguments. Configured readback checks both command
representations, both exact actor strings and every borrowed image assignment.
The producer refuses shadowed fixture keys and duplicate assignments before
create or on configured readback. Test-local environment capability evidence
permits only this inert render and grants no new admission.

Only the unchanged harness-pinned BusyBox 1.37.0 is borrowed. Eight distinct
names/IDs carry exact run labels and pinned image identity. No derived image,
image acquisition, host mount, capability addition/drop, daemon-default change,
host limit change or sysctl write is permitted. Each created fixture must yield
a canonical ID. A create refusal, including a specifically attributable one,
fails qualification. A nofile-local guard checks the complete eight-slot ledger
before shared cleanup: any attempted slot lacking a canonical ID requires the
existing authenticated outer teardown without invoking inner cleanup at all.
Name lookup/recovery, name absence or a manufactured ID cannot turn such a
refusal into a successful source result. Shared historical cleanup is unchanged.

Finite cases must start and prove their exact actual limits and finite effects.
Each unlimited request has three distinct possible source dispositions:

- A known-ID START refusal, specifically attributable to setting Linux
  `RLIMIT_NOFILE` (rlimit type7) with the exact C-locale EPERM diagnostic. CLI
  exit1 and API HTTP500 must independently match the inspected native error,
  created/PID0/zero-start-time facts and stable never-started terminal state.
  Both roles must agree. Generic EPERM, nonzero, timeout, ENFILE, ENOSPC,
  malformed framing/body, unknown errors or create refusal cannot qualify.
  The pinned Docker 29 CLI retains the daemon-error line and uses
  `failed to start containers: <full ID>` without the legacy summary prefix.
  On the reviewed 1.56 path this exact second line corroborates the same
  inspected error and full ID. The Debian summary carries `Error: ` and the
  direct API uses the exact inspected message in the JSON body.
  [Docker CLI 29.8.1 START](https://github.com/docker/cli/blob/v29.8.1/cli/command/container/start.go)
  [Docker CLI 20.10.5 START](https://github.com/docker/cli/blob/v20.10.5/cli/command/container/start.go)
- A successful start with finite kernel normalization. Record the actual
  finite values distinctly; never rename them exact unlimited.
- A successful start with exact intended unlimited state. Soft64/unlimited
  hard still requires finite-soft EMFILE. Only unlimited soft/hard uses bounded
  successful opens beyond the finite controls, not a claim of unlimited opens.

All running observations must agree across the independent roles. The actual
`fs.nr_open` ceiling is read only inside owned live fixture contexts and must
agree there. Linux can refuse a hard `RLIMIT_NOFILE` above that ceiling with
EPERM; the source never assumes that authored unlimited will start. Finite
effects plus a final matching daemon-version read corroborate a functioning
environment but never explain an otherwise unknown unlimited failure.

## Three independently bound networks

The finite cases omit network configuration in both independent routes and retain
the borrowed default `bridge`. Each unlimited case uses one distinct owned bridge,
named `dl-nf-{run_id}-net-{case}`, shared only by that case's CLI/rendered pair.
Authenticate its creation-bound canonical ID, exact name, bridge driver and run
label. The independently authored complete rendered body includes the existing
typed first-attachment network fields; it is never rewritten after request equality.

Keep three configured audiences distinct from observed capture results. Retain
whole endpoint-map availability for every selected root. If it has no accessible
entries, endpoint name/ID/ID availability/lookup are all null; no peer's exchange
is attributed to it. Only actual entries support a network request. Capture
summaries contain precisely those supported exchanges, in configured group order.
The borrowed default's canonical ID is null unless observed; both owned IDs still
come from authenticated setup. Present endpoint IDs must match the expected
network and ID-bound GET. Missing/null/empty/recognized-redacted endpoint IDs retain their
availability and require the matching name-bound GET; a related reply cannot
manufacture an endpoint ID. Mixed ID/name requests resolving to one native network
still refuse, including equal response bodies. All eight roots remain selected.

Optional active membership need not exist or enumerate every running fixture.
Unavailable is not observed-empty. Observed selected members must belong to that
network's audience in fixture-slot order; a bounded unselected count accounts for
the remaining entries without exposing identities. Positive foreign membership
on an owned bridge refuses. Default-bridge peers are counted, not adopted.
Membership supplies neither ownership nor deletion authority and adds no GET.

Each bridge's measured setup deltas cover fresh-name absence, CREATE and bound
ID/name/driver/label inspection: three captures, six total. Its cleanup follows
verified container absence and covers bound identity, exact-ID DELETE and two full
ID/name absence rounds: six captures, twelve total. Individual call/byte deltas
must reconcile with phase totals. Unknown/partial creation identity, crossed
ownership or uncertain teardown retains failure and authenticated outer disposal;
no name-based ID recovery is authorized. The default is never deleted or declared
absent. Different unlimited cases may independently start, normalize or specifically
refuse; both roles within each case retain their original outcome agreement.

## Genuine inherited worker and live descriptor witnesses

Actual PID1 independently reads its own and its child's procfs limits/status
before and after the experiment. A background fork explicitly execs `/bin/awk`;
PID1 retains `$!` and later waits, preventing tail-exec ambiguity. BusyBox awk
tokenizes inline source in place, changing the program bytes visible in
`/proc/<pid>/cmdline`. PID1 writes the exact supplied source to one private
regular file with mode 0400 in its freshly created directory and starts awk
with `-f`. The parent and independent root observer check the live executable
inode, the exact binary NUL-delimited argv including the file path and token,
and the exact contents of the regular nonsymlink program file. The program
file is setup input. The worker closes its program stream before the first
barrier, and the existing descriptor checks still account for only the 256
numbered streams and three control-file inodes.
The worker independently reads `/proc/self/limits` and status. All eight
PID/PPID/soft/hard samples must agree: parent PID1/PPID0; original distinct
worker PID>1/PPID1. Root exec only corroborates those live actors.

Before the worker execs, PID1 creates 256 distinct owned regular input files
with exact token/index canaries and a FIFO. It opens the FIFO read/write and
retains the peer; the worker inherits it as already-open stdin, with separate
already-open private stdout/stderr files. Three flushed phase markers and
single authenticated FIFO releases bound baseline, held-open and post-close
observations. PID1 never queues a later release before the corresponding live
inventory; the worker remains alive and blocked while each inventory is read.

The worker performs nonfatal input `getline` on distinct filenames, retaining
successful streams. It resets and immediately captures native numeric `ERRNO`
around each attempt. A failed open qualifies only as `getline=-1, ERRNO=24`
(Linux EMFILE). No invented strerror, fatal-process exit or generic error is
substituted. Unsupported ERRNO behavior, stream recycling, unexpected closure,
wrong canary, early failure or reaching the finite-attempt ceiling fails the
entire proof, not an unsupported-platform grant. At most192 streams are tried.

PID1 independently inventories actual descriptor numbers, symlink targets and
dereferenced device/inode identities. It repeats baseline and held inventories
while the worker stays blocked. Up to16 measured baseline descriptors must bind
to the three owned control-file inodes; no unknown inherited target is accepted.
All 259 owned stream/control inodes must be distinct. Every held stream must
bind to its own numbered file inode, with no aliases or recycled descriptors.
Finite saturation must occupy **every actual numeric descriptor below the soft
limit** and fail opening the next distinct existing input. Capacity is derived
from this observed baseline and live occupied range, never assumed as limit-3.
Both soft128 roles must retain more streams than their corresponding soft64
controls.

After release, the original worker closes only its successfully retained
streams, checking each return. It then completes256 exact canary reads with an
immediate successful close after every read, under unchanged limits and the
same file/attempt budget. This necessarily reopens the formerly failing input
and exceeds both finite thresholds without retention. The original worker's
descriptor inventory must return exactly to its measured baseline. A failed
input may have a cached entry without a descriptor; `close=0` alone is never
treated as proof that the failed input had opened. Successful operations are
not assumed to clear ERRNO. The source-only Python tests check shell syntax
and exercise the bootstrap and comparison commands with inert inputs.

## One acquisition, original budgets and cleanup

A successful proof has all eight known canonical created IDs, including any
never-started IDs. One actual aggregate explicit-socket acquisition reserves20
request units and512KiB response bodies **before I/O** in the existing ledger.
Limits are eight selected IDs, eleven expansions,128KiB per body,512KiB aggregate
bodies and at most `min(10s, original remaining time minus46s)`. Actual selected
roots, unique decoded IDs, Engine, observation identity, requested APIs and
present/effective nofile entries must match independently configured values.
Decoded retention does not imply kernel unlimited support. Rootless requires
positive decoding; rootful decoded Unknown remains separate and is backed by
the independently observed daemon context/UID, never silently promoted.
For N distinct supported captured networks (0..3), require 10+N actual GETs and
8+N actual inspect expansions. The fully referenced case has thirteen/eleven;
missing whole maps add no key, and configured NetworkMode cannot create one.
Record actual request/body counts and acquisition elapsed nanoseconds separately
from reservations and caps; ceilings and formulas are not measurements.
As a necessary consistency check, the reader requires at least 73×(8+N) response
body bytes: one compact `{"Id":"<64 hex>"}` object per inspected container/network.
This bound is neither a measurement nor the exact minimum of a full capture.
The producer still sums the actual bodies from every exchange, including daemon
responses, under the unchanged512KiB ceiling.

Body accounting is not wire accounting. Headers remain separately bounded at
16KiB, chunk-size lines64 bytes, payload CRLF2 bytes and final trailer line16KiB;
actual wire bytes are unmeasured. Initial context acquisition remains separately
bounded at16 requests/2 MiB bodies/15s. Neither bound is multiplied per fixture,
reset after a refusal or claimed to be included in measured captured-command
bytes.

The immutable180-second deadline,134-second work cutoff,46-second cleanup
reserve,400 calls/4 MiB captured-output-plus-reserved-body envelope and100-call/
2 MiB cleanup reserve stay unchanged. Closed accounting is derived by outcome:
context8 upstream/9 Debian plus the independently selected Docker snapshot's
one extra call; network setup6; each live slot8 captures, each precisely refused
known-ID start7; daemon-health1; aggregate acquisition20 reserved units; final
unchanged image/outer readbacks2 plus one extra call for selected Docker.
Thus ordinary units are97..101 upstream or98..102 Debian on Podman, and99..103
upstream or100..104 Debian on Docker. Ordinary bytes must fit2 MiB and include the
existing two Docker image-observation reservations of65536 bytes each, in
addition to the512KiB decoded-body acquisition reservation. These conservative
ledger charges are not measured raw-wire bytes. All eight ordinary exact-ID
cleanup paths retain72 captures: five per removal and four across two complete
ID/name absence rounds per slot. Two owned bridges add twelve captures, total84.
Container cleanup bytes are at most72×10240=737280 and network cleanup bytes at
most12×10240=122880, total860160, within the unchanged100-call/2-MiB reserve.
Actual component totals must reconcile. Timings and byte counts must pass, not
just formulas. The proof's `cleanup.networks` covers only the two owned bridges.

The producer binds the closed `SourceOuterBackend` once before proof/fixture
owners or native I/O. Its enum and `source_outer_backend()` belong to the shared
24–26 lifecycle recovery, not a duplicate helper here. Existing `outer_context`
is the sole actual snapshot-charge owner. Acquisition checks room for its one
batch plus both pending final captures and the selected extra image reservation;
it does not spend those future charges twice or enlarge any reserve.

The Python validator and private reader require keyword-only `outer_backend`.
The twelve-positional CLI independently binds validated `NATIVE_OUTER_ENGINE`;
missing, unknown or non-string selections refuse, and no packet/context member
can select its own cost. `native_source_accounting.outer_snapshot_cost` and
`native_shm_size_proof`'s pure `exact`/`integer` are shared dependencies supplied
by the 24–26 recovery. Inner rootful/rootless mode, lane and proof self-context
are never substitutes. No backend field is added to the private packet.

The fully bound path runs exactly one inherited lifecycle cleanup attempt.
Before entering it, the nofile-only guard validates bounded immutable snapshots
of all eight attempted flags and ID bindings. An attempted missing, lost or
malformed ID (or a partial ledger) skips the entire inner cleanup callback and
returns `OuterTeardownRequired`; no inner read, name recovery or mutation occurs.
The existing terminal handler requests authenticated outer teardown, disables
Drop retry and preserves failure. Valid bound IDs allow ordinary shared cleanup,
whose unverified result still propagates unchanged. Authenticated bound outer
ownership and the existing terminal handoff remain mandatory; no local cleanup
relaxation, deadline/counter reset, retry or unsafe Drop mutation is introduced.
Unverified cleanup or any uncertain transport/ownership/effect fails the whole
proof. Borrowed image and authenticated outer snapshots must remain unchanged
after cleanup before publication.

## Failure-only caller and cleanup diagnostics

Issue #172 retains caller context for an unsuccessful observation, separately from cleanup:

- `DOCKERLENS_NATIVE_NOFILE_FAILURE` has caller_case, caller_role, caller_operation,
  observed_termination and code. Cases/roles/operations are finite owner enums, never resource
  names, IDs, commands or private payloads. These fields identify the caller's boundary.
  Process entry and internal cause require separate evidence. A pure validation failure has
  unknown termination.
  A failed Observe command may additionally retain `observer_site` from its already
  bounded stderr: `rootuid`, `rootgid`, `reportwait`, `reportfile`, `reportlink`,
  `workererror`, `workerpid`, `workerexe`, `workerargv`, `transcript`, `parentlimits`,
  or `workerlimits`. The fixed observer's failure-only EXIT trap reports the current
  existing check and preserves its original exit status. It adds no runtime command,
  file read, retry or deadline. The closed parser rejects unknown, duplicate, partial,
  NUL or overflowed detail. Only nonzero Observe termination can carry a site or
  capture reason. All records retain the 256-byte public bound and the ordinary
  stdout/stderr limits remain 65550/8192 bytes.

If no valid site is available, a completed failed Observe command may instead
carry one closed `observer_capture` reason: `empty`, `oversize`, `nul`, `non_utf8`,
`unterminated`, `marker_absent`, `duplicate_marker`, or `malformed_marker`.
The legacy byte parser runs first, retaining a valid unique stderr marker even
with non-UTF8 ordinary noise. Otherwise priority is oversize, NUL, unterminated,
empty, duplicate marker-looking records, malformed sole marker, non-UTF8 noise,
then marker absent. A marker only on stdout remains absent. On failed Observe,
`observer_site` records a recognized line in bounded nested stderr. The fixture
trap and an outer writer can produce the same line. `observer_entry=unknown`
applies even when the capture contains a site because the nested stream cannot
independently identify its writer or establish observer entry.
Successful Observe proceeds through the existing exact witness validation and
emits no failure record. Other operations and cleanup carry no observer detail.

When the one eight-ID `acquire` returns an error, the `all`/`none`/`acquisition`
work record includes `acquisition_error`. The value is a fixed name for the
returned `AcquisitionError`, including the specific `LimitError` under the
`budget_` prefix. Rust freezes the category with the original work failure
before cleanup. The wrapper allows it only after the reached nofile capture
stage, with `observed_termination=unknown code=none`. The producer writes the
four stage markers directly to stderr in order, starting on a fresh line even
under single-thread libtest. If a terminal libtest summary is present, the work
record and any cleanup pair must precede the single complete failed summary.
A successful acquisition,
pre-I/O reservation failure or later capture/decoder assertion has no acquisition
error category. A Shape refusal from the same acquisition can add
`acquisition_shape` for container identity or related-resource parsing,
network or volume request construction, inspect identity, network ID shape,
or a repeated resolved network ID. `duplicate_network_id` means both
network replies passed their requested identity checks and resolved to the
same full lowercase hexadecimal ID. A repeated noncanonical ID has its own
label. These labels describe only the existing checks, and identify no raw
endpoint, ID or response. An unobserved Shape retains only `acquisition_error`.
The request sequence, API negotiation, resource identity checks, limits and
strict proof remain in force.

Raw bytes, CLI text, paths and IDs stay private. The native container has no
mounted observer receipt channel, and the CLI capture retains no independent
exec-start receipt. An unresolved live case needs the fixture owner's
exec-start and observer-entry facts for the same owned invocation, plus its
bounded stderr delivery disposition. The offline capture controls exercise
the real harness with an inert outer command.

- `DOCKERLENS_NATIVE_NOFILE_CLEANUP_REFUSAL` has reason ownership_guard, inner_unverified or
  panic, plus first_observed_termination and code. The separate
  `first_unverified_phase` records the first unsuccessful existing inner check
  or captured panic. It can name the initial name lookup, name or ID ownership,
  DELETE, immediate post-delete absence by ID or name, or a later readback by ID
  or name. Ownership-guard and outer panic records carry `unknown`. The
  original cleanup sequence and both readback rounds still run under the
  original limits. First command termination remains independent of this phase.
  Both fields are failure evidence and established absence still requires the
  original successful checks. The projector also accepts older records without
  the new fields.
  When the first unverified phase is `lookup_name`, the optional
  `lookup_failure` identifies where that same GET stopped. Its closed values
  cover pre-capture and incomplete capture, either or both stream limits, a
  failed waited process, a bad HTTP frame, an unexpected parsed HTTP status,
  and JSON decode refusal. The observer uses existing capture and parser
  results and discards the state on valid 200 or 404 responses. Later reads
  cannot replace the first failure. No response sizes, status bodies or
  identifiers reach the wrapper's public record.

An optional nofile-only observation stores an already-waited nonzero command exit (1..255),
signal (1..64), or unknown; no stderr/exception text is retained. It is disabled for every other
HealthRun owner. Every capture clears current status before any budget/spawn/wait/stream step;
raw stderr observation remains after the original stream bounds. The only
pre-guard exception records `oversize` for a completed failed command using
already-computed overflow/length metadata; it never parses a truncated prefix
and preserves the original stream-budget failure. Each caller boundary clears
prior status, and successful commands supply no failed termination. Timeout/cancellation exit
numbers, when actually returned by the existing waited command, are observed numbers rather
than inferred elapsed time or signal delivery.

The first work failure is frozen before cleanup, then cleanup status is independently reset.
The context, effects and cleanup boundary markers use the same best-effort direct stderr
sink as the failure records and terminal handoff. Ordinary capturing libtest otherwise
buffers those markers after the records, making their physical order unverifiable by the
unchanged strict projector. The default libtest capture and all raw-capture bounds remain.
Later cleanup captures cannot replace its first failed command observation. A cleanup-only
failure emits no invented work record; if both failures exist, work is emitted first and both
remain independent. Emission follows the original terminal handler and cannot replace the
original panic/nonzero result. Fully successful execution emits neither record. Expected
unlimited START refusals retain their original CLI/API framing and require exact
corroboration with the inspected error and owned request.

The existing exact-selector wrapper validates complete original private capture bytes and
finite cross-field combinations. Caller records require the existing context/effects/cleanup
boundaries, cleanup refusal requires the original outer-owner handoff, duplicates/reversed
records/mixed families are withheld, and any family prefix contradicts success. Malformed,
private-suffixed, NUL/ANSI, unknown, foreign, stale or truncated records never project. Records
convey no OOM attribution, kernel cause, verified absence, capability or catalogue admission.

The failure diagnostic observes only existing I/O/status/results and adds no probe,
retry, collector, privilege or deadline renewal. Separately, schema 2's two bridge
lifecycles and eleven-expansion schedule above have explicit measured accounting.
The original eight-slot ownership guard, effects, cleanup authority, strict
readers and all32 canonical invocations remain required. No dependency/pin/manifest or Renovate extraction,
manager/grouping/approval change is required. Final complete gates and fresh exact-candidate
native execution, output/time fit and whole-lane cleanup remain required.

## Private protocol, sizing and integration seam

The fixed direct child is `nofile-v1.json`, now requiring private schema2 while
retaining the same contract/status label. Schema1 is stale for the revised source;
there is no current-run fallback. Twelve independent harness facts,
not proof self-context, bind candidate/run/lane/Engine/APIs/mode/package/fixture/
daemon UID/outer identity and private capture directory. The closed reader
validates all ordered cases, typed outcomes/ranges, full actual manifests,
pair agreement, errno, limits, reuse, three-network topology/availability,
measured setup/cleanup/acquisition accounting and empty/false
admission. Duplicate keys, missing/extra fields, Boolean-as-integer, stale
context and incomplete families refuse the entire proof. Success prints nothing;
refusal emits only a fixed private-value-free message. Raw errors, paths,
descriptor reports, IDs, inode values and argv remain private.

This recovery restores scoped shared custody support: `ProofTarget.publish_bounded`
and `read_private_proof(..., max_bytes=...)` retain identical held-directory,
exclusive no-follow, owner/mode, single-link and stable-readback controls. Their
old default remains16KiB; only nofile explicitly opts into512KiB. This does not
enlarge command stdout65550/stderr8192, API bodies, ordinary bytes, requests,
workload, deadlines or native admission. The only shared additions are the explicit
bound parameters and checked ceilings; current ancestry/file identity guards remain
unchanged. Recovered shared-custody controls cover the default and explicit bounds.
Rust compilation and final integrated complete verification remain primary
responsibilities; mocked controls are not native proof.

Each of eight witnesses has259 owned nodes. With baseline≤16 and the four
case-specific held caps, the complete proof has at most2072 owned nodes and2240
descriptor records. Linux descriptor/PID numbers are bounded to signed32-bit;
device/inode fields to unsigned64-bit; owned target paths are fixed. Metadata
excluding the two full inventory members is separately capped at65536 encoded
bytes. A conservative427672-byte inventory bound plus that metadata is493208,
below512KiB. The independent maximum-width synthetic fixture actually serializes
to449400 bytes (383864 inventory+65536 metadata), leaving74888 bytes. Its largest
complete native text report is54961 bytes, below65550. These sizing controls
retain full bindings, not hashes or producer-only summary claims. Actual lane
output and elapsed fit remain unverified and must fail closed if exceeded.

## External evidence and outstanding empirical checks

Documentation queried2026-10-18 through Context7 `/docker/cli`:
`docs/reference/commandline/container_run.md` documents
`--ulimit <type>=<soft>[:<hard>]` and nofile as `RLIMIT_NOFILE`. That unversioned
reference does not establish successful unlimited startup or kernel behavior;
native proof is mandatory. Docker CLI repository documentation is Apache-2.0;
no implementation is copied or redistributed.

Independent read-only specification research inspected upstream BusyBox1.37.0
as distributed at
`https://deb.debian.org/debian/pool/main/b/busybox/busybox_1.37.0.orig.tar.bz2`,
2565764 bytes, SHA-256
`3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4`.
Its awk source is GPLv2-or-later. Findings used only to check the proposed
oracle: nonfatal input open failure exposes numeric errno; distinct named
streams remain cached until close; close of an unopened cached entry can still
return zero; successful operations need not clear ERRNO; stdout flushing and
an already-open held FIFO require live arrival/readback checks. This source
implements the experiment independently and redistributes no oracle source.
No archive/tool/native workload is run by this change's validation.

Outstanding native assumptions: the exact pinned image's awk build implements
those behaviors; inherited FIFO/argv/procfs witnesses work in both active profiles;
explicit `-1` requests and precise runtime refusal diagnostics match the closed
contract; unlimited normalization, if any, is observed honestly; real captures
and cleanup fit the unchanged byte/time budgets. Unsupported awk behavior or
unknown runtime errors are proof failures, not evidence of native support.
No new dependency, tool/image pin or extraction path is introduced; existing
shared fixture/Renovate ownership is untouched. Host experiments, host capture,
runtime application/deployment and production finite-only admission are outside
this task.
