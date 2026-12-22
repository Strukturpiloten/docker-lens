# Architecture

## Active native profile policy

[ADR 0070](decisions/0070-upstream-profile-qualification.md) selects the
upstream Engine 29.8.1 rootful and rootless profiles. Prior four-profile and
Debian evidence below remains historical. Current candidates require both
active profiles and all mandatory checks. API negotiation is unchanged.

## Explicit logging source invocation 32

[ADR 0050](decisions/0050-logging-native-source-proof.md) registers logging
after invocation 31 and its reader in the 32-invocation, eleven-owner sequence.
The [logging contract](native-logging-contract.md) keeps the six original
CLI/rendered slots for json-file `1m`, local and none. The same owner adds an
omitted CLI/rendered pair under the observed json-file default and three
rendered slots for explicit empty configuration, `64k` and `1g`.

The private `logging-v2.json` holds the eleven configured-state and one-shot
read results. The mandatory reader verifies the exact frame bytes and inner
CLI status even when publication is disabled. The nineteen-argument emitter
revalidates the private proof and adds only the closed logging dispositions to
`resource_logging_source` under `resource-logging-native-source-v2`.
[ADR 0061](decisions/0061-resource-logging-raw-source-dispositions.md) governs
that raw-source projection. Rotation, durability and broad default behavior
remain outside the fixture. The exact two-profile run and its measured resource
fit and cleanup remain pending.

## Named capabilities source invocation 31

[ADR 0049](decisions/0049-named-capabilities-native-source-proof.md) and the
[named-capabilities contract](native-capabilities-contract.md) append eleven
idle controls after the unchanged 30/read prefix, with 32 invocations and eleven
delegated owners. Independent CLI zero/add-back and ALL/minus controls establish
transitions; the three unmodified product artifacts establish exact configured
retention and consistent namespace-local kernel state against measured defaults.
The mandatory private reader recomputes raw evidence without public projection
or admission. Complete final-source review/gates and fresh exact-candidate
time and output fit across both 32-invocation profiles and cleanup remain pending. Logging32 follows capabilities31/read under ADR 0050.

## Inner memory source invocation 30

[ADR 0048](decisions/0048-inner-memory-native-source-proof.md) and the
[memory contract](native-memory-contract.md) append memory30 after the complete
unchanged original 29/readers, with nine delegated owners. Six CLI/rendered
omitted/finite 64 MiB/zero controls use one supervisor and one bound allocation
child, real live leaf-local pressure/victim counters, a processed OOM event before
parent release and the genuine final Engine flag. Private guest root `/` is valid;
hidden ancestors remain unobserved. Actual child 137 and supervisor-propagated
parent 137 are distinct. [ADR 0061](decisions/0061-resource-logging-raw-source-dispositions.md)
adds finite memory case dispositions to current raw evidence after the strict reader succeeds;
capability and catalogue admission remain unchanged. Complete final-source gates,
independent review and fresh 32-invocation execution, fit and cleanup on both
upstream profiles remain pending. Capabilities31 source follows
under ADR 0049; logging32/read follows under ADR 0050.


## Device mapping source invocation 29

[ADR 0047](decisions/0047-device-mapping-native-source-proof.md) appends the
[finite device proof](native-device-mapping-contract.md) after unchanged
PIDs27/read and nofile28/read. Its independent CLI and rendered cases bind
`/dev/null:/dev/native-null:r` to an exact configured mapping and a
nonsymlink character-device descriptor whose bounded read returns EOF.
The immediate private `device-mapping-v1` reader is mandatory even without
emission. After repeating validation, the nineteen-argument emitter adds
`device_mapping_source` for the owned read or the exact upstream rootless
paired device-bind ENOENT under
[ADR 0066](decisions/0066-device-mapping-release-deferral.md). Both outcomes
are source-only and unadmitted. The fixture covers configured read permission
and EOF. It leaves write and device creation outside its scope. Fresh
exact-candidate two-profile qualification, measured fit and verified cleanup
remain pending.

## Hostname/resolver private proof v2

The current [hostname/resolver contract](native-hostname-contract.md) and
[ADR 0046](decisions/0046-hostname-resolver-source-proof-v2.md) expand
invocation 22 under its existing owner. The four hostname controls and four
paired resolver fixtures retain their coverage. Two additional rendered fixtures
test independently authored, ordered DNS-only and ExtraHosts-only lists. Private
schema 2/hostname-v2.json requires both sections and the resolver-files-v2 contract. [ADR 0059](decisions/0059-resolver-raw-source-projection.md)
projects the two complete resolver groups into current raw evidence after full
proof validation. Hostname-v1, the 19-argument emitter interface and the reviewed
catalogue keep their existing contracts. The original 29 invocation names and readers retain their order; memory30 now
appends a ninth owner scope under ADR 0048. Resolver failure can prevent reaching PIDs27.
PIDs27/read and nofile28/read must succeed before device29/read and memory30/read. Earlier qualification is not reusable;
source checks and actual combined native byte/time fit remain pending. No resolver
connectivity, IPv6-network, application-acceptance or publication claim follows.


## Canonical nofile28 source integration

[ADR 0045](decisions/0045-canonical-nofile-source-integration.md) appends only
the prepared nofile child after the unchanged original 27 calls and mandatory
immediate PIDs27 reader. It has a separate one-child cleanup-owner scope and
retains the original wrapper deadline and cleanup reserve. The existing
12-fact nofile reader runs immediately, including without evidence emission;
the 19-argument emitter revalidates with independent lane/context and selected
outer-backend facts. The immediate private CLI remains silent and retains its
three-key unadmitted result. ADR 0061 adds the two independently validated
unlimited-case dispositions to current raw evidence; capability maps, the
historical reviewed envelope and catalogue grants remain unchanged.
[ADR 0056](decisions/0056-nofile-case-bridge-proof-schema-2.md) now requires private
schema 2 under the same filename/contract: the finite fixtures retain the borrowed
default bridge and each unlimited pair has its own owned bridge. The reader binds
three configured network audiences and all eight roots, whole-map and membership
availability, only actually referenced network exchanges, and measured setup/cleanup
deltas. For N captured networks, actual GETs/expansions are 10+N/8+N under the
eleven-expansion ceiling; missing maps do not borrow a peer's lookup.
The original request/body/time/global cleanup caps and public duplicate-network
refusal remain unchanged; 84 normal cleanup captures cover containers and bridges.
Original lane EXIT cleanup remains mandatory. Full final-source checks and fresh
exact-candidate qualification across both 32-invocation profiles remain pending; source wiring
cannot bypass strict rootless PIDs/delegation or hosted-runtime prerequisites.

## Typed PIDs source and private proof v2

[ADR 0044](decisions/0044-typed-pids-source-and-proof-v2.md) adds fixed-sibling
thread-aware discovery, leader-local membership and complete typed ancestor
validation to the original-owner PIDs27 source. A source-owned measurement phase
freezes all six chains; independent Rust and Python readers validate proof v2.
The [authored transcript](native-pids-threaded-contract.md#current-typed-source-authored-envelope)
measures the actual selected source and IPC paths, including post-seal cleanup.
It models kernel/Engine/clock facts and does not replace fresh native evidence.
No product capability, source budget or operational dependency is added.

## Original-owner PIDs27 source integration

[ADR 0041](decisions/0041-original-owner-pids-experiment.md) integrates the
Linux-only original-owner producer, fixed static guest controller and strict
independent private reader as canonical invocation 27, after the unchanged
first 26 calls. The [owner contract](native-pids-owner.md) preserves actual
selected-actor inspection, one exclusive root session, original accounting and
deadlines, six independent CLI/rendered effect controls, fixed-chunk copy I/O
receipts and supervised inner cleanup. Its source outcome remains unadmitted;
full exact-candidate native qualification and original lane EXIT cleanup remain
required. The outer is retained for the following nofile28 child. Earlier first26
checkpoint descriptions below retain their historical evidence and scope.

## Guarded CommandClear raw source and explicit candidate admission

[ADR 0036](decisions/0036-command-clear-native-source-projection.md) versions the
command-clear public family as `command-clear-native-source-v1`. Only after the
unchanged complete four-control proof/ordered reader return, append available
CommandClear/[ClearCommand] to every existing raw group and require closed
`raw_source_only` / catalogue `unadmitted` metadata with the explicit Exec-entrypoint
guard. EntrypointClear remains only a control. An executable validator couples
version/fields/scope and full baseline maps before publication; accepting catalogue
policy rejects unselected family versions. Historical unadmitted payloads keep
their old meaning. [ADR 0037](decisions/0037-reviewed-command-clear-cohort.md)
separately selects only the reviewed CommandClear singleton on the four sealed
profiles for candidate rehearsal; EntrypointClear remains withheld. No public
Rust/private ABI, 26-call order, native I/O or pin changes. Old native26 is a
semantic prerequisite. Source run40119803977/attempt1 independently qualifies
source a36e42fb, not the later admission head. On the exact final commit, all
[32 checks](verification.md) must pass in each of the two active profiles.
Complete/package checks, independent review and downstream acceptance remain
required.

The [nofile producer](native-nofile-contract.md) retains its recovered
source/custody contract and ignored test registration. ADR 0045 now supplies the
canonical28 wrapper and mandatory readers; it adopts none of the preserved
runtime/broker rewrite. The default private-proof bound remains 16KiB, while
only nofile's explicit publisher/reader selects at most 512KiB with a separate
64KiB metadata ceiling and existing stable-file/directory custody. Strict PIDs27
and its original-boundary authority must succeed first; no ignored source test
grants native acceptance or a capability.

## Preceding source-only calls 24–26 recovery

The earlier recovery extended the preceding 23-call checkpoint below with
the preserved ShmSize, supplementary-groups and kernel-settings children in
positions 23/24/25 (26 invocations total). The original five-child owner block,
separate hostname scope and token-free command-clear call remain unchanged;
each new child has a separate one-child scope and immediate mandatory strict
reader. Five owner scopes result. The maintained profile policy and #125 inert
public API remain unchanged. PIDs/nofile and their authority machinery are not
recovered by this phase.

Pure readers bind canonical selected-backend costs separately from proof and
context data, with no absent/unknown backend fallback. Existing snapshots own
actual charges. New private helpers calculate exact final totals and checked
pending-final reserves only: two Docker extras in the final ledger, one pending
extra after acquisition. The 180-second deadline, 400-call/4-MiB aggregate,
100-call/2-MiB cleanup reserve and original stream/body/proof caps remain intact.
Kernel cleanup retains complete-body ownership projection and known-ID guard.
Emitter output adds only closed unadmitted observations; capability maps,
catalogue, dependencies, pins and public request semantics do not change.
Source controls do not qualify native behavior; final complete and genuine
exact-candidate 32-invocation gates on both upstream profiles and independent
review remain due.

## Preceding 23-call checkpoint and maintained policy

The first #31 recovery stage reuses the preserved
[health-interval boundary](native-health-start-interval-boundary-contract.md) and
[lifecycle default/zero effects](native-lifecycle-default-effects-contract.md)
producers in their existing lifecycle test module. The original nineteen calls
retain their order, followed by these two recovered calls under the same
authenticated cleanup-owner scope. Strict private readers use independently
constructed harness context and emit closed unadmitted observations only; no
capability map, catalogue, product API or pin changes. The Debian parser-refused
name has one original-run/lane/API/invocation-bound, body-free read-only absence
allowance, never a mutation slot or generic request expansion. The current
topology, diagnostics and deadlines remain intact. The scoped runner-profile
policy below supersedes only the experimental non-acceptance barrier; native
observations remain capability-unadmitted.
The recovered [hostname producer](native-hostname-contract.md) follows as call 22
under a separate one-child cleanup-owner scope, preserving the original five-child
block. Its strict private reader always runs immediately, including without an
evidence destination. The emitter independently revalidates the fixed private
proof and adds only a closed unadmitted observation, retaining its nineteen-argument
ABI. No ContainerHostname capability or raw shape-map group is admitted. This
restores the hostname portion of the source closure.

The preserved [command/entrypoint-clear proof](native-command-clear-contract.md)
follows as invocation 23 after the hostname reader, outside both lifecycle token
scopes. Its dedicated cleanup owner delegates the health-specific destructor
without claiming success, and retains once-only attempted/verified cleanup.
The shared private Drop predicate preserves ordinary ownership when delegation
is false. Current outer snapshots charge the selected backend before I/O under
the existing timer/capture owner. Both unconditional inline validation and the
nineteen-argument emitter independently require the complete two-shape private
return. That recovery checkpoint emitted only an unadmitted observation; ADR 0036
above now adds its guarded raw-source singleton, not catalogue/public API
admission. This restores the first 23-call closure, not the full
preserved 28-call inventory.

Native test subprocesses share the canonical test-only
[outer command boundary](native-outer-runtime.md), including Rust's cfg(test)-only
literal argv builder. It reuses the coordinator's selected backend/private client
configuration beneath each original timeout/capture owner. Outer-proof snapshot
normalization binds actual image-ID and repository-digest evidence; guest and
inner Engine oracle results remain untouched. No product executor/API is added.

Native orchestration uses the canonical [test-only outer runtime](native-outer-runtime.md):
local default rootful Podman, explicitly selected verified rootful Docker only in
admitted hosted jobs. It introduces no product executor/API and changes none of
the capture/decoder/target boundaries. The shared host store, exact inner fixture
ownership and fresh complete/native qualification obligations remain.

Hosted outer-Docker upstream-rootless additionally requires the maintained
[per-job userns profile](native-outer-runtime.md#maintained-github-runner-upstream-rootless-userns-prerequisite)
in the three exact admitted native workflows. Exact owned-task kernel-label,
custody and profile-removal proof precede ordinary receipt publication; missing
proof fails the lane and aggregate. This adds no local-host policy, cgroup/PIDs
authority, product capability or release admission.

## Data flow

The recovered [destination-PIDs contract](destination-pids-prerequisite.md) adds
observation-scoped reports from the existing captured `/info` response, not a new
request. A pure assessor requires explicitly selected destination scope and
matching metadata; even its compatible outcome leaves delegation and enforcement
unverified. Finite rootless PIDs rendering, after existing capability validation,
retains an unresolved typed obligation and selects complete-artifact schema 4.
Other request/schema 1/2/3 bytes remain unchanged. ADRs 0020/0021 define these
boundaries; no executor, native authority or capability admission is added.

1. An explicitly supplied endpoint and selector create a bounded read request
   plan. Every operation belongs to the closed `ReadRequest` enum.
2. The explicit Unix-socket transport records each closed HTTP GET request, its local resource
   reference when inspecting a resource, and the API version from its actual
   request URL. Versioned reads require that version; only unversioned
   `DaemonVersion` negotiation may omit it. Inspections count against the
   expansion budget. Within one capture, a local reference binds one native
   kind and ID, and that native object binds one local reference. `Budget`
   stores the HTTP status and protected body with that
   request, checks limits while reading, and creates one process-local
   observation ID for the completed capture. A failed or unfinished budget
   cannot become a capture. Socket connection, reads, and writes use the
   remaining acquisition deadline and 100 ms cancellation polls. Body limits
   are separate from the 16 KiB response-header cap. The transport requires
   Content-Length or chunked framing and rejects other content encodings.
   A capture route distinguishes caller assembly from explicit socket contact;
   neither proves the peer is a genuine Engine. Responses may be from different
   moments; this is not an atomic snapshot.
3. `decoder::decode_capture` turns protected capture into typed observed inventory.
   It checks closed requests, local references, status, and actual request API
   versions; caps JSON responses at 8 MiB and collections at 4096 entries; and
   reports closed errors without native bytes. It keeps missing, null, empty,
   and redacted apart and never treats `Config.*` as proof of authored intent.
   Runtime port bindings and network addresses have runtime-assigned origin.
   Findings contain no raw values. A caller-provided capture is not proof of
   daemon contact.
4. Target intent carries explicit identities and typed standalone container
   settings: image, scoped and repeated port publications, mounts, typed
   bridge networks and attachments, protected environment and metadata,
   explicit command/entrypoint inheritance or clearing, exec/shell/disabled
   health and timing, runtime settings, and restart policy.
   Command inheritance means omitting the native field, not promising an image
   default survives an entrypoint override. Command clear requires an explicit
   exec entrypoint at intent validation; only that pair is admitted by ADR 0037's
   exact source records. EntrypointClear remains withheld. No planning step inspects the image.
   The public planner admits
   only profiles resolved from the reviewed catalog; caller-authored positive
   daemon claims cannot authorize planning. A profile distinguishes upstream
   from an exact Debian package revision, the reported Engine release,
   advertised maximum API, negotiated acquisition API, tested rendering API,
   and daemon mode. Catalog discovery returns its SHA-256 evidence key. The
   historical candidate catalog selected four exact records from independently reviewed
   run `40119803977`, attempt 1, source
   `a36e42fbaeee6585c954948c9fe3a8686d86018b`, under ADR 0037.
   Only CommandClear/[ClearCommand] is added beyond ADR 0019's complete groups.
   Debian admitted 31 capabilities/48 shapes at that checkpoint. Upstream added
   complete IPv6 port group for 32/50. All seven historical cohorts remain
   immutable. ADR 0012's six actual authored fixture volume-only consumer gate
   and fresh reviewed actual Nextcloud/Supabase bind and desired external
   expectation consumers remain required.
   Each changed candidate and release needs fresh complete and two-profile
   native gates before a compatibility claim. The operation graph
   retains the chosen context and
   checks standalone containers, named volumes, bridge networks, and each
   requested setting. Other network modes await explicit native review.
   Offline targets never receive a fabricated observation ID. The renderer
   emits inert Engine API request descriptions; it never contacts a daemon,
   applies an operation, or writes the artifact. API versions below 1.41 are
   rejected conservatively pending independent native evidence.
   The renderer also owns a [versioned complete review artifact](complete-artifact.md)
   containing those ordered requests, external prerequisites, and target
   context/evidence binding. Its explicit bytes read is distinct from the
   legacy request-only stream; neither representation executes work.

`src/acquisition.rs` owns the closed socket transport, request and resource budgets; `src/decoder.rs` owns
pure native JSON decoding; `src/evidence.rs` owns
protected values and captures; `src/observation.rs` owns availability and origin;
`src/finding.rs` owns value-free diagnostics; `src/version.rs` owns Engine, API,
mode, and capability facts; `src/target.rs` preserves public target paths while
`src/target_modules/intent.rs` owns shared intent and validation,
`src/target_modules/container.rs` owns container types,
`src/target_modules/network.rs` owns typed bridge and attachment intent,
`src/target_modules/graph.rs` owns planning, and
`src/target_modules/render.rs` dispatches inert rendering to separate
container and network modules. The [migration ledger](standalone-migration-ledger.md)
defines subsequent ownership and evidence requirements.

Created network resources emit inert bridge-create requests. External network
resources remain explicit `RequireExisting` graph steps and protected
artifact prerequisites; they emit no create request and do not claim
existence. A container's first attachment is in its create request, while
each later attachment has its own step ID and inert network-connect request.
The two active upstream profiles retain reviewed external-network and internal-bridge
groups and now admit network labels, primary/secondary aliases and ordered
multiple attachments under ADR 0016. Network IPv6, IPAM, options and static
addresses still await separate exact-lane admission. Container labels, shell
health and zero/positive start period are admitted; disabled health, start
interval and other runtime groups stay unadmitted.
`StartInterval` is gated by
an exact capability claim; no generic Engine API introduction version is
assumed from Compose metadata. Port rendering groups host bindings under one
container port/protocol key and preserves an explicitly authored host address
or ephemeral allocation request. Values remain protected in Debug and
diagnostics. The renderer still produces only inert request data.
These modules define independent ownership boundaries for later native work.

The separate [stop-signal-v1 source proof](native-stop-signal-contract.md) adds a
sixteenth canonical ignored test; the proof itself is not capability admission. CLI/rendered symbolic
TERM/INT settings must cause distinct actual PID1 trap exits after positive
readiness, with finite stopping, exact ownership and two cleanup absence rounds.
It borrows the unchanged pinned BusyBox image and verifies that identity without
creating or deleting an image. Existing health proof/context/transport/cleanup
defaults and historical records are preserved. Raw StopSignal emission requires
the complete strict private proof. ADR 0019 separately selects authenticated
four-lane source evidence for candidate rehearsal only, not arbitrary-image
signal effects, fresh final-candidate qualification or application acceptance.

[ADR 0057](decisions/0057-lifecycle-raw-source-projection.md) projects four
complete runtime groups into current raw evidence on every lane and health
start interval on upstream lanes only. The five independent private readers
remain mandatory. The compiled catalogue still uses the frozen ADR 0037
cohort. Debian's accepted unknown member and legacy timing observations
remain negative for health start interval.

External network intent additionally retains an optional authored
`expected_internal` requirement as `None`, explicit false, or explicit true.
It is not an observed flag and creates no request. Both explicit values require
the distinct, exactly admitted `NetworkExternalInternalExpectation`
capability, whose complete evidence group contains false and true external
expectation shapes. Created-network `NetworkInternal` evidence is not reused.
An explicit expectation selects complete-artifact schema 3; otherwise schema 1
and bind-only schema 2 retain their bytes. Combined schema 3 keeps every bind
obligation, protected identity and existing prerequisite order. Vocabulary and
test-local positive cases do not alter sealed catalogue selection, counts
or historical evidence. ADR 0018 selects the complete independently reviewed
false/true source group on four sealed profiles for candidate rehearsal only.
`NetworkPrerequisite::assess`
purely matches supplied inventory/daemon scope, canonical selected network ID,
capture-local root binding and present correctly-originated required fields.
It does not compare target-graph references with capture references. Native IDs
are matched within the network kind; duplicate selected capture references or
cross-kind collisions at that reference fail. Scanned collections retain the
decoder's 4096 limit, with container/volume scans reading references only.
Success validates only those snapshot fields and bindings, not a complete
inventory, authenticated daemon, atomicity or current/future existence. Supplied
snapshots remain caller assertions; no I/O or capability admission occurs. See
[ADR 0017](decisions/0017-external-network-internal-expectation.md).

The separate ignored external-network source producer and strict private reader
are defined in [their contract](native-external-network-contract.md). They check
independently CLI-created false/true bridges, actual explicit acquisition,
empty-request schema-3 obligations and opposite snapshot refusals. The canonical
harness now requires this fifteenth test after configured binds. Raw emission
requires its fixed private proof against independently derived harness context
and daemon UID, preserving the nineteen-argument emitter protocol. Only the
complete false/true group and closed public projection are added; root schema
and historical evidence remain unchanged. ADR 0018 selects authenticated source
run `37788762974` at Debian 29/46 and upstream 30/48 for candidate rehearsal;
ADR 0019 retains those groups and adds only the StopSignal singleton.
Definitions or offline controls grant no native compatibility. On the exact final
commit, all [32 checks](verification.md) must pass in each of the two active profiles
with authenticated evidence. Independent review and the separate ADR
0012/0016/0018/0019 consumer gates remain required before ready/merge. No source
run qualifies a changed candidate.

Created named volumes retain bounded protected authored labels and render a
`Labels` object only when nonempty. The separate `VolumeLabels` capability
gates that request branch; historical unlabelled volume evidence does not
admit it. External-volume prerequisites have no label field and never emit a
volume-create or relabel request. The external-volume prerequisite singleton
is admitted by the #68 cohort. The #70 cohort added complete labelled-create
and #88 added parameterized identity groups; ADR 0016 retains both with the
coherent application source groups.
[ADR 0012](decisions/0012-candidate-volume-label-admission.md)
explicitly supersedes only ADR 0010's admission sequencing: sealed positive
candidate records enable pre-merge consumer rehearsal, not production
admission. Merge/main/release remain blocked until fresh exact-final-candidate
two-profile native proof, independently reviewed six-authored-fixture volume-only
consumer rehearsal, reviewed actual Nextcloud/Supabase schema-2 bind consumers
and complete gates pass. Neither branch applies requests,
moves data, or claims application acceptance.

## Decoder evidence boundary

Bind-relabel intent uses the shared closed observation/target `BindRelabel`
type. `decoder_mount_mode.rs` interprets protected native mount mode evidence
without losing availability or effective origin; unsupported options produce
value-free findings, while malformed, contradictory and overbound modes fail
closed. Syntactically supported mode and independently observed `RW` are not
silently reconciled: contrary explicit access yields a value-free
`NativeConflict` finding, retaining both fields. Missing/null/redacted fields
never invent that conflict. Neither interpretation nor coherence implies
authored configuration. Destination duplicate checks use independent lexical
Linux comparison keys without rewriting authored bytes or checking symlinks.
Only relabelled target binds use legacy `Binds`; ordinary structured mounts
remain unchanged. The graph requires separate shared/private
configured-retention capabilities, admitted only through the exact complete
groups selected by ADR 0016. The renderer adds protected destination-host bind-source
review obligations and explicitly unverified SELinux conditions. Those complete
artifacts use schema 2 unless an explicit external-network internal expectation
requires schema 3; artifacts with neither retain schema 1. No component inspects host
paths or applies requests. See [ADR 0015](decisions/0015-bind-relabel-intent.md).

`decode_capture` accepts only the closed acquisition request set. It checks
HTTP status, retains opaque resource references, and records the request URL
API versions; it does not contact or authenticate a daemon. Discovery lists
may include resources outside a bounded selection. A nonempty list with no
matching inspection of its kind fails as incomplete; when acquisition records
a selected-container count, fewer inspections than selected containers also
fail. Unselected list entries do not force extra inspections. Socket captures
retain the protected selection predicate; replay recomputes every matching
canonical container ID from bounded list metadata and requires that exact set
of root inspections. List IDs must be 64 hexadecimal characters before any
inspect. Inspect bodies must bind to the requested container ID, network ID
or recorded network-name fallback, or volume name. Two network lookups that
resolve to the same native ID fail as conflicting capture evidence. Matching uses
canonical native IDs or volume names from the closed inspect requests.
Discovery-only captures contain bounded, protected list metadata and no
container inspections. Literal name, name-prefix, and label selectors inspect
only matching container IDs from that metadata. Direct container-ID selection
requires a full 64-character hexadecimal ID and does not list ambient
containers. A completed socket capture retains opaque selected-root references
and closed selection reasons. Scoped replay checks the exact roots and the
network and volume inspections required by those roots, using the acquisition
rules for unique identities and network-name fallback. A redacted reference
collection supplies no lookup. Caller-assembled captures without that scope
can still describe partial inventories.
Unmatched peer metadata stays protected. Effective runtime, network IPAM, and
mount observations are not authored target intent. Unmapped native bytes remain
in the protected capture for an explicit downstream loss decision.
Container `Config.*` and `HostConfig.*` values have effective origin, because
image defaults and runtime normalization can contribute to them. Observed
`NetworkSettings.Ports`, network addresses, image IDs, and volume mountpoints
have runtime-assigned origin. Network endpoint aliases are retained as
protected effective values with missing, null, empty, and redacted states.
An inspected container's request-bound native `Id` is separately exposed as a
protected, runtime-assigned typed observation, distinct from its effective
`Name` and any selector used to request the inspect. It adds no acquisition
request. Missing, null, empty, wrong-shape, redacted, or mismatched inspect IDs
fail capture decoding rather than becoming available observations. Socket
selected container IDs are canonical; caller-assembled captures retain the
historical acceptance of matching noncanonical strings. Runtime-assigned origin
classifies the observed native field, not the container's ownership. An inspected
network's validated native `Id` is separately exposed as a protected,
runtime-assigned typed observation. A name-fallback request does not turn its
selector or an empty endpoint `NetworkID` into that identity.
Network inspect `Containers` is decoded as a bounded, protected snapshot of
active endpoint membership. Its canonical container-ID map keys retain
runtime-assigned origin; an entry and its optional effective `Name` preserve
separate availability states. A key for an unselected container remains
evidence in the network observation, not permission to inspect that container
or proof of authored ownership. The snapshot is neither an atomic network
graph nor a complete account of stopped containers or resource sharing.
A single-field redaction envelope
`{"__docker_lens_redacted__":true}` denotes unavailable data and never yields a
value. Native JSON with that exact shape is also conservatively unavailable.
`HostConfig.UsernsMode` retains an independently available effective runtime
value. `HostConfig.NetworkMode` retains the native alias and distinguishes default,
bridge, host, none, container sharing, and named modes. Non-bridge modes receive
a value-free unsupported-setting finding pending target review. Healthcheck
tests distinguish `CMD`, `CMD-SHELL`, `NONE`, and unknown forms; start period
and start interval remain separate nanosecond values when reported.

`/version` supplies Engine release and API range; `/info` can corroborate the
release and explicitly report rootless mode. Each known API bound is enforced
even if the other bound is absent. A missing rootless marker does not
prove rootful mode. Neither endpoint supplies a trustworthy client release or
distribution package revision, so those stay unknown until separate evidence
is available. Decoded version strings do not add positive capability facts.

`DecodedVersion::resource_support` retains independently available effective
`Observed<bool>` reports for `/info` `MemoryLimit` and `SwapLimit`, tied to the
capture's opaque observation ID. Missing, null and explicitly redacted reports
remain unavailable; malformed booleans fail with value-free decoder errors.
The pure assessment requires the same observation ID, even when two captures
report identical Engine versions. Only present effective booleans are reports;
caller-assembled redacted-but-valued or non-effective fields remain unknown.
Reported false is bounded source-environment evidence. Reported true remains
unverified, including when an independent effect probe fails. Neither report
grants a target capability, a destination guarantee, or catalogue admission.
The assessment does not evaluate effect evidence or veto a target. It reads no
endpoint and introduces no acquisition request; fresh native conformance and
downstream application acceptance remain separate release evidence.

DockerLens has no BoxFerry or other Lens product dependency. BoxFerry will
consume a released DockerLens and route all conversions through its neutral
model. Active upstream Engine 29.8.1 coverage in both daemon modes uses
maintained, digest-pinned GHCR images with native entrypoints. The validation
harness mounts an explicit named volume at each image's data root and binds
only a private Unix test socket. Genuine native runs and independent review are required before any
compatibility catalog record is positive; discovering a version number is
not compatibility evidence.
