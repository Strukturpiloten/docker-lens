# Test-only outer runtime

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


`DOCKERLENS_OUTER_ENGINE=podman|docker` selects one backend before native work.
Local execution defaults to rootful Podman. Empty/unknown values, remote selectors,
wrong daemon identity and unavailable selected tools refuse; no probe-based or
failure-driven fallback exists. Hosted native jobs explicitly select Docker.
The coordinator uses two digest-pinned **inner** Engine fixtures and a
digest-pinned BusyBox sidecar. It requires thirty-two exact tests per lane.
Synthetic controls and definitions do not qualify a native lane.

The [maintained GitHub-runner userns prerequisite](#maintained-github-runner-upstream-rootless-userns-prerequisite)
requires exact owned-task label and per-job profile-removal evidence for hosted
outer-Docker upstream-rootless only. Earlier experimental campaign references
below retain their historical non-acceptance status.

## Current hosted runner identity

The protected runner update (#188), hosted-trial alignment (#277) and read-only
Check diagnostic (#278) select Ubuntu 26.04 for current DockerLens callers.
Check/main, reviewed native dispatch and Release dry-run use ubuntu-26.04 and
must present ImageOS ubuntu26 plus the unchanged exact ImageVersion grammar.
The canonical setup, backend policy, read-only topology/kernel diagnostics and
fresh unqualified outer-runtime receipt agree on that identity. No arbitrary
runner range, local Docker backend or metadata substitution is admitted.

The shared helper's separately reviewed BoxFerry consumer remains scoped to its
Ubuntu 24 workflow and ubuntu24 identity. Its pinned source closures and historical
records are not migrated by a DockerLens runner change. Both repository/platform
pairs remain exact; cross-pairs refuse. A helper-closure update needs its own
review and complete hash inventory.

The maintained AppArmor userns prerequisite binds DockerLens Ubuntu 26 to
parser 5.0.2 and the separate BoxFerry Ubuntu 24 consumer to parser 4.0.1.
Runner metadata alone grants no permission to alter host policy. Both paths
still require the exact AppArmor context, supported kernel features, held
parser and ABI, and verified profile lifecycle described below.

The internal runtime-receipt CLI now takes the selected exact runner label as
its sixth argument after storage_root. The canonical preflight derives it from
the reviewed repository/ImageOS pair; the writer accepts only the two explicit
labels and preserves native_qualified=false, original schema and exclusive 0600
publication. This audit data never replaces a live prerequisite or qualifies a
native lane. Historical Ubuntu 24 receipts and guest image identities stay intact.

## Host GNU timeout prerequisite

Host timers use `scripts/native_gnu_timeout.py` and its fixed candidates
`/usr/bin/gnutimeout` and `/usr/bin/timeout`. The first line of the bounded
version probe must identify GNU coreutils. Ubuntu may use uutils for `timeout`
and supply GNU separately as `gnutimeout`. Both modes require a regular,
executable, non-set-ID file and a path with no group- or other-writable
components. Selection checks the executable identity again after the probe.
Isolated Python (`-I`) keeps Python startup and provider selection independent
of ambient configuration, including selection by importing Python callers.

`scripts/check-all.sh` uses `--ordinary --identify` for its unprivileged
prerequisite. This mode also accepts the kernel's display UID for an unmapped
owner when it differs from the effective UID and the process is unprivileged.
Such a result supplies GNU compatibility only. The strict default requires
visible UID 0 on the executable and every directory or symlink used to reach
it. This keeps the selected fixed path protected from unprivileged replacement
through command launch. Each privilege-crossing command factory uses strict
selection. A network proof cleanup pass or target retirement or stop sequence
validates one strict path for its bounded commands and readbacks. Failed
selection prevents the sequence from starting. Target retirement and stop
retain their respective 14- and 10-second reserves through mutation launch.
Retirement needs nine seconds at the first absence read so its second read
can still launch with at least five seconds remaining. The final retirement
read and the stop readback each need five seconds at launch.

The host callers are:

- `native-conformance.sh` and `native-outer-setup.sh` require strict selection
  at native entry. The lane resolves its publication-only timer once before
  the held cutoff. The lane rechecks strictly before untimed host client and
  filesystem commands, including Podman and Docker client arrays, socket mode
  changes, and storage measurements from the watchdog. Timer-wrapped host
  client calls and nested shell client invocations use the strict selector
  before starting their original timer.
- `native-outer-runtime.sh` checks outer commands, helpers (including network
  preflight), the privileged bridge, the Docker service query and presence
  probes. `native-conformance.sh` checks Podman cleanup, Docker cleanup inspect,
  presence and the rootless journal diagnostic at their privilege boundaries.
  `native-cleanup-inspect-diagnostic.py` reselects strictly for the existing
  inspect owner and `native-presence.py` reselects strictly within its original
  child deadline.
- `native-bridge-prerequisite.py`, `native-daemon-uid.py` and
  `native-rootless-kernel-window.py` select strictly before constructing sudo
  vectors. The Rust `native_outer_test_command` bridge supplies strict selection
  for native command factories across bind relabel, external network, health
  metadata, identity, network attachment, network, PIDs, port, target, volume
  label and volume tests. Each network proof cleanup pass, target retirement and
  target stop uses one freshly selected strict path for its bounded commands and
  readbacks. The inert privilege simulation and the read-only default-bridge
  curl command use ordinary selection.
- `run-exact-native-test.sh` holds a strict timer for its native test process.
  The Check workflow's hosted prerequisite probe, its
  `native-outer-runtime-profile.py` commands, and the topology commands in
  `native-net-probe.py` also use the strict selector.

Selection precedes the original timer window. The selector's `exec` preserves
the timer PID, arguments, signal and group ownership, and TERM/KILL deadlines.
The path and GNU version reported by the complete gate, native setup and offline
selector test identify the installed tool. DockerLens #295 covers this host
prerequisite and leaves the qualification gates separate.
The ordinary policy allows 900 seconds for the MSRV task and 1020 seconds for
documentation test discovery and its whitespace check.

## Local socket access and Podman timestamps

The local harness runs rootful Podman through its existing noninteractive
privilege boundary. Host-side curl uses the invoking user's credentials. That
user needs permission to traverse the socket directory and connect to the
inner Engine socket. An OS access refusal stops the local run even when
dockerd is listening and the guest Docker CLI can reach it.

The proof reader requires UTC timestamps ending in `Z`. Before allocating a
local Podman fixture, the launcher exports `TZ=UTC` for its own process and
children so a new Podman inspection supplies `StartedAt` in that format.
The host's sudo policy must preserve this setting when launching Podman.
[Podman inspect state](https://github.com/podman-container-tools/podman/blob/v6.2.0/libpod/define/container_inspect.go) · [Go process timezone](https://pkg.go.dev/time#Local)

The reviewed native workflow runs the complete offline checks and then two
isolated Engine lanes for the admitted PR commit. Qualification requires fresh
results from those lanes, including their prerequisite and cleanup checks.
[Native workflow](../.github/workflows/native-validation.yml) · [Runner tracking](https://github.com/Strukturpiloten/docker-lens/issues/127)

## Maintained fixture allocation and mandatory topology guard

Hosted Docker native-conformance alone reserves `10.253.253.0/24` for its
run-owned outer bridge. This is a maintained orchestration choice, **not** a
globally reserved or inherently conflict-free private range. Local Podman keeps
automatic allocation. No inner daemon pool, native oracle, generated request,
image or assertion is changed. Campaign `39957095090` failed: both rootful lanes
passed nineteen tests, while both rootless lanes stopped at the independent
CLI-positive wget with retained-fixture membership `true`. That establishes an
address conflict, not its routing/NAT/timeout cause or AppArmor admission.

Before network mutation intent, one root helper performs the hosted preflight
inside the existing eight-second TERM/two-second KILL owner. One seven-second
monotonic deadline covers system-tool custody, bounded SHA-256 and version,
fresh service/socket/peer/root/PID/start-time authentication, held pidfd/root and
network-namespace descriptors, observer/daemon netns equality, the fixed system
`ip -j -4 address show` and `ip -j -4 route show table all`, and matching fresh
authentication/tool/namespace checks afterward. No namespace is entered. Tools
must be root-owned, executable and not group/world writable at reviewed system
paths. The preinstalled Ubuntu-24 exception in [dependency policy](dependency-policy.md)
applies; hashes describe installed bytes, not publisher integrity.

The host parser in `scripts/native_network_topology.py` owns closed key, flag,
route-type and nexthop allowlists. JSON must be complete, duplicate-free UTF-8,
at most 64 KiB per stream, depth 20 and 8192 values; the capture source aggregate
is 512 KiB. Assigned IPv4 prefixes count even with `noprefixroute`. For a peer
address, check local `/32` and peer/prefix, never a synthesized local/prefix.
All route tables count, including table 253. Only the default **destination**
is exempt: its gateway, preferred source and every multipath gateway still
count. Unknown keys/semantics, source-routing forms, `nhid`, `via`, `encap`,
malformed/partial metadata or any reservation overlap refuse. Harmless supported
routes need no gateway. Commands inherit the original timeout group; capture
requires complete stdout/stderr EOF and child status. Cancellation or uncertain
child/descendant completion discards private raw staging and retains that same
hard owner through KILL, without a renewed timer, new session or retry.

The known iproute2 `NO-CARRIER` link flag is accepted as metadata, including an
administratively UP but inactive bridge. Its assigned prefixes are still checked
unconditionally, with or without `noprefixroute`; unknown and duplicate flags
still refuse. Versioned formatter/source/license provenance is recorded in
[dependency policy](dependency-policy.md). This fixes a source-established
formatter-coverage gap, not a demonstrated cause of campaign `39974464569`:
all four lanes stopped at host preflight before native tests, and those logs
identify no failed predicate.

The optional IPv4 address `metric` is accepted only as an unsigned 32-bit JSON
integer (not a boolean), matching the reviewed iproute2 v6.1.0 formatter. It is
metadata, not a weight or exemption: local-prefix, peer-prefix, local `/32`,
broadcast and `noprefixroute` checks are unchanged. Unknown address keys,
including `proto` and `protocol`, still refuse. Campaign `39982331551` passed
its exact-candidate offline gate but all four native lanes stopped at
`addresses_parse`, with zero native test invocations. That phase does not
identify the first bad field or predicate; this source-established schema gap
is not a demonstrated cause and does not qualify a lane.

On refusal, `DOCKERLENS_NATIVE_HOST_NETWORK_PREFLIGHT` adds only
`phase=<closed enum> result=refused`. The helper's `PREFLIGHT_PHASES` defines that
fixed operation/predicate vocabulary, including separate capture and parsing
phases. Only an existing interval check that actually intersects the reservation
can select `addresses_overlap` or `routes_overlap`, and only while parsing that
respective capture. These labels do not assert the rest of the document/schema
was validated: interval checks can precede later metadata validation. Generic
schema/parse refusals retain `addresses_parse` or `routes_parse`; command,
cancellation and custody failures retain their original phase. When the first
host peer observation (`peer_before`) raises its typed peer refusal, a second
line, `DOCKERLENS_NATIVE_HOST_NETWORK_PEER_REFUSAL`, names only the observer's
fixed peer group and category (`io` or `refused`). Other exceptions and the second
peer observation receive only their original phase. Success emits no line.
No exception, command output, status, address, ID, path or other native value
is projected. These finite stderr lines are flushed before an
uncertain-child/cancellation hold awaits the original owner's KILL;
unavailable stderr never replaces the original refusal or skips that hold.
This diagnostic adds no probe, retry, timer, session, permission or acceptance,
and a failed phase does not establish a route or timeout cause.

One explicit `bridge`/default-IPAM create then uses Docker's local allocator
conflict refusal. It is not a transaction proving absence across all plugins,
namespaces or side effects. Existing uncertain-create intent/cleanup remains
authoritative; there is no fallback prefix or retry. Reuse one full network
inspection for exact creation-ID/name/run binding and whole actual IPAM. Docker
requires local scope, default IPAM and the reserved IPv4 pool. Podman projects
its native complete `subnets`/host-local IPAM without changing allocation; its
successful-name-create/run-label binding is not a Docker creation-reply-ID claim.
Both endpoints must have the exact inspected network ID, matching prefix length,
distinct creation IDs/IPv4s, and membership in an actual IPv4 pool. Valid complete
mixed-family pools are accepted; partial or IPv6-only evidence refuses.

The root helper emits bounded private JSON only. The ordinary coordinator
exclusively publishes caller-owned 0600 `outer-network-preflight-v1.json` and
`outer-network-topology-v1.json` in its held 0700 run directory: no overwrite,
symlink following, public-readable chmod or unbound-path chown. The exact version-1
topology schema binds kind, candidate SHA, run, backend, network ID/name/driver,
reported scope/IPAM driver, canonical actual IPv4 pools and both endpoint
ID/name/IPv4 triples. The preflight receipt binds the reservation, installed
tool version/hash/identity, exact complete peer observation and namespace identity;
it is audit evidence, never replay authority. Publication rechecks directory and
named-file custody. Rust reads the topology through a held directory with
no-follow, regular-file/single-link/owner/mode/size and before/after identity
checks; both documents retain the same strict JSON limits.

After all four current proof bridges are created/inspected and **before peers**,
one mandatory fixed versioned inner-socket `GET /networks` validates every retained
bridge against every actual outer IPv4 pool. This is private test-only authority,
not a public discovery API or general executor-allowlist expansion. Its six-second
request, one-second KILL grace and 1 MiB cap-plus-one read use an eight-second launch
allowance inside the original 180-second test. With four liabilities, the test
requires 68 seconds before the single strict probe and 63 seconds after the
probe and command setup. The later nine-liability cleanup reserve is 105 seconds.

The exact set is eleven retained bridges: default/source, the retained test-5
target, test-6 backend/edge/external/oracle, and four current proof networks.
Test 6 deliberately removes all three option controls and checks their absence;
created totals cannot substitute for retained membership. Exactly canonical
`host`/host and `none`/null builtins with an explicitly present null or empty-array
IPAM Config are the only exceptions. Missing Config is not an empty pool.
Missing/unknown networks, duplicate IDs/names, wrong drivers, incomplete IPAM,
IPv6-only bridges, overlap or unavailable budget fail before peers. Complete
mixed IPv4/IPv6 passes. Source/current-four IDs are held-bound; earlier target
and test-6 IDs remain only exact-name/snapshot-bound, not invented creation proof.
This snapshot proves neither future allocations nor routes, firewall, NAT,
RootlessKit behavior, cleanup success or compatibility. No bridges are added
later in this proof. All nineteen invocations, original assertions, endpoint
canary and experimental non-acceptance remain mandatory.

Campaign `39988715765`, attempt 1, passed all nineteen tests in each Debian
lane; each upstream lane passed six tests and then failed the mandatory
internal-network topology assertion at original source
`src/native_network_tests.rs:6277`. The closed logs identify that assertion,
not its first rejected predicate. They establish neither an actual pool overlap
nor CLI egress failure, a rendered traffic result, a timing cause or an AppArmor
cause. Both upstream failures precede sidecar health, peers, the independent
CLI-positive control and internal blocking probes. Their panic-time inner
cleanup reported pass; the upstream-rootless experiment remains unadmitted.

The existing inner-topology evaluation now carries a fixed, value-free
`InnerTopologyRefusal` reason from its first rejected predicate. The diagnostic
alone preserves the original predicate order, acceptance, assertion and cleanup;
the separate builtin schema correction below is explicit. Categories
distinguish snapshot/set bounds, held roles/IDs, native identity/uniqueness,
scope and IPAM driver, builtin empty pools, retained bridge membership/driver,
held identity binding, complete bridge IPAM, actual IPv4 intersection and final
retained coverage. Only the existing computed interval intersection can select
`ipv4_overlap`; a generic structural refusal cannot. An earlier refusal says
nothing about unevaluated predicates. No native names, IDs, addresses, counts,
payloads, exception text or Debug output enter the diagnostic.

One best-effort write of static bytes occurs only on refusal inside the original
assertion evaluation; ordinary stderr I/O failure cannot replace the assertion
or bypass its unwind cleanup. The exact-test wrapper projects at most one exact
closed line only for that test's failed invocation at `network_internal_topology`;
duplicate/conflicting, malformed and unrelated lines are suppressed. Success
remains silent. The native process's original status and the wrapper's failure
status are unchanged. There is no additional query, probe, native invocation,
resource, retry, timer, session, allocation fallback or policy/pin change.

Campaign `40037061335`, attempt 1, subsequently passed nineteen tests in each
Debian lane. Both upstream lanes passed six tests and then reported the first
closed refusal `builtin_pools` at the mandatory topology assertion. This selects
the builtin-config predicate, not which builtin, Config shape or value failed.
It proves neither overlap nor a connectivity, timing or AppArmor cause. These
failed source-21 observations remain historical after the following edit.

The versioned Moby serialization review establishes a separate schema fact:
an IPAM configuration with no pool entries may serialize its Config as explicit
JSON null. The [dependency policy](dependency-policy.md) records the exact
reference bytes, version/tag/commit, acquisition command, license and no-copy
boundary. The test-only guard therefore accepts present null as well as an
empty array only after validating the exact host/host or none/null pair and
the existing ID/name uniqueness, local scope and default IPAM driver. Missing
Config, every nonempty array, scalar or object still refuses. All eleven bridges
still require complete nonempty IPAM with IPv4 and retain whole-pool validation
and every actual outer-pool intersection check. No other predicate, ordering,
owner, query, deadline, native invocation or product capability changes. This
source-supported correction does not attribute the failed campaign to null;
fresh complete and exact-candidate native gates plus independent review remain
required, and the upstream-rootless experiment remains unadmitted.

Activation is DockerLens-native-conformance-specific. Shared observation/runtime
imports and `id|name|run` wire behavior stay unchanged for existing BoxFerry
consumers. The three canonical native workflow consumers inherit the same script;
BoxFerry's reviewed source closure must be re-reviewed at the new exact SHA before
its consumer qualification. This does not claim a cross-repository rollout.

## Maintained GitHub-runner upstream-rootless userns prerequisite

The maintained source selector `github_runner_userns_v1` applies only to the
owned `upstream-rootless` fixture with explicitly selected outer Docker in
DockerLens's exact GitHub-hosted Ubuntu 26/Linux native job. The closed contexts
are `check.yml` main `push`, `native-validation.yml` trusted-main
`workflow_dispatch`, the standalone `release-validation.yml` exact-main dispatch,
and `release.yml` exact-main dispatch through its same-commit call to
`release-validation.yml`. All use job ID `native-conformance`. The reusable
validation job inherits the `release.yml` workflow ref and `workflow_dispatch`
event. A clean checkout must match the supplied exact candidate SHA. The original
caller checks clean HEAD before privilege escalation. The root helper never
invokes caller-configured Git. Existing workflow actor/ref/exact-head admission remains authoritative:
the environment guard prevents accidents and does not authenticate a caller.

Every privileged helper phase requires the literal upstream-rootless lane and
matches its root-owned state. The trusted exact source selector owns the
canonical image choice; the helper binds that held pin and actual guest.
No environment-provided profile or path is accepted. Local Podman, local Docker,
self-hosted runners and other lanes cannot activate it. BoxFerry can use only
the separately enumerated reviewed-consumer mode below, never this native identity;
selected but invalid contexts refuse without fallback. This maintained
prerequisite does not explain earlier EACCES observations or itself qualify
native compatibility, cgroup/PIDs authority or product capability admission.

The helper reads AppArmor enablement, restricted unprivileged user namespaces,
the kernel's `namespaces/mask` `userns_create` feature and policy v9 support. It
requires the safely owned preinstalled parser's exact **5.0.2 compatibility
bound** for DockerLens Ubuntu 26, and retains **4.0.1** for the separate BoxFerry
Ubuntu 24 consumer. Both use ABI 4.0, recording actual executable/ABI/profile hashes. These are
installed-byte observations, not publisher checksums or new installation pins.
Missing, changed or unsupported prerequisites refuse; there is no package
installation, sysctl write, service change, host-wide policy relaxation, canary,
baseline retry or attribution milestone.

Protected main run `45846494352` on image `20261122.9.1` observed all four
feature prerequisites, the held parser reporting 5.0.2, and ABI 4.0. The installed
parser's local package ownership/checksum records agree, but its SHA256
`955e4cd5…` differs from the authenticated Ubuntu package parser `11e95955…`.
That provenance difference remains explicit. Standalone compile-only controls
on the latter packaged 5.0.2 build accepted this exact policy and unchanged
frontend options with modeled features. Independent benign controls produced
matching fatal ABI, unenforced-rule and downgrade warnings; these are frontend
observations for that build, not a live-kernel or hosted-build proof. The 4.0.1
test oracle remains confined to the legacy BoxFerry cases; no 5.0.2 default
warning mask is inferred from it.

This source compatibility selection adds no host-policy operation or permission.
Integration, independent review and complete final-source checks precede any
authorized ordinary native run. The existing prepare stage must still compile
the exact held policy on the actual runner, and its owned add, effective-label,
absence and removal checks remain mandatory. No new inventory or release gate
is introduced. Historical native schema-1 parser-4.0.1 receipts remain unchanged
and can be interpreted through explicit pure `validate_receipt(...,
historical=True)`; current native cleanup acceptance requires 5.0.2. BoxFerry's
schema, current-attempt validation and parser-4.0.1 acceptance remain intact.

One exclusive root-owned 0700 `/run` directory, root-owned 0600 finite files and
a nonblocking lock hold the original private run directory's device/inode/owner,
candidate, run/attempt, random nonce, exact daemon identity and lifecycle intent.
Each operation rechecks original-directory custody. The fixed named policy uses
ABI 4.0, `flags=(unconfined)` and only `userns,`; it has no executable attachment,
wildcards or global/local includes. Compile-only runs precede one exclusive add;
an existing name is never replaced. Every parser invocation, including version,
uses `/dev/null` configuration, no cache reads/writes, compile-in-main jobs and
fatal ABI/rule-downgrade/rule-not-enforced warnings. Remove receives the same
complete held policy bytes. Nothing is written to `/etc/apparmor.d` or a cache.
Custody also requires duplicate-free exact state schemas and types, closed
load/create/label combinations, the derived run/attempt/nonce profile name and
recomputed policy digest, exact candidate/lane/run identity, and bounded parser
and ABI records. Malformed or unknown state cannot authorize a mutation or
cleanup. Receipt keys, types, digest fields and outcome enums are validated
before deleting custody leaves; root-owned file shape alone is insufficient.
Standalone helper phases have a root-owned 30-second TERM/two-second KILL owner
and a once-created 24-second soft capture deadline. Queries introduce no nested
timer, session or process group. On cancellation or unknown descendant lifetime,
the helper and profile bridge keep the original hard owner alive through
its KILL fallback, rather than treating a reaped immediate child as child-death
proof. Standalone phases exec the helper; creation's begin substitution likewise
execs it, and the profile creation bridge cannot resume after cancellation.
The read-only profile presence projection shares the ordinary exact Docker
listing argv but not its separate supervisor; normal cleanup behavior is unchanged.
Creation intent and actual daemon binding remain inside the original
120-second create bridge; they do not renew it. The original 30-minute lane
watchdog and existing native resource budgets remain authoritative.

Only this guest gets the explicit named security option. Its existing privileged
launch, image, launcher, resource limits, native assertions and nineteen exact
tests are unchanged. After readiness, normalized exact CID/name/run/image
snapshots bracket a held `/proc` process directory, start ticks and the exact
effective kernel label/mode. Missing, stale, reused, stacked or different labels
refuse. Docker inspect's profile field and Moby's option handling alone are not
effective-label proof.

Task binding additionally requires the stable exact host cgroup-v2 line
`0::/system.slice/docker-<full-held-CID>.scope`. This deliberately narrow
Ubuntu/systemd-cgroup layout is a maintained prerequisite, not an already
verified runner fact or generic Docker support. Another driver/layout refuses
without fallback; inner Engine cgroup metadata is not outer evidence. This
establishes only an actual owned task's label, not RootlessKit-specific or
all-descendant causality.

Load/create/unload intent is durable before mutation. Actual CID/name/run/image
binding is saved before the later effective-label/cgroup guard; a guard refusal
does not erase that known ownership. Unknown completion or
creation identity is sticky: cleanup retains the owned policy and private
custody evidence. A known completed load may be removed only if creation was
never attempted or both exact recorded CID and name are proven absent. This is
independent of later network/volume failures; those existing failures and their
retention remain intact. Removal must read back exact policy absence. Only fixed
owned leaves are deleted, never a recursive root-state sweep. Cancellation keeps
the original failing status. SIGKILL/VM loss cannot guarantee cleanup; disposable
runner destruction is the ultimate boundary, not a reported cleanup success.

The helper emits bounded `DOCKERLENS_NATIVE_APPARMOR_PROFILE` records and the
coordinator emits `DOCKERLENS_NATIVE_APPARMOR_RESULT`. No raw profile names,
paths, labels or parser output are printed. Refusal logs identify only a fixed
operation/stage: admission, custody, kernel enablement, userns restriction,
kernel features, parser version, compile, load, daemon binding, effective label,
absence or unload. The closed cleanup record distinguishes a verified label
with proven removal from incomplete prerequisites; its exact schema, candidate,
digests and outcome must validate before ordinary acceptance.

Ordinary native receipt publication is deferred until the complete mandatory
native sequence, all owned resource cleanup and the verified-label/removed-profile
record succeed. Only then may the normal receipt, success summary and workflow
aggregate succeed. A missing label/load/custody/removal proof, malformed record,
native failure, cancellation, retained evidence or receipt-publication failure
still fails the lane and aggregate. Successful profile setup is not native
success. No capability catalogue or release is admitted by this policy change.

Cleanup stops the storage watchdog before deleting its sampled volume. Receipt
validation, Git identity/status checks and the Python emitter still share the
original absolute 1800-second lane cutoff: each phase recomputes the remaining
allowance and reserves the existing two-second KILL fallback plus one clock
quantization second. Expired starts, command failure, cancellation and late zero
status refuse acceptance; finalization checks the cutoff again before success.
There is no fresh or renewable post-cleanup publication budget.

The earlier `issue127_userns_v1` experiment deliberately exited nonzero even
after nineteen passing tests and proven profile removal. Its
`DOCKERLENS_NATIVE_APPARMOR_EXPERIMENT` records and all earlier failed campaigns
remain immutable historical evidence under that former policy. Campaign
`40083118218` passed all four historical nineteen-test sequences but deliberately
left upstream-rootless unadmitted; it is not fresh ordinary acceptance of this
maintained successor. Earlier references to experimental non-acceptance in this
document describe those checkpoints, not the current maintained policy.

The original 4.0.1 command contract was inspected, not executed or copied, in official
[AppArmor v4.0.1 parser documentation](https://gitlab.com/apparmor/apparmor/-/raw/v4.0.1/parser/apparmor_parser.pod)
and `parser_main.c` (GPL-2.0), the version's ABI 4.0 file, and the official
[restricted-userns documentation](https://gitlab.com/apparmor/apparmor/-/wikis/unprivileged_userns_restriction).
Moby v28.0.4's `daemon/oci_linux.go`, commit
`6430e49a55babd9b8f4d08e70ecb2b68900770fe` (Apache-2.0), establishes that an
explicit AppArmor option precedes the privileged default, not that a live task
received it. This is the observed outer Engine version, not the pinned guest's
29.8.1. Inspection used versioned raw-source/document reads only; no upstream
source, binary or policy is vendored or redistributed.

The 5.0.2 frontend controls also follow the vendor's versioned
[5.0 parser manual](https://apparmor.net/man/5.0/apparmor_parser/) and
[policy grammar](https://apparmor.net/man/5.0/apparmor.d/). No upstream binary,
package or compiled profile is added to the repository.

### Separate fixed BoxFerry reviewed-consumer mode

[ADR 0038](decisions/0038-maintained-profile-for-box-consumer.md) supersedes only
the former native-only consumer restriction. The native coordinator and its
state and cleanup receipt retain their existing semantics.
The test helper also admits exactly the actual `Strukturpiloten/boxferry`
`reviewed-docker-consumer-validation.yml@refs/heads/main` workflow, `lanes` job,
`workflow_dispatch` at `refs/heads/main`, GitHub-hosted Ubuntu 24/Linux and
`upstream-rootless` with explicitly selected outer Docker. No local/self-hosted
context or other Box workflow is added. Real `GITHUB_RUN_ID` and
`GITHUB_RUN_ATTEMPT` are positive decimal strings of at most 20 digits; the
existing `DOCKERLENS_NATIVE_CANDIDATE_SHA` is the actual admitted Lens source,
not Box source, trusted workflow revision or a forged native identity.
These environment checks are not actor/PR/source authentication. Trusted exact
pair admission and the complete held execution/import closure are still required.

The two closed mappings cannot be mixed. Box uses exactly
`/tmp/boxferry-docker-core.<alphanumeric8>`, suffix-bound run label,
`bf-docker-core-<suffix>`, `io.boxferry.docker-core-run`, and the held directory's
`socket` child mounted at `/boxferry-core`. Its derived profile uses
`boxferry-343-upstream-rootless-<workflow-run>-<attempt>-<nonce>` and separate
`/run/boxferry-apparmor.<nonce>` custody. A fixed Box consumer discriminator is
required in every Box held state; native state has no new field. All existing
finite profile/parser/ABI checks, intent, creation-bound effective kernel label
and cgroup, uncertain-completion retention, exact absence and unload rules apply.
Inspect's profile string alone remains insufficient.

The same fixed `apparmor prepare/load/verify/cleanup` bridge and optional final
create nonce are reused. Only the exact owner/socket mapping transports the
extra real job/run/attempt/Lens context during nonce creation. No arbitrary
profile or path is accepted, and the original creation owner is not extended.
`native-runner-apparmor.py` and its unchanged
`native_outer_diagnostic_capture.py` import must be held alongside the ordinary
runtime closure before execution. Adding source hashes does not grant authority
to invoke an unreviewed helper or substitute a mutable import path.

Box cleanup emits the same bounded canonical stdout prefix and base schema-1
fields, adding only `consumer="boxferry-reviewed-docker-consumer"`,
`workflow_run` and `attempt` strings. Pure read-only
`validate-box-consumer-receipt <LensSHA> <run> <attempt>` requires those exact
current values plus verified label and removed profile; it rejects native or
cross-attempt records. Native `validate-receipt` rejects the Box variant.
Neither validator contacts policy, a daemon or the runner, or authenticates the
receipt's source custody. Box must separately hold/capture its exact helper
result and bind it to the current trusted execution and aggregate.

Box owns activation, cleanup and receipt transport inside its existing work,
cleanup and watchdog deadlines. The native 30-minute watchdog is not imported.
No resource/time expansion, installation, global/local policy/sysctl/service
change, canary, fallback, native sequence, image, pin or product API changes.
Other lanes require explicit non-required treatment rather than fabricated
profile success. Hermetic controls prove no runner prerequisite or application
acceptance; fresh integrated final-source native and consumer gates remain due.
The existing Check/native-validation/release-validation consumers and their pins
remain unchanged; other Box workflows and other Lens/website products gain no
profile activation, dependency or completed rollout claim. Existing Renovate
extraction paths/ownership/grouping/approvals are unchanged; no software or
operational pin is added, moved or changed.

## Isolation and rootful identity

Failure-only rootless diagnostics do not constitute a repair or a compatibility
claim. The existing attachment inspect retains its 4096-character total bound
and exact single-network/private-IPv4 predicates; selected daemon State fields
are projected as closed running/status/exit-class/OOM/Error-presence values.
The same Docker daemon attachment inspect additionally projects
`inspect_reported_apparmor=unconfined|docker_default|other|empty|unknown`.
Only a string exactly equal to `unconfined`, `docker-default`, or the empty
string selects the corresponding token; other strings select `other`, and
missing/non-string metadata selects `unknown`. No raw profile name leaves the
template. The fixed header and original IPv4/State response share the original
4096-character total bound and ten-second owner. Only startup failure prints the
token; malformed/missing headers and callers without held metadata use `unknown`.
This is inspect-reported metadata, not a live kernel-label observation or proof
of a denied operation. Privileged configuration and a missing explicit security
option do not establish the effective AppArmor label or the failure cause.
That same attachment query uses the canonical ten-second command owner, keeping
`sudo -n` outside GNU timeout without changing its query, client vector or budget.
On daemon attachment refusal the held sanitized State is reused for startup
diagnosis, without a second State query. Only the existing bounded log query is
added: at most 10 seconds plus the 2-second kill fallback, within the lane's
original 30-minute watchdog. The same logs query uses the canonical command
owner, keeping `sudo -n` outside the timer so it can terminate the root client.
Later startup-diagnosis callers without held State retain their two existing
queries, now both under that canonical ten-second owner: at most 24 seconds
including both kill fallbacks, not the early path's 12 seconds. No query or
retry is added. Logs are not persisted or printed.

The baked rootless systemd fixture keeps the user `docker.service` journal
separate from the outer container log stream. Journal messages that never
reach outer stdout or stderr are unavailable to the bounded startup log
classifier.

The active systemd rootless fixture is
`ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless`. The DockerLens
launcher checks its guest system manager and UID 1000 Docker service. The
following Debian fixture and launcher details are historical. For Debian 11,
the prior checks required
`docker.io=20.10.5+dfsg1-1+deb11u2`, API 1.41, VFS readback and effective
`suid,dev` on the task-owned data mount. Its outer OOM score adjustment stays
zero. Podman mounts the prepared Debian volume with `nocopy,suid,dev`.
The Debian rootless successor includes a guest user-manager
`DefaultTasksMax=infinity` drop-in and an architecture-specific producer PIDs
probe. Both architectures retain the installed package set, original runtime
executables, daemon configuration, launch settings and explicit service and
slice policies. The rebuild also changed eight generated files and timestamps,
so this is a maintained-fixture comparison with no attribution of the earlier
leaf observation. The producer's isolated tests reported Docker service
`pids.max=168` and outer `pids.max=512`. The DockerLens harness keeps its 512-task
ceiling and still requires the original finite 16 and 64 controls and literal
`max` leaves for both unlimited CREATE requests, with full ownership and
cleanup checks. The historical selector-24 SHM diagnostics retain their
original Debian digest. The successor uses the ordinary START and cleanup checks.
## Active upstream rootless fixture

For upstream, exact image and owner readback also binds the held AppArmor task.
The future refreshed BoxFerry launcher and independent evidence reader must
derive exact image tuples from the authorized DockerLens source. The earlier
fixture pair remains historical. The SDK can boot each fixture with
the existing Box owner label, storage volume and socket bind in
`/tmp/boxferry-docker-core.<run>`.
The eight-character directory suffix binds the container and volume names.
The five-argument `prepare-data` operation independently binds the labelled
volume and its store path before preparing the empty directory for UID/GID 1000.

The Box launcher authenticates the exact image and uses a fixed PID 1 bootstrap
inside the guest. The bootstrap checks the packaged mode 0644 and file bytes,
then atomically changes the exported endpoint to
`unix:///boxferry-core/docker.sock` in upstream's `docker.service` unit. The upstream bootstrap patches its packaged `docker.service`, then runs the
baked systemd launcher and leaves the separate user-runtime socket in place.
The retired Debian bootstrap patched daemon JSON and required the guest mount's
effective `suid,dev` flags. The existing Box mount check still applies.

For the active upstream fixture, the Box caller runs `box-systemd-ready` after
its host-side readiness poll and within the original deadline. The check binds
the recorded CID, exact image, owner, private cgroup namespace and both mounts.
It verifies the system and user managers, memory and PIDs controllers, one
dockerd at effective UID 1000, two distinct UID 1000 sockets and a guest CLI
connection to the exported endpoint as UID 1000. For the retired Debian fixture, this guest CLI call also required the actual
Engine storage driver from `docker info` to be `vfs`. Protected `volume-fixtures` uses host-side metadata and bounded Unix
HTTP, guest proc and package reads, and this UID-1000 guest CLI check for the
systemd families. Core journey and replay exercise the workload CLI as guest
root. The Engine/API, data-root and teardown checks remain required.
The protected Box evidence reader independently verifies identities and helper
hashes. The reviewed launcher enforces guest UID and systemd assertions within
its active upstream readiness check. Debian storage-driver evidence is historical.

The same log query merges Docker CLI stdout and stderr into the existing 64 KiB
tail before classification. Only anchored default shell xtrace (`+ `, `++ `,
and deeper repeated-plus prefixes) is removed. Ordinary tool/driver mentions do
not identify an error family. Explicit error observations retain closed families
in this fixed order: `rootless_launcher_unavailable`, `rootless_uidmap`,
`rootless_network`, `daemon_storage`, `daemon_permission`, `daemon_network`,
`daemon_startup`. `families` is an ordered comma-separated subset, `none`, or
`unavailable`; `category` is the sole family, `ambiguous`, `unclassified`, or
`unavailable`. These are observations, not proven causes. Generic permission or
startup wrappers do not add a second family to the same specific error line.
`preflight` separately retains an ordered subset of `xdg`, `home`, `rootlesskit`,
`state`, `uid`, `detach`, or `none`/`unavailable`, using only six verified fatal
preflight messages. Exact fixed prefixes/suffixes surround dynamic state paths
and detach values; those values neither leave the collector nor add families.
The six messages indicate startup prerequisites, not proof of the current
failure cause. Ordinary echo and filtered xtrace are not those observations.

The message contract was read only from the official Docker rootless extras
29.8.1 amd64 archive, SHA-256
`8f1ed16fc6913241e599af6234a7f30502bde6e73bebbbc7176b17802d967d49`;
the single `dockerd-rootless.sh` member hashes to
`200203633806081a401e60aefdf68a8fa73fc7dc80aa854c52a69d47710a3488`.
Inspection used `tar -xOf` stdout only, without execution or broad extraction.
The historical payload manifest declares Apache-2.0; a versioned license was
not independently verified. Neither archive nor script is redistributed here,
and this historical source reference adds no operational dependency or pin.

`rootlesskit_self_reexec=permission_denied|operation_not_permitted|ambiguous|unobserved|unavailable`
is a separate passive observation from the same bounded logs. It matches only
the complete, case-sensitive raw line
`[rootlesskit:parent] error: failed to start the child: fork/exec /proc/self/exe: permission denied`
or the same fixed line ending in `operation not permitted`. LF separates lines;
CR, spaces, controls, prefixes/suffixes, different paths/errno and default xtrace
do not match. Both exact errno observations yield `ambiguous`; no matching line
yields `unobserved`, while a failed log collector yields `unavailable`.
At each byte-cap trim the collector retains whether the preceding discarded
byte was LF. An uncertain leading fragment cannot supply this exact-line
observation, even if truncation removed its nonmatching prefix. A known LF cut
and later complete LF-delimited lines remain eligible. Only this new observation
uses the boundary fact; legacy family/preflight matching and tail bytes remain
unchanged.
Family/category/preflight matching remains independent and unchanged.
The observation identifies a reported child-launch refusal, not the particular
clone/userns/mountns/exec substep, effective label, kernel policy or cause. The
earlier generic permission projection does not establish this observation.

The same official 29.8.1 archive's `docker-rootless-extras/rootlesskit` member
has SHA-256 `9a70304fdedb9f526f24d4f82029310506c9e6fde7551ec28a069378ee22d5d6`.
Read-only `tar -xOf` stdout piped to `strings` identifies RootlessKit v3.1.0,
revision `62d2101fbbe4f79bc845a337c4e868d27ff602c9`, `vcs.modified=false`, and
Go 1.26.8; piping the same member to `sha256sum` verifies its hash. No binary
was executed. The fixed message was independently checked against that revision's
[parent.go](https://github.com/rootless-containers/rootlesskit/blob/62d2101fbbe4f79bc845a337c4e868d27ff602c9/pkg/parent/parent.go#L176)
and [main.go](https://github.com/rootless-containers/rootlesskit/blob/62d2101fbbe4f79bc845a337c4e868d27ff602c9/cmd/rootlesskit/main.go#L331),
and the compiler-matching
[Go exec wrapper](https://github.com/golang/go/blob/go1.26.8/src/os/exec_posix.go#L55).
Pinned raw HTTPS source/license reads used bounded `curl` downloads (30 seconds,
1 MiB source/128 KiB license caps), not execution. The same-revision RootlessKit
license was independently verified as Apache-2.0 and Go's as BSD-3-Clause.
Only diagnostic grammar/provenance was inspected: no upstream implementation
was copied, translated, vendored or redistributed. Archive provenance is not
fresh attestation of the failing image's bytes, or a compatibility claim.

The internal-network test on both active lanes requires a strict independent
CLI-positive precontrol before its original rendered ordinary-bridge external
probe. One fixed run-named client is registered in the existing cleanup ledger
before CLI create, uses the same pinned fixture image/run label, and joins only
the already CLI-created and inspected ordinary bridge. The existing create/start
`sleep 180` pattern and single-homed/running/owner/canonical-ID inspect apply.
Under the original six-second CLI owner, proxy-disabled direct sidecar IPv4 wget
has the same two-second transfer limit and must return exact `proof-egress`.
`network_internal_cli_control` identifies this distinct strict stage; failure
stops before the rendered-control external probe and leaves its liability to the
ordinary verified cleanup owner, never an optional collector or fail-soft path.
Only that exact run-bound container's body-free GET inspect/404 path is added to
the executor allowlist; no creation endpoint, listing, wildcard or other method
is admitted. A CLI-pass/rendered-fail result is comparative evidence, not a
renderer cause: the two networks receive independent daemon-selected IPAM.
All nineteen native invocations and prior assertions remain mandatory, and no
new passing native evidence exists for these changed bytes.

Failed ordinary internal-proof wget commands classify their already-held bounded
stderr as connection refusal, no route, timeout, HTTP error, or unknown. The
probe, its oracle, endpoint, and six-second budget are unchanged. These
observations do not establish that the independent rootless failures share a
cause, nor settle address-pool overlap. On failed ordinary control-bridge wget,
`DOCKERLENS_NATIVE_INTERNAL_SUBNET_DIAG` and
`DOCKERLENS_NATIVE_CONTROL_SUBNET_DIAG` add only the independent
`sidecar_on_internal_subnet=true|false|unknown` and
`sidecar_on_control_subnet=true|false|unknown` observations. Each compares the
already-held sidecar IPv4 against `IPAM.Config[].Subnet` from its own
already-inspected rendered network, retaining only that closed result at the
original read. Neither adds an inspect or reuses the other network snapshot.
Both are printed only on that same external ordinary-control wget failure,
not on successful wget or the expected internal-network rejection. Missing,
malformed, noncanonical-network CIDRs or IPv6-only metadata yield `unknown`;
IPv4 `/0`, `/32`, and subnet boundaries are handled explicitly. `false` does
not rule out other held networks, the default bridge, routes or firewall issues,
and never asserts whole outer/inner CIDR disjointness or a timeout cause.
The exact rendered requests, CLI oracles and default IPAM remain unchanged;
these observations do not authorize a network-pool or fixture-routing repair.
At the earlier failed **CLI-positive** external wget only,
`DOCKERLENS_NATIVE_FIXTURE_SUBNET_DIAG` separately reports
`sidecar_on_fixture_subnet=true|false`, or `unknown reason=unavailable`, for the
retained early `dl-<run>-net` fixture bridge. This is not the CLI-control,
rendered-control or default bridge. It reuses only the already-completed bounded
source-container acquisition: no read, process, timer, privilege, resource,
retry or cleanup liability is added. Its exact selected container/root and
attachment must bind the held canonical fixture ID, exact name and bridge
driver. Both strict duplicate-rejecting JSON documents must have successful
responses and the same actual captured request API, not the daemon's advertised
or rendering API. A stopped endpoint's missing/empty `NetworkID` admits the
exact fixture-name request only with the acquisition's matching network-name
fallback metadata; null, wrong-type or foreign nonempty IDs are unavailable.
Missing, oversized, partial, duplicate, trailing, malformed or IPv6-only
evidence is unavailable; the same whole-IPAM membership rules apply. No raw
address, ID, CIDR, response, error or path is exported. `true` is only address
membership, not a routing, NAT or failure cause; `false` excludes only this
fixture network, not other networks or routes. The context is held only around
the exact CLI-control client/sidecar URL wget; successful wget, other commands,
same-bridge traffic and the later rendered-control failure emit no fixture
observation. Unavailable diagnostics never replace the original strict failure.
The existing closed subnet sanitizer pipeline accepts this exact alternative
without adding a presentation process; fixture and rendered-internal failure
observations are mutually exclusive. Default IPAM and all original budgets,
assertions, nineteen invocations and experimental non-acceptance remain intact.
Only at that failed ordinary-control wget boundary, with its explicit held
sidecar/API/socket/client context, one optional read may additionally inspect
the owned inner Engine's exact `/v<held-api>/networks/bridge`. It additionally
requires the held observed daemon mode to be rootless and the canonical explicit
`NATIVE_OUTER_ENGINE` selector to be exactly `docker`. Rootful Docker, local
Podman, missing selectors and unrelated failures add no read; neither an image
label nor an Engine version substitutes for either fact. The optional
default-bridge subcontext is absent when the observed API is missing; no API
default or new assertion is introduced, and existing internal/control subnet
observations are retained independently. The general
executor allowlist remains unchanged; no other name, method, path, endpoint,
listing, retry or resource is introduced. A response must identify `Name=bridge`,
`Driver=bridge` and a canonical native ID. Its complete IPAM subnet list uses the
same strict membership helper: malformed, missing, partial or IPv6-only evidence
is unknown, not a salvaged positive match. The complete JSON document rejects
duplicate decoded keys at every depth, including ignored objects and escaped-key
collisions, before membership can be reported. Serde supplies JSON parsing;
its normal recursion and end-of-input checks remain enabled. The closed failure-only
`DOCKERLENS_NATIVE_DEFAULT_BRIDGE_SUBNET_DIAG` reports
`sidecar_on_default_bridge_subnet=true|false`, or `unknown` with
`reason=unavailable|budget_exhausted`. No address, ID, reply, error text or socket
path is printed or persisted. The failure sanitizer accepts only those complete
fixed lines; the original wget failure, assertions and exact native summary
checks remain authoritative even when this optional collector fails.

The optional read rechecks the original 180-second proof deadline after wget.
Nine owned liabilities (four networks and five containers) reserve 105 seconds
for cleanup. With those liabilities, the read requires at least 113 seconds
remaining before ordinary GNU timeout selection and again after selection and
full command setup, immediately before spawn. Missing, expired or malformed
deadline evidence also skips it. There is no deadline renewal or cleanup-reserve
reduction. The request has a six-second curl/TERM deadline, one-second kill
allowance inside the eight-second operation reservation, and a 64 KiB total
response cap. Its foreground timeout remains in the original
cancellation group; no new cancellation handler is installed. Stderr is
discarded, and spawn/read/wait/join/status/framing errors return unavailable
rather than replacing the original proof failure. This is a limited snapshot
of declared default-bridge subnet membership, not a kernel-route observation,
application compatibility proof, or established timeout cause. Neither true
nor false authorizes changing IPAM, routes, firewall policy or the fixture.

After that exact internal-network test returns nonzero, the shell coordinator
may make one status-only guest-to-sidecar GET, only for selected outer Docker
and the already-verified rootless lane. Original cancellation statuses 130/143
bypass this observation. It uses the existing selected `native_outer_command`
directly, the held creation-bound daemon ID and held sidecar IPv4/port 18084/root
path. There is no attach helper, new inspection, endpoint, resource, retry,
namespace entry, installation or fallback. One fixed guest shell checks curl's
existence and executable bit before the same GET. Guest `/usr/bin/curl` disables
configuration/proxy/retry/redirect behavior, has a two-second transfer limit,
discards the response body and emits a bounded versioned status frame. Missing
or non-executable curl, loader errors and transfer failures get separate closed
categories, never a positive HTTP status. Tool checks do not authenticate its
version or origin. Malformed, partial, extra or over-cap frames are unavailable.

The direct client's existing privilege-aware timer has a three-second TERM plus
two-second kill envelope. A separate six-second TERM plus one-second kill owner
bounds the no-child host reader, which reads at most 65 bytes and requires a
complete frame and EOF. These are timer envelopes, not a universal seven-second wall
or process-death guarantee: pre-timer sudo/PAM startup remains the existing
admitted direct-client privilege boundary. No new privilege supervisor is added.
Collection requires an alive original watchdog and at least nine seconds of the
original 1800-second lane budget. A positive observation requires the whole
pipeline to complete within the conservative BOOTTIME interval of less than 799
centiseconds, with the watchdog and lane budget still valid. Late or uncertain
completion is unavailable; existing lane/job disposal obligations remain.
The two seconds of lane margin are not a protected cleanup reserve. Rust's
180-second invocation and dynamic per-resource cleanup reservation are not
borrowed or renewed here. With nine liabilities, Rust reserves 105 seconds for
cleanup. The optional default-bridge read requires 113 seconds before ordinary
timer selection and again after full command setup.

`DOCKERLENS_NATIVE_OUTER_GUEST_HTTP: status=http_200|http_other|unavailable`
is retained. A separate `DOCKERLENS_NATIVE_OUTER_GUEST_CURL` record contains
only closed tool, callable and exit categories. An unavailable observation
does not establish a network failure. HTTP 200 is a later status snapshot, not an exact-body proof,
route/RootlessKit correctness, established timeout cause, lifecycle/cleanup proof
or native acceptance. The original nonzero test status is retained, unless
explicit child cancellation exits through the coordinator's existing EXIT
cleanup owner. It does not depend on self-signalling SIGINT, which may be
inherited as ignored from an asynchronous gate, and cannot resume via `|| true`.

The same six-second reader also reads the existing pre-test inner Engine `/info`
snapshot, without another Engine request, exec or namespace entry. Its separate
`DOCKERLENS_NATIVE_PRE_TEST_NETWORK_REPORT` line fixes
`source=captured_inner_engine_info` and projects only `IPv4Forwarding`,
`BridgeNfIptables` and `BridgeNfIp6tables` as
`reported_true|reported_false|unavailable`. These are old Engine reports, not
current sysctl observations, route/effect evidence, an established failure cause
or native acceptance. Missing and null fields stay unavailable; non-booleans
never become false. A malformed snapshot makes all three reports unavailable
without losing otherwise valid HTTP/curl observations.

The reader opens only fixed `info.json` through a held, no-follow, caller-owned
0700 directory. The nonblocking/no-follow file must be caller-owned, regular,
single-link, non-group/other-writable and at most 64 KiB (0644 is permitted
inside the private parent). File/path and directory metadata are rechecked
across the bounded read. Duplicate keys anywhere, nonfinite values (including
exponent overflow), non-object/malformed JSON and nesting beyond 32 are refused.
Only a closed internal suffix reaches the shell; no raw fields, paths or warnings
are emitted. The unchanged 65-byte guest frame, both pipeline statuses and every
existing post-collection budget/watchdog/BOOTTIME guard still gate all reports.
Reader timeout, death or cancellation cannot be downgraded into HTTP success;
the shared owner gains no new or renewed timer.
Failed admission, owner, deadline or result guards retain only the original two
unavailable HTTP/curl records; the new network marker is omitted entirely.

Check/main, trusted native dispatch and release validation all consume the same
canonical nineteen-test harness and inherit this failure-only observation. No
image, Action, tool or dependency pin/extraction path changes; the existing Cargo,
GitHub Actions and five-image Renovate ownership/grouping/manual review remain
unchanged. Guest curl is observation-only image software and unavailable if
absent, not an installed operational dependency. Other workspace products and
the shared runtime bridge protocol receive no change from this private diagnostic.
No extra startup-stage grammar is inferred from generic permission errors.
The separately bounded [failure-only kernel window](native-rootless-kernel-window.md)
may read the current-boot journal only after the exact hosted rootless self-reexec
failure. It preserves the original lane failure and reports job-window evidence,
not exact-process attribution or cause. Other passive per-process host/userns
facts remain unavailable. There are no active canaries, profile loads, sysctl
changes or daemon restarts.

This diagnostic-only change is confined to DockerLens's harness/tests and failure
sanitizer. It does not change the shared runtime bridge protocol consumed by
BoxFerry, product APIs, workflow definitions or runtime acceptance. Existing
Renovate ownership at that checkpoint covered the five image assignments and their
comments stay in `scripts/native-conformance.sh`, matched by the existing
`renovate.json` regex manager and native-image review group. The only dependency
addition is the already-locked dev-only Serde declaration described in
[dependency policy](dependency-policy.md); its existing Cargo manager remains
the unique owner. No operational pin, extraction path, manager or grouping is
added, moved or changed.

Cleanup remains unchanged: its existing
closed stage/status labels do not identify the stderr cause. A collector was
omitted because safely retaining closed stderr across the original sudo/timer
owner would broaden the privilege/protocol seam.

Hermetic namespace-cancellation fixtures publish their authored PID receipt
atomically through a private 0600 file. Malformed or missing receipts still fail;
closed fixture phase/exception/teardown acknowledgments provide failure context
without raw stderr, paths or process identities. Positive process-group absence
proof precedes fallback teardown, which cannot convert a failed proof into a
pass. Reaping remains within the existing fixture deadline. A forced partial
receipt reproduces the source race, not the cause of any earlier opaque failure.

DockerLens and BoxFerry retain the shared rootful host outer store used by their
existing Podman harnesses. Only the named inner daemon container, sidecar, bridge,
data volume and inner socket belong to an invocation. The host Docker daemon is
never the test subject and its socket is never mounted into a guest. The containers
product's stronger private outer store/12 GiB contract needs its own Python lifecycle
adapter; this seam does not replace it.

DockerLens's Docker backend requires explicitly admitted GitHub-hosted Linux Ubuntu 26.04 on trusted
`main`. This guard prevents accidents, not actor impersonation: the coordinator
still owns exact head, actor, workflow and clean-checkout admission. The client
uses a new private empty configuration directory, scrubbed context/TLS/API
selectors and only `unix:///var/run/docker.sock`. No global Docker configuration,
package, daemon, bridge policy or service unit changes. No installation, restart,
ambient discovery, remote/Desktop endpoint or rootless outer daemon is substituted.

A bounded read-only `systemctl show docker.service` identifies active/running
MainPID. Necessary `/proc` metadata binds its root UID, root-owned real executable,
start identity and local filesystem root. A bounded `/proc/<MainPID>/net/unix`
read must have exactly one listening `/run/docker.sock` or `/var/run/docker.sock`
entry. A well-formed same-path queued stream with protocol `00000000`, flags
`00000000`, type `0001`, state `02` and inode `0` is excluded from inode
accounting. The row and byte bounds still cover those entries. Accepted streams
still require distinct positive inodes. The daemon
must hold `socket:[kernel inode]` for the sole listener. Filesystem socket
device/inode is separately bracketed through both path aliases and the daemon's
root view.
Kernel and filesystem socket inodes are not equated. SO_PEERCRED must identify this
daemon or verified root systemd PID1, supporting ordinary `dockerd -H fd://`
activation. A root socket owner or absent rootless marker alone is insufficient.
Info independently checks Linux, non-Desktop/rootless/userns mode and DockerRootDir.
No process environments, credentials or token files are read.

Fresh private `outer-runtime.json` records actual CLI/server/runner image versions
and local daemon/executable metadata. It is unqualified audit data, never accepted
to skip live setup or establish inner compatibility. Only closed version/setup
summaries leave the private directory. Official Docker references:
[contexts](https://docs.docker.com/engine/manage-resources/contexts/) and
[dockerd](https://docs.docker.com/reference/cli/dockerd/).

## Bounded cleanup inspection diagnostics

Only the two existing outer Docker network-owner and volume-identity formatted
queries use `native-cleanup-inspect-diagnostic.py`. Their derived task-owned
names, canonical client/query vectors and one invocation are fixed; local
Podman cleanup keeps its original direct path. No extra daemon query, retry,
fallback, ownership relaxation or removal authority is introduced.

A root-side entry samples one absolute monotonic deadline immediately before
exec of the same eight-second TERM/two-second KILL owner. Context validation
and collection run under that owner, using the handed deadline unchanged.
There is no nested timer, new session/group or renewed budget. Pre-owner
sudo/interpreter startup is outside the claimed envelope; this is not a
universal wall-clock or process-disposal guarantee.

The shared capture's additive outcome path checks bounded complete stdout and
stderr, their final counts and real settled return status. Kernel-window and
AppArmor consumers retain the legacy capture behavior, particularly uncertainty
reasons and original-owner waiting. The fixed frontend projects only closed
query-exit, stderr-family and collector-completion categories after private
cleanup succeeds. Raw streams, exact statuses, counts, identities and paths are
not logged. Complete successful identity output remains private to the original
caller comparison; nonzero queries emit none and preserve their settled status,
including 128+signal normalization.

Capture, cancellation or private-cleanup uncertainty suppresses raw/positive output and
waits for the original hard owner rather than disarming it. Existing identity
comparisons, original failure status and resource retention remain authoritative.
A diagnostic category never authorizes deletion, proves a cause or establishes
native compatibility. Downstream consumers still need their own exact-source
validation; one repository passing is not a completed shared rollout.

## Closed preflight diagnostics

Preflight failures emit only fixed diagnostic labels on stderr. Python's
`outer runtime observation unavailable` marker appends a closed mode (`peer`,
`info`, `receipt`), group and category (`refused` or `io`). The group distinguishes
socket type/ownership, connect/peer credentials, service state, systemd peer,
process identity/UID/executable/root/stability, aliases, listener/FD ownership,
info validation and receipt publication; its allowlist is `GROUPS` in
`native-outer-observation.py`. Non-preflight helper failures retain the original
generic marker. No raw exceptions, paths, UIDs, PIDs, socket identities,
environment values or protected data are diagnostic text.

The fixed `DOCKERLENS_NATIVE_OUTER_PREFLIGHT` marker separately classifies the
service query, peer observation, info command versus validation, versions,
runner-image check, receipt and store path. Categories distinguish refusal,
command failure, timeout, kill and cancellation without printing native status
details. These labels do not change predicates, helper arguments/stdout, failure
status, original privilege/capture/deadline owners, cleanup or admission. They add
no probes, retries, endpoint fallback or renewable budgets. Existing caller-or-root
private-configuration custody does not trust ambient `SUDO_UID` or equate the
held directory owner with the observer's effective UID.

Diagnostic observations are not native qualification. A prior generic failure
cannot establish which guard rejected its host, and a new passing preflight
cannot replace complete exact-candidate validation on both upstream lanes.
Changed helper bytes require fresh reviewed source binding and producer evidence;
never refresh only a digest to qualify an old receipt.

Existing cleanup identity failures additionally emit `DOCKERLENS_NATIVE_CLEANUP_STAGE`
with a fixed role, stage (`network-binding`, `network-owner-inspect`, or
`volume-identity-inspect`) and closed exit category. The original retention
decision and `identity_unknown` marker remain unchanged. No raw command status,
reply, stderr, extra query, retry or renewed budget is introduced; these labels
locate a failure but do not repair or prove cleanup.

## Canonical source seam and helper closure

Source `scripts/native-outer-runtime.sh` only from the exact reviewed checkout
after verifying its complete helper closure. Sourcing performs no probes or
side effects. The runtime and bridge also use `native-outer-observation.py`,
`native-presence.py` and `native_gnu_timeout.py`. The bridge accepts a reviewed
mode-0600 timer-helper snapshot. The runtime invokes the timer selector through
`/usr/bin/python3 -I`, and isolated presence loads that same helper from source.
CI's verification entry is `native-outer-setup.sh`.
External timeout owners and all thirteen Rust native command consumers use the
fixed `native-outer-command.sh` bridge. Rust's literal argv builder is cfg(test)
only (`src/native_outer_test_command.rs`), including the selection integration
test. The coordinator explicitly exports its selected engine and private run
directory; the historical `NATIVE_PODMAN_USE_SUDO` variable selects privilege only.
It no longer selects an executable. Local default remains Podman.
No product dependency on BoxFerry or Rust API change is introduced.

PIDs and memory corroborate private cgroup namespace configuration in the raw
outer snapshot. Podman reports `HostConfig.CgroupMode` and Docker reports
`HostConfig.CgroupnsMode`. Only the exact string
`private` qualifies, and a snapshot containing both fields is rejected.
These metadata checks accompany the existing kernel identity and mount checks.
For DockerLens-owned upstream rootful runs, the launcher creates a
private cgroup namespace and starts the daemon in `init.scope`. This leaves the
root free of direct processes so it can delegate memory to the workload cgroups.
The [memory contract](native-memory-contract.md) describes the startup checks.

The independent dockerd UID helper receives the selected engine and private run
directory explicitly and uses the same attach-only `exec` boundary. Its native
UID oracle, eight-second root-owned command timer and twelve-second capture
window are unchanged. The namespace helper likewise receives explicit context;
Rust forwards only the canonical non-secret policy inputs after its original
privilege-aware sixteen-second timer. Namespace identity uses one exact allowed
raw inspect template, never snapshot normalization. Each inspect retains its
512-byte/two-second limit (including attach), a nested two-second root-owned
timer and the existing one-second termination allowance. Held process/network
FD bracketing, running/owner/CID/PID/start identity and namespace probes remain
independent and unchanged. No endpoint fallback or namespace entry follows a
failed identity observation.

The separate stdlib-only [Unix-HTTP transport](native-unix-http.md),
`native-unix-http.py`, is also supplied for BoxFerry's reviewed test closure.
It is not a transitive dependency of this Bash seam. Existing DockerLens harness
and Rust HTTP consumers are not migrated; no broker or native test is transplanted.

The test-only Bash functions select/preflight the backend, bound commands,
normalize observations, check exact identity, classify presence and remove held
IDs. `native_outer_create_daemon(map_name)` creates the **inner** daemon container
and returns its creation CID. Its caller-held map contains name, run, owner_key,
network, volume, socket_dir, guest_dir, lane, image and log_path. Maps and receipts
are not serialized authority. Callers retain their aggregate/watchdog/cleanup
owners, actual resource bindings and original deadlines. Observe preserves native
state/configuration/mount fields while normalizing backend identity keys.

The low-level create function must run beneath the original fixed bridge's
120-second owner, which includes the one `run` and CID-file validation (no split
create/start or appended read timer). A fresh `RUN/outer-create.cid` is opened
no-follow and checked for exact private parent, regular type, owner, link count,
mode, stable identity/size and exactly 64 lowercase hex bytes with optional LF.
A valid CID is emitted even when run fails, while preserving its original status
(including timeout/cancellation). Missing/malformed/late CID evidence stays
unknown; success without valid CID refuses. A preexisting file is never reused.
The CID file is not authority: the caller must independently bind actual ID,
name, image and run-owner evidence before cleanup. Replacement/uncertain resources
and private evidence are retained, never pruned or recovered by discovery.

Docker has no `exists` emulation through inspect errors. Its broad name/ID list
filter is followed by independent exact formatter equality. Presence is 0,
absence 1, unknown 2; only completed closed inventory succeeds. Duplicate matches,
unexpected rows, any stderr, failure, cancellation, overflow or uncertain teardown
are unknown. The same canonical child owner retains separate stderr in this mode,
with the existing combined 16 KiB limit and teardown. The old Podman exists and
inner empty-success contracts are unchanged.

Podman retains image-volume suppression and scoped `:U` for the active fixtures.
Docker validates and overrides the image's sole declared data volume, prepares
only the independently creation-bound empty local named volume, and rechecks
the fixed rootless image account's 1000:1000 ownership. There is no recursive chown.
Exact mount readback binds name, local driver, source, destination and socket bind;
extra anonymous volumes or host-socket mounts fail. The Debian rootless suid/dev check was specific to the retired fixture. Docker uses immediate `rm --force` by held ID;
Podman keeps `--force --time 0`. Both require exact owner/name/ID and absence checks.

Docker uses bounded json-file logging. The optional k8s-file descriptor collector
is explicitly unavailable, not replaced by a follower or misleading complete claim.
All mandatory native assertions still run. Original 30-minute/4 GiB storage,
8 GiB initial/2 GiB minimum free space, five-second sampler, 180-second pulls,
120-second launch, sidecar limits and eight-second cleanup plus two-second kill
fallback remain. Unknown cleanup retains private evidence. No prune or unrelated
resource/image deletion is introduced.

## Fixed external command bridge

Invoke `bash scripts/native-outer-command.sh --engine ENGINE --directory RUN OP ...`
under the caller's original privilege-aware timeout/capture. Only initial
`preflight` selects/creates the private client configuration and verifies the
daemon, returning the store root. Every other operation attaches without mkdir,
probes, preflight, privilege escalation or deadline renewal. Attach requires a
real mode-0700 run directory and, for Docker, an empty real mode-0700 client
directory owned by the run owner or root. It never accepts an audit receipt as
authority. Cancellation does not create or replace configuration.
Attached Python observations, including the initial custody validation, run
directly under that caller's timer/process group; no nested helper timeout can
escape its containment. Standalone sourced-runtime and initial preflight helper
timers retain their existing eight-second behavior and privilege handling.

Rust propagates only the explicit non-secret policy-context allowlist through
the existing sudo/timeout owner as literal `env` assignments, never sudo -E,
shell-evaluated prefixes or executable discovery. Canonical policy still rejects
ambient remote selectors; Docker still has its fixed endpoint/private config.

| Operation | Arguments after operation |
| --- | --- |
| `preflight` | none; initial setup only, stdout store root |
| `check-context` | none; attach-only validation for final/failed cleanup |
| `exec` | optional `--user UID`, caller-held target, exact guest argv |
| `snapshot` | held container ID; outer-proof JSON only |
| `pids-final-snapshot` | held container ID, PIDs final custody fields only |
| `inspect` | `--format` plus one inventoried outer template and held target |
| `observe` / `presence` | kind, held identity |
| `binding` | kind, ID, name, owner key, run |
| `daemon-binding` | ID, name, owner key, run, exact image pin; actual image evidence |
| `remove` | held container ID, name, owner key, run |
| `create-daemon` | name, run, owner, network, volume, socket, guest, lane, image, log |
| `create-paperless-daemon` | exact accepted upstream rootless systemd image pin |
| `prepare-data` | image, mode, volume, data path, store root |
| `box-systemd-ready` | held CID, lane, exact image pin, original store root |
| `check-mounts` | ID, volume, mode, socket, guest, store root |
| `pull` / `image-info` | exact tagged digest pin; info returns Id/Os/Architecture |
| `image-save` | exact pin, RUN/busybox.tar |
| `copy-into` | ID, RUN/busybox.tar, /tmp/bf-core-busybox.tar |
| `logs` | held ID; fixed tail 80 |
| `volume-create` / `volume-remove` / `volume-path` | name, owner key, run |

The full and PIDs final outer snapshot operations share normalization. Docker's
actual container image ID must match the independently inspected image ID, and
the exact declared manifest pin must match that image's repository digest before
the adapter supplies the Podman-compatible ImageDigest and slash-free outer name.
Other native fields remain observed, not synthesized. Docker creation explicitly
sets period 100000/quota 200000 (two CPUs), preserving the original independent
quota assertions rather than rewriting NanoCpus. Each Docker snapshot charges one
extra command and 64 KiB image-observation reserve to the existing Rust owner;
original command/byte/deadline/cleanup limits are unchanged. Raw guest exec and
inner Engine oracle results are never normalized. Existing name-based sidecar
topology reads and their independent ownership assertions remain unchanged.

### Ordinary local Paperless launch

The ordinary Paperless owner can invoke `create-paperless-daemon IMAGE` with
local rootful Podman and the exact upstream rootless systemd pin selected by
the canonical native catalogue. The bridge checks the fixed pin, refuses
hosted context and remote selectors, and confirms the local client is rootful.
The existing Box run directory supplies the run label, daemon name, data volume,
socket directory and log path. The launch uses the existing Box systemd bootstrap
and the same two mounts with checks for prepared UID/GID 1000 data and image config.
The mounted socket is `RUN/socket` at `/boxferry-core`. The named data volume
mounts at `/home/docker/.local/share/docker` with Podman's existing `:nocopy` option.

The approved limit is exactly 8,589,934,592 bytes, with two CPUs, 512 PIDs and
the existing Box swap behavior. The original 120-second caller-owned launch
includes the rootful check, creation and CID handling. Readiness, observation,
and exact cleanup use their existing commands and deadlines. The reviewing Box
caller binds the peer and measures the effective guest and ancestor headroom
before creating application resources. The launch limit alone establishes
configured capacity. Fresh exact-pair execution establishes actual availability.
All `create-daemon` callers retain their 4 GiB launch configuration, including
the hosted AppArmor consumer described in
[ADR 0038](decisions/0038-maintained-profile-for-box-consumer.md).

The fixed Paperless image literal is a second admission check on the canonical
assignment. The bridge regression test checks their exact equality at ordinary
launch. Renovate continues to own the assignment in `scripts/native-conformance.sh`.
Changing the reviewed image requires updating the Paperless equality check and
resealing the exact SDK sources with the Box caller.

## Transitional reviewed dispatcher policy

The installed trusted-main `native-validation.yml` predates the environment setting.
Only its exact native-conformance job, trusted-main workflow_dispatch/ref/repository
and full hosted guard may explicitly choose Docker when the variable is **unset**.
The candidate SHA must match the clean checkout before native work. Empty/invalid/
explicit values are never rescued; other contexts retain the ordinary default.
A fixed legacy-dispatch marker and real Docker prerequisite receipt identify this
path. It does not relax actor/head admission or count older Podman evidence as
Docker qualification. New workflow definitions explicitly set Docker and invoke
the same setup verification. Fresh final-candidate complete and two-profile native
gates still block ready/merge/release claims.
