# Finite ShmSize source-effect contract

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


`shm-size-v2` is a recovered lifecycle child for DockerLens #39/#31, appended as mandatory
invocation 24 after the unchanged first 23 and command-clear validator. It has
its own one-child subshell using the existing outer cleanup owner, without
changing the original five-child block and separate hostname scope. Mandatory private CLI validation always
precedes optional public emission. [ADR 0060](decisions/0060-shm-size-supplementary-groups-raw-source-projection.md)
projects the complete finite singleton into current raw evidence. The compiled
catalogue retains its reviewed selection.
Source, synthetic tests and a passing offline gate do not establish native
qualification. Fresh exact-candidate execution on both upstream profiles and independent review
remain necessary. Host capture is deferred; this source uses only the existing
disposable native harness, never an ambient daemon or host setting.

## Historical Debian failure-only observation

The historical hosted test diagnostic applied only when the rendered
`one_mib_plus_byte` slot 7 START returns HTTP 500 with reason `unknown` in the
exact Debian 11 rootless fixture and bound lane, mode, Engine and API context.
It can print closed labels in the job log from that original response. The
response itself stays private. The original 204 assertion and first failure
remain authoritative.

A Docker JSON error can encode a newline as an escape. The decoded message can
then contain a line break. A raw newline inside a JSON string is invalid. The
diagnostic separates blank messages, messages with line breaks or tabs, and
other text from wrong JSON shape. A strict-refusal label requires acceptance by
the generic parser and refusal by the strict parser. Existing printable labels
remain available only for printable input. Non-message and layout labels carry no
reported classification except for the exact source-bound shim self-reexec
EAGAIN wording with a newline. Its closed label describes reported wording only
and identifies no exhausted resource or cause. The held response remains private
and each diagnostic row stays within 128 bytes. Response inspection retains
the inclusive 8,192-byte bound and publishes no path or response text.

When inner cleanup is unverified, a separate label can identify its first
refused check and, for a name lookup, a failure band if available. This label
does not prove whether resources are finally absent. A missing or malformed
optional label does not discard an independently valid one. If the test result
or its association with the original failure is incomplete or contradictory,
neither label is reported.

These labels describe observed response wording and cleanup checks. They do not
establish the failing operation, a task-limit cause or native compatibility. The
retained failure evidence did not identify the cause. The
[experiment decision](https://github.com/Strukturpiloten/docker-lens/issues/354#issuecomment-7892677693)
and [qualification decision](https://github.com/Strukturpiloten/docker-lens/issues/31#issuecomment-7892678188)
retain their original scope. The [follow-up outcome](https://github.com/Strukturpiloten/docker-lens/issues/354#issuecomment-7903096014)
keeps fresh native qualification pending. The diagnostic adds no requests, task
sampling or retry, and does not change the eight simultaneous canaries, proof,
limits or cleanup ownership.

## Original six borrowed-image controls

Three ordered cases each have independent CLI and literal-rendered roles:
omitted ShmSize, explicit 1 MiB, and explicit 2 MiB. Each owns one distinct
run-bound container while borrowing the unchanged harness-pinned BusyBox image.
No derived image, pull/build, daemon default change, host knob or new pin is added.
CLI explicit values use byte counts without a suffix. Independent literal
requests omit `HostConfig.ShmSize` or contain exactly 1048576/2097152, respectively;
they do not author an IPC-mode field. Request equality precedes submission.

Direct native inspection binds exact name/ID/owner/image and literal process
configuration, running state, zero restart/OOM and native `IpcMode: private`.
Missing, empty, shareable or host IPC mode refuses proof; no fallback infers
support. Positive native `HostConfig.ShmSize` must equal actual statfs capacity.
Explicit values must match their authored bytes. The two omitted controls must
agree on an observed positive default large enough for the 3 MiB control; there
is no generic 64 MiB default claim.

Every live fixture independently observes `/dev/shm` as a unique rw tmpfs mount,
checks statfs unit/count/capacity and its actual IPC namespace. Six simultaneously
live IPC namespace identifiers must be distinct. All six write different fixed
canary values at the same path before any canary is removed. Each then reads
back its own value, proving retention across the other five seed writes. A
configured mode, duplicate namespace, absent/wrong canary or inspect-only size
cannot establish isolation or a filesystem effect.

After canary removal, omitted controls successfully write and compare exactly
3 MiB of zero payload. Explicit controls attempt one block beyond their limit,
require actual C-locale `No space left on device`, and require the saturation
file size to equal exactly 1 MiB/2 MiB with matching zero readback. A generic
nonzero exit, timeout, EACCES, read-only error, OOM or partial file refuses proof.
Payloads are removed, and owned running state/configuration is rechecked. This
does not prove arbitrary values, special IPC modes or application acceptance.

## Actual acquisition and exact decoder evidence

The existing product seam already carries `ContainerSettings.shm_size_bytes`,
gates `Capability::ShmSize`, renders `HostConfig.ShmSize`, and decodes effective
`RuntimeObservation.shm_size_bytes`. No product API extension is needed.

After effects, one actual explicit Unix-socket acquisition selects all six
canonical container IDs. Reserve 16 request units and 512 KiB in the original
HealthRun counters before I/O. Limits are 16 requests, six selected resources,
eight expansions, 128 KiB per body, 512 KiB total body bytes and at most
`min(10s, remaining Work allowance)`. There is no per-fixture reset or
six-fold 512 KiB allowance. All exchanges must succeed, exactly six selected
roots/decoded IDs must agree with the ledger, and the decoder must retain present,
effective ShmSize values matching independent statfs. Request APIs are Debian
1.41 and upstream 1.49; rendering/fixture CLI stays 1.41/1.56.
Rootless mode must be positively decoded. A rootful capture can retain decoded
Unknown when `/info` omits `Rootless`; the proof names that state separately from
an observed rootful value, retaining independently bound context/daemon UID.
It never promotes missing evidence to a decoder fact or accepts conflicting mode.

The 512 KiB allowance measures decoded response bodies, **not total wire bytes**.
The existing transport separately bounds response headers to 16 KiB, chunk-size
lines to 64 bytes, each nonempty chunk's following CRLF to two bytes and the
final trailer line to 16 KiB. Nonempty chunks each consume at least one body
byte, so framing is finite under the body/request limits and the same elapsed
deadline, but its theoretical wire overhead can exceed the captured-output
counter. Actual wire bytes are not measured. The private proof explicitly records
this body-only scope and separate framing bounds; no 4 MiB wire claim follows.

The inherited initial `HealthRun::context` acquisition remains a separate bound:
16 requests, 2 MiB bodies, at most 15 seconds within the Work cutoff.
It is not silently counted in the shared captured-command byte total and is not
repeated for these fixtures.

## Budgets, ownership and private proof

Keep 400 shared call units/4 MiB captured-output-plus-reserved-body accounting,
100 calls/2 MiB cleanup reserve, the per-command timer and the once-created
180-second invocation deadline. The original cases accounted for 74 upstream /
75 Debian Podman ordinary units (76 / 77 on Docker), including the 16-unit
batch reservation. Actual ordinary bytes must fit 2 MiB. The original
six-slot cleanup used 54 captures: five ownership/removal/readback captures plus
four captures across two complete ID/name absence rounds per slot. Its maximum
stdout/stderr allowance is 54 × 10240 = 552960 bytes, below the reserve. Counts
alone do not prove elapsed completion: positive publication also requires cleanup
within 46 seconds and total execution within 180 seconds. Final unchanged
borrowed-image/outer-context snapshots remain ordinary work, never cleanup reads.

Use the existing lifecycle ownership predicate, once-only mutation ledger,
authenticated bound outer cleanup owner and terminal handoff. No `HealthRun`
derived-image cleanup, second cleanup owner or unsafe Drop retry is introduced.
Transport/ownership/effect/cleanup uncertainty preserves failure, requests the
existing outer teardown when needed and produces no positive proof. Missing
evidence is not an unsupported-platform result.

The fixed owner-private direct child `shm-size-v2.json` is published only after
verified cleanup and final snapshots. The strict reader uses stable held
no-follow/single-link 0600 file custody within the independently supplied 0700
capture directory, closed schemas, duplicate-key/type/range checks and separately
bound candidate/run/lane/package/API/mode/daemon UID/image/outer context. It
validates ordered finite cases, exact accounting, isolation/effects and explicit
empty capability admission/false catalogue admission. IDs, native values and
payloads remain private; public diagnostics contain only fixed `shm_size_*`
markers. The closed private proof continues to declare empty capability
admission and false catalogue admission. The v2 private protocol closes the additional comparison below. Reviewed records remain unchanged.

The reader's command-line arguments are the independently supplied capture
directory, candidate SHA, run token, lane, Engine release, rendering API, daemon
mode, Debian package (empty upstream), fixture image, outer image, outer ID and
daemon UID. Success emits no payload. The canonical harness validates this fixed child
on every native execution, including runs without public manifest output.

## Documentation provenance and maintenance

Official Docker CLI documentation was consulted through Context7 `/docker/cli`
on 2026-10-18: `man/docker-run.1.md` documents `--shm-size` and byte counts when
no suffix is supplied; `docs/reference/dockerd.md` documents configurable
`default-shm-size` and `default-ipc-mode` (`private`/`shareable`). The documented
64m default is not evidence of the selected daemon configuration. References:
[docker run](https://docs.docker.com/reference/cli/docker/container/run/),
[dockerd](https://docs.docker.com/reference/cli/dockerd/). Docker CLI repository
source is Apache-2.0; no oracle implementation or documentation text is copied
or mechanically translated. Native versions/command remain the existing exact
Debian docker.io 20.10.5+dfsg1-1+deb11u2 and upstream Engine 29.8.1 under
`./scripts/native-conformance.sh <lane>`; existing image/provenance records remain
authoritative. No binaries or private proof/log payloads are redistributed.

No dependency, operational software pin, toolchain, workflow or Renovate
extraction changes. Registration consumes the canonical existing harness; other
Lens products and BoxFerry do not depend on this private proof. Fresh complete
and genuine native qualification, review and actual downstream consumer gates
remain required; no release, application or full migration claim follows.

## Selected-backend recovery accounting

The independently selected backend is supplied by canonical `NATIVE_OUTER_ENGINE`,
separately from the proof and its unchanged context. Only exact `podman` and
`docker` are accepted. Missing, unknown, case-modified or malformed selectors
fail closed; there is no Podman fallback. Pure readers require an explicit
`outer_backend` keyword; their twelve-argument CLI and the nineteen-argument
emitter validate that separate canonical environment fact.

Podman ordinary totals are exactly 75 Debian / 74 upstream; Docker totals are
exactly 77 Debian / 76 upstream. Each existing Docker outer snapshot charges
one additional call and 65,536 bytes before I/O. The two snapshots therefore
contribute two calls and 131,072 bytes in the final ledger, without new or
duplicate charges. Ordinary-byte floors are 524,289 Podman and 655,361 Docker;
the 2,097,152-byte ceiling is unchanged.

At the batch-acquisition preflight the initial snapshot charge is already
spent. Reserve only the pending final snapshot's extra one call / 65,536 bytes
for Docker, alongside two existing ordinary envelopes of 73,742 bytes.
All additions are checked before I/O; neither the initial extra charge nor the
cleanup reserve is borrowed or counted twice. Existing proof/context schemas,
deadlines, body/stream/proof caps, once-only cleanup and protected-value
boundaries remain unchanged.

The original recovery extended the mandatory sequence to 26 calls in
five owner scopes: the original five children, hostname alone, then one scope
per new family. Command-clear remains outside every owner scope. Mandatory
strict readers run immediately after each new child, even without emission,
and before the AppArmor non-acceptance barrier. Fresh exact-candidate
32-invocation qualification on both upstream profiles and independent review remain required.
There is no reviewed catalogue admission or native compatibility claim.

## v2 unaligned configured and effective capacity

Call 24 adds separate CLI and rendered cases for exactly 1,048,577 authored
bytes. Both requests and owned inspect must retain that exact value. The
worker reads the actual tmpfs fragment size with `stat -f -c %S` and the
reported fragment count with `%b`. Expected capacity is the configured bytes
rounded up to a multiple of that positive reported unit. The effective value
must match the independently measured geometry, remain stable across both
observations, and equal the exact payload size after the bounded write
reports native ENOSPC. The check uses the reported fragment and does not
assume a 4 KiB host page. Formula provenance comes from Linux tmpfs size
parsing. [Linux shmem implementation](https://code.googlesource.com/linux/torvalds/linux/+/77dc55a978e69625f9718460012e5ef0172dc4de/mm/shmem.c)

All eight containers participate in the simultaneous isolation control. The
original six-ID acquisition is unchanged and proves the original decoder cases.
The unaligned pair uses direct exact inspect, independent guest measurements
and saturation. Product-decoder coverage of the unaligned case and effects
for arbitrary sizes, zero and other IPC modes remain deferred.

The selector 24 schedule comparison runs two serial passes. In the first,
each CLI oracle is still followed by its rendered counterpart, in authored
case order. Each fixture completes its once-only CREATE and full-ID binding,
the original HTTP START that must return 204, and its immediate owned running
and configured inspect. All eight complete those checks before the first seed
exec. The second pass seeds the same eight IDs in order, compares each
measurement to its own saved configured size, and keeps every distinct
same-path canary until all eight seed writes have finished. The effect loop
still reads back each canary before removing it and retains the original
capacity and saturation checks, post-effect readbacks and acquisition.

The historical comparison removed seven completed seed execs from the eighth START
prefix and runs every seed with all eight fixtures intended to be live.
Timing changes as well. The canaries witness retention across seed writes.
They no longer witness whether subsequent container launches disturbed
earlier canaries. A repeated eighth START refusal can establish that the
prior seed execs were unnecessary for that observed failure. A passing START
alone does not identify a cause. Any later failure still blocks qualification.
The historical comparison preserved the v2 proof, all four profiles and their mandatory
readers. That hosted comparison required separate approval after independent
review, renewed signed authority and the exact gates.

The v2 upstream totals are 90 ordinary calls on Podman and 92 on Docker, plus
72 owned cleanup captures at most 737,280 bytes. Historical Debian totals were
91 and 93 respectively. The caps,
reserves, roster and authority remain the same. Work reserves 46 seconds for
cleanup and 22 seconds for final authentication and proof publication. Cleanup
uses at most 46 seconds and preserves the final allowance. The original image
and outer readbacks follow verified cleanup and share the 22-second final
window with proof publication. Every window stays within the invocation
deadline, including the one-second command kill grace. Prior v1 proof files
cannot qualify the new scope.

For slots already bound to their original full IDs at terminal cleanup entry,
the two pre-delete ownership inspections use a bounded projection of the
original name and ID reads. Each complete response is limited to 65,536 body
bytes, with up to 8,192 bytes of stdout and 2,048 bytes of stderr. The owner
reserves the next full response and all still-reachable stock cleanup captures
before each projected read. It reconciles validated actual bytes once and keeps the full
charge when completion is uncertain. Insufficient room refuses that read and
preserves the remaining census allowance. The 737,280-byte ceiling includes
response bodies and streams, so individually valid maximum-sized responses need
not all fit together.

An unbound slot keeps the original recovery or handoff path throughout its
removal. Name and ID ownership checks precede the one exact-ID deletion, and
the immediate checks and two ordered absence rounds remain required. Uncertain
removal is not retried. The first failure and bound outer handoff remain in
force. The original 72-call successful cleanup, 46-second cleanup window,
22-second final window and inherited 180-second deadline are unchanged.
