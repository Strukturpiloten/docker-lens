# Native command and entrypoint clear source contract

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


`command-clear-v1` is a bounded DockerLens #31 test-only source recovery.
Product target planning and rendering remain inert. The proof creates no public
profile, catalogue selection or compatibility claim. Historical records remain
unchanged. The exact ignored invocation
`native_health_metadata_tests::command_clear::live_command_clear_matches_engine`
runs as mandatory canonical invocation 23, after hostname invocation 22 and its
mandatory strict reader. The inline command-clear adapter always validates the
fixed private `command-clear-v1.json` against twelve independent harness facts,
even when public evidence emission is disabled. Fixed diagnostics retain the
first causal stage/panic only; cleanup-unverified always fails.

The unchanged nineteen-argument emitter independently validates both strict
private proofs before output, requiring the complete ordered
`('ClearCommand', 'ClearEntrypoint')` reader return. It adds only
`command_clear_contract: command-clear-v1`, identifying the unchanged private
proof. [ADR 0036](decisions/0036-command-clear-native-source-projection.md) adds
`command_clear_projection_contract: command-clear-native-source-v1`. Only under
that discriminator, closed `command_clear_outcomes` identifies source admission
`raw_source_only`, catalogue admission `unadmitted`, capability `CommandClear`,
shapes `[ClearCommand]`, scope `explicit_exec_entrypoint_required`, and outcome
`all_four_process_controls_verified`. Append exactly available CommandClear and
its singleton to the complete baseline raw maps; EntrypointClear stays absent.
The latter's case remains a mandatory control. No hostname, argv, IDs, timestamps
or private payloads are projected. The raw record remains
catalogue-unadmitted. [ADR 0037](decisions/0037-reviewed-command-clear-cohort.md)
separately selects four independently reviewed source-run envelopes to admit
only CommandClear under the existing guard for candidate rehearsal. EntrypointClear
remains withheld; public intent and rendering semantics are unchanged.

Historical discriminator-absent `admission: unadmitted` keeps its observation-only
meaning and cannot carry an injected raw grant. New raw-source metadata asserts
neither catalogue authority nor completed independent review. Native26 run 40104150853,
attempt 1 at 5fef54d supplies semantic prerequisites, not qualification of this
changed emitter/provider-integrated head. Canonical calls 1–26 remain mandatory;
PIDs27/nofile28 and milestone completion remain unresolved.

The four original ordered cases each require an independently authored Docker CLI oracle and
a DockerLens-planned/rendered request applied only by the isolated native fixture:

| Case | Rendered entrypoint | Rendered command | Required effect |
| --- | --- | --- | --- |
| image_defaults | omitted | omitted | image entrypoint plus image command |
| entrypoint_inherit | explicit executable | omitted | explicit entrypoint without image command |
| command_clear | same explicit executable | literal `[]` | explicit entrypoint without image command |
| entrypoint_clear | literal `[]` | explicit executable and argument | explicit command without image entrypoint |

`Inherit` preserves omission, rather than promising an image default survives
an entrypoint override. The two middle effects intentionally agree: the proof
does not claim the empty Cmd array causally differs from the omitted Cmd field
when an explicit entrypoint already suppresses image CMD. Command clear with
inherited/cleared entrypoint remains rejected by the existing intent contract.
No empty-string Cmd substitution is introduced. Entrypoint clear is independent.
Existing Exec argument semantics provide composition without a new scalar,
executable lookup or shell rule. This singleton claims retained/accepted Cmd `[]`
under the explicit Exec-entrypoint guard, not a new effect relative to omission.
## Inherited image command

The four historical controls keep their original wire and effects. A fifth case,
`entrypoint_clear_inherited_cmd`, uses the same invocation, seed and derived
image. Its independent oracle submits literal Engine JSON with `Entrypoint: []`
and an absent `Cmd` field. The typed renderer must emit the same complete
request. The existing image Cmd token `image-command` is made executable by
the owned seed copying the fixed PID 1 probe to `/bin/image-command`. Both
roles require a successful create and start, effective empty entrypoint, the
inherited Cmd token and the same PID 1 marker and complete NUL argv. An
unexpected rejection, configuration, process or cleanup outcome fails the
required invocation.

The Docker CLI's `--entrypoint=` sends `[""]`. In the selected Moby sources,
that sentinel bypasses image Cmd inheritance before the Engine resets the
entrypoint. Without an explicit command, create rejects the resulting
commandless request. The literal empty array uses the separate Engine merge
branch that inherits Cmd without inheriting the image entrypoint. This
distinction is why the fifth oracle uses the direct Engine API. [Debian-base Engine merge](https://github.com/moby/moby/blob/v20.10.5/daemon/commit.go) · [Upstream Engine merge](https://github.com/moby/moby/blob/docker-v29.8.1/daemon/commit.go#L73) · [Upstream CLI option encoding](https://github.com/docker/cli/blob/v29.8.1/cli/command/container/opts.go)

The invocation publishes the separate `entrypoint-clear-inherited-cmd-v1.json`
only after exact-ID/name cleanup and borrowed/outer readbacks. Both the mandatory
inline harness reader and the emitter bind it to the independent lane context,
the original strict four-control proof and its derived image. The raw
`entrypoint_clear_inherited_cmd` outcome carries only its contract, wire scope,
fixed verified outcome and raw-source/catalogue authority. The old private
proof and raw CommandClear fields retain their existing contract. Fresh
evidence on both upstream profiles and a separate review are still required for EntrypointClear
catalogue admission.

## Public projection validation

`scripts/native_command_clear_projection.py` couples version, exact fields/types,
scope/status and complete baseline-plus-singleton maps before output publication.
Lane/identity context is independently bound by the existing caller/private
reader; port outcomes come from the unchanged complete context-bound port reader.
Only closed identity-v1/v2 and validated port contexts are supported, not arbitrary
baseline maps or receipt-selected versions. Synthetic fully observed Debian port
controls remain distinct from canonical expected-negative lanes. Tests compare
independent full literal canonical maps for the active upstream lanes.

The additive disconnected raw subset in `native-evidence.schema.json` documents
but does not alone validate acceptance. Reviewed-catalogue policy checks encountered
family versions under its independently selected immutable cohort context.
Only source `a36e42fbaeee6585c954948c9fe3a8686d86018b`, run40119803977/attempt1,
selects this successor, with fixed identity-v2 and independent complete canonical
port outcomes. Required family fields are checked even when absent; historical
None-version policy is not generalized. Exact source/run/hash/file-set and
raw-to-envelope equality checks remain mandatory. All historical bytes remain
unchanged. The independent source receipt covers the exact four raw/envelope
pairings, not the later mutable admission diff or final head. Final complete and
fresh exact-final-head 32-invocation gates on both upstream profiles, review and inherited actual consumers
remain due at the trusted-harness/public-projection tier, not private-proof replay.

## Independent process oracle

The harness borrows only its existing digest-pinned BusyBox. One exact stopped
seed is created, started with a fixed bounded script, and inspected for exact
ownership, command and successful exit. It writes the fixed executable probes only in its own image layer. One bounded commit sets image ENTRYPOINT to
`/dl-image-entrypoint` and CMD to `image-command`. The sole derived tag is
`dl-command-clear-<lowercase-run>:fixture`; both original tag absence and the
committed canonical image ID/default vectors/run label must be checked.
There is no build, pull, new external image pin, global prune or host write.

Each probe requires actual shell PID 1, writes its own `$0` and `$@` to a fixed
marker, then loops. Three executable paths distinguish image entrypoint,
explicit entrypoint and explicit command. The CLI's single executable
`--entrypoint` spelling therefore does not need to move entrypoint arguments
into Cmd. The entrypoint-clear oracle uses an empty CLI entrypoint and an
explicit positional command. Rendered requests are compared against independent
literal complete requests before application, including omission versus `[]`.

Direct Engine inspect must agree on configured vectors, actual image ID,
Path/Args, running state, positive PID, zero restarts and no error/paused/dead/OOM
state. An independent exec reads the PID1-written marker and the exact NUL
terminated `/proc/1/cmdline` bytes. The shebang process argv is expected to be
`/bin/sh`, the exact probe path, then the expected arguments. A readback-only,
process-only, default-preserving, unknown or unobservable result fails.
These shebang/native assumptions require real lane execution; offline tests
cannot establish them. No application or arbitrary-image semantics are claimed.

Only fields whose expected effective vector is empty may be native JSON null
or an empty array. The exact actual variant is retained and validated alongside
all process effects; missing keys, `[""]`, nonempty defaults, malformed types
and variant disagreement fail. Nonempty vectors must match exactly. Literal
rendered clear arrays must remain `[]` even when native readback canonicalizes
to null. There is no blanket null/inherit normalization.

## Ownership, budgets and cleanup

The command wrapper delegates away the health-specific destructor without
marking it cleaned. The private shared guard is exactly not-cleaned and
not-delegated; all ordinary constructors and inert fixtures default to false
delegation. A pure four-state control disarms its inert fixture before assertions
and never calls native cleanup. Dedicated ownership is established immediately
after delegation, before fallible setup. Its own destructor attempts bounded command cleanup on
every early exit; attempted and verified cleanup are distinct. Terminal cleanup
attempts once, preserves the original observation failure and emits fixed
`command_clear_cleanup_unverified` when incomplete. An uncertain result never
publishes proof or becomes a successful native outcome. The canonical outer
container/storage owner remains responsible for final cleanup after failure.

Eleven exact run-owned slots comprise ten case containers and the seed.
Cleanup rechecks name/ID/image/run ownership, deletes only bound exact IDs,
and verifies immediate ID/name absence. The first nine effect containers retire
after their final running assertion, before the next creation. Their registered
identities remain available to prevent reuse and for the same two terminal
readback rounds. The exited seed and final effect container retain their
terminal removal. An uncertain early removal is never retried, prevents
further creation and keeps the cleanup result unverified.

The derived image stays available until every case finishes. Cleanup removes it
by canonical ID with `force=0` only after all container removals verify and
tag/ID/default/owner checks agree. Two subsequent complete direct ID/name and
image ID/tag absence rounds are mandatory. Ownership ambiguity retains
resources and fails. Cleanup never deletes the borrowed image. The complete
path still uses 106 calls. The 45 early captures consume existing cleanup
reserve under the work cutoff. The remaining 61 calls include terminal role
and seed removal, 44 container absence reads, and seven image operations.

On a failed role, the exact selector may report a closed case, role, operation
and waited child exit or signal only next to the first child-status assertion.
Child status, Cargo exit and verified cleanup remain independent. The wrapper
keeps private output, paths, response bodies and fixture identities out of
that diagnostic.

This invocation retains the 180-second wall limit, 400-call limit and 4-MiB
stream limit. Its ordinary work admits at most 291 calls and holds 106 calls,
2 MiB and 60 seconds for cleanup. It also holds three calls, 213,020 bytes
and the last 22 seconds for the authenticated final borrowed-image read and
outer snapshot, including the hosted Docker-only accounting charge. Both
final captures retain the ordinary stream limits. Each command still has at
most eight seconds and one second of kill grace. The shared acquisition
retains its 16-request and 15-second bounds within the work phase. Counters
and the original invocation deadline are never reset. These limits allocate
time for cleanup and final reads within the original deadline. Native
execution still has to demonstrate their completion on each applicable lane.

The outer snapshots bind the immutable outer ID, run/image/resource limits,
storage/socket mounts and network. The borrowed base ID/digests/config must
remain identical.
The snapshot uses the current selected outer-runtime prefix under the same
timer/capture owner. Before each snapshot it charges the existing Docker-only
extra image-observation call and 65,536-byte reservation; two snapshots spend
two calls/131,072 bytes of the original budget. Podman adds no such extra charge.
No lane-derived allowance, new backend, counter reset or budget increase is used.

## Private protocol and validation

The fresh fixed file `command-clear-v1.json` uses the existing held-directory,
exclusive no-follow mode-0600 publication inside a mode-0700 private capture
directory, at most 16 KiB. The hardened reader retains the existing stable-file,
single-link, owner, duplicate-key and direct-child checks. It requires an
independently supplied expected harness context, not this proof's self-reported
context. Environment keys are `NATIVE_COMMAND_CLEAR_CANDIDATE_SHA`,
`NATIVE_COMMAND_CLEAR_DEADLINE_EPOCH` and `NATIVE_COMMAND_CLEAR_PROOF_PATH`.

Root fields are exactly schema_version (integer 1), contract, context, shapes
(`ClearCommand`, `ClearEntrypoint`), borrowed_image, derived_image, seed, ordered
cases and cleanup. The strict executable schema is
`scripts/native_command_clear_proof.py`. It requires all eight distinct role
IDs, a distinct seed/outer ID, exact defaults/configuration/Path/Args/process
argv/marker facts, and two verified cleanup rounds with no outstanding or
uncertain resources. Partial/swapped cases, missing controls, wrong types,
image ownership drift, readback/effect disagreement and cleanup uncertainty
reject with fixed value-free errors. This is trusted-harness completion, not
cryptographic attestation against a privileged writer.

The preserved contract's official Docker reference review used Context7
`/docker/docs`: the Docker CLI run reference documents that `--entrypoint`
suppresses image CMD, including the empty-string reset; the Dockerfile reference
documents CMD/ENTRYPOINT cooperation. These informed independent expected
values; no oracle source was copied or mechanically translated. Native oracle
versions/provenance/licenses remain the harness-pinned Debian package
20.10.5+dfsg1-1+deb11u2 and upstream Engine 29.8.1 under ADR 0004 and existing
dependency policy. No new dependency, software pin, Renovate extraction path,
binary redistribution or public API is introduced.

The focused Python policy controls establish only source validation. This
change has not executed native lanes. Complete final-edit gates, integrated
exact-head execution of the [current canonical two-profile suite](verification.md)
and independent review remain the primary's responsibility. Missing process
observations are a real failure, never a skip.
