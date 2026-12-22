# Explicit logging native source contract

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


[ADR 0050](decisions/0050-logging-native-source-proof.md) defines logging32,
registered after unchanged original29/read, memory30/read and capabilities31/read.
The canonical sequence has 32 invocations and eleven delegated cleanup scopes.
The runner binds one deadline and private capture; the immediate strict reader
is mandatory without publication, and the nineteen-argument emitter repeats
validation before output. Source controls are not native compatibility or
capability/catalogue admission.

## Eleven finite controls in one owner

One HealthRun borrows the existing digest-pinned BusyBox 1.37.0. It runs the
six original cases first, then five controls for the distinct authored forms.
Each pair runs the ordinary CLI first and the typed renderer second.

| Configured driver | Roles | Authored LogConfig | Actual one-shot read |
| --- | --- | --- | --- |
| json-file | CLI and renderer | Type=json-file, Config={max-size: 1m} | Exit 0, exact canary plus LF |
| local | CLI and renderer | Type=local, Config={} | Exit 0, exact canary plus LF |
| none | CLI and renderer | Type=none, Config={} | Exit 1, exact unreadable-driver diagnostic plus LF |
| json-file | CLI and renderer | LogConfig omitted | Exit 0, exact canary plus LF |
| json-file | renderer | Type=json-file, Config={} | Exit 0, exact canary plus LF |
| json-file | renderer | Type=json-file, Config={max-size: 64k} | Exit 0, exact canary plus LF |
| json-file | renderer | Type=json-file, Config={max-size: 1g} | Exit 0, exact canary plus LF |

The ordinary CLI observes the daemon's exact json-file default before creating
any container. The omitted CLI request supplies no logging flags and the
omitted rendered body has an empty HostConfig. The explicit empty form
supplies LogConfig with Type=json-file and Config={}. Both forms require
the same independently expected empty configured options before and after the
canary. Readback alone cannot identify which request produced that state.

PID1 runs `test "$$" = 1 || exit 61; printf "%s\n" "$1"` through
`sh -c`, with argv0 `dl-log` and canary
`dockerlens-log-v1:<run>:<case>:<role>`. Its single output line is at most 96
bytes. The image must have no inherited volume, entrypoint or health behavior.
Full owned inspections bind actual Cmd, Tty=false, image, owner, no inserted init,
exact configured option strings and created/exited states. Terminal PID0 is
never described as a live identity sample. Actual wait must return exactly0 LF;
nonzero exit, never-started timestamps, OOM, restart or State.Error fails.
The pinned Debian 11 rootful daemon can stamp StartedAt after a one-shot
process has already generated its exit event. Both positive terminal
timestamps may be reversed only on that profile and only inside the same
successful START call sampled by the owner. The two clock samples are rounded
inward to milliseconds. The optional private `start_ms` record contains the
first start bound and eleven ordered subrecords of six characters each.
Each subrecord holds two three-digit base64url millisecond offsets or six
dots for an ordered timestamp pair. The producer bounds each reported
wall-clock interval by the same START's monotonic elapsed time. The
producer and reader also bind the encoded extent to monotonic work.
The reader rechecks each affected slot against its own bounds and the
existing 134-second work limit. Timestamp values and the start envelope
stay in private custody.

The CLI oracle explicitly sets `--log-driver` in the original cases and passes
`--log-opt max-size=1m` for the sized json-file case. The rendered path uses the
typed intent, planner and renderer and
compares its entire POST, path and body against an independent literal before
mutation. Start is CLI for oracle and API204 for rendered. Offline Rust controls
preserve absent LogConfig versus explicit empty Config for both rendering APIs
and modes, independent LogConfig/LogOptionMaxSize capability gates, and existing
finite option grammar. The registered Rust controls use authored offline
expectations.

## Authored max-size validation

DockerLens accepts unsigned decimal digits followed by a single lowercase
`k`, `m` or `g` for `json-file` `max-size`. The decimal scales are 1,000,
1,000,000 and 1,000,000,000 bytes. The exact product must be positive,
fit in a signed 64-bit byte count and be exactly representable in binary64.
Both reviewed Engine parsers scale in binary64 before converting to a
signed byte count, so signed range alone can still allow rounding.

Accepted values retain their authored spelling, including leading zeros.
Invalid values fail intent construction with the existing value-free
`InvalidContainerSetting` diagnostic. Omitted logging and explicit empty
options retain their existing request semantics. Both logging capability
gates remain independent of numeric validation.

## Exact read and private evidence

After wait, execute once `docker logs --tail 1 --timestamps=false <owned-ID>`
through the selected authenticated outer and pinned inner API. No retry, follow,
file read, LogPath access or daemon-default alteration is introduced. The shell
status wrapper streams combined CLI bytes directly and appends one terminal
actual-status frame. No shell variable can strip NUL bytes or trailing LF; both
parsers reject NUL. Outer capture failure cannot become accepted none refusal.

Json-file/local require the reconstructed canary plus exactly one LF and actual
status0. None requires actual status1 and exactly
`Error response from daemon: configured logging driver does not support reading`
plus one LF. Empty success/failure, permission/404/generic errors, timeout,
cancellation, different spelling, extra lines or injected status frames fail.
The canary is smaller than every configured limit. It establishes one bounded
read and exact configured size strings. Rotation, max-file enforcement, size
enforcement, compression, durability, restart or crash persistence, throughput
and other drivers are outside this scope.

The current private file is `logging-v2.json`, with schema 2 and the existing
16 KiB held-descriptor custody limit. The directory is mode 0700 and the
regular direct-child file is mode 0600 with one link. The reader verifies
stable identity, complete bounded JSON and absence of duplicate or unknown
members. The original six individual records retain complete configuration and
terminal state. The five added records retain the authored, created and exited
logging settings, ID/name ownership binding, terminal timestamps, wait status,
exact canary frame, binding digest and cleanup. The compact binding digests
the actual log target, both observed inspect identities and the unmodified
frame. Both identities carry the Engine ID, slash-prefixed name, owner and
borrowed image. The Python reader reconstructs those identities against the
candidate slot and caller context, then checks the exact frame, settings,
backend, cleanup and accounting. The producer uses the same full owned
inspections for all eleven cases.
The result has only contract=logging-v2, capability_admission=[] and
catalogue_admission=false. The current raw manifest projects closed fixture
labels; the historical reviewed envelope is unchanged.

The twelve-argument private reader runs immediately after the producer even
without emission. The existing nineteen-argument public emitter repeats
independently bound validation and separately enforces the exact typed three-key
result before creating output. It adds no logging capability or shape.

## Existing owner limits and accounted cleanup

Let A=73742, S=9216 and K=10240 bytes. Delta is 0 for outer Podman or 1
for outer Docker, with E=65536*delta. These are captured stdout and stderr
envelopes.

| Stage | Captures | Captured-byte envelope |
| --- | --- | --- |
| Authenticated context, borrowed image and default-driver read | C=9+delta upstream and 10+delta Debian | Measured |
| Each CLI oracle slot | 7 | 2A+5S=193564 |
| Each rendered slot | 7 | 4A+3S=322616 |
| Final daemon health before cleanup | 1 | A |
| Final borrowed image and authenticated outer | 2+delta | 2A+E |
| Cleanup, including two rounds of ID/name absence reads | 99 | 99K=1013760 |

Each slot checks exact name absence, creates the owned container, inspects it
before start, starts it, verifies wait status, reads one bounded log frame and
inspects its terminal state. The existing Unix HTTP helper reads only the exact
run-owned name by GET. It accepts a single-message 404, allows at most 1000
response bytes and clips its timeout to the existing owner window.
An attempted create without a verified canonical ID requires verified outer
teardown before any inner cleanup. Acceptance requires verified inner absence,
unchanged borrowed image and authenticated outer, no outstanding liability and
no uncertainty.

The producer checks the remaining call and final-read envelopes before the
first mutation, then checks actual captured use before each slot and at work
completion. The final phase counts measured cleanup against the total and
subtracts it from ordinary capacity without resetting counters. Ordinary
calls total C+80+delta, or 89–92. With cleanup, total calls are 188–191.
The original 300 ordinary, 100 cleanup and 400 aggregate calls and 2 MiB
ordinary, 2 MiB cleanup and 4 MiB aggregate captured output still apply.

The shared owner preserves the 180-second absolute deadline and leaves 46
seconds for cleanup and 22 seconds for final authentication and private
publication. Work ends before the two reserves. Commands recheck available
time at launch and include the existing GNU timer's one-second kill grace.
The lane ceiling remains 1800 seconds. These static bounds leave room for all
captures by count. Measured byte use, all 99 cleanup commands and the final
reads must still fit their existing limits in each real lane.

## Qualification, provenance and unchanged policy

Focused Python controls execute the actual reader, shell frame and
existing HTTP helper against authored fixtures. They do not execute an Engine.
The registered Rust module still requires independent review, the
complete final-source gate and fresh exact-candidate native evidence on both upstream profiles
for the full32-call sequence, including actual canary/refusal, option strings,
context bytes, time and cleanup. Existing historical evidence is not refreshed.

Current official Docker logging configuration/json-file/local/dual-logging docs
were resolved via Context7 on2026-11-01 under `/docker/docs` during contract
research. Versioned read-only Moby v20.10.5 and docker-v29.8.1 `daemon/logs.go` and
`daemon/logger/logger.go` motivate the closed none refusal; actual pinned upstream behavior remains a required observation. Earlier Debian
observations remain historical. Oracle source/docs are
Apache-2.0; no implementation is copied, translated, vendored or redistributed.
The implementation contract records exact source links and profile commands.

That source slice left ADR0007, public LogConfig policy, its then-current
profile pins, catalogue, software versions, dependency manifests, lockfile and
Renovate ownership/extraction unchanged. No new dependency/image/tool or manager is introduced. This source
slice grants no BoxFerry/application acceptance, release or deployment authority.
