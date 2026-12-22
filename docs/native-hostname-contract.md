# Finite hostname and resolver source contract

Current native qualification uses the upstream Engine 29.8.1 rootful and
rootless profiles under [ADR 0070](decisions/0070-upstream-profile-qualification.md).
Earlier Debian and four-profile observations below retain their historical scope.


[ADR 0046](decisions/0046-hostname-resolver-source-proof-v2.md) expands mandatory
invocation 22, `native_health_metadata_tests::lifecycle::hostname::live_hostname_matches_engine`,
under its existing owner. [ADR 0047](decisions/0047-device-mapping-native-source-proof.md)
records device29 as the eighth delegated owner after the original 28 ordered
invocations. [ADR 0048](decisions/0048-inner-memory-native-source-proof.md) now
appends memory30 as the ninth owner after device29/read. [ADR 0049](decisions/0049-named-capabilities-native-source-proof.md)
then appends capabilities31/read as the tenth owner. All resolver/custody/non-admission rules here remain intact. Invocation 22 now includes resolver observations; resolver
failure can prevent reaching PIDs27. PIDs27 and its immediate reader must still
succeed before nofile28/read and device29/read and the appended memory30/read, then capabilities31/read. Earlier qualification cannot qualify this changed source.
This is test-only source preparation, not native qualification, catalogue admission,
application acceptance or publication authority.

## Independent hostname requests and effects

The four original hostname fixtures, commands, complete independently authored
request literals and assertions remain intact. Each case has independent CLI and
literal-rendered containers borrowing the existing digest-pinned BusyBox image.

| Case | Authored intent | Independent configured/process expectation |
| --- | --- | --- |
| Omitted | CLI omits `--hostname`; rendered body omits `Hostname`. | First twelve hexadecimal characters of that container's validated ID. This is a daemon default, never portable authored intent. |
| Explicit | CLI and typed target specify `dl-hostname-<run>`. | Exactly that synthetic run-owned value. |

The explicit target uses existing `ContainerSettings.hostname` and
`ContainerHostname`. Complete rendered requests must equal independent literals
before submission; CLI intent is not represented as an observed CLI HTTP body.
Inspect confirms configured hostname before start and while running. API-pinned
`docker exec ID hostname` returns the exact expected bytes with one newline.
Later inspect retains StartedAt, hostname/image/owner, running state, positive PID,
zero restarts and no paused/dead/restarting/OOM/error state. No arbitrary hostname
syntax, application identity or generated-hostname promotion is certified.

## Six fresh resolver fixtures

The two original singleton pairs still use independent CLI and rendered roles.
Two rendered controls author only one list each, with independently authored
complete expected requests. The four hostname controls keep their original
requests. All ten names, ID slots and attempted flags are registered before
mutation under one HealthRun, deadline, counter and bound outer owner.

| Case | Roles | Authored DNS servers in order | Authored extra hosts in order |
| --- | --- | --- | --- |
| IPv4 singleton | CLI and rendered | `192.0.2.53` | `fixture-v4.local` to `192.0.2.10` |
| IPv6 singleton | CLI and rendered | `2001:4860:4860::8888` | `fixture-v6.local` to `2001:db8::10` |
| DNS only | Rendered | `2001:db8::53`, `192.0.2.53` | Omitted |
| Extra hosts only | Rendered | Omitted | `fixture-ordered-v6.local` to `2001:db8::10`, then `fixture-ordered-v4.local` to `192.0.2.10` |

The actual unlabelled typed fixtures also run through the offline API 1.41 and
1.56 planner/renderer in both modes. StandaloneContainer and Command are
required on all cases. Withholding the capability for the omitted field still
permits the separate input. Case-equivalent names mapped to different addresses
are ambiguous and rejected before rendering. Different spellings of a
case-equivalent name mapped to the same IP retain their original spelling and
order. Identically authored duplicate names remain invalid.

Inspect binds exact configured lists, canonical ownership, image and stable
running process identity before and after the guest readbacks. An independently
unauthored setting must be missing, null or an empty list in inspection.
The private proof projects these three accepted observations to an empty
configured array. It retains the exact validated authored array and binds both
the private role and wire value to the scheduled creation path.
Two API-pinned execs still read `/etc/resolv.conf` and `/etc/hosts` through a
4097-byte sentinel. The existing 4096-byte, 64-line, 16-token and 255-byte token
bounds and ASCII grammar apply. DNS readback for an authored list compares the
entire ordered nameserver array. An ExtraHosts-only fixture may inherit daemon
DNS. Its resolver file is syntax-checked, and its private result retains an
explicit null in place of inherited nameservers.

Each exact authored /etc/hosts alias must have its expected address at its
expected position relative to the other authored aliases. The only other rows
allowed are Docker's fixed local records and rows for the fixture's owned
short-ID hostname. A foreign alias, malformed record, missing or duplicate
authored row, or case-variant fixture alias refuses. An IPv6 mapping removed
by the runner's Engine fails that cell. The fixture makes no assumption that
an IPv6 network path is available. The resolver grammar still accepts bounded
DNS-style `domain` and `search` records and the existing closed options
`ndots:0..15`, `timeout:1..30`, `attempts:1..5`, `edns0`, `trust-ad` and
`rotate`. This is a finite configured-file check. DNS lookup, reachability,
search/option effects and `host-gateway` remain outside the scope.

Missing applets, permission/runtime/transport failures, unsupported behavior or
unexpected content refuse the lane. The original source reports and timings do
not establish fresh native fit for the additional two slots.

## Complete accounting and cleanup

The original 180-second invocation deadline,400-call/4 MiB aggregate,
100-call/2 MiB cleanup reserve,46-second ordinary cleanup margin, <=8-second
command timeout,7-second curl timeout and 1800-second lane watchdog remain.
Native command output/error caps and4096-byte request input cap do not change.

| Complete successful work | HealthRun captures, Podman / Docker |
| --- | --- |
| Initial authenticated outer snapshot | 1 / 2 |
| Context version/CLI version/info/CLI security/UID/base-image reads | 6 / 6 |
| Debian package read, Debian only | 1 / 1 |
| Independent borrowed-image snapshot | 1 / 1 |
| Four original hostname containers, eight calls each | 32 / 32 |
| Six resolver containers, nine calls each | 54 / 54 |
| Ten known-ID removals, five calls each | 50 / 50 |
| Two full ID/name absence rounds | 40 / 40 |
| Final borrowed-image snapshot | 1 / 1 |
| Final authenticated outer snapshot | 1 / 2 |
| Total upstream / Debian | 186/187 / 188/189 |

Ordinary calls total 96/97 on outer Podman or 98/99 on outer Docker.
Cleanup totals 90 calls and reserves 921,600 bytes. Each Docker outer
snapshot also charges 65,536 bytes through existing I/O accounting. A
pre-cleanup check reserves the cleanup envelope and the two final ordinary
reads, including the pending outer surcharge. Those two reads require
147,484 bytes on outer Podman or 213,020 on outer Docker. The combined
guard allows at most 208 calls and 1,028,068 bytes before cleanup on outer
Podman, or 207 calls and 962,532 bytes on outer Docker. A refused work
phase still runs the original cleanup and terminal handoff.

Each ordinary capture admits at most 65,550 stdout plus 8,192 stderr bytes.
The aggregate guard counts actual bytes. Twelve bounded resolver file payloads
can contribute at most 49,152 successful bytes. Engine context/inspect sizes and
timing require genuine measurements. The existing borrowed-owner phases cap
work and early retirement at the absolute deadline minus 68 seconds, terminal
cleanup at 46 seconds and final authentication at 22 seconds. Final child
captures also retain the original absolute deadline minus 46 seconds. The
per-child timeouts, kill grace, 180-second publication deadline and lane
watchdog are unchanged.

The initial context acquisition remains separately bounded by 16 requests,
256 KiB per response, 2 MiB total bodies, two selected resources, eight
expansions and 15 seconds clipped to the original remaining deadline. These
direct reads do not charge the HealthRun capture ledger.

All ten distinct IDs differ from the authenticated outer ID. Names use
`dl-host-<run>-{omitted,explicit}-{oracle,rendered}` and
`dl-resolver-<run>-<case>-<role>`. The borrowed image is never owned.
After its last live assertion, retire each of the first nine before creating
the next. The tenth uses terminal cleanup. Before once-only removal, recheck
ID, name, image and owner. Each slot must pass two complete ID/name absence
rounds, and retired IDs remain registered for uniqueness. The 81 early calls
draw from the existing 90-call cleanup budget and preserve nine calls for
the outstanding slot. Unknown ownership or cleanup uncertainty preserves
failure and requests the bound outer teardown. The final image and outer
snapshots must match the initial reads.

On a waited child failure, the exact selector may report a closed case, role,
operation and numeric child exit or signal. It can distinguish a final image
read from a final outer inspection. The child exit is independent of the test
process exit, and neither reflects a parsed HTTP status. Cleanup diagnostics
retain their existing closed form. The wrapper never publishes child output,
fixture identities, private paths or raw response text.

## Exclusive private v2 and raw resolver projection

Only `hostname-v2.json`, private schema_version 2, is accepted for the new
candidate. Its semantic contract remains `hostname-v1`; a mandatory closed
`resolver` subsection has contract `resolver-files-v2` and the four cases
and roles above. One independently supplied context and global ID set bind
all ten finite configured/file and stable identity/state records. The
predecessor `resolver-files-v1` contract and historical hostname evidence
retain their original meanings. This candidate requires the new subsection
and refuses stale formats, missing/mixed/extra/partial data, wrong context
and uncertain cleanup.

Existing ProofTarget publication remains exclusive 0600, single-link and held-
directory bound. Both publisher and stable direct-child reader enforce the
original 16384-byte serialized-file limit, with 0700 canonical ancestry,
owner/identity/stability/duplicate-key checks. Local publication and reader
filesystem operations add no native command calls. No nofile size exception is
selected. Oversize serialization or reads refuse instead of truncating.

The existing 12-argument immediate reader always runs, including without public
emission; its context comes from independent harness facts. The existing
19-argument emitter rereads against its independently built context before any
record is written. Reader success still returns precisely hostname-v1, empty
capability_admission and false catalogue_admission. The hostname fields remain
`hostname_contract: hostname-v1` and `hostname_outcomes` with admission
`unadmitted` and outcome `omitted_and_explicit_verified`.

[ADR 0059](decisions/0059-resolver-raw-source-projection.md) adds two complete groups
to the existing raw maps after that same strict read. `DnsServers` requires
`DnsIpv4` and `DnsIpv6`. `ExtraHosts` requires `ExtraHostsIpv4` and
`ExtraHostsIpv6`. Both groups are required on both active upstream lanes. The maps carry
shape names only. The private configured values, file observations, identities
and paths stay private. The reader and emitter argument lists and the compiled
reviewed catalogue keep their existing contracts.

## Qualification and consumers

Fresh complete final-source gates, independent review and genuine exact-head
two-profile qualification remain required. Historical baselines included Debian 11
Docker 20.10.5+dfsg1/package20.10.5+dfsg1-1+deb11u2/API 1.41 and upstream 29.8.1/
rendering API 1.56/acquisition API 1.49, each rootful/rootless. Synthetic and offline
checks establish no native byte/time fit, compatibility or application acceptance.
Docker networking documentation is the existing semantic reference; no oracle
source/binary is copied or redistributed. Existing Apache-2.0 provenance applies.

Saved BoxFerry b24fb69b92236c6aa7becca3f2602b421d583ce2 has no private-hostname or
public-hostname-field consumer in its scripts/crates/tests. Its closed reviewed-
profile reader consumed the then-current digest-bound four-lane catalogue and
schema 1 identity records. This bounded source inspection requires no consumer
edit; it is not a new source-pair test or application acceptance. Saved receipts
remain bound to their original sources. Other Lens/website consumers are not
changed. No dependencies, software pins, shared workflows or Renovate ownership/
extraction locations change. Publication and wider application gates stay separate.
