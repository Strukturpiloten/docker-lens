# Hosted prerequisite diagnostic

DockerLens #129 adds a read-only bootstrap to the existing Check workflow. It
does not import the unmerged runtime integration, run the native cohort, activate
a Docker backend, install packages, change services/policy, or qualify a runtime.
Main requires 32 native selectors on both upstream Engine 29.8.1 profiles.
Rootful and rootless each retain their mandatory readers and cleanup. No package
release, publication or deployment is part of this diagnostic.

## Dispatch and evidence binding

Only `workflow_dispatch` on `refs/heads/main` runs the diagnostic job. There are
no candidate, command, path or other inputs. The existing pinned checkout Action
checks out `github.sha`, not a movable ref, without persisted credentials. The
collector accepts no arguments and checks repository, workflow ref/SHA, event,
main ref, job, run/attempt, hosted Linux/X64 runner and Ubuntu image metadata.
Check selects `ubuntu-26.04`. The runner publishes `ImageOS=ubuntu26` and a
bounded numeric `ImageVersion`, both recorded in the binding. An old
`ImageOS=ubuntu24`, a different architecture or a malformed image version is
refused before any host collection. [GitHub runner image build metadata](https://github.com/actions/runner-images/blob/ubuntu26%2F20261122.9/helpers/GenerateResourcesAndImage.ps1)
Its actual `git rev-parse HEAD` must equal the dispatch and workflow SHA. It reads
the fixed `/usr/lib/os-release` data rather than executing a shell or following
Ubuntu's standard `/etc/os-release` symlink. Complete observations require
`ID=ubuntu` and `VERSION_ID=26.04`, using the existing quoted or unquoted syntax.
Missing, inconsistent or malformed release data leaves observations unavailable.
Environment labels and installed hashes are observations, not authenticated
publisher integrity or OS attestation.

Normal PR and main-push validation keep their complete offline/native gates and
fail-closed aggregate. Only main's diagnostic event excludes scaffold and
aggregate. Every diagnostic dispatch excludes scaffold, so another ref cannot run
candidate validation or select this diagnostic; it retains an unexpected-event
aggregate failure. The native/release dispatchers are unchanged.
The aggregate job ID remains `check-gate`, with the existing dependencies. Its
display name is `Required CI`: the maintainer's live rules read for #129 from
`GET repos/Strukturpiloten/docker-lens/rules/branches/main` identified that exact
required context and strict up-to-date policy. No protection setting, bypass or
extra token permission is changed. A diagnostic is not a PR validation substitute.

## Finite read-only collection

The fixed command families are bounded `git rev-parse HEAD`, `dpkg-query
--show`, `dpkg-query --search`, and `systemctl --no-pager --no-ask-password show`.
Only ten explicit package names (with an independent AppArmor-only query), seven startup/query helpers, and
`docker.service`, `docker.socket`, `containerd.service` are queried. There is no
Docker/Podman command or socket query, sudo, journal, helper/script execution beyond
schema 5's fixed parser version query,
start/stop/restart/reload, package installation or arbitrary caller path. Child
commands inherit only a fixed PATH and C locale, never credentials or daemon
selectors. `systemctl show` reads systemd metadata, not Docker daemon state.

The fixed source inventory hashes helpers, relevant installed pre/post-install
and removal scripts, trigger/conffile declarations, vendor unit files and package
copyright records as data. Plain and `:amd64` dpkg control paths are separately
allowlisted; there is no glob/discovery-based control-file selection. Only the
reviewed `/lib/systemd/system` versus `/usr/lib/systemd/system` and two helper
package-owner aliases are normalized. Reported systemd paths are classified,
never opened. Fixed `/etc` and `/run` unit override/mask paths and three fixed
drop-in directories report presence/count only, without filenames or contents.
Symlinks are never followed; a fixed override symlink to `/dev/null` is a mask
observation, not permission to change it. Unknown links stay explicit/partial.

Every source read walks fixed components using held no-follow directory/file
descriptors, requires root ownership and no group/other write permission, and
rechecks identities/metadata after reading. Regular files must have one link.
Input replacement, untrusted ownership, malformed data, missing records and
unknown fields cannot become a trusted profile. Only SHA-256, bounded numeric
metadata and closed status fields escape; raw helper/control/override source,
command stdout/stderr, environment and credentials are never uploaded.

Package status/version/architecture and package-database ownership are reported
metadata only. The manifest always says `admission: unadmitted` and
`provenance: unverified_installed_observation`. Missing/unavailable records and
partial diagnostics remain explicit. `observed` means the finite diagnostic
completed, not native compatibility, an installed binary's publisher identity,
safe maintainer-script behavior, or a complete dpkg trigger execution set. The
latter is always `not_established`; no recursive whole-OS attestation is attempted.

The manifest retains package names/versions, fixed Ubuntu/Docker/helper source
references, and installed copyright hashes for independent version/source/license
comparison. It does not redistribute third-party source or infer a license from
a hash. Hash equality alone does not authenticate packages, helpers or history.

## Schema 2: closed failure context

Schema 2 preserves the observation/status/reason and unadmitted semantics, adding
only optional validated `failure_detail` on existing unavailable records. Schema
1's historical main run `39805004506` and its artifact remain unchanged. Its
package `invalid_metadata` and copyright `custody_failure` outcomes do not reveal
their cause; this change neither guesses that cause nor loosens validation.

Package failure detail has exactly `field`, `category` and `row`. Fields are
`encoding`, `framing`, `columns`, `package`, `status`, `version`, `architecture`.
Categories are `empty`, `invalid_syntax`, `unrecognized`, `duplicate`,
`invalid_count`, `invalid_encoding`, `oversize`, `missing_terminator`. Row 0 means
a failure before row parsing; 1–10 identify a bounded row and 11 is the capped
first-outside-ten marker. The same predicates run in the same order, rejecting
the whole package parse at its first failure; no valid rows are salvaged. Empty
payload behavior and successful package representations are unchanged. Rejected
package names, statuses, versions, architectures and raw rows are never echoed.

Fixed-source custody failure detail has exactly `guard`, `component`, `category`.
Guards are `open`, `metadata`, `owner`, `mode`, `kind`, `links`, `stability`,
`close`. Components are `root`, `ancestor_1` through `ancestor_4`, or `leaf`,
relative to the existing fixed source inventory; the record's existing key
identifies that source. Categories are `check_failed`, `symlink_refused`,
`not_directory`, `permission_denied`, `io_error`, `other_io`. These identify an
existing guard or syscall category, not new paths or permission to traverse a
refused link. No dynamic component/path text, owner value, exception message or
source bytes are added. Constructor validation refuses unknown fields, values,
types and out-of-bound ordinals, and returns copies of immutable detail data.

Schema 2 emitted manifest version 2, including cancellation/unavailable envelopes.
Successful observations differed only in that explicit version. Existing commands,
source paths, predicate order, deadlines, byte caps, private cleanup and cancellation
remain unchanged, as do the main-only dispatch, Action pins and Renovate ownership.
Fake controls establish only localization/privacy; a fresh independently reviewed
main diagnostic is still needed to learn the actual missing prerequisite facts.

## Schema 3: validated dpkg status context

Schema 3 emitted manifest version 3, including cancellation/unavailable
envelopes. Package `failure_detail` may additionally contain
`validated_dpkg_state`, and only for a later `version` or `architecture` failure
on a positive row ordinal. The parser derives this value from the third token
only after the existing full dpkg Status grammar has passed, without stripping,
normalization or a new acceptance rule. Its exact closed values are
`not-installed`, `config-files`, `half-installed`, `unpacked`, `half-configured`,
`triggers-awaited`, `triggers-pending`, `installed`. Earlier/at-status failures
omit this context: the status is then not established, not an inferred class.
The constructor refuses other values, types, fields, reasons or row-zero context.

This is solely a reported package-database declaration, not actual package
presence/absence, binary ownership, safe installation or native qualification.
The whole package parse still becomes unavailable at its first failure, with no
row salvage or name/raw Status/version/architecture exposure. Successful fields,
source custody and mode guards, helper-owner timeout handling, commands, paths,
predicate order, caps, deadlines and cleanup remain unchanged. Successful
observations differ only in the manifest version; admission remains unadmitted.

Historical schema-1 and schema-2 artifacts remain unchanged. Schema-2 main run
`39813217449` localized empty version at row 2 but did not establish that row's
package name, full Status or architecture. Its copyright ancestor-2 mode refusals
remain refusals; its helper-owner timeout cannot inherit older owner reports.
A fresh schema-3 diagnostic and independent review are required for new facts;
the missing status context must not be inferred from the historical empty value.

## Limits, containment and cleanup

The collector reuses the reviewed runtime sampler's incremental duplex capture,
private-output ownership and cooperative TERM/INT cancellation. Its job has a
five-minute limit; collection has one 45-second absolute deadline and an outer
55-second watchdog with a two-second kill fallback. Each fixed child has a
two-second timeout plus one-second kill fallback, under a maximum four-second
capture cutoff within that original deadline. No allowance or retry is renewed.
The final staged stdout read must match the already-counted captured byte length;
an incomplete read is a collection failure, never evidence of absent packages.

Two private mode-0600 raw capture files in a mode-0700 owned directory are reused;
each stream retains at most 64 KiB. Each source file is at most 2 MiB, all read
bytes together are at most 8 MiB, each fixed drop-in directory has at most sixteen
entries, and the serialized manifest is at most 64 KiB. Raw files are removed by
held identity, not recursively; changed/replaced files are preserved and cleanup
is failed. Cancellation removes raw files before the bounded child wait. Unknown
completion and cleanup failure never become a successful collection. SIGKILL,
runner loss or an uninterruptible kernel read can prevent cleanup; no claim of
verified host-wide or privileged-child termination is made.

The workflow writes only the sanitized JSON to its fixed runner-temp filename,
with private umask and no-clobber output, then uploads that exact file using the
existing pinned upload Action with seven-day retention. Cancellation/nonzero
collector completion does not upload a possibly partial output. A green job or
uploaded partial diagnostic never changes package policy or grants admission.
After merge, a maintainer must run the main-only diagnostic and independently
review its exact artifact/run/SHA before changing prerequisite policy.

## Consumers and Renovate

Only DockerLens Check consumes this collector. Its native harness, reviewed
native dispatcher and release validator do not; the other workspace products
gain no dependency or workflow change. Renovate's GitHub Actions manager owns
the Check Action refs and its `ubuntu-26.04` runner label. The collector values
only verify metadata for that already-selected runner. Native-image and hosted
zero-swap trial image managers remain scoped to their existing files.
Installed Python/core utilities, dpkg and systemd follow the existing mutable
Ubuntu 26.04 runner unavailable-integrity/manual-review boundary.
Historical native evidence stays immutable. Focused fake controls establish only
source behavior; independent review and final complete gates remain required.

## Schema 4: independent AppArmor prerequisite observations

Issue #306 adds `observations.apparmor`; emitted manifests, including unavailable
and cancellation envelopes, now use schema 4. Existing observation fields,
whole-inventory refusal and validated failure context retain their behavior.
Historical schemas and artifacts remain unchanged. No workflow caller, gate,
permission, dependency, operational pin or Renovate ownership changes.

The independent group reads exactly these fixed paths as data:

| Field | Path | Published values |
| --- | --- | --- |
| `enabled` | `/sys/module/apparmor/parameters/enabled` | `Y`, `N` |
| `restrict_unprivileged_userns` | `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` | `1`, `0` |
| `namespace_mask` | `/sys/kernel/security/apparmor/features/namespaces/mask` | `present`, `absent` (exact `userns_create` token) |
| `policy_v9` | `/sys/kernel/security/apparmor/features/policy/versions/v9` | `yes`, `no` |
| `parser` | `/usr/sbin/apparmor_parser` | regular-file metadata and SHA-256 |
| `abi_4_0` | `/etc/apparmor.d/abi/4.0` | regular-file metadata and SHA-256 |

Feature reads allow one trailing newline, with a 128-byte cap. The scalar
`enabled`, `restrict_unprivileged_userns` and `policy_v9` fields retain their
closed exact values. `namespace_mask` instead tests whitespace-token membership,
as the submitted helper does: a bounded single-line ASCII list consists of
lowercase identifier tokens (`[a-z][a-z0-9_]*`) separated by spaces or tabs,
with optional leading/trailing spaces/tabs and one optional final newline.
An exact `userns_create` token in any position reports `observed / present`;
a well-formed list without it reports `observed / absent`, including near misses
such as `userns_create_extra`. Unknown tokens never leave the collector, either
as text or a digest. Empty lists, embedded/repeated newlines, CR/other controls,
non-ASCII bytes and invalid token syntax remain unavailable; this framing is
deliberately stricter than the helper's general byte whitespace splitter.
Unknown scalar, empty, binary or otherwise malformed values report
`unavailable / invalid_metadata` without raw data or its digest. Oversized fields
report `unavailable / output_overflow`. Negative closed values are observations,
not compatibility decisions. Feature pseudo-files may advertise zero or page-sized
lengths: content is bounded independently of their advertised size. The parser
and ABI retain the existing 2 MiB per-file limit and length equality check.
All reads share the existing 8 MiB cumulative budget and 45-second deadline.
If a field exceeds its own cap, later fields can still be observed within the
shared allowance. At exactly 8 MiB the collector may check for end of input.
A single additional byte triggers `output_overflow` for the entire collection
and prevents further source reads or child queries.
The same held no-follow descriptor walk, root ownership, mode, regular-file,
single-link and post-read stability checks apply. New leaf symlinks are refused,
never followed or described; deeper custody components extend through
`ancestor_7`. Missing files report `unavailable / source_missing`; unreadable
files retain closed custody guard/category detail, including permission denial.
Each missing or refused fact is independent and makes the receipt partial.

`parser_package_version` uses a separate fixed `dpkg-query --show apparmor`
with the existing format, command limits and strict metadata parser. Only
AppArmor rows are accepted; an installed, non-reinstreq install/hold state is
required. It reports the full package version and architecture with provenance
`installed_apparmor_package_metadata`. Missing/noninstalled rows, malformed
metadata, missing tools and timeouts remain explicit unavailable outcomes.
It never salvages rows from the original inventory. Thus an empty version on an
unrelated not-installed row still refuses that entire inventory while these
new facts remain available.

In schema 4, the package database could not prove the parser executable's own
version or its ownership/content relationship to a package: `executable_version`
was `not_established`. The parser was hashed as data without execution.
No policy compilation, loading, installation or host mutation
occurs. No kernel release, effective profile, daemon identity or native effect
is inferred. Global cancellation, budget exhaustion or unsafe command completion
still fail closed under the existing envelope rules. A fresh protected-main
artifact and independent review are needed to establish actual hosted facts;
ordinary fake regressions establish only collector behavior. Admission remains
`unadmitted`.

## Schema 5: held executable version and local package records

Issue #308 adds independent `parser_version`, `parser_package_owner`,
`parser_package_checksum` and `parser_diversion` records in `observations.apparmor`.
All envelopes use schema 5. The package version record drops schema 4's
`executable_version: not_established`; executable observations have their own
record and never inherit a package version. Historical artifacts remain unchanged.

After hashing the fixed `/usr/sbin/apparmor_parser`, the collector retains its
original no-follow regular-file descriptor and the entire directory chain while
running only `--version` through that descriptor (`/proc/self/fd/N`). The original
file and named path must still match their metadata after execution. File change
refuses both the hash and version; the collector never executes a replacement.
The command receives the existing fixed PATH/C locale environment, empty stdin,
the existing timeout wrapper and capture limits. The child receives Linux
`no_new_privs` before exec, including the timeout wrapper. Root, mismatched real/
effective/saved identities, any effective/permitted/inheritable capability,
set-ID executable, file capability or inaccessible capability metadata refuses
the version query. No escalation, policy compilation/loading, service operation,
package installation or new workflow authority is introduced.

Only an ASCII `AppArmor parser version` line with two to four bounded numeric
components is published, with provenance
`unverified_installed_executable_observation`. Optional bounded printable trailing
lines are validated then discarded. Malformed output, timeout, unsafe context
or missing executable reports unavailability. This self-report can be admissible
even when archive provenance is unresolved or a local checksum differs. It does
not establish publisher identity, warning semantics, ABI compatibility or native
qualification. The trusted installed system file remains an unverified observation.

Local provenance reads only `/var/lib/dpkg/info/apparmor.list` and
`apparmor.md5sums`, their separately fixed `:amd64` alternatives, and
`/var/lib/dpkg/diversions`, through the same guarded reader. No path from these
records is opened or executed. Exactly one plain or architecture-qualified
record is required per fact; ambiguous records refuse. Ownership reports only
whether this AppArmor package list records the exact parser path; `not_recorded`
does not prove another package owns it or that it is unowned. The legitimate
package path alias `/sbin/apparmor_parser` is accepted as an exact declaration,
without traversing `/sbin`. No substring, basename or arbitrary normalization
is accepted. This finite observation does not scan every installed package.

All three database formats validate every literal LF-delimited row before
publishing a fact; CR, NUL, DEL, other controls and malformed unrelated rows
make that fact unavailable. Package-list and diversion paths must be absolute;
checksum paths must be relative. `/.` and names containing spaces are preserved
as recorded, without normalization. A diversion package is a syntactically valid
lowercase Debian package name (optionally architecture-qualified), or the literal
local marker `:`. Rejected records never suppress independent facts.

Checksum comparison uses the exact path's single recorded MD5 against the bytes
of the same stable parser whose SHA-256 is published. Only `match` or `mismatch`
and the algorithm escape, never the database digest or raw records. MD5 here is
an installed-record comparison, not an integrity/authenticity claim. Diversions
are parsed as complete three-line records and publish only `none`, `local` or
`package` for registrations involving the exact path or fixed alias; destination
and package text never escape. Missing, malformed or unsafe database files leave
that fact unavailable without hiding a separately admissible version or hash.
Conversely, unavailable version output does not erase local provenance.

Every read and both captured command streams share the original 8 MiB allowance;
new database reads retain the 2 MiB file cap. Exactly reaching a byte cap still
allows EOF; the first additional byte refuses. The original 45-second deadline,
per-child timeout/kill fallback, private raw files, cancellation and cleanup
rules remain. Unsafe child completion and cumulative exhaustion retain global
refusal. Ordinary inert fixture tests establish collector behavior only; fresh
protected-main collection and independent artifact review remain pending.
