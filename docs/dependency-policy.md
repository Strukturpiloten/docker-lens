# Dependency and pin policy

## Active native image ownership

The active native inventory selects upstream Engine 29.8.1 rootful and rootless
and the BusyBox fixture. The three tagged digest pins are owned by the native
conformance manager with routine updates disabled and no automerge. They are
`ghcr.io/strukturpiloten/docker-29-rootful:v29.8.1@sha256:bc71d19fbcd6d84d1452f61e6c3cbac77b6acaba214d7eb830b79124d1a4d563`,
`ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless:v29.8.1@sha256:122e88f619ad4d808bea610d9742d281adf646387178b5840ea1b0045bd8bb8c`
and `docker.io/library/busybox:1.37.0@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e`.
See [ADR 0070](decisions/0070-upstream-profile-qualification.md).

## Shared update policy and historical references

The retired zero-swap trial no longer owns an operational manager. Earlier
Debian and trial pin and manager descriptions below preserve historical scope.

Common Cargo, Rust toolchain, Action and source-adoption update policy lives in
immutable BoxFerry common/Rust presets. See [shared automation](shared-automation.md)
for staged trust, the 72-hour rule, exact first-party exception and rollback.
The native-image regex owns the three active tag/digest pairs. Historical
native evidence is unchanged by this adoption. Downloaded development
tools have one version/checksum inventory in the immutable shared source, with
both Linux architectures validated and partial updates rejected.

The following source-change records preserve their original ownership and
historical provenance. References to five images or Debian describe those
earlier checkpoints and do not define current extraction. Their recorded
versions are not a second shared development-tool pin list.

The prepared nofile source reuses the same Rust/Python and pinned borrowed
fixture image, with no new package, tool, workflow or pin. The scoped private
proof-size parameter is not a software version and adds no Renovate extraction
location. Existing native-image, Cargo, toolchain and Action manager ownership,
grouping and approvals remain unchanged. No canonical nofile consumer is added;
Check/native/release definitions still share the26-call coordinator, while
BoxFerry must independently qualify the final library/source closure.

## Calls 24–26 source recovery: unchanged operational pins

The recovered ShmSize, supplementary-groups and kernel-settings tests use only
existing Rust/Python, pinned fixture images, canonical wrappers and transport.
The pure `native_source_accounting.py` helper serves three private readers and
the existing emitter, plus the separately prepared nofile reader; its Rust counterpart calculates test-only costs/reserves
without runtime I/O. Kernel cleanup reuses the bounded native HTTP helper.
No Cargo declaration/lockfile, toolchain, image, downloaded tool, Action/workflow
or Renovate extraction path changes. Existing manager ownership, grouping and
approvals remain authoritative; no duplicate manager or integrity exception is
added. Hermetic fixture/fake-client controls do not establish native admission.

The #125 inert destination-contract recovery adds no dependency, tool, image,
Action, workflow reference or operational pin. Existing five native-image
version/digest pairs and their canonical coordinator extraction path, grouping,
manual approvals and manager ownership are unchanged; no Renovate manager edit
or duplicate owner is needed. Artifact schema 4 is a data contract, not an
automatically updated software pin. BoxFerry must separately validate public
report-field construction and closed schema-4 consumption; no completed
cross-repository rollout or native qualification is claimed here.

The bounded #31 recovery reuses the committed health-interval boundary,
lifecycle default/zero, hostname and command-clear producer/reader/contracts and their recorded
oracle provenance; it copies no external oracle implementation. No software dependency,
image, package, Action, toolchain pin, provisioning or host-policy change is
introduced. All five canonical native-image version/digest extractions remain
solely in `scripts/native-conformance.sh`, with existing grouping/manual review,
automerge off and unchanged Renovate managers/paths/defaults. No new manager or
Renovate edit is needed. The strict private reader default caps remain unchanged.

Check/native-validation/release-validation consume the same coordinator and
inherit its four recovered invocations; its nineteen positional emitter arguments
remain unchanged. Other Lens/website harnesses do not consume these producers.
BoxFerry's separately reviewed native-source/outer-runtime closure still requires
new-SHA review and consumer qualification before use; none is claimed here.
Historical 19/21/28-call evidence, the maintained source22 pins/safety boundaries
and all unrelated unfinished runtime-integration files remain intact. Recovery
is source-only and requires fresh complete/native gates and independent review.

The test-only builtin no-pool Config correction is based on read-only Moby
source review at tag `docker-v29.8.1`. Its annotated tag object is
`b2d20c90a74af78b3f0f967db92292e4a603c03d`, peeled to commit
`464cd50c3d9e92877d56940ea160de6fca7bea23`. The reference acquisition verified the
tag and used `gh api repos/moby/moby/git/tags/b2d20c90a74af78b3f0f967db92292e4a603c03d`
to read its commit target. These are source provenance records, not new software
pins or evidence of the failed native Config value.

| Versioned source reference | SHA-256 of reviewed bytes |
| --- | --- |
| [api/types/network/ipam.go](https://raw.githubusercontent.com/moby/moby/docker-v29.8.1/api/types/network/ipam.go) | `8b2451739fdb1c0eb84335e5c92d36069672cccdf9db0372e2911ea56c7e88c1` |
| [api/types/network/network.go](https://raw.githubusercontent.com/moby/moby/docker-v29.8.1/api/types/network/network.go) | `35bdc4c30020bfec1e938e549d237c809f78d57508ba50b4a6a6fb8afea42dcd` |
| [daemon/network.go](https://raw.githubusercontent.com/moby/moby/docker-v29.8.1/daemon/network.go) | `c76765bf29f1c52f199c88d09fa961dbafa6c1d5f972960f5cc10f928a30180a` |
| [LICENSE](https://raw.githubusercontent.com/moby/moby/docker-v29.8.1/LICENSE) | `7c87873291f289713ac5df48b1f2010eb6963752bbd6b530416ab99fc37914a8` |

The acquisition command was `curl --proto '=https' --tlsv1.2 --connect-timeout 10
--max-time 30 --max-filesize <cap> --fail --silent --show-error <url> -o
<private-file>`, using caps 65536 bytes for the two API files and LICENSE,
262144 for daemon/network.go. Files remained in private task evidence; this
change independently rechecked their SHA-256 values. The repository LICENSE is
Apache-2.0. No source was copied, mechanically translated, executed or
redistributed in DockerLens; the Rust schema decision and authored synthetic
tests were implemented independently from the observed semantics.

In that reference, `buildIPAMResources` at daemon/network.go:813 initializes
a nil configuration slice and returns it without adding entries when neither
family supplies pools; api/types/network/ipam.go:11 exposes Config without
`omitempty`, and network.go:57 includes IPAM. A nil slice therefore has an
explicit JSON-null representation, distinct from an empty array or an absent
field. This establishes a legitimate no-pool serialization, not the shape,
value, builtin or cause in failed campaign `40037061335`. Only the already
validated host/host and none/null test-fixture exceptions admit present null;
all bridge/IPAM validation, overlap checks and product capabilities are unchanged.

Verified ownership/consumer no-change review: all five native-image version/digest
pairs remain exclusively extracted from `scripts/native-conformance.sh` by the
same regex manager, with `DockerLens native conformance images` grouping,
manual review and automerge off. No software pin, dependency, extraction path,
Cargo/lockfile, toolchain, Action or approval changes; no Renovate edit or new
manager is needed. Check/native-validation/release-validation use the unchanged
coordinator and wrapper. BoxFerry's outer-runtime closure and the other Lens and
website consumers are unchanged; no rollout or consumer qualification is claimed.
Historical failed campaigns and the unadmitted AppArmor boundary retain their
status. Fresh complete/native gates and independent exact-candidate review are
required after this edit.

The inner-topology first-refusal diagnostic adds only a test-local closed Rust
enum/static-byte projection and an exact failure-only sanitizer vocabulary.
It adds no dependency, software/tool/Action/image pin, installation, query,
native invocation or timeout. Canonical consumers remain DockerLens's Check,
native-validation and release-validation workflows through the same coordinator
and exact-test wrapper; none needs a workflow definition change. BoxFerry's
reviewed outer-runtime closure and its native-script/readiness checks are
unchanged; fresh exact-SHA consumer qualification is still required, not claimed.
Read-only consumer review found no corresponding harness consumer in ComposeLens,
PodmanLens, QuadletLens or the website. No cross-repository rollout is implied.

Verified Renovate no-change review: the existing native-image regex manager
still extracts the same five version/digest pairs solely from
`scripts/native-conformance.sh`, with `DockerLens native conformance images`
grouping, manual review and automerge disabled. Toolchain, Cargo/lockfile and
GitHub Actions managers, paths, extraction and approvals remain unchanged.
The scaffold-policy ownership regression checks these existing records; no
Renovate edit or duplicate manager is needed. Historical source/native evidence,
including failed campaign `39988715765` and the unadmitted AppArmor exception,
retains its original status.

The maintained hosted fixture allocation uses preinstalled Ubuntu-24 iproute2
and systemctl only, at reviewed root-owned system paths. The single bounded
preflight records the actual iproute2 version and installed executable SHA-256,
device/inode and fresh daemon/netns observations. These installed-byte hashes
are not authenticated publisher checksums or new immutable software pins. This
is an explicit extension of the existing version-selected, mutable GitHub-hosted
Ubuntu-24 unavailable-integrity/manual-review exception: no installation,
download, package update, namespace entry or host network-policy edit is added.
Unknown or changed custody/schema refuses before outer network mutation intent.

The `NO-CARRIER` and optional IPv4 address `metric` metadata coverage corrections
are backed by a read-only 2026-10-23 review of iproute2 **v6.1.0**, not guessed
runner output or a new tool
pin. The versioned [address formatter](https://raw.githubusercontent.com/iproute2/iproute2/v6.1.0/ip/ipaddress.c)
emits the flag in its JSON flags array for an UP interface without RUNNING;
the parser still checks every assigned prefix. Lines 1636–1638 of that version
also emit optional IPv4 address `metric` with unsigned 32-bit `print_uint`;
the parser accepts only an exact integer in that range, without changing any
interval comparison. Address `proto`/`protocol` are not admitted. Reviewed source
SHA-256:
`35f8a8918cb92cc4ede5236cfbc8a85060970dd9df0f75aed2d35db4a46f8018`.
The source header licenses that file GPL-2.0-or-later. The versioned
[COPYING](https://raw.githubusercontent.com/iproute2/iproute2/v6.1.0/COPYING)
contains the GNU GPL version 2 text, SHA-256
`e6d6a009505e345fe949e1310334fcb0747f28dae2856759de102ab66b722cb4`.
Both public GitHub raw resources were read using `curl --proto '=https'
--tlsv1.2 --connect-timeout 10 --max-time 30 --max-filesize <cap> --fail --silent
--show-error <versioned-url> -o <private-file>`, with respective caps 1048576 and
131072 bytes, in a private umask-077 temporary directory. They were not executed,
copied/translated into implementation, or redistributed in the repository;
only semantic provenance is retained. This observation does not prove the
failed campaigns' predicates or qualify a native lane. In particular, campaign
`39982331551` reported `addresses_parse` in all four lanes, not its first bad
field or cause. The overlap-only failure-phase distinction reflects an existing
computed interval intersection, not validation of all remaining metadata. The
closed failure-phase diagnostic adds no tool, dependency, command, timer or source-extraction path;
all existing pins, Renovate ownership and manual-review exceptions below remain
unchanged.

The orchestration-owned `10.253.253.0/24` reservation is a reviewed allocation
definition, not a dependency version or globally reserved range. Its canonical
definition and all consumers are DockerLens's native-conformance coordinator,
closed topology helper/private Rust guard, synthetic controls and runtime docs.
The three canonical Check/native-validation/release-validation workflows already
consume that coordinator. BoxFerry consumes a separately reviewed four-script
outer-runtime closure; lazy fixed topology dispatch introduces no unconditional
new import or reservation activation there. Its closure needs new-SHA review
before consumer qualification. Other Lens products/website do not consume this
harness; no completed cross-repository rollout is claimed.

Verified no-change extraction review: all five existing version/digest image
pairs remain in `scripts/native-conformance.sh`, uniquely owned by the native
image regex manager with the same grouping/manual approvals and automerge off.
No image/toolchain/package/Action pin, regex path, Cargo/lockfile manager,
workflow consumer definition or historical evidence changes. No new manager or
Renovate configuration edit is needed. Actual gates and fresh native evidence,
not this definition or a recorded installed-tool hash, establish compatibility.

The private pre-test `/info` projection reuses Python standard-library parsing
inside the existing guest-HTTP reader and its existing timeout; it installs or
queries nothing and adds no package, image, Action, tool or dependency pin.
Verified Renovate no-change review: the existing native-image regex still owns
exactly the same five version/digest pairs in `scripts/native-conformance.sh`,
with `DockerLens native conformance images` grouping and automerge disabled.
Its path/extraction, Cargo/lockfile, toolchain and GitHub Actions managers and
consumers are unchanged, so no Renovate edit or duplicate manager is needed.
The three native workflow consumers inherit only a closed diagnostic projection,
not new acceptance or operational software. Historical evidence remains intact.

The bounded guest HTTP and cleanup-inspection diagnostics add no software
installation, dependency, image, Action or toolchain pin. Their Python/coreutils
use stays within the existing preinstalled runner exception; guest curl remains
optional observation-only image software, not an assumed installed dependency.
All five canonical native-image extractions, Cargo/lockfile, toolchain and
GitHub Actions ownership, grouping and approvals remain unchanged. The shared
capture's kernel-window and AppArmor consumers keep their legacy contract; the
new fixed cleanup frontend alone opts into complete outcomes. Policy regressions
still verify the existing extraction paths, with no duplicate manager or
Renovate edit required. Historical evidence and fixtures are untouched.

The [hosted prerequisite diagnostic](hosted-prerequisite-diagnostic.md) adds no
software installation, product dependency or operational version pin. Its sole
consumer is Check's main-only diagnostic job; normal PR/main validation, native
dispatch, release validation and the other workspace products retain their gates.
The diagnostic uses the same full checkout and upload-artifact SHAs as the
canonical native workflow. Renovate's GitHub Actions manager owns those Action
refs and the `ubuntu-26.04` `runs-on` label advanced in #188. The collector's
`ubuntu26` and `26.04` values check runner metadata and do not select software.
Shared adoption keeps common policy in immutable presets and preserves the five
native-image extractions. Runner Python/coreutils/dpkg/systemd follow the existing
mutable Ubuntu 26.04 runner unavailable-integrity boundary. Observed installed
package versions and hash-only helper/control/unit metadata are not new pins,
authenticated publisher integrity or permission to update/install them.
No third-party source is redistributed; copyright hashes and fixed provenance
references support later independent source/license review. Historical evidence
is not rewritten or added to automatic update streams.

The optional default-bridge failure diagnostic uses the exact dev-only `serde`
declaration for its recursive duplicate-key-rejecting JSON visitor. The reviewed
addition reused the registry package and integrity record already present in
`Cargo.lock`; only the root package's dependency edge was added, with all locked
package versions, checksums and other dependency lists preserved. Product
dependencies remain unchanged. The existing enabled Cargo Renovate manager
uniquely owns both the manifest dev pin and lockfile. Read-only configuration
review found no matching custom manager, disabled Cargo rule, extraction-path,
grouping, approval or automerge change; no Renovate configuration edit is needed.
The diagnostic regression derives the version from the exact manifest pin and
checks its matching lock record/checksum and unique Cargo ownership, rather than
duplicating an operational version or checksum outside Cargo. Historical native
source/profile evidence and intentional fixtures remain immutable.

The decoder's exact serde_json requirement in `Cargo.toml` owns the reviewed
Engine JSON parser version. Its registry checksum and complete resolution are
recorded in `Cargo.lock`; consumers must resolve the reviewed dependency rather
than downgrade their own locked parser to an older DockerLens requirement.
The bounded Unix-socket connector pins socket2 `=0.6.7` for `connect_timeout`.
`Cargo.lock` records the dependency graphs and registry checksums. Renovate's
Cargo manager owns the manifest pins and lockfile. `rust-toolchain.toml` pins
development Rust 1.100.1. `Cargo.toml` declares Rust 1.98.1 as the minimum.
Clippy derives its MSRV from that manifest. Rust distribution uses its
standard toolchain integrity mechanism.
`scripts/check-msrv.sh` derives that minimum from `Cargo.toml` and asks
rustup to install its verified distribution before checking all targets, using
`--no-self-update` so compiler installation does not update the separately
managed rustup executable or depend on it residing in the current `CARGO_HOME`.
The flag applies only to this invocation; distribution verification and exact
compiler selection remain required. The
serde_json pin remains owned by Renovate's existing Cargo manager; no regex
manager, manager path, grouping rule, or additional dependency is needed.

The earlier Rust 1.98.1 minimum alignment preserved the extraction path and
dependency resolution. The toolchain regex extracted the single development
channel, which was 1.98.1 at that checkpoint. The qualified native-image tuples
stayed fixed during that change. The Cargo manager still owns the manifest and
lockfile, and the GitHub Actions manager owns Action refs. Local validation,
PR/main Check, reviewed native dispatch, and Release validation consume the same
`scripts/check-all.sh` and manifest-derived `scripts/check-msrv.sh`; no workflow
pin or definition needs a separate version edit. Historical evidence and native
Engine baselines retain their recorded versions.

The ignored health-metadata proof uses a dev-only exact `libc` requirement
for platform-correct no-follow/directory open flags. Its initial `0.2.189`
version and checksum already existed in the locked socket2 graph; that is
historical introduction evidence, not a fixed native-runtime target. Ordinary
Renovate Cargo updates may advance the exact manifest requirement and matching
unique crates.io lock entry together, retaining its registry checksum. The
policy regression checks that coupling, valid checksum metadata and sole native
Cargo ownership instead of freezing the historical version or checksum. Product
dependencies remain serde_json/socket2; no custom manager, grouping or approval
rule is added. The crate's Linux-only native validation is unchanged.

DockerLens's direct hosted jobs select `ubuntu-26.04`. Action refs use full
commit SHAs with exact release-tag comments. Renovate owns Cargo, GitHub Actions,
and the pinned Rust toolchain.
One native-image regex manager extracts the three active version-tag and
manifest-digest pairs in scripts/native-conformance.sh. The policy test checks
exact extraction and unique ownership. Native image changes remain subject to the separately owned exact-candidate
qualification policy and fresh native evidence; shared automatic dependency
mechanics do not grant compatibility admission.

## Historical four-image provenance

The original four Engine images were published by containers#260 at commit
0b136a13a8bb612d91960ae5d07e72f449c89ec1. Their AMD64 and ARM64
manifests were verified on 2026-09-28. The Debian 11 rootful and rootless
images were tagged v1.0.0. Upstream Engine 29 rootful and rootless
were tagged v29.8.1.
The readable tags and immutable manifest digests are both required. Their
native entrypoints, package lists, and runtime provenance are owned by the
published images. The four-lane native harness does no runtime APT installation.

The original verification above remains historical. On 2026-10-23, only the
two operational Debian 11 digests were refreshed from containers#456/PR #457,
source `d148838d2b1234f5a898ff2a6d4e7393a259d92c`, successful publication
run `39919296714`, attempt 1. The [maintenance record](evidence/maintenance/2026-10-23-debian-11-images.json)
binds each finalized release-result artifact and extracted JSON checksum to its
index and amd64/arm64 manifest digests. Independent anonymous registry reads and
primary raw-index SHA-256 checks matched those records without downloading image
layers. The producer adds distro curl and a fixed `/usr/bin/curl --disable --version`
construction probe. The exact guest curl package revision is not established by
the release-result records; native execution must still verify executable behavior
and the unchanged Debian Engine package guard. Publication and maintenance
integrity do not establish DockerLens compatibility, network behavior or cleanup.

The same publication's upstream images contain **29.8.2**, not 29.8.1. They are
deliberately not substituted: the mandatory native target check resolves the
actual Engine identity through the sealed reviewed catalogue, which admits only
29.8.1 upstream. Its exact guards, historical proofs, guest diagnostic-message
provenance and capabilities remain unchanged. Qualifying a new upstream release
requires a separate reviewed source/admission plan, not a widened guard or
relabelled historical evidence. Both upstream pins and the BusyBox pin were
retained for that maintenance update.

The historical DockerLens 0.2.0 transition covered two isolated systemd rootless
families `ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless` and
`ghcr.io/strukturpiloten/docker-debian-11-conformance-rootless`. Their lanes
required exact Engine and Debian package identities at that checkpoint. The
then-current regex and exclusion covered both assignments. That Debian adoption
gate is superseded by ADR 0070. Its original producer and pin evidence remains
historical.
The [Debian rootless successor receipt](evidence/maintenance/2026-12-21-debian-11-rootless-conformance.json)
binds both architecture results, the published index, and immutable maintenance
evidence from Containers run `50827686641/1`. Both Debian builds, publication,
and release finalization succeeded. The overall run failed when the separate
upstream rootless AMD64 job observed missing delegated memory and PIDs
controllers before the PID proof. The cause remains unproved. The retry helper
declined a build retry, and the upstream image did not publish in that run.
DockerLens keeps its reviewed upstream rootless pin and
[active upstream maintenance receipt](evidence/maintenance/2026-12-08-upstream-rootless-conformance.json).
The [previous Debian receipt](evidence/maintenance/2026-12-03-debian-11-rootless-conformance.json)
continues to bind the historical Debian tuple. The new receipt is maintenance
evidence only. The Debian adoption gate is superseded by ADR 0070.

At that checkpoint all three native workflows consumed the canonical harness.
The then-current native-image regex extracted five version/digest pairs and
kept the fixtures in the disabled Renovate group. The October
maintenance regression preserves the exact historical receipt and binds the
retained Debian rootful pin to it. The receipt remains outside automatic
updates. BoxFerry's application launcher and independent receipt reader derive
their image tuples from this harness. The SDK covers the
[two new families' Box startup and readiness](native-outer-runtime.md#isolation-and-rootful-identity).
Paired qualification requires the Box caller and its trusted reader to review
the exact helper closure and verify the corresponding lanes after publication.
The other Lens products and website have no operational pin changes for this
adoption.

The Debian lanes require native docker.io
20.10.5+dfsg1-1+deb11u2. The harness checks that exact installed revision
and reports the Engine release separately. It is a historical Debian 11
compatibility baseline, not a security support claim. The retired snapshot
install procedure selected a different +deb11u4 revision; its files are no
longer part of the harness. On image updates, review the published package
provenance and rerun both Debian modes. Never infer the Debian package
revision from the v1.0.0 image tag.

The harness uses an explicit owned named volume at each image's declared Docker
data root. Podman disables automatic image volumes; the hosted Docker backend
validates/overrides the sole declared volume and checks the complete actual mount
roster. Debian 11 rootless retains --oom-score-adj=0 in both privileged outer
backends. These are validation-only prerequisites, not product capabilities.

The original [canonical outer runtime](native-outer-runtime.md) verified the preinstalled
GitHub ubuntu-24.04 Docker CLI/daemon without package installation, restart or
global configuration changes. Actual client/server and ImageVersion values plus
the local root dockerd executable identity are observed in private unqualified
receipts; sanitized versions appear in job logs. The runner image is version-selected
but mutable. Its Docker installation has no independently stable distribution
checksum supplied to this repository: this is an explicit unavailable-integrity,
manual-review exception like the existing runner Podman/kernel tools, not an
invented pinned distribution or a native compatibility claim. Runner updates can
change this prerequisite and need fresh native review. No downloaded tool is added.

The standalone `scripts/native-unix-http.py` supplied for BoxFerry's reviewed
test closure imports only the existing runner Python standard library. Its
independent socket tests add no dependency, software pin or extraction path;
existing DockerLens HTTP consumers are not migrated in this change.

Renovate ownership remains unchanged: the five version/digest image references
stay uniquely extracted from scripts/native-conformance.sh and retain their
native-conformance grouping/manual review with automerge disabled. Action SHAs,
Cargo and toolchain managers are unchanged. The three native workflow consumers
share the same setup/helper definitions; no duplicate manager, moved software pin
or historical evidence rewrite is needed. Policy tests retain exact extraction
and verify all three consumers explicitly select Docker and verify setup. BoxFerry
uses the reviewed test-only source seam separately; other Lens products and the
website do not consume this harness. The containers product retains its distinct
private-store Python adapter rather than weakening that contract to share lifecycle.

The stable `Required CI` display context belongs to the existing Check workflow's
`check-gate` aggregate; its job ID, dependencies and fail-closed event logic remain
unchanged. This display-name correction adds or moves no pin/extraction location.
The existing GitHub Actions manager and five native-image regex extractions remain
verified by scaffold policy tests; no Renovate configuration change is needed.

The native workflows upload only a closed, sanitized per-lane JSON record
after all native checks pass. actions/upload-artifact is pinned to a full
commit SHA with exact v4.6.2 release-tag comment, extracted by Renovate's
GitHub Actions manager. The record contains exact candidate SHA, image
reference, observed Engine/API bounds, acquisition and rendering API versions,
reported containerd and runc component versions, mode, Debian package revision
when applicable, and tested capability names.
A green offline PR check does not create native evidence. A reviewed native
run and independent readback are still required before any compatibility
catalog entry can be admitted.

podman, curl, python3, timeout, and core utilities are supplied by the
Ubuntu runner; no binary download is introduced. Historical captures and
fixtures remain immutable and outside automatic updates. The manual native
dispatcher uses the existing checkout Action and runner Python standard
library, so it needs no separate tool or manager. Shared workflow rollout
decisions remain repository-specific: the scaffold uses the workspace's
canonical scripts/format-lint.sh and scripts/check-all.sh entry points; the
other five repositories retain their independent native and product gates.

The native bridge prerequisite uses the Ubuntu runner's kernel-provided
`br_netfilter` and its installed `sudo`/`modprobe`; it downloads no tool and
pins no independently versioned module. Kernel/module bytes follow the
version-selected but mutable `ubuntu-26.04` GitHub-hosted runner image;
GitHub exposes no stable per-image or per-module digest to this repository.
This is an explicit unavailable-integrity prerequisite exception, not
a floating new package dependency: no package or
module installation, sysctl write, or fallback pin is introduced. Renovate's
existing GitHub Actions manager continues to own full Action refs, and the
native-image regex manager continues to extract the same five references
from `scripts/native-conformance.sh`; neither gains a moved or duplicate pin.
The canonical harness is consumed by `check.yml` main push,
`native-validation.yml` trusted-main dispatch, and `release-validation.yml`
exact-main dispatch. All three inherit the same prerequisite without a
workflow edit. The other five workspace repositories do not invoke this
DockerLens native harness, so no cross-repository consumer changes are needed.

The [fixed-fixture inventory](shared-automation.md#fixed-native-fixture-pins)
records the three active disabled native-image/path tuples. Other dependency
updates inherit the shared automatic policy.

The original GitHub-runner AppArmor prerequisite added no package, download, image,
Action or workflow reference. Its **preinstalled parser 4.0.1 compatibility
bound** is a reviewed command-semantics limit, not an operational install pin or
support claim for other 4.0.x releases. The installed parser and ABI 4.0 hashes
are recorded as observations, not publisher integrity. Their bytes follow the
same mutable Ubuntu 24 runner; no stable repository-owned checksum is available.
This is an explicit unavailable-integrity/manual-review exception, with refusal
on missing or changed prerequisites, never installation or upgrade. The fixed
policy is authored locally; referenced GPL-2.0 AppArmor and Apache-2.0 Moby
sources are inspection-only and not redistributed. See [profile provenance](native-outer-runtime.md#maintained-github-runner-upstream-rootless-userns-prerequisite).

Renovate no-change review: the five native image pins, their existing regex
extraction path, Action/workflow SHAs, manager ownership, grouping and approval
policy are unchanged. Historical source-version references and the parser's
compatibility bound are not new automatically updatable pins. The three existing
Check/native-validation/release-validation workflows already invoke the canonical
coordinator with selected Docker, exact candidate evidence and success-only
artifact upload. They inherit the same maintained hosted upstream-rootless
prerequisite without changing workflow definitions or their admission guards.
The release validation workflow retains its standalone dispatch and is also
called by the protected Release workflow. The outer-runtime selection does
not grant registry access or change the approval boundary.
BoxFerry and other lanes do not activate this profile; no cross-repository rollout
or completed compatibility claim follows. The source selector and helpers carry
their own fake-only regression controls; no new Renovate manager is added.

The EXIT-trap cleanup-status correction changes one return expression and adds
host-Bash/fake-client regression coverage, with no software installation, new
dependency, download, binary fixture or operational pin. Separately observed
Bash versions in the verification record are evidence, not supported-version
pins or a new interpreter-selection policy. The five native-image extractions,
single toolchain extraction, Cargo/lockfile and GitHub Actions ownership remain
unchanged and are checked by the existing scaffold policy regression. No pin
moves, duplicate manager, grouping, approval or automerge change is introduced;
`renovate.json` needs no edit. Historical evidence and intentional fixtures are
unchanged.

## Runner provenance and current host requirements

The AppArmor parser 4.0.1 and Ubuntu 24 observations above retain
their historical scope. Current Check, reviewed native dispatch and
release validation callers select `ubuntu-26.04`. The current DockerLens
AppArmor prerequisite requires exact parser 5.0.2, while the separate
BoxFerry Ubuntu 24 consumer retains parser 4.0.1. The hosted boot trial
admits `ImageOS=ubuntu26` and selects signed Resolute host packages while
retaining its Noble guest. Missing or changed prerequisites refuse.
Compatibility claims require fresh exact-candidate qualification.

The no-change Renovate statements above concern their individual
native-profile and cleanup changes. The hosted trial records below
separately own its two image managers and signed package inputs;
these additions retain the existing five native-image owners.


## Historical hosted zero-swap pin ownership

The following records the retired trial and its former managers.

The [hosted zero-swap boot trial](hosted-zero-swap-trial.md) is the sole consumer
of its own fixed pin file. GitHub Actions owns the workflow's checkout and
upload-artifact SHAs and release comments. Two path-scoped regex managers own
the dated Ubuntu guest image/hash and Debian fixture tag/index digest. The Noble
release directory still supplies guest image version discovery; it does not
select the host runner or host tools. Both image records are held
together with the signed archive snapshot and exact package versions, and with
the fixture's audited product SHA, platform manifest and config. The trial's
group requires a reviewed coherent refresh before routine replacement.
A release index alone cannot supply the verified signed image row or the
fixture's audited source and platform binding. The Ubuntu snapshot's signed
indexes provide package hashes and dependency provenance. The listed package
versions, separate host Resolute and guest Noble suite pins, and snapshot date
are a single reviewed update. Host QEMU/xorriso now select Ubuntu 26.04 amd64
packages without changing the Ubuntu 24.04 cloud guest or its Docker packages.
The two existing regex managers still extract exactly the same two image
records; APT suites/versions remain manually reviewed signed-snapshot inputs,
not duplicate Renovate managers. The workflow/admission/package-plan regression
requires a coherent runner refresh. The existing five
native-image pins and cross-repository workflow call sites retain their
ownership.

The hosted trial uses its runner's installed `sudo` and util-linux
`setpriv` only after its KVM probe identifies an eligible device. It checks
the tools' installed package ownership and reports their versions. These
runner-image prerequisites are supplied by GitHub's Ubuntu image, whose
exact package bytes are not independently pinned or exposed for Renovate
updates. The trial does not fetch or replace either utility. Its existing
signed APT input, two image managers, and action references retain their
ownership.


### Existing host GNU timer selection

DockerLens #295 makes the existing GNU timeout requirement explicit through
fixed system gnutimeout/GNU timeout paths. It adds no download, package pin,
Action ref or separate tool inventory. The preinstalled system-tool exception
above applies; the selected path/version is an observation, not an immutable
publisher checksum. No Renovate manager or extraction changes are needed:
Cargo, shared automation and native-image pin locations and values are unchanged.
The focused reproduction's Ubuntu package checksums belong to retained diagnostic
evidence, not an automated update stream. Lens product code and packaged Cargo
libraries gain no system-tool or BoxFerry dependency. Shared-source consumers
must include the selector with the existing native helpers when adopting this
new exact source; independently published libraries remain separate.

## Native runner identity alignment after #188

The current DockerLens native setup and its read-only helpers now bind the same
Ubuntu 26.04 / ImageOS ubuntu26 selected by Check/main, reviewed native and Release
dry-run callers, following protected #188/#277/#278. Runner labels remain under
the existing Renovate GitHub runner manager; no workflow label, Action SHA,
download, software pin, package, or extraction location changes in this correction.
ImageOS and the receipt runner label are exact identity metadata, not updateable
tool pins. The five native-image extractions and shared automation pin are unchanged.

The separately pinned BoxFerry helper closures still describe its Ubuntu 24
consumer; their versions/hashes and historical evidence remain untouched.
Adopting a new closure must include the runtime and observation helper together,
including the explicit receipt-runner argument. No consumer update is implied.

The original Ubuntu 24 preflight and AppArmor observations above retain their
measured platform. The basic runner identity alignment alone did not admit a
new AppArmor parser. The subsequent #127 source compatibility update binds
DockerLens Ubuntu 26 to exact preinstalled parser 5.0.2 while preserving the
BoxFerry Ubuntu 24/parser 4.0.1 contract. These remain command-semantics bounds,
not install/download pins. No package is installed or updated by the helper.
Protected read-only feature/version observations and standalone packaged-frontend
controls inform review; the packaged and hosted parser bytes differ, so those
controls do not qualify the hosted build. The existing installed-tool manual
review boundary remains; archive-byte equality is not a new release requirement.
Fresh actual compile, lifecycle and exact-source native proofs are still due.

No Renovate extraction or manager changes: there is no new software pin or
location, workflow label, action ref, image, package dependency or shared preset.
The five native-image extractions retain their owner, as do the existing runner
labels. BoxFerry's pinned helper closures remain unchanged; later adoption needs
its independent exact-source/hash review and consumer validation. Historical
parser-4.0.1 receipts are preserved as data, not current DockerLens-5.0.2 proof.
