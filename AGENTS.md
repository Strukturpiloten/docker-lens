# Repository guidance for coding agents

This file applies to the entire DockerLens repository.

## Product scope

DockerLens contains native contracts, bounded explicit Unix-socket capture, and a pure
Docker Engine decoder, with two active upstream profiles backed by reviewed
native source records. Each changed candidate and release requires fresh complete and native
gates before a compatibility claim. Read this file,
`README.md`, `docs/architecture.md`, `docs/verification.md`, and relevant decisions before editing.
An isolated native Engine conformance harness is implemented. Historical
four-lane source evidence remains preserved. Standalone target
planning and rendering produce inert data only; they do not contact a daemon.
Pure decoder tests do not establish native compatibility. Product libraries must not depend on BoxFerry.

## Workspace scope and standing GitHub authorization

The maintainer grants standing authorization for task-related Git and GitHub work only in these
workspace repositories:

- `Strukturpiloten/boxferry`
- `Strukturpiloten/compose-lens`
- `Strukturpiloten/podman-lens`
- `Strukturpiloten/quadlet-lens`
- `Strukturpiloten/boxferry-website`
- `Strukturpiloten/docker-lens`

Do not work on or modify any repository outside this explicit allowlist, including its issues,
pull requests, branches, settings, or workflows. An upstream documentation reference is not
permission to operate on that upstream repository. A newly discovered checkout is not implicitly
in scope.

An owner assignment for implementation or maintenance grants standing authority for ordinary
decisions and changes, worktrees, recoverable failures and CI recovery, safe cleanup, the issue
and PR lifecycle, ordinary release preparation, and eligible protected merges needed for that
outcome. This includes eligible merges that trigger existing automatic Website or documentation
publication. The grant excludes unrelated backlog work, discussion-only proposals, and expansion
of the requested product scope. A later user instruction may narrow or revoke this permission.

The Architect sets scope, reviews the actual diff and supporting evidence, directs protected
merges, and is the only role that escalates owner decisions or owner-only access. The owner
reserves manual production deployment or rollback, deliberate releases and image publication,
new deployment behavior, branch protection and administrative or security changes, major
out-of-scope decisions, and irreversible loss of unique work. The Architect obtains explicit
owner approval before opening or merging a deliberate release or deployment PR. Other
owner-reserved actions also require explicit owner approval, including before opening or merging
a PR that authorizes one.

Assign exactly one Integration writer per task for all authorized Git and GitHub writes, including
worktree operations. Prefer the checked-in BoxFerry
[`integration_worker`](https://github.com/Strukturpiloten/boxferry/blob/main/.codex/agents/integration-worker.toml)
profile. If the named role remains unavailable after checking a trusted session, only the
Architect may designate a substitute admitted as `gpt-6.2-sol` with `high` reasoning. Before
assigning writes, verify and record the writer's actual runtime-admitted model and effort and
any substitute designation. The substitute uses existing rights under identical scope and guards.
Only the designated writer performs those Git and GitHub writes. The writer may operate from
the assigned dedicated worktree.
Changes to local `main` belong in the default-branch checkout and require safe synchronization.

On Architect direction, the Integration writer reads back the exact head immediately before
merging and verifies that the PR is ready, mergeable, independently reviewed, and has every
required check successful. Use the normal protected merge method or required queue with an
exact-head safeguard. Never bypass branch protection or use an administrator override.

## GitHub issue-to-PR workflow

1. Inspect status and the complete diff; preserve unrelated changes.
2. Search for duplicates, then create or reuse one focused issue.
3. Fetch `origin/main` and fast-forward local `main` if its checkout is clean and its history permits
   it. Preserve and report local edits or divergent commits. Create `TheRealBecks/issue<NUMBER>`
   from the verified base in the assigned checkout or dedicated worktree.
4. Implement the bounded change and obtain an independent read-only review.
5. After the final edit, run the applicable formatting, lint, and whitespace checks on the changed
   files. The Integration writer verifies them before committing and before opening or updating an
   ordinary PR. Refresh applicable checks after edits and honor explicit task or qualification gates.
6. Stage explicit paths, run `git diff --cached --check`, review the staged diff, and create one
   intentional Conventional Commit. Use a product type for product changes and `docs`, `test`,
   `ci`, `build`, `style`, or `chore` for non-release work.
7. Push and open a ready pull request containing `Closes #<NUMBER>`. Read back the issue, commit,
   pull request, and available checks.
8. Apply the standing authorization and exact-head safeguards above before merging.
9. Read back the merged state, merge commit, and included head. Fetch `origin/main` and repeat the
   safe synchronization of local `main`. Remove only recorded task worktrees that are inactive and
   clean, after preserving local commits and needed untracked or ignored data. Verify that the
   merge includes the exact issue branch head, including for a squash, before deleting that local
   branch. Read back `git worktree list --porcelain` and `git status --short --branch` and report
   any retained resources.

## Agent roles and verification

Use [`presentation_worker`](.codex/agents/presentation-worker.toml) with `gpt-6.1-terra` and
`medium` reasoning for bounded documentation, website presentation, visual inspection, and small
presentation fixes with explicit expected behavior. Escalate architecture, native-format semantics,
security, migrations, and ambiguous changes to a Sol agent. A Sol reviewer independently checks the
result; Terra does not replace required review or complete gates. Task-specific Terra effort may be
`medium`, `high`, or `xhigh`. This role grants no additional permissions or browser/API mutation,
publication, or deployment authority. The allocation follows [OpenAI model guidance](https://learn.chatgpt.com/docs/model-selection)
and [Terra capabilities](https://developers.openai.com/api/docs/models/gpt-6.1-terra); compare
representative results rather than assuming superiority.
Start a new trusted project session to load changed role definitions; editing TOML does not switch
already running agents.

Model defaults belong in [`.codex/config.toml`](.codex/config.toml); task-specific models and
reasoning belong in [`.codex/agents/`](.codex/agents/). The primary manager always uses
`gpt-6-sol` with `xhigh` reasoning. Default subagents use `gpt-6.2-sol` with `medium` reasoning.
Implementation, specification research, and independent review use `gpt-6.2-sol` with `high`
reasoning; check-only verification uses `gpt-6-luna` with `high`
reasoning. Use Luna for bounded read-only exploration and Sol for difficult failure diagnosis.
Task-specific subagents may use `gpt-6.2-sol`, `gpt-6.1-terra`, or `gpt-6-luna` with `medium`, `high`, or `xhigh`
reasoning. Reserve `gpt-6.2-astra` for very hard tasks. It supports `medium`, `high`, or `xhigh` reasoning.
These model settings do not expand the workspace scope or grant additional permissions.

- Delegate bounded tasks when independent work can usefully proceed in parallel. Define the shared
  contract and explicit repository, checkout, and file ownership before delegation.
- Use up to eight concurrent subagents plus the primary manager (nine agents in total), subject to
  the session's actual runtime limit. Eight is a ceiling, not a target or eight distinct roles:
  several subagents may use the same role for independent tasks. The
  `agents.max_concurrent_threads_per_session = 8` key counts subagents and excludes the primary
  manager. Do not create nested agents to evade the limit.
- Never run two writers in one checkout. Use separate assigned repositories or worktrees for
  concurrent implementation. Research and review remain read-only.
- The reviewer checks the original requirements and independent expected results, not just agreement
  between the implementation and its tests.
- After writing finishes, the verifier runs the assigned checks on the final snapshot. It reports
  failures without formatting or editing tracked files. Ignored caches are allowed.
- Run at most one complete gate or heavy runtime suite at a time across this workspace. Agent
  concurrency is not permission for competing builds. The Architect reviews the evidence and the
  Integration writer verifies it against the exact content before writing.

## Local validation and protected checks

Rust 2024; MSRV: Rust 1.98.1. The development toolchain currently pins the same
release and may advance independently, but must not fall below `Cargo.toml`'s
minimum. Clippy derives its MSRV from the manifest. `scripts/check-msrv.sh`
checks that declared minimum independently.

Before every commit and before opening or updating an ordinary PR, check formatting, lint, and
whitespace on the changed files after the final edit. Include committed, staged, unstaged, and
new files intended for the PR. Documentation-only changes use applicable file checks and Git
without requiring Rust or container tooling. Local tests, the planner, and full local CI are
optional for ordinary PRs. Explicit task-specific validation and release qualification still apply.
See [local checks](docs/shared-automation.md#local-and-hosted-checks) and
[release qualification](docs/releasing.md#qualify-the-release-candidate).

Protected Required CI evaluates the tested PR or merge-group revision against trusted policy,
including the Development API check when selected. The offline jobs run as required by that
policy. Main push and exact-candidate release validation separately require both active isolated
native Engine lanes. Release qualification retains the complete local, package, native, and
published API requirements for the exact candidate. The native harness uses bounded rootful outer
Podman and rootful/rootless inner Docker. Only genuine passing, independently reviewed lane
evidence establishes compatibility.
Never silently skip a required check or claim native compatibility from local tests or harness
definitions alone.

The separate, validation-only native dispatcher is installed before the native suite. It runs
only by reviewed manual dispatch from trusted `main` for an open same-repository PR's exact
head SHA, including a draft PR. Both the original and rerun actors need current write-level
permission. Each native lane rechecks admission from trusted `main` before executing candidate
code; the aggregate rechecks again. The dispatcher does not make a draft mergeable, replace the
release gate, publish, or prove native compatibility until real lanes pass.

## Shared workflow and dependency changes

Before changing shared task definitions, identify all consumers in the six authorized workspace
repositories. Reuse common logic without making independently published Lens libraries depend on
BoxFerry. Coordinate affected consumers and record justified no-change decisions in the issue or
PR. Review Renovate ownership whenever an operational pin or its location changes; preserve
immutable action pins, least privilege, evidence boundaries, budgets, and cleanup. This scaffold
adds a pinned toolchain, GitHub Action, and Renovate configuration. Agent model choices
are maintainer-owned routing policy, not automatically updated software release versions.

## Cross-repository workflow and version policy

- Keep equivalent local development tasks and GitHub PR, main, and release workflow definitions
  aligned across BoxFerry, ComposeLens, PodmanLens, QuadletLens, DockerLens, and the website where
  their responsibilities match. Before a change, identify the canonical definition and every
  affected consumer; coordinate updates and document justified repository-specific differences.
- Reuse common scripts, actions, and workflows without making Lens product libraries depend on
  BoxFerry. Preserve native conformance, least privilege, exact-candidate evidence, resource budgets,
  and cleanup. One repository passing does not establish that the shared rollout is complete.
- Every added or changed software dependency or operational tool/runtime pin needs an explicit
  version and immutable integrity information where the ecosystem supports it:
  - Container images: a readable version tag plus an immutable digest.
  - GitHub Actions and reusable workflows: a full commit SHA plus an exact release-tag comment.
  - Downloaded tools: a version plus a verified checksum for the selected artifact.
  - Package dependencies: policy-compliant version declarations and lockfile integrity records.
  Document justified exceptions when integrity metadata is unavailable; never invent a checksum,
  replace a reviewed pin with a floating reference, or weaken existing admission controls.
- Whenever a pin or definition is added, changed, moved, or removed, review Renovate in the same
  change: canonical ownership, manager paths and extraction, grouping, approvals, and regression
  coverage. Update configuration and affected consumers together. If no configuration edit is
  needed, record verified extraction evidence and the reason in the issue or PR. Avoid duplicate
  managers for the same operational pin; keep historical evidence and intentional fixtures outside
  automatic update streams.
- These rules do not change current validation gates or grant release, publication, deployment,
  or out-of-workspace authority. Agent model choices remain maintainer-owned routing policy, not
  automatically updated software dependencies.

## Code discovery

Use an available codebase-memory graph for structural exploration, or an existing usable CodeGraph
index. Do not create an index without user authorization. Use `rg` and targeted reads when no graph
can answer the question, and directly for configuration and documentation.

## Shared automation adoption

Read `docs/shared-automation.md` and ADR 0022 before changing workflow callers.
Keep the interface-1 manifest, reusable refs/inputs and common/Rust presets at
one reviewed immutable source. Never fall back to candidate admission policy.
`validation-plan.py` is the canonical stable raw-argv frontloader; change common
logic in the shared source, not a consumer fork. Downloaded development tools
come from that source's version/checksum inventory.

The current native harness still selects outer Podman on hosted and local
callers. Docker #127 / held PR #128 and BoxFerry #469 own the outstanding hosted
Docker rollout; do not claim it delivered or alter the held runtime source as
part of this adoption. Keep the complete offline, reviewed native dispatch,
main native and validation-only release gates. Follow the standing authorization above for
publication decisions.
