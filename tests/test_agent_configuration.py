"""Repository-local agent roles and scaffold policy contracts."""

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AgentConfigurationTests(unittest.TestCase):
    def test_fallback_and_bounded_defaults(self) -> None:
        config = tomllib.loads((ROOT / ".codex/config.toml").read_text(encoding="utf-8"))
        self.assertEqual(config["model"], "gpt-6.2-sol")
        self.assertEqual(config["model_reasoning_effort"], "medium")
        self.assertTrue(config["agents"]["enabled"])
        self.assertEqual(config["agents"]["max_concurrent_threads_per_session"], 4)
        self.assertEqual(config["agents"]["default_subagent_model"], "gpt-6.2-sol")
        self.assertEqual(config["agents"]["default_subagent_reasoning_effort"], "medium")

    def test_explicit_roles_and_permissions(self) -> None:
        instructions = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        required_clauses = {
            "implementation-worker": (
                "Get architect approval before changing cross-repository APIs.",
                "Own corrections and request fresh checks after edits.",
            ),
            "integration-worker": (
                "Act as the sole integration writer for the task.",
                "Merge only on explicit architect direction after review of the diff and evidence.",
                "Obtain explicit owner approval through the architect for any reserved action",
            ),
            "presentation-worker": (
                "explicit file ownership",
                "Escalate architecture, specification semantics, security, migrations",
                "Browser and application inspection is read-only",
                "A Sol reviewer independently checks the original requirements",
            ),
            "reviewer": (
                "original user requirements",
                "independent expected results",
                "Do not edit files or run formatters.",
            ),
            "specification-researcher": (
                "Use primary and official sources.",
                "Do not edit repository files.",
            ),
            "verifier": (
                "Use the assigned frozen snapshot after writers finish.",
                "check applicable formatting, lint, and whitespace on the changed files",
                "Run local tests or full local CI only when assigned.",
                "Do not edit repository files. Run formatting and linting in explicit check mode.",
                "Escalate complex failure diagnosis to a Sol agent",
            ),
        }
        for role, model, effort, sandbox in (
            ("implementation-worker", "gpt-6.2-sol", "high", "workspace-write"),
            ("integration-worker", "gpt-6.2-sol", "high", "workspace-write"),
            ("presentation-worker", "gpt-6.1-terra", "medium", "workspace-write"),
            ("reviewer", "gpt-6.2-sol", "high", "read-only"),
            ("specification-researcher", "gpt-6.2-sol", "high", "read-only"),
            ("verifier", "gpt-6-luna", "medium", "workspace-write"),
        ):
            with self.subTest(role=role):
                path = f".codex/agents/{role}.toml"
                self.assertIn(f"]({path})", instructions)
                config = tomllib.loads((ROOT / path).read_text(encoding="utf-8"))
                self.assertEqual(config["name"], role.replace("-", "_"))
                self.assertEqual(config["model"], model)
                self.assertEqual(config["model_reasoning_effort"], effort)
                self.assertEqual(config["sandbox_mode"], sandbox)
                role_instructions = " ".join(config["developer_instructions"].split())
                for clause in (
                    "Read and follow the repository AGENTS.md.",
                    "Stay within the assigned repository, checkout, and scope.",
                    "Delegate only with architect approval and within the approved worker cap.",
                    *required_clauses[role],
                ):
                    self.assertIn(clause, role_instructions)
                if role != "integration-worker":
                    self.assertIn(
                        "Leave Git and GitHub writes to the assigned integration worker",
                        role_instructions,
                    )

    def test_workspace_authorization_and_agent_limits_are_bounded(self) -> None:
        instructions = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        authorization = instructions.split(
            "## Workspace scope and standing GitHub authorization", 1
        )[1].split("\n## ", 1)[0]
        repositories = [line for line in authorization.splitlines() if line.startswith("- ")]
        self.assertEqual(
            repositories,
            [
                "- `Strukturpiloten/boxferry`",
                "- `Strukturpiloten/compose-lens`",
                "- `Strukturpiloten/podman-lens`",
                "- `Strukturpiloten/quadlet-lens`",
                "- `Strukturpiloten/boxferry-website`",
                "- `Strukturpiloten/docker-lens`",
                "- `Strukturpiloten/kubernetes-lens`",
                "- `Strukturpiloten/containers`",
            ],
        )
        flattened = " ".join(instructions.split())
        for required in (
            "](docs/development/orca-agents.md)",
            "](.codex/config.toml)",
            "The team has four worker slots across all eight projects, including nested workers "
            "and reservations.",
            "The architect is outside that cap. Honor tighter runtime limits.",
            "Delegation by workers requires architect approval and bounded scope.",
            "Subagents cannot delegate.",
            "BoxFerry, ComposeLens, PodmanLens, QuadletLens, DockerLens, and KubernetesLens "
            "share one engineering workflow with project-specific tests.",
            "Containers and Website keep their distinct workflows.",
            "Never run two writers in one checkout",
            "at most one complete gate or heavy runtime suite at a time across this workspace",
            "Do not work on or modify any repository outside this explicit allowlist",
            "A later user instruction may narrow or revoke this permission",
        ):
            self.assertIn(required, flattened)
        standing = " ".join(authorization.split())
        for required in (
            "An owner assignment for implementation or maintenance grants standing authority",
            "worktrees, recoverable failures and CI recovery, safe cleanup",
            "ordinary release preparation, and eligible protected merges",
            "existing automatic Website or documentation publication",
            "excludes unrelated backlog work, discussion-only proposals",
            "the only role that escalates owner decisions or owner-only access",
            "manual production deployment or rollback, deliberate releases and image publication",
            "new deployment behavior, branch protection and administrative or security changes",
            "major out-of-scope decisions, and irreversible loss of unique work",
            "The Architect obtains explicit owner approval before opening or merging a "
            "deliberate release or deployment PR",
            "Assign exactly one Integration writer per task for all authorized Git and GitHub writes",
            "[`integration_worker`](.codex/agents/integration-worker.toml)",
            "If the named role remains unavailable after checking a trusted session, only the "
            "Architect may designate a substitute admitted as `gpt-6.2-sol` with `high` reasoning",
            "Before assigning writes, verify and record the writer's actual runtime-admitted "
            "model and effort and any substitute designation",
            "The substitute uses existing rights under identical scope and guards",
            "Only the designated writer performs those Git and GitHub writes",
            "The writer may operate from the assigned dedicated worktree",
            "Changes to local `main` belong in the default-branch checkout",
            "ready, mergeable, independently reviewed, and has every required check successful",
            "exact-head safeguard. Never bypass branch protection or use an administrator override",
        ):
            self.assertIn(required, standing)
        for obsolete in (
            "Use at most three subagents",
            "up to eight concurrent subagents",
            "six authorized workspace repositories",
            "Nine is a ceiling",
            "does not authorize a merge",
            "Merge only when the user explicitly authorizes",
            "The primary agent owns all Git and GitHub writes",
            "Run the complete scaffold gate below after the final edit",
        ):
            self.assertNotIn(obsolete, flattened)

    def test_shared_guide_preserves_admission_and_review(self) -> None:
        guide = (ROOT / "docs/development/orca-agents.md").read_text(encoding="utf-8")
        guide = " ".join(guide.split())
        for required in (
            "Only the architect defaults to `gpt-6.3-astra` with `xhigh` reasoning.",
            "The team has a total of four worker slots across all eight projects",
            'Require matching settings and `runtime.source == "admitted"`.',
            "Hold the assignment if that evidence is missing or mismatched.",
            "compare the loaded developer instructions with the pinned profile",
            "Assign one verifier per frozen snapshot and check suite",
            "Only the assigned integration writer performs Git, GitHub, and worktree writes.",
        ):
            self.assertIn(required, guide)

    def test_ordinary_local_checks_preserve_explicit_qualification(self) -> None:
        instructions = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        validation = instructions.split("## Local validation and protected checks", 1)[1]
        validation = " ".join(validation.split("\n## ", 1)[0].split())
        for required in (
            "Before every commit and before opening or updating an ordinary PR",
            "check formatting, lint, and whitespace on the changed files after the final edit",
            "Documentation-only changes use applicable file checks and Git "
            "without requiring Rust or container tooling",
            "Local tests, the planner, and full local CI are optional for ordinary PRs",
            "Explicit task-specific validation and release qualification still apply",
            "Protected Required CI evaluates the tested PR or merge-group revision "
            "against trusted policy",
            "including the Development API check when selected",
            "release validation separately require both active isolated native Engine lanes",
            "complete local, package, native, and published API requirements for the exact candidate",
        ):
            self.assertIn(required, validation)
