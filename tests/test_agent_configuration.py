"""Repository-local agent roles and scaffold policy contracts."""

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AgentConfigurationTests(unittest.TestCase):
    def test_primary_and_bounded_defaults(self) -> None:
        config = tomllib.loads((ROOT / ".codex/config.toml").read_text(encoding="utf-8"))
        self.assertEqual(config["model"], "gpt-6-sol")
        self.assertEqual(config["model_reasoning_effort"], "xhigh")
        self.assertTrue(config["agents"]["enabled"])
        self.assertEqual(config["agents"]["max_concurrent_threads_per_session"], 8)
        self.assertEqual(config["agents"]["default_subagent_model"], "gpt-6.2-sol")
        self.assertEqual(config["agents"]["default_subagent_reasoning_effort"], "medium")

    def test_explicit_roles_and_permissions(self) -> None:
        for role, model, effort, sandbox in (
            ("implementation-worker", "gpt-6.2-sol", "high", "workspace-write"),
            ("specification-researcher", "gpt-6.2-sol", "high", "read-only"),
            ("reviewer", "gpt-6.2-sol", "high", "read-only"),
            ("presentation-worker", "gpt-6.1-terra", "medium", "workspace-write"),
            ("verifier", "gpt-6-luna", "high", "workspace-write"),
        ):
            with self.subTest(role=role):
                config = tomllib.loads(
                    (ROOT / f".codex/agents/{role}.toml").read_text(encoding="utf-8")
                )
                self.assertEqual(config["name"], role.replace("-", "_"))
                self.assertEqual(config["model"], model)
                self.assertEqual(config["model_reasoning_effort"], effort)
                self.assertEqual(config["sandbox_mode"], sandbox)
                instructions = config["developer_instructions"]
                self.assertIn("AGENTS.md", instructions)
                self.assertIn("GitHub writes", instructions)
                if role in ("implementation-worker", "presentation-worker", "verifier"):
                    self.assertIn("Integration", instructions)
                    self.assertIn("Architect", instructions)
                    self.assertIn("changed-file formatting, lint, and whitespace", instructions)
                if role == "presentation-worker":
                    for required in (
                        "explicit file ownership",
                        "Escalate architecture, native-format semantics, security, migrations",
                        "Browser and application inspection is read-only",
                        "A Sol reviewer independently checks the original requirements",
                    ):
                        self.assertIn(required, instructions)
                if role == "reviewer":
                    self.assertIn("original user requirements", instructions)
                    self.assertIn("independent expected results", instructions)
                if role == "verifier":
                    self.assertIn(
                        "./scripts/check-all.sh --check when complete offline validation "
                        "is assigned or required.",
                        instructions,
                    )
                    self.assertIn("and full local CI are optional", instructions)
                    self.assertIn(
                        "Escalate complex failure diagnosis to a Sol agent",
                        instructions,
                    )
                    self.assertIn("never run the default formatting gate", instructions)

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
            ],
        )
        flattened = " ".join(instructions.split())
        for required in (
            "The primary manager always uses `gpt-6-sol` with `xhigh` reasoning",
            "Default subagents use `gpt-6.2-sol` with `medium` reasoning",
            "Implementation, specification research, and independent review use "
            "`gpt-6.2-sol` with `high` reasoning",
            "check-only verification uses `gpt-6-luna` with `high` reasoning",
            "Task-specific subagents may use `gpt-6.2-sol`, `gpt-6.1-terra`, or `gpt-6-luna` with "
            "`medium`, `high`, or `xhigh` reasoning",
            "Reserve `gpt-6.2-astra` for very hard tasks. "
            "It supports `medium`, `high`, or `xhigh` reasoning",
            "Use up to eight concurrent subagents plus the primary manager (nine agents in total)",
            "subject to the session's actual runtime limit",
            "Eight is a ceiling, not a target or eight distinct roles",
            "several subagents may use the same role for independent tasks",
            "`agents.max_concurrent_threads_per_session = 8` key counts subagents "
            "and excludes the primary manager",
            "Do not create nested agents to evade the limit",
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
            "/boxferry/blob/main/.codex/agents/integration-worker.toml",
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
            "up to nine concurrent subagents",
            "Nine is a ceiling",
            "does not authorize a merge",
            "Merge only when the user explicitly authorizes",
            "The primary agent owns all Git and GitHub writes",
            "Run the complete scaffold gate below after the final edit",
        ):
            self.assertNotIn(obsolete, flattened)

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
