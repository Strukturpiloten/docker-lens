# Script guidance

The [root guidance](../AGENTS.md) remains authoritative. For Python, use pinned shared `uv`, Ruff and ty through
`scripts/validation-plan.py`; avoid local version inventories. Preserve the Bash native harness, its fixed qualified images, admission,
evidence and cleanup. [BoxFerry ADR 0079](https://github.com/Strukturpiloten/boxferry/blob/fcb5770179d3260f3c6bd9ef243d3eb827cbeebe/docs/decisions/0079-native-test-runtime-selection.md) sets the hosted Docker and local Podman policy.
This product uses rootful outer Podman locally and verifies rootful outer Docker in admitted hosted jobs.
See [the native outer runtime](../docs/native-outer-runtime.md).
Fresh exact-candidate native qualification remains required.
Run applicable changed-file formatting, lint, and whitespace checks for an ordinary PR.
Keep explicitly required task, API, native, and release checks. See
[shared automation](../docs/shared-automation.md) and [verification](../docs/verification.md).
