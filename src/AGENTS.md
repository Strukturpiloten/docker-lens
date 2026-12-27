# Rust source guidance

The [root guidance](../AGENTS.md) remains authoritative. Keep DockerLens product libraries
independent of BoxFerry, and preserve the inert planning and rendering boundary described in
[architecture](../docs/architecture.md) and the [crate API](lib.rs). Native admission requires
reviewed evidence for the exact candidate; offline tests alone do not establish compatibility.
Preserve native evidence and cleanup requirements in [verification](../docs/verification.md).
Run applicable changed-file formatting, lint, and whitespace checks after final edits.
Follow the [release qualification](../docs/releasing.md#qualify-the-release-candidate) when applicable.
