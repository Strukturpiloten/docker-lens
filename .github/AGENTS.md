# Workflow guidance

The [root guidance](../AGENTS.md) remains authoritative. Bind workflow refs, manifest inputs, checkouts and presets to one reviewed immutable source;
follow [shared automation](../docs/shared-automation.md) and trusted admission rules.
Preserve complete gates and the user-selected fixed qualified images.
[BoxFerry ADR 0079](https://github.com/Strukturpiloten/boxferry/blob/fcb5770179d3260f3c6bd9ef243d3eb827cbeebe/docs/decisions/0079-native-test-runtime-selection.md) sets the hosted Docker and local Podman policy.
This baseline still uses rootful outer Podman locally and in hosted jobs.
Docker #127/#128 and BoxFerry #469 track the pending hosted rollout.
Fresh exact-candidate native qualification remains required.
Preserve native admission, evidence and cleanup. Follow the root standing authorization for
eligible protected merges that trigger existing automatic Website or documentation publication.
Route owner-reserved actions through the Architect. See [release guidance](../docs/releasing.md).
