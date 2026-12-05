# ADR 0063: Exercise independently authored init and read-only rootfs

Status is test-source implementation for #30. Fresh exact four-lane
qualification and separately reviewed catalogue selection remain pending.

The planner accepts independently authored `ContainerSettings::init` and
`read_only_rootfs`. The neutral Service permits the same independence.
[ADR 0057](0057-lifecycle-raw-source-projection.md) used three diagonal cells
for these two fields. Extend invocation 18 to the full omitted/false/true
matrix under one borrowed-image and outer cleanup owner. Preserve the three
diagonal pairs and give every new cell a CLI and rendered slot. The CLI
spells each flag independently and the rendered POST must match its separate
literal oracle, including each omitted key.

The worker's observed PID and PPID establish only PID 1 indirection.
The harmless canary outside mounts must round-trip on writable rootfs.
On read-only rootfs the same write must specifically report EROFS and leave
no file. These are local effects within each owned container, with exact
image/configuration, same-start/live readback and two absence rounds. Signal
forwarding, reaping, other images and broader filesystem behavior remain
outside the proof.

All 18 slots use the same test and deadline. At most 11 await terminal
cleanup. The first seven are retired after observation using the inherited
owner/name/ID/removal and absence checks. Their 63 calls belong to ordinary
work and retain the cleanup per-stream envelopes. No name or ID is reused.
An uncertain retirement goes directly to the bound outer teardown owner.
The remaining 99 terminal cleanup calls fit the original 100-call reserve.
There is no second deadline, counter reset or retry. Final borrowed image and
outer identity reads retain reserved time and ordinary call and byte capacity.
The held reader checks all 18 observations and the retirement interval against
one monotonic Work origin. It checks the completed Work, cleanup and final
authentication windows against the original remaining deadline. The Engine UTC
observations must also remain ordered and fit within measured Work. They do
not convert the local offsets into Engine timestamps. The final time in the
receipt ends after authentication, and publication checks the same real cutoff
separately.

Require the new private `runtime-filesystem-v2.json` before advancing to
invocation 19 and again in the aggregate emitter. The current raw manifest
identifies the independent matrix. This decision amends only ADR 0057's
runtime-filesystem source scope. The 32 native invocations, logical shapes,
historical receipts and compiled catalogue remain unchanged. Actual timing,
captured bytes, full lane cleanup, four-lane qualification and independent
review are required before any later catalogue decision.
