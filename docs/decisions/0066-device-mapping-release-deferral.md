# ADR 0066: Defer DeviceMappings and retain profile-specific source evidence

Status: accepted release scope for 0.2.0.

[Issue #31](https://github.com/Strukturpiloten/docker-lens/issues/31) excludes
DeviceMappings from 0.2.0 product capability and BoxFerry promotion.
[Issue #344](https://github.com/Strukturpiloten/docker-lens/issues/344) owns
future support. The finite positive proof from [ADR 0047](0047-device-mapping-native-source-proof.md)
continues on every profile where the unchanged request starts. At the original
four-profile checkpoint, both rootful profiles and Debian rootless required it.
[ADR 0070](0070-upstream-profile-qualification.md) limits 0.2.0 qualification to
upstream rootful and rootless. Upstream rootful requires both positive reads.

On upstream rootless Engine 29.8.1, rendering API 1.56, acquisition API 1.49
and daemon UID 1000, both independently configured roles can instead reproduce
the same runtime bind ENOENT on the exact renamed device. Each role must pass
the clean created-state inspection, make its original START request, and
return the pinned runtime error. The CLI must exit 1 and bind the failure
trailer to the held ID. The rendered path must return HTTP 400 over a completed
curl request with the exact error in the closed JSON response. An owned
post-START inspect must independently report the same error, exit 127,
created/nonrunning state, PID zero and zero start and finish timestamps.
An unmatched case fails after normal cleanup. Every successful START must
run the original held-descriptor read and stable-PID checks.

The mandatory reader accepts two distinct private contracts. The existing
positive proof and positive raw field keep their historical shape. The paired
refusal uses `device-mapping-refusal-v1` and the raw outcome
`paired_renamed_device_bind_enoent` within `device_mapping_source`.
The immediate reader and the existing 19-argument emitter independently
bind and validate the proof. Only the closed raw label leaves private
custody. The catalogue and capability admission remain withheld for both
outcomes. This updates the device-specific success requirement in ADR 0047
and the raw disposition in [ADR 0061](0061-resource-logging-raw-source-dispositions.md).

The original 32 selectors, deadlines and cleanup requirements apply.
The observed oracle refusal was from the local comparison fixture. The
pair and exact-candidate hosted runs still require ordinary verification.

The profile boundary follows the pinned Moby START error/status path and
runc's user-namespace device-node bind. The error identifies the attempted
bind and terminal errno. Operand presence in the runtime view remains unproved.
[Moby error translation](https://github.com/moby/moby/blob/464cd50c3d9e92877d56940ea160de6fca7bea23/daemon/errors.go#L106-L175) ·
[Moby START and state](https://github.com/moby/moby/blob/464cd50c3d9e92877d56940ea160de6fca7bea23/daemon/start.go#L100-L120) ·
[runc device bind](https://github.com/opencontainers/runc/blob/8f2685a471d3347a686ad3909783d8aafc6bb208/libcontainer/rootfs_linux.go#L899-L947)
