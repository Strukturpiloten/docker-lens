# ADR 0064: Exercise independently authored kernel settings

Historical v2 decision for #30. [ADR 0067](0067-kernel-settings-seven-six-one.md)
supersedes its capture and retirement schedule for private v3 source.

Status was test-source implementation for #30. Fresh four-lane
qualification and separately reviewed catalogue selection remain pending.

The planner and neutral Service represent NoNewPrivileges and the supported
`net.ipv4.ip_forward` setting independently. Retain the three diagonal
cases from [ADR 0062](0062-finite-identity-security-raw-source-projection.md).
Invocation 26 now also checks explicit false/true with Sysctls omitted and
explicit forwarding 0/1 with SecurityOpt omitted. Independent CLI flags
and plain literal Engine requests keep each absent key omitted.

The effects have the same finite scope as the earlier diagonal proof. Read
NoNewPrivs from the actual PID 1 and bound exec child, and read the private
fixture network namespace's IPv4 forwarding value from the same observation
sequence. Require equality to the authored setting and separately retain any
ordinary observed value for the omitted field. No host configuration or
privilege probe enters the contract.

All 14 slots keep the original owner, deadline and cleanup operations.
Retire the original six after their exact acquired batch and before opening
the remaining eight. Uncertain retirement delegates to the original outer
owner. Work, terminal cleanup and final proofs share the original aggregate
budgets. The per-batch and whole-owner limits are documented in the
[kernel settings contract](../native-kernel-settings-contract.md).

The new closed receipt and public raw projection cannot be read as a
historical diagonal-only outcome. Historical catalogue and evidence remain
unchanged. Current finite raw groups still carry no compiled admission.

## Capture partition correction

The eight-expansion limit includes container and related-network inspections.
The current proof captures seven IDs on each side of the original six-fixture
retirement. The first independent CLI fixture stays live across retirement and
its namespace identities remain reserved in the second phase. The cleanup
ranges, total calls, bytes, deadlines and private transport limits retain their
original bounds. This supersedes the earlier capture scheduling sentence and
preserves the cases, effect checks and raw outcome scope.
