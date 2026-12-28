# ADR 0067: Kernel settings capture and retirement schedule

The current candidate implements this schedule for private evaluation.
Qualified adoption remains pending. The
[DockerLens #354 decision](https://github.com/Strukturpiloten/docker-lens/issues/354#issuecomment-7881319527)
authorizes evaluation only.
This decision supersedes only the capture partition and retirement schedule of
[ADR 0064](0064-independent-kernel-settings-source.md) for a successor private
proof. ADR 0064 and its v2 source and evidence remain historical. The versioned
successor source requires fresh qualification. The private schema, producer and
readers change together as `kernel-settings-v3`. Private
`kernel-settings-v3.json` uses `schema_version` 3. The existing public
`kernel_settings_contract` value changes to `kernel-settings-v3`, while the
public raw scope and eligibility remain unchanged.

## Reason and limits of evidence

The v2 seven/seven schedule keeps eight fixtures live for the final effect.
The successor reduces the peak to seven. In a bounded stock upstream-rootless
observation on outer Podman, START succeeded for the eighth fixture and its
subsequent observation failed. An authenticated 168-task UID slice recorded 41
local enforcement increments in the interval enclosing that failure and none
in the START interval. Those increments cannot be attributed to individual
requests or processes, do not prove a cause or task deficit, and do not explain
earlier START failures. The
[hosted upstream-rootless run](https://github.com/Strukturpiloten/docker-lens/actions/runs/50573978790/job/156059890313)
failed at the original final START and has no corresponding controller
observation. The [#31 reassessment](https://github.com/Strukturpiloten/docker-lens/issues/31#issuecomment-7881323282)
retains the attribution limits. Neither result qualifies this candidate or
proves this schedule will fit on any profile or backend.

## Successor contract

Keep the original order and effects through slot 12 and keep the exact slot 6
live throughout. Capture and decode actual selected IDs in ordered groups
`[0..6]`, `[7..12]`, and `[13]`. After the first capture, retire slots 0
through 5 using the existing exact work-retirement proof. After the second,
retire only slot 7 and verify that retirement before CREATE of slot 13.
Slots 6 and 8 through 12 remain live for slot 13. After the third capture,
inspect exact IDs 6, 8, 9, 10, 11 and 12 in that order. Terminally remove slots 6 and 8 through 13.

Slots 7 and 13 no longer run together. Every other previously concurrent pair
still runs together. Each CLI/rendered role pair runs together, including 6/7
and 12/13. All 14 original effects and bindings remain mandatory, including actual
PID 1, exec-child and root corroboration, exact acquire/decode joins, and the
same bridge and context. Direct observations, all three captures and all six
continuity reads bind the same bridge. The final snapshots do not contain that
inner bridge field. Keep all registered IDs for alias and cleanup guards.
Retain namespace reservations until exact verified retirement, including the
slot 6 carry. A reused value is eligible only after its former fixture's verified
retirement and must still differ from every live fixture and the outer namespace.
Uncertain retirement refuses and hands off to the existing owner. It must not
release reservations or mask the first failure.

Every fixture binds a positive Engine PID and a strictly positive valid UTC
StartedAt generation across running and stable inspections and its original
acquisition. The producer binds each actual acquisition response to its exact
ID. After capture 3, it checks six later exact-ID responses against the original
acquired live generation and the full owned running, command, settings and
bridge state. The independent reader compares the fixed ordered generation
pairs and timings and recomputes the ID digest. The original acquisition and
later reads bracket slot 13 and its capture. A failed witness is a Work failure.
The original terminal cleanup remains unconditional.

The compact private receipt uses six implicit-order five-element continuity
rows and one aggregate actual byte delta. Shared fixed acquisition route, decode
and body metadata appear once in `acquisition_limits`, while each capture
independently enforces them. The 16 KiB private receipt bound is unchanged.

The three real independent captures use 23 exchanges and expansion counts
8, 7 and 2. Their nonrefundable request reservations are 16, 10 and 6,
totaling the existing 32.
Each performs its own version, info and related-bridge observations. Reconcile
validated actual body bytes after each nonfinal capture and forward only the
remaining shared 512 KiB and ten seconds. The full 512 KiB acquisition body
reservation stays charged. Preserve the 128 KiB per-body and
remaining-byte limits, framing and eight-expansion ceiling. All other request,
body, output, cleanup and elapsed caps remain unchanged. Preserve authenticated
final reads, strict first-failure and handoff behavior, and immediate independent
reader plus emitter revalidation. Both readers independently enforce the ordered receipt, retirement boundary,
carry continuity and budget accounting.

Seven successful Work retirements and seven successful terminal removals each
charge 63 cleanup calls to their respective ledgers.
Including the six continuity reads, ordinary calls are 211 upstream and 212
Debian on Podman, and 213 upstream and 214 Debian on Docker. Terminal cleanup
adds 63 calls.
The existing 180-second owner bound, Work cutoffs, terminal and final-read
reservations, and ordinary, cleanup and aggregate ledgers remain in force.
Full response and stream envelopes must be admitted before each I/O and actual
bytes reconciled afterward. The six continuity reads use the same ordinary
per-I/O admission. Their aggregate actual byte delta is counted once in that
ledger and is not an additional reservation.
The conservative sum of full acquisition and Work-retirement envelopes can
exceed available pre-final headroom. The implementation refuses insufficient
headroom or remaining time without transferring charges or borrowing cleanup reserves.
No byte, time or task-capacity fit follows from call arithmetic.

## Evaluation and scope

Review the producer, versioned schema and both readers together. Exercise refusal
of wrong or missing IDs or bridge, retired-resource reopening, premature reuse,
aliases against slot 6, another live fixture or the outer namespace, lost carry,
uncertain removal, and body, call and time boundary violations on both backends.
Preserve the stock profiles, policies, pins and all original effects. The design
covers all four profiles and both outer backends. Actual fit, effects and verified
cleanup remain to be demonstrated. Source controls and this decision are not
native execution. Fresh exact-candidate complete and four-profile native gates,
independent review and existing downstream acceptance remain separate. No
compatibility, capability, catalogue, release or application claim follows.
