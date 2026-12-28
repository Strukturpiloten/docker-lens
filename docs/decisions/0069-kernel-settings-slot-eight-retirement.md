# ADR 0069: Kernel settings slot 8 retirement comparison

This private `kernel-settings-v4` successor to
[ADR 0067](0067-kernel-settings-seven-six-one.md) is authorized for evaluation.
It asks whether slot 8 must still be present for the observed slot 13 START
refusal to recur. The [earlier outcome](https://github.com/Strukturpiloten/docker-lens/issues/354#issuecomment-7907535086)
and [qualification decision](https://github.com/Strukturpiloten/docker-lens/issues/31#issuecomment-7907806280)
keep native qualification blocked. The original Debian 11 rootless rendered
`forward_one_only` slot 13 START expected 204 and returned 500 after capture B
and verified slot 7 retirement. Its resource wording did not identify an
enforcing resource, limit, errno or cause. A matching bound refusal after positive
slot 8 continuity and both verified retirements shows that slot 8's continued
residence at that START was unnecessary for that occurrence. A passing START
leaves necessity and cause open because timing and prior Work change. A different
failure before that START is inconclusive and any separate failure stays blocking.

## Schedule and custody

Keep all 14 original IDs, effects, programs and captures A `[0..6]`, B `[7..12]`
and C `[13]`. After B and verified retirement of 7, perform the original exact
slot 8 continuity read against its acquisition and owned running generation.
It verifies full ID, owner, image, state, command, settings, bridge, positive PID
and StartedAt. Then verify slot 8 retirement using the same nine-call Work proof.
Both retirements and the positive read precede every slot 13 operation. Retain
exact slot 6 throughout. After C read slots 6, 9, 10, 11 and 12 in that order.
Successful terminal removal covers 6, 9, 10, 11, 12 and 13.

All seven CLI/rendered pairs continue to run together. Slot 8 no longer runs
with slot 13 and its witness ends after slot 7 retirement instead of after C.
All other v3 fixture overlaps remain. All 14 full container IDs stay registered
throughout the run. Reuse and aliases against other slots or the outer ID are
refused. Only the attempted flag and live namespace reservations for a retired
slot may clear after verified Work retirement. A released namespace identity may
recur only when distinct from every still-live same-kind identity and the outer
namespace. A failed early read leaves slot 8 in the actual terminal cleanup
roster. An uncertain retirement keeps its attempted flag and reservation and
uses the existing bound outer handoff without repeated inner deletion. The
six-slot success bound does not restrict larger failure rosters. Preserve the
first failure and all existing proof and cleanup gates.

## Private receipt and limits

The fixed `kernel-settings-v4.json` has schema 4 and contract
`kernel-settings-v4`. There is no v3 fallback. Held-file custody and the 16 KiB
limit remain. Each acquisition is a lossless 14-element array in this order
`selected_ids`, `api`, `daemon_mode_evidence`, `reserved_calls`,
`reserved_body_bytes`, `actual_requests`, `actual_body_bytes`, `started_ns`,
`elapsed_ns`, `elapsed_limit_ns`, `max_response_bytes`, `actual_expansions`,
`joined_ids_sha256`, `bridge_id`. Named fields remain internal and every
existing acquisition, digest, bridge and timing check remains mandatory.

The `retirement` array has three `[calls, bytes, started_ns, finished_ns]` rows
for scopes 0–5, 7 and 8. Their actual call counts are 54, 9 and 9. The first continuity
row is `[8, acquired_pid, acquired_started_at, observed_pid, observed_started_at,
read_started_ns, checked_ns]`. The five later rows use `[slot, acquired_pid,
acquired_started_at, observed_pid, observed_started_at, checked_ns]` for slots
6, 9, 10, 11 and 12 in that order. `continuity.bytes` is
`[early_slot8_bytes, aggregate_five_late_bytes]`. Both actual ordinary charges
are independently bounded and counted once. The read starts before the exact
slot 8 I/O and ends after the complete successful response is joined to its
original B generation. `continuity.slot13_open_ns` follows the successful custody
gate and precedes its first fresh-name lookup. One monotonic origin enforces
`B.end <= retire7.start < retire7.finish <= read8.start < read8.checked <=
retire8.start < retire8.finish <= slot13_open_ns < effect13.complete < C.start`.
The five later checks occur at or after C completion, strictly ascending within
Work. The producer binds actual
responses to IDs. Both independent read paths validate the closed receipt and
the emitter rereads it under independently supplied context.

Nine cleanup calls move into Work. Ten calls occur earlier than slot 13 because
the existing slot 8 read also moves earlier. Work retirement uses 72 calls and
successful terminal cleanup uses 54. Acquisitions retain 23 actual exchanges,
32 reserved requests and their existing body and time bounds. The original
112/46/22 phase windows within 180 seconds and ordinary, cleanup and aggregate
limits remain unchanged. Every operation admits its full body and stream envelope
before I/O and reconciles actual bounded charges afterward. Pending final-read
room and the original cleanup reserves remain held. Admission refuses insufficient
room. Full worst-case retirement envelopes do not establish fit.
Actual Work time and byte room remain unmeasured.

The private `kernel_settings_slot8_continuity` marker is emitted only after the
joined read. The retire marker denotes entry only. Slot 8 retirement must commit
before the final effects marker or any slot 13 operation. Both original START
and wait projection require this v4 prefix, with earlier slots and private output
scope intact. No public diagnostic payload is added. Current raw provenance
uses `kernel_settings_contract` value `kernel-settings-v4` atomically with the
current raw schema and exact tests. Raw scope, catalogue and admission remain
unchanged. Historical receipts retain their version-matched schemas. Independent
review, fresh signed
ADR 0023 authority, complete exact-candidate gates and separate approval for one
four-profile hosted comparison remain required.
