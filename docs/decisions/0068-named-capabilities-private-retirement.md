# ADR 0068: Private named-capabilities retirement experiment

Implementation of this test-only schedule is approved for private evaluation.
The comparison excludes temporary diagnostic source. It is not a catalogue
selection or qualified adoption. The [experiment record](https://github.com/Strukturpiloten/docker-lens/issues/354#issuecomment-7887846794)
and [qualification decision](https://github.com/Strukturpiloten/docker-lens/issues/31#issuecomment-7887847212)
do not establish the cause of the earlier failure or show that this schedule fits.
This decision versions the private schedule, accounting and receipt validation
described in [ADR 0049](0049-named-capabilities-native-source-proof.md). Its
original role observations and public raw contract remain intact.

## Schedule and custody

Complete slots 0 through 6 in their original order, including each effect and
running-after check. Retire only slots 1 through 4 in order before any slot 7
operation, including its fresh-name lookup. Keep slots 0, 5 and 6 until terminal
cleanup. Complete slots 7 through 10 in their original order. This schedule has
at most seven running holders. It does not assert simultaneous cross-role
sampling, task counts or immediate task release.

Each retirement requires the original exact name and ID ownership checks, a
204 deletion and immediate ID and name 404 results. Retain every attempted ID
and liability. Terminal cleanup removes the seven remaining slots and completes
two full ordered ID and name absence rounds for every attempted slot, including
retired slots. Unknown IDs, uncertain deletion, cancellation or failed custody
remain nonpositive and use the original bound outer handoff without retrying an
uncertain removal. Preserve the first failure and unconditional cleanup rules.
All eleven original role effects, authored requests, exact full IDs, context,
privileges and comparisons remain required. No cross-role PID, namespace,
inode, liveness or timestamp policy is added.

## Private proof and limits

The private `named-capabilities-v2.json` uses schema 2 and contract
`named-capabilities-v2`, under the existing 64 KiB held-file custody. The
mandatory independent reader runs before logging32 and the emitter rereads it.
The reader returns exactly the typed v2 contract, empty capability admission and
false catalogue admission. The original raw witness header remains
`named-capabilities-v1`, as does the public raw outcome contract under
[ADR 0062](0062-finite-identity-security-raw-source-projection.md). Public raw
scope, schema, eligibility and historical evidence remain unchanged.

Raw witnesses require exactly 16 rows and one final literal LF. CR and alternate
line separators are refused. Full IDs remain distinct, and the lowercase
12-hex observed prefixes of all eleven IDs, including retired IDs, must be
pairwise distinct for in-run witness attribution. Each observe capture must
cover the UTF-8 byte length of its exact retained witness, and aggregate small
captures must cover the sum of those lengths. Original absolute timestamp
acceptance remains intact. The private receipt binds the ordered role and
retirement records, actual captured bytes and monotonic phase offsets to one
origin. The reader validates the recorded chronology and accounting, without
claiming independent live sampling.

The four Work retirements debit 20 ordinary calls and successful terminal
cleanup costs 79 calls. All 99 disposal operations remain accounted once.
Use the existing borrowed-owner phases for this selector only. At the full
deadline they allocate up to 112 seconds before cleanup, 46 for terminal cleanup
and 22 for final work. One inherited deadline applies and an earlier inherited
deadline wins. The final phase starts only after verified terminal charges,
using their measured deltas once for ordinary admission. Ordinary elapsed is
total elapsed minus that same terminal interval, counted once. Original limits
remain 134 seconds ordinary, 46 for cleanup and 180 overall, with no reset.
Unlike the earlier post-cleanup ordinary launch limit, the final phase has its
own allocation. This tightens pre-cleanup time and does not
prove actual byte or elapsed fit. Existing per-I/O admission, total budgets,
initial acquisition, first-failure and outer cleanup bounds remain in force.

A separate upstream-rootless diagnostic observed the ninth CLI START process
exit 1 during reported `oci_create`, with five local enforcement increments on
the authenticated 168-task UID slice in the enclosing interval. It does not
identify their actor, establish the failure cause or qualify this one-comparison
experiment. Fresh exact-candidate complete checks, independent review, four-profile native execution with measured fit and
verified cleanup, and existing downstream acceptance remain required. No
capability, compatibility, release or application claim follows.
