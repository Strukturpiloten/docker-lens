# ADR 0065. Verified zero-offset clocks for PIDs source conformance

Status: Proposed.

This decision updates only the time namespace clause of [ADR 0040](0040-pids-runtime-source-session.md). The default rootless guest can create private time namespaces for the six measured workers. Test 27 may use those namespaces if the reader and every actual deadline consumer establish zero monotonic and boottime offsets. The original host owner, supervisor, outer-init and daemon same-object checks remain mandatory.

The root reader checks its own actual procfs offset record before confirming the authenticated runtime. The fixed controller and PID-1 worker executable check their own procfs clock evidence before the first local comparison to the original absolute host deadline. These bounded startup reads live under the existing host-owned timeouts. Neither an unverified local clock nor a renewed interval authorizes startup.

Worker-only discovery holds each candidate's active time namespace alongside its original process descriptors. Candidate clock identity neither selects nor filters a role. Both complete typed passes, original PID and cgroup authentication, actual Engine inspections and ambiguous-match refusal remain mandatory. After the two-pass lease has selected the six exact roles, the root reader independently checks their kernel offsets before measurement. Each offset read holds and reopens the active and for-children namespaces because Linux reports the for-children offsets. Both must match the held active identity. The selected role retains its active namespace descriptor through every original process recheck and accounted task sample.

The narrow supported case is a complete stable pair of canonical zero offset rows. Missing, malformed, unstable, split or nonzero evidence refuses. The reader uses its own unchanged clock for procfs start ticks. No cross-reader coordinate or deadline conversion is authorized.

The original external source pair reserves 910 requested bytes and 14 reads for the seven guest startup checks before launch. The fixed guest probe also bounds its own opens and metadata operations. The independent root probes charge the original source and descriptor ledgers before I/O. Original ceilings, cleanup reserves, native proof schema and ordinary independent proof review stay in force. Actual local enforcement, ancestor counters, fork outcomes, release and reuse, all six acquisitions and cleanup remain required. Fresh exact-candidate native qualification is pending.
