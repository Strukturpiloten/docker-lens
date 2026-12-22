# ADR 0062: Finite identity and security raw-source projection

Status is test-source implementation. Fresh four-lane qualification and
independent catalogue selection are pending.

[ADR 0068](0068-named-capabilities-private-retirement.md) versions only the
private named-capabilities proof for evaluation. This raw contract and its
finite projected semantics remain unchanged.

The [standalone migration ledger](../standalone-migration-ledger.md) calls for
finite identity and process-security settings with independent effect evidence.
The current raw manifest projects these complete ordered groups once the
mandatory bound proof readers succeed.

| Raw capability | Exact required shapes | Fixture scope |
| --- | --- | --- |
| `ContainerHostname` | `ContainerHostname` | Omitted and explicit CLI/rendered pairs, matching configured and process hostnames. The omission control observes the short container ID. |
| `LinuxCapabilities` | `LinuxCapAdd`, `LinuxCapDrop` | Add-only, drop-only and combined rendered named requests retain the exact configured values and show namespace-local PID1 state consistent with the measured default. |
| `CapAddNetBindService` | `CapAddNetBindService` | The only projected add is `NET_BIND_SERVICE`. |
| `CapDropSysAdmin` | `CapDropSysAdmin` | The only projected drop is `SYS_ADMIN`. |
| `SecurityOptions` | `NoNewPrivilegesEnabled`, `NoNewPrivilegesDisabled` | Authored false paired with forwarding `0` and true paired with forwarding `1`. PID1 and its bound exec child must show matching kernel NoNewPrivs. |
| `Sysctls` | `Sysctls` | The same two coupled cells and common omission control. |
| `SysctlIpv4Forward` | `SysctlIpv4Forward` | `net.ipv4.ip_forward` readback in the owned network namespace, with the same authored pairing. |

Call 22's strict hostname-v2 reader still authenticates hostname and resolver
together. Hostname omission stays distinct from an explicit authored value.
Call 31's separate independent CLI controls establish the causal comparison
for capabilities. The rendered named requests establish configured retention
and the measured namespace-local state. The CLI-only `ALL` controls convey
no rendered grant or host authority.

Call 26 retains omission as an observed baseline with no fixed default bits.
The raw section lists exactly the two authored cells. False with forwarding
`1` and true with forwarding `0` remain unmeasured and withheld. A false
request with inherited kernel true refuses the primary proof. Additional
security options, other sysctls and generic host effects remain withheld.
The independent planner groups do not enforce the pairing by themselves.
Any later catalogue decision must retain this boundary or keep the groups
withheld.

The fixed `finite_identity_security_source` section marks scope as
`raw_source_only` and catalogue status as `unadmitted`. The current raw
schema requires the exact section and complete groups. It retains the existing
hostname and kernel outcomes and projects no private receipt details. Both
Debian lanes have 47 groups and 73 shapes. Both upstream lanes have 49 groups
and 77 shapes. This projection keeps the existing StopSignal group and its
[reviewed grant](0019-reviewed-stop-signal-cohort.md). Historical reviewed
records keep their original schema and identities.

The existing 19-argument emitter, 32-call sequence, strict readers and private
proof protocols remain in use. Fresh exact-candidate all-lane results, artifact
custody and independent review precede any catalogue selection. BoxFerry
authored-intent promotion and target export remain separate migration work.
