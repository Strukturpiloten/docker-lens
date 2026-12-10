# ADR 0059: Resolver raw source projection

Status: test source implementation. Fresh four-lane qualification and reviewed
catalogue selection are pending.

The [standalone migration ledger](../standalone-migration-ledger.md) requires
preserving configured DNS IP addresses and literal extra-host name/address
mappings. The [hostname-v2 contract](../native-hostname-contract.md) already
requires independent CLI and rendered cases for both address families on
Debian 11 and upstream 29.8.1, each rootful and rootless. Its independently bound
private reader checks both pairs, all original hostname cases, stable process
and image identity, exact configured and guest file observations, and cleanup.

After that read, emit `DnsServers` with exactly `DnsIpv4` and `DnsIpv6`, and
`ExtraHosts` with exactly `ExtraHostsIpv4` and `ExtraHostsIpv6`. These entries
use the existing raw capability and shape maps. Any absent, partial, mismatched
or unverified receipt refuses the whole manifest. The shape names are fixed
projection metadata. Guest file contents, configured values, and identities
remain private. The current raw manifest schema requires both ordered groups
on every lane. The reviewed schema root and compiled catalogue retain their
existing definitions and records.

This updates only the raw-map withholding decision in [ADR 0046](0046-hostname-resolver-source-proof-v2.md)
and the current raw counts that followed [ADR 0058](0058-disabled-health-raw-source-projection.md).
It keeps the original mandatory roster, all existing commands and timers, private
schema 2, the immediate and emitter reader interfaces, and the public hostname-v1
result. The current raw matrix has 38 groups and 62 shapes on Debian and 40 groups
and 66 shapes on upstream. Earlier artifacts keep their original interpretation.

These are isolated singleton configured-file cases. They establish neither DNS
lookups nor IPv6 connectivity. The typed renderer takes literal addresses. DNS
search and options are observed source fields without a target renderer field,
and symbolic `host-gateway` exceeds the literal extra-host contract. None of
these adjacent forms is admitted by this projection. Fresh exact-candidate
native success, whole-lane cleanup, source and artifact authentication, and
independent review are required before catalogue or downstream acceptance.
