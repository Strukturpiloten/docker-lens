# ADR 0070: Upstream native qualification profiles

[DockerLens #467](https://github.com/Strukturpiloten/docker-lens/issues/467)
retires Debian 11 Engine 20.10.5 rootful and rootless from active profile
selection and qualification. The active profiles are exact upstream Engine
29.8.1 rootful and rootless. API negotiation and decoding are unchanged, including the 1.41 minimum. Active
reviewed target selection is limited to the two upstream identities. Historical Debian
records, decisions and failed or passed runs remain readable with their original
scope. They do not qualify a changed candidate.

Each active profile must pass all 19 selectors in the 0.1.0 baseline or all
32 in the 0.2.0 product, mandatory independent readers and whole-lane cleanup.
Missing, incomplete or failed profile evidence fails the aggregate. Trusted admission, exact candidate,
complete, package and published API gates remain separate. Existing negative
controls, resource limits and cleanup remain mandatory. No checked definition
or historical result grants compatibility.

For the 0.2.0 product, `DeviceMappings` remains withheld. Both positive
upstream rootful selector 29 reads remain required. Upstream rootless requires
both positive reads or the exact paired ENOENT refusal under
[issue #344](https://github.com/Strukturpiloten/docker-lens/issues/344). No
other refusal is accepted. Only the upstream 32 MiB fixture case in
[issue #312](https://github.com/Strukturpiloten/docker-lens/issues/312) is
deferred. Selector 30 still requires independent CLI and rendered omission,
finite 64 MiB and zero controls, including the supervised 64 MiB OOM proof and
reader. PIDs coverage and verified cleanup remain mandatory.
Exact-pair BoxFerry core and all six application rehearsals remain required.
Publication remains a separate maintainer decision. This policy does not claim
a pass, qualification or application acceptance.
