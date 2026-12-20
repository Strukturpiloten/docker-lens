"""Exercise exact selector 6 failure projection through the ordinary wrapper."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "live_network_render_matches_engine"
SELECTED = f"native_network_tests::{NAME}"
PHASE = "DOCKERLENS_NATIVE_RICH: phase="
PRIMARY = "DOCKERLENS_NATIVE_RICH_PRIMARY:"
CLEANUP = "DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP:"
DELETE = "DOCKERLENS_NATIVE_DELETE_DETAIL:"
DELETE_SITE = "origin=role role=rendered operation=delete slot=server"
DELETE_LATCH = f"{CLEANUP} {DELETE_SITE}"
DROP = "DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup_unverified"
PRIVATE = "PRIVATE_RICH_DIAGNOSTIC_CANARY"
FAILURE = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 2 filtered out;"
SUCCESS = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;"
PHASES = ["context", "oracle", "oracle_cleanup", "rendered", "rendered_cleanup", "final"]
SITES = ("native_network_rich_tests", "native_network_attachment_tests")
RICH_SOURCE = Path("src") / f"{SITES[0]}.rs"
ASSERTION_LINE = next(
    number
    for number, line in enumerate((ROOT / RICH_SOURCE).read_text().splitlines(), 1)
    if line == "    assert_eq!(unique.len(), 4);"
)
DROP_ROW = f"{CLEANUP} origin=drop role=oracle operation=delete slot=ordinary_network"
ROLE_ROW = f"{CLEANUP} origin=role role=oracle operation=status slot=primary_network"
DNS_START = "DOCKERLENS_NATIVE_CHECK: network_isolation_edge_dns"
DNS_STAGE = DNS_START + "_cli_resolver"
DNS_CHILD = "DOCKERLENS_NATIVE_DNS_CHILD:"
DNS_PEER = "DOCKERLENS_NATIVE_DNS_PEER:"
DNS_TRANSPORT = "DOCKERLENS_NATIVE_DNS_TRANSPORT:"
DNS_DAEMON = "DOCKERLENS_NATIVE_DNS_DAEMON:"
DNS_JOURNAL = "DOCKERLENS_NATIVE_DNS_JOURNAL:"
DNS_CAUSE = "DOCKERLENS_NATIVE_DNS_CAUSE:"
DNS_DIAG = (
    "DOCKERLENS_NATIVE_DNS_DIAG: peer=ready resolver=embedded_plain default_a=fail "
    "explicit_a=fail dotted_a=fail name_http=fail ip_http=pass edge_app=fail cleanup=pass"
)
DNS_CLEANUP = "DOCKERLENS_NATIVE_CHECK: network_isolation_cleanup_unverified"


def panic(source=SITES[0], line=ASSERTION_LINE, selected=SELECTED, column=5):
    return f"thread '{selected}' (12345) panicked at src/{source}.rs:{line}:{column}:"


def transcript(body, *, direct=(), captured=True, serial=False, name=NAME):
    selected = f"native_network_tests::{name}"
    prefix = f"test {selected} ... "
    start = ["", "running 1 test", ""]
    middle = [*direct] if captured else [*body, *direct]
    if serial:
        # In a serial run a direct write (or the uncaptured first marker) can
        # share the selected test prefix, then FAILED has no prefix.
        if not middle:
            middle = [""]
        middle[0] = prefix + middle[0]
        middle.append("FAILED")
    else:
        middle.append(prefix + "FAILED")
    middle.extend(["", "failures:", ""])
    if captured:
        middle.extend([f"---- {selected} stdout ----", *body])
    return "\n".join(
        [
            *start,
            *middle,
            "",
            "failures:",
            f"    {selected}",
            "",
            FAILURE,
            "",
            "error: test failed, to rerun pass `--lib`",
            "",
        ]
    )


class RichNetworkDiagnosticTests(unittest.TestCase):
    def test_rust_marks_the_actual_work_and_cleanup_boundaries(self):
        source = (ROOT / "src/native_network_rich_tests.rs").read_text()
        role = source.split("fn role(", 1)[1].split("pub(crate) fn verify()", 1)[0]
        self.assertLess(
            role.index("DOCKERLENS_NATIVE_RICH: phase={role}_cleanup"),
            role.index("run.cleanup(CleanupOrigin::Role)"),
        )
        verify = source.split("pub(crate) fn verify()", 1)[1].split("#[test]", 1)[0]
        boundary = (
            "phase=context",
            "Run::new_for(true)",
            "phase=oracle",
            'role(&mut run, "oracle")',
            "phase=rendered",
            'role(&mut run, "rendered")',
            "phase=final",
            "publish(&run.path",
        )
        indices = [verify.index(item) for item in boundary]
        self.assertEqual(indices, sorted(indices))

    def replay(
        self, data, *, name=NAME, status=101, required=(), source=ROOT, timeout=15,
        families=(PRIMARY, CLEANUP, DELETE), context=None,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            scratch = Path(temporary)
            captures = scratch / "captures"
            captures.mkdir()
            raw = scratch / "raw"
            raw.write_bytes(data.encode() if isinstance(data, str) else data)
            cargo = scratch / "cargo"
            cargo.write_text("""#!/usr/bin/env python3
import os, sys
from pathlib import Path
selected = os.environ["RICH_CONTROL_TEST"]
if "--list" in sys.argv:
    print(selected + ": test")
else:
    assert "--exact" in sys.argv and selected == sys.argv[-1]
    sys.stdout.buffer.write(Path(os.environ["RICH_CONTROL_RAW"]).read_bytes())
    raise SystemExit(int(os.environ["RICH_CONTROL_STATUS"]))
""")
            cargo.chmod(0o700)
            env = dict(
                os.environ,
                PATH=f"{scratch}{os.pathsep}{os.environ['PATH']}",
                TMPDIR=str(captures),
                RICH_CONTROL_TEST=f"native_network_tests::{name}",
                RICH_CONTROL_RAW=str(raw),
                RICH_CONTROL_STATUS=str(status),
            )
            if context is not None:
                env.update(context)
            result = subprocess.run(
                [source / "scripts/run-exact-native-test.sh", "native_network", name],
                cwd=source,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            self.assertFalse(list(captures.iterdir()))
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        if status:
            self.assertEqual(result.returncode, 1)
            self.assertIn(
                f"required native test native_network::{name} failed (exit {status})", result.stderr
            )
            self.assertNotIn("required native test passed:", result.stdout + result.stderr)
        else:
            self.assertEqual(result.returncode, 0)
            self.assertEqual(
                result.stdout, f"required native test passed: native_network::{name}\n"
            )
        for line in required:
            self.assertIn(line, result.stderr.splitlines())
        return [row for row in result.stderr.splitlines() if row.startswith(families)]

    def test_dns_detail_keeps_the_owned_failure_and_separate_cleanup(self):
        for outcome in ("read_refused", "datagram_seen_unverified"):
            child = (
                f"{DNS_CHILD} stage=cli_resolver termination=exit status=1 capture=complete "
                f"phase=unknown class={outcome}"
            )
            cause = f"{DNS_CAUSE} cause={outcome}"
            peer = f"{DNS_PEER} dotted_a={outcome}"
            for captured in (True, False):
                with self.subTest(outcome=outcome, captured=captured):
                    raw = transcript(
                        [DNS_START, DNS_STAGE, child, peer, DNS_DIAG, cause, "",
                         panic("native_network_tests", 6508),
                         "edge-side peer must resolve edge-only alias to its inspected IPv4",
                         PRIVATE, DNS_CLEANUP],
                        captured=captured,
                    )
                    self.assertEqual(
                        self.replay(raw, required=(DNS_STAGE, DNS_CLEANUP, DNS_DIAG, FAILURE),
                                    families=(DNS_CAUSE, DNS_CHILD, DNS_PEER)),
                        [cause, child, peer],
                    )

    def test_dns_transport_keeps_original_refusal_and_cleanup(self):
        scope = {
            "NATIVE_OUTER_ENGINE": "docker",
            "NATIVE_LANE": "debian11-rootless",
            "NATIVE_DOCKER_PACKAGE": "20.10.5+dfsg1-1+deb11u2",
        }
        source = (ROOT / "src/native_network_tests.rs").read_text().splitlines()
        failure = next(i for i, line in enumerate(source) if "edge_dns_outcome.is_ok()," in line)
        child = (
            f"{DNS_CHILD} stage=cli_resolver termination=exit status=1 capture=complete "
            "phase=unknown class=lookup_unreachable"
        )
        cause = f"{DNS_CAUSE} cause=lookup_unreachable"
        peer = f"{DNS_PEER} dotted_a=read_refused"
        panic_row = panic("native_network_tests", failure)
        payload = "edge-side peer must resolve edge-only alias to its inspected IPv4"
        def body(*extra):
            return [DNS_START, DNS_STAGE, child, *extra, peer, DNS_DIAG, cause, "",
                    panic_row, payload, PRIVATE, DNS_CLEANUP]

        families = (DNS_CAUSE, DNS_CHILD, DNS_PEER, DNS_TRANSPORT, DNS_DAEMON)
        required = (DNS_STAGE, DNS_CLEANUP, DNS_DIAG, FAILURE)
        journal = f"{DNS_DAEMON} peer=diagnostic startup=udp_bind"
        no_server = f"{DNS_PEER} dotted_a=no_server"
        for captured in (True, False):
            with self.subTest(captured=captured, journal=True):
                raw = transcript(body(journal), captured=captured)
                self.assertEqual(self.replay(raw, required=required, families=families, context=scope),
                                 [cause, child, peer])
                self.assertEqual(
                    self.replay(raw.replace(peer, no_server), required=required,
                                families=families, context=scope),
                    [cause, child, no_server, journal],
                )
        for captured in (True, False):
            for outcome in ("no_udp_listener", "direct_a_match", "inconclusive"):
                with self.subTest(captured=captured, outcome=outcome):
                    observation = f"{DNS_TRANSPORT} peer=diagnostic result={outcome}"
                    raw = transcript(body(observation), captured=captured)
                    self.assertEqual(self.replay(raw, required=required, families=families,
                                                 context=scope), [cause, child, peer, observation])
        typed = f"{DNS_TRANSPORT} peer=diagnostic result=direct_a_match"
        refused_child = child.replace("lookup_unreachable", "read_refused")
        refused_cause = cause.replace("lookup_unreachable", "read_refused")
        unknown_child = child.replace("lookup_unreachable", "unknown")
        for captured in (True, False):
            alternate = transcript(body(typed), captured=captured)
            double = alternate.replace(child, refused_child).replace(cause, refused_cause)
            for label, sample, expected in (
                ("double refusal", double, [refused_cause, refused_child, peer]),
                ("double refusal without cause", double.replace(refused_cause + "\n", ""), [unknown_child, peer]),
                ("contradictory alternative", alternate.replace(cause, refused_cause), [unknown_child, peer]),
                ("alternative without cause", alternate.replace(cause + "\n", ""), [unknown_child, peer]),
                ("generic primary", alternate.replace(child, unknown_child).replace(cause + "\n", ""),
                 [unknown_child, peer, typed]),
            ):
                with self.subTest(captured=captured, label=label):
                    self.assertEqual(self.replay(sample, required=required, families=families, context=scope),
                                     expected)
        raw = transcript(body(typed), captured=False)
        cases = {
            "duplicate": (raw.replace(typed, f"{typed}\n{typed}"), scope),
            "displaced": (raw.replace(typed + "\n", "").replace(PRIVATE, f"{typed}\n{PRIVATE}"), scope),
            "unowned_site": (raw.replace(panic_row, panic("native_network_tests", failure + 1)), scope),
            "non_refused_peer": (raw.replace(peer, f"{DNS_PEER} dotted_a=no_server"), scope),
            "foreign_lane": (raw, {**scope, "NATIVE_LANE": "debian11-rootful"}),
            "raw_value": (raw.replace(typed, typed + f" {PRIVATE}"), scope),
        }
        for name, (sample, context) in cases.items():
            with self.subTest(name=name):
                self.assertEqual(
                    self.replay(sample, required=required, families=families, context=context),
                    [cause, child, f"{DNS_PEER} dotted_a=no_server" if name == "non_refused_peer" else peer],
                )

    def test_dns_journal_requires_both_refusals_and_preserves_original_failure(self):
        scope = {
            "NATIVE_OUTER_ENGINE": "docker",
            "NATIVE_LANE": "debian11-rootless",
            "NATIVE_DOCKER_PACKAGE": "20.10.5+dfsg1-1+deb11u2",
        }
        source = (ROOT / "src/native_network_tests.rs").read_text().splitlines()
        failure = next(i for i, line in enumerate(source) if "edge_dns_outcome.is_ok()," in line)
        child = (
            f"{DNS_CHILD} stage=cli_resolver termination=exit status=1 capture=complete "
            "phase=unknown class=read_refused"
        )
        cause = f"{DNS_CAUSE} cause=read_refused"
        peer = f"{DNS_PEER} dotted_a=read_refused"
        panic_row = panic("native_network_tests", failure)
        payload = "edge-side peer must resolve edge-only alias to its inspected IPv4"
        families = (DNS_CAUSE, DNS_CHILD, DNS_PEER, DNS_TRANSPORT, DNS_DAEMON, DNS_JOURNAL)
        required = (DNS_STAGE, DNS_CLEANUP, DNS_DIAG, FAILURE)
        for captured in (True, False):
            for result in ("helper_spawn_eagain", "helper_exited", "unobserved",
                           "query_deadline", "reader_refused", "bridge_refused"):
                with self.subTest(captured=captured, result=result):
                    journal = f"{DNS_JOURNAL} peer=diagnostic result={result}"
                    raw = transcript(
                        [DNS_START, DNS_STAGE, child, journal, peer, DNS_DIAG, cause, "",
                         panic_row, payload, PRIVATE, DNS_CLEANUP],
                        captured=captured,
                    )
                    self.assertEqual(self.replay(raw, required=required, families=families, context=scope),
                                     [cause, child, peer, journal])

        alternate_cause = cause.replace("read_refused", "lookup_unreachable")
        alternate_child = child.replace("read_refused", "lookup_unreachable")
        cases = {
            "foreign lane": (raw, {**scope, "NATIVE_LANE": "debian11-rootful"}, [cause, child, peer]),
            "wrong site": (raw.replace(panic_row, panic("native_network_tests", failure + 1)),
                           scope, [cause, child, peer]),
            "primary differs": (raw.replace(cause, alternate_cause).replace(child, alternate_child),
                                scope, [alternate_cause, alternate_child, peer]),
            "peer differs": (raw.replace(peer, peer.replace("read_refused", "no_server")),
                             scope, [cause, child, peer.replace("read_refused", "no_server")]),
            "duplicate": (raw.replace(journal, f"{journal}\n {journal}"), scope, [cause, child, peer]),
            "competing transport": (
                raw.replace(journal, f"{DNS_TRANSPORT} peer=diagnostic result=direct_a_match\n{journal}"),
                scope, [cause, child, peer]),
            "late": (raw.replace(journal + "\n", "").replace(PRIVATE, f"{journal}\n{PRIVATE}"),
                     scope, [cause, child, peer]),
            "invalid projection": (raw.replace(journal, f"{journal} {PRIVATE}"), scope, [cause, child, peer]),
        }
        for label, (sample, context, expected) in cases.items():
            with self.subTest(label=label):
                self.assertEqual(self.replay(sample, required=required, families=families, context=context),
                                 expected)

    def test_dns_child_class_does_not_depend_on_the_optional_return(self):
        families = (DNS_CAUSE, DNS_CHILD, DNS_PEER)
        panic_rows = [
            "",
            panic("native_network_tests", 6508),
            "edge-side peer must resolve edge-only alias to its inspected IPv4",
        ]
        unavailable = (
            "DOCKERLENS_NATIVE_DNS_DIAG: peer=unavailable resolver=unrun default_a=unrun "
            "explicit_a=unrun dotted_a=unrun name_http=unrun ip_http=unrun edge_app=unrun cleanup=pass"
        )
        for outcome in ("read_refused", "datagram_seen_unverified"):
            child = (
                f"{DNS_CHILD} stage=cli_resolver termination=exit status=1 capture=complete "
                f"phase=unknown class={outcome}"
            )
            cause = f"{DNS_CAUSE} cause={outcome}"
            peer = f"{DNS_PEER} dotted_a={outcome}"
            prefix = [DNS_START, DNS_STAGE, child, peer]
            cases = {
                "missing": ([*prefix, cause, *panic_rows], [child]),
                "duplicated": ([*prefix, DNS_DIAG, DNS_DIAG, cause, *panic_rows], [child]),
                "late": ([*prefix, cause, *panic_rows, DNS_DIAG], [child]),
                "unavailable": ([*prefix, unavailable, cause, *panic_rows], [cause, child]),
            }
            for captured in (True, False):
                for case, (body, expected) in cases.items():
                    with self.subTest(outcome=outcome, captured=captured, case=case):
                        raw = transcript([*body, DNS_CLEANUP], captured=captured)
                        self.assertEqual(
                            self.replay(raw, required=(DNS_STAGE, DNS_CLEANUP, FAILURE),
                                        families=families),
                            expected,
                        )

    def test_dns_detail_requires_complete_exact_and_unique_owned_rows(self):
        child = (
            f"{DNS_CHILD} stage=cli_resolver termination=exit status=1 capture=complete "
            "phase=unknown class=datagram_seen_unverified"
        )
        unknown_child = child.replace("class=datagram_seen_unverified", "class=unknown")
        cause = f"{DNS_CAUSE} cause=datagram_seen_unverified"
        peer = f"{DNS_PEER} dotted_a=datagram_seen_unverified"
        families = (DNS_CAUSE, DNS_CHILD, DNS_PEER)
        panic_row = panic("native_network_tests", 6508)
        body = [
            DNS_START, DNS_STAGE, child, peer, DNS_DIAG, cause, "", panic_row,
            "edge-side peer must resolve edge-only alias to its inspected IPv4", PRIVATE, DNS_CLEANUP,
        ]
        raw = transcript(body, captured=False)
        cases = {
            "missing_child": (raw.replace(child + "\n", ""), []),
            "wrong_stage": (raw.replace(child, child.replace("stage=cli_resolver", "stage=cli_lookup")), []),
            "wrong_status": (raw.replace(child, child.replace("status=1", "status=2")), []),
            "truncated_child": (raw.replace(child, child.replace("complete", "truncated")), []),
            "late_cause": (raw.replace(cause + "\n", "").replace(PRIVATE, f"{cause}\n{PRIVATE}"),
                           [unknown_child, peer]),
            "late_peer": (raw.replace(peer + "\n", "").replace(PRIVATE, f"{peer}\n{PRIVATE}"),
                          [cause, child]),
            "wrong_peer_disposition": (raw.replace("dotted_a=fail name_http", "dotted_a=pass name_http"),
                                       [cause, child]),
        }
        for name, (sample, expected) in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.replay(sample, required=(FAILURE,), families=families), expected)
        # Loss of the entire bounded capture preserves only the real exit.
        self.assertEqual(self.replay(raw.replace(PRIVATE, PRIVATE * 60000), families=families), [])

    def combined(self, *, captured=True, serial=False, first=None, rows=(DROP_ROW,), tail=()):
        body = [
            *(PHASE + phase for phase in PHASES[:2]),
            first or panic(),
            PRIVATE,
            panic(SITES[1], 456),
        ]
        if captured:
            return transcript([*body, DROP, *tail], direct=rows, captured=True, serial=serial)
        return transcript([*body, *rows, DROP, *tail], captured=False, serial=serial)

    def test_primary_and_drop_cleanup_remain_separate_in_both_layouts(self):
        for captured in (True, False):
            for serial in (True, False):
                with self.subTest(captured=captured, serial=serial):
                    self.assertEqual(
                        self.replay(self.combined(captured=captured, serial=serial)),
                        [
                            f"{PRIMARY} phase=oracle source={SITES[0]} line={ASSERTION_LINE} column=5",
                            DROP_ROW,
                        ],
                    )

    def test_cleanup_only_keeps_the_first_role_tuple_and_no_primary(self):
        for captured in (True, False):
            for serial in (True, False):
                body = [
                    *(PHASE + phase for phase in PHASES[:3]),
                    panic(SITES[1]),
                    PRIVATE,
                    panic(line=456),
                    DROP,
                ]
                if captured:
                    raw = transcript(body, direct=[ROLE_ROW], serial=serial)
                else:
                    raw = transcript(
                        [*body[:5], ROLE_ROW, *body[5:]], captured=False, serial=serial
                    )
                with self.subTest(captured=captured, serial=serial):
                    self.assertEqual(self.replay(raw), [ROLE_ROW])

    def test_later_cleanup_can_recheck_prior_role_absence(self):
        row = f"{CLEANUP} origin=role role=oracle operation=id_absence slot=ordinary_network"
        body = [*(PHASE + phase for phase in PHASES[:5]), panic(SITES[1]), row, DROP]
        self.assertEqual(self.replay(transcript(body, captured=False)), [row])
        body[-2] = row.replace("id_absence", "delete")
        self.assertEqual(self.replay(transcript(body, captured=False)), [])

    def delete_transcript(self, rows, *, captured=True, serial=False, name=NAME):
        body = [
            *(PHASE + phase for phase in PHASES[:5]),
            panic(SITES[1]),
            PRIVATE,
        ]
        if captured:
            return transcript([*body, DROP], direct=rows, serial=serial, name=name)
        return transcript([*body, *rows, DROP], captured=False, serial=serial, name=name)

    def test_rendered_server_delete_projects_only_the_closed_first_latch_detail(self):
        outcomes = (
            "result=pre_io", "result=capture", "result=malformed_http", "result=unknown",
            "exit=28", "exit=124", "exit=255", "signal=1", "signal=64",
            "http=404", "http=409", "http=503",
        )
        for index, outcome in enumerate(outcomes):
            for captured in (True, False):
                with self.subTest(outcome=outcome, captured=captured):
                    detail = f"{DELETE} {DELETE_SITE} {outcome}"
                    raw = self.delete_transcript(
                        [DELETE_LATCH, detail], captured=captured, serial=bool(index % 2)
                    )
                    self.assertEqual(self.replay(raw), [DELETE_LATCH, detail])

    def test_rendered_server_delete_refuses_duplicate_detached_or_malformed_details(self):
        detail = f"{DELETE} {DELETE_SITE} http=409"
        for rows, expected in (
            ([DELETE_LATCH], [DELETE_LATCH]),
            ([detail], []),
            ([detail, DELETE_LATCH], [DELETE_LATCH]),
            ([DELETE_LATCH, PRIVATE, detail], [DELETE_LATCH]),
            ([DELETE_LATCH, detail, detail], [DELETE_LATCH]),
            ([DELETE_LATCH, detail, f"foreign {DELETE} {PRIVATE}"], [DELETE_LATCH]),
            ([DELETE_LATCH, detail + " " + PRIVATE], [DELETE_LATCH]),
            ([DELETE_LATCH, detail.replace("server", "primary_peer")], [DELETE_LATCH]),
            ([DELETE_LATCH, detail.replace("origin=role", "origin=drop")], [DELETE_LATCH]),
            ([DELETE_LATCH.replace("server", "primary_peer"), detail],
             [DELETE_LATCH.replace("server", "primary_peer")]),
            ([DELETE_LATCH, detail, DELETE_LATCH], []),
            *(
                ([DELETE_LATCH, f"{DELETE} {DELETE_SITE} {invalid}"], [DELETE_LATCH])
                for invalid in ("http=204", "http=600", "http=0409", "exit=0", "exit=256",
                                "exit=028", "signal=0", "signal=65", "result=raw_error")
            ),
        ):
            with self.subTest(rows=rows):
                self.assertEqual(self.replay(self.delete_transcript(rows)), expected)
        captured = self.delete_transcript([DELETE_LATCH])
        split_regions = captured.replace(PRIVATE, detail + "\n" + PRIVATE)
        self.assertEqual(self.replay(split_regions), [DELETE_LATCH])

    def test_rendered_server_delete_detail_is_private_on_success_and_other_selectors(self):
        detail = f"{DELETE} {DELETE_SITE} http=409"
        raw = self.delete_transcript([DELETE_LATCH, detail])
        successful = raw.replace(FAILURE, SUCCESS).replace(" ... FAILED", " ... ok")
        self.assertEqual(self.replay(successful, status=0), [])
        self.assertEqual(self.replay(successful), [])
        other = "live_internal_network_blocks_external_egress"
        foreign = self.delete_transcript([DELETE_LATCH, detail], name=other)
        self.assertEqual(self.replay(foreign, name=other), [])

    def test_terminal_roster_must_list_only_the_selected_failure(self):
        roster = f"\nfailures:\n    {SELECTED}\n"
        for captured in (True, False):
            for serial in (True, False):
                raw = self.combined(captured=captured, serial=serial)
                self.assertEqual(raw.count(roster), 1)
                cases = {
                    "foreign": raw.replace(
                        roster, f"\nfailures:\n    foreign::other\n    {SELECTED}\n"
                    ),
                    "absent": raw.replace(roster, f"\n    {SELECTED}\n"),
                    "panic": raw.replace(panic() + "\n", "").replace(
                        roster, f"\nfailures:\n{panic()}\n    {SELECTED}\n"
                    ),
                }
                for case, malformed in cases.items():
                    with self.subTest(captured=captured, serial=serial, case=case):
                        self.assertEqual(self.replay(malformed, required=(DROP, FAILURE)), [])

    def test_role_cleanup_after_terminal_drop_is_refused(self):
        for captured in (True, False):
            for serial in (True, False):
                body = [*(PHASE + phase for phase in PHASES[:3]), panic(SITES[1]), DROP, ROLE_ROW]
                with self.subTest(captured=captured, serial=serial):
                    raw = transcript(body, captured=captured, serial=serial)
                    self.assertEqual(self.replay(raw, required=(DROP, FAILURE)), [])

    def test_missing_or_ambiguous_cleanup_does_not_replace_primary(self):
        expected = [f"{PRIMARY} phase=oracle source={SITES[0]} line={ASSERTION_LINE} column=5"]
        rows = [
            (),
            (DROP_ROW, DROP_ROW),
            (DROP_ROW + " " + PRIVATE,),
            (DROP_ROW.replace("ordinary_network", "secondary_peer"),),
            (DROP_ROW.replace("slot=ordinary_network", "slot=none"),),
            (DROP_ROW.replace("origin=drop", "origin=terminal"),),
        ]
        for case in rows:
            with self.subTest(case=case):
                self.assertEqual(self.replay(self.combined(rows=case)), expected)
        raw = self.combined(captured=False).replace(DROP_ROW + "\n", "")
        raw = raw.replace(panic() + "\n", DROP_ROW + "\n" + panic() + "\n")
        self.assertEqual(self.replay(raw), expected)
        raw = self.combined().replace(DROP + "\n", "").replace(panic(), DROP + "\n" + panic())
        self.assertEqual(self.replay(raw), expected)

    def test_wrong_or_missing_first_site_and_later_panics_keep_only_cleanup(self):
        for first in (
            panic("native_network_tests"),
            panic("other_source"),
            panic(selected="unknown_worker"),
            panic(SITES[0], 0),
            panic(SITES[0], 999999),
            "no primary observation",
        ):
            with self.subTest(first=first):
                raw = self.combined(first=first).replace(
                    panic(SITES[1], 456),
                    "" if first == "no primary observation" else panic(SITES[1], 456),
                )
                self.assertEqual(self.replay(raw), [DROP_ROW])
        owner = "thread 'worker' panicked at src/native_network_rich_tests.rs:91:5:\n"
        raw = self.combined().replace(DROP_ROW, owner + DROP_ROW)
        self.assertEqual(self.replay(raw), [DROP_ROW])

    def test_primary_column_must_fit_the_actual_assertion_line(self):
        size = len((ROOT / RICH_SOURCE).read_text().splitlines()[ASSERTION_LINE - 1])
        for column in (size + 1, 9999):
            with self.subTest(column=column):
                raw = self.combined(first=panic(column=column))
                self.assertEqual(self.replay(raw, required=(DROP, FAILURE)), [DROP_ROW])

    def test_source_lookup_refuses_nonregular_or_outside_paths_without_waiting(self):
        with tempfile.TemporaryDirectory() as temporary:
            isolated = Path(temporary)
            (isolated / "scripts").mkdir()
            for name in (
                "run-exact-native-test.sh",
                "native_gnu_timeout.py",
                "native_network_rich_diagnostic.py",
            ):
                shutil.copy2(ROOT / "scripts" / name, isolated / "scripts" / name)
            source = isolated / RICH_SOURCE
            source.parent.mkdir()
            raw = self.combined()

            def cleanup_only(data=raw):
                self.assertEqual(
                    self.replay(data, source=isolated, required=(DROP, FAILURE), timeout=3),
                    [DROP_ROW],
                )

            cleanup_only()
            unrelated = isolated / "unrelated.rs"
            shutil.copyfile(ROOT / RICH_SOURCE, unrelated)
            source.symlink_to(unrelated)
            cleanup_only()
            source.unlink()
            os.mkfifo(source, 0o600)
            cleanup_only()
            source.unlink()
            source.mkdir()
            cleanup_only()
            source.rmdir()
            with source.open("wb") as file:
                file.truncate(1_048_577)
            cleanup_only()

            source.write_bytes(b"// a\r\n")
            valid = self.combined(first=panic(line=1, column=4))
            self.assertEqual(
                self.replay(valid, source=isolated),
                [f"{PRIMARY} phase=oracle source={SITES[0]} line=1 column=4", DROP_ROW],
            )
            cleanup_only(self.combined(first=panic(line=1, column=5)))
            for ambiguous in ("// é\n".encode(), b"\t// a\n"):
                source.write_bytes(ambiguous)
                cleanup_only(self.combined(first=panic(line=1, column=1)))

            real_directory = isolated / "outside-src"
            source.parent.rename(real_directory)
            shutil.copyfile(ROOT / RICH_SOURCE, real_directory / source.name)
            source.parent.symlink_to(real_directory, target_is_directory=True)
            cleanup_only()

    def test_bad_scope_wrong_selector_and_conflicting_layout_fail_closed(self):
        raw = self.combined()
        cases = [
            raw.replace(PHASE + "context\n", ""),
            raw.replace(PHASE + "oracle\n", PHASE + "oracle\n" + PHASE + "oracle\n"),
            raw.replace(PHASE + "oracle", PHASE + "rendered"),
            raw.replace(panic(), panic() + "\n" + PHASE + "oracle_cleanup"),
            raw.replace("running 1 test", "running 2 tests"),
            raw.replace(SELECTED + " stdout", "another_test stdout"),
            raw.replace(SELECTED + " ... FAILED", SELECTED + " ... ok"),
            raw.replace(FAILURE, SUCCESS),
            raw[:-1],
            raw.encode() + b"\0",
            raw + PRIVATE + "\n",
        ]
        for case in cases:
            with self.subTest(case=str(case)[:100]):
                self.assertEqual(self.replay(case), [])
        wrong_name = "live_internal_network_blocks_external_egress"
        self.assertEqual(self.replay(raw.replace(NAME, wrong_name), name=wrong_name), [])

    def test_wrapper_status_success_and_deadline_keep_original_outcome(self):
        for status in (124, 137):
            with self.subTest(status=status):
                self.assertEqual(self.replay(self.combined(), status=status), [])
        success = "\n".join([*map(lambda phase: PHASE + phase, PHASES), SUCCESS, ""])
        self.assertEqual(self.replay(success, status=0), [])

    def test_existing_dns_projection_still_exports_the_original_child(self):
        stage = "DOCKERLENS_NATIVE_CHECK: network_isolation_edge_dns"
        child = (
            "DOCKERLENS_NATIVE_DNS_CHILD: stage=cli_resolver termination=exit status=1 "
            "capture=complete phase=unknown class=unknown"
        )
        payload = [
            stage,
            stage + "_cli_resolver",
            child,
            panic("native_network_tests"),
            "edge-side peer must resolve edge-only alias to its inspected IPv4",
            PRIVATE,
        ]
        for captured in (True, False):
            data = transcript(payload, captured=captured)
            with self.subTest(captured=captured):
                self.assertEqual(self.replay(data, required=(stage + "_cli_resolver", child)), [])


if __name__ == "__main__":
    unittest.main()
