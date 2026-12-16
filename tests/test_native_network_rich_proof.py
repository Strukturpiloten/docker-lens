"""Private rich-network reader controls using inert fixtures only."""
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from test_native_network_attachment_proof import fixture as attachment_fixture

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from native_network_rich_proof import (
    CONTRACT, FILENAME, RAW_CONTRACT, SLOTS, harness_context, read_rich_bridge, validate_rich_bridge,
)

LANES = ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless")


def fixture(context):
    return {
        "schema_version": 5, "contract": CONTRACT, "context": copy.deepcopy(context),
        "roles": [{
            "role": role, "request_check": request,
            "resources": [
                {"slot": slot, "id": f"{5 * ri + si + 1:064x}",
                 "name": f"dl-nr-{context['run_id']}-{role}-{slot.replace('_', '-')}",
                 "owner": context["run_id"]}
                for si, slot in enumerate(SLOTS)
            ],
            "bridges": ["explicit_default", "omitted_default"],
            "static_cases": [["ipv4_create", "ipv6_connect"], ["ipv6_create", "ipv4_connect"]],
            "omitted_family": "runtime_assigned_in_owned_pool",
            "checks": {
                "typed_ipam": "exact_v4_v6_subnets_gateways_and_v4_range",
                "range_allocation": "secondary_omitted_v4_in_authored_range",
                "endpoint_readback": "typed_and_matching_id_addresses_prefixes_on_both_bridges",
                "secondary_http": "literal_authored_ipv4_and_ipv6",
                "ordinary_ipv6": "owned_non_internal_bridge_literal_opposite_peer_http",
                "ipv6_range_allocation": "ordinary_omitted_v6_in_authored_range",
                "secondary_dual_static": "owned_reconnect_both_configured_runtime_and_opposite_peer_http",
                "auxiliary_allocation": "primary_v4_v6_reserved_lower_exact_sole_free",
            },
            "cleanup": "absent",
        } for ri, (role, request) in enumerate((
            ("oracle", "independent_cli"), ("rendered", "literal_rendered")
        ))],
        "cleanup": {"outcome": "absent", "rounds": 2, "outstanding": 0, "uncertain": False},
    }


class RichBridgeProofTests(unittest.TestCase):
    def test_exact_context_and_closed_source_only_projection_on_all_four_profiles(self):
        for lane in LANES:
            with self.subTest(lane=lane):
                context = attachment_fixture(lane)["context"]
                value = fixture(context)
                outcome = validate_rich_bridge(value, context)
                self.assertEqual(outcome, {
                    "contract": RAW_CONTRACT, "source_admission": "raw_source_only",
                    "catalogue_admission": "unadmitted", "scope": "owned_dual_stack_internal_bridge",
                    "default_ipam_driver": "explicit_and_omitted_verified",
                    "static_endpoints": "both_families_individual_create_and_connect_verified",
                })

    def test_independent_context_roles_omission_and_retained_cleanup_refuse_untrusted_inputs(self):
        context = attachment_fixture("debian11-rootless")["context"]
        for name, make_invalid in {
            "stale candidate": lambda v: v["context"].update(candidate_sha="1" * 40),
            "wrong acquisition API": lambda v: v["context"].update(acquisition_api="1.49"),
            "wrong outer": lambda v: v["context"]["outer"].update(id="9" * 64),
            "wrong oracle": lambda v: v["roles"][0].update(request_check="literal_rendered"),
            "driver omission absent": lambda v: v["roles"][0].update(bridges=["explicit_default"]),
            "extra family": lambda v: v["roles"][1]["static_cases"][0].append("ipv6_create"),
            "runtime mismatch": lambda v: v["roles"][1].update(omitted_family="unknown"),
            "foreign role": lambda v: v["roles"].reverse(),
            "name collision": lambda v: v["roles"][1]["resources"][0].update(name="private-canary"),
            "reused ID": lambda v: v["roles"][1]["resources"][0].update(id=v["roles"][0]["resources"][0]["id"]),
            "outer ID": lambda v: v["roles"][1]["resources"][0].update(id=v["context"]["outer"]["id"]),
            "ownership mismatch": lambda v: v["roles"][0]["resources"][1].update(owner="Foreign1"),
            "old private proof": lambda v: v.update(schema_version=2, contract="network-rich-bridge-v2"),
            "prior private proof": lambda v: v.update(schema_version=3, contract="network-rich-bridge-v3"),
            "missing dual static evidence": lambda v: v["roles"][0]["checks"].pop("secondary_dual_static"),
            "single-family reconnect": lambda v: v["roles"][1]["checks"].update(
                secondary_dual_static="owned_reconnect_ipv4_only"
            ),
            "missing opposite collection": lambda v: v["roles"][0]["checks"].update(
                secondary_dual_static="owned_reconnect_both_configured_runtime"
            ),
            "earlier reconnect proof": lambda v: v.update(schema_version=4, contract="network-rich-bridge-v4"),
            "missing ordinary bridge": lambda v: v["roles"][0]["resources"].pop(2),
            "missing auxiliary allocation": lambda v: v["roles"][0]["checks"].pop("auxiliary_allocation"),
            "weak auxiliary allocation": lambda v: v["roles"][1]["checks"].update(
                auxiliary_allocation="different_address"
            ),
            "missing IPv6 range evidence": lambda v: v["roles"][0]["checks"].pop("ipv6_range_allocation"),
            "ordinary scope from internal bridge": lambda v: v["roles"][1]["checks"].update(
                ordinary_ipv6="owned_internal_bridge_literal_opposite_peer_http"
            ),
            "missing range proof": lambda v: v["roles"][0]["checks"].pop("range_allocation"),
            "incorrect typed IPAM": lambda v: v["roles"][0]["checks"].update(typed_ipam="unknown"),
            "incorrect endpoint readback": lambda v: v["roles"][1]["checks"].update(endpoint_readback="unknown"),
            "incomplete secondary HTTP": lambda v: v["roles"][1]["checks"].update(secondary_http="literal_ipv4"),
            "extra check": lambda v: v["roles"][0]["checks"].update(secret="private-canary"),
            "incomplete cleanup": lambda v: v["cleanup"].update(rounds=1),
            "uncertain cleanup": lambda v: v["cleanup"].update(uncertain=True),
            "extra raw field": lambda v: v["roles"][0].update(host_path="private-canary"),
        }.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                value = fixture(context)
                make_invalid(value)
                validate_rich_bridge(value, context)

    def test_exact_harness_cli_uses_private_custody_and_fixed_refusal(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            old = attachment_fixture("upstream-rootless")["context"]
            arguments = [old[key] for key in ("candidate_sha", "run_id", "lane", "engine_release",
                         "rendering_api", "mode", "docker_package", "fixture_image")]
            arguments += [old["outer"]["image"], old["outer"]["id"]]
            context = harness_context(directory, *arguments)
            proof = directory / FILENAME
            raw = json.dumps(fixture(context))
            argv = [sys.executable, "-B", ROOT / "scripts/native_network_rich_proof.py", str(directory), *arguments]
            proof.write_text(raw)
            proof.chmod(0o600)
            result = subprocess.run(argv, capture_output=True, check=False, timeout=5)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
            self.assertEqual(read_rich_bridge(proof, directory, context)["contract"], RAW_CONTRACT)
            for name in ("duplicate", "oversize", "hardlink", "symlink", "public"):
                with self.subTest(kind=name):
                    proof.unlink()
                    alternate = directory / "private-canary"
                    alternate.write_text(raw)
                    alternate.chmod(0o600)
                    if name == "hardlink":
                        proof.hardlink_to(alternate)
                    elif name == "symlink":
                        proof.symlink_to(alternate)
                    else:
                        proof.write_text({
                            "duplicate": '{"schema_version":5,' + raw[1:],
                            "oversize": "x" * (16 * 1024 + 1),
                            "public": raw,
                        }[name])
                        proof.chmod(0o644 if name == "public" else 0o600)
                    result = subprocess.run(argv, capture_output=True, check=False, timeout=5)
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (1, b"", b"native rich bridge proof rejected\n"))
                    proof.unlink()
                    alternate.unlink()
                    proof.write_text(raw)
                    proof.chmod(0o600)

    def test_existing_roster_and_immediate_reader_precede_internal_network(self):
        script = (ROOT / "scripts/native-conformance.sh").read_text()
        calls = re.findall(r'^[ \t]*"\$\(dirname "\$0"\)/run-exact-native-test.sh" (\w+) (\w+)$', script, re.M)
        self.assertIn(f'$run_dir/{FILENAME}', script)
        self.assertEqual(len(calls), 32)
        self.assertEqual(calls[5:7], [("native_network", "live_network_render_matches_engine"),
                                      ("native_network", "live_internal_network_blocks_external_egress")])
        self.assertLess(script.index("native_network live_network_render_matches_engine"),
                        script.index('python3 "$script_dir/native_network_rich_proof.py"'))
        self.assertLess(script.index('python3 "$script_dir/native_network_rich_proof.py"'),
                        script.index("native_network live_internal_network_blocks_external_egress"))


if __name__ == "__main__":
    unittest.main()
