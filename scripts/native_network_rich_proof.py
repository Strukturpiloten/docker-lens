"""Validate the finite rich-bridge result from call 6. This is source custody only."""
from pathlib import Path
import sys

from native_network_attachment_proof import (
    canonical, keys, read_private_proof, validate_context,
)

CONTRACT = "network-rich-bridge-v5"
FILENAME = CONTRACT + ".json"
RAW_CONTRACT = "network-rich-bridge-v1"
CHECKS = {
    "typed_ipam": "exact_v4_v6_subnets_gateways_and_v4_range",
    "range_allocation": "secondary_omitted_v4_in_authored_range",
    "endpoint_readback": "typed_and_matching_id_addresses_prefixes_on_both_bridges",
    "secondary_http": "literal_authored_ipv4_and_ipv6",
    "ordinary_ipv6": "owned_non_internal_bridge_literal_opposite_peer_http",
    "ipv6_range_allocation": "ordinary_omitted_v6_in_authored_range",
    "secondary_dual_static": "owned_reconnect_both_configured_runtime_and_opposite_peer_http",
    "auxiliary_allocation": "primary_v4_v6_reserved_lower_exact_sole_free",
}
SLOTS = ("primary_network", "secondary_network", "ordinary_network", "server", "primary_peer")


def validate_rich_bridge(proof, expected_context):
    validate_context(expected_context)
    keys(proof, ("schema_version", "contract", "context", "roles", "cleanup"))
    validate_context(proof["context"])
    if (type(proof["schema_version"]) is not int or proof["schema_version"] != 5
            or proof["contract"] != CONTRACT or proof["context"] != expected_context):
        raise ValueError("rich bridge contract or context")
    cleanup = proof["cleanup"]
    keys(cleanup, ("outcome", "rounds", "outstanding", "uncertain"))
    if (cleanup["outcome"] != "absent" or type(cleanup["rounds"]) is not int
            or cleanup["rounds"] != 2 or type(cleanup["outstanding"]) is not int
            or cleanup["outstanding"] != 0 or cleanup["uncertain"] is not False):
        raise ValueError("rich bridge cleanup")
    roles = proof["roles"]
    if not isinstance(roles, list) or len(roles) != 2:
        raise ValueError("rich bridge ordered roles")
    ids = {expected_context["outer"]["id"]}
    token = expected_context["run_id"]
    for role, record in zip(("oracle", "rendered"), roles):
        keys(record, ("role", "request_check", "resources", "bridges", "static_cases",
                      "omitted_family", "checks", "cleanup"))
        if (record["role"] != role
                or record["request_check"] != ("independent_cli" if role == "oracle" else "literal_rendered")
                or record["bridges"] != ["explicit_default", "omitted_default"]
                or record["static_cases"] != [["ipv4_create", "ipv6_connect"], ["ipv6_create", "ipv4_connect"]]
                or record["omitted_family"] != "runtime_assigned_in_owned_pool"
                or record["checks"] != CHECKS
                or record["cleanup"] != "absent"):
            raise ValueError("rich bridge role, static family or cleanup")
        resources = record["resources"]
        if not isinstance(resources, list) or len(resources) != len(SLOTS):
            raise ValueError("rich bridge resource roster")
        for slot, resource in zip(SLOTS, resources):
            keys(resource, ("slot", "name", "id", "owner"))
            if (resource["slot"] != slot or resource["owner"] != token
                    or resource["name"] != f"dl-nr-{token}-{role}-{slot.replace('_', '-')}"
                    or not canonical(resource["id"]) or resource["id"] in ids):
                raise ValueError("rich bridge owned resource identity")
            ids.add(resource["id"])
    # The existing raw projection keeps its narrower version. This exact
    # source requires the stronger private proof without granting new maps.
    return {
        "contract": RAW_CONTRACT,
        "source_admission": "raw_source_only",
        "catalogue_admission": "unadmitted",
        "scope": "owned_dual_stack_internal_bridge",
        "default_ipam_driver": "explicit_and_omitted_verified",
        "static_endpoints": "both_families_individual_create_and_connect_verified",
    }


def read_rich_bridge(path, directory, expected):
    return read_private_proof(path, directory, FILENAME, expected, validate_rich_bridge)


def harness_context(directory, candidate, token, lane, engine, api, mode, package, fixture, image, outer):
    return {
        "candidate_sha": candidate, "run_id": token, "lane": lane,
        "engine_release": engine, "rendering_api": api,
        "acquisition_api": "1.41" if lane.startswith("debian11-") else "1.49",
        "mode": mode, "docker_package": package, "fixture_image": fixture,
        "outer": {
            "id": outer, "name": f"dl-native-{token}", "owner": token, "image": image,
            "data_volume": f"dl-native-data-{token}", "socket_source": str(directory / "socket"),
            "privileged": True, "memory_bytes": 4294967296, "cpu_quota": 200000,
            "cpu_period": 100000, "pids_limit": 512,
        },
    }


if __name__ == "__main__":
    try:
        if len(sys.argv) != 12:
            raise ValueError("rich bridge reader arguments")
        directory = Path(sys.argv[1])
        read_rich_bridge(directory / FILENAME, directory, harness_context(directory, *sys.argv[2:]))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise SystemExit("native rich bridge proof rejected") from None
