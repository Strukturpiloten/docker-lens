"""Closed kernel-settings-v2 private proof of diagonal and independent settings."""

from hashlib import sha256
from pathlib import Path
import re
import sys
import os

from native_source_accounting import outer_snapshot_cost
from native_external_network_proof import validate_context
from native_network_attachment_proof import canonical, keys, read_private_proof

CONTRACT = "kernel-settings-v2"
FILENAME = "kernel-settings-v2.json"
SCOPE = "diagonal_and_independently_authored_fields"
CASES = (("omitted", None, None), ("false_zero", False, 0), ("true_one", True, 1),
         ("nnp_false_only", False, None), ("nnp_true_only", True, None),
         ("forward_zero_only", None, 0), ("forward_one_only", None, 1))
SECOND = 1_000_000_000
BODY_ALLOWANCE = 524288
CLEANUP_SLOT_BYTES = 2 * 65536 + 9 * (8192 + 2048)


def fail():
    raise ValueError("invalid private kernel settings proof")


def exact(value, expected):
    if type(value) is not type(expected):
        fail()
    if isinstance(expected, dict):
        keys(value, expected)
        for key, child in expected.items():
            exact(value[key], child)
    elif isinstance(expected, list):
        if len(value) != len(expected):
            fail()
        for child, other in zip(value, expected):
            exact(child, other)
    elif value != expected:
        fail()


def integer(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        fail()
    return value


def verify_accounting(proof, expected_context, extra_calls, extra_bytes):
    budget = proof["accounting"]
    keys(budget, ("ordinary_calls", "ordinary_bytes", "before_cleanup_calls", "before_cleanup_bytes",
                  "cleanup_calls", "cleanup_bytes", "final_calls", "final_bytes", "work_ns", "cleanup_ns",
                  "final_ns", "elapsed_ns", "deadline_ns", "cleanup_reserve_seconds",
                  "final_reserve_seconds", "initial_context_acquisition"))
    ordinary_calls = (197 if expected_context["lane"].startswith("debian11-") else 196) + 2 * extra_calls
    final_calls = 3 + extra_calls
    for key, value in (("ordinary_calls", ordinary_calls), ("before_cleanup_calls", ordinary_calls - final_calls),
                       ("cleanup_calls", 72), ("final_calls", final_calls),
                       ("cleanup_reserve_seconds", 46), ("final_reserve_seconds", 22)):
        exact(budget[key], value)
    ordinary_bytes = integer(budget["ordinary_bytes"], BODY_ALLOWANCE + 1 + 2 * extra_bytes, 2097152)
    final_bytes = integer(budget["final_bytes"], extra_bytes + 1, extra_bytes + 3 * 73742)
    before_bytes = integer(budget["before_cleanup_bytes"], BODY_ALLOWANCE + extra_bytes, 2097152 - 3 * 73742 - extra_bytes)
    exact(before_bytes + final_bytes, ordinary_bytes)
    integer(budget["cleanup_bytes"], 1, 8 * CLEANUP_SLOT_BYTES)
    deadline = integer(budget["deadline_ns"], 68 * SECOND + 1, 180 * SECOND)
    work = integer(budget["work_ns"], 1, deadline - 68 * SECOND)
    cleanup = integer(budget["cleanup_ns"], 1, 46 * SECOND)
    final = integer(budget["final_ns"], 1, 22 * SECOND)
    total = integer(budget["elapsed_ns"], 1, deadline - 1)
    exact(work + cleanup + final, total)
    exact(budget["initial_context_acquisition"], {"max_requests": 16, "max_body_bytes": 2097152,
          "max_elapsed_seconds": 15, "accounting": "separate_existing_bound"})
    retirement = proof["retirement"]
    keys(retirement, ("calls", "bytes", "started_ns", "finished_ns"))
    exact(retirement["calls"], 54)
    integer(retirement["bytes"], 1, min(6 * CLEANUP_SLOT_BYTES, before_bytes - BODY_ALLOWANCE - extra_bytes))
    start = integer(retirement["started_ns"], 1, work)
    end = integer(retirement["finished_ns"], start + 1, work)
    return work, start, end, deadline - 68 * SECOND


def verify_acquisitions(acquisitions, context, bridge_id, work_ns, work_cutoff_ns):
    if type(acquisitions) is not list or len(acquisitions) != 2:
        fail()
    body, time = BODY_ALLOWANCE, 10 * SECOND
    windows = []
    if not canonical(bridge_id):
        fail()
    count = len(CASES)
    for acquired in acquisitions:
        keys(acquired, ("selected_ids", "route", "api", "daemon_mode_evidence", "reserved_calls", "reserved_body_bytes",
                        "actual_requests", "actual_body_bytes", "started_ns", "elapsed_ns", "elapsed_limit_ns",
                        "decoded", "byte_scope", "limits", "separate_transport_bounds",
                        "joined_ids_sha256", "bridge_id"))
        for key, value in (("selected_ids", count), ("route", "explicit_unix_socket"), ("api", context["acquisition_api"]),
                           ("reserved_calls", 16), ("reserved_body_bytes", body), ("decoded", "effective_security_and_sysctls_agree"),
                           ("byte_scope", "decoded_response_bodies_only"), ("bridge_id", bridge_id),
                           ("actual_requests", count + 3)):
            exact(acquired[key], value)
        modes = ("rootless_observed",) if context["mode"] == "rootless" else (
            "rootful_observed", "unknown_with_independent_rootful_context")
        if acquired["daemon_mode_evidence"] not in modes:
            fail()
        if not canonical(acquired["joined_ids_sha256"]):
            fail()
        started = integer(acquired["started_ns"], 1, work_ns)
        limit = integer(acquired["elapsed_limit_ns"], 1, min(time, work_cutoff_ns - started - SECOND))
        elapsed = integer(acquired["elapsed_ns"], 1, min(limit, work_ns - started))
        exact(acquired["limits"], {"max_requests": 16, "max_selected_resources": count, "max_expansions": 8,
              "max_response_bytes": min(131072, body), "max_total_body_bytes": body})
        exact(acquired["separate_transport_bounds"], {"response_header_bytes": 16384, "chunk_line_bytes": 64,
              "chunk_payload_crlf_bytes": 2, "final_trailer_line_bytes": 16384, "actual_wire_bytes": "not_measured"})
        body -= integer(acquired["actual_body_bytes"], 1, body)
        time -= elapsed
        windows.append((started, started + elapsed))
    return windows


def validate_kernel_settings_proof(proof, expected_context, *, outer_backend):
    try:
        extra_calls, extra_bytes = outer_snapshot_cost(outer_backend)
        validate_context(expected_context)
        if not expected_context["fixture_image"].startswith("docker.io/library/busybox:"):
            fail()
        keys(proof, ("schema_version", "contract", "scope", "capability_admission", "catalogue_admission", "context",
                     "borrowed_image", "outer_namespaces", "default_bridge_id", "cases", "acquisition",
                     "accounting", "retirement", "cleanup"))
        for key, value in (("schema_version", 2), ("contract", CONTRACT), ("scope", SCOPE),
                           ("capability_admission", []), ("catalogue_admission", False), ("context", expected_context)):
            exact(proof[key], value)
        validate_context(proof["context"])
        image = proof["borrowed_image"]
        keys(image, ("id", "identity", "removal"))
        if type(image["id"]) is not str or not image["id"].startswith("sha256:") or not canonical(image["id"][7:]):
            fail()
        exact(image["identity"], "unchanged")
        exact(image["removal"], "not_owned")
        exact(proof["cleanup"], {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False})
        outer = proof["outer_namespaces"]
        keys(outer, ("net", "pid", "unchanged"))
        exact(outer["unchanged"], True)
        outer_net = integer(outer["net"], 1, 2**64 - 1)
        outer_pid = integer(outer["pid"], 1, 2**64 - 1)
        work, retirement_start, retirement_end, work_cutoff = verify_accounting(proof, expected_context, extra_calls, extra_bytes)
        first, second = verify_acquisitions(proof["acquisition"], expected_context, proof["default_bridge_id"], work, work_cutoff)
        if not first[1] <= retirement_start < retirement_end < second[0]:
            fail()
        if type(proof["cases"]) is not list or len(proof["cases"]) != len(CASES):
            fail()
        ids = {expected_context["outer"]["id"]}
        joined = [sha256(), sha256()]
        nets, pids = {outer_net}, {outer_pid}
        previous_effect = 0
        for index, (case, (name, flag, authored_forwarding)) in enumerate(zip(proof["cases"], CASES)):
            keys(case, ("case", "authored_nnp", "authored_forwarding", "containers"))
            exact(case["case"], name)
            exact(case["authored_nnp"], flag)
            exact(case["authored_forwarding"], authored_forwarding)
            if type(case["containers"]) is not list or len(case["containers"]) != 2:
                fail()
            for offset, (item, role) in enumerate(zip(case["containers"], ("oracle", "rendered"))):
                slot = index * 2 + offset
                keys(item, ("role", "id", "name", "owner", "image_id", "wire", "security_availability", "sysctls_availability",
                            "effect", "effect_complete_ns", "running_after", "restart_count", "oom_killed", "cleanup"))
                floor = 0 if slot < len(CASES) else retirement_end
                ceiling = first[0] if slot < len(CASES) else second[0]
                previous_effect = integer(item["effect_complete_ns"], max(previous_effect, floor) + 1, ceiling)
                if not canonical(item["id"]) or item["id"] in ids:
                    fail()
                ids.add(item["id"])
                joined[slot // len(CASES)].update((item["id"] + "\n").encode("ascii"))
                for key, value in (("role", role), ("name", f"dl-ks-{expected_context['run_id']}-{name}-{role}"),
                                   ("owner", expected_context["run_id"]), ("image_id", image["id"]),
                                   ("wire", "independent_cli" if role == "oracle" else "literal_rendered"),
                                   ("running_after", True), ("restart_count", 0), ("oom_killed", False), ("cleanup", "absent")):
                    exact(item[key], value)
                for key, authored in (("security_availability", flag), ("sysctls_availability", authored_forwarding)):
                    if item[key] not in (("present",) if authored is not None else ("missing", "null", "empty")):
                        fail()
                effect = item["effect"]
                keys(effect, ("parent_pid", "parent_ppid", "child_pid", "child_ppid", "parent_nnp", "child_nnp", "forwarding",
                              "net_namespace", "pid_namespace", "parent_pre_post_agree", "exec_binding", "root_corroboration"))
                for key, value in (("parent_pid", 1), ("parent_ppid", 0), ("child_ppid", 1), ("parent_pre_post_agree", True),
                                   ("exec_binding", "background_pid_argv_exe_inode_and_proc"), ("root_corroboration", "same_live_pids_and_namespaces")):
                    exact(effect[key], value)
                integer(effect["child_pid"], 2, 4194304)
                nnp = integer(effect["parent_nnp"], 0, 1)
                exact(effect["child_nnp"], nnp)
                forwarding = integer(effect["forwarding"], 0, 1)
                if flag is not None:
                    # An inherited one is never successful explicit false or a
                    # manufactured unsupported outcome. The whole proof refuses.
                    exact(nnp, int(flag))
                if authored_forwarding is not None:
                    exact(forwarding, authored_forwarding)
                net = integer(effect["net_namespace"], 1, 2**64 - 1)
                pid = integer(effect["pid_namespace"], 1, 2**64 - 1)
                if net in nets or pid in pids:
                    fail()
                nets.add(net)
                pids.add(pid)
                if slot + 1 == len(CASES):
                    # The last fixture in the first acquisition stays live.
                    nets, pids = {outer_net, net}, {outer_pid, pid}
        for digest, acquired in zip(joined, proof["acquisition"]):
            exact(acquired["joined_ids_sha256"], digest.hexdigest())
        return {"contract": CONTRACT, "capability_admission": [], "catalogue_admission": False}
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError, IndexError):
        fail()


def read_kernel_settings_proof(path, capture_dir, expected_context, *, outer_backend):
    try:
        outer_snapshot_cost(outer_backend)
        return read_private_proof(
            path, capture_dir, FILENAME, expected_context,
            lambda proof, context: validate_kernel_settings_proof(proof, context, outer_backend=outer_backend))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        fail()


def main(arguments):
    if len(arguments) != 12:
        fail()
    directory, candidate, run, lane, engine, api, mode, package, fixture, image, outer_id, uid = arguments
    if re.fullmatch(r"0|[1-9][0-9]{0,9}", uid) is None:
        fail()
    context = {"candidate_sha": candidate, "run_id": run, "lane": lane, "engine_release": engine, "rendering_api": api,
               "acquisition_api": "1.41" if lane.startswith("debian11-") else "1.49", "mode": mode, "docker_package": package,
               "fixture_image": fixture, "daemon_uid": int(uid),
               "outer": {"id": outer_id, "name": "dl-native-" + run, "owner": run, "image": image,
                         "data_volume": "dl-native-data-" + run, "socket_source": str(Path(directory) / "socket"),
                         "privileged": True, "memory_bytes": 4294967296, "cpu_quota": 200000, "cpu_period": 100000, "pids_limit": 512}}
    read_kernel_settings_proof(Path(directory) / FILENAME, directory, context,
                           outer_backend=os.environ.get("NATIVE_OUTER_ENGINE"))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise SystemExit("invalid private kernel settings proof") from None
