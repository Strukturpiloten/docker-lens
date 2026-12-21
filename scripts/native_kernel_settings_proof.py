"""Closed kernel-settings-v4 private proof of diagonal and independent settings."""

import os
import re
import sys
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from native_external_network_proof import validate_context
from native_network_attachment_proof import canonical, keys, read_private_proof
from native_source_accounting import outer_snapshot_cost

CONTRACT = "kernel-settings-v4"
FILENAME = "kernel-settings-v4.json"
SCOPE = "diagonal_and_independently_authored_fields"
CASES = (("omitted", None, None), ("false_zero", False, 0), ("true_one", True, 1),
         ("nnp_false_only", False, None), ("nnp_true_only", True, None),
         ("forward_zero_only", None, 0), ("forward_one_only", None, 1))
SECOND = 1_000_000_000
BODY_ALLOWANCE = 524288
CLEANUP_SLOT_BYTES = 2 * 65536 + 9 * (8192 + 2048)
INSPECT_BYTES = 65550 + 8192
ACQUISITION_GROUPS = ((7, 16), (6, 10), (1, 6))
ACQUISITION_FIELDS = ("selected_ids", "api", "daemon_mode_evidence", "reserved_calls", "reserved_body_bytes",
                      "actual_requests", "actual_body_bytes", "started_ns", "elapsed_ns", "elapsed_limit_ns",
                      "max_response_bytes", "actual_expansions", "joined_ids_sha256", "bridge_id")
RETIREMENT_PHASES = ((0, range(6)), (1, range(7, 8)), (1, range(8, 9)))
EARLY_CONTINUITY_SLOT = 8
LATE_CONTINUITY_SLOTS = (6, 9, 10, 11, 12)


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
        for child, other in zip(value, expected, strict=True):
            exact(child, other)
    elif value != expected:
        fail()


def integer(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        fail()
    return value


def array(value, length):
    if type(value) is not list or len(value) != length:
        fail()
    return value


def verify_accounting(proof, expected_context, extra_calls, extra_bytes):
    budget = proof["accounting"]
    keys(budget, ("ordinary_calls", "ordinary_bytes", "before_cleanup_calls", "before_cleanup_bytes",
                  "cleanup_calls", "cleanup_bytes", "final_calls", "final_bytes", "work_ns", "cleanup_ns",
                  "final_ns", "elapsed_ns", "deadline_ns", "cleanup_reserve_seconds",
                  "final_reserve_seconds", "initial_context_acquisition"))
    ordinary_calls = (221 if expected_context["lane"].startswith("debian11-") else 220) + 2 * extra_calls
    final_calls = 3 + extra_calls
    for key, value in (("ordinary_calls", ordinary_calls), ("before_cleanup_calls", ordinary_calls - final_calls),
                       ("cleanup_calls", 54), ("final_calls", final_calls),
                       ("cleanup_reserve_seconds", 46), ("final_reserve_seconds", 22)):
        exact(budget[key], value)
    ordinary_bytes = integer(budget["ordinary_bytes"], BODY_ALLOWANCE + 1 + 2 * extra_bytes, 2097152)
    final_bytes = integer(budget["final_bytes"], extra_bytes + 1, extra_bytes + 3 * INSPECT_BYTES)
    before_bytes = integer(budget["before_cleanup_bytes"], BODY_ALLOWANCE + extra_bytes,
                           2097152 - 3 * INSPECT_BYTES - extra_bytes)
    exact(before_bytes + final_bytes, ordinary_bytes)
    integer(budget["cleanup_bytes"], 1, 6 * CLEANUP_SLOT_BYTES)
    deadline = integer(budget["deadline_ns"], 68 * SECOND + 1, 180 * SECOND)
    work = integer(budget["work_ns"], 1, deadline - 68 * SECOND)
    cleanup = integer(budget["cleanup_ns"], 1, 46 * SECOND)
    final = integer(budget["final_ns"], 1, 22 * SECOND - 1)
    total = integer(budget["elapsed_ns"], 1, deadline - 1)
    exact(work + cleanup + final, total)
    exact(budget["initial_context_acquisition"], {"max_requests": 16, "max_body_bytes": 2097152,
          "max_elapsed_seconds": 15, "accounting": "separate_existing_bound"})
    return work, deadline - 68 * SECOND, before_bytes - BODY_ALLOWANCE - extra_bytes


def minimum_acquisition_body_bytes(count, engine_release, daemon_mode):
    # Each successful exchange has a JSON object body. Count a compact subset
    # of the mandatory fields, allowing the release to appear in either daemon
    # object and an explicit Rootless boolean as the shortest mode evidence.
    version = len(b'{"ApiVersion":"1.41","Version":""}') + len(engine_release)
    if daemon_mode == "rootless_observed":
        info = len(b'{"Rootless":true}')
    elif daemon_mode == "rootful_observed":
        info = len(b'{"Rootless":false}')
    else:
        info = len(b'{}')
    container = len(b'{"Id":"","Image":"sha256:","State":{"Pid":1,"StartedAt":"1970-01-01T00:00:01Z"},'
                    b'"NetworkSettings":{"Networks":{"bridge":{"NetworkID":""}}}}') + 3 * 64
    bridge = len(b'{"Id":"","Name":"bridge","Driver":"bridge"}') + 64
    return version + info + count * container + bridge


def verify_acquisitions(acquisitions, limits, context, bridge_id, work_ns, work_cutoff_ns):
    exact(limits, {"max_expansions": 8, "route": "explicit_unix_socket",
                   "decoded": "effective_security_and_sysctls_agree", "byte_scope": "decoded_response_bodies_only",
                   "separate_transport_bounds": {"response_header_bytes": 16384, "chunk_line_bytes": 64,
                       "chunk_payload_crlf_bytes": 2, "final_trailer_line_bytes": 16384,
                       "actual_wire_bytes": "not_measured"}})
    body, time = BODY_ALLOWANCE, 10 * SECOND
    windows = []
    if not canonical(bridge_id):
        fail()
    for acquired, (count, calls) in zip(acquisitions, ACQUISITION_GROUPS, strict=True):
        for key, value in (("selected_ids", count), ("api", context["acquisition_api"]),
                           ("reserved_calls", calls), ("reserved_body_bytes", body), ("bridge_id", bridge_id),
                           ("actual_requests", count + 3), ("actual_expansions", count + 1),
                           ("max_response_bytes", min(131072, body))):
            exact(acquired[key], value)
        modes = ("rootless_observed",) if context["mode"] == "rootless" else (
            "rootful_observed", "unknown_with_independent_rootful_context")
        daemon_mode = acquired["daemon_mode_evidence"]
        if daemon_mode not in modes:
            fail()
        if not canonical(acquired["joined_ids_sha256"]):
            fail()
        started = integer(acquired["started_ns"], 1, work_ns)
        elapsed = integer(acquired["elapsed_ns"], 1, min(time, work_ns - started))
        finished = started + elapsed
        # The producer samples the Work timer inside this measured interval.
        # Remaining shared time is fixed until it charges the whole interval.
        grace_cutoff = work_cutoff_ns - SECOND
        integer(acquired["elapsed_limit_ns"], max(elapsed, min(time, grace_cutoff - finished)),
                min(time, grace_cutoff - started))
        minimum_body = minimum_acquisition_body_bytes(count, context["engine_release"], daemon_mode)
        body -= integer(acquired["actual_body_bytes"], minimum_body, body)
        time -= elapsed
        windows.append((started, finished))
    return windows


def verify_retirements(retirements, windows, available_bytes):
    phases = []
    for row, (group, slots) in zip(array(retirements, len(RETIREMENT_PHASES)), RETIREMENT_PHASES, strict=True):
        calls, used, started, finished = array(row, 4)
        exact(calls, len(slots) * 9)
        used = integer(used, 1, min(len(slots) * CLEANUP_SLOT_BYTES, available_bytes))
        available_bytes -= used
        start = integer(started, windows[group][1], windows[group + 1][0] - 1)
        end = integer(finished, start + 1, windows[group + 1][0] - 1)
        phases.append((start, end))
    return phases, available_bytes


def verify_started_at(value):
    if type(value) is not str:
        fail()
    match = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z",
                         value)
    if match is None:
        fail()
    year, month, day, hour, minute, second, fraction = match.groups()
    moment = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second))
    epoch = datetime(1970, 1, 1)
    if moment < epoch or (moment == epoch and int(fraction or "0") == 0):
        fail()


def verify_continuity(continuity, windows, retirements, work_ns, available_bytes):
    keys(continuity, ("rows", "bytes", "slot13_open_ns"))
    early_bytes, late_bytes = array(continuity["bytes"], 2)
    early_used = integer(early_bytes, 1, min(INSPECT_BYTES, available_bytes))
    late_count = len(LATE_CONTINUITY_SLOTS)
    integer(late_bytes, late_count, min(late_count * INSPECT_BYTES, available_bytes - early_used))
    slots = (EARLY_CONTINUITY_SLOT, *LATE_CONTINUITY_SLOTS)
    rows = array(continuity["rows"], len(slots))
    retire_seven_end = retirements[1][1]
    retire_eight_start, retire_eight_end = retirements[2]
    last_start, last_end = windows[-1]
    slot13_open = integer(continuity["slot13_open_ns"], retire_eight_end, last_start - 1)
    previous = last_end - 1
    pids = set()
    for slot, row in zip(slots, rows, strict=True):
        early = slot == EARLY_CONTINUITY_SLOT
        wire_slot, acquired_pid, acquired_started_at, observed_pid, observed_started_at, *times = array(
            row, 7 if early else 6)
        exact(wire_slot, slot)
        pid = integer(acquired_pid, 1, 2**64 - 1)
        if pid in pids:
            fail()
        pids.add(pid)
        verify_started_at(acquired_started_at)
        exact(observed_pid, pid)
        exact(observed_started_at, acquired_started_at)
        if early:
            read_start = integer(times[0], retire_seven_end, retire_eight_start - 1)
            integer(times[1], read_start + 1, retire_eight_start)
        else:
            previous = integer(times[0], previous + 1, work_ns)
    return slot13_open


def validate_kernel_settings_proof(proof, expected_context, *, outer_backend):
    try:
        extra_calls, extra_bytes = outer_snapshot_cost(outer_backend)
        validate_context(expected_context)
        if not expected_context["fixture_image"].startswith("docker.io/library/busybox:"):
            fail()
        keys(proof, ("schema_version", "contract", "scope", "capability_admission", "catalogue_admission", "context",
                     "borrowed_image", "outer_namespaces", "default_bridge_id", "cases", "acquisition",
                     "acquisition_limits", "accounting", "retirement", "continuity", "cleanup"))
        for key, value in (("schema_version", 4), ("contract", CONTRACT), ("scope", SCOPE),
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
        work, work_cutoff, available_bytes = verify_accounting(proof, expected_context, extra_calls, extra_bytes)
        acquisitions = [dict(zip(ACQUISITION_FIELDS, array(row, len(ACQUISITION_FIELDS)), strict=True))
                        for row in array(proof["acquisition"], len(ACQUISITION_GROUPS))]
        windows = verify_acquisitions(acquisitions, proof["acquisition_limits"], expected_context,
                                      proof["default_bridge_id"], work, work_cutoff)
        retirements, available_bytes = verify_retirements(proof["retirement"], windows, available_bytes)
        slot13_open = verify_continuity(proof["continuity"], windows, retirements, work, available_bytes)
        effect_floors = (0, retirements[0][1], slot13_open)
        if type(proof["cases"]) is not list or len(proof["cases"]) != len(CASES):
            fail()
        ids = {expected_context["outer"]["id"]}
        joined = [sha256() for _ in ACQUISITION_GROUPS]
        nets, pids = {outer_net}, {outer_pid}
        live = {}
        group = 0
        next_group = ACQUISITION_GROUPS[0][0]
        previous_effect = 0
        for index, (case, (name, flag, authored_forwarding)) in enumerate(zip(proof["cases"], CASES, strict=True)):
            keys(case, ("case", "authored_nnp", "authored_forwarding", "containers"))
            exact(case["case"], name)
            exact(case["authored_nnp"], flag)
            exact(case["authored_forwarding"], authored_forwarding)
            if type(case["containers"]) is not list or len(case["containers"]) != 2:
                fail()
            for offset, (item, role) in enumerate(zip(case["containers"], ("oracle", "rendered"), strict=True)):
                slot = index * 2 + offset
                keys(item, ("role", "id", "name", "owner", "image_id", "wire", "security_availability", "sysctls_availability",
                            "effect", "effect_complete_ns", "running_after", "restart_count", "oom_killed", "cleanup"))
                if slot == next_group:
                    for phase, retired_slots in RETIREMENT_PHASES:
                        if phase == group:
                            for retired in retired_slots:
                                net, pid = live.pop(retired)
                                nets.remove(net)
                                pids.remove(pid)
                    group += 1
                    next_group += ACQUISITION_GROUPS[group][0]
                ceiling = windows[group][0] - 1
                previous_effect = integer(item["effect_complete_ns"], max(previous_effect, effect_floors[group]) + 1, ceiling)
                if not canonical(item["id"]) or item["id"] in ids:
                    fail()
                ids.add(item["id"])
                joined[group].update((item["id"] + "\n").encode("ascii"))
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
                live[slot] = (net, pid)
        exact(list(live), [*LATE_CONTINUITY_SLOTS, 13])
        for digest, acquired in zip(joined, acquisitions, strict=True):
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
