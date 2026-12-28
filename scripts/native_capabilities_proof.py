"""Strict private namespace-local named-capability proof, without admission."""
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
from native_external_network_proof import validate_context
from native_health_metadata_proof import timestamp_ns
from native_network_attachment_proof import canonical, keys, read_private_proof
from native_shm_size_proof import exact, integer
from native_source_accounting import outer_snapshot_cost

CONTRACT = "named-capabilities-v2"
FILENAME = CONTRACT + ".json"
WITNESS_HEADER = "named-capabilities-v1"
LIMIT = 65536
RESULT = {"contract": CONTRACT, "capability_admission": [], "catalogue_admission": False}
ROLES = ("default-cli", "add-cli", "add-rendered", "drop-cli", "drop-rendered", "both-cli", "both-rendered", "drop-all-cli", "netbind-only-cli", "all-cli", "all-minus-sysadmin-cli")
# Independent native configuration expectations, never derived from rendered data.
CAPS = (((), ()), (("NET_BIND_SERVICE",), ()), (("NET_BIND_SERVICE",), ()), ((), ("SYS_ADMIN",)), ((), ("SYS_ADMIN",)), (("NET_BIND_SERVICE",), ("SYS_ADMIN",)), (("NET_BIND_SERVICE",), ("SYS_ADMIN",)), ((), ("ALL",)), (("NET_BIND_SERVICE",), ("ALL",)), (("ALL",), ()), (("ALL",), ("SYS_ADMIN",)))
MASK_KEYS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
ZERO_TIME = "0001-01-01T00:00:00Z"
RETIRED_SLOTS = (1, 2, 3, 4)
TERMINAL_SLOTS = (0, 5, 6, 7, 8, 9, 10)
SECOND = 10**9
SMALL_BYTES = 8192
FULL_BYTES = 73742
CLEANUP_CAPTURE_BYTES = 10240


def fail():
    raise ValueError("invalid private named capabilities proof")


def number(text, low=0):
    if type(text) is not str or re.fullmatch(r"0|[1-9][0-9]{0,19}", text) is None:
        fail()
    return integer(int(text), low, 2**64 - 1)


def cap_mask(text):
    # Linux proc status prints exactly sixteen lower-case hex digits for u64.
    if type(text) is not str or re.fullmatch(r"[0-9a-f]{16}", text) is None:
        fail()
    return integer(int(text, 16), 0, 2**64 - 1)


def effect(packet, container_id):
    keys(packet, ("raw", "sha256"))
    text = packet["raw"]
    if type(text) is not str or not 0 < len(text.encode()) <= 4096 or not text.endswith("\n") or "\r" in text:
        fail()
    exact(packet["sha256"], sha256(text.encode()).hexdigest())
    rows = [line.split(" ") for line in text[:-1].split("\n")]
    if len(rows) != 16 or rows[0] != [WITNESS_HEADER] or rows[1] != ["hostname", container_id[:12]]:
        fail()
    samples = []
    for offset, phase in ((2, "before"), (9, "after")):
        identity = rows[offset]
        if len(identity) != 9 or identity[0] != phase or identity[1] != "1" or identity[-1] != "sleep":
            fail()
        for i in (2, 3, 4):
            number(identity[i], 0 if i == 3 else 1)
        if re.fullmatch(r"user:\[[1-9][0-9]{0,19}\]", identity[5]) is None:
            fail()
        number(identity[5][6:-1], 1)
        exact(identity[6], identity[5])
        # Held proc object must still identify the current /proc/1 directory.
        exact(identity[7], "held_current_pid1")
        exact(rows[offset + 1], ["uid", "0", "0", "0", "0"])
        masks = []
        for row, name in zip(rows[offset + 2:offset + 7], MASK_KEYS):
            if len(row) != 2 or row[0] != name:
                fail()
            masks.append(cap_mask(row[1]))
        if masks[2] & ~masks[1] or masks[2] & ~masks[3]:
            fail()
        samples.append((identity[1:], masks))
    exact(samples[1], samples[0])
    return samples[0][1][2]


def retained(raw, expected, lane):
    # Closed normalization for the four named profiles: Engine/CLI may retain
    # named capabilities with CAP_ prefix. ALL is only literal ALL, never CAP_ALL.
    if lane not in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
        fail()
    if not expected:
        if raw not in (None, []):
            fail()
    elif (type(raw) is not list or len(raw) != 1 or type(raw[0]) is not str
          or raw[0] not in (expected[0], "CAP_" + expected[0])
          or expected[0] == "ALL" and raw[0] != "ALL"):
        fail()


def configured(item, record, image, context, live, caps):
    keys(item, ("id", "name", "image", "config_image", "owner", "hostname", "cmd", "entrypoint", "user", "init", "running", "pid", "started_at", "finished_at", "oom", "exit", "status", "restarts", "error", "restarting", "paused", "dead", "privileged", "cap_add", "cap_drop", "mounts", "devices", "ports"))
    for key, value in (("id", record["id"]), ("name", "/" + record["name"]), ("image", image), ("config_image", context["fixture_image"]), ("owner", context["run_id"]), ("hostname", record["id"][:12]), ("cmd", ["sleep", "180"]), ("running", live), ("oom", False), ("exit", 0), ("status", "running" if live else "created"), ("restarts", 0), ("error", ""), ("restarting", False), ("paused", False), ("dead", False), ("privileged", False), ("mounts", []), ("finished_at", ZERO_TIME)):
        exact(item[key], value)
    if item["entrypoint"] not in (None, []) or item["user"] not in ("", "0", "0:0"):
        fail()
    if type(item["init"]) not in (type(None), bool) or item["init"] not in (None, False):
        fail()
    if item["devices"] not in (None, []) or item["ports"] not in (None, {}):
        fail()
    retained(item["cap_add"], caps[0], context["lane"])
    retained(item["cap_drop"], caps[1], context["lane"])
    if live:
        integer(item["pid"], 1, 2**31 - 1)
        timestamp_ns(item["started_at"])
    else:
        exact(item["pid"], 0)
        exact(item["started_at"], ZERO_TIME)


def interval_end(record, earliest, latest):
    start = integer(record["started_ns"], earliest, latest)
    return integer(record["finished_ns"], start + 1, latest)


def removal_bytes(rows, slots, records, context, earliest, latest):
    if type(rows) is not list or len(rows) != len(slots):
        fail()
    charged = 0
    for row, slot in zip(rows, slots, strict=True):
        keys(row, ("slot", "started_ns", "finished_ns", "name_lookup", "id_lookup", "delete",
                   "id_absence", "name_absence"))
        exact(row["slot"], slot)
        earliest = interval_end(row, earliest, latest)
        record = records[slot]
        identity = [200, record["id"], "/" + record["name"], context["fixture_image"], context["run_id"]]
        for key in ("name_lookup", "id_lookup"):
            result = row[key]
            if type(result) is not list or len(result) != 6:
                fail()
            exact(result[:5], identity)
            charged += integer(result[5], 0, CLEANUP_CAPTURE_BYTES)
        for key, status in (("delete", 204), ("id_absence", 404), ("name_absence", 404)):
            result = row[key]
            if type(result) is not list or len(result) != 2:
                fail()
            exact(result[0], status)
            charged += integer(result[1], 0, CLEANUP_CAPTURE_BYTES)
    return earliest, charged


def terminal_bytes(cleanup, records, context):
    previous, charged = removal_bytes(cleanup["removals"], TERMINAL_SLOTS, records, context,
                                      cleanup["started_ns"], cleanup["finished_ns"])
    rounds = cleanup["absence_rounds"]
    if type(rounds) is not list or len(rounds) != 2:
        fail()
    for result in rounds:
        keys(result, ("started_ns", "finished_ns", "rows"))
        previous = interval_end(result, previous, cleanup["finished_ns"])
        rows = result["rows"]
        if type(rows) is not list or len(rows) != len(records):
            fail()
        for slot, (row, record) in enumerate(zip(rows, records, strict=True)):
            if type(row) is not list or len(row) != 7:
                fail()
            exact(row[:5], [slot, record["id"], record["name"], 404, 404])
            charged += integer(row[5], 0, CLEANUP_CAPTURE_BYTES)
            charged += integer(row[6], 0, CLEANUP_CAPTURE_BYTES)
    return charged


def verify_accounting(proof, context, extra_calls, extra_bytes):
    budget = proof["accounting"]
    keys(budget, ("context_calls", "context_bytes", "slot_calls", "daemon_health_calls", "daemon_health_bytes",
                  "final_readback_calls", "final_readback_bytes", "ordinary_calls", "ordinary_bytes",
                  "small_calls", "small_bytes", "retirement_calls", "retirement_bytes", "cleanup_calls",
                  "cleanup_bytes", "deadline_seconds", "deadline_ns", "cleanup_reserve_seconds",
                  "ordinary_elapsed_ns", "cleanup_elapsed_ns", "elapsed_ns", "initial_context_acquisition"))
    context_calls = 9 if context["lane"].startswith("debian11-") else 8
    final_calls = 2 + extra_calls
    ordinary_calls = context_calls + extra_calls + 88 + 20 + 1 + final_calls
    for key, value in (("context_calls", context_calls + extra_calls), ("slot_calls", [8] * 11),
                       ("daemon_health_calls", 1), ("final_readback_calls", final_calls),
                       ("ordinary_calls", ordinary_calls), ("small_calls", 88), ("retirement_calls", 20),
                       ("cleanup_calls", 79), ("deadline_seconds", 180), ("cleanup_reserve_seconds", 46),
                       ("initial_context_acquisition", {"max_requests": 16, "max_total_bytes": 2097152,
                           "max_elapsed_seconds": 15, "accounting": "separate_existing_bound"})):
        exact(budget[key], value)

    deadline = integer(budget["deadline_ns"], 68 * SECOND + 1, 180 * SECOND)
    elapsed = integer(budget["elapsed_ns"], 1, deadline)
    cleanup = proof["cleanup"]
    keys(cleanup, ("containers", "rounds", "outstanding", "uncertain", "started_ns", "finished_ns",
                   "removals", "absence_rounds"))
    for key, value in (("containers", "absent"), ("rounds", 2), ("outstanding", 0), ("uncertain", False)):
        exact(cleanup[key], value)
    cleanup_start = integer(cleanup["started_ns"], 0, deadline - 68 * SECOND)
    cleanup_end = interval_end(cleanup, cleanup_start,
                               min(deadline - 22 * SECOND, cleanup_start + 46 * SECOND, elapsed - 1))
    integer(elapsed - cleanup_end, 1, 22 * SECOND)
    cleanup_elapsed = cleanup_end - cleanup_start
    exact(budget["cleanup_elapsed_ns"], cleanup_elapsed)
    exact(budget["ordinary_elapsed_ns"], integer(elapsed - cleanup_elapsed, 1, 134 * SECOND))

    records = proof["containers"]
    previous = small_bytes = 0
    for record in records:
        start = integer(record["work_started_ns"], previous, cleanup_start)
        previous = integer(record["after_inspect_ns"], start + 1, cleanup_start)
        captures = record["capture_bytes"]
        if type(captures) is not list or len(captures) != 8:
            fail()
        for index, value in enumerate(captures):
            # The seventh capture returns the actual witness stdout.
            lower = len(record["effect"]["raw"].encode()) if index == 6 else 0
            small_bytes += integer(value, lower, SMALL_BYTES)
    _, retirement = removal_bytes(proof["retirements"], RETIRED_SLOTS, records, context,
                                  records[6]["after_inspect_ns"], records[7]["work_started_ns"])
    cleanup_bytes = terminal_bytes(cleanup, records, context)
    for key, actual, bound in (("small_bytes", small_bytes, 88 * SMALL_BYTES),
                               ("retirement_bytes", retirement, 20 * CLEANUP_CAPTURE_BYTES),
                               ("cleanup_bytes", cleanup_bytes, 79 * CLEANUP_CAPTURE_BYTES)):
        exact(budget[key], integer(actual, 1, bound))
    context_bytes = integer(budget["context_bytes"], extra_bytes, context_calls * FULL_BYTES + extra_bytes)
    health_bytes = integer(budget["daemon_health_bytes"], 1, FULL_BYTES)
    final_bytes = integer(budget["final_readback_bytes"], extra_bytes + 1, 2 * FULL_BYTES + extra_bytes)
    ordinary_bytes = context_bytes + small_bytes + retirement + health_bytes + final_bytes
    exact(budget["ordinary_bytes"], integer(ordinary_bytes, 1, 2 * 1024 * 1024))
    # Fixed receipt counts and terminal caps already enforce the separate
    # 300/100-call, 400-call total and 2 MiB terminal/4 MiB gross ceilings.


def validate_capabilities_proof(proof, expected_context, *, outer_backend):
    try:
        extra_calls, extra_bytes = outer_snapshot_cost(outer_backend)
        validate_context(expected_context)
        if not expected_context["fixture_image"].startswith("docker.io/library/busybox:"):
            fail()
        keys(proof, ("schema_version", "contract", "context", "outer_backend", "capability_admission",
                     "catalogue_admission", "scope", "normalization", "borrowed_image", "containers",
                     "accounting", "cleanup", "daemon_health", "retirements"))
        for key, value in (("schema_version", 2), ("contract", CONTRACT), ("context", expected_context),
                           ("outer_backend", outer_backend), ("capability_admission", []),
                           ("catalogue_admission", False), ("scope", "cli_causal_transitions_and_rendered_retention_namespace_local"),
                           ("normalization", "four_profiles_named_optional_CAP_prefix_ALL_literal"),
                           ("daemon_health", "version_matches_after_controls")):
            exact(proof[key], value)
        image = proof["borrowed_image"]
        keys(image, ("id", "identity", "removal"))
        if type(image["id"]) is not str or not image["id"].startswith("sha256:") or not canonical(image["id"][7:]):
            fail()
        exact(image["identity"], "unchanged")
        exact(image["removal"], "not_owned")
        if type(proof["containers"]) is not list or len(proof["containers"]) != 11:
            fail()
        ids = {expected_context["outer"]["id"]}
        prefixes = set()
        masks = []
        for record, role, caps in zip(proof["containers"], ROLES, CAPS, strict=True):
            keys(record, ("role", "id", "name", "owner", "wire", "created", "running", "after", "effect",
                          "cleanup", "work_started_ns", "after_inspect_ns", "capture_bytes"))
            cid = record["id"]
            if not canonical(cid) or cid in ids or cid[:12] in prefixes:
                fail()
            ids.add(cid)
            prefixes.add(cid[:12])
            for key, value in (("role", role), ("name", f"dl-cap-{expected_context['run_id']}-{role}"), ("owner", expected_context["run_id"]), ("wire", "literal_rendered" if role.endswith("-rendered") else "independent_cli"), ("cleanup", "absent")):
                exact(record[key], value)
            for phase in ("created", "running", "after"):
                configured(record[phase], record, image["id"], expected_context, phase != "created", caps)
            exact(record["after"], record["running"])
            masks.append(effect(record["effect"], record["id"]))
        default, all_mask = masks[0], masks[9]
        if default & 1024 != 1024 or default & 2097152 or all_mask & 2097152 != 2097152:
            fail()
        exact(masks[1:7], [default] * 6)
        exact(masks[7], 0)
        exact(masks[8], 1024)
        exact(masks[10], all_mask & ~2097152)
        verify_accounting(proof, expected_context, extra_calls, extra_bytes)
        return dict(RESULT)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError, IndexError, AttributeError):
        fail()


def read_capabilities_proof(path, capture_dir, context, *, outer_backend):
    try:
        outer_snapshot_cost(outer_backend)
        return read_private_proof(path, capture_dir, FILENAME, context, lambda p, c: validate_capabilities_proof(p, c, outer_backend=outer_backend), max_bytes=LIMIT)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        fail()


def main(arguments):
    if len(arguments) != 12:
        fail()
    directory, candidate, run, lane, engine, api, mode, package, fixture, image, outer_id, uid = arguments
    if re.fullmatch(r"0|[1-9][0-9]{0,9}", uid) is None:
        fail()
    context = {"candidate_sha": candidate, "run_id": run, "lane": lane, "engine_release": engine, "rendering_api": api, "acquisition_api": "1.41" if lane.startswith("debian11-") else "1.49", "mode": mode, "docker_package": package, "fixture_image": fixture, "daemon_uid": int(uid), "outer": {"id": outer_id, "name": "dl-native-" + run, "owner": run, "image": image, "data_volume": "dl-native-data-" + run, "socket_source": str(Path(directory) / "socket"), "privileged": True, "memory_bytes": 4294967296, "cpu_quota": 200000, "cpu_period": 100000, "pids_limit": 512}}
    read_capabilities_proof(Path(directory) / FILENAME, directory, context, outer_backend=os.environ.get("NATIVE_OUTER_ENGINE"))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise SystemExit("invalid private named capabilities proof") from None
