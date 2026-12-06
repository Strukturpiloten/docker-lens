"""Closed logging-v2 private source reader; configured retention/read only."""
from hashlib import sha256
from pathlib import Path
import json
import os
import re
import sys
from native_external_network_proof import validate_context
from native_health_metadata_proof import timestamp_ns
from native_network_attachment_proof import canonical, keys, read_private_proof
from native_shm_size_proof import exact, integer
from native_source_accounting import outer_snapshot_cost

CONTRACT = "logging-v2"
FILENAME = CONTRACT + ".json"
LIMIT = 16384
FULL = 73742
SMALL = 9216
CLEANUP = 1013760
WORK_SECONDS = 134
MILLIS_IN_NS = 1_000_000
CLOCK_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
PROCESS = 'test "$$" = 1 || exit 61; printf "%s\\n" "$1"'
REFUSAL = "Error response from daemon: configured logging driver does not support reading\n"
DELIMITER = "\nDOCKERLENS_LOG_EXIT:"
DRIVERS = ("json-file", "local", "none")
ROLES = ("oracle", "rendered")
ORIGINAL_SLOTS = tuple((driver, role) for driver in DRIVERS for role in ROLES)
EXTRA_SLOTS = (("json-file-omitted", "oracle", None), ("json-file-omitted", "rendered", None),
               ("json-file-empty", "rendered", {}), ("json-file-64k", "rendered", {"max-size": "64k"}),
               ("json-file-1g", "rendered", {"max-size": "1g"}))


def fail():
    raise ValueError("invalid private logging proof")


def expected_config(driver):
    if driver not in DRIVERS:
        fail()
    return {"Type": driver, "Config": {"max-size": "1m"} if driver == "json-file" else {}}


def expected_token(context, driver, role):
    if (driver, role) not in ORIGINAL_SLOTS and not any(
            (driver, role) == (case, expected_role) for case, expected_role, _ in EXTRA_SLOTS):
        fail()
    token = f"dockerlens-log-v1:{context['run_id']}:{driver}:{role}"
    if re.fullmatch(r"dockerlens-log-v1:[A-Za-z0-9]{8}:(?:json-file(?:-omitted|-empty|-64k|-1g)?|local|none):(?:oracle|rendered)", token) is None or len(token.encode()) + 1 > 96:
        fail()
    return token


def parse_frame(frame):
    """Preserve every original output byte; no command-substitution LF loss."""
    if type(frame) is not str or not 0 < len(frame.encode()) <= 1024 or not frame.endswith("\n") or "\0" in frame:
        fail()
    prefix, marker, status = frame[:-1].rpartition(DELIMITER)
    if not marker or "DOCKERLENS_LOG_EXIT:" in prefix or status not in ("0", "1"):
        fail()
    return int(status), prefix


def validate_read(value, context, driver, role, ident):
    keys(value, ("target", "argv", "status", "raw", "raw_sha256", "frame", "frame_sha256"))
    exact(value["target"], ident)
    exact(value["argv"], ["logs", "--tail", "1", "--timestamps=false", ident])
    status, raw = parse_frame(value["frame"])
    exact(value["status"], status)
    exact(value["raw"], raw)
    exact(value["frame_sha256"], sha256(value["frame"].encode()).hexdigest())
    exact(value["raw_sha256"], sha256(raw.encode()).hexdigest())
    exact(status, 1 if driver == "none" else 0)
    exact(raw, REFUSAL if driver == "none" else expected_token(context, driver, role) + "\n")


def start_windows(proof, context, work_ns):
    slots = len(ORIGINAL_SLOTS) + len(EXTRA_SLOTS)
    if "start_ms" not in proof:
        return [None] * slots
    if (context["lane"], context["mode"], context["acquisition_api"], context["rendering_api"],
            context["docker_package"]) != ("debian11-rootful", "rootful", "1.41", "1.41",
                                           "20.10.5+dfsg1-1+deb11u2") or context["engine_release"] not in (
                                               "20.10.5", "20.10.5+dfsg1"):
        fail()
    value = proof["start_ms"]
    if type(value) is not list or len(value) != 2:
        fail()
    anchor = integer(value[0], 1, 2**64 - 1)
    digits = value[1]
    if type(digits) is not str or len(digits) != slots * 6:
        fail()
    windows = []
    previous_upper = anchor
    for pos in range(0, len(digits), 6):
        pair = digits[pos:pos + 6]
        if pair == "......":
            windows.append(None)
            continue
        bounds = []
        for offset in (pair[:3], pair[3:]):
            high, middle, low = (CLOCK_DIGITS.index(digit) for digit in offset)
            milliseconds = integer((high << 12) | (middle << 6) | low, 0, WORK_SECONDS * 1000)
            bounds.append(integer(anchor + milliseconds, 1, 2**64 - 1))
        lower, upper = bounds
        if not previous_upper <= lower < upper:
            fail()
        previous_upper = upper
        windows.append(bounds)
    if (next((window[0] for window in windows if window is not None), 0) != anchor
            or (previous_upper - anchor) * MILLIS_IN_NS > work_ns):
        fail()
    return windows


def terminal_clock(started_at, finished_at, window):
    start, finish = timestamp_ns(started_at), timestamp_ns(finished_at)
    if start <= 0 or finish <= 0:
        fail()
    if start <= finish:
        if window is not None:
            fail()
    else:
        if window is None:
            fail()
        lower, upper = window
        if not lower * MILLIS_IN_NS <= finish < start <= upper * MILLIS_IN_NS:
            fail()


def configured(value, context, driver, role, terminal, window=None):
    keys(value, ("log_config", "cmd", "tty", "entrypoint", "init", "status", "pid", "running", "exit", "oom", "restarts", "error_empty", "started_at", "finished_at"))
    config = expected_config(driver)
    for key, expected in (("log_config", config), ("cmd", ["sh", "-c", PROCESS, "dl-log", expected_token(context, driver, role)]),
                          ("tty", False), ("entrypoint", "empty_inherited"), ("init", "not_inserted"),
                          ("status", "exited" if terminal else "created"), ("pid", 0), ("running", False),
                          ("exit", 0), ("oom", False), ("restarts", 0), ("error_empty", True)):
        exact(value[key], expected)
    if terminal:
        terminal_clock(value["started_at"], value["finished_at"], window)
    else:
        exact(value["started_at"], "0001-01-01T00:00:00Z")
        exact(value["finished_at"], "0001-01-01T00:00:00Z")


def validate_extra(item, context, case, role, options, image_id, window):
    keys(item, ("case", "role", "id", "name", "wire", "requested", "created", "exited",
                "started_at", "finished_at", "frame", "bound_sha256", "wait_exit", "cleanup"))
    effective = {"Type": "json-file", "Config": {} if options is None else options}
    owner = context["run_id"]
    name = f"dl-log-{owner}-{case}-{role}"
    for key, value in (("case", case), ("role", role), ("name", name), ("wire", "independent_cli" if role == "oracle" else "literal_rendered"),
                       ("requested", None if options is None else effective), ("created", effective), ("exited", effective),
                       ("wait_exit", 0), ("cleanup", "absent")):
        exact(item[key], value)
    terminal_clock(item["started_at"], item["finished_at"], window)
    status, payload = parse_frame(item["frame"])
    exact(status, 0)
    exact(payload, expected_token(context, case, role) + "\n")
    ident = item["id"]
    inspection = [ident, "/" + name, owner, image_id]
    fields = ["dockerlens-logging-identity-v1", ident, inspection, inspection, item["frame"]]
    encoded = json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode()
    exact(item["bound_sha256"], sha256(encoded).hexdigest())


def validate_logging_proof(proof, expected_context, *, outer_backend):
    try:
        delta, extra = outer_snapshot_cost(outer_backend)
        validate_context(expected_context)
        if not expected_context["fixture_image"].startswith("docker.io/library/busybox:"):
            fail()
        proof_keys = ("schema_version", "contract", "capability_admission", "catalogue_admission", "scope", "context",
                      "outer_backend", "borrowed_image", "containers", "default_driver", "daemon_health", "accounting",
                      "cleanup")
        keys(proof, proof_keys + (("start_ms",) if "start_ms" in proof else ()))
        for key, value in (("schema_version", 2), ("contract", CONTRACT), ("capability_admission", []), ("catalogue_admission", False),
                           ("scope", "json_file_omitted_empty_k_m_g_and_local_none_canary"), ("default_driver", "json-file"), ("context", expected_context), ("outer_backend", outer_backend),
                           ("daemon_health", "version_matches_after_controls"), ("cleanup", {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False})):
            exact(proof[key], value)
        image = proof["borrowed_image"]
        keys(image, ("id", "identity", "removal"))
        if type(image["id"]) is not str or not image["id"].startswith("sha256:") or not canonical(image["id"][7:]):
            fail()
        exact(image["identity"], "unchanged")
        exact(image["removal"], "not_owned")
        if type(proof["containers"]) is not list or len(proof["containers"]) != len(ORIGINAL_SLOTS) + len(EXTRA_SLOTS):
            fail()
        work = integer(proof["accounting"]["ordinary_elapsed_ns"], 1, WORK_SECONDS * 10**9)
        windows = start_windows(proof, expected_context, work)
        ids = {expected_context["outer"]["id"]}
        for item, (driver, role), window in zip(proof["containers"][:len(ORIGINAL_SLOTS)], ORIGINAL_SLOTS, windows):
            keys(item, ("driver", "role", "id", "name", "owner", "image_id", "wire", "requested", "before", "after", "wait_exit", "read", "cleanup"))
            if not canonical(item["id"]) or item["id"] in ids:
                fail()
            ids.add(item["id"])
            for key, value in (("driver", driver), ("role", role), ("name", f"dl-log-{expected_context['run_id']}-{driver}-{role}"),
                               ("owner", expected_context["run_id"]), ("image_id", image["id"]),
                               ("wire", "independent_cli" if role == "oracle" else "literal_rendered"),
                               ("requested", expected_config(driver)), ("wait_exit", 0), ("cleanup", "absent")):
                exact(item[key], value)
            configured(item["before"], expected_context, driver, role, False)
            configured(item["after"], expected_context, driver, role, True, window)
            validate_read(item["read"], expected_context, driver, role, item["id"])
        for item, (case, role, options), window in zip(proof["containers"][len(ORIGINAL_SLOTS):], EXTRA_SLOTS,
                                                       windows[len(ORIGINAL_SLOTS):]):
            if not canonical(item["id"]) or item["id"] in ids:
                fail()
            validate_extra(item, expected_context, case, role, options, image["id"], window)
            ids.add(item["id"])
        a = proof["accounting"]
        keys(a, ("context_calls", "context_bytes", "slot_calls", "slot_bytes", "daemon_health_calls", "daemon_health_bytes",
                 "before_cleanup_calls", "before_cleanup_bytes", "ordinary_calls", "ordinary_bytes", "cleanup_calls", "cleanup_bytes",
                 "final_readback_calls", "final_readback_bytes", "reservation", "deadline_seconds", "cleanup_reserve_seconds",
                 "ordinary_elapsed_ns", "cleanup_elapsed_ns", "elapsed_ns", "initial_context_acquisition"))
        context_calls = (10 if expected_context["lane"].startswith("debian11-") else 9) + delta
        slot_limits = [193564, 322616] * 4 + [322616] * 3
        final_bound = 2 * FULL + extra
        for key, value in (("context_calls", context_calls), ("slot_calls", [7] * 11), ("daemon_health_calls", 1),
                           ("before_cleanup_calls", context_calls + 78), ("ordinary_calls", context_calls + 80 + delta),
                           ("cleanup_calls", 99), ("final_readback_calls", 2 + delta), ("deadline_seconds", 180), ("cleanup_reserve_seconds", 46),
                           ("reservation", {"slot_byte_limits": slot_limits,
                                            "cleanup_calls": 99, "cleanup_bytes": CLEANUP, "final_calls": 2 + delta,
                                            "final_bytes": final_bound, "byte_scope": "captured_stdout_stderr_not_wire"}),
                           ("initial_context_acquisition", {"max_requests": 16, "max_total_bytes": 2097152, "max_elapsed_seconds": 15, "accounting": "separate_existing_bound"})):
            exact(a[key], value)
        context_bytes = integer(a["context_bytes"], 1 + extra, 2097152 - final_bound)
        if type(a["slot_bytes"]) is not list or len(a["slot_bytes"]) != 11:
            fail()
        slot_bytes = sum(integer(value, 1, bound) for value, bound in zip(a["slot_bytes"], slot_limits))
        health_bytes = integer(a["daemon_health_bytes"], 1, FULL)
        before = integer(a["before_cleanup_bytes"], 1, 2097152)
        exact(before, context_bytes + slot_bytes + health_bytes)
        # Final authentication charges both the separate ordinary ledger and total.
        if before + final_bound > 2097152:
            fail()
        final = integer(a["final_readback_bytes"], 1 + extra, final_bound)
        exact(a["ordinary_bytes"], before + final)
        integer(a["ordinary_bytes"], 1 + 2 * extra, 2097152)
        cleanup_bytes = integer(a["cleanup_bytes"], 1, CLEANUP)
        if a["ordinary_calls"] + a["cleanup_calls"] > 400 or a["ordinary_bytes"] + cleanup_bytes > 4194304:
            fail()
        cleanup = integer(a["cleanup_elapsed_ns"], 1, 46 * 10**9)
        if work + cleanup > integer(a["elapsed_ns"], 1, 180 * 10**9):
            fail()
        if len(json.dumps(proof, separators=(",", ":"), ensure_ascii=False).encode()) > LIMIT:
            fail()
        return {"contract": CONTRACT, "capability_admission": [], "catalogue_admission": False}
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError, IndexError, AttributeError):
        fail()


def read_logging_proof(path, capture_dir, expected_context, *, outer_backend):
    try:
        outer_snapshot_cost(outer_backend)
        return read_private_proof(path, capture_dir, FILENAME, expected_context,
                                  lambda value, context: validate_logging_proof(value, context, outer_backend=outer_backend))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        fail()


def main(arguments):
    if len(arguments) != 12:
        fail()
    directory, candidate, run, lane, engine, api, mode, package, fixture, image, outer_id, uid = arguments
    if re.fullmatch(r"0|[1-9][0-9]{0,9}", uid) is None:
        fail()
    context = {"candidate_sha": candidate, "run_id": run, "lane": lane, "engine_release": engine,
               "rendering_api": api, "acquisition_api": "1.41" if lane.startswith("debian11-") else "1.49",
               "mode": mode, "docker_package": package, "fixture_image": fixture, "daemon_uid": int(uid),
               "outer": {"id": outer_id, "name": "dl-native-" + run, "owner": run, "image": image,
                         "data_volume": "dl-native-data-" + run, "socket_source": str(Path(directory) / "socket"),
                         "privileged": True, "memory_bytes": 4294967296, "cpu_quota": 200000, "cpu_period": 100000, "pids_limit": 512}}
    read_logging_proof(Path(directory) / FILENAME, directory, context, outer_backend=os.environ.get("NATIVE_OUTER_ENGINE"))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise SystemExit("invalid private logging proof") from None
