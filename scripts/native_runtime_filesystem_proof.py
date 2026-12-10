"""Private bounded init/rootfs matrix; never catalogue admission."""

import os
from pathlib import Path
import re
import sys

from native_external_network_proof import validate_context
from native_health_metadata_proof import timestamp_ns
from native_network_attachment_proof import canonical, keys, read_private_proof
from native_network_rich_proof import harness_context
from native_source_accounting import outer_snapshot_cost

CONTRACT = "runtime-filesystem-v2"
FILENAME = "runtime-filesystem-v2.json"
SECOND = 1_000_000_000
CASES = (("omitted", None, None), ("false", False, False), ("true", True, True),
         ("init-omitted-rootfs-false", None, False), ("init-omitted-rootfs-true", None, True),
         ("init-false-rootfs-omitted", False, None), ("init-false-rootfs-true", False, True),
         ("init-true-rootfs-omitted", True, None), ("init-true-rootfs-false", True, False))
FIELDS = ("role", "id", "name", "image_id", "wire",
          "init_configured", "readonly_configured", "worker_pid",
          "worker_ppid", "worker_state", "pid1_pid",
          "probe_path_mount", "write_exit", "write_effect", "readback",
          "started_at", "process_observed_at", "write_observed_at", "running_after_at",
          "running_after", "restart_count", "cleanup")


def fail():
    raise ValueError("invalid private runtime filesystem proof")


def exact(value, expected):
    if type(value) is not type(expected) or value != expected:
        fail()


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        fail()
    return value


def validate_timing(accounting, *, historical):
    # All measured offsets use the same local monotonic origin. The wrapper's
    # remaining deadline at that origin can be shorter than its absolute cap.
    deadline = integer(accounting["deadline_ns"], 68 * SECOND + 1, 180 * SECOND)
    work = integer(accounting["work_ns"], 1, deadline - 68 * SECOND)
    cleanup = integer(accounting["cleanup_ns"], 1, min(46 * SECOND, deadline - 22 * SECOND - work))
    final = integer(accounting["final_ns"], 1, min(22 * SECOND, deadline - work - cleanup))
    exact(accounting["total_ns"], work + cleanup + final)

    def interval(offsets, after):
        if type(offsets) is not list or len(offsets) != 2:
            fail()
        start = integer(offsets[0], after, work - 1)
        end = integer(offsets[1], start + 1, work)
        return end

    observations = accounting["observation_offsets_ns"]
    if type(observations) is not list or len(observations) != 18:
        fail()
    retirements = accounting["retirement_offsets_ns"]
    if not historical and (type(retirements) is not list or len(retirements) != 17):
        fail()
    previous = 0
    for index, slot in enumerate(observations):
        if historical and index == 7:
            previous = interval(retirements, previous)
        previous = interval(slot, previous)
        if not historical and index < 17:
            # Verified absence is strictly after the effects and must
            # precede entry into the next observation (including its CREATE).
            previous = integer(retirements[index], previous + 1, work)
    return work


def validate_accounting(accounting, lane, backend, *, historical):
    reserved_field = () if historical else ("reserved_retirement_bytes",)
    keys(accounting, ("before_cleanup_calls", "before_cleanup_bytes", "retirement_calls",
                      "retirement_bytes", "cleanup_calls", "cleanup_bytes", "final_calls",
                      "final_bytes", "deadline_ns", "total_ns", "work_ns", "cleanup_ns", "final_ns",
                      "observation_offsets_ns", "retirement_offsets_ns", *reserved_field))
    extra_calls, extra_bytes = outer_snapshot_cost(backend)
    ordinary_calls = (9 if lane.startswith("debian11-") else 8) + extra_calls + 18 * 12 + 7 * 9
    reserved_calls = 0 if historical else 10 * 9
    before_calls = ordinary_calls + reserved_calls
    retire_calls = 7 * 9 + reserved_calls
    final_calls = 2 + extra_calls
    cleanup_calls = 11 * 9 - reserved_calls
    for key, value in (("before_cleanup_calls", before_calls), ("retirement_calls", retire_calls),
                       ("cleanup_calls", cleanup_calls), ("final_calls", final_calls)):
        exact(accounting[key], value)
    small = 8192 + 2048
    ordinary_limit = 2 * 1024 * 1024
    final_reserve = 2 * (65_550 + 8192) + extra_bytes
    if historical:
        reserved = 0
        retirement = integer(accounting["retirement_bytes"], 1, 7 * 9 * small)
    else:
        reserved = integer(accounting["reserved_retirement_bytes"], 10, reserved_calls * small)
        retirement = integer(accounting["retirement_bytes"], reserved + 7, reserved + 7 * 9 * small)
    before = integer(accounting["before_cleanup_bytes"], retirement + extra_bytes + 1,
                     ordinary_limit - final_reserve + reserved)
    terminal = integer(accounting["cleanup_bytes"], 1, cleanup_calls * small)
    final = integer(accounting["final_bytes"], 1 + extra_bytes, final_reserve)
    if (before - reserved + final > ordinary_limit or reserved + terminal > ordinary_limit
            or before + terminal + final > 2 * ordinary_limit
            or ordinary_calls + final_calls > 300 or before_calls + cleanup_calls + final_calls > 400):
        fail()
    return validate_timing(accounting, historical=historical)


def validate_runtime_filesystem_proof(proof, expected_context, *, outer_backend, historical=False):
    """Verify all 18 controls and accounting against independent harness facts."""
    try:
        validate_context(expected_context)
        keys(proof, ("schema_version", "contract", "context", "capability_admission",
                     "catalogue_admission", "init_effect_scope", "rootfs_probe_path", "cli_api",
                     "borrowed_image", "cases", "accounting", "cleanup"))
        for key, value in (("schema_version", 2 if historical else 3), ("contract", CONTRACT),
                           ("context", expected_context), ("capability_admission", []),
                           ("catalogue_admission", False), ("init_effect_scope", "pid1_indirection_only"),
                           ("cli_api", expected_context["rendering_api"]),
                           ("rootfs_probe_path", "/dockerlens-rootfs-canary")):
            exact(proof[key], value)
        validate_context(proof["context"])
        work = validate_accounting(proof["accounting"], expected_context["lane"], outer_backend,
                                   historical=historical)
        image = proof["borrowed_image"]
        keys(image, ("id", "identity", "removal"))
        if type(image["id"]) is not str or not image["id"].startswith("sha256:") or not canonical(image["id"][7:]):
            fail()
        exact(image["identity"], "unchanged")
        exact(image["removal"], "not_owned")
        cleanup = proof["cleanup"]
        keys(cleanup, ("containers", "rounds", "outstanding", "uncertain"))
        for key, value in (("containers", "absent"), ("rounds", 2), ("outstanding", 0), ("uncertain", False)):
            exact(cleanup[key], value)
        if type(proof["cases"]) is not list or len(proof["cases"]) != 9:
            fail()
        # The outer daemon container and fixtures are the same native kind.
        # Reserve the independently bound outer ID before accepting any fixture.
        seen = {expected_context["outer"]["id"]}
        clocks = []
        for case, (name, init, readonly) in zip(proof["cases"], CASES):
            keys(case, ("case", "authored_init", "authored_readonly", "containers"))
            exact(case["case"], name)
            exact(case["authored_init"], init)
            exact(case["authored_readonly"], readonly)
            if type(case["containers"]) is not list or len(case["containers"]) != 2:
                fail()
            for record, role in zip(case["containers"], ("oracle", "rendered")):
                keys(record, FIELDS)
                if not canonical(record["id"]) or record["id"] in seen:
                    fail()
                seen.add(record["id"])
                for key, value in (("role", role), ("name", f"dl-runtime-{expected_context['run_id']}-{name}-{role}"),
                                   ("image_id", image["id"]),
                                   ("wire", "independent_cli" if role == "oracle" else "literal_rendered"),
                                   ("readonly_configured", readonly is True), ("pid1_pid", 1),
                                   ("probe_path_mount", False),
                                   ("running_after", True), ("restart_count", 0), ("cleanup", "absent")):
                    exact(record[key], value)
                # Omitted *bool may serialize absent/null or normalized false.
                if init is None:
                    if record["init_configured"] is not None and record["init_configured"] is not False:
                        fail()
                else:
                    exact(record["init_configured"], init)
                pid, ppid = record["worker_pid"], record["worker_ppid"]
                if type(pid) is not int or type(ppid) is not int or not 1 <= pid <= 4194304 or not 0 <= ppid <= 4194304:
                    fail()
                if (init is True and not (pid > 1 and ppid == 1)) or (init is not True and (pid != 1 or ppid != 0)):
                    fail()
                if record["worker_state"] not in ("R", "S"):
                    fail()
                code = record["write_exit"]
                if type(code) is not int or not 0 <= code <= 255:
                    fail()
                if readonly is True:
                    if code == 0:
                        fail()
                    exact(record["write_effect"], "erofs")
                    exact(record["readback"], "absent")
                else:
                    exact(code, 0)
                    exact(record["write_effect"], "written")
                    exact(record["readback"], "exact_canary")
                times = [timestamp_ns(record[key]) for key in
                         ("started_at", "process_observed_at", "write_observed_at", "running_after_at")]
                if (not times[0] < times[1] <= times[2] <= times[3]
                        or (clocks and times[0] < clocks[-1])):
                    fail()
                clocks.extend(times)
        # Engine UTC retains its own ordering and elapsed-span check. It is not
        # a conversion of the local monotonic offsets into a shared clock.
        if clocks[-1] - clocks[0] > work:
            fail()
        return {"contract": CONTRACT, "capability_admission": [], "catalogue_admission": False}
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        fail()


def read_runtime_filesystem_proof(path, capture_dir, expected_context, *, outer_backend, historical=False):
    """Borrow the existing stable, bounded owner-private direct-child reader."""
    try:
        return read_private_proof(path, capture_dir, FILENAME, expected_context,
                                  lambda proof, context: validate_runtime_filesystem_proof(
                                      proof, context, outer_backend=outer_backend, historical=historical))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        fail()


if __name__ == "__main__":
    try:
        if len(sys.argv) != 13 or re.fullmatch(r"0|[1-9][0-9]{0,9}", sys.argv[-1]) is None:
            fail()
        directory = Path(sys.argv[1])
        context = harness_context(directory, *sys.argv[2:-1])
        context["daemon_uid"] = int(sys.argv[-1])
        read_runtime_filesystem_proof(directory / FILENAME, directory, context,
                                      outer_backend=os.environ.get("NATIVE_OUTER_ENGINE"))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise SystemExit("invalid private runtime filesystem proof") from None
