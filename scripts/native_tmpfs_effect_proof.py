"""Closed tmpfs-effect-v2 reader; no runtime calls or admission."""

import json
import os
from pathlib import Path
import re
import stat
import sys

CONTRACT = "tmpfs-effect-v2"
FILENAME = "tmpfs-effect-v2.json"
COVERAGE = "explicit_1MiB_0700_and_2MiB_0750_plus_omitted_size_only_mode_only_rw_ro"
CASES = ((1048576, 0o700, False), (1048576, 0o700, True),
         (2097152, 0o750, False), (2097152, 0o750, True))
PARTIAL = (("/dl-tmpfs-default", None, None), ("/dl-tmpfs-size", 1048576, None))
MODE_ONLY = (("/dl-tmpfs-mode", None, 0o750),)
LANES = ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless")
HEX = re.compile(r"[0-9a-f]{64}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
RUN = re.compile(r"[a-zA-Z0-9]{8}\Z")


class ContractError(ValueError):
    """Value-free refusal, not a native unsupported-effect result."""


def require(condition):
    if not condition:
        raise ContractError("tmpfs proof refused")


def fields(value, keys):
    require(type(value) is dict and set(value) == set(keys.split()))


def exact(actual, expected):
    """Recursive equality that does not confuse bool with integers."""
    require(type(actual) is type(expected))
    if type(expected) is dict:
        require(set(actual) == set(expected))
        for key in expected:
            exact(actual[key], expected[key])
    elif type(expected) is list:
        require(len(actual) == len(expected))
        for left, right in zip(actual, expected):
            exact(left, right)
    else:
        require(actual == expected)


def hexadecimal(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def image_id(value):
    return type(value) is str and value.startswith("sha256:") and hexadecimal(value[7:])


def context(value):
    fields(value, "candidate_sha run_id lane engine_release rendering_api acquisition_api mode docker_package fixture_image daemon_uid outer")
    require(type(value["candidate_sha"]) is str and SHA.fullmatch(value["candidate_sha"]))
    require(type(value["run_id"]) is str and RUN.fullmatch(value["run_id"]))
    require(value["lane"] in LANES)
    debian = value["lane"].startswith("debian11-")
    exact(value["mode"], value["lane"].rsplit("-", 1)[1])
    exact(value["rendering_api"], "1.41" if debian else "1.56")
    exact(value["acquisition_api"], "1.41" if debian else "1.49")
    exact(value["docker_package"], "20.10.5+dfsg1-1+deb11u2" if debian else "")
    require(value["engine_release"] in (("20.10.5", "20.10.5+dfsg1") if debian else ("29.8.1",)))
    require(type(value["daemon_uid"]) is int and value["daemon_uid"] >= 0)
    require((value["daemon_uid"] == 0) == (value["mode"] == "rootful"))
    fixture = value["fixture_image"]
    require(type(fixture) is str and len(fixture) <= 256 and not any(c.isspace() for c in fixture))
    require(fixture.startswith("docker.io/library/busybox:") and "@" in fixture)
    require(image_id(fixture.rsplit("@", 1)[1]))
    outer = value["outer"]
    fields(outer, "id name owner image data_volume socket_source privileged memory_bytes cpu_quota cpu_period pids_limit")
    require(hexadecimal(outer["id"]))
    exact(outer["name"], "dl-native-" + value["run_id"])
    exact(outer["owner"], value["run_id"])
    exact(outer["data_volume"], "dl-native-data-" + value["run_id"])
    require(type(outer["image"]) is str and len(outer["image"]) <= 256 and "@" in outer["image"])
    require(image_id(outer["image"].rsplit("@", 1)[1]))
    require(type(outer["socket_source"]) is str and outer["socket_source"].startswith("/") and len(outer["socket_source"]) <= 4096)
    for key, expected in (("privileged", True), ("memory_bytes", 4294967296),
                          ("cpu_quota", 200000), ("cpu_period", 100000), ("pids_limit", 512)):
        exact(outer[key], expected)


def validate_mount(item, specification, read_only):
    target, size, mode = specification
    exact(item["configuration"], {"type": "tmpfs", "target": target,
          "size_bytes": size, "mode": mode, "read_only": read_only})
    effect = item["effect"]
    fields(effect, "filesystem capacity_bytes mode mount_access write_outcome saturation_bytes")
    actual_size, actual_mode = effect["capacity_bytes"], effect["mode"]
    require(type(actual_size) is int and 0 < actual_size <= 2**63 - 1)
    require(type(actual_mode) is int and 0 <= actual_mode <= 0o7777)
    if size is not None:
        exact(actual_size, size)
    if mode is not None:
        exact(actual_mode, mode)
    if read_only:
        outcome, saturation = "refused", 0
    elif size is not None:
        outcome, saturation = "written_then_enospc", size
    else:
        outcome, saturation = "written", None
    exact(effect["filesystem"], "tmpfs")
    exact(effect["mount_access"], "ro" if read_only else "rw")
    exact(effect["write_outcome"], outcome)
    exact(effect["saturation_bytes"], saturation)


def validate(proof, expected_context):
    """Expected context MUST come independently from the trusted harness.

    This is one lane, not four-lane qualification. Returned values deliberately
    contain no capabilities/shapes and cannot admit the numeric option domain.
    """
    context(expected_context)
    fields(proof, "schema_version contract admission context apis borrowed_image cases limits coverage cleanup")
    exact(proof["schema_version"], 2)
    exact(proof["contract"], CONTRACT)
    exact(proof["admission"], "unadmitted")
    context(proof["context"])
    exact(proof["context"], expected_context)
    api = expected_context["rendering_api"]
    exact(proof["apis"], {"fixture_cli": api, "renderer": api, "request": api})
    borrowed = proof["borrowed_image"]
    fields(borrowed, "id identity removal")
    require(image_id(borrowed["id"]))
    exact(borrowed["identity"], "unchanged")
    exact(borrowed["removal"], "not_owned")
    exact(proof["limits"], {"containers": 8, "deadline_seconds": 180, "retries": 0})
    exact(proof["coverage"], COVERAGE)
    exact(proof["cleanup"], {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False})
    require(type(proof["cases"]) is list and len(proof["cases"]) == 4)
    seen = {expected_context["outer"]["id"]}
    for number, (size, mode, read_only) in enumerate(CASES):
        case = proof["cases"][number]
        fields(case, "size_bytes mode read_only containers")
        for key, expected in (("size_bytes", size), ("mode", mode), ("read_only", read_only)):
            exact(case[key], expected)
        require(type(case["containers"]) is list and len(case["containers"]) == 2)
        partial_specs = PARTIAL if number < 2 else MODE_ONLY
        for role_number, role in enumerate(("oracle", "rendered")):
            item = case["containers"][role_number]
            fields(item, "role id name owner image_id configuration effect partial")
            exact(item["role"], role)
            require(hexadecimal(item["id"]) and item["id"] not in seen)
            seen.add(item["id"])
            exact(item["name"], f"dl-tmpfs-{expected_context['run_id']}-{2 * number + role_number}")
            exact(item["owner"], expected_context["run_id"])
            exact(item["image_id"], borrowed["id"])
            validate_mount(item, ("/dl-tmpfs", size, mode), read_only)
            partial = item["partial"]
            require(type(partial) is list and len(partial) == len(partial_specs))
            for mount, specification in zip(partial, partial_specs):
                fields(mount, "configuration effect")
                validate_mount(mount, specification, read_only)
        # Compare actual defaults across roles after independently validating
        # each closed observation. Never promote defaults into authored options.
        exact(case["containers"][0]["partial"], case["containers"][1]["partial"])
    return {"contract": CONTRACT, "admission": "unadmitted", "coverage": COVERAGE}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def identity(metadata):
    # Reading may change atime; it is not an identity or content guard.
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
            metadata.st_gid, metadata.st_nlink, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns)


def read_proof(path):
    """Read a bounded owner-private regular file, never a symlink or hardlink.

    Caller supplies an already authenticated private directory, not an arbitrary
    path from the proof. The CLI supplies the independent harness context.
    """
    descriptor = directory_fd = None
    try:
        directory = os.path.dirname(path)
        require(os.path.isabs(path) and os.path.basename(path) == FILENAME)
        require(os.path.realpath(directory) == directory)
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        held = os.fstat(directory_fd)
        require(held.st_uid == os.getuid() and stat.S_IMODE(held.st_mode) == 0o700)
        descriptor = os.open(FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory_fd)
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1)
        require(before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o600)
        require(0 < before.st_size <= 16384)
        data = os.read(descriptor, 16385)
        after = os.fstat(descriptor)
        named = os.stat(FILENAME, dir_fd=directory_fd, follow_symlinks=False)
        directory_now = os.stat(directory, follow_symlinks=False)
        require(len(data) == before.st_size and identity(before) == identity(after)
                and identity(after) == identity(named))
        require(directory_now.st_dev == held.st_dev and directory_now.st_ino == held.st_ino
                and stat.S_IMODE(directory_now.st_mode) == 0o700
                and directory_now.st_uid == os.getuid()
                and os.path.realpath(directory) == directory)
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda _: require(False))
    except (OSError, UnicodeError, ValueError, RecursionError, TypeError):
        raise ContractError("tmpfs proof refused") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if directory_fd is not None:
            os.close(directory_fd)


if __name__ == "__main__":
    from native_network_rich_proof import harness_context

    try:
        if len(sys.argv) != 13 or re.fullmatch(r"0|[1-9][0-9]{0,9}", sys.argv[-1]) is None:
            require(False)
        directory = Path(sys.argv[1])
        expected = harness_context(directory, *sys.argv[2:-1])
        expected["daemon_uid"] = int(sys.argv[-1])
        validate(read_proof(directory / FILENAME), expected)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise SystemExit("invalid private tmpfs effect proof") from None
