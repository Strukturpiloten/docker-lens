"""Join one closed selector-11 UID payload to its current Rust guard."""

import os
from pathlib import Path
import re
import stat
import sys


SOURCE_DIR = Path(__file__).resolve().parents[1] / "src"
SOURCE_NAME = "native_port_tests.rs"
SOURCE_LIMIT = 524_288
DETAIL = re.compile(
    rb"DOCKERLENS_NATIVE_PORT_DAEMON_UID_DIAG: outcome=(child_failure|malformed|"
    rb"mode_mismatch count=one uid=numeric|rejected count=(?:zero uid=missing|"
    rb"(?:one|multiple) uid=(?:missing|nonnumeric|numeric)))"
    rb"(?: complete=(?P<complete>0|1|many) incomplete=(?P<incomplete>0|1) race=(?P<race>0|1)"
    rb"(?: relation=(?P<relation>direct|none|unavailable)"
    rb" lifetime=(?P<lifetime>stable|changed|unavailable) peer=unavailable)?)?"
)
SITES = {
    b"child_failure": (
        rb'^        if !output\.status\.success\(\) \{\n'
        rb'            (panic!)\("DOCKERLENS_NATIVE_PORT_DAEMON_UID_DIAG: outcome=child_failure"\);\n'
        rb'        \}$'
    ),
    b"malformed": (
        rb'^        fn malformed\(\) -> ! \{\n'
        rb'            (panic!)\("DOCKERLENS_NATIVE_PORT_DAEMON_UID_DIAG: outcome=malformed"\);\n'
        rb'        \}$'
    ),
    b"mode_mismatch": (
        rb'^        let effective = self\.dockerd_effective_uid\(\);\n'
        rb'        (assert!)\(\n'
        rb'            if observed_rootless \{\n'
        rb'                effective > 0\n'
        rb'            \} else \{\n'
        rb'                effective == 0\n'
        rb'            \},\n'
        rb'            "DOCKERLENS_NATIVE_PORT_DAEMON_UID_DIAG: outcome=mode_mismatch count=one uid=numeric"\n'
        rb'        \);$'
    ),
    b"rejected": (
        rb'^        match \(count, uid_field, effective_uid\) \{\n'
        rb'            \("one", "numeric", Ok\(effective\)\) => effective,\n'
        rb'            _ => (panic!)\(\n'
        rb'                "DOCKERLENS_NATIVE_PORT_DAEMON_UID_DIAG: outcome=rejected count=\{count\} uid=\{uid_field\}\{suffix\}"\n'
        rb'            \),\n'
        rb'        \}$'
    ),
}


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_source():
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    directory = os.open(SOURCE_DIR, flags | os.O_DIRECTORY)
    try:
        before = os.stat(SOURCE_NAME, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= SOURCE_LIMIT:
            return None
        descriptor = os.open(SOURCE_NAME, flags, dir_fd=directory)
        try:
            if fingerprint(before) != fingerprint(os.fstat(descriptor)):
                return None
            data = os.read(descriptor, SOURCE_LIMIT + 1)
            if (
                len(data) == before.st_size
                and fingerprint(before) == fingerprint(os.fstat(descriptor))
                and fingerprint(before) == fingerprint(os.stat(SOURCE_NAME, dir_fd=directory, follow_symlinks=False))
                and os.path.samestat(os.fstat(directory), os.stat(SOURCE_DIR, follow_symlinks=False))
            ):
                return data
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)
    return None


def project(record):
    location, separator, payload = record.removesuffix(b"\n").partition(b"\n")
    if not separator or not re.fullmatch(rb"[1-9][0-9]{0,5}:[1-9][0-9]{0,3}:", location):
        return None
    match = DETAIL.fullmatch(payload)
    if match is None:
        return None
    classification = match[1]
    complete, incomplete, race = match.group("complete", "incomplete", "race")
    if complete is not None and (
        not classification.startswith(b"rejected count=multiple ")
        or (complete != b"many" and incomplete == race == b"0")
        or (incomplete == b"0" and not classification.endswith(b" uid=numeric"))
    ):
        return None
    relation, lifetime = match.group("relation", "lifetime")
    if relation is not None and (
        classification != b"rejected count=multiple uid=numeric"
        or (complete, incomplete, race) != (b"many", b"0", b"0")
        or (relation != b"unavailable" and lifetime != b"stable")
        or os.environ.get("NATIVE_LANE") != "debian11-rootless"
        or os.environ.get("NATIVE_DAEMON_MODE") != "rootless"
    ):
        return None
    outcome = classification.split(b" ", 1)[0]
    try:
        data = read_source()
    except OSError:
        return None
    if data is None:
        return None
    sites = list(re.finditer(SITES[outcome], data, re.MULTILINE))
    if len(sites) != 1:
        return None
    prefix = data[:sites[0].start(1)]
    line = prefix.count(b"\n") + 1
    column = len(prefix.rsplit(b"\n", 1)[-1]) + 1
    if location == f"{line}:{column}:".encode():
        return payload
    return None


if __name__ == "__main__":
    record = sys.stdin.buffer.read(257)
    if len(record) <= 256 and record.endswith(b"\n"):
        detail = project(record)
        if detail is not None:
            sys.stdout.buffer.write(detail + b"\n")
