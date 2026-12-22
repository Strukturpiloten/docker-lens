"""Project the first work panic and first cleanup refusal from exact selector 6."""

import os
import re
import stat
import sys
from pathlib import Path

LIMIT = 1_048_576
SOURCE_DIR = Path(__file__).resolve().parents[1] / "src"
SELECTED = b"native_network_tests::live_network_render_matches_engine"
RUNNING = b"running 1 test"
TEST_PREFIX = b"test " + SELECTED + b" ... "
FAILED = TEST_PREFIX + b"FAILED"
HEADER = b"---- " + SELECTED + b" stdout ----"
LISTED = b"    " + SELECTED
FAILURES = b"failures:"
SUMMARY = re.compile(
    rb"test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; "
    rb"[0-9]+ filtered out;(?: finished in [0-9]+\.[0-9]+s)?"
)
PANIC = re.compile(
    rb"thread '" + SELECTED + rb"'(?: \([0-9]{1,10}\))? panicked at "
    rb"src/(native_network_(?:rich|attachment)_tests)\.rs:([1-9][0-9]{0,5}):([1-9][0-9]{0,3}):"
)
PHASE = b"DOCKERLENS_NATIVE_RICH: phase="
PHASES = (b"context", b"oracle", b"oracle_cleanup", b"rendered", b"rendered_cleanup", b"final")
CLEANUP = re.compile(
    rb"DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: origin=(role|drop) role=(oracle|rendered) "
    rb"operation=(outer_ownership|inspect|status|ownership|delete|name_absence|id_absence) "
    rb"slot=(none|primary_network|secondary_network|ordinary_network|server|primary_peer)"
)
DROP_UNVERIFIED = b"DOCKERLENS_NATIVE_CHECK: network_attachment_cleanup_unverified"
DELETE_SITE = b"origin=role role=rendered operation=delete slot=server"
DELETE_MARKER = b"DOCKERLENS_NATIVE_DELETE_DETAIL"
DELETE_DETAIL = re.compile(
    DELETE_MARKER + rb": " + DELETE_SITE
    + rb" (?:result=(?:pre_io|capture|malformed_http|unknown)"
    rb"|exit=([1-9][0-9]{0,2})|signal=([1-9][0-9]?)|http=([1-5][0-9]{2}))"
)


def layout(lines):
    """Find the only test and its owned output, including the serial reporter."""
    if lines.count(RUNNING) != 1 or lines.count(LISTED) != 1:
        return None
    running, listed = lines.index(RUNNING), lines.index(LISTED)
    prefixes = [
        i for i, line in enumerate(lines) if line.startswith(TEST_PREFIX) and line != FAILED
    ]
    if prefixes:
        # Serial libtest writes the selected test prefix before running it. The
        # first diagnostic can share that line, with FAILED on a separate line.
        if len(prefixes) != 1 or lines.count(b"FAILED") != 1 or FAILED in lines:
            return None
        prefix, failed = prefixes[0], lines.index(b"FAILED")
        if not running < prefix < failed or any(lines[running + 1 : prefix]):
            return None
        lines[prefix] = lines[prefix][len(TEST_PREFIX) :]
        lines[failed] = FAILED
    if lines.count(FAILED) != 1:
        return None
    failed = lines.index(FAILED)
    summaries = [i for i, line in enumerate(lines) if line.lstrip().startswith(b"test result:")]
    if len(summaries) != 1 or not SUMMARY.fullmatch(lines[summaries[0]]):
        return None
    summary = summaries[0]
    if not running < failed < listed < summary:
        return None
    # Refuse foreign runs, test rows and capture blocks even if the selected
    # test's own envelope can also be found.
    before_summary = lines[:summary]
    if [line for line in before_summary if line.lstrip().startswith(b"running ")] != [RUNNING] or [
        line for line in before_summary if line.lstrip().startswith(b"test ")
    ] != [FAILED]:
        return None
    headings = [i for i, line in enumerate(before_summary) if line.lstrip() == FAILURES]
    if len(headings) != 2 or any(lines[i] != FAILURES for i in headings):
        return None
    output_heading, roster_heading = headings
    if (
        not failed < output_heading < roster_heading < listed < summary
        or any(lines[failed + 1 : output_heading])
        or [line for line in lines[roster_heading + 1 : summary] if line] != [LISTED]
    ):
        return None
    footer = [line for line in lines[summary + 1 :] if line]
    cargo_failure = b": test failed, to rerun pass `--lib`"
    if footer not in (
        [],
        [b"error" + cargo_failure],
        [b"\x1b[1m\x1b[91merror\x1b[0m" + cargo_failure],
    ):
        return None
    blocks = [i for i, line in enumerate(before_summary) if line.lstrip().startswith(b"----")]
    if not blocks and not any(lines[output_heading + 1 : roster_heading]):
        return running, failed, range(running + 1, failed), None
    if (
        len(blocks) == 1
        and output_heading < blocks[0] < roster_heading
        and lines[blocks[0]] == HEADER
        and not any(lines[output_heading + 1 : blocks[0]])
    ):
        return running, failed, range(blocks[0] + 1, roster_heading), blocks[0]
    return None


def cleanup_record(lines, phase, phase_index, owned_panic, owned, detached):
    rows = [i for i, line in enumerate(lines) if b"DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP" in line]
    if len(rows) != 1:
        return None
    index = rows[0]
    record = CLEANUP.fullmatch(lines[index])
    lower_bound = phase_index if owned_panic is None else owned_panic
    if not record or (index not in detached and not (index in owned and index > lower_bound)):
        return None
    origin, role, operation, slot = record.groups()
    if (operation == b"outer_ownership") != (slot == b"none"):
        return None
    active = phase.removesuffix(b"_cleanup")
    if role != active and not (
        active == b"rendered"
        and role == b"oracle"
        and operation in (b"name_absence", b"id_absence")
    ):
        return None
    drops = [i for i, line in enumerate(lines) if DROP_UNVERIFIED in line]
    if drops and (
        len(drops) != 1
        or drops[0] not in owned
        or drops[0] <= max(lower_bound, index)
        or lines[drops[0]] != DROP_UNVERIFIED
    ):
        return None
    if origin == b"role":
        return record[0] if phase.endswith(b"_cleanup") else None
    if drops and phase in (b"oracle", b"rendered"):
        return record[0]
    return None


def delete_detail(lines, cleanup, phase, owned, detached):
    if (
        phase != b"rendered_cleanup"
        or cleanup != b"DOCKERLENS_NATIVE_ATTACHMENT_CLEANUP: " + DELETE_SITE
    ):
        return None
    rows = [i for i, line in enumerate(lines) if DELETE_MARKER in line]
    if len(rows) != 1:
        return None
    index = rows[0]
    latch = lines.index(cleanup)
    # Rust writes the pair under the same stderr lock. Both rows must come
    # from the same reporter region, in order, even during captured libtest.
    if index != latch + 1 or not any(
        index in region and latch in region for region in (owned, detached)
    ):
        return None
    record = DELETE_DETAIL.fullmatch(lines[index])
    if record is None:
        return None
    exit_code, signal, http = record.groups()
    if (exit_code and int(exit_code) > 255) or (signal and int(signal) > 64) or http == b"204":
        return None
    return record[0]


def source_fingerprint(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def read_source(name):
    """Read the selected, stable regular child of the physical source directory."""
    descriptors = []
    try:
        directory = os.open(SOURCE_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(directory)
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= LIMIT:
            return None
        expected = source_fingerprint(before)
        descriptor = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        descriptors.append(descriptor)
        if source_fingerprint(os.fstat(descriptor)) != expected:
            return None
        data = os.read(descriptor, LIMIT + 1)
        if (
            len(data) == before.st_size
            and source_fingerprint(os.fstat(descriptor)) == expected
            and source_fingerprint(os.stat(name, dir_fd=directory, follow_symlinks=False))
            == expected
        ):
            return data
    except OSError:
        return None
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    return None


def primary_site(line):
    match = PANIC.fullmatch(line)
    if match is None:
        return None
    source, number, column = match.groups()
    data = read_source(source.decode("ascii") + ".rs")
    if data is None:
        return None
    lines = data.removesuffix(b"\n").split(b"\n")
    index = int(number) - 1
    if index >= len(lines):
        return None
    selected_line = lines[index].removesuffix(b"\r")
    # The assertion sites use printable ASCII. Tabs and wide characters can
    # change Rust's displayed column, so withhold coordinates on those lines.
    if (
        selected_line.isascii()
        and selected_line.decode("ascii").isprintable()
        and int(column) <= len(selected_line)
    ):
        return match.groups()
    return None


def project(data):
    if len(data) > LIMIT or b"\0" in data or not data.endswith(b"\n"):
        return
    lines = data.split(b"\n")
    envelope = layout(lines)
    if envelope is None:
        return
    running, failed, owned, captured = envelope
    transitions = [
        (i, line.removeprefix(PHASE))
        for i, line in enumerate(lines)
        if b"DOCKERLENS_NATIVE_RICH" in line
    ]
    if (
        not transitions
        or any(i not in owned or not lines[i].startswith(PHASE) for i, _ in transitions)
        or tuple(phase for _, phase in transitions) != PHASES[: len(transitions)]
    ):
        return
    phase_index, phase = transitions[-1]
    # First panic of any thread, including direct writes outside the captured
    # block. A later selected-thread location cannot replace it.
    panics = [
        i
        for i, line in enumerate(lines)
        if line.lstrip().startswith(b"thread ") and b"panicked at" in line
    ]
    owned_panic = next((i for i in panics if i in owned), None)
    if owned_panic is not None and owned_panic < phase_index:
        return
    if (
        panics
        and panics[0] in owned
        and phase_index < panics[0]
        and not phase.endswith(b"_cleanup")
    ):
        primary = primary_site(lines[panics[0]])
        if primary:
            yield (
                b"DOCKERLENS_NATIVE_RICH_PRIMARY: phase=%s source=%s line=%s column=%s"
                % (phase, *primary)
            )
    # The existing latch writes directly to stderr. On a captured run this
    # is before FAILED, while work markers and selected panics are in the block.
    detached = range(running + 1, failed) if captured is not None else range(0)
    cleanup = cleanup_record(lines, phase, phase_index, owned_panic, owned, detached)
    if cleanup:
        yield cleanup
        detail = delete_detail(lines, cleanup, phase, owned, detached)
        if detail:
            yield detail


if __name__ == "__main__":
    for row in project(sys.stdin.buffer.read(LIMIT + 1)):
        sys.stdout.buffer.write(row + b"\n")
