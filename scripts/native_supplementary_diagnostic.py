"""Closed first-panic projection from one bounded selector-25 capture."""

import os
import re
import stat
import sys

SELECTED = "native_health_metadata_tests::lifecycle::supplementary_groups::live_supplementary_groups_match_engine"
PREFIX = "DOCKERLENS_NATIVE_SUPPLEMENTARY_"
EFFECTS = "DOCKERLENS_NATIVE_CHECK: supplementary_groups_effects"
BOUNDARY = re.compile(r"DOCKERLENS_NATIVE_CHECK: supplementary_groups_(capture|cleanup|proof)")
SUMMARY = re.compile(r"test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;(?: finished in [0-9.]+s)?")
PANIC = re.compile(r"thread '" + re.escape(SELECTED) + r"'(?: \([0-9]{1,10}\))? panicked at src/native_(?:supplementary_groups|health_metadata|lifecycle)_tests\.rs:[1-9][0-9]{0,5}:[1-9][0-9]{0,3}:")
FIELDS = r"step=([1-9][0-9]?) case=(omitted|one|pair|named|mixed|unknown) role=(oracle|rendered) op=(absence_lookup|create_cli|create_rendered|bind_inspect|start|inspect_before|prepare|collect|inspect_after|group_database)"
STAGE = re.compile(PREFIX + "STAGE: " + FIELDS)
CHILD = re.compile(PREFIX + "CHILD: " + FIELDS + r" layer=(outer_exec_timer|curl_timer) termination=(exit|signal) value=([1-9][0-9]{0,2})")
HTTP = re.compile(PREFIX + "HTTP: " + FIELDS + r" site=lifecycle_start expected=204 actual=([0-9]{1,5}) envelope=(message|empty|invalid_json|invalid_shape|oversized|not_error_status) class=(identity|uidmap|userns|cgroup|network|storage|mount|runtime|permission|unclassified|unavailable) reason=(operation_not_permitted|permission_denied|invalid_argument|not_found|resource_exhausted|timeout|unclassified|unavailable)")
MATERIALIZATION = re.compile(PREFIX + "MATERIALIZATION: " + FIELDS + r" image=(match|mismatch|unavailable) user=(match|mismatch|unavailable) command=(match|mismatch|unavailable) groups=(match|mismatch|unavailable) cleanup=(owned|identity_mismatch|unavailable) state=(created|running|paused|restarting|removing|exited|dead|unknown|unavailable) running=(true|false|unavailable) dead=(true|false|unavailable) oom=(true|false|unavailable) error=(empty|unclassified|unavailable) reason=(none|unclassified|unavailable)")
# Exact reviewed shared guard, not another equality with the same closed payload.
# The source-position regression must pass whenever this assertion moves.
START_SITE = "src/native_lifecycle_tests.rs:1065:5:"


def sequence():
    result = []
    for case in ("omitted", "one", "pair", "named", "mixed"):
        if case == "named":
            result.append(("omitted", "oracle", "group_database"))
        for role in ("oracle", "rendered"):
            result.append((case, role, "absence_lookup"))
            result.append((case, role, "create_cli" if role == "oracle" else "create_rendered"))
            result.extend((case, role, op) for op in
                          ("bind_inspect", "start", "inspect_before", "prepare", "collect", "inspect_after"))
    result.extend(("unknown", "rendered", op) for op in
                  ("absence_lookup", "create_rendered", "bind_inspect", "inspect_before", "start", "inspect_after"))
    return result


def layers(case, role, operation):
    if operation in ("prepare", "collect", "group_database"):
        return {"outer_exec_timer"}
    if operation == "create_cli":
        return {"outer_exec_timer"}
    return {"curl_timer"}


def materialization_detail(lines, stage, first, terminal):
    # This optional companion cannot repair or discard the independently
    # authenticated original HTTP record. Its own chronology remains strict.
    candidates = [(at, MATERIALIZATION.fullmatch(line)) for at, line in enumerate(lines)
                  if PREFIX + "MATERIALIZATION" in line]
    if len(candidates) != 1 or candidates[0][1] is None:
        return ""
    at, match = candidates[0]
    cleanup = [i for i, line in enumerate(lines) if line == "DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup"]
    if (match.groups()[:4] != stage or stage[3] != "start"
            or len(cleanup) != 1 or not first < cleanup[0] < at < terminal):
        return ""
    (_step, _case, _role, _op, _image, _user, _command, _groups,
     custody, state, running, dead, oom, error, reason) = match.groups()
    if custody != "owned" and any(field != "unavailable" for field in (state, running, dead, oom, error, reason)):
        return ""
    if (error, reason) not in (("empty", "none"), ("unclassified", "unclassified"), ("unavailable", "unavailable")):
        return ""
    return "\n" + lines[at]


def project(data, selected, status):
    # 101 belongs to this completed libtest panic, not to the underlying child.
    # A wrapper timeout, missing/truncated summary or rejected capture has no
    # authentic selected-test failure boundary for this projection.
    if (selected != SELECTED or status != 101 or len(data) > 1048576
            or not data.endswith(b"\n") or any(byte in data for byte in (b"\0", b"\r", b"\v", b"\f"))):
        return ""
    try:
        text = data.decode("utf-8")
        if any(separator in text for separator in ("\x85", "\u2028", "\u2029")):
            return ""
        lines = text.split("\n")
    except UnicodeError:
        return ""
    # Forced nocapture has no per-test stdout/stderr capture owner. Such a
    # banner would compete with the selected thread/row/roster attribution.
    if any(line.lstrip().startswith("---- ") for line in lines):
        return ""
    summaries = [i for i, line in enumerate(lines) if line.startswith("test result:")]
    panics = [i for i, line in enumerate(lines) if re.match(r"\s*thread .*panicked at", line)]
    if len(summaries) != 1 or not SUMMARY.fullmatch(lines[summaries[0]]) or not panics:
        return ""
    first = panics[0]
    if not PANIC.fullmatch(lines[first]) or first >= summaries[0]:
        return ""
    summary = summaries[0]
    roster = [i for i, line in enumerate(lines[:summary]) if line == "failures:"]
    if len(roster) not in (1, 2) or roster[-1] <= first:
        return ""
    if len(roster) == 2 and any(line for line in lines[roster[0] + 1:roster[1]]):
        return ""
    if [line for line in lines[roster[-1] + 1:summary] if line] != ["    " + SELECTED]:
        return ""
    # Rust 1.98.1 nocapture supports parallel completion rows and a serial
    # selected start prefix joined with its sole bare FAILED terminal row.
    failed = f"test {SELECTED} ... FAILED"
    start = f"test {SELECTED} ... DOCKERLENS_NATIVE_CHECK: supplementary_groups_context"
    terminal = [(i, line) for i, line in enumerate(lines)
                if line == "FAILED" or (line.startswith("test ") and line.endswith(" ... FAILED"))]
    starts = [i for i, line in enumerate(lines) if re.match(r"test \S+ \.\.\. ", line) and not line.endswith(" ... FAILED")]
    if len(terminal) != 1 or not first < terminal[0][0] < roster[0]:
        return ""
    if terminal[0][1] == failed:
        if starts:
            return ""
    elif terminal[0][1] == "FAILED":
        if len(starts) != 1 or lines[starts[0]] != start or starts[0] >= first:
            return ""
    else:
        return ""
    phases = [i for i, line in enumerate(lines) if line == EFFECTS]
    if len(phases) != 1 or phases[0] >= first:
        return ""
    running = [i for i, line in enumerate(lines) if line.startswith("running ")]
    if len(running) != 1 or lines[running[0]] != "running 1 test" or running[0] >= phases[0]:
        return ""
    if starts and not running[0] < starts[0] < phases[0]:
        return ""
    context = [i for i, line in enumerate(lines) if line in
               ("DOCKERLENS_NATIVE_CHECK: supplementary_groups_context", start)]
    if len(context) != 1 or not running[0] < context[0] < phases[0]:
        return ""
    if any(BOUNDARY.fullmatch(line) and line != "DOCKERLENS_NATIVE_CHECK: supplementary_groups_capture" for line in lines[phases[0] + 1:first]):
        return ""
    expected, stage, child, child_at, count = sequence(), None, None, 0, 0
    http = None
    captured = False
    for at, line in enumerate(lines):
        if line == "DOCKERLENS_NATIVE_CHECK: supplementary_groups_capture":
            if captured or not phases[0] < at < first or count != 49 or child is not None or http is not None:
                return ""
            captured = True
            continue
        if PREFIX not in line:
            continue
        if PREFIX + "MATERIALIZATION" in line:
            continue
        if not phases[0] < at < first:
            return ""
        match = STAGE.fullmatch(line)
        if match:
            count += 1
            if child is not None or http is not None or count > len(expected) or int(match[1]) != count or match.groups()[1:] != expected[count - 1]:
                return ""
            stage = match.groups()
            continue
        match = HTTP.fullmatch(line)
        if match:
            if child is not None or http is not None or stage is None or match.groups()[:4] != stage:
                return ""
            _step, case, _role, operation, status, envelope, category, reason = match.groups()
            actual = int(status)
            if (case == "unknown" or operation != "start" or actual == 204 or actual > 65535
                    or str(actual) != status or not lines[first].endswith(" panicked at " + START_SITE)):
                return ""
            if envelope == "message":
                if not 400 <= actual <= 599 or category == "unavailable" or reason == "unavailable":
                    return ""
            elif category != "unavailable" or reason != "unavailable":
                return ""
            elif (envelope == "not_error_status") == (400 <= actual <= 599):
                return ""
            http, child_at = (line, status), at
            continue
        match = CHILD.fullmatch(line)
        if not match or child is not None or http is not None or stage is None or match.groups()[:4] != stage:
            return ""
        case, role, operation, layer, termination, value = match.groups()[1:]
        if layer not in layers(case, role, operation) or int(value) > (255 if termination == "exit" else 64):
            return ""
        child, child_at = line, at
    if stage is None or (count >= 50 and not captured) or (captured and count == 49 and (child is not None or http is not None)):
        return ""
    if child is not None or http is not None:
        # The original failure record must immediately precede the matching
        # selected guard, not a later unrelated assertion.
        if any(line.strip() for line in lines[child_at + 1:first]):
            return ""
        if http is not None:
            line, _status = http
            if lines[first + 1:first + 2] != ["closed health metadata equality failed"]:
                return ""
            return line + materialization_detail(lines, stage, first, terminal[0][0])
        if ("src/native_lifecycle_tests.rs:" in lines[first] or first + 1 >= len(lines)
                or lines[first + 1] != "original native command must complete successfully"):
            return ""
        return child
    return PREFIX + "STAGE: step={} case={} role={} op={} waited_status=unobserved".format(*stage)


def read_capture(path):
    directory, name = os.path.split(path)
    if name != "run.raw":
        raise ValueError()
    owner = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(owner)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError()
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=owner)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                    or before.st_size > 1048576):
                raise ValueError()
            data = stream.read(1048577)
            after = os.fstat(stream.fileno())
            named = os.stat(name, dir_fd=owner, follow_symlinks=False)
            def identity(value):
                return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
                        value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
            if (identity(before) != identity(after) or identity(after) != identity(named)
                    or len(data) != before.st_size):
                raise ValueError()
            return data
    finally:
        os.close(owner)


def main():
    if len(sys.argv) != 4:
        return
    try:
        result = project(read_capture(sys.argv[1]), sys.argv[2], int(sys.argv[3]))
    except (OSError, ValueError):
        return
    if result:
        print(result)


if __name__ == "__main__":
    main()
