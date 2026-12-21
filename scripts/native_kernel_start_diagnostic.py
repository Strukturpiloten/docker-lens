"""Project one original selector-26 HTTP START or waited-process failure."""

import importlib.util
import os
import re
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "_kernel_capture_reader", Path(__file__).with_name("native_supplementary_diagnostic.py"))
_capture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_capture)
SELECTED = "native_health_metadata_tests::lifecycle::kernel_settings::live_kernel_settings_match_engine"
PREFIX = "DOCKERLENS_NATIVE_KERNEL_START"
CASES = ("omitted", "false_zero", "true_one", "nnp_false_only", "nnp_true_only",
         "forward_zero_only", "forward_one_only")
FIELDS = r"slot=(0|[1-9]|1[0-3]) case=(omitted|false_zero|true_one|nnp_false_only|nnp_true_only|forward_zero_only|forward_one_only) role=(oracle|rendered) op=start expected=204 actual=(0|[1-9][0-9]{0,4})"
CORE = re.compile(PREFIX + ": " + FIELDS)
DETAIL = re.compile(PREFIX + "_DETAIL: " + FIELDS + r" envelope=(message|empty|invalid_json|invalid_shape|oversized|not_error_status) class=(identity|uidmap|userns|cgroup|network|storage|mount|runtime|permission|unclassified) reason=(operation_not_permitted|permission_denied|invalid_argument|not_found|resource_exhausted|timeout|unclassified)")
RUNTIME_REASONS = {
    "fork_eagain": ("resource_exhausted", "unclassified"),
    "fork_permission": ("operation_not_permitted", "permission_denied"),
    "spawn_eagain": ("resource_exhausted", "unclassified"),
    "resource_unavailable": ("resource_exhausted", "unclassified"),
    "final_pid_pipe_eof": ("unclassified",),
    "final_pid_pipe_reset": ("unclassified",),
}
START_SITE = "src/native_lifecycle_tests.rs:1065:5:"
SUMMARY = re.compile(r"test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; [0-9]+ filtered out;(?: finished in [0-9.]+s)?")
PANIC = re.compile(r"thread '" + re.escape(SELECTED) + r"'(?: \([0-9]{1,10}\))? panicked at " + re.escape(START_SITE))

WAIT_PREFIX = "DOCKERLENS_NATIVE_KERNEL_WAIT"
WAIT = re.compile(
    WAIT_PREFIX + r": slot=(0|[1-9]|1[0-3]) role=(oracle|rendered)"
    r" op=(absence|create|bind_inspect|start|running_inspect|observe|stable_inspect)"
    r" route=(http|cli) termination=(exit|signal) code=([1-9][0-9]{0,2})"
    r" stderr=(empty|unclassified)"
)
WAIT_GUARD = re.compile(
    r"^[ ]*kernel_wait::observe\(self\.status, self\.error\.is_empty\(\)\);\n"
    r"(?P<assertion>(?P<indent>[ ]*)assert!\()\n[ ]*self\.status\.success\(\) \|\| CAPABILITIES_COMMAND"
    r"\.with\(\|scope\| scope\.get\(\)\.is_some\(\)\),\n"
    r'[ ]*"original native command must complete successfully"\n[ ]*\);$',
    re.MULTILINE,
)


def _failure(data, selected, status):
    if (selected != SELECTED or status != 101 or len(data) > 1048576
            or not data.endswith(b"\n") or any(byte in data for byte in (b"\0", b"\r", b"\v", b"\f"))):
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return None
    if any(separator in text for separator in ("\x85", "\u2028", "\u2029")):
        return None
    lines = text.split("\n")
    if any(line.lstrip().startswith("---- ") for line in lines):
        return None
    panics = [i for i, line in enumerate(lines) if re.match(r"\s*thread .*panicked at", line)]
    summaries = [i for i, line in enumerate(lines) if line.startswith("test result:")]
    if not panics or len(summaries) != 1 or not SUMMARY.fullmatch(lines[summaries[0]]):
        return None
    return lines, panics, summaries[0]


def _work_layout(lines, first, summary, at, index):
    roster = [i for i, line in enumerate(lines[:summary]) if line == "failures:"]
    if len(roster) not in (1, 2) or roster[-1] <= first:
        return None
    if len(roster) == 2 and any(line for line in lines[roster[0] + 1:roster[1]]):
        return None
    if [line for line in lines[roster[-1] + 1:summary] if line] != ["    " + SELECTED]:
        return None
    terminal = [(i, line) for i, line in enumerate(lines)
                if line == "FAILED" or (line.startswith("test ") and line.endswith(" ... FAILED"))]
    start = f"test {SELECTED} ... DOCKERLENS_NATIVE_CHECK: kernel_settings_context"
    starts = [i for i, line in enumerate(lines) if re.match(r"test \S+ \.\.\. ", line) and not line.endswith(" ... FAILED")]
    if len(terminal) != 1 or not first < terminal[0][0] < roster[0]:
        return None
    if terminal[0][1] == f"test {SELECTED} ... FAILED":
        if starts:
            return None
    elif terminal[0][1] != "FAILED" or len(starts) != 1 or lines[starts[0]] != start:
        return None
    context = [i for i, line in enumerate(lines) if line in ("DOCKERLENS_NATIVE_CHECK: kernel_settings_context", start)]
    running = [i for i, line in enumerate(lines) if line.startswith("running ")]
    phases = [(i, line) for i, line in enumerate(lines) if line.startswith("DOCKERLENS_NATIVE_CHECK: kernel_settings_") and line not in ("DOCKERLENS_NATIVE_CHECK: kernel_settings_context",)]
    slot8_witness = "DOCKERLENS_NATIVE_CHECK: kernel_settings_slot8_continuity"
    if any(slot8_witness in line and line != slot8_witness for line in lines):
        return None
    expected = ["effects"]
    if index >= 7:
        expected += ["capture", "retire", "effects"]
    if index == 13:
        expected += ["capture", "retire", "slot8_continuity", "retire", "effects"]
    if (len(context) != 1 or len(running) != 1 or lines[running[0]] != "running 1 test"
            or not running[0] < context[0] < at
            or [line for i, line in phases if i < first] != ["DOCKERLENS_NATIVE_CHECK: kernel_settings_" + phase for phase in expected]
            or any(not context[0] < i < at for i, _ in phases if i < first)):
        return None
    cleanup = [i for i, line in enumerate(lines) if line == "DOCKERLENS_NATIVE_CHECK: kernel_settings_cleanup"]
    if len(cleanup) != 1 or not first < cleanup[0] < terminal[0][0]:
        return None
    if [line for _, line in phases] != ["DOCKERLENS_NATIVE_CHECK: kernel_settings_" + phase for phase in [*expected, "cleanup"]]:
        return None
    return cleanup[0]


def project(data, selected, status):
    if (failure := _failure(data, selected, status)) is None:
        return ""
    lines, panics, summary = failure
    cores = [(i, CORE.fullmatch(line)) for i, line in enumerate(lines) if PREFIX + ":" in line]
    if len(cores) != 1 or cores[0][1] is None:
        return ""
    first = panics[0]
    at, core = cores[0]
    if (not PANIC.fullmatch(lines[first]) or not at < first < summary
            or lines[first + 1:first + 2] != ["closed health metadata equality failed"]):
        return ""
    slot, case, role, actual = core.groups()
    index = int(slot)
    if (case != CASES[index // 2] or role != ("oracle" if index % 2 == 0 else "rendered")
            or int(actual) > 65535 or actual == "204"):
        return ""
    if _work_layout(lines, first, summary, at, index) is None:
        return ""
    # Only the optional finite detail may intervene between the core and the
    # first original guard. Its absence/corruption cannot replace that failure.
    # Indentation can corrupt optional detail, but must not erase the core.
    # Recognize only its exact marker; do not normalize it into trusted detail.
    if any(line.strip() and not line.lstrip(" \t").startswith(PREFIX + "_DETAIL:") for line in lines[at + 1:first]):
        return ""
    details = [(i, line) for i, line in enumerate(lines) if PREFIX + "_DETAIL" in line]
    envelope, category, reason = "unavailable", "unclassified", "unclassified"
    extension = ""
    if len(details) == 1:
        detail_at, line = details[0]
        original, _, runtime = line.partition(" runtime_detail=")
        detail = DETAIL.fullmatch(original)
        if detail is not None and detail.groups()[:4] == core.groups() and at < detail_at < first:
            proposed = detail.groups()[4:]
            error_status = 400 <= int(actual) <= 599
            if ((proposed[0] == "message" and error_status)
                    or (proposed[1:] == ("unclassified", "unclassified")
                        and (proposed[0] == "not_error_status") != error_status)):
                envelope, category, reason = proposed
                if envelope == "message" and category == "runtime" and reason in RUNTIME_REASONS.get(runtime, ()):
                    extension = f" runtime_detail={runtime}"
    return lines[at] + f" envelope={envelope} class={category} reason={reason}" + extension


def project_wait(data, selected, status, lane, source):
    if lane != "upstream-rootless" or (failure := _failure(data, selected, status)) is None:
        return ""
    lines, panics, summary = failure
    guards = list(WAIT_GUARD.finditer(source))
    if len(guards) != 1 or any(PREFIX in line for line in lines):
        return ""
    guard = guards[0]
    site = f"src/native_health_metadata_tests.rs:{source.count(chr(10), 0, guard.start('assertion')) + 1}:{len(guard['indent']) + 1}:"
    panic = re.compile(r"thread '" + re.escape(SELECTED) + r"'(?: \([0-9]{1,10}\))? panicked at " + re.escape(site))
    first = panics[0]
    waits = [(i, WAIT.fullmatch(line)) for i, line in enumerate(lines) if WAIT_PREFIX in line]
    if len(waits) != 1 or waits[0][1] is None:
        return ""
    at, row = waits[0]
    if (not at < first < summary or lines[at + 1:first] not in ([], [""])
            or not panic.fullmatch(lines[first])
            or lines[first + 1:first + 2] != ["original native command must complete successfully"]):
        return ""
    slot, role, operation, route, termination, code, _ = row.groups()
    index, number = int(slot), int(code)
    oracle = index % 2 == 0
    # Selector 26 uses lifecycle::start for both roles. Only create is role-dependent.
    cli = operation == "observe" or (operation == "create" and oracle)
    if role != ("oracle" if oracle else "rendered") or route != ("cli" if cli else "http"):
        return ""
    if (termination == "exit" and (number > 255 or number in (124, 125, 126, 127, 137))
            or termination == "signal" and number > 64):
        return ""
    cleanup = _work_layout(lines, first, summary, at, index)
    if cleanup is None or any(other < cleanup for other in panics[1:]):
        return ""
    return lines[at]


def main():
    if len(sys.argv) != 4:
        return
    try:
        data = _capture.read_capture(sys.argv[1])
        selected, status = sys.argv[2], int(sys.argv[3])
        result = project(data, selected, status)
        if not result and os.environ.get("NATIVE_LANE") == "upstream-rootless":
            source = Path(__file__).parent.parent / "src/native_health_metadata_tests.rs"
            result = project_wait(data, selected, status, "upstream-rootless", source.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if result:
        print(result)


if __name__ == "__main__":
    main()
