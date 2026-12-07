"""Project one exact Debian resolver startup outcome from a private journal slice."""

import json
import re
import sys

INPUT_LIMIT = 16384
ROW_LIMIT = 32
ID = re.compile(r"[0-9a-f]{64}")
JOURNAL_ID = re.compile(r"[0-9a-f]{32}")
MICROSECONDS = re.compile(r"[1-9][0-9]{15}")
LOGRUS = re.compile(r'time="[^"\s]+" level=error msg=("(?:[^"\\]|\\.)*")')
RESOLVER_ROW = re.compile(
    r"(Updating resolv[.]conf failed|Resolver Setup [Ff]unction failed|Resolver Start failed)"
    r' for container ([0-9a-f]{64}), "((?:[^"\\\r\n]|\\[^\r\n])*)"'
)


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def message_cause(message, peer):
    entry = LOGRUS.fullmatch(message)
    if entry is None:
        return None
    row = RESOLVER_ROW.fullmatch(json.loads(entry[1]))
    if row is None or row[2] != peer:
        return None
    if row[1] == "Updating resolv.conf failed":
        return "resolver_file"
    if row[1] in ("Resolver Setup function failed", "Resolver Setup Function failed"):
        return "namespace_setup"
    redirect = "setting up IP table rules failed: reexec failed:"
    if row[3].startswith(redirect + " "):
        helper_error = row[3][len(redirect) + 1 :]
        if helper_error == "fork/exec /proc/self/exe: resource temporarily unavailable":
            return "helper_spawn_eagain"
        if re.fullmatch(r"exit status [1-9][0-9]{0,2}", helper_error) and int(
            helper_error.rsplit(" ", 1)[1]
        ) <= 255:
            return "helper_exited"
    for prefix, cause in (
        ("error in opening name server socket listen udp 127.0.0.11:0:", "udp_bind"),
        ("error in opening name TCP server socket listen tcp 127.0.0.11:0:", "tcp_bind"),
        (redirect, "redirect_setup"),
    ):
        if row[3].startswith(prefix) and row[3][len(prefix) :].strip():
            return cause
    return "startup_error"


def classify(raw, peer, start, end):
    if len(raw) > INPUT_LIMIT or (raw and not raw.endswith(b"\n")) or b"\0" in raw or b"\r" in raw:
        raise ValueError
    rows = raw.decode("utf-8").split("\n")[:-1]
    if len(rows) > ROW_LIMIT:
        raise ValueError
    causes = []
    boot_invocations = set()
    for line in rows:
        record = json.loads(line, object_pairs_hook=unique_fields)
        if not isinstance(record, dict):
            raise ValueError
        timestamp = record.get("__REALTIME_TIMESTAMP")
        if not isinstance(timestamp, str) or not MICROSECONDS.fullmatch(timestamp):
            raise ValueError
        if not start <= int(timestamp) <= end:
            continue
        boot = record.get("_BOOT_ID")
        invocation = record.get("_SYSTEMD_INVOCATION_ID")
        message = record.get("MESSAGE")
        if (
            record.get("_UID") != "1000"
            or record.get("_SYSTEMD_USER_UNIT") != "docker.service"
            or not isinstance(boot, str)
            or not JOURNAL_ID.fullmatch(boot)
            or not isinstance(invocation, str)
            or not JOURNAL_ID.fullmatch(invocation)
            or not isinstance(message, str)
            or any(c in message for c in "\0\r\n")
        ):
            raise ValueError
        boot_invocations.add((boot, invocation))
        cause = message_cause(message, peer)
        if cause is not None:
            causes.append(cause)
    if len(boot_invocations) > 1 or len(causes) > 1:
        raise ValueError
    return causes[0] if causes else "unobserved"


def main(args):
    try:
        peer, start, end = args
        if not ID.fullmatch(peer) or not all(
            MICROSECONDS.fullmatch(value) for value in (start, end)
        ):
            raise ValueError
        start, end = int(start), int(end)
        if not 0 <= end - start <= 75_000_000:
            raise ValueError
        result = classify(sys.stdin.buffer.read(INPUT_LIMIT + 1), peer, start, end)
    except (ValueError, RecursionError, OSError):
        return 2
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
