#!/usr/bin/python3 -I
"""Select a fixed, existing GNU timeout, then exec the original timer unchanged.

This is a host-only test prerequisite. It neither installs a provider nor accepts
an executable from PATH or environment. Selection precedes the timer's original
window; it creates no new session, group, retry, or replacement deadline.
"""

import os
import re
import stat
import subprocess
import sys
import time
from collections import deque

PATHS = ("/usr/bin/gnutimeout", "/usr/bin/timeout")
VERSION = re.compile(rb"timeout \(GNU coreutils\) ([0-9]+(?:\.[0-9]+){1,3})")
PREREQUISITE = "DockerLens prerequisite: existing GNU timeout required (/usr/bin/gnutimeout or GNU /usr/bin/timeout)"


def selected_path():
    """Discover in isolated Python even when imported by an ordinary caller."""
    try:
        result = subprocess.run(
            ("/usr/bin/python3", "-I", os.path.abspath(__file__), "--path"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            path = result.stdout.decode("ascii").removesuffix("\n")
            if path in PATHS:
                return path
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        pass
    raise RuntimeError(PREREQUISITE)


def ordinary_owner():
    """Read the kernel's display UID for an unmapped owner, when usable."""
    try:
        with open("/proc/sys/kernel/overflowuid", "rb") as source:
            value = source.read(16)
        if re.fullmatch(rb"[1-9][0-9]{0,9}\n", value):
            uid = int(value)
            if os.geteuid() not in (0, uid):
                return uid
    except OSError:
        pass
    return 0


def trusted_file(path, owner):
    """Check every component, including directories traversed by symlinks."""
    resolved = "/"
    pending = deque(path.split("/")[1:])
    links = 0
    root = os.lstat(resolved)
    if not stat.S_ISDIR(root.st_mode) or root.st_uid not in (0, owner) or root.st_mode & 0o022:
        raise OSError("unsafe timeout directory")
    while pending:
        part = pending.popleft()
        if part in ("", ".", ".."):
            if part == "..":
                resolved = os.path.dirname(resolved)
            continue
        component = os.path.join(resolved, part)
        info = os.lstat(component)
        if info.st_uid not in (0, owner):
            raise OSError("untrusted timeout owner")
        if stat.S_ISLNK(info.st_mode):
            links += 1
            if links > 40:
                raise OSError("timeout symlink limit")
            target = os.readlink(component)
            if target.startswith("/"):
                resolved = "/"
            pending.extendleft(reversed(target.split("/")))
            continue
        if info.st_mode & 0o022:
            raise OSError("writable timeout path")
        if pending:
            if not stat.S_ISDIR(info.st_mode):
                raise OSError("unsafe timeout directory")
            resolved = component
        elif stat.S_ISREG(info.st_mode) and info.st_mode & 0o111 and not info.st_mode & 0o6000:
            return info
    raise OSError("unsafe timeout executable")


def select(*, deadline=None, ordinary=False):
    """Keep privileged selection root-owned, including the path to the executable."""
    owner = ordinary_owner() if ordinary else 0
    for path in PATHS:
        try:
            before = trusted_file(path, owner)
            budget = 2 if deadline is None else min(2, max(0, deadline - time.monotonic()))
            if budget <= 0:
                break
            version = subprocess.run(
                (path, "--version"),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                timeout=budget,
                check=False,
            )
            after = trusted_file(path, owner)
            if (
                (before.st_dev, before.st_ino, before.st_mode, before.st_uid)
                != (after.st_dev, after.st_ino, after.st_mode, after.st_uid)
                or version.returncode != 0
                or len(version.stdout) > 4096
            ):
                continue
            match = VERSION.fullmatch(version.stdout.split(b"\n", 1)[0])
            if match:
                return path, match[1].decode("ascii")
        except (OSError, subprocess.TimeoutExpired):
            continue
    raise RuntimeError(PREREQUISITE)


def main(argv):
    try:
        ordinary = argv[:1] == ["--ordinary"]
        if ordinary:
            argv = argv[1:]
        path, version = select(ordinary=ordinary)
        if argv == ["--path"]:
            print(path)
            return 0
        if argv == ["--identify"]:
            print(f"DOCKERLENS_GNU_TIMEOUT: path={path} version={version}")
            return 0
        if not argv:
            raise RuntimeError(PREREQUISITE)
        os.execv(path, (path, *argv))
    except (OSError, RuntimeError):
        print(PREREQUISITE, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
