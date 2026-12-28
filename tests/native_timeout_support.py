"""The same fixed host timer entry point used by native production callers."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

TIMER = str(Path(__file__).resolve().parents[1] / "scripts/native_gnu_timeout.py")
INERT_TIMER_PATH = "/usr/bin/timeout"


def system_timer(*, ordinary=False):
    """Use ordinary selection only to supervise inert, unprivileged test commands."""
    arguments = [TIMER, "--ordinary", "--path"] if ordinary else [TIMER, "--path"]
    return subprocess.check_output(arguments, text=True, timeout=5).strip()


def fixture_timer(path, *, process=True):
    """Install a selector only inside a fake command tree."""
    if process:
        # Preserve provider identity, GNU behavior and permission checks. Model
        # just the stat owner of the fixed provider and its path components.
        source = f"""#!/usr/bin/python3 -I
import os
import runpy
import sys
from types import SimpleNamespace

scope = runpy.run_path({TIMER!r})["select"].__globals__
trusted_file = scope["trusted_file"]
actual_lstat = os.lstat

def metadata(path):
    info = actual_lstat(path)
    return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_dev=info.st_dev, st_ino=info.st_ino)

def fixture_trust(path, owner):
    os.lstat = metadata
    try:
        return trusted_file(path, owner)
    finally:
        os.lstat = actual_lstat

scope["trusted_file"] = fixture_trust
select = scope["select"]

def selected_path():
    return select()[0]

if __name__ == "__main__":
    raise SystemExit(scope["main"](sys.argv[1:]))
"""
    else:
        source = f"""#!/usr/bin/python3 -I
import sys

if sys.argv[1:] != ["--path"]:
    raise SystemExit(2)
print({INERT_TIMER_PATH!r})
"""
    path.write_text(source)
    path.chmod(0o700)
    return path


def fixture_scripts(directory, *names):
    """Bind fresh copies of the helpers used by a controlled subprocess fixture."""
    directory.mkdir(exist_ok=True)
    for name in names:
        shutil.copy2(Path(TIMER).with_name(name), directory / name)
    fixture_timer(directory / Path(TIMER).name)
    return directory


def run_exact_fixture(argv, *, env, **kwargs):
    """Use the real runner with the fixture's fake Cargo and an inert timer boundary."""
    tools = Path(env["PATH"].split(os.pathsep)[0])
    cargo = tools / "cargo"
    if not cargo.is_file() or cargo.is_symlink():
        raise AssertionError("exact test fixture requires its own separate fake Cargo")
    source = Path(TIMER).parent
    argv = list(argv)
    wrapper = argv.index(next(arg for arg in argv if Path(arg).name == "run-exact-native-test.sh"))
    with tempfile.TemporaryDirectory(prefix="dl-exact-native-timer-") as temporary:
        root = Path(temporary)
        scripts = fixture_scripts(root / "scripts", "run-exact-native-test.sh")
        (root / "src").symlink_to(source.parent / "src", target_is_directory=True)
        for name in (
            "native_supplementary_diagnostic.py",
            "native_kernel_start_diagnostic.py",
            "native_network_rich_diagnostic.py",
        ):
            (scripts / name).symlink_to(source / name)
        argv[wrapper] = str(scripts / "run-exact-native-test.sh")
        return subprocess.run(argv, env=env, **kwargs)
