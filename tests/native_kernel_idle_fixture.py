"""Inert host-process adapter for exact source programs, not namespace proof.

Only PID1/root assumptions, /proc/1 and the guest-owned paths/executable alias
are translated to owned host identities. No user/net/PID namespace is created.
"""

import os
import re
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path


def programs(source):
    text = (Path(source) / "src/native_kernel_settings_tests.rs").read_text()
    return {name: re.search(r'const ' + name + r': &str = r#"(.*?)"#;', text, re.S)[1]
            for name in ("PARENT", "CHILD", "OBSERVE")}


def descendants(pid):
    try:
        children = [int(value) for value in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except FileNotFoundError:
        return set()
    result = set(children)
    for child in children:
        result.update(descendants(child))
    return result


def status(pid):
    return {key: value.strip() for key, value in
            (line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())}


class Worker:
    def __init__(self, source, tools=None, failure=None):
        self.directory = tempfile.TemporaryDirectory(prefix="dl-kernel-idle-")
        self.root = Path(self.directory.name)
        self.token = "inert-" + self.root.name
        self.slot = self.root / "fixture"
        self.tools = Path(tools) if tools else None
        self.shell = str(self.tools / "sh") if tools else "/bin/sh"
        scripts = programs(source)
        self.scripts = {}
        for name, script in scripts.items():
            script = script.replace("/tmp/dl-ks", str(self.slot)).replace("/bin/sh", self.shell)
            if name == "PARENT":
                script = script.replace('test "$$" = 1', 'test "$$" -gt 1').replace("/proc/1", "/proc/$$")
            if name == "OBSERVE":
                script = script.replace('"$(id -u)" = 0', f'"$(id -u)" = {os.geteuid()}')
                script = script.replace('"$(id -g)" = 0', f'"$(id -g)" = {os.getegid()}')
                script = script.replace("then pid=1;", 'then pid="$DL_CONTROL_PARENT";')
                script = script.replace("/proc/1", "/proc/$DL_CONTROL_PARENT")
            self.scripts[name] = script
        if failure == "preexisting_fifo":
            needle = f"mkdir {self.slot}"
            self.scripts["PARENT"] = self.scripts["PARENT"].replace(needle, needle + f"; mkfifo {self.slot}/idle")
        if failure == "closed_input":
            self.scripts["CHILD"] = self.scripts["CHILD"].replace("while :; do IFS= read", "exec 0<&-\nwhile :; do IFS= read")
        self.env = dict(os.environ, LC_ALL="C")
        if tools:
            self.env["PATH"] = str(self.tools)
        self.errors = (self.root / "stderr").open("wb")
        self.parent = subprocess.Popen([self.shell, "-c", self.scripts["PARENT"], self.token, self.scripts["CHILD"]],
                                       env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=self.errors, start_new_session=True)
        self.env["DL_CONTROL_PARENT"] = str(self.parent.pid)
        self.child = None

    def ready(self):
        end = time.monotonic() + 7
        while time.monotonic() < end:
            if self.parent.poll() is not None:
                raise AssertionError("inert parent refused before complete readiness")
            report = self.slot / "parent"
            if report.exists():
                rows = dict(line.split(" ", 1) for line in report.read_text().splitlines())
                self.child = int(rows["spawned"])
                return rows
            time.sleep(0.01)
        raise AssertionError("original bounded readiness did not complete")

    def observe(self):
        result = subprocess.run([self.shell, "-c", self.scripts["OBSERVE"], self.token, self.scripts["CHILD"]],
                                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=7, check=False)
        assert result.returncode == 0, "original corroboration program refused"
        rows = dict(line.split(" ", 1) for line in result.stdout.decode().splitlines())
        for prefix in ("pre", "post", "child", "bound", "root1", "rootchild"):
            parent = prefix in ("pre", "post", "root1")
            assert int(rows[prefix + "_pid"]) == (self.parent.pid if parent else self.child)
            assert int(rows[prefix + "_ppid"]) == (os.getpid() if parent else self.parent.pid)
            assert rows[prefix + "_nnp"] == rows["pre_nnp"]
            assert rows[prefix + "_net"] == rows["pre_net"]
            assert rows[prefix + "_pidns"] == rows["pre_pidns"]
        for key in ("post_forward", "child_forward", "root_forward"):
            assert rows[key] == rows["pre_forward"]
        assert rows["root_net"] == rows["pre_net"] and rows["root_pidns"] == rows["pre_pidns"]
        return rows

    def check_fifo(self):
        info = (self.slot / "idle").lstat()
        assert stat.S_ISFIFO(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
        bound = Path(f"/proc/{self.child}/fd/0").stat()
        assert (bound.st_dev, bound.st_ino) == (info.st_dev, info.st_ino)
        fields = dict(line.split(":", 1) for line in Path(f"/proc/{self.child}/fdinfo/0").read_text().splitlines())
        assert int(fields["flags"].strip(), 8) & os.O_ACCMODE == os.O_RDWR

    def wake(self):
        fd = os.open(self.slot / "idle", os.O_WRONLY | os.O_NONBLOCK)
        try:
            os.write(fd, b"wake\n")
        finally:
            os.close(fd)

    def close(self):
        # Every process belongs to this single owned process group. As with
        # owned container teardown, no unrelated process is discovered/killed.
        held = descendants(self.parent.pid)
        try:
            os.killpg(self.parent.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            self.parent.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(self.parent.pid, signal.SIGKILL)
            self.parent.wait(timeout=2)
        end = time.monotonic() + 2
        while any(Path(f"/proc/{pid}").exists() for pid in held) and time.monotonic() < end:
            time.sleep(0.01)
        assert not any(Path(f"/proc/{pid}").exists() for pid in held), "owned inert descendants must be reaped"
        self.errors.close()
        self.directory.cleanup()
        return len(held)
