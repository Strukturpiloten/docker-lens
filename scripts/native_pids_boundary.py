#!/usr/bin/env python3
"""Unwired, supervised Linux PIDs boundary reader. See docs/native-pids-boundary.md.

No caller path, command, namespace entry, controller write or JSON authority replay.
Only the executable entry point constructs LinuxSource; source injection is for tests.
"""

import ctypes
import errno
import fcntl
import json
import importlib.util
import os
from pathlib import Path
import re
import select
import signal
import stat
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass


SLOTS = frozenset(("cli16", "cli64", "cli_unlimited", "rendered16", "rendered64", "rendered_unlimited"))
PHASES = frozenset(("before", "at_limit", "after_failure", "after_release", "control"))
FILES = ("pids.max", "pids.current", "pids.events", "cgroup.threads")
NS = ("pid", "mnt", "cgroup")
PROC_MAGIC = 0x9FA0
CGROUP_MAGIC = 0x63677270
FRAME = 2048
MAX_TASKS = 96
RESERVE_NS = 46_000_000_000
SOURCE_BYTES = 32 * 1024 * 1024


class Refusal(Exception):
    """Value-free failure; never wrap native errors in public diagnostics."""


def require(condition):
    if not condition:
        raise Refusal()


_topology_path = Path(__file__).with_name("native_pids_topology.py").resolve()
topology = sys.modules.get("native_pids_topology")
if topology is None:
    _topology_spec = importlib.util.spec_from_file_location("native_pids_topology", _topology_path)
    topology = importlib.util.module_from_spec(_topology_spec)
    sys.modules["native_pids_topology"] = topology
    try:
        _topology_spec.loader.exec_module(topology)
    except BaseException:
        del sys.modules["native_pids_topology"]
        raise
else:
    require(getattr(topology, "__file__", None) is not None
            and Path(topology.__file__).resolve() == _topology_path)


_HOST_OSERROR_TYPES = (OSError, BlockingIOError, ChildProcessError, ConnectionError, BrokenPipeError,
    ConnectionAbortedError, ConnectionRefusedError, ConnectionResetError, FileExistsError,
    FileNotFoundError, InterruptedError, IsADirectoryError, NotADirectoryError, PermissionError,
    ProcessLookupError, TimeoutError)
_HOST_ERRNOS = ((errno.ENOENT, "ENOENT"), (errno.EACCES, "EACCES"), (errno.EPERM, "EPERM"),
    (errno.EMFILE, "EMFILE"), (errno.ENFILE, "ENFILE"), (errno.ENOMEM, "ENOMEM"),
    (errno.ENOSPC, "ENOSPC"), (errno.EIO, "EIO"), (errno.EINVAL, "EINVAL"),
    (errno.ESPIPE, "ESPIPE"), (errno.EINTR, "EINTR"))


def _group_exception_tag(error):
    """Only exact reviewed builtins expose their base errno descriptor."""
    if not any(type(error) is allowed for allowed in _HOST_OSERROR_TYPES):
        return "unclassified"
    number = OSError.errno.__get__(error, OSError)
    if type(number) is not int:
        return "unclassified"
    for value, tag in _HOST_ERRNOS:
        if number == value:
            return tag
    return "other_os"


@contextmanager
def _group_escape(observer, site, detail=None):
    try:
        yield
    except BaseException as error:
        if observer is not None:
            try:
                tag = _group_exception_tag(error)
                token = detail.token if (site == "gv_type" and tag == "unclassified"
                    and type(detail) is _TypeObservation and detail.valid
                    and type(detail.token) is str and detail.token in _TYPE_DETAILS) else None
            except BaseException:
                tag, token = "unclassified", None
            try:
                if token is None:
                    observer(site, tag)
                else:
                    observer(site, tag, token)
            except BaseException:
                pass
        raise


_TYPE_DETAILS = ("o_time", "o_fds", "o_opens", "o_other", "m_syscall", "m_guard", "m_other",
    "r_time", "r_reads", "r_bytes", "r_cap", "r_other", "d_domain", "d_domthr", "d_dominv",
    "d_thread", "d_other", "cleanup")


class _TypeObservation:
    """Local metadata only; values never leave the exact closed classifier."""

    def __init__(self):
        self.token, self.saved, self.valid = "o_other", None, True

    def note(self, kind, value):
        if not self.valid:
            return
        if kind == "opened":
            self.token = "m_other"
        elif kind == "m_syscall" and value is True:
            self.token = "m_syscall"
        elif kind == "m_guard":
            self.token = "r_other" if value is True else "m_guard"
        elif kind in ("time", "fds", "opens", "reads", "bytes", "cap") and value is False:
            self.token = self.token[:2] + kind
        elif kind == "domain":
            if type(value) is not bytes:
                self.valid = False
                return
            self.token = {b"domain\n": "d_domain", b"domain threaded\n": "d_domthr",
                b"domain invalid\n": "d_dominv", b"threaded\n": "d_thread"}.get(value, "d_other")
        elif kind == "cleanup_enter":
            self.saved, self.token = self.token, "cleanup"
        elif kind == "cleanup_done":
            self.token = self.saved
        return True


def _observe(value, observer, kind):
    """Return the identical original value even if diagnostic metadata fails."""
    if observer is not None:
        try:
            if observer.note(kind, value) is not True:
                if type(observer) is _MatchingObservation:
                    _matching_disable(observer)
                elif type(observer) is _TypeObservation:
                    object.__setattr__(observer, "valid", False)
        except BaseException:
            try:
                if type(observer) is _MatchingObservation:
                    _matching_disable(observer)
                elif type(observer) is _TypeObservation:
                    object.__setattr__(observer, "valid", False)
            except BaseException:
                pass
    return value


def _type_observation(observer):
    if observer is not None:
        try:
            return _TypeObservation()
        except BaseException:
            pass
    return None


# Optional test-only startup observer, installed only by the fixed supervisor.
# Inactive after READY; it never changes guards, native data or cleanup work.
STARTUP_OBSERVER = None


def startup_fault(site, error):
    if STARTUP_OBSERVER is not None:
        STARTUP_OBSERVER.fault(site, error)


class StartupScope:
    def __init__(self, site):
        self.site = site

    def __enter__(self):
        return self

    def __exit__(self, _kind, error, _traceback):
        if error is not None and self.site is not None:
            startup_fault(self.site, error)
        return False


_INACTIVE_STARTUP_SCOPE = StartupScope(None)


def startup_scope(site):
    observer = STARTUP_OBSERVER
    return StartupScope(site) if observer is not None and observer.active else _INACTIVE_STARTUP_SCOPE


class StartupCleanup:
    def __enter__(self):
        return self

    def __exit__(self, _kind, error, _traceback):
        if error is not None:
            try:
                # Preserve the SAME exception, its arguments and control flow.
                # A closed boolean excludes cleanup provenance at outer scopes.
                BaseException.__setattr__(error, "_dockerlens_startup_cleanup", True)
            except BaseException:
                observer = STARTUP_OBSERVER
                if observer is not None:
                    try:
                        observer.stop()  # failed marking is unobserved
                    except BaseException:
                        pass
        return False


_STARTUP_CLEANUP = StartupCleanup()


def startup_cleanup():
    observer = STARTUP_OBSERVER
    return _STARTUP_CLEANUP if observer is not None and observer.active else _INACTIVE_STARTUP_SCOPE


def startup_require(site, condition):
    if not condition:
        error = Refusal()
        startup_fault(site, error)
        raise error


MATCHING_SITES = (
    'mleaseentry', 'mrecord', 'mprocbind', 'mstatussame', 'mscope',
    'mcallback', 'mcallbackpure', 'mselect', 'mfinishstate', 'mfinishroles',
    'mfinishseen', 'mrollback', 'mprocpid', 'mprocstartvalue',
    'mpidfdreserve', 'mprocpidfd', 'mpidfdadopt',
    'mprocdir', 'mprocfs', 'mprocstart', 'mproccgroup', 'mprocwithin',
    'mprocroot', 'mprocns', 'mprocstatus', 'mprocidentity', 'mproccheck',
    'mcheckbudget', 'mchecklive', 'mcheckstart', 'mcheckcgroup', 'mcheckstatus',
    'mcheckreopen', 'mcheckidentity', 'mcheckclose', 'mtimeopen', 'mtimematch',
    'mtimelive', 'mtimeregister', 'mctimeopen', 'mctimematch', 'mctimeclose',
    'mnamespaceactive', 'mnamespacedepth', 'mnamespacereserve', 'mnamespaceparent', 'mnamespaceadopt',
    'mnamespacecycle', 'mnamespaceobjects', 'mnamespacevector', 'mstatdelimiter', 'mstatstate',
    'mstatstart', 'mcgrouprecord', 'mstatusfields', 'mstatuspid', 'mstatustgid',
    'mstatusuid', 'mstatusnspid', 'mfdmount', 'mstatusnstgid', 'mprivate',
    'mambiguous', 'mnomatch', 'mbudgettime', 'mbudgetreads', 'mbudgetbytes',
    'mbudgetfds', 'mbudgetopens', 'mreadopen', 'mreadfs', 'mreadseek',
    'mreadsyscall', 'mreadcap', 'mreadclose',
)


class _MatchingObservation:
    """Local fixed-token metadata, never source state or an exception classifier."""

    def __init__(self):
        self.token, self.exception, self.valid, self.frozen = None, None, True, False

    def note(self, kind, value):
        if value is False:
            token = {"time": "mbudgettime", "reads": "mbudgetreads", "bytes": "mbudgetbytes",
                     "fds": "mbudgetfds", "opens": "mbudgetopens", "cap": "mreadcap"}.get(kind)
            if token is not None:
                _matching_update(self, token)
        return True


def _matching_disable(observer):
    try:
        if type(observer) is _MatchingObservation:
            object.__setattr__(observer, "exception", None)
            object.__setattr__(observer, "valid", False)
    except BaseException:
        pass


def matching_site(observer):
    try:
        if (type(observer) is _MatchingObservation and observer.valid is True
                and type(observer.token) is str and observer.token in MATCHING_SITES):
            return observer.token
    except BaseException:
        _matching_disable(observer)
    return None


def _matching_update(observer, token, exception=None):
    try:
        if (type(observer) is _MatchingObservation and observer.valid is True
                and observer.frozen is False):
            observer.token, observer.exception = token, exception
    except BaseException:
        _matching_disable(observer)


def matching_observation():
    try:
        return _MatchingObservation()
    except BaseException:
        return None


def matching_finish(observer, exception=None):
    """Freeze only the actual escape and immediately release its local reference."""
    token = matching_site(observer)
    try:
        if type(observer) is _MatchingObservation:
            if exception is None or observer.exception is not exception:
                token = None
            observer.token, observer.exception, observer.frozen = None, None, True
    except BaseException:
        _matching_disable(observer)
        return None
    return token


class _MatchingScope:
    def __init__(self, observer, site, cleanup):
        self.observer, self.site = observer, site
        # Only cleanup may carry a pending work escape across successful work.
        # Ordinary operations discard handled failures at entry, including when
        # a trusted caller later abandons an acquisition generator.
        self.previous = (matching_site(observer), observer.exception) if cleanup else (None, None)

    def __enter__(self):
        _matching_update(self.observer, None)
        return self

    def __exit__(self, _kind, error, _traceback):
        try:
            if error is None:
                _matching_update(self.observer, *self.previous)
            else:
                token = matching_site(self.observer)
                # Only object identity is inspected. A handled inner failure
                # cannot label a different exception escaping its outer scope.
                pending = self.observer.exception
                if token is None or (pending is not None and pending is not error):
                    token = self.site
                _matching_update(self.observer, token, error)
        except BaseException:
            _matching_disable(self.observer)
        finally:
            self.previous = None
        return False


def matching_scope(observer, site, *, cleanup=False):
    if observer is not None:
        try:
            if type(observer) is _MatchingObservation and type(site) is str and site in MATCHING_SITES:
                return _MatchingScope(observer, site, cleanup)
        except BaseException:
            _matching_disable(observer)
    return _INACTIVE_STARTUP_SCOPE


def matching_call(observer, function, *args, **options):
    """Preserve the original invocation shape when no matching observer exists."""
    if observer is None:
        return function(*args, **options)
    return function(*args, observer=observer, **options)


def integer(value, low=1, high=(1 << 63) - 1):
    require(type(value) is int and low <= value <= high)
    return value


class Budget:
    """Worst-case reservations precede I/O. Cumulative charges never refund."""

    def __init__(self, deadline_ns, clock=time.monotonic_ns):
        self.clock = clock
        now = clock()
        with startup_scope("budget_deadline"):
            integer(deadline_ns)
            require(now + RESERVE_NS < deadline_ns <= now + 180_000_000_000)
        self.deadline_ns = deadline_ns
        self.work_ns = deadline_ns - RESERVE_NS
        self.reads = self.bytes = self.fds = self.opens = self.output = self.frames = 0
        self.peak_fds = 0

    def check(self, observer=None):
        with matching_scope(observer, "mbudgettime"):
            startup_require("budget_deadline", _observe(self.clock() < self.work_ns, observer, "time"))

    def read(self, maximum, observer=None):
        if observer is None:
            self.check()
        else:
            self.check(observer=observer)
        self.reads += 1
        self.bytes += maximum
        with matching_scope(observer, "mbudgetreads"):
            startup_require("budget_reads", _observe(self.reads <= 65536, observer, "reads"))
        with matching_scope(observer, "mbudgetbytes"):
            startup_require("budget_bytes", _observe(self.bytes <= SOURCE_BYTES, observer, "bytes"))

    def fd(self, observer=None):
        if observer is None:
            self.check()
        else:
            self.check(observer=observer)
        self.fds += 1
        self.opens += 1
        self.peak_fds = max(self.peak_fds, self.fds)
        with matching_scope(observer, "mbudgetfds"):
            startup_require("budget_fds", _observe(self.fds <= 256, observer, "fds"))
        with matching_scope(observer, "mbudgetopens"):
            startup_require("budget_opens", _observe(self.opens <= 32768, observer, "opens"))

    def emit(self, maximum):
        self.check()
        self.output += maximum
        startup_require("budget_output", self.output <= 64 * 1024)


@dataclass(frozen=True)
class Process:
    pid: int
    start: int
    directory: int
    pidfd: int
    root: int
    namespaces: tuple
    membership: tuple
    identity: tuple
    status: tuple


@dataclass(frozen=True)
class Group:
    # Every directory from the kernel mount root downwards stays held.
    directories: tuple
    names: tuple
    identities: tuple
    files: tuple
    membership: tuple
    mount_record: str


def identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def fs_magic(fd, observer=None):
    # Linux statfs starts with a native long f_type. Oversize storage is intentional.
    storage = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    if _observe(libc.fstatfs(ctypes.c_int(fd), ctypes.byref(storage)) != 0, observer, "m_syscall"):
        raise Refusal()
    return ctypes.c_long.from_buffer(storage).value


def components(path):
    require(type(path) is str and path.startswith("/") and "\x00" not in path)
    parts = tuple(path[1:].split("/")) if path != "/" else ()
    require(len(parts) <= 20 and all(p and p not in (".", "..") for p in parts))
    return parts


def unescape_mount(value):
    require(not re.search(r"\\(?!040|011|012|134)", value))
    return re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), value)


def start_from_stat(body, pid, observer=None):
    # comm can contain spaces and parentheses. The closing delimiter is the last ')'.
    with matching_scope(observer, "mstatdelimiter"):
        head, separator, rest = body.rpartition(b") ")
        startup_require("stat_delimiter", separator and head.startswith(str(pid).encode() + b" ("))
    fields = rest.split()
    with matching_scope(observer, "mstatstate"):
        startup_require("stat_state", len(fields) >= 20 and fields[0] not in (b"Z", b"X", b"x"))
    with matching_scope(observer, "mstatstart"):
        startup_require("stat_start", fields[19].isdigit())
        with startup_scope("stat_start"):
            return integer(int(fields[19]))


def cgroup_path(body, observer=None):
    with startup_scope("cgroup_record"), matching_scope(observer, "mcgrouprecord"):
        lines = body.decode("ascii").splitlines()
        require(len(lines) == 1 and lines[0].startswith("0::"))
        return components(lines[0][3:])


def process_status(body, pid, leader=False, observer=None):
    fields = {}
    for line in body.splitlines():
        key, separator, value = line.partition(b":")
        with matching_scope(observer, "mstatusfields"):
            startup_require("status_fields", separator and key not in fields)
        fields[key] = value.split()
    with matching_scope(observer, "mstatuspid"):
        startup_require("status_pid", fields.get(b"Pid") == [str(pid).encode()])
    wanted = (b"Tgid", b"Uid", b"NSpid")
    with matching_scope(observer, "mstatusfields"):
        startup_require("status_fields", all(key in fields and all(x.isdigit() for x in fields[key]) for key in wanted))
    tgid, uid, nested = (tuple(int(x) for x in fields[key]) for key in wanted)
    with matching_scope(observer, "mstatustgid"):
        startup_require("status_tgid", len(tgid) == 1)
    with matching_scope(observer, "mstatusuid"):
        startup_require("status_uid", len(uid) == 4)
    with matching_scope(observer, "mstatusnspid"):
        startup_require("status_nspid", 1 <= len(nested) <= 16)
        startup_require("status_nspid", tgid[0] > 0 and nested[0] == pid and all(x > 0 for x in nested))
    with matching_scope(observer, "mstatustgid"):
        startup_require("status_tgid", not leader or tgid[0] == pid)
    return tgid, uid, nested


def task_namespace_groups(body, status):
    rows = [line.split()[1:] for line in body.splitlines() if line.startswith(b"NStgid:")]
    require(len(rows) == 1 and len(rows[0]) == len(status[2])
            and all(x.isdigit() and int(x) > 0 for x in rows[0]))
    result = tuple(int(x) for x in rows[0])
    require(result[0] == status[0][0])
    return result


def number(body, allow_max=False):
    if allow_max and body == b"max\n":
        return "max"
    require(re.fullmatch(rb"(?:0|[1-9][0-9]{0,18})\n", body) is not None)
    return integer(int(body), 0)


class LinuxSource:
    """Real read-only kernel source. No synthetic path or authority parameters."""

    def __init__(self, budget):
        startup_require("source_api", sys.platform == "linux" and hasattr(os, "pidfd_open"))
        self.budget = budget
        self.owned = set()
        try:
            with startup_scope("source_libc"):
                self.libc = ctypes.CDLL(None, use_errno=True)
            with startup_scope("source_getdents"):
                self.getdents = self.libc.getdents64
                self.getdents.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
                self.getdents.restype = ctypes.c_ssize_t
            with startup_scope("source_proc"):
                self.proc = self.open("/proc", directory=True)
            with startup_scope("source_procfs"):
                require(fs_magic(self.proc) == PROC_MAGIC)
            with startup_scope("self_stat"):
                start_from_stat(self.read(self.proc, "self/stat", 1024), os.getpid())
        except BaseException as error:
            startup_fault("source_init", error)
            with startup_cleanup():
                self.close()
            raise

    def own(self, fd):
        self.owned.add(fd)
        return fd

    def open(self, name, parent=None, directory=False, magic=False, observer=None):
        if observer is None:
            self.budget.fd()
        else:
            self.budget.fd(observer=observer)
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        if not magic:
            flags |= os.O_NOFOLLOW
        return self.own(os.open(name, flags, dir_fd=parent))

    def close_fd(self, fd):
        # Remove before close: never retry a potentially reused descriptor after EINTR.
        self.owned.remove(fd)
        try:
            os.close(fd)
        finally:
            self.budget.fds -= 1

    def close(self):
        failed = False
        def cancel(_signum, _frame):
            nonlocal failed
            failed = True
        previous = signal.signal(signal.SIGINT, cancel)
        try:
            for fd in tuple(self.owned):
                try:
                    self.close_fd(fd)
                except (OSError, KeyboardInterrupt):
                    failed = True
        finally:
            signal.signal(signal.SIGINT, previous)
        require(not failed and self.budget.clock() < self.budget.deadline_ns)

    def read_fd(self, fd, maximum, observer=None):
        integer(maximum, 0, 65536)
        capacity = min(1024, maximum + 1)
        if observer is None:
            self.budget.read(capacity)
        else:
            self.budget.read(capacity, observer=observer)
        with matching_scope(observer, "mreadseek"):
            os.lseek(fd, 0, os.SEEK_SET)
        chunks = []
        size = 0
        while True:
            # Precharge each actual bounded syscall, including partial/EOF/error
            # calls. Whole-file caps still apply; unused charges never refund.
            with matching_scope(observer, "mreadsyscall"):
                chunk = os.read(fd, capacity)
            if not chunk:
                break
            size += len(chunk)
            with matching_scope(observer, "mreadcap"):
                require(_observe(size <= maximum, observer, "cap"))
            chunks.append(chunk)
            capacity = min(1024, maximum + 1 - size)
            if observer is None:
                self.budget.read(capacity)
            else:
                self.budget.read(capacity, observer=observer)
        return b"".join(chunks)

    def read(self, parent, name, maximum, observer=None):
        with matching_scope(observer, "mreadopen"):
            fd = matching_call(observer, self.open, name, parent)
        try:
            with startup_scope("source_readfs"), matching_scope(observer, "mreadfs"):
                require(matching_call(observer, fs_magic, fd) == PROC_MAGIC)
            with startup_scope("source_read"):
                return matching_call(observer, self.read_fd, fd, maximum)
        finally:
            with startup_cleanup(), matching_scope(observer, "mreadclose", cleanup=True):
                self.close_fd(fd)

    def _acquire_pidfd(self, pid, observer=None):
        # The single-threaded source can raise Python SIGINT at a bytecode
        # boundary, including before a successful syscall result is assigned.
        # Snapshot the mask without changing it, then arrange restoration
        # before blocking. CPython checks already-pending Python signals on
        # return from pthread_sigmask, before we reserve or call pidfd_open.
        with matching_scope(observer, "mpidfdreserve"):
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
        pidfd = None
        failed = False
        try:
            with matching_scope(observer, "mpidfdreserve"):
                signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT,))
                matching_call(observer, self.budget.fd)
            with matching_scope(observer, "mprocpidfd"):
                try:
                    pidfd = os.pidfd_open(pid, 0)
                except OSError:
                    # No descriptor was returned. Keep the cumulative debit
                    # and reservation peak, but retire the pending live slot.
                    self.budget.fds -= 1
                    raise
            with matching_scope(observer, "mpidfdadopt"):
                return self.own(pidfd)
        except BaseException:
            failed = True
            # Registration transfers sole custody even if own subsequently
            # raises. Only a known, still-provisional integer can be closed here.
            if pidfd is not None and pidfd not in self.owned:
                try:
                    os.close(pidfd)
                except BaseException:
                    # Close is uncertain. Keep the live charge and never retry
                    # this integer or register it for a second cleanup attempt.
                    pass
                else:
                    self.budget.fds -= 1
            raise
        finally:
            with matching_scope(observer, "mpidfdadopt", cleanup=True):
                try:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                except BaseException:
                    # A delivered cancellation cannot replace the first escape.
                    if not failed:
                        raise

    def process(self, pid, start, within=None, observer=None):
        with startup_scope("proc_pidfd"):
            with matching_scope(observer, "mprocpid"):
                integer(pid, high=(1 << 31) - 1)
            with matching_scope(observer, "mprocstartvalue"):
                integer(start)
            pidfd = matching_call(observer, self._acquire_pidfd, pid)
        with startup_scope("proc_dir"), matching_scope(observer, "mprocdir"):
            directory = matching_call(observer, self.open, str(pid), self.proc, directory=True)
        with startup_scope("proc_fs"), matching_scope(observer, "mprocfs"):
            require(matching_call(observer, fs_magic, directory) == PROC_MAGIC)
        with startup_scope("proc_start"), matching_scope(observer, "mprocstart"):
            require(matching_call(observer, start_from_stat,
                matching_call(observer, self.read, directory, "stat", 1024), pid) == start)
        with startup_scope("proc_cgroup"), matching_scope(observer, "mproccgroup"):
            membership = matching_call(observer, cgroup_path,
                matching_call(observer, self.read, directory, "cgroup", 1024))
            if within is not None:
                with matching_scope(observer, "mprocwithin"):
                    require(len(membership) > len(within.membership))
                    require(membership[:len(within.membership)] == within.membership)
        with startup_scope("proc_root"), matching_scope(observer, "mprocroot"):
            root = matching_call(observer, self.open, "root", directory, directory=True, magic=True)
        with startup_scope("proc_ns"), matching_scope(observer, "mprocns"):
            namespaces = tuple(matching_call(observer, self.open, "ns/" + name, directory, magic=True) for name in NS)
        with startup_scope("proc_status"), matching_scope(observer, "mprocstatus"):
            status = matching_call(observer, process_status,
                matching_call(observer, self.read, directory, "status", 4096), pid, leader=True)
        with startup_scope("proc_identity"), matching_scope(observer, "mprocidentity"):
            proc = Process(pid, start, directory, pidfd, root, namespaces, membership,
                (identity(directory), (identity(root), matching_call(observer, self.fd_mount_id, root)),
                            tuple(identity(fd) for fd in namespaces)), status)
        with startup_scope("proc_check"), matching_scope(observer, "mproccheck"):
            matching_call(observer, self.check_process, proc)
        return proc

    def check_process(self, proc, observer=None):
        with matching_scope(observer, "mcheckbudget"):
            matching_call(observer, self.budget.check)
        with startup_scope("proc_live"), matching_scope(observer, "mchecklive"):
            require(not select.select([proc.pidfd], [], [], 0)[0])
        with startup_scope("proc_start"), matching_scope(observer, "mcheckstart"):
            require(matching_call(observer, start_from_stat,
                matching_call(observer, self.read, proc.directory, "stat", 1024), proc.pid) == proc.start)
        with startup_scope("proc_cgroup"), matching_scope(observer, "mcheckcgroup"):
            require(matching_call(observer, cgroup_path,
                matching_call(observer, self.read, proc.directory, "cgroup", 1024)) == proc.membership)
        with startup_scope("proc_status"), matching_scope(observer, "mcheckstatus"):
            require(matching_call(observer, process_status,
                matching_call(observer, self.read, proc.directory, "status", 4096), proc.pid, leader=True) == proc.status)
        reopened = []
        try:
            with startup_scope("proc_reopen"), matching_scope(observer, "mcheckreopen"):
                reopened.append(matching_call(observer, self.open, str(proc.pid), self.proc, directory=True))
                reopened.append(matching_call(observer, self.open, "root", reopened[0], directory=True, magic=True))
                reopened.extend(matching_call(observer, self.open, "ns/" + n, reopened[0], magic=True) for n in NS)
            with startup_scope("proc_identity"), matching_scope(observer, "mcheckidentity"):
                require((identity(reopened[0]), (identity(reopened[1]), matching_call(observer, self.fd_mount_id, reopened[1])),
                         tuple(identity(fd) for fd in reopened[2:])) == proc.identity)
        finally:
            with startup_cleanup(), matching_scope(observer, "mcheckclose", cleanup=True):
                for fd in reopened:
                    self.close_fd(fd)

    def group(self, proc, observer=None):
        # Both files are in the reader's actual view. Never combine guest mountinfo
        # coordinates with host paths or guess runtime/container ID directories.
        with _group_escape(observer, "gh_read"):
            body = self.read(self.proc, "self/mountinfo", 65536)
        with _group_escape(observer, "gh_mount"):
            mounts = []
            for line in body.decode("ascii").splitlines():
                fields = line.split()
                require("-" in fields)
                split = fields.index("-")
                require(split >= 6 and len(fields) >= split + 4)
                if fields[split + 1] == "cgroup2":
                    root = components(unescape_mount(fields[3]))
                    mount = components(unescape_mount(fields[4]))
                    if proc.membership[:len(root)] == root:
                        mounts.append((root, mount, line))
            # Multiple bind mounts could alias the same hierarchy; ambiguity is refusal.
            require(len(mounts) == 1)
            root, mount, mount_record = mounts[0]
        with _group_escape(observer, "gh_walk"):
            fd = self.open("/", directory=True)
            for name in mount:
                child = self.open(name, fd, directory=True)
                self.close_fd(fd)
                fd = child
            require(fs_magic(fd) == CGROUP_MAGIC)
            self.check_mount(fd, mount_record)
            directories = [fd]
            names = proc.membership[len(root):]
            require(len(names) <= 12)
            for name in names:
                child = self.open(name, directories[-1], directory=True)
                require(fs_magic(child) == CGROUP_MAGIC)
                directories.append(child)
        with _group_escape(observer, "gh_leaf"):
            held = tuple(self.open(name, directories[-1]) for name in FILES)
            for file_fd in held:
                require(fs_magic(file_fd) == CGROUP_MAGIC and stat.S_ISREG(os.fstat(file_fd).st_mode))
                require(os.fstat(file_fd).st_dev == os.fstat(directories[-1]).st_dev)
        with _group_escape(observer, "gh_verify"):
            with _group_escape(observer, "gv_make"):
                group = Group(tuple(directories), names, tuple(identity(d) for d in directories), held, proc.membership, mount_record)
            with _group_escape(observer, "gv_call"):
                if observer is None:
                    self.check_group(group)
                else:
                    self.check_group(group, observer=observer)
        return group

    def check_group(self, group, observer=None):
        with _group_escape(observer, "gv_time"):
            self.budget.check()
        with _group_escape(observer, "gv_record"):
            require(group.mount_record in self.read(self.proc, "self/mountinfo", 65536).decode("ascii").splitlines())
        with _group_escape(observer, "gv_bind"):
            self.check_mount(group.directories[0], group.mount_record)
        with _group_escape(observer, "gv_ids"):
            require(tuple(identity(d) for d in group.directories) == group.identities)
        with _group_escape(observer, "gv_dirs"):
            # Reopen only beneath held parents to detect removal/replacement of names.
            for parent, name, expected in zip(group.directories, group.names, group.identities[1:]):
                fd = self.open(name, parent, directory=True)
                try:
                    require(identity(fd) == expected and fs_magic(fd) == CGROUP_MAGIC)
                finally:
                    self.close_fd(fd)
        with _group_escape(observer, "gv_files"):
            for name, held in zip(FILES, group.files):
                fd = self.open(name, group.directories[-1])
                try:
                    require(identity(fd) == identity(held) and fs_magic(fd) == CGROUP_MAGIC)
                finally:
                    self.close_fd(fd)
        detail = _type_observation(observer)
        with _group_escape(observer, "gv_type", detail=detail):
            if detail is None:
                fd = self.open("cgroup.type", group.directories[-1])
            else:
                fd = _observe(self.open("cgroup.type", group.directories[-1], observer=detail), detail, "opened")
            try:
                if detail is None:
                    require(fs_magic(fd) == CGROUP_MAGIC)
                    raw_kind = self.read_fd(fd, 32)
                else:
                    require(_observe(fs_magic(fd, observer=detail) == CGROUP_MAGIC, detail, "m_guard"))
                    raw_kind = _observe(self.read_fd(fd, 32, observer=detail), detail, "domain")
                kind = topology.parse_type(raw_kind)
            finally:
                _observe(None, detail, "cleanup_enter")
                self.close_fd(fd)
                _observe(None, detail, "cleanup_done")
        return kind

    def check_mount(self, fd, record):
        fields = record.split()
        require(str(self.fd_mount_id(fd)) == fields[0])
        device = os.fstat(fd).st_dev
        require(fields[2] == str(os.major(device)) + ":" + str(os.minor(device)))

    def fd_mount_id(self, fd, observer=None):
        with startup_scope("proc_fdinfo"), matching_scope(observer, "mfdmount"):
            info = matching_call(observer, self.read, self.proc, "self/fdinfo/" + str(fd), 4096)
            ids = [line.split()[1:] for line in info.splitlines() if line.startswith(b"mnt_id:")]
            require(len(ids) == 1 and len(ids[0]) == 1 and ids[0][0].isdigit())
            return integer(int(ids[0][0]))

    def descendant(self, outer, leaf):
        require(len(leaf.identities) > len(outer.identities))
        require(leaf.identities[:len(outer.identities)] == outer.identities)
        require(leaf.membership[:len(outer.membership)] == outer.membership)

    def leaf(self, group):
        # Explicit bounded kernel buffers, rather than an unbounded listdir or
        # implementation-dependent scandir buffering. Missing libc entry refuses.
        fd = group.directories[-1]
        os.lseek(fd, 0, os.SEEK_SET)
        storage = ctypes.create_string_buffer(4096)
        count = 0
        while True:
            self.budget.read(4096)
            size = self.getdents(fd, storage, 4096)
            require(0 <= size <= 4096)
            if size == 0:
                return
            body = storage.raw[:size]
            offset = 0
            while offset < size:
                require(offset + 20 <= size)
                length = int.from_bytes(body[offset + 16:offset + 18], sys.byteorder)
                require(length >= 20 and offset + length <= size)
                kind = body[offset + 18]
                raw_name = body[offset + 19:offset + length]
                require(b"\0" in raw_name)
                name = raw_name.split(b"\0", 1)[0]
                count += 1
                require(count <= 128 and name)
                require(name in (b".", b"..") or kind == 8)  # DT_REG only; no aliases/unknown types.
                offset += length

    def values(self, group):
        maximum = number(self.read_fd(group.files[0], 32), True)
        current = number(self.read_fd(group.files[1], 32))
        events = self.read_fd(group.files[2], 128)
        require(re.fullmatch(rb"max (?:0|[1-9][0-9]{0,18})\n", events) is not None)
        return maximum, current, integer(int(events[4:]), 0)

    def tasks(self, group, proc):
        body = self.read_fd(group.files[3], 4096)
        require(re.fullmatch(rb"(?:[1-9][0-9]{0,9}\n)+", body) is not None)
        tids = tuple(int(x) for x in body.splitlines())
        require(len(tids) <= MAX_TASKS and len(set(tids)) == len(tids) and proc.pid in tids)
        result = []
        coordinates = []
        for tid in sorted(tids):
            directory = self.open(str(tid), self.proc, directory=True)
            temporary = []
            try:
                require(fs_magic(directory) == PROC_MAGIC)
                first = start_from_stat(self.read(directory, "stat", 1024), tid)
                require(cgroup_path(self.read(directory, "cgroup", 1024)) == group.membership)
                status_body = self.read(directory, "status", 4096)
                task_status = process_status(status_body, tid)
                namespace_groups = task_namespace_groups(status_body, task_status)
                require(len(task_status[2]) == len(proc.status[2]))
                for name, expected in zip(NS, proc.namespaces):
                    fd = self.open("ns/" + name, directory, magic=True)
                    temporary.append(fd)
                    require(identity(fd) == identity(expected))
                if hasattr(self, "check_task_time_namespace"):
                    self.check_task_time_namespace(directory, proc)
                require(start_from_stat(self.read(directory, "stat", 1024), tid) == first)
                last_status = self.read(directory, "status", 4096)
                require(process_status(last_status, tid) == task_status
                        and task_namespace_groups(last_status, task_status) == namespace_groups)
                result.append((tid, first))
                coordinates.append((tid, task_status[2], namespace_groups))
            finally:
                for fd in temporary:
                    self.close_fd(fd)
                self.close_fd(directory)
        self.task_coordinates = tuple(coordinates)
        return tuple(result)

    def snapshot(self, proc, group):
        self.check_process(proc)
        first_kind = self.check_group(group)
        self.leaf(group)
        before = self.values(group)
        tasks = self.tasks(group, proc)
        coordinates = getattr(self, "task_coordinates", ())
        require(before[1] == len(tasks))
        require(self.values(group) == before and self.tasks(group, proc) == tasks)
        require(getattr(self, "task_coordinates", ()) == coordinates)
        self.leaf(group)
        require(self.check_group(group) is first_kind)
        self.check_process(proc)
        return {"maximum": before[0], "current": before[1], "events_max": before[2], "cgroup_type": first_kind.value,
                "tasks": [list(task) for task in tasks],
                "task_namespace_ids": [[tid, list(pids), list(groups)]
                                       for tid, pids, groups in coordinates]}


def closed(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys))


def decode(body):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    require(type(body) is bytes and 0 < len(body) <= FRAME and body.endswith(b"\n"))
    try:
        return json.loads(body, object_pairs_hook=unique, parse_constant=lambda _: require(False))
    except Exception:
        raise Refusal() from None


class Session:
    """Fixed single-owner session; any error terminally invalidates the session."""

    def __init__(self, budget, source):
        self.budget, self.source = budget, source
        self.outer = None
        self.slots = {}
        self.phases = {}
        self.finished = False
        self.failed = False
        self.context = None

    def handle(self, request):
        try:
            self.budget.check()
            require(not self.finished and not self.failed)
            self.budget.frames += 1
            require(self.budget.frames <= 64 and type(request) is dict)
            operation = request.get("op")
            if operation == "BindOuter":
                closed(request, ("op", "pid", "start", "context"))
                require(self.outer is None)
                context = request["context"]
                closed(context, ("backend", "candidate", "run", "lane", "outer_id"))
                require(context["backend"] in ("docker", "podman"))
                require(all(type(v) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", v) for v in context.values()))
                proc = self.source.process(integer(request["pid"], high=(1 << 31) - 1), integer(request["start"]))
                group = self.source.group(proc)
                require(self.source.values(group)[0] == 512)
                self.source.check_process(proc)
                self.outer = proc, group
                self.context = dict(context)
            elif operation == "BindLeaf":
                closed(request, ("op", "slot", "pid", "start"))
                slot = request["slot"]
                require(self.outer is not None and type(slot) is str and slot in SLOTS and slot not in self.slots)
                self.check_outer()
                proc = self.source.process(integer(request["pid"], high=(1 << 31) - 1), integer(request["start"]), self.outer[1])
                group = self.source.group(proc)
                self.source.descendant(self.outer[1], group)
                require(all(group.identities[-1] != old[1].identities[-1] for old in self.slots.values()))
                snapshot = self.source.snapshot(proc, group)
                expected = "max" if slot.endswith("unlimited") else (16 if slot.endswith("16") else 64)
                require(snapshot["maximum"] == expected)
                self.slots[slot] = proc, group
                self.phases[slot] = []
            elif operation == "Sample":
                closed(request, ("op", "slot", "phase"))
                slot, phase = request["slot"], request["phase"]
                require(type(slot) is str and slot in self.slots and type(phase) is str and phase in PHASES)
                previous = self.phases[slot]
                require(phase not in previous and (previous or phase == "before"))
                orders = {"before": 0, "at_limit": 1, "after_failure": 2, "control": 2, "after_release": 3}
                require(not previous or orders[phase] > orders[previous[-1]])
                self.check_outer()
                proc, group = self.slots[slot]
                result = self.source.snapshot(proc, group)
                expected = "max" if slot.endswith("unlimited") else (16 if slot.endswith("16") else 64)
                require(result["maximum"] == expected)
                self.check_outer()
                previous.append(phase)
                self.budget.check()
                return {"op": "Sample", "slot": slot, "phase": phase, "sample": result}
            elif operation == "Finish":
                closed(request, ("op",))
                require(self.outer is not None)
                self.check_outer()
                for proc, group in self.slots.values():
                    self.source.check_process(proc)
                    self.source.check_group(group)
                self.source.close()
                self.finished = True
            else:
                raise Refusal()
            self.budget.check()
            return {"op": operation, "status": "ok"}
        except (Exception, KeyboardInterrupt):
            self.failed = True
            raise Refusal() from None

    def check_outer(self):
        self.source.check_process(self.outer[0])
        self.source.check_group(self.outer[1])
        maximum, current, _ = self.source.values(self.outer[1])
        require(maximum == 512 and current <= 512)

    def abort(self):
        self.failed = True
        self.source.close()


def pipe_fd(fd, writing):
    integer(fd, 3, 1023)
    require(stat.S_ISFIFO(os.fstat(fd).st_mode))
    require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == (os.O_WRONLY if writing else os.O_RDONLY))
    require(re.fullmatch(r"pipe:\[[0-9]+\]", os.readlink("/proc/self/fd/" + str(fd))) is not None)
    # O_NONBLOCK makes the immutable parent deadline enforceable on both pipes.
    os.set_blocking(fd, False)
    os.set_inheritable(fd, False)
    return fd


def await_fd(fd, writing, budget):
    budget.check()
    remaining = (budget.work_ns - budget.clock()) / 1_000_000_000
    readers, writers, _ = select.select([] if writing else [fd], [fd] if writing else [], [], remaining)
    require(bool(writers if writing else readers))
    budget.check()


def receive(fd, budget):
    # Read one byte at a time to avoid consuming/accepting pipelined requests after
    # Finish. Each physical read is precharged; frame and total bytes stay bounded.
    result = bytearray()
    while len(result) <= FRAME:
        await_fd(fd, False, budget)
        budget.read(1)
        part = os.read(fd, 1)
        require(part)
        result.extend(part)
        if part == b"\n":
            return decode(bytes(result))
    raise Refusal()


def send(fd, value, budget):
    body = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
    require(len(body) <= 8192)
    budget.emit(len(body))
    offset = 0
    while offset < len(body):
        await_fd(fd, True, budget)
        offset += os.write(fd, body[offset:])


def main(argv=None):
    source = None
    pipe_handles = []
    failed = False
    cleaning = False
    previous_handler = None
    def cancel(_signum, _frame):
        nonlocal failed
        failed = True
        if not cleaning:
            raise KeyboardInterrupt()
    try:
        previous_handler = signal.signal(signal.SIGINT, cancel)
        args = sys.argv[1:] if argv is None else argv
        require(len(args) == 3 and all(re.fullmatch(r"[1-9][0-9]{0,18}", arg) for arg in args))
        budget = Budget(int(args[2]))
        require(args[0] != args[1])
        reader = pipe_fd(int(args[0]), False)
        pipe_handles.append(reader)
        writer = pipe_fd(int(args[1]), True)
        pipe_handles.append(writer)
        require(identity(reader) != identity(writer))
        source = LinuxSource(budget)
        session = Session(budget, source)
        while not session.finished:
            response = session.handle(receive(reader, budget))
            if session.finished:
                # Parent sends Finish, closes its request writer, then reads ack.
                # Any trailing frame or retained request capability rejects Finish.
                await_fd(reader, False, budget)
                budget.read(1)
                require(os.read(reader, 1) == b"")
            send(writer, response, budget)
    except (Exception, KeyboardInterrupt):
        failed = True
    finally:
        cleaning = True
        if source is not None:
            try:
                source.close()
            except (Exception, KeyboardInterrupt):
                failed = True
        for fd in pipe_handles:
            try:
                os.close(fd)
            except (OSError, KeyboardInterrupt):
                failed = True
    if failed:
        # No exception, paths, PID, context or source bytes cross diagnostic boundary.
        try:
            os.write(2, b"native-pids-boundary: refused\n")
        except OSError:
            pass
        if previous_handler is not None:
            signal.signal(signal.SIGINT, previous_handler)
        return 1
    if previous_handler is not None:
        signal.signal(signal.SIGINT, previous_handler)
    return 0


if __name__ == "__main__":
    sys.exit(main())
