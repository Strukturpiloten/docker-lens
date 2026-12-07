"""Independent source controls; synthetic kernel trees are not native evidence.

Changed typed methods use the separately pinned diagnostic-era archive for old
AST equivalence. Current configured-role expectations below are literal controls.
"""

import ctypes
import ast
from contextlib import contextmanager
from dataclasses import replace
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import native_pids_locator as l
from native_pids_type_detail_support import normalized_type_metadata

b = l.boundary


def archived_pretyped_method(owner, name):
    """Read immutable diagnostic-era source; never normalize current typed work."""
    raw = (Path(__file__).parent / "fixtures/native_pids_pretyped_diagnostic_methods.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "ea87e0004d598def956d35259b157834789fc3831308d01bcb99f568c94adee8"
    fixture = json.loads(raw)
    assert fixture["source_commit"] == "b4c9339fddeab7c107d02005448a13926e478a7d"
    assert set(fixture["methods"]) == {
        "LinuxSource.check_group", "LocatorSource.group",
        "LocatorSource.configured_outer_group", "LocatorSource.check_group"}
    record = fixture["methods"][owner + "." + name]
    assert (record["class_name"], record["method_name"]) == (owner, name)
    assert record["source_path"] == "scripts/" + (
        "native_pids_boundary.py" if owner == "LinuxSource" else "native_pids_locator.py")
    assert len(record["source_file_utf8_sha256"]) == 64
    assert hashlib.sha256(record["method_source"].encode()).hexdigest() == record["method_source_utf8_sha256"]
    return ast.parse("class FrozenPretyped:\n" + record["method_source"]).body[0].body[0]


class KernelTree:
    """Real bounded file/descriptor I/O over an independently authored kernel tree.

    Only filesystem type, mount-ID, pidfd and namespace ioctl are simulated.
    Every proc/cgroup read, directory buffer, open and close uses the OS source.
    """

    def __init__(self, root, *, nested=True):
        self.root = Path(root)
        self.proc = self.root / "proc"
        self.cg = self.root / "cgroup"
        self.ns = self.root / "namespaces"
        self.rootfs = self.root / "rootfs"
        self.nested = nested
        for directory in (self.proc / "self", self.cg, self.ns, self.rootfs / "usr/bin"):
            directory.mkdir(parents=True)
        (self.proc / "sys/kernel").mkdir(parents=True)
        (self.proc / "sys/kernel/threads-max").write_text("65536\n")
        (self.proc / "sys/kernel/pid_max").write_text("4194304\n")
        (self.proc / "loadavg").write_text("0.00 0.00 0.00 1/1000 200\n")
        (self.rootfs / "usr/bin/dockerd").write_bytes(b"independently expected executable")
        for name in ("reader", "daemon", "sibling", "mnt", "cgroup", "user", "time", *l.ORDER):
            (self.ns / name).touch()
        self.parents = {str(self.ns / "daemon"): "reader", str(self.ns / "sibling"): "reader"}
        self.ids = {slot: format(index + 1, "064x") for index, slot in enumerate(l.ORDER)}
        self.groups = {}
        self.make_group(self.cg, 512, [])
        # Independently authored actual-root exemption: these kernel interfaces
        # are NOT_ON_ROOT; a mounted non-root prefix keeps them and is incomplete.
        for name in ("pids.max", "cgroup.type", "cgroup.events"):
            (self.cg / name).unlink()
        self.make_group(self.cg / "owned", 512, [100, 110])
        self.make_process(100, "reader", (100,), "owned", 0)
        self.make_process(110, "daemon" if nested else "reader", (110, 2) if nested else (110,), "owned", 1000)
        self.inspects = {}
        for index, slot in enumerate(l.ORDER):
            pid = 200 + index
            group = "owned/" + slot
            self.make_group(self.cg / group, "max" if slot.endswith("unlimited") else (16 if slot.endswith("16") else 64), [pid])
            self.make_process(pid, slot, (pid, 70 + index, 1) if nested else (pid, 1), group, 1000)
            self.parents[str(self.ns / slot)] = "daemon" if nested else "reader"
            self.inspects[self.ids[slot]] = (70 + index if nested else pid, "2026-10-25T12:00:00Z", 0, (("owner", "run1"),))
        device = os.stat(self.cg).st_dev
        (self.proc / "self/mountinfo").write_text(
            f"10 0 {os.major(device)}:{os.minor(device)} / {self.cg} rw - cgroup2 cgroup rw\n")
        (self.proc / "self/mount-id").write_text("10\n")
        self.pipe = os.pipe()
        self.source = l.LocatorSource.__new__(l.LocatorSource)
        self.source.budget = l.RuntimeBudget(180_000_000_001, lambda: 1)
        self.source.owned = set()
        libc = ctypes.CDLL(None, use_errno=True)
        self.source.getdents = libc.getdents64
        self.source.getdents.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
        self.source.getdents.restype = ctypes.c_ssize_t
        self.source.proc = self.source.open(str(self.proc), directory=True)
        self.source.reader_namespace = self.source.open(str(self.ns / "reader"))
        self.source.reader_user_namespace = self.source.open(str(self.ns / "user"))
        (self.proc / "self/ns").mkdir()
        (self.proc / "self/ns/cgroup").symlink_to(self.ns / "cgroup")
        self.source.reader_cgroup_namespace = self.source.open(str(self.ns / "cgroup"))
        self.source.reader_time_namespace = self.source.open(str(self.ns / "time"))
        for name in ("time", "time_for_children"):
            (self.proc / "self/ns" / name).symlink_to(self.ns / "time")
        (self.proc / "self/timens_offsets").write_text("monotonic 0 0\nboottime 0 0\n")
        self.source.authenticated_parent_cgroup_namespace = self.source.reader_cgroup_namespace
        def mount_id(_fd, observer=None):
            if observer is None:
                return int(self.source.read(self.source.proc, "self/mount-id", 4096))
            return int(self.source.read(self.source.proc, "self/mount-id", 4096, observer=observer))
        self.source.fd_mount_id = mount_id

    def make_group(self, directory, maximum, pids):
        directory.mkdir(exist_ok=True)
        for name, value in {"pids.max": str(maximum) + "\n", "pids.current": str(len(pids)) + "\n",
                            "pids.events": "max 0\n", "pids.events.local": "max 0\n",
                            "cgroup.threads": "".join(str(x) + "\n" for x in pids),
                            "cgroup.procs": "".join(str(x) + "\n" for x in pids), "cgroup.type": "domain\n",
                            "cgroup.controllers": "pids\n", "cgroup.events": "populated 1\nfrozen 0\n"}.items():
            (directory / name).write_text(value)

    def make_process(self, pid, namespace, vector, membership, uid):
        directory = self.proc / str(pid)
        directory.mkdir()
        (directory / "ns").mkdir()
        (directory / "stat").write_bytes(str(pid).encode() + b" (worker) S " + b"0 " * 18 + str(pid * 10).encode() + b" " + b"0 " * 18 + b"0\n")
        (directory / "limits").write_text("Max processes             unlimited            unlimited            processes\n")
        (directory / "status").write_text(
            f"Pid: {pid}\nTgid: {pid}\nUid: {uid} {uid} {uid} {uid}\nNSpid: {' '.join(map(str, vector))}\nNStgid: {' '.join(map(str, vector))}\n")
        (directory / "cgroup").write_text("0::/" + membership + "\n")
        (directory / "root").symlink_to(self.rootfs)
        (directory / "exe").symlink_to(self.rootfs / "usr/bin/dockerd")
        for name, target in (("pid", namespace), ("mnt", "mnt"), ("cgroup", "cgroup"), ("user", "user"), ("time", "time")):
            (directory / "ns" / name).symlink_to(self.ns / target)
        (directory / "ns/time_for_children").symlink_to(self.ns / "time")
        (directory / "timens_offsets").write_text("monotonic 0 0\nboottime 0 0\n")
        if getattr(self, "distinct_worker_clocks", False) and namespace in l.ORDER:
            self.worker_clock(pid, namespace)

    def worker_clock(self, pid, slot):
        clock = self.ns / ("time-" + slot)
        clock.touch(exist_ok=True)
        for name in ("time", "time_for_children"):
            link = self.proc / str(pid) / "ns" / name
            link.unlink()
            link.symlink_to(clock)

    def distinct_worker_time_domains(self):
        self.distinct_worker_clocks = True
        for index, slot in enumerate(l.ORDER):
            self.worker_clock(200 + index, slot)

    def magic(self, fd, observer=None):
        path = os.readlink("/proc/self/fd/" + str(fd))
        return b.CGROUP_MAGIC if path.startswith(str(self.cg)) else b.PROC_MAGIC

    def parent(self, fd, operation):
        assert operation == 0xB702
        name = os.readlink("/proc/self/fd/" + str(fd))
        target = self.parents[name]
        return os.open(self.ns / target, os.O_RDONLY | os.O_CLOEXEC)

    def close(self):
        self.source.close()
        for fd in self.pipe:
            os.close(fd)


class LocatorTests(unittest.TestCase):
    def test_locate_failure_record_is_closed_best_effort_and_has_no_exception_text(self):
        stages = ("input", "inspect", "discovery", "membership", "distinctness", "recheck", "freeze", "transfer", "namespace", "module", "epoch",
                  "discwalk", "disccoverage", "discrecords", "discmatch", "discrecheck", "discrelease")
        categories = ("BindingFailed", "UnsupportedPeerPidfd", "PeerExited", "NamespaceUnreachable", "NoMatch",
                      "AmbiguousMatch", "UnsupportedEventSemantics", "ConfiguredOuterUnavailable", "BoundaryRefusal", "TopologyRefusal", "unclassified")
        stages += b.MATCHING_SITES
        self.assertEqual(l.LOCATE_STAGES, stages)
        self.assertEqual(l.LOCATE_CATEGORIES, categories)
        for stage in stages:
            for category in categories:
                error = (l.boundary.Refusal("PRIVATE_LOCATE_CANARY") if category == "BoundaryRefusal" else
                         l.topology.TopologyRefusal("PRIVATE_LOCATE_CANARY") if category == "TopologyRefusal" else
                         RuntimeError("PRIVATE_LOCATE_CANARY") if category == "unclassified" else l.LocatorRefusal(category))
                with patch.object(l.os, "write", return_value=0) as write:
                    l._locate_failure(stage, error)
                write.assert_called_once_with(2, f"DOCKERLENS_NATIVE_PIDS_LOCATE: stage={stage} category={category}\n".encode())
        class Foreign(l.LocatorRefusal):
            pass
        class ForeignBoundary(l.boundary.Refusal):
            pass
        class ForeignTopology(l.topology.TopologyRefusal):
            pass
        for error in (Foreign("NoMatch"), ForeignBoundary("PRIVATE_LOCATE_CANARY"),
                      ForeignTopology("PRIVATE_LOCATE_CANARY"), OSError("PRIVATE_LOCATE_CANARY"), KeyboardInterrupt()):
            with patch.object(l.os, "write") as write:
                l._locate_failure("inspect", error)
            self.assertIn(b"category=unclassified\n", write.call_args.args[1])
        for failure in (OSError("PRIVATE_SINK_CANARY"), KeyboardInterrupt()):
            with patch.object(l.os, "write", side_effect=failure) as write:
                l._locate_failure("inspect", RuntimeError("PRIVATE_LOCATE_CANARY"))
            self.assertEqual(write.call_count, 1)
        with patch.object(l.os, "write") as write:
            l._locate_failure("PRIVATE_STAGE_CANARY", RuntimeError())
        write.assert_not_called()

    def test_pidfd_os_categories_are_site_bound_exact_and_value_free(self):
        expected = (
            (errno.ESRCH, "PidfdEsrch"), (errno.EPERM, "PidfdEperm"), (errno.EACCES, "PidfdEacces"),
            (errno.EBADF, "PidfdEbadf"), (errno.EMFILE, "PidfdEmfile"), (errno.ENFILE, "PidfdEnfile"),
            (errno.ENOMEM, "PidfdEnomem"), (errno.ENOSYS, "PidfdEnosys"), (errno.ENODEV, "PidfdEnodev"),
            (errno.EINVAL, "PidfdEinval"), (errno.EINTR, "PidfdEintr"), (errno.EIO, "PidfdOtherOs"),
        )

        accesses = []
        class PrivateSubclass(ProcessLookupError):
            @property
            def errno(self):
                accesses.append(None)
                return errno.ESRCH

        def observe(stage, error, category):
            with patch.object(l.os, "write") as write:
                l._locate_failure(stage, error)
            write.assert_called_once_with(
                2, f"DOCKERLENS_NATIVE_PIDS_LOCATE: stage={stage} category={category}\n".encode())

        for number, token in expected:
            error = OSError(number, "PRIVATE_PIDFD_CANARY")
            observe("mprocpidfd", error, token)
            for stage in ("mpidfdreserve", "mpidfdadopt", "mrollback", "discrelease"):
                observe(stage, error, "unclassified")
        for error in (PrivateSubclass(errno.ESRCH, "private"), OSError("private"),
                      RuntimeError("private"), KeyboardInterrupt(), OSError(True, "private")):
            observe("mprocpidfd", error, "unclassified")
        self.assertEqual(accesses, [])
        with patch.object(l, "_pidfd_open_category", side_effect=RuntimeError("private")):
            observe("mprocpidfd", OSError(errno.ESRCH, "private"), "unclassified")

    def test_locate_pidfd_failure_drops_partial_roles_and_keeps_cumulative_charge(self):
        def run(tree):
            runtime = self.runtime(tree)
            owned = frozenset(tree.source.owned)
            budget = tree.source.budget
            before = budget.fds, budget.opens
            original = b.os.pidfd_open
            failure = ProcessLookupError(errno.ESRCH, "PRIVATE_PIDFD_CANARY")
            pids = []

            def pidfd_open(pid, flags):
                pids.append(pid)
                self.assertEqual(flags, 0)
                if pid == 205:
                    raise failure
                return original(pid, flags)

            with patch.object(b.os, "pidfd_open", side_effect=pidfd_open), patch.object(l.os, "write") as write:
                with self.assertRaises(l.LocatorRefusal):
                    runtime.locate_batch(tree.ids)
                write.assert_called_once_with(2, b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=mprocpidfd category=PidfdEsrch\n")
                self.assertEqual(pids, [100, 110, 200, 201, 202, 203, 204, 205])
                self.assertEqual(budget.fds, before[0])
                self.assertGreater(budget.opens, before[1] + len(pids))
                self.assertEqual(frozenset(tree.source.owned), owned)
                self.assertTrue(runtime.failed)
                self.assertFalse(runtime.bound)
                with self.assertRaises(l.LocatorRefusal):
                    runtime.locate_batch(tree.ids)
                self.assertEqual(len(pids), 8)
        self.run_tree(True, run)

    def test_locate_escape_records_original_stage_before_abort_and_preserves_failure(self):
        # Real source/descriptor traversal with only the existing synthetic kernel facts.
        for stage in ("input", "inspect", "discovery", "membership", "distinctness", "recheck", "freeze", "transfer"):
            for category in ("NoMatch", "unclassified"):
                with self.subTest(stage=stage, category=category):
                    def run(tree):
                        runtime = self.runtime(tree)
                        error = l.LocatorRefusal("NoMatch") if category == "NoMatch" else RuntimeError("PRIVATE_LOCATE_CANARY")
                        trace = []
                        discovery = l._discovery_module()
                        original_discover = discovery.discover
                        def discover(*args, **kwargs):
                            transfer = original_discover(*args, **kwargs)
                            original_abort = transfer.abort
                            def abort():
                                trace.append("abort")
                                original_abort()
                            transfer.abort = abort
                            if stage == "transfer":
                                transfer.release_witnesses = lambda: (_ for _ in ()).throw(error)
                            return transfer
                        def write(_fd, record):
                            trace.append(record)
                            return len(record)
                        slots = {} if stage == "input" else tree.ids
                        # Existing boundary.Refusal guards have no LocatorRefusal category.
                        expected_category = "BoundaryRefusal" if stage in ("input", "distinctness") else category
                        fault = (lambda *args: SimpleNamespace(process=SimpleNamespace(pid=200), group=args[3])) if stage == "distinctness" else error
                        target, member = {
                            "input": (runtime, "inspect"), "inspect": (runtime, "inspect"),
                            "discovery": (l, "_discovery_module"),
                            "membership": (tree.source, "adopt_discovery_types"),
                            "distinctness": (l, "RuntimeBoundProcess"),
                            "recheck": (runtime, "check_daemon"),
                            "freeze": (tree.source, "freeze_measurement_types"),
                            "transfer": (runtime, "recheck_batch"),
                        }[stage]
                        with patch.object(discovery, "discover", side_effect=discover), patch.object(
                                target, member, side_effect=fault), patch.object(l.os, "write", side_effect=write):
                            with self.assertRaises(l.LocatorRefusal) as refused:
                                runtime.locate_batch(slots)
                        if category == "NoMatch" and stage not in ("input", "distinctness"):
                            self.assertIs(refused.exception, error)
                        else:
                            self.assertEqual(refused.exception.category, "BindingFailed")
                        self.assertTrue(runtime.failed)
                        self.assertEqual(runtime.bound, {})
                        detail = " r=- c=adopt" if stage == "membership" else ""
                        self.assertEqual(trace[0], f"DOCKERLENS_NATIVE_PIDS_LOCATE: stage={'module' if stage == 'discovery' else stage} category={expected_category}{detail}\n".encode())
                        self.assertEqual(trace[1:], ["abort"] if stage in ("membership", "distinctness", "recheck", "freeze", "transfer") else [])
                    self.run_tree(True, run)

    def test_membership_records_first_bound_slot_and_exact_pid_check(self):
        for index, slot in enumerate(l.ORDER):
            for name, value, check in (
                ("pids.max", "128\n", "pids_max"),
                ("pids.max", ("0" if slot.endswith("unlimited") else "max") + "\n", "pids_max"),
                ("pids.current", "2\n", "pids_current"),
                ("pids.events", "PRIVATE_COUNTER_CANARY\n", "pids_read"),
            ):
                with self.subTest(slot=slot, check=check):
                    def run(tree):
                        runtime = self.runtime(tree)
                        descendant = tree.cg / "owned" / slot
                        (descendant / name).write_text(value)
                        with patch.object(l.os, "write") as write:
                            with self.assertRaises(l.LocatorRefusal):
                                runtime.locate_batch(tree.ids)
                        maximum = " m=" + value.strip() if check == "pids_max" else ""
                        write.assert_called_once_with(2, (
                            "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=BoundaryRefusal"
                            f" r={index} c={check}{maximum}\n"
                        ).encode())
                        self.assertTrue(runtime.failed)
                        self.assertEqual(runtime.bound, {})
                    self.run_tree(True, run)

    def test_numeric_refusal_withholds_scalar_if_local_witness_disagrees(self):
        def run(tree):
            runtime = self.runtime(tree)
            discovery = l._discovery_module()
            original = discovery.discover
            (tree.cg / "owned" / "cli_unlimited" / "pids.max").write_text("76\n")

            def discover(*args, **kwargs):
                transfer = original(*args, **kwargs)
                transfer.selections = tuple(
                    replace(selected, local_witness=replace(selected.local_witness, identity=(0, 0)))
                    if selected.role.value == "cli_unlimited" else selected
                    for selected in transfer.selections
                )
                return transfer

            with patch.object(discovery, "discover", side_effect=discover), patch.object(l.os, "write") as write:
                with self.assertRaises(l.LocatorRefusal):
                    runtime.locate_batch(tree.ids)
            write.assert_called_once_with(2, b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=BoundaryRefusal r=2 c=pids_max\n")
            self.assertTrue(runtime.failed)
            self.assertFalse(runtime.bound)
        self.run_tree(True, run)

    def test_refined_discovery_escape_has_one_record_and_retains_direct_exception_class(self):
        for site in ("namespace", "epoch", "discmatch"):
            def run(tree):
                runtime = self.runtime(tree)
                discovery = l._discovery_module()
                scope = runtime.source.type_scope()
                error = l.topology.TopologyRefusal("PRIVATE_LOCATE_CANARY")
                target, member = {"namespace": (l.boundary, "identity"), "epoch": (scope, "begin_locate"),
                                  "discmatch": (discovery._Lease, "finish")}[site]
                with patch.object(target, member, side_effect=error), patch.object(l.os, "write") as write:
                    with self.assertRaises(l.LocatorRefusal):
                        runtime.locate_batch(tree.ids)
                write.assert_called_once_with(2, f"DOCKERLENS_NATIVE_PIDS_LOCATE: stage={site} category=TopologyRefusal\n".encode())
                self.assertTrue(runtime.failed)
                self.assertEqual(runtime.bound, {})
            with self.subTest(site=site):
                self.run_tree(True, run)
        for category in ("BoundaryRefusal", "TopologyRefusal"):
            error = l.LocatorRefusal()
            error.category = category
            with patch.object(l.os, "write") as write:
                l._locate_failure("discwalk", error)
            write.assert_called_once_with(2, b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=discwalk category=unclassified\n")

    def test_locate_diagnostic_cannot_replace_original_transfer_abort_failure(self):
        def run(tree):
            runtime = self.runtime(tree)
            discovery = l._discovery_module()
            original = discovery.discover
            abort_failure = RuntimeError("PRIVATE_ABORT_CANARY")
            trace = []
            def discover(*args, **kwargs):
                transfer = original(*args, **kwargs)
                def abort():
                    trace.append("abort")
                    raise abort_failure
                transfer.abort = abort
                return transfer
            def write(*_args):
                trace.append("diagnostic")
                raise OSError("PRIVATE_SINK_CANARY")
            with patch.object(discovery, "discover", side_effect=discover), patch.object(
                    tree.source, "adopt_discovery_types", side_effect=l.LocatorRefusal("NoMatch")), patch.object(l.os, "write", side_effect=write):
                with self.assertRaises(RuntimeError) as refused:
                    runtime.locate_batch(tree.ids)
            self.assertIs(refused.exception, abort_failure)
            self.assertEqual(trace, ["diagnostic", "abort"])
            self.assertTrue(runtime.failed)
        self.run_tree(True, run)

    def configured_fixture(self, fault=None, *, handled=False, cleanup=False, kind=None, values=(512, 0, 0)):
        """Independent operation trace; no daemon, namespace, or runtime probe."""
        source = l.LocatorSource.__new__(l.LocatorSource)
        process = SimpleNamespace(namespaces=(3, 4, 2))
        source.reader_cgroup_namespace = 1
        current = SimpleNamespace(identities=((0, 11), (0, 12)), directories=(11, 12))
        trace = []
        failure = RuntimeError("PRIVATE_OUTER_CANARY")

        def operation(name, result=None):
            def run(*_args, **_kwargs):
                trace.append(name)
                if handled and name == "host":
                    try:
                        raise OSError("handled source operation")
                    except OSError:
                        pass
                if fault == name:
                    raise failure
                return result
            return run

        source.check_process = operation("pre")
        source.group = operation("host", current)
        source.guest_cgroup_mount = operation("guest", (12, "mount record"))
        if cleanup:
            def guest_cleanup(*_args):
                try:
                    return 12, "mount record"
                finally:
                    raise failure
            source.guest_cgroup_mount = guest_cleanup
        source.values = operation("max", values)
        source.check_group = operation("recheck", b.topology.CgroupType.DOMAIN if kind is None else kind)

        def configured_check(observed_process, selected):
            trace.append("binding")
            self.assertEqual(source.configured_outer_binding,
                (process, current, 12, (0, 12), "mount record"))
            self.assertIs(observed_process, process)
            self.assertIs(selected, current)
            source.check_process = operation("final")
        source.check_configured_outer = configured_check

        def identity(fd):
            if fd == 12:
                trace.append("selection" if "max" not in trace else "binding_identity")
                if fault == "select":
                    raise failure
            return 0, fd
        return source, process, current, trace, failure, identity

    def test_configured_outer_observer_reports_only_six_propagating_blocks(self):
        for operation, site in (("pre", "oc_pre"), ("host", "oc_host"), ("guest", "oc_guest"),
                                ("select", "oc_select"), ("max", "oc_max"), ("recheck", "oc_recheck")):
            for observed in (False, True):
                with self.subTest(operation=operation, observed=observed):
                    source, process, _current, _trace, failure, identity = self.configured_fixture(operation)
                    records = []
                    with patch.object(b, "identity", side_effect=identity):
                        with self.assertRaises(RuntimeError) as caught:
                            source.configured_outer_group(process, records.append if observed else None)
                    self.assertIs(caught.exception, failure)
                    self.assertEqual(records, [site] if observed else [])

    def test_configured_outer_success_and_handled_error_have_no_observation(self):
        expected = ["pre", "host", "guest", "selection", "selection", "max", "recheck", "binding_identity", "binding", "final"]
        for handled in (False, True):
            for observed in (False, True):
                with self.subTest(handled=handled, observed=observed):
                    source, process, current, trace, _failure, identity = self.configured_fixture(handled=handled)
                    records = []
                    with patch.object(b, "identity", side_effect=identity):
                        if observed:
                            selected = source.configured_outer_group(process, records.append)
                        else:
                            selected = source.configured_outer_group(process)
                    self.assertIs(selected, current)
                    self.assertEqual(trace, expected)
                    self.assertEqual(records, [])

    def test_current_configured_outer_literal_domain_roles_and_occupancy(self):
        # Independent role table: a configured outer may be D/R, never T.
        for kind, accepted in ((b.topology.CgroupType.DOMAIN, True),
                               (b.topology.CgroupType.THREAD_ROOT, True),
                               (b.topology.CgroupType.THREADED, False)):
            for observed in (False, True):
                with self.subTest(kind=kind, observed=observed):
                    source, process, selected, trace, _failure, identity = self.configured_fixture(kind=kind)
                    records = []
                    with patch.object(b, "identity", side_effect=identity):
                        if accepted:
                            self.assertIs(source.configured_outer_group(process, records.append if observed else None), selected)
                        else:
                            with self.assertRaises(b.Refusal):
                                source.configured_outer_group(process, records.append if observed else None)
                    expected = ["pre", "host", "guest", "selection", "selection", "max", "recheck"]
                    self.assertEqual(trace, expected + (["binding_identity", "binding", "final"] if accepted else []))
                    self.assertEqual(records, [] if accepted or not observed else ["oc_recheck"])
        for values in ((511, 0, 0), (513, 0, 0), (512, 513, 0)):
            with self.subTest(values=values):
                source, process, _selected, trace, _failure, identity = self.configured_fixture(values=values)
                records = []
                with patch.object(b, "identity", side_effect=identity), self.assertRaises(b.Refusal):
                    source.configured_outer_group(process, records.append)
                self.assertEqual(trace, ["pre", "host", "guest", "selection", "selection", "max"])
                self.assertEqual(records, ["oc_max"])

    def test_current_configured_outer_matches_held_inode_before_reading_limit(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                source, process, current, trace, _failure, identity = self.configured_fixture()
                if duplicate:
                    current.identities = ((0, 12), (0, 12))
                def wrong_inode(fd):
                    value = identity(fd)
                    return (0, 99) if fd == 12 and not duplicate else value
                records = []
                with patch.object(b, "identity", side_effect=wrong_inode):
                    with self.assertRaisesRegex(l.LocatorRefusal, "ConfiguredOuterUnavailable"):
                        source.configured_outer_group(process, records.append)
                self.assertEqual(trace, ["pre", "host", "guest", "selection", "selection"])
                self.assertEqual(records, ["oc_select"])

    def test_configured_outer_observer_failure_and_opaque_cleanup_preserve_exception(self):
        for cleanup in (False, True):
            source, process, _current, _trace, failure, identity = self.configured_fixture(
                "max" if not cleanup else None, cleanup=cleanup)
            records = []
            def broken_observer(site):
                records.append(site)
                raise KeyboardInterrupt("private observer failure")
            with patch.object(b, "identity", side_effect=identity):
                with self.assertRaises(RuntimeError) as caught:
                    source.configured_outer_group(process, broken_observer)
            self.assertIs(caught.exception, failure)
            self.assertEqual(records, ["oc_guest" if cleanup else "oc_max"])

    def test_outer_observer_preserves_fatal_and_generator_exception_identity(self):
        for failure in (b.Refusal(), PermissionError(13, "private"), KeyboardInterrupt("private"),
                        GeneratorExit("private"), StopIteration("private")):
            records = []
            with self.assertRaises(type(failure)) as caught:
                with l._outer_escape(records.append, "oc_host"):
                    raise failure
            self.assertIs(caught.exception, failure)
            self.assertEqual(records, ["oc_host"])

    def test_frozen_configured_outer_operation_ast_preserves_original_statements(self):
        method = archived_pretyped_method("LocatorSource", "configured_outer_group")
        self.assertEqual([arg.arg for arg in method.args.args], ["self", "process", "observer"])
        self.assertEqual(ast.dump(method.args.defaults[0]), "Constant(value=None)")
        sites = []
        block_lengths = []
        body = []
        for node in method.body:
            if isinstance(node, ast.With):
                call = node.items[0].context_expr
                self.assertEqual(ast.dump(call.func), "Name(id='_outer_escape', ctx=Load())")
                self.assertEqual(ast.dump(call.args[0]), "Name(id='observer', ctx=Load())")
                sites.append(call.args[1].value)
                block_lengths.append(len(node.body))
                if call.args[1].value == "oc_host":
                    body.append(self.collapse_host_delegation(node.body[0]))
                else:
                    body.extend(node.body)
            else:
                body.append(node)
        self.assertEqual(sites, ["oc_pre", "oc_host", "oc_guest", "oc_select", "oc_max", "oc_recheck"])
        self.assertEqual(block_lengths, [3, 1, 1, 4, 1, 4])
        method.body = body
        method.args.args.pop()
        method.args.defaults.clear()
        # Pin original source bytes, then parse both methods on this interpreter:
        # ast.dump's treatment of empty fields differs across Python versions.
        raw = (Path(__file__).parent / "fixtures/native_pids_pre_observer_methods.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            "b9b67119b1ce97aca44d7121e4f747dadcf41aa33f7d502743536838d997f46c")
        fixture = json.loads(raw)
        self.assertEqual(fixture["source_commit"], "8ac7fdf9e2162806d0a59178cdb48e485bbde629")
        original = fixture["methods"]["locator_configured_outer_group"]
        self.assertEqual(original["source_path"], "scripts/native_pids_locator.py")
        self.assertEqual(hashlib.sha256(original["method_source"].encode()).hexdigest(),
            original["method_source_utf8_sha256"])
        expected = ast.parse("class FrozenOriginal:\n" + original["method_source"]).body[0].body[0]
        self.assertEqual(ast.dump(method, include_attributes=False), ast.dump(expected, include_attributes=False))

    def collapse_host_delegation(self, node):
        self.assertIsInstance(node, ast.If)
        self.assertEqual(ast.dump(node.test),
            "Compare(left=Name(id='observer', ctx=Load()), ops=[Is()], comparators=[Constant(value=None)])")
        self.assertEqual((len(node.body), len(node.orelse)), (1, 1))
        unobserved, observed = node.body[0], node.orelse[0]
        self.assertEqual(len(observed.value.keywords), 1)
        self.assertEqual(observed.value.keywords[0].arg, "observer")
        self.assertEqual(ast.dump(observed.value.keywords[0].value), "Name(id='observer', ctx=Load())")
        observed.value.keywords.clear()
        self.assertEqual(ast.dump(unobserved, include_attributes=False), ast.dump(observed, include_attributes=False))
        return unobserved

    def test_host_group_original_methods_and_partitions_use_pinned_5b_source(self):
        raw = (Path(__file__).parent / "fixtures/native_pids_host_group_baseline_methods.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            "e996736bb4c01bf63e79460003c1ed7267313faef86be71ac1bca0ba9e25d980")
        fixture = json.loads(raw)
        self.assertEqual(fixture["source_commit"], "5b73e3c4dd93de9cb80ca4c0857e19d332a53b68")
        for name in ("group", "configured_outer_group"):
            original = fixture["methods"]["LocatorSource." + name]
            self.assertEqual((original["source_path"], original["class_name"], original["method_name"]),
                ("scripts/native_pids_locator.py", "LocatorSource", name))
            self.assertEqual(hashlib.sha256(original["method_source"].encode()).hexdigest(), original["method_source_utf8_sha256"])
            method = archived_pretyped_method("LocatorSource", name)
            self.assertEqual([arg.arg for arg in method.args.args], ["self", "process", "observer"])
            self.assertEqual(ast.dump(method.args.defaults[0]), "Constant(value=None)")
            if name == "group":
                original_call = self.collapse_host_delegation(method.body[0])
                blocks = method.body[1:-1]
                self.assertEqual([n.items[0].context_expr.args[1].value for n in blocks], ["gh_root", "gh_nodes"])
                self.assertEqual([len(n.body) for n in blocks], [8, 4])
                for node in blocks:
                    call = node.items[0].context_expr
                    self.assertEqual(ast.dump(call.func), "Name(id='_host_group_escape', ctx=Load())")
                    self.assertEqual(ast.dump(call.args[0]), "Name(id='observer', ctx=Load())")
                self.assertIsInstance(method.body[-1], ast.Return)
                method.body = [original_call] + [child for n in blocks for child in n.body] + [method.body[-1]]
                method.args.args.pop(); method.args.defaults.clear()
            else:
                host = next(n for n in method.body if isinstance(n, ast.With)
                    and n.items[0].context_expr.args[1].value == "oc_host")
                self.assertEqual(len(host.body), 1)
                host.body = [self.collapse_host_delegation(host.body[0])]
            expected = ast.parse("class Original:\n" + original["method_source"]).body[0].body[0]
            self.assertEqual(ast.dump(method, include_attributes=False), ast.dump(expected, include_attributes=False))

    def install_host_failure(self, tree, site, failure, stack):
        source = tree.source
        if site in ("gh_read", "gh_mount"):
            original = source.read
            class MountBody(bytes):
                def decode(self, *_args, **_kwargs):
                    raise failure
            def read(directory, name, maximum):
                if name == "self/mountinfo":
                    if site == "gh_read":
                        raise failure
                    return MountBody(original(directory, name, maximum))
                return original(directory, name, maximum)
            stack.enter_context(patch.object(source, "read", side_effect=read))
        elif site in ("gh_walk", "gh_leaf", "gh_nodes"):
            original = source.open
            wanted = {"gh_walk": "/", "gh_leaf": "pids.max", "gh_nodes": "pids.events.local"}[site]
            def open_file(name, *args, **kwargs):
                if name == wanted:
                    raise failure
                return original(name, *args, **kwargs)
            stack.enter_context(patch.object(source, "open", side_effect=open_file))
        elif site == "gh_verify":
            original = b._group_escape
            def scope(observer, name):
                if name == "gv_make":
                    raise failure
                return original(observer, name)
            stack.enter_context(patch.object(b, "_group_escape", side_effect=scope))
        elif site == "gv_make":
            stack.enter_context(patch.object(b, "Group", side_effect=failure))
        elif site == "gv_call":
            stack.enter_context(patch.object(source, "check_group", side_effect=failure))
        elif site.startswith("gv_"):
            from contextlib import ExitStack
            original = source.check_group
            def verify(group, *args, **kwargs):
                with ExitStack() as local:
                    if site == "gv_time":
                        local.enter_context(patch.object(source.budget, "check", side_effect=failure))
                    elif site == "gv_record":
                        local.enter_context(patch.object(source, "read", side_effect=failure))
                    elif site == "gv_bind":
                        local.enter_context(patch.object(source, "check_mount", side_effect=failure))
                    elif site == "gv_ids":
                        local.enter_context(patch.object(b, "identity", side_effect=failure))
                    elif site in ("gv_dirs", "gv_files", "gv_type"):
                        open_original = source.open
                        def open_file(name, *a, **kw):
                            if ((site == "gv_dirs" and kw.get("directory") is True)
                                    or (site == "gv_files" and name == "pids.max")
                                    or (site == "gv_type" and name == "cgroup.type")):
                                raise failure
                            return open_original(name, *a, **kw)
                        local.enter_context(patch.object(source, "open", side_effect=open_file))
                    elif site == "gv_cache":
                        class Cache:
                            def get(self, _key):
                                raise failure
                        local.enter_context(patch.object(source, "controller_groups", Cache(), create=True))
                    else:
                        raise AssertionError("unreviewed injection site")
                    return original(group, *args, **kwargs)
            stack.enter_context(patch.object(source, "check_group", side_effect=verify))
        else:
            self.assertEqual(site, "gh_root")
            stack.enter_context(patch.object(source, "root_file_present", side_effect=failure))

    def test_each_host_group_block_preserves_exact_direct_error_and_pair(self):
        from contextlib import ExitStack
        for site in ("gh_read", "gh_mount", "gh_walk", "gh_leaf", "gh_verify", "gh_root", "gh_nodes", "gv_make", "gv_call", "gv_time", "gv_record", "gv_bind", "gv_ids", "gv_dirs", "gv_files", "gv_type", "gv_cache"):
            def run(tree):
                process = tree.source.process(100, 1000)
                failure = PermissionError(13, "PRIVATE_HOST_CANARY")
                records = []
                with ExitStack() as stack:
                    self.install_host_failure(tree, site, failure, stack)
                    with self.assertRaises(PermissionError) as caught:
                        tree.source.group(process, observer=lambda *pair: records.append(pair))
                self.assertIs(caught.exception, failure)
                expected = [site]
                if site.startswith("gv_"):
                    if site not in ("gv_make", "gv_call"):
                        expected.append("gv_call")
                    expected.append("gh_verify")
                self.assertEqual(records, [(name, "EACCES") for name in expected])
            with self.subTest(site=site):
                self.run_tree(True, run)

    def test_verifier_partitions_match_separate_frozen_candidate_methods(self):
        raw = (Path(__file__).parent / "fixtures/native_pids_host_verify_baseline_methods.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            "3f45885fde9e43639ece54f3b28f8eb6cbef401efc2422f663d08a2405d976ff")
        fixture = json.loads(raw)
        self.assertEqual(fixture["source_commit"], "ba22366407660447a7845d1dad5ff810de1587e0")
        for module, owner, helper, sites in (
                (b, "LinuxSource", "_group_escape", ("gv_time", "gv_record", "gv_bind", "gv_ids", "gv_dirs", "gv_files", "gv_type")),
                (l, "LocatorSource", "_host_group_escape", ("gv_cache",))):
            original = fixture["methods"][owner + ".check_group"]
            self.assertEqual(original["source_path"], "scripts/" + Path(module.__file__).name)
            self.assertEqual((original["class_name"], original["method_name"]), (owner, "check_group"))
            self.assertEqual(hashlib.sha256(original["method_source"].encode()).hexdigest(), original["method_source_utf8_sha256"])
            method = normalized_type_metadata(archived_pretyped_method(owner, "check_group"))
            self.assertEqual([arg.arg for arg in method.args.args], ["self", "group", "observer"])
            self.assertEqual([ast.dump(n) for n in method.args.defaults], ["Constant(value=None)"])
            if owner == "LocatorSource":
                first = [self.collapse_host_delegation(method.body[0])]
                blocks = method.body[1:]
            else:
                first, blocks = [], method.body
            self.assertEqual(len(blocks), len(sites))
            for block, site in zip(blocks, sites):
                self.assertIsInstance(block, ast.With)
                self.assertEqual(len(block.items), 1)
                self.assertIsNone(block.items[0].optional_vars)
                call = block.items[0].context_expr
                self.assertEqual(ast.dump(call.func), "Name(id='" + helper + "', ctx=Load())")
                self.assertEqual([ast.dump(n) for n in call.args], ["Name(id='observer', ctx=Load())", "Constant(value='" + site + "')"])
                self.assertEqual(call.keywords, [])
            method.body = first + [child for block in blocks for child in block.body]
            method.args.args.pop(); method.args.defaults.clear()
            expected = ast.parse("class Original:\n" + original["method_source"]).body[0].body[0]
            self.assertEqual(ast.dump(method, include_attributes=False), ast.dump(expected, include_attributes=False))

    def test_default_none_verifiers_preserve_both_old_one_argument_seams(self):
        def run(tree):
            process = tree.source.process(100, 1000)
            calls = []
            original_check = tree.source.check_group
            def old_group_check(group):
                calls.append(group)
                # Keep the one-argument call seam and retain its typed result.
                return original_check(group)
            tree.source.check_group = old_group_check
            group = tree.source.group(process)
            self.assertEqual(calls, [group])
            def old_base(_self, candidate):
                calls.append(candidate)
                return b.topology.CgroupType.DOMAIN
            with patch.object(b.LinuxSource, "check_group", old_base), \
                    patch.object(b, "_group_exception_tag", side_effect=AssertionError("no classify")), \
                    patch.object(l, "_host_group_exception_tag", side_effect=AssertionError("no classify")):
                l.LocatorSource.check_group(tree.source, group)
                l.LocatorSource.check_group(tree.source, group, observer=None)
            self.assertEqual(calls, [group, group, group])
        self.run_tree(True, run)

    def test_verifier_loop_cleanup_reports_only_direct_escape_including_supersession(self):
        for site in ("gv_dirs", "gv_files", "gv_type"):
            for work_fails in (False, True):
                for observed in (False, True):
                    def run(tree):
                        process = tree.source.process(100, 1000)
                        group = tree.source.group(process)
                        work, cleanup = PermissionError(13, "PRIVATE_WORK"), FileNotFoundError(2, "PRIVATE_CLOSE")
                        selected, records = set(), []
                        original_open, original_close = tree.source.open, tree.source.close_fd
                        original_identity, original_read = b.identity, tree.source.read_fd
                        def open_file(name, *args, **kwargs):
                            fd = original_open(name, *args, **kwargs)
                            if ((site == "gv_dirs" and kwargs.get("directory") is True)
                                    or (site == "gv_files" and name == "pids.max")
                                    or (site == "gv_type" and name == "cgroup.type")):
                                selected.add(fd)
                            return fd
                        def close(fd):
                            original_close(fd)
                            if fd in selected:
                                raise cleanup
                        def identity(fd):
                            if work_fails and fd in selected:
                                raise work
                            return original_identity(fd)
                        def read(fd, maximum):
                            if work_fails and fd in selected:
                                raise work
                            return original_read(fd, maximum)
                        with patch.object(tree.source, "open", side_effect=open_file), \
                                patch.object(tree.source, "close_fd", side_effect=close), \
                                patch.object(b, "identity", side_effect=identity), \
                                patch.object(tree.source, "read_fd", side_effect=read), \
                                patch.object(b, "_group_exception_tag", wraps=b._group_exception_tag) as classify:
                            before = len(tree.source.owned), tree.source.budget.fds
                            with self.assertRaises(FileNotFoundError) as caught:
                                tree.source.check_group(group, observer=(lambda *pair: records.append(pair)) if observed else None)
                            self.assertIs(caught.exception, cleanup)
                            self.assertEqual((len(tree.source.owned), tree.source.budget.fds), before)
                            self.assertEqual(records, [(site, "ENOENT")] if observed else [])
                            self.assertEqual(classify.call_count, int(observed))
                            if observed:
                                self.assertIs(classify.call_args.args[0], cleanup)
                    with self.subTest(site=site, work_fails=work_fails, observed=observed):
                        self.run_tree(True, run)

    def test_each_verifier_actual_stage_preserves_hostile_error_and_observer_failure(self):
        from contextlib import ExitStack
        for site in ("gv_make", "gv_call", "gv_time", "gv_record", "gv_bind", "gv_ids", "gv_dirs", "gv_files", "gv_type", "gv_cache"):
            for classifier_fails in (False, True):
                def run(tree):
                    process = tree.source.process(100, 1000)
                    reads, records = [], []
                    class Hostile(OSError):
                        def __getattribute__(self, name):
                            # Test-only ExitStack reads this while restoring injected patches.
                            if name == "__traceback__":
                                return BaseException.__getattribute__(self, name)
                            reads.append(name)
                            raise AssertionError("PRIVATE_ATTRIBUTE")
                    failure = Hostile()
                    def observer(*pair):
                        records.append(pair)
                        raise KeyboardInterrupt("PRIVATE_CALLBACK")
                    with ExitStack() as stack:
                        self.install_host_failure(tree, site, failure, stack)
                        if classifier_fails:
                            for module, name in ((b, "_group_exception_tag"), (l, "_host_group_exception_tag")):
                                stack.enter_context(patch.object(module, name, side_effect=KeyboardInterrupt("PRIVATE_CLASSIFIER")))
                        try:
                            tree.source.group(process, observer=observer)
                        except BaseException as caught:
                            self.assertIs(caught, failure)
                        else:
                            self.fail("source error must escape")
                    expected = [site]
                    if site not in ("gv_make", "gv_call"):
                        expected.append("gv_call")
                    expected.append("gh_verify")
                    pairs = [(name, "unclassified") for name in expected]
                    if site == "gv_type" and not classifier_fails:
                        pairs[0] = (site, "unclassified", "o_other")
                    self.assertEqual(records, pairs)
                    self.assertEqual(reads, [])
                with self.subTest(site=site, classifier_fails=classifier_fails):
                    self.run_tree(True, run)

    def test_constructor_identity_tuple_failure_is_gv_make(self):
        def run(tree):
            process = tree.source.process(100, 1000)
            failure, records = PermissionError(13, "PRIVATE_IDENTITY"), []
            with patch.object(b, "identity", side_effect=failure):
                with self.assertRaises(PermissionError) as caught:
                    tree.source.group(process, observer=lambda *pair: records.append(pair))
            self.assertIs(caught.exception, failure)
            self.assertEqual(records, [("gv_make", "EACCES"), ("gh_verify", "EACCES")])
        self.run_tree(True, run)

    def test_warm_controller_loop_failure_is_gv_cache(self):
        def run(tree):
            process = tree.source.process(100, 1000)
            group = tree.source.group(process)
            self.assertTrue(tree.source.controller_groups[group.identities[-1]][1])
            failure, records = PermissionError(13, "PRIVATE_CONTROLLER"), []
            with patch.object(tree.source, "check_controller", side_effect=failure) as check:
                with self.assertRaises(PermissionError) as caught:
                    tree.source.check_group(group, observer=lambda *pair: records.append(pair))
            self.assertIs(caught.exception, failure)
            self.assertEqual(check.call_count, 1)
            self.assertEqual(records, [("gv_cache", "EACCES")])
        self.run_tree(True, run)

    def test_expired_verifier_deadline_is_equivalent_without_source_work(self):
        results = []
        for observed in (False, True):
            def run(tree):
                process = tree.source.process(100, 1000)
                group = tree.source.group(process)
                source, records, clocks = tree.source, [], []
                def expired():
                    clocks.append("clock")
                    return source.budget.work_ns
                source.budget.clock = expired
                def snapshot():
                    return (tuple(getattr(source.budget, name) for name in
                        ("reads", "bytes", "fds", "opens", "output", "frames", "peak_fds", "deadline_ns", "work_ns")),
                        len(source.owned), len(source.controller_cache), len(source.controller_groups), len(source.root_records))
                before = snapshot()
                with self.assertRaises(b.Refusal), \
                        patch.object(source, "read", side_effect=AssertionError("expired before source I/O")), \
                        patch.object(source, "open", side_effect=AssertionError("expired before source I/O")):
                    source.check_group(group, observer=(lambda *pair: records.append(pair)) if observed else None)
                self.assertEqual(snapshot(), before)
                self.assertEqual(clocks, ["clock"])
                self.assertEqual(records, [("gv_time", "unclassified")] if observed else [])
                results.append((before, snapshot(), clocks))
            self.run_tree(True, run)
        self.assertEqual(results[0], results[1])

    def test_declared_events_are_local_exact_and_never_hidden_errno(self):
        for site in ("gh_root", "gh_nodes"):
            records = []
            failure = l.LocatorRefusal("UnsupportedEventSemantics")
            try:
                with l._host_group_escape(lambda *pair: records.append(pair), site):
                    try:
                        raise FileNotFoundError(2, "PRIVATE_HIDDEN_CAUSE")
                    except FileNotFoundError:
                        raise failure from None
            except l.LocatorRefusal as caught:
                self.assertIs(caught, failure)
            self.assertEqual(records, [(site, "declared_unsupported_events")])
            self.assertEqual(b._group_exception_tag(failure), "unclassified")
        reads = []
        class Hostile(l.LocatorRefusal):
            def __getattribute__(self, name):
                reads.append(name)
                raise AssertionError("PRIVATE_CATEGORY_READ")
        class Text(str):
            def __eq__(self, _other):
                raise AssertionError("must not compare subclass")
        for error in (l.LocatorRefusal("BindingFailed"), Hostile(), b.Refusal(), KeyboardInterrupt(), GeneratorExit()):
            self.assertEqual(l._host_group_exception_tag(error), "unclassified")
        error = l.LocatorRefusal()
        for category in (Text("UnsupportedEventSemantics"), 13, None):
            error.category = category
            self.assertEqual(l._host_group_exception_tag(error), "unclassified")
        del error.category
        records = []
        with self.assertRaises(l.LocatorRefusal) as caught:
            with l._host_group_escape(lambda *pair: records.append(pair), "gh_root"):
                raise error
        self.assertIs(caught.exception, error)
        self.assertEqual(records, [("gh_root", "unclassified")])
        self.assertEqual(reads, [])

    def test_new_host_helper_preserves_fatal_generator_identity_with_and_without_observer(self):
        for error_type in (KeyboardInterrupt, SystemExit, GeneratorExit, StopIteration):
            for observed in (False, True):
                failure = error_type("PRIVATE_HOST_CANARY")
                records = []
                classify_original = l._host_group_exception_tag
                with patch.object(l, "_host_group_exception_tag", wraps=classify_original) as classify:
                    with self.assertRaises(error_type) as caught:
                        with l._host_group_escape((lambda *pair: records.append(pair)) if observed else None, "gh_root"):
                            raise failure
                self.assertIs(caught.exception, failure)
                self.assertEqual(records, [("gh_root", "unclassified")] if observed else [])
                if observed:
                    classify.assert_called_once_with(failure)
                else:
                    classify.assert_not_called()

    def test_local_classifier_and_callback_failures_never_replace_or_retry_source(self):
        for side_effect in (lambda _site: None, KeyboardInterrupt("observer failure")):
            failure = l.LocatorRefusal("UnsupportedEventSemantics")
            observer = unittest.mock.Mock(side_effect=side_effect)
            with patch.object(l, "_host_group_exception_tag", side_effect=KeyboardInterrupt("classifier failure")) as classify:
                with self.assertRaises(l.LocatorRefusal) as caught:
                    with l._host_group_escape(observer, "gh_root"):
                        raise failure
            self.assertIs(caught.exception, failure)
            classify.assert_called_once_with(failure)
            observer.assert_called_once_with("gh_root", "unclassified")

    def test_actual_translated_missing_local_event_has_declared_tag(self):
        def run(tree):
            process = tree.source.process(100, 1000)
            (tree.cg / "owned/pids.events.local").unlink()
            records = []
            with self.assertRaises(l.LocatorRefusal) as caught:
                tree.source.group(process, observer=lambda *pair: records.append(pair))
            self.assertEqual(caught.exception.category, "UnsupportedEventSemantics")
            self.assertEqual(records, [("gh_nodes", "declared_unsupported_events")])
        self.run_tree(True, run)

    def test_default_none_retains_one_argument_fakes_and_no_classification(self):
        source, process, current, _trace, _failure, identity = self.configured_fixture()
        calls = []
        def old_group(proc):
            calls.append(proc)
            return current
        source.group = old_group
        with patch.object(b, "identity", side_effect=identity), \
                patch.object(b, "_group_exception_tag", side_effect=AssertionError("no classification")) as base, \
                patch.object(l, "_host_group_exception_tag", side_effect=AssertionError("no classification")) as local:
            self.assertIs(source.configured_outer_group(process), current)
            base.assert_not_called(); local.assert_not_called()
        self.assertEqual(calls, [process])
        # The default locator-to-base call must also keep the old one-argument seam.
        failure = RuntimeError("after old-arity base")
        class Record:
            def split(self):
                raise failure
        result = SimpleNamespace(mount_record=Record())
        def old_base(_self, proc):
            calls.append(proc)
            return result
        with patch.object(b.LinuxSource, "group", old_base), \
                patch.object(l, "_host_group_exception_tag", side_effect=AssertionError("no classification")) as local:
            with self.assertRaises(RuntimeError) as caught:
                l.LocatorSource.group(source, process)
            self.assertIs(caught.exception, failure)
            local.assert_not_called()
        self.assertEqual(calls, [process, process])

    def test_observed_and_default_source_operations_budgets_fds_and_caches_match(self):
        for root_files in (False, True):
            results = []
            for observed in (False, True):
                def run(tree):
                    if root_files:
                        tree.make_group(tree.cg, 512, [])
                    process = tree.source.process(200, 2000)
                    trace = []
                    for name in ("open", "read", "read_fd", "close_fd", "check_mount", "check_group", "root_file_present"):
                        original = getattr(tree.source, name)
                        def call(*args, _name=name, _original=original, **kwargs):
                            trace.append(_name)
                            return _original(*args, **kwargs)
                        setattr(tree.source, name, call)
                    budget_check = tree.source.budget.check
                    def check(**kwargs):
                        trace.append("budget.check")
                        return budget_check(**kwargs)
                    tree.source.budget.check = check
                    records = []
                    with patch.object(b, "_group_exception_tag", side_effect=AssertionError("success must not classify")) as base, \
                            patch.object(l, "_host_group_exception_tag", side_effect=AssertionError("success must not classify")) as local:
                        for _ in range(2):
                            tree.source.group(process, observer=(lambda *pair: records.append(pair)) if observed else None)
                        base.assert_not_called(); local.assert_not_called()
                    self.assertEqual(records, [])
                    counters = tuple(getattr(tree.source.budget, name) for name in
                        ("reads", "bytes", "fds", "opens", "output", "frames", "peak_fds", "deadline_ns", "work_ns"))
                    results.append((tuple(trace), counters, len(tree.source.owned),
                        len(tree.source.controller_cache), len(tree.source.controller_groups), len(tree.source.root_records)))
                self.run_tree(True, run)
            self.assertEqual(results[0], results[1])
            self.assertGreater(results[0][2], 0)
            self.assertGreaterEqual(results[0][3], 3 if root_files else 2)

    def test_held_socket_inode_connect_and_path_replacement_refusal(self):
        with tempfile.TemporaryDirectory(prefix="dl-held-endpoint-") as directory:
            capture = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            (Path(directory) / "socket").mkdir()
            path = str(Path(directory) / "socket/docker.sock")
            old, replacement = socket.socket(socket.AF_UNIX), socket.socket(socket.AF_UNIX)
            source = l.LocatorSource(l.RuntimeBudget(time.monotonic_ns() + 180_000_000_000))
            try:
                old.bind(path)
                old.listen(1)
                source.adopt_capture_directory(capture)
                capture = None
                endpoint = l.HeldEndpoint(source, source.capture_directory)
                endpoint.check()
                os.unlink(path)
                replacement.bind(path)
                replacement.listen(1)
                with self.assertRaises(b.Refusal):
                    endpoint.check()
                # Verify the narrow kernel recipe independently of the stricter
                # source policy: retained inode cannot redirect to replacement.
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect("/proc/self/fd/" + str(endpoint.socket))
                    with old.accept()[0] as accepted:
                        client.sendall(b"owned")
                        self.assertEqual(accepted.recv(5), b"owned")
            finally:
                old.close(); replacement.close(); source.close()
                if capture is not None:
                    os.close(capture)

    def test_actual_self_proc_namespace_and_descriptor_cleanup(self):
        budget = b.Budget(time.monotonic_ns() + 180_000_000_000)
        source = l.LocatorSource(budget)
        try:
            pid = os.getpid()
            proc = source.process(pid, b.start_from_stat(source.read(source.proc, "self/stat", 1024), pid))
            facts, vector = l.status_vectors(source.read(proc.directory, "status", 4096), pid)
            self.assertEqual(facts[0], (pid,))
            self.assertEqual(source.namespace_chain(proc.namespaces[0], vector), (b.identity(source.reader_namespace),))
            source.check_process(proc)
            competing = source.globals(proc)
            self.assertGreater(competing["threads_max"], 0)
            self.assertGreater(competing["pid_max"], 0)
            self.assertGreater(competing["total_tasks"], 0)
        finally:
            source.close()
        self.assertEqual(source.owned, set())
        self.assertEqual(budget.fds, 0)

    def run_tree(self, nested, operation):
        with tempfile.TemporaryDirectory(prefix="dl-locator-tree-") as directory:
            tree = KernelTree(directory, nested=nested)
            try:
                with patch.object(b, "fs_magic", side_effect=tree.magic), patch.object(
                    l.fcntl, "ioctl", side_effect=tree.parent), patch.object(
                    os, "pidfd_open", side_effect=lambda *_: os.dup(tree.pipe[0])):
                    return operation(tree)
            finally:
                tree.close()

    def runtime(self, tree):
        source = tree.source
        outer = source.process(100, 1000)
        group = source.group(outer)
        endpoint = SimpleNamespace(check=lambda: None)
        reservations = l.ParentReservations(lambda units, size: self.assertEqual((units, size), (1, 32768)))
        runtime = l.RuntimeLocator(source, outer, group, endpoint,
                                   l.DaemonExpectation(1000, ("usr", "bin", "dockerd"), True),
                                   "1.41", {"owner": "run1"}, reservations)
        # Bind the actual synthetic process/root/executable/namespace before
        # substituting only authored Engine replies; no caller PID JSON exists.
        class Connected:
            def getsockopt(_self, _level, option, *_size):
                return os.dup(tree.pipe[0]) if option == 77 else struct.pack("3i", 110, 1000, 1000)
        lease = l.PeerLease(runtime, Connected())
        lease.close()
        runtime.inspect = lambda cid: tree.inspects[cid]
        source.verify_reference_clock()
        return runtime

    def test_daemon_bind_probes_one_held_unix_peer_and_preserves_fail_closed_checks(self):
        good = b'{"Version":"29.8.1","MinAPIVersion":"1.44","ApiVersion":"1.56"}'
        for fault, expected in (
            ("upstream", None), ("debian", None), ("peer", "db_peer_socket"),
            ("missing", "db_discovery"), ("exe", "db_peer_bind"),
            ("framing", "db_http_proto"), ("size", "db_http_size"),
            ("status", "db_status"), ("duplicate", "db_json"),
            ("version", "db_version"), ("api", "db_api"),
        ):
            def run(tree):
                self.bind_probe(tree, fault, expected, good)
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def bind_probe(self, tree, fault, expected, good):
        source = tree.source
        # The acceptor's Unix credentials and same-stream pidfd are real. The
        # normal process/namespace/cgroup algorithms read the authored tree.
        pid, uid = os.getpid(), os.getuid()
        self.assertNotIn(pid, (100, 110, *range(200, 206)))
        tree.make_process(pid, "daemon", (pid, 2), "owned", uid)
        tree.make_group(tree.cg / "owned", 512, [100, 110] if fault == "missing" else [100, pid])
        if fault == "exe":
            alternate = tree.rootfs / "other"
            alternate.touch()
            executable = tree.proc / str(pid) / "exe"
            executable.unlink()
            executable.symlink_to(alternate)
        cap = tree.root / "socket"
        cap.mkdir()
        socket_path = cap / "docker.sock"
        outer = source.process(100, 1000)
        group = source.group(outer)
        source.capture_directory = source.open(str(tree.root), directory=True)
        debit, incoming, server_error, first = [], [], [], []
        reservations = l.ParentReservations(lambda units, size: debit.append((units, size)))

        @contextmanager
        def scope(site):
            try:
                yield
            except BaseException:
                if not first:
                    first.append(site)
                raise

        def response(status, body):
            return (f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    + body)

        engine, api = ("20.10.5+dfsg1", "1.41") if fault == "debian" else ("29.8.1", "1.49")
        wire = {
            "debian": response("200 OK", b'{"Version":"20.10.5+dfsg1","MinAPIVersion":"1.12","ApiVersion":"1.41"}'),
            "framing": b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{}",
            "size": b"HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n",
            "status": response("503 Unavailable", good),
            "duplicate": response("200 OK", good[:-1] + b',"Version":"PRIVATE_BIND_CANARY"}'),
            "version": response("200 OK", good.replace(b"29.8.1", b"PRIVATE_BIND_CANARY")),
            "api": response("200 OK", good.replace(b"1.44", b"1.50")),
        }.get(fault, response("200 OK", good))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.settimeout(4)
            server.bind(str(socket_path))
            server.listen(1)

            def serve():
                try:
                    peer, _ = server.accept()
                    with peer:
                        peer.settimeout(4)
                        request = b""
                        while not request.endswith(b"\r\n\r\n"):
                            fragment = peer.recv(128)
                            if not fragment:
                                break
                            request += fragment
                            if len(request) > 256:
                                raise AssertionError("unexpected probe request")
                        incoming.append(request)
                        if request:
                            peer.sendall(wire)
                except BaseException as error:
                    server_error.append(error)

            endpoint = l.HeldEndpoint(source, source.capture_directory)
            runtime = l.RuntimeLocator(source, outer, group, endpoint,
                l.DaemonExpectation(uid + (fault == "peer"), ("usr", "bin", "dockerd"), True),
                api, {"owner": "run1"}, reservations)
            acceptor = threading.Thread(target=serve)
            acceptor.start()
            try:
                if expected is None:
                    runtime.bind_runtime(engine, reservations.reserve_probe, bind_scope=scope)
                    self.assertEqual(runtime.daemon.pid, pid)
                    l.live(runtime.daemon_peer_pidfd)
                    self.assertFalse(runtime.failed)
                else:
                    with self.assertRaisesRegex(l.LocatorRefusal, "^BindingFailed$"):
                        runtime.bind_runtime(engine, reservations.reserve_probe, bind_scope=scope)
                    self.assertTrue(runtime.failed)
            finally:
                acceptor.join(5)
            self.assertFalse(acceptor.is_alive())
        self.assertEqual(server_error, [])
        self.assertEqual(first, [] if expected is None else [expected])
        sent = b"" if fault in ("peer", "missing", "exe") else (
            b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        self.assertEqual(incoming, [sent])
        self.assertEqual(debit, [(1, 4096)])
        self.assertEqual(reservations.receipt(), {
            "inspect_calls_reserved": 0, "inspect_body_bytes_reserved": 0,
            "runtime_probe_calls_reserved": 1, "runtime_probe_body_bytes_reserved": 4096,
        })

    def test_six_roles_actual_source_reads_with_and_without_extra_rootlesskit_pidns(self):
        for nested in (False, True):
            with self.subTest(nested=nested):
                def run(tree):
                    runtime = self.runtime(tree)
                    with patch.object(l.os, "write") as write:
                        result = runtime.locate_batch(tree.ids)
                    write.assert_not_called()
                    self.assertEqual(tuple(result), l.ORDER)
                    self.assertEqual([item.process.pid for item in result.values()], [200, 201, 202, 203, 204, 205])
                    self.assertTrue(all(item.process.directory in tree.source.owned for item in result.values()))
                    for slot, item in result.items():
                        self.assertEqual(item.process.status[2][-1], 1)
                        self.assertEqual(tree.source.snapshot(item.process, item.group)["current"], 1)
                    runtime.recheck_batch()
                    runtime.seal_measurements()
                    # Leaf removal after sealing is expected; finalize checks
                    # remain rooted in the held ORIGINAL daemon and outer.
                    tree.source.budget.begin_cleanup()
                    (tree.proc / "200/stat").write_bytes(b"dead")
                    runtime.check_daemon()
                    self.assertEqual(runtime.bound, {})
                    budget = tree.source.budget
                    self.assertLess(budget.bytes, 32 * 1024 * 1024)
                    self.assertGreater(budget.bytes, 2 * 1024 * 1024)
                    self.assertLess(budget.reads, 65536)
                    self.assertLess(budget.fds, 256)
                    return budget.bytes
                self.run_tree(nested, run)

    def test_sibling_namespace_collision_does_not_match(self):
        def run(tree):
            runtime = self.runtime(tree)
            # State.Pid 70 occurs in a sibling daemon namespace, never D.
            tree.parents[str(tree.ns / "cli16")] = "sibling"
            with self.assertRaisesRegex(l.LocatorRefusal, "NoMatch"):
                runtime.locate_batch(tree.ids)
        self.run_tree(True, run)

    def test_pid_reuse_movement_and_inspect_state_change_refuse(self):
        for fault in ("reuse", "movement", "inspect"):
            def run(tree):
                runtime = self.runtime(tree)
                result = runtime.locate_batch(tree.ids)
                if fault == "reuse":
                    (tree.proc / "200/stat").write_bytes(b"200 (new) S " + b"0 " * 18 + b"9999\n")
                elif fault == "movement":
                    (tree.proc / "200/cgroup").write_bytes(b"0::/owned/rendered64\n")
                else:
                    old = tree.inspects[tree.ids["cli16"]]
                    tree.inspects[tree.ids["cli16"]] = (old[0] + 1, *old[1:])
                with self.assertRaises(b.Refusal):
                    runtime.recheck_batch()
                self.assertIs(runtime.bound["cli16"], result["cli16"])
                self.assertTrue(runtime.failed)
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_subtree_duplicate_and_growth_limits_are_closed(self):
        for fault in ("duplicate", "leaders", "depth"):
            def run(tree):
                source = tree.source
                outer = source.process(100, 1000)
                group = source.group(outer)
                if fault == "duplicate":
                    (tree.cg / "owned/cli16/cgroup.procs").write_text("100\n")
                elif fault == "leaders":
                    (tree.cg / "owned/cgroup.procs").write_text("".join(str(x) + "\n" for x in range(1000, 1513)))
                else:
                    directory = tree.cg / "owned"
                    for _ in range(13):
                        directory /= "child"
                        tree.make_group(directory, 512, [])
                with self.assertRaises(b.Refusal):
                    source.candidates(group)
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_namespace_parent_failures_never_guess_a_root(self):
        budget = b.Budget(180_000_000_001, lambda: 1)
        source = l.LocatorSource.__new__(l.LocatorSource)
        source.budget, source.owned, source.reader_namespace = budget, set(), 1
        for error in (errno.EPERM, errno.ENOTTY):
            with patch.object(b, "identity", side_effect=lambda fd: (0, fd)), patch.object(
                    l.fcntl, "ioctl", side_effect=OSError(error, "private")):
                with self.assertRaisesRegex(l.LocatorRefusal, "NamespaceUnreachable"):
                    source.namespace_chain(2, (10, 1))

    def test_literal_namespace_vectors_reject_thread_and_partial_coordinate_views(self):
        good = b"Pid: 400\nTgid: 400\nUid: 1 1 1 1\nNSpid: 400 20 1\nNStgid: 400 20 1\n"
        self.assertEqual(l.status_vectors(good, 400)[1], (400, 20, 1))
        for body in (good.replace(b"Tgid: 400", b"Tgid: 399"), good.replace(b"NStgid: 400 20 1", b"NStgid: 400 1"),
                     good.replace(b"NSpid: 400", b"NSpid: 401")):
            with self.assertRaises(b.Refusal):
                l.status_vectors(body, 400)

    def test_real_inspect_projection_and_same_connection_peer_lease_use_precharged_api(self):
        def run(tree):
            runtime = self.runtime(tree)
            del runtime.inspect  # exercise actual bounded JSON projection
            observed = []
            class Connected:
                def getsockopt(_self, level, option, *_size):
                    self.assertEqual(level, socket.SOL_SOCKET)
                    if option == 77:
                        return os.dup(tree.pipe[0])
                    self.assertEqual(option, socket.SO_PEERCRED)
                    return struct.pack("3i", 110, 1000, 1000)
            body = {"Id": "0" * 63 + "1", "RestartCount": 0, "Config": {"Labels": {"owner": "run1"}},
                    "State": {"Status": "running", "Running": True, "Restarting": False, "Paused": False, "Dead": False,
                              "Pid": 70, "StartedAt": "2026-10-25T12:00:00Z"}}
            def response(address, method, route, **options):
                self.assertEqual(runtime.reserve_api.calls, 1)
                self.assertEqual((method, route), ("GET", "/v1.41/containers/" + "0" * 63 + "1/json"))
                self.assertEqual(options["max_response_bytes"], 32768)
                peer = options["peer_lease"](Connected())
                observed.append(peer.fd)
                try:
                    peer.check()
                    wire = json.dumps(body).encode()
                    peer.check()
                    return 200, wire
                finally:
                    peer.close()
            runtime.endpoint.address = "/held-only"
            with patch.object(l.http, "request", side_effect=response):
                self.assertEqual(runtime.inspect("0" * 63 + "1"),
                                 (70, "2026-10-25T12:00:00Z", 0, (("owner", "run1"),)))
            self.assertTrue(all(fd not in tree.source.owned for fd in observed))
        self.run_tree(True, run)

    def test_inspect_wrong_cid_owner_running_and_malformed_json_are_value_free(self):
        for fault in ("cid", "owner", "running", "json"):
            def run(tree):
                runtime = self.runtime(tree)
                del runtime.inspect
                runtime.endpoint.address = "/held-only"
                body = {"Id": "0" * 63 + "1", "RestartCount": 0, "Config": {"Labels": {"owner": "run1"}},
                        "State": {"Status": "running", "Running": True, "Restarting": False, "Paused": False, "Dead": False,
                                  "Pid": 70, "StartedAt": "2026-10-25T12:00:00Z"}}
                if fault == "cid": body["Id"] = "private-wrong-id"
                if fault == "owner": body["Config"]["Labels"]["owner"] = "private-wrong-owner"
                if fault == "running": body["State"]["Restarting"] = True
                wire = b"private malformed" if fault == "json" else json.dumps(body).encode()
                with patch.object(l.http, "request", return_value=(200, wire)):
                    with self.assertRaises(l.LocatorRefusal) as error:
                        runtime.inspect("0" * 63 + "1")
                self.assertEqual(str(error.exception), "BindingFailed")
                self.assertTrue(runtime.failed)
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_peer_interface_refusal_replacement_and_exit_keep_original_binding(self):
        for fault in ("unsupported", "replacement", "exit"):
            def run(tree):
                runtime = self.runtime(tree)
                original = runtime.daemon
                class Connected:
                    def getsockopt(_self, _level, option, *_size):
                        if option == 77:
                            if fault == "unsupported":
                                raise OSError(errno.ENOPROTOOPT, "private")
                            return os.dup(tree.pipe[0])
                        return struct.pack("3i", 111, 1000, 1000)
                if fault == "exit":
                    os.close(tree.pipe[1])
                    tree.pipe = tree.pipe[:1]
                    with self.assertRaisesRegex(l.LocatorRefusal, "PeerExited"):
                        runtime.check_daemon()
                else:
                    with self.assertRaises(b.Refusal) as error:
                        l.PeerLease(runtime, Connected())
                    if fault == "unsupported":
                        self.assertEqual(error.exception.category, "UnsupportedPeerPidfd")
                self.assertIs(runtime.daemon, original)
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_original_parent_capture_debit_exhaustion_precedes_all_api_io(self):
        def run(tree):
            runtime = self.runtime(tree)
            del runtime.inspect
            original = {"calls": 299, "bytes": 2 * 1024 * 1024 - 32768 + 1}
            def debit(units, maximum):
                original["calls"] += units
                original["bytes"] += maximum
                b.require(original["calls"] <= 300 and original["bytes"] <= 2 * 1024 * 1024)
            runtime.reserve_api = l.ParentReservations(debit)
            before = tree.source.budget.bytes, tree.source.budget.opens
            with patch.object(l.http, "request") as transport:
                with self.assertRaises(l.LocatorRefusal):
                    runtime.inspect("0" * 63 + "1")
                transport.assert_not_called()
            self.assertEqual((tree.source.budget.bytes, tree.source.budget.opens), before)
            self.assertEqual(original, {"calls": 300, "bytes": 2097153})
            self.assertEqual(runtime.reserve_api.receipt(),
                             {"inspect_calls_reserved": 1, "inspect_body_bytes_reserved": 32768})
            self.assertTrue(runtime.failed)
        self.run_tree(True, run)

    def test_mapped_outer_user_namespace_is_refused_without_observing_daemon_uid(self):
        def run(tree):
            (tree.ns / "mapped-user").touch()
            (tree.proc / "100/ns/user").unlink()
            (tree.proc / "100/ns/user").symlink_to(tree.ns / "mapped-user")
            with patch.object(l.RuntimeLocator, "_bind_peer") as peer:
                with self.assertRaises(b.Refusal):
                    self.runtime(tree)
                peer.assert_not_called()
        self.run_tree(True, run)

    def test_outer_daemon_and_inner_time_namespaces_must_match_host_deadline_reader(self):
        for pid in (100, 110, 200):
            def run(tree):
                (tree.ns / "offset-time").touch()
                path = tree.proc / str(pid) / "ns/time"
                path.unlink(); path.symlink_to(tree.ns / "offset-time")
                with self.assertRaises(b.Refusal):
                    runtime = self.runtime(tree)
                    runtime.locate_batch(tree.ids)
            with self.subTest(pid=pid):
                self.run_tree(True, run)

    def test_distinct_zero_worker_clocks_are_bound_and_rechecked_by_role(self):
        def run(tree):
            tree.distinct_worker_time_domains()
            runtime = self.runtime(tree)
            before = frozenset(tree.source.owned)
            result = runtime.locate_batch(tree.ids)
            self.assertEqual(tuple(result), l.ORDER)
            worker_domains = set()
            for item in result.values():
                process = item.process
                time_fd, strict = tree.source.process_times[process]
                self.assertFalse(strict)
                self.assertIn(process, tree.source.zero_workers)
                self.assertNotEqual(b.identity(time_fd), b.identity(tree.source.reader_time_namespace))
                worker_domains.add(b.identity(time_fd))
                self.assertEqual(tree.source.snapshot(process, item.group)["current"], 1)
            self.assertEqual(len(worker_domains), 6)
            item = result["cli16"]
            before_move = frozenset(tree.source.owned)
            tree.worker_clock(item.process.pid, "rendered16")
            with self.assertRaises(b.Refusal):
                tree.source.snapshot(item.process, item.group)
            self.assertEqual(tree.source.owned, before_move)
            tree.source.release_since(before)
            self.assertEqual(tree.source.zero_workers, set())
        self.run_tree(True, run)

    def test_held_clock_refusals_never_publish_the_reference_or_leak_fds(self):
        for fault in ("missing", "monotonic", "boottime", "duplicate", "malformed",
                      "oversize", "split", "moving", "expired"):
            with self.subTest(fault=fault):
                def run(tree):
                    offsets = tree.proc / "self/timens_offsets"
                    source = tree.source
                    before = frozenset(source.owned)
                    children = tree.proc / "self/ns/time_for_children"
                    def split():
                        children.unlink()
                        children.symlink_to(tree.ns / "mnt")
                    if fault == "missing":
                        offsets.unlink()
                    elif fault == "monotonic":
                        offsets.write_text("monotonic 1 0\nboottime 0 0\n")
                    elif fault == "boottime":
                        offsets.write_text("monotonic 0 0\nboottime -1 999999999\n")
                    elif fault == "duplicate":
                        offsets.write_text("monotonic 0 0\nmonotonic 0 0\n")
                    elif fault == "malformed":
                        offsets.write_text("monotonic 0 0\nboottime +0 0\n")
                    elif fault == "oversize":
                        offsets.write_bytes(b"x" * 129)
                    elif fault == "split":
                        split()
                    original = os.read
                    def read(fd, count):
                        raw = original(fd, count)
                        if count == 129:
                            if fault == "moving":
                                split()
                            elif fault == "expired":
                                source.budget.clock = lambda: source.budget.work_ns
                        return raw
                    with patch.object(l.os, "read", side_effect=read):
                        with self.assertRaises((b.Refusal, FileNotFoundError)):
                            source.verify_reference_clock()
                    self.assertFalse(getattr(source, "zero_reference", False))
                    self.assertEqual(source.owned, before)
                self.run_tree(True, run)

    def test_host_clock_source_byte_and_read_preflight_precedes_opens(self):
        for missing in ("none", "bytes", "reads"):
            with self.subTest(missing=missing):
                def run(tree):
                    source = tree.source
                    budget = source.budget
                    budget.bytes = b.SOURCE_BYTES - (129 if missing == "bytes" else 130)
                    budget.reads = 65536 - (1 if missing == "reads" else 2)
                    before_fds = frozenset(source.owned)
                    before_opens = budget.opens
                    if missing == "none":
                        source.verify_reference_clock()
                        self.assertTrue(source.zero_reference)
                        self.assertEqual((budget.bytes, budget.reads), (b.SOURCE_BYTES, 65536))
                        self.assertEqual(budget.opens - before_opens, 5)
                    else:
                        with patch.object(l.os, "read", wraps=os.read) as actual:
                            with self.assertRaises(b.Refusal):
                                source.verify_reference_clock()
                            actual.assert_not_called()
                        self.assertFalse(getattr(source, "zero_reference", False))
                        self.assertEqual(budget.opens, before_opens)
                    self.assertEqual(source.owned, before_fds)
                self.run_tree(True, run)

    def test_clock_open_ceiling_refuses_before_unreserved_open_without_fd_leak(self):
        for remaining in (4, 5):
            with self.subTest(remaining=remaining):
                def run(tree):
                    source = tree.source
                    source.budget.opens = 32768 - remaining
                    before = frozenset(source.owned)
                    with patch.object(l.os, "open", wraps=os.open) as actual:
                        if remaining == 5:
                            source.verify_reference_clock()
                            self.assertTrue(source.zero_reference)
                        else:
                            with self.assertRaises(b.Refusal):
                                source.verify_reference_clock()
                            self.assertFalse(getattr(source, "zero_reference", False))
                        self.assertEqual(actual.call_count, remaining)
                    self.assertEqual(source.owned, before)
                self.run_tree(True, run)

    def test_accounted_worker_child_time_namespace_is_rechecked_too(self):
        def run(tree):
            runtime = self.runtime(tree)
            item = runtime.locate_batch(tree.ids)["cli16"]
            tree.make_process(1000, "cli16", (1000, 9000, 2), "owned/cli16", 1000)
            (tree.ns / "offset-child-time").touch()
            child_time = tree.proc / "1000/ns/time"
            child_time.unlink(); child_time.symlink_to(tree.ns / "offset-child-time")
            (tree.cg / "owned/cli16/cgroup.threads").write_text("200\n1000\n")
            (tree.cg / "owned/cli16/pids.current").write_text("2\n")
            with self.assertRaises(b.Refusal):
                tree.source.snapshot(item.process, item.group)
        self.run_tree(True, run)

    def test_actual_held_chain_records_local_enforcer_and_hierarchical_propagation(self):
        def run(tree):
            runtime = self.runtime(tree)
            item = runtime.locate_batch(tree.ids)["cli16"]
            before = tree.source.snapshot(item.process, item.group)
            attribution = before["attribution"]
            self.assertEqual(attribution["event_semantics"], "hierarchical_with_local_enforcer")
            self.assertTrue(attribution["complete_chain"])
            self.assertEqual(attribution["outer_index"], 1)
            self.assertEqual(attribution["hierarchy_root"]["qualification"], "root_exempt")
            self.assertEqual([(row["maximum"], row["current"], row["events_max"], row["events_local_max"])
                              for row in attribution["controllers"]], [(16, 1, 0, 0), (512, 2, 0, 0)])
            self.assertEqual({key: value for key, value in before["globals"].items() if not key.startswith("kernel_")},
                             {"threads_max": 65536, "pid_max": 4194304, "total_tasks": 1000,
                              "sched_policy": 0, "nproc_soft": "unlimited", "nproc_hard": "unlimited",
                              "total_tasks_samples": [1000, 1000]})
            self.assertEqual((before["globals"]["kernel_release"], before["globals"]["kernel_version"],
                              before["globals"]["kernel_machine"]), (os.uname().release, os.uname().version, os.uname().machine))
            (tree.cg / "owned/cli16/pids.events").write_text("max 1\n")
            (tree.cg / "owned/cli16/pids.events.local").write_text("max 1\n")
            (tree.cg / "owned/pids.events").write_text("max 1\n")
            after = tree.source.snapshot(item.process, item.group)
            self.assertEqual([(row["events_max"], row["events_local_max"])
                              for row in after["attribution"]["controllers"]], [(1, 1), (1, 0)])
            # An actual finite NPROC remains observed data, never a fabricated
            # per-UID count or an automatic refusal of measured local causality.
            (tree.proc / "200/limits").write_text("Max processes 1024 2048 processes\n")
            finite = tree.source.snapshot(item.process, item.group)["globals"]
            self.assertEqual((finite["nproc_soft"], finite["nproc_hard"]), (1024, 2048))
        self.run_tree(True, run)

    def test_unqualified_mount_prefix_and_parent_namespace_never_claim_complete_chain(self):
        for fault in ("hidden_prefix", "root_core_file", "unbound_parent"):
            def run(tree):
                if fault == "hidden_prefix":
                    (tree.cg / "pids.max").write_text("1024\n")
                    (tree.cg / "cgroup.type").write_text("domain\n")
                elif fault == "root_core_file":
                    (tree.cg / "cgroup.events").write_text("populated 1\nfrozen 0\n")
                else:
                    del tree.source.authenticated_parent_cgroup_namespace
                runtime = self.runtime(tree)
                item = runtime.locate_batch(tree.ids)["cli16"]
                attribution = tree.source.snapshot(item.process, item.group)["attribution"]
                self.assertFalse(attribution["complete_chain"])
                self.assertNotEqual(attribution["hierarchy_root"]["qualification"], "root_exempt")
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_localevents_mount_flag_and_missing_local_file_are_explicit_unsupported(self):
        for fault in ("flag", "file"):
            def run(tree):
                if fault == "flag":
                    path = tree.proc / "self/mountinfo"
                    path.write_text(path.read_text().replace("cgroup rw\n", "cgroup rw,pids_localevents\n"))
                else:
                    (tree.cg / "owned/pids.events.local").unlink()
                with self.assertRaises(l.LocatorRefusal) as failure:
                    self.runtime(tree)
                self.assertEqual(failure.exception.category, "UnsupportedEventSemantics")
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_actual_global_sources_reject_malformed_duplicate_and_changed_fields(self):
        for fault in ("loadavg", "limits", "policy"):
            def run(tree):
                runtime = self.runtime(tree)
                item = runtime.locate_batch(tree.ids)["cli16"]
                if fault == "loadavg":
                    (tree.proc / "loadavg").write_text("0.00 0.00 0.00 unknown\n")
                elif fault == "limits":
                    path = tree.proc / "200/limits"
                    path.write_text(path.read_text() * 2)
                else:
                    path = tree.proc / "200/stat"
                    body = path.read_bytes().rstrip().rsplit(b" ", 1)[0] + b" bad\n"
                    path.write_bytes(body)
                with self.assertRaises(b.Refusal):
                    tree.source.snapshot(item.process, item.group)
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_all_held_nonroot_prefix_above_outer_is_reported_and_rechecked(self):
        def run(tree):
            tree.make_group(tree.cg / "ancestor", 2048, [999])
            (tree.cg / "ancestor/pids.current").write_text("1000\n")
            (tree.cg / "owned").rename(tree.cg / "ancestor/owned")
            for pid in (100, 110, *range(200, 206)):
                path = tree.proc / str(pid) / "cgroup"
                path.write_bytes(path.read_bytes().replace(b"0::/owned", b"0::/ancestor/owned"))
            runtime = self.runtime(tree)
            item = runtime.locate_batch(tree.ids)["cli16"]
            attribution = tree.source.snapshot(item.process, item.group)["attribution"]
            self.assertTrue(attribution["complete_chain"])
            self.assertEqual(attribution["outer_index"], 1)
            self.assertEqual([(node["maximum"], node["current"]) for node in attribution["controllers"]],
                             [(16, 1), (512, 2), (2048, 1000)])
            # Fixed inode custody remains required at every retained ancestor.
            path = tree.cg / "ancestor/pids.events.local"
            path.unlink(); path.write_text("max 0\n")
            with self.assertRaises(b.Refusal):
                tree.source.snapshot(item.process, item.group)
        self.run_tree(True, run)

    def test_background_task_counts_preserve_endpoints_and_only_derive_observed_max(self):
        def run(tree):
            runtime = self.runtime(tree)
            item = runtime.locate_batch(tree.ids)["cli16"]
            original_globals, original_attribution = tree.source.globals, tree.source.attribution
            calls = {"globals": 0, "ancestors": 0}
            def globals_record(process):
                calls["globals"] += 1
                if calls["globals"] == 2:
                    (tree.proc / "loadavg").write_text("0.00 0.00 0.00 1/1005 200\n")
                return original_globals(process)
            def attribution_record(group):
                calls["ancestors"] += 1
                if calls["ancestors"] == 2:
                    (tree.cg / "owned/pids.current").write_text("10\n")
                    # These unrelated descendant events are observed, never
                    # claimed as effects of this barrier's nonexistent fork.
                    (tree.cg / "owned/pids.events").write_text("max 5\n")
                return original_attribution(group)
            with patch.object(tree.source, "globals", side_effect=globals_record), patch.object(
                    tree.source, "attribution", side_effect=attribution_record):
                sample = tree.source.snapshot(item.process, item.group)
            self.assertEqual((sample["globals"]["total_tasks"], sample["globals"]["total_tasks_samples"]), (1005, [1000, 1005]))
            ancestor = sample["attribution"]["controllers"][1]
            self.assertEqual((ancestor["current"], ancestor["current_samples"]), (10, [2, 10]))
            self.assertEqual((ancestor["events_max"], ancestor["events_samples"]), (5, [0, 5]))
            self.assertEqual(ancestor["events_local_samples"], [0, 0])
            self.assertEqual(sample["attribution"]["controllers"][0]["current_samples"], [1, 1])
        self.run_tree(True, run)

    def test_racing_static_limit_and_leaf_or_decreasing_counter_refuse(self):
        for fault in ("static", "leaf", "decreasing"):
            def run(tree):
                runtime = self.runtime(tree)
                item = runtime.locate_batch(tree.ids)["cli16"]
                if fault == "decreasing":
                    (tree.cg / "owned/pids.events.local").write_text("max 2\n")
                original_globals, original_attribution = tree.source.globals, tree.source.attribution
                calls = {"globals": 0, "attribution": 0}
                def globals_record(process):
                    calls["globals"] += 1
                    if fault == "static" and calls["globals"] == 2:
                        (tree.proc / "sys/kernel/threads-max").write_text("1001\n")
                    return original_globals(process)
                def attribution_record(group):
                    calls["attribution"] += 1
                    if calls["attribution"] == 2:
                        if fault == "leaf":
                            (tree.cg / "owned/cli16/pids.events.local").write_text("max 1\n")
                        elif fault == "decreasing":
                            (tree.cg / "owned/pids.events.local").write_text("max 1\n")
                    return original_attribution(group)
                with patch.object(tree.source, "globals", side_effect=globals_record), patch.object(
                        tree.source, "attribution", side_effect=attribution_record):
                    with self.assertRaises(b.Refusal):
                        tree.source.snapshot(item.process, item.group)
            with self.subTest(fault=fault):
                self.run_tree(True, run)

    def test_unsafe_global_headroom_is_preserved_as_observation_not_positive_evidence(self):
        def run(tree):
            runtime = self.runtime(tree)
            item = runtime.locate_batch(tree.ids)["cli16"]
            (tree.proc / "loadavg").write_text("0.00 0.00 0.00 1/65536 200\n")
            record = tree.source.snapshot(item.process, item.group)["globals"]
            self.assertEqual(record["threads_max"] - record["total_tasks"], 0)
            self.assertFalse(record["threads_max"] - record["total_tasks"] >= 16)
            # The strict producer must refuse to release this planned workload;
            # source measurements intentionally have no native27 constructor.
        self.run_tree(True, run)

    def test_parent_reservations_are_one_way_and_not_capture_allowance(self):
        actual = []
        adapter = l.ParentReservations(lambda calls, maximum: actual.append((calls, maximum)))
        for _ in range(24):  # literal full six-role locate + recheck + seal
            adapter(1, 32768)
        self.assertEqual(actual, [(1, 32768)] * 24)
        self.assertEqual(adapter.receipt(), {"inspect_calls_reserved": 24, "inspect_body_bytes_reserved": 786432})
        adapter.reserve = lambda *_: (_ for _ in ()).throw(b.Refusal())
        with self.assertRaises(b.Refusal):
            adapter(1, 32768)
        self.assertEqual(adapter.calls, 25)

    def test_external_source_only_debits_existing_capacity_including_prior_root_io(self):
        budget = l.RuntimeBudget(180_000_000_001, lambda: 1)
        budget.read(128)
        budget.debit_external(1024, 2)
        self.assertEqual((budget.bytes, budget.reads), (1152, 3))
        self.assertEqual(budget.ledger(0)["root_reserved"], {"bytes": 128, "reads": 1})
        with self.assertRaises(b.Refusal):
            budget.debit_external(0, 0)
        exhausted = l.RuntimeBudget(180_000_000_001, lambda: 1)
        exhausted.read(128)
        with self.assertRaises(b.Refusal):
            exhausted.debit_external(33554432, 0)
        self.assertEqual(exhausted.bytes, 33554560)
        self.assertTrue(exhausted.external_debited)

    def test_executable_six_role_full_worker_task_ledger(self):
        def run(tree):
            runtime = self.runtime(tree)
            bound = runtime.locate_batch(tree.ids)
            output = 8  # BFREADY marker, charged separately from physical reads
            for index, slot in enumerate(l.ORDER):
                item = bound[slot]
                maximum_tasks = 16 if slot.endswith("16") else 33
                # Independently literal phase counts: PID1 plus15children for
                # finite16, PID1 plus32controls for finite64/unlimited.
                for count in (1, maximum_tasks, maximum_tasks, 1):
                    pids = [200 + index]
                    for child_index in range(1, count):
                        pid = 1000 + index * 100 + child_index
                        if not (tree.proc / str(pid)).exists():
                            tree.make_process(pid, slot, (pid, 7000 + pid, child_index + 1), "owned/" + slot, 1000)
                        pids.append(pid)
                    (tree.cg / "owned" / slot / "cgroup.threads").write_text("".join(str(x) + "\n" for x in pids))
                    (tree.cg / "owned" / slot / "pids.current").write_text(str(count) + "\n")
                    sample = tree.source.snapshot(item.process, item.group)
                    self.assertEqual(sample["current"], count)
                    self.assertEqual(len(sample["task_namespace_ids"]), count)
                    frame_size = len(json.dumps({"sample": sample}, separators=(",", ":")).encode()) + 4
                    tree.source.budget.emit(frame_size)
                    output += frame_size
            runtime.recheck_batch()
            runtime.seal_measurements()
            budget = tree.source.budget
            # This is an executable bounded-source ledger, not native fit.
            self.assertEqual(output - 8, budget.output)
            self.assertLess(output, 65536)
            self.assertGreater(budget.bytes, 8 * 1024 * 1024)
            self.assertLess(budget.bytes, 32 * 1024 * 1024)
            self.assertLess(budget.reads, 65536)
        self.run_tree(True, run)


if __name__ == "__main__":
    unittest.main()
