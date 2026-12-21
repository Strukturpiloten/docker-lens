"""Literal selected-backend totals and floors; synthetic, not native evidence."""

from copy import deepcopy
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from native_source_accounting import outer_snapshot_cost
import native_shm_size_proof as shm
import native_supplementary_groups_proof as groups
import native_kernel_settings_proof as kernel
import native_logging_proof as logging_proof
from test_native_shm_size_proof import fixture as shm_fixture
from test_native_supplementary_groups_proof import fixture as groups_fixture
from test_native_kernel_settings_proof import fixture as kernel_fixture
from test_native_logging_proof import fixture as logging_fixture

# Literal final counts, by backend then engine: Podman Debian/upstream,
# Docker Debian/upstream.
# The common context costs 8 upstream calls, plus Debian's package query.
# ShmSize: 8 fixtures at 8 calls, then 2 final reads.
# GroupAdd: 10 fixtures at 8 calls, one group-file read, 6 refusal calls,
# then 2 final reads. Kernel: 14 fixtures at 7 calls, 54, 9 and 9 Work-retirement
# calls, reservations of 16, 10 and 6, one early and five late carry reads, and three final reads
# after the 13/12-call initial context.
# Docker adds one call at each outer snapshot.
FAMILIES = ((shm, shm_fixture, "shm_size", (91, 90, 93, 92)),
            (groups, groups_fixture, "supplementary_groups", (114, 113, 116, 115)),
            (kernel, kernel_fixture, "kernel_settings", (221, 220, 223, 222)))


class SourceAccountingTests(unittest.TestCase):
    def test_live_producers_use_checked_pending_reserve_without_duplicate_charges(self):
        lifecycle = (ROOT / "src/native_lifecycle_tests.rs").read_text()
        reserve = lifecycle.split("fn final_snapshot_room(", 1)[1].split("\n    }", 1)[0]
        self.assertIn("matches!(ordinary_calls, 2 | 3)", reserve)
        self.assertIn("checked_add(ordinary_calls + self.snapshot_extra_calls())", reserve)
        self.assertIn("checked_add(ordinary_calls * (65_550 + 8192) + self.snapshot_extra_bytes())", reserve)
        self.assertNotIn(".set(", reserve)
        self.assertIn("fn source_pending_final_snapshot_reserves_one_backend_extra_with_checked_boundaries()", lifecycle)
        for family, normal in (("shm_size", 2), ("supplementary_groups", 2), ("kernel_settings", 3)):
            source = (ROOT / "src" / ("native_" + family + "_tests.rs")).read_text()
            self.assertLess(source.index("let outer_backend = source_outer_backend()"), source.index("BoundOuterCleanupOwner::bind(&run)"))
            self.assertIn(f"outer_backend.final_snapshot_room(calls, bytes, {normal})", source)
            snapshot_backend = "backend" if family == "kernel_settings" else "outer_backend"
            self.assertIn(f"+ 2 * {snapshot_backend}.snapshot_extra_calls()", source)
            self.assertIn("+ 1 + 2 * outer_backend.snapshot_extra_bytes()", source)
            self.assertLess(source.index(".final_snapshot_room(calls, bytes,"), source.index("run.calls.set(calls)"))
            for forbidden in ("charge_outer_snapshot(", "run.calls.set(0)", "run.bytes.set(0)", "run.deadline ="):
                self.assertNotIn(forbidden, source)

    def test_selector_has_no_absent_unknown_or_type_coercing_fallback(self):
        self.assertEqual(outer_snapshot_cost("podman"), (0, 0))
        self.assertEqual(outer_snapshot_cost("docker"), (1, 65536))
        for backend in (None, "", "Docker", "docker\n", " podman", "rootless", "unknown", True, 1, [], {}):
            with self.subTest(backend=backend), self.assertRaises(ValueError):
                outer_snapshot_cost(backend)

    def test_independent_literal_final_totals_and_two_snapshot_byte_floors(self):
        for module, fixture, family, totals in FAMILIES:
            validate = getattr(module, "validate_" + family + "_proof")
            for backend, offset, floor in (("podman", 0, 524289), ("docker", 2, 655361)):
                for lane, lane_offset in (("debian11-rootful", 0), ("debian11-rootless", 0),
                                          ("upstream-rootful", 1), ("upstream-rootless", 1)):
                    with self.subTest(family=family, backend=backend, lane=lane):
                        byte_floor = floor
                        if module is kernel:
                            proof = fixture(lane, outer_backend=backend)
                            # Charge each Work retirement and all six reads once.
                            for retirement in proof["retirement"]:
                                retirement[1] = 1
                            proof["continuity"]["bytes"] = [1, 5]
                            byte_floor += 9
                            proof["accounting"]["final_bytes"] = 65537 if backend == "docker" else 1
                            proof["accounting"]["before_cleanup_bytes"] = byte_floor - proof["accounting"]["final_bytes"]
                        else:
                            proof = fixture(lane)
                        expected_calls = totals[offset + lane_offset]
                        proof["accounting"]["ordinary_calls"] = expected_calls
                        proof["accounting"]["ordinary_bytes"] = byte_floor
                        self.assertFalse(validate(proof, proof["context"], outer_backend=backend)["catalogue_admission"])
                        if module is kernel:
                            final_calls = 3 if backend == "podman" else 4
                            self.assertEqual(proof["accounting"]["final_calls"], final_calls)
                            self.assertEqual(proof["accounting"]["before_cleanup_calls"], expected_calls - final_calls)
                            bad = deepcopy(proof)
                            bad["accounting"]["before_cleanup_calls"] += 1
                            bad["accounting"]["final_calls"] -= 1
                            with self.assertRaises(ValueError):
                                validate(bad, bad["context"], outer_backend=backend)
                            bad = deepcopy(proof)
                            bad["accounting"]["ordinary_bytes"] -= 1
                            bad["accounting"]["before_cleanup_bytes"] -= 1
                            with self.assertRaises(ValueError):
                                validate(bad, bad["context"], outer_backend=backend)
                            # Each actual charge must independently move the minimum by exactly one byte.
                            for part, index in (("retirement", 0), ("retirement", 1), ("retirement", 2),
                                                ("continuity", 0), ("continuity", 1)):
                                bad = deepcopy(proof)
                                if part == "retirement":
                                    bad[part][index][1] += 1
                                else:
                                    bad[part]["bytes"][index] += 1
                                with self.assertRaises(ValueError):
                                    validate(bad, bad["context"], outer_backend=backend)
                                bad["accounting"]["ordinary_bytes"] += 1
                                bad["accounting"]["before_cleanup_bytes"] += 1
                                validate(bad, bad["context"], outer_backend=backend)
                        for count in (expected_calls - 1, expected_calls + 1, True):
                            bad = deepcopy(proof)
                            bad["accounting"]["ordinary_calls"] = count
                            with self.assertRaises(ValueError):
                                validate(bad, proof["context"], outer_backend=backend)
                        for size in (byte_floor - 1, 2097153, True):
                            bad = deepcopy(proof)
                            bad["accounting"]["ordinary_bytes"] = size
                            with self.assertRaises(ValueError):
                                validate(bad, proof["context"], outer_backend=backend)
                        proof["accounting"]["ordinary_bytes"] = 2097152
                        if module is kernel:
                            final_bound = 221226 + (65536 if backend == "docker" else 0)
                            proof["accounting"].update(final_bytes=final_bound, before_cleanup_bytes=2097152 - final_bound)
                        validate(proof, proof["context"], outer_backend=backend)
                        for backend_bad in (None, "", "Docker", "unknown", True):
                            with self.assertRaises(ValueError):
                                validate(proof, proof["context"], outer_backend=backend_bad)
                        for field, value in (("lane", "unknown-rootful"), ("mode", "unknown"),
                                             ("fixture_image", "docker.io/library/alpine:fixture@sha256:" + "b" * 64)):
                            bad = deepcopy(proof)
                            bad["context"][field] = value
                            with self.assertRaises(ValueError):
                                validate(bad, bad["context"], outer_backend=backend)
                        bad = deepcopy(proof)
                        bad["context"]["outer"]["socket_source"] = "relative/socket"
                        with self.assertRaises(ValueError):
                            validate(bad, bad["context"], outer_backend=backend)

    def test_logging_literal_snapshot_floors_and_final_reserve(self):
        # Context includes the initial snapshot and the default-driver read.
        # Each of 11 slots takes 7 calls, followed by one daemon health read.
        # The final image/outer reads take 2 calls plus Docker's snapshot cost.
        validate = logging_proof.validate_logging_proof
        for backend, rows, read_floor, final_bound in (
            ("podman", ((10, 88, 2, 90), (9, 87, 2, 89)), 1, 147484),
            ("docker", ((11, 89, 3, 92), (10, 88, 3, 91)), 65537, 213020),
        ):
            for lane, lane_offset in (("debian11-rootful", 0), ("debian11-rootless", 0),
                                      ("upstream-rootful", 1), ("upstream-rootless", 1)):
                with self.subTest(backend=backend, lane=lane):
                    proof = logging_fixture(lane, outer_backend=backend)
                    context = proof["context"]
                    accounting = proof["accounting"]
                    context_calls, before_calls, final_calls, ordinary_calls = rows[lane_offset]
                    self.assertEqual(
                        (accounting["context_calls"], accounting["before_cleanup_calls"],
                         accounting["final_readback_calls"], accounting["ordinary_calls"]),
                        (context_calls, before_calls, final_calls, ordinary_calls),
                    )
                    self.assertEqual(accounting["reservation"]["final_bytes"], final_bound)
                    ordinary_floor = 14 if backend == "podman" else 131086
                    accounting.update(context_bytes=read_floor, slot_bytes=[1] * 11, daemon_health_bytes=1,
                                      before_cleanup_bytes=read_floor + 12, final_readback_bytes=read_floor,
                                      ordinary_bytes=ordinary_floor)
                    self.assertFalse(validate(proof, context, outer_backend=backend)["catalogue_admission"])
                    for field in ("context_bytes", "final_readback_bytes"):
                        bad = deepcopy(proof)
                        values = bad["accounting"]
                        values[field] -= 1
                        values["ordinary_bytes"] -= 1
                        if field == "context_bytes":
                            values["before_cleanup_bytes"] -= 1
                        with self.assertRaises(ValueError):
                            validate(bad, context, outer_backend=backend)

                    # Preserve the measured total while crossing either the
                    # pre-final reserve or the actual final-read envelope.
                    accounting.update(context_bytes=2097152 - final_bound - 12,
                                      before_cleanup_bytes=2097152 - final_bound,
                                      final_readback_bytes=final_bound, ordinary_bytes=2097152)
                    validate(proof, context, outer_backend=backend)
                    for change in (-1, 1):
                        bad = deepcopy(proof)
                        values = bad["accounting"]
                        values["context_bytes"] += change
                        values["before_cleanup_bytes"] += change
                        values["final_readback_bytes"] -= change
                        with self.assertRaises(ValueError):
                            validate(bad, context, outer_backend=backend)

    def test_cli_preserves_twelve_arguments_but_requires_separate_backend(self):
        for module, fixture, family, totals in (*FAMILIES, (logging_proof, logging_fixture, "logging", None)):
            for backend in ("podman", "docker", None, "", "Docker", "unknown"):
                with self.subTest(family=family, backend=backend), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    if module in (logging_proof, kernel):
                        proof = fixture(outer_backend="docker" if backend == "docker" else "podman")
                    else:
                        proof = fixture()
                        if backend == "docker":
                            proof["accounting"]["ordinary_calls"] = totals[3]
                            proof["accounting"]["ordinary_bytes"] = 655361
                    context = proof["context"]
                    context["outer"]["socket_source"] = str(root / "socket")
                    path = root / module.FILENAME
                    # The Rust proof publisher uses compact JSON within the held-file cap.
                    path.write_text(json.dumps(proof, separators=(",", ":"), ensure_ascii=False))
                    path.chmod(0o600)
                    arguments = [str(root), context["candidate_sha"], context["run_id"], context["lane"],
                                 context["engine_release"], context["rendering_api"], context["mode"],
                                 context["docker_package"], context["fixture_image"], context["outer"]["image"],
                                 context["outer"]["id"], str(context["daemon_uid"])]
                    environment = dict(os.environ)
                    environment.pop("NATIVE_OUTER_ENGINE", None)
                    if backend is not None:
                        environment["NATIVE_OUTER_ENGINE"] = backend
                    result = subprocess.run([sys.executable, str(ROOT / "scripts" / ("native_" + family + "_proof.py")), *arguments],
                                            env=environment, capture_output=True, text=True, timeout=5, check=False)
                    self.assertEqual(result.stdout, "")
                    if backend in ("podman", "docker"):
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stderr.strip(), "invalid private " + family.replace("_", " ") + " proof")


if __name__ == "__main__":
    unittest.main()
