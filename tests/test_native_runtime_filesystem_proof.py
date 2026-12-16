"""Independently authored synthetic controls; no Engine or catalogue evidence."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_native_external_network_proof import fixture as context_fixture

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import native_runtime_filesystem_proof as reader

SECRET = "PRIVATE_RUNTIME_FILESYSTEM_CANARY"


def fixture(lane="upstream-rootful", *, outer_backend="podman", historical=False):
    context = context_fixture(lane)["context"]
    image = "sha256:" + "e" * 64
    cases = []
    # Deliberately independent of the validator's CASES/FIELDS constants.
    authored = (("omitted", None, None), ("false", False, False), ("true", True, True),
                ("init-omitted-rootfs-false", None, False), ("init-omitted-rootfs-true", None, True),
                ("init-false-rootfs-omitted", False, None), ("init-false-rootfs-true", False, True),
                ("init-true-rootfs-omitted", True, None), ("init-true-rootfs-false", True, False))
    for index, (name, init, readonly) in enumerate(authored):
        controls = []
        for offset, role in enumerate(("oracle", "rendered")):
            slot = index * 2 + offset
            start = 2 * slot
            controls.append({
                "role": role, "id": f"{slot + 1:064x}",
                "name": f"dl-runtime-{context['run_id']}-{name}-{role}", "image_id": image,
                "wire": "independent_cli" if role == "oracle" else "literal_rendered",
                "init_configured": init,
                "readonly_configured": readonly is True, "worker_pid": 4194304 if init is True else 1,
                "worker_ppid": 1 if init is True else 0, "worker_state": "S", "pid1_pid": 1,
                "probe_path_mount": False,
                "write_exit": 2 if readonly is True else 0, "write_effect": "erofs" if readonly is True else "written",
                "readback": "absent" if readonly is True else "exact_canary",
                "started_at": f"2026-10-01T00:00:{start:02d}.000000001Z",
                "process_observed_at": f"2026-10-01T00:00:{start:02d}.000000002Z",
                "write_observed_at": f"2026-10-01T00:00:{start:02d}.000000003Z",
                "running_after_at": f"2026-10-01T00:00:{start:02d}.000000004Z",
                "running_after": True, "restart_count": 0, "cleanup": "absent",
            })
        cases.append({"case": name, "authored_init": init, "authored_readonly": readonly, "containers": controls})
    hosted = outer_backend == "docker"
    proof = {"schema_version": 2, "contract": "runtime-filesystem-v2", "context": context,
            "capability_admission": [], "catalogue_admission": False, "init_effect_scope": "pid1_indirection_only",
            "rootfs_probe_path": "/dockerlens-rootfs-canary", "cli_api": context["rendering_api"],
            "borrowed_image": {"id": image, "identity": "unchanged", "removal": "not_owned"}, "cases": cases,
            "accounting": {"before_cleanup_calls": 287 + lane.startswith("debian11-") + hosted,
                           "before_cleanup_bytes": 1000000, "retirement_calls": 63, "retirement_bytes": 32000,
                           "cleanup_calls": 99, "cleanup_bytes": 47000, "final_calls": 2 + hosted,
                           "final_bytes": 69000 if hosted else 3500, "deadline_ns": 180_000_000_000,
                           "total_ns": 45_000_000_000, "work_ns": 40_000_000_000,
                           "cleanup_ns": 4_000_000_000, "final_ns": 1_000_000_000,
                           "observation_offsets_ns": [[(2 * slot + 1) * 10**9, (2 * slot + 2) * 10**9]
                                                      for slot in range(18)],
                           "retirement_offsets_ns": [14_000_000_000, 15_000_000_000]},
            "cleanup": {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False}}
    if not historical:
        proof["schema_version"] = 3
        accounting = proof["accounting"]
        accounting["before_cleanup_calls"] += 90
        accounting.update(retirement_calls=153, retirement_bytes=70_000,
                          reserved_retirement_bytes=38_000, cleanup_calls=9,
                          total_ns=65_000_000_000, work_ns=60_000_000_000,
                          observation_offsets_ns=[[(3 * slot + 1) * 10**9, (3 * slot + 2) * 10**9]
                                                  for slot in range(18)],
                          retirement_offsets_ns=[(3 * slot + 3) * 10**9
                                                 for slot in range(17)])
    return proof


class RuntimeFilesystemProofTests(unittest.TestCase):
    def reject(self, value, context=None):
        with self.assertRaisesRegex(ValueError, "^invalid private runtime filesystem proof$") as caught:
            reader.validate_runtime_filesystem_proof(value, context or fixture()["context"], outer_backend="podman")
        self.assertNotIn(SECRET, str(caught.exception))

    def test_four_exact_lanes_have_explicit_no_admission_outputs(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            for backend in ("podman", "docker"):
                value = fixture(lane, outer_backend=backend)
                self.assertEqual(reader.validate_runtime_filesystem_proof(
                    value, value["context"], outer_backend=backend),
                    {"contract": "runtime-filesystem-v2", "capability_admission": [], "catalogue_admission": False})
                value["cases"][0]["containers"][0]["init_configured"] = False
                reader.validate_runtime_filesystem_proof(value, value["context"], outer_backend=backend)
                with self.assertRaises(ValueError):
                    reader.validate_runtime_filesystem_proof(
                        value, value["context"], outer_backend="podman" if backend == "docker" else "docker")

    def test_all_objects_are_closed_and_every_field_required(self):
        value = fixture()
        paths = [(), ("borrowed_image",), ("cleanup",), ("accounting",)]
        for case in range(9):
            paths.append(("cases", case))
            paths.extend(("cases", case, "containers", role) for role in range(2))
        for path in paths:
            current = value
            for part in path:
                current = current[part]
            for key in current:
                bad = fixture()
                target = bad
                for part in path:
                    target = target[part]
                del target[key]
                self.reject(bad)
            bad = fixture()
            target = bad
            for part in path:
                target = target[part]
            target[SECRET] = SECRET
            self.reject(bad)

    def test_actual_process_relationships_must_match_each_authored_control(self):
        for index, pair in enumerate(fixture()["cases"]):
            initialized = pair["authored_init"] is True
            changes = {"worker_ppid": (True, -1, 1.0, 0 if initialized else 1),
                       "worker_state": ("Z", "T", "configured", None), "pid1_pid": (2, True),
                       "init_configured": (not initialized,),
                       "worker_pid": (True, 0, -1, 1.0, 4194305, 1 if initialized else 7)}
            for field, replacements in changes.items():
                for replacement in replacements:
                    bad = fixture()
                    bad["cases"][index]["containers"][0][field] = replacement
                    self.reject(bad)

    def test_write_failure_is_erofs_only_not_any_nonzero_or_configured_boolean(self):
        for index, pair in enumerate(fixture()["cases"]):
            readonly = pair["authored_readonly"] is True
            changes = {"write_exit": (True, -1, 256, 0.0, 0 if readonly else 2),
                       "write_effect": ("permission_denied", "timeout", "configured", "unknown"),
                       "readback": ("wrong_canary", "exact_canary" if readonly else "absent"),
                       "probe_path_mount": (True, 0), "readonly_configured": (None, 1, not readonly),
                       "running_after": (False, 1), "restart_count": (1, False)}
            for field, replacements in changes.items():
                for replacement in replacements:
                    bad = fixture()
                    bad["cases"][index]["containers"][1][field] = replacement
                    self.reject(bad)

    def test_context_order_ids_clocks_cleanup_and_admission_cannot_drift(self):
        for field in fixture()["context"]:
            bad = fixture()
            bad["context"][field] = SECRET
            self.reject(bad)

        changes = {"process_observed_at": ("invalid", "2026-09-30T23:59:59Z", "2026-10-01T00:00:04Z"),
                   "running_after_at": ("2026-10-01T00:00:00.000000002Z", "2026-10-01T00:03:01Z"),
                   "cli_api": ("1.49", "1.41"), "cleanup": ("unknown",)}
        for field, replacements in changes.items():
            for replacement in replacements:
                bad = fixture()
                bad["cases"][0]["containers"][0][field] = replacement
                self.reject(bad)
        for field, replacement in (("containers", "unknown"), ("rounds", 1), ("rounds", True),
                                   ("outstanding", 1), ("uncertain", True)):
            bad = fixture()
            bad["cleanup"][field] = replacement
            self.reject(bad)
        for field, replacement in (("capability_admission", ["ContainerInit"]), ("catalogue_admission", True),
                                   ("init_effect_scope", "zombie_reaping"), ("schema_version", True),
                                   ("cli_api", "1.41")):
            bad = fixture()
            bad[field] = replacement
            self.reject(bad)
        for mutation in range(5):
            bad = fixture()
            if mutation == 0:
                bad["cases"].pop()
            elif mutation == 1:
                bad["cases"].reverse()
            elif mutation == 2:
                bad["cases"][0]["containers"].reverse()
            elif mutation == 3:
                bad["cases"][1]["containers"][0]["id"] = bad["cases"][0]["containers"][0]["id"]
            else:
                bad["cases"][0]["authored_init"] = False
            self.reject(bad)

    def test_fixture_ids_cannot_reuse_the_bound_outer_container_id(self):
        for case in range(9):
            for role in range(2):
                bad = fixture()
                bad["cases"][case]["containers"][role]["id"] = bad["context"]["outer"]["id"]
                self.reject(bad)

    def test_retirement_terminal_and_final_ledgers_refuse_cross_phase_leakage(self):
        for field, invalid in (("before_cleanup_calls", 300), ("before_cleanup_bytes", 2 * 1024 * 1024),
                               ("retirement_calls", 152), ("retirement_bytes", 683121),
                               ("reserved_retirement_bytes", 70_000),
                               ("cleanup_calls", 10), ("cleanup_bytes", 92161),
                               ("final_calls", 3), ("final_bytes", 147485), ("work_ns", 112000000001),
                               ("cleanup_ns", 46000000001), ("final_ns", 22000000001),
                               ("total_ns", 64_999_999_999), ("deadline_ns", 127_999_999_999)):
            with self.subTest(field=field):
                bad = fixture()
                bad["accounting"][field] = invalid
                self.reject(bad)

    def test_complete_ordered_work_offsets_include_effects_and_retirement(self):
        for field, mutation in (
            ("observation_offsets_ns", lambda values: values.pop()),
            ("observation_offsets_ns", lambda values: values.reverse()),
            ("observation_offsets_ns", lambda values: values[-1].__setitem__(1, 60_000_000_001)),
            ("observation_offsets_ns", lambda values: values[-1].__setitem__(0, True)),
            ("retirement_offsets_ns", lambda values: values.pop()),
            ("retirement_offsets_ns", lambda values: values.reverse()),
            ("retirement_offsets_ns", lambda values: values.__setitem__(0, 2_000_000_000)),
            ("retirement_offsets_ns", lambda values: values.__setitem__(0, 4_000_000_001)),
        ):
            bad = fixture()
            mutation(bad["accounting"][field])
            self.reject(bad)

    def test_historical_reader_requires_an_explicit_schema_choice(self):
        baseline = fixture(historical=True)
        reader.validate_runtime_filesystem_proof(
            baseline, baseline["context"], outer_backend="podman", historical=True)
        self.reject(baseline)
        with self.assertRaises(ValueError):
            current = fixture()
            reader.validate_runtime_filesystem_proof(
                current, current["context"], outer_backend="podman", historical=True)

    def test_immediate_cli_requires_all_new_cells_and_the_independent_backend(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "runtime-filesystem-v2.json"
            value = fixture("debian11-rootless", outer_backend="docker")
            context = value["context"]
            context["outer"]["socket_source"] = str(root / "socket")
            argv = [sys.executable, "-B", str(ROOT / "scripts/native_runtime_filesystem_proof.py"), str(root),
                    context["candidate_sha"], context["run_id"], context["lane"], context["engine_release"],
                    context["rendering_api"], context["mode"], context["docker_package"], context["fixture_image"],
                    context["outer"]["image"], context["outer"]["id"], str(context["daemon_uid"])]

            def invoke(backend):
                path.write_text(json.dumps(value, separators=(",", ":")))
                path.chmod(0o600)
                return subprocess.run(argv, capture_output=True, text=True,
                                      env={**os.environ, "NATIVE_OUTER_ENGINE": backend}, timeout=5)

            result = invoke("docker")
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
            self.assertEqual(invoke("podman").returncode, 1)

            # Both exact accounting caps and the latest observation are reached.
            # Publication has its own strict real cutoff after authentication.
            accounting = value["accounting"]
            accounting.update(work_ns=112_000_000_000, cleanup_ns=46_000_000_000,
                              final_ns=22_000_000_000, total_ns=180_000_000_000)
            accounting["observation_offsets_ns"][-1][1] = 112_000_000_000
            latest = value["cases"][-1]["containers"][-1]
            latest["running_after_at"] = "2026-10-01T00:01:52.000000001Z"
            self.assertEqual(invoke("docker").returncode, 0)
            for name, end in (("one-nanosecond-over", "2026-10-01T00:01:52.000000002Z"),
                              ("139s-against-112s", "2026-10-01T00:02:19.000000001Z")):
                with self.subTest(case=name):
                    latest["running_after_at"] = end
                    result = invoke("docker")
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (1, "", "invalid private runtime filesystem proof\n"))
            latest["running_after_at"] = "2026-10-01T00:01:52.000000001Z"
            accounting["observation_offsets_ns"][-1][1] += 1
            self.assertEqual(invoke("docker").returncode, 1)
            accounting["observation_offsets_ns"][-1][1] -= 1
            accounting["deadline_ns"] -= 1
            self.assertEqual(invoke("docker").returncode, 1)
            accounting["deadline_ns"] += 1
            del value["cases"][3:]
            result = invoke("docker")
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (1, "", "invalid private runtime filesystem proof\n"))

    def test_private_reader_refuses_malformed_duplicate_unknown_and_unsafe_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "runtime-filesystem-v2.json"
            value = fixture()
            payload = json.dumps(value, separators=(",", ":"))
            def write(text=payload):
                path.write_text(text)
                path.chmod(0o600)
            def read():
                return reader.read_runtime_filesystem_proof(path, root, value["context"], outer_backend="podman")
            write()
            self.assertFalse(read()["catalogue_admission"])
            for text in ("", "{", payload.replace('"schema_version":3', '"schema_version":3,"schema_version":3'),
                         " " * 16385, payload.replace('"worker_pid":1', '"worker_pid":NaN', 1)):
                write(text)
                with self.assertRaises(ValueError):
                    read()
            write()
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                read()
            path.chmod(0o600)
            extra = root / "extra"
            os.link(path, extra)
            with self.assertRaises(ValueError):
                read()
            extra.unlink()
            path.rename(extra)
            path.symlink_to(extra)
            with self.assertRaises(ValueError):
                read()
            path.unlink()
            extra.unlink()
            with self.assertRaises(ValueError):
                read()


if __name__ == "__main__":
    unittest.main()
