"""Synthetic protocol controls, never real kernel or platform qualification."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import native_kernel_settings_proof as reader
import native_network_attachment_proof as custody
from test_native_external_network_proof import fixture as context_fixture

SECRET = "PRIVATE_KERNEL_SETTINGS_CANARY"


def fixture(lane="upstream-rootful", *, outer_backend="podman"):
    context = deepcopy(context_fixture(lane)["context"])
    context["fixture_image"] = "docker.io/library/busybox:fixture@sha256:" + "b" * 64
    image = "sha256:" + "d" * 64
    cases = []
    authored = (("omitted", None, None), ("false_zero", False, 0), ("true_one", True, 1),
                ("nnp_false_only", False, None), ("nnp_true_only", True, None),
                ("forward_zero_only", None, 0), ("forward_one_only", None, 1))
    for case_index, (name, flag, forwarding) in enumerate(authored):
        containers = []
        for offset, role in enumerate(("oracle", "rendered")):
            number = case_index * 2 + offset + 1
            containers.append({
                "role": role, "id": f"{number:064x}", "name": f"dl-ks-{context['run_id']}-{name}-{role}",
                "owner": context["run_id"], "image_id": image, "wire": "independent_cli" if role == "oracle" else "literal_rendered",
                "security_availability": "null" if flag is None else "present",
                "sysctls_availability": "empty" if forwarding is None else "present",
                "effect": {"parent_pid": 1, "parent_ppid": 0, "child_pid": 2, "child_ppid": 1,
                           "parent_nnp": 1 if flag is None else int(flag), "child_nnp": 1 if flag is None else int(flag),
                           "forwarding": 0 if forwarding is None else forwarding, "net_namespace": 1000 + number, "pid_namespace": 2000 + number,
                           "parent_pre_post_agree": True, "exec_binding": "background_pid_argv_exe_inode_and_proc",
                           "root_corroboration": "same_live_pids_and_namespaces"},
                "effect_complete_ns": number * 100_000_000 + (1_500_000_000 if number >= 8 else 0),
                "running_after": True, "restart_count": 0, "oom_killed": False, "cleanup": "absent",
            })
        cases.append({"case": name, "authored_nnp": flag, "authored_forwarding": forwarding, "containers": containers})
    extra = int(outer_backend == "docker")
    ordinary = (197 if lane.startswith("debian11-") else 196) + 2 * extra
    return {
        "schema_version": 2, "contract": "kernel-settings-v2", "scope": "diagonal_and_independently_authored_fields",
        "capability_admission": [], "catalogue_admission": False, "context": context,
        "borrowed_image": {"id": image, "identity": "unchanged", "removal": "not_owned"},
        "default_bridge_id": "a" * 64,
        "outer_namespaces": {"net": 1000, "pid": 2000, "unchanged": True}, "cases": cases,
        "acquisition": [{"selected_ids": count, "route": "explicit_unix_socket", "api": context["acquisition_api"],
                         "daemon_mode_evidence": "rootless_observed" if lane.endswith("rootless") else "unknown_with_independent_rootful_context",
                         "reserved_calls": 16, "reserved_body_bytes": body, "actual_requests": count + 3, "actual_body_bytes": 32768,
                         "joined_ids_sha256": sha256("".join(
                             f"{number:064x}\n" for number in range(first, first + count)).encode()).hexdigest(),
                         "bridge_id": "a" * 64,
                         "started_ns": started, "elapsed_ns": 200_000_000, "elapsed_limit_ns": time_limit,
                         "decoded": "effective_security_and_sysctls_agree", "byte_scope": "decoded_response_bodies_only",
                         "limits": {"max_requests": 16, "max_selected_resources": count, "max_expansions": 8, "max_response_bytes": 131072,
                                    "max_total_body_bytes": body},
                         "separate_transport_bounds": {"response_header_bytes": 16384, "chunk_line_bytes": 64,
                                                       "chunk_payload_crlf_bytes": 2, "final_trailer_line_bytes": 16384, "actual_wire_bytes": "not_measured"}}
                        for first, count, body, started, time_limit in ((1, 7, 524288, 1_000_000_000, 10_000_000_000),
                                                                        (8, 7, 491520, 3_000_000_000, 9_800_000_000))],
        "accounting": {"ordinary_calls": ordinary, "ordinary_bytes": 600000 + 131072 * extra, "cleanup_calls": 72,
                       "before_cleanup_calls": ordinary - 3 - extra, "before_cleanup_bytes": 597000 + 65536 * extra,
                       "final_calls": 3 + extra, "final_bytes": 3000 + 65536 * extra,
                       "cleanup_bytes": 4000, "work_ns": 4_000_000_000, "cleanup_ns": 2_000_000_000, "final_ns": 1_000_000_000,
                       "elapsed_ns": 7_000_000_000, "deadline_ns": 180_000_000_000,
                       "cleanup_reserve_seconds": 46, "final_reserve_seconds": 22,
                       "initial_context_acquisition": {"max_requests": 16, "max_body_bytes": 2097152,
                                                       "max_elapsed_seconds": 15, "accounting": "separate_existing_bound"}},
        "retirement": {"calls": 54, "bytes": 3000, "started_ns": 1_300_000_000, "finished_ns": 1_600_000_000},
        "cleanup": {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False},
    }


class KernelSettingsProofTests(unittest.TestCase):
    def reject(self, proof, context=None):
        with self.assertRaisesRegex(ValueError, "^invalid private kernel settings proof$") as caught:
            reader.validate_kernel_settings_proof(proof, fixture()["context"] if context is None else context, outer_backend="podman")
        self.assertNotIn(SECRET, str(caught.exception))

    def test_four_lanes_complete_controls_and_truthful_omitted_observations(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            value = fixture(lane)
            self.assertEqual(reader.validate_kernel_settings_proof(value, value["context"], outer_backend="podman"),
                             {"contract": "kernel-settings-v2", "capability_admission": [], "catalogue_admission": False})
            # Observations of omitted settings are not a universal default claim.
            for nnp, forwarding in ((0, 0), (1, 1), (0, 1), (1, 0)):
                for item in value["cases"][0]["containers"]:
                    item["effect"].update(parent_nnp=nnp, child_nnp=nnp, forwarding=forwarding)
                for availability in ("missing", "null", "empty"):
                    value["cases"][0]["containers"][0]["security_availability"] = availability
                    value["cases"][0]["containers"][1]["sysctls_availability"] = availability
                    reader.validate_kernel_settings_proof(value, value["context"], outer_backend="podman")

    def test_every_object_is_closed_and_every_field_required(self):
        original = fixture()

        def paths(value, prefix=()):
            if isinstance(value, dict):
                yield prefix
                for key, child in value.items():
                    yield from paths(child, prefix + (key,))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    yield from paths(child, prefix + (index,))

        for path in paths(original):
            target = original
            for part in path:
                target = target[part]
            for key in (*target, SECRET):
                bad = deepcopy(original)
                changed = bad
                for part in path:
                    changed = changed[part]
                if key == SECRET:
                    changed[key] = SECRET
                else:
                    del changed[key]
                self.reject(bad)

    def test_independent_inputs_verify_authored_effect_and_leave_the_other_observed(self):
        for case, field, effect, wrong in (
                (3, "security_availability", "parent_nnp", 1), (4, "security_availability", "parent_nnp", 0),
                (5, "sysctls_availability", "forwarding", 1), (6, "sysctls_availability", "forwarding", 0)):
            for role in (0, 1):
                bad = fixture()
                item = bad["cases"][case]["containers"][role]
                item["effect"][effect] = wrong
                if effect == "parent_nnp":
                    item["effect"]["child_nnp"] = wrong
                self.reject(bad)
                item["effect"][effect] = 1 - wrong
                if effect == "parent_nnp":
                    item["effect"]["child_nnp"] = 1 - wrong
                    item["effect"]["forwarding"] = 1
                else:
                    item["effect"].update(parent_nnp=0, child_nnp=0)
                reader.validate_kernel_settings_proof(bad, bad["context"], outer_backend="podman")
                item[field] = "empty"
                self.reject(bad)

    def test_work_retirement_and_second_batch_share_caps(self):
        complete = fixture()
        complete["accounting"].update(work_ns=112_000_000_000, elapsed_ns=115_000_000_000)
        reader.validate_kernel_settings_proof(complete, complete["context"], outer_backend="podman")
        for section, key, wrong in (
                ("accounting", "work_ns", 112_000_000_001),
                ("accounting", "final_ns", 22_000_000_001),
                ("retirement", "bytes", 1_339_393),
                ("retirement", "started_ns", 1_199_999_999),
                ("retirement", "finished_ns", 2_300_000_000)):
            bad = deepcopy(complete)
            bad[section][key] = wrong
            if key == "work_ns":
                bad["accounting"]["elapsed_ns"] += 1
            self.reject(bad)
        for key, wrong in (("reserved_body_bytes", 524288), ("elapsed_limit_ns", 9_800_000_001),
                           ("actual_body_bytes", 491521), ("started_ns", 1_599_999_999),
                           ("started_ns", 111_100_000_000)):
            bad = deepcopy(complete)
            bad["acquisition"][1][key] = wrong
            self.reject(bad)
        bad = deepcopy(complete)
        bad["cases"][-1]["containers"][-1]["effect_complete_ns"] = 3_000_000_001
        self.reject(bad)

    def test_partition_carries_one_live_fixture_across_retirement(self):
        complete = fixture()
        carry, next_fixture = complete["cases"][3]["containers"]
        retired = complete["cases"][0]["containers"][0]
        for field in ("net_namespace", "pid_namespace"):
            initial = carry["effect"][field]
            carry["effect"][field] = retired["effect"][field]
            self.reject(complete)
            carry["effect"][field] = initial
            current = next_fixture["effect"][field]
            next_fixture["effect"][field] = initial
            self.reject(complete)
            next_fixture["effect"][field] = retired["effect"][field]
            reader.validate_kernel_settings_proof(complete, complete["context"], outer_backend="podman")
            next_fixture["effect"][field] = current
        carry["effect_complete_ns"] = 1_000_000_001
        self.reject(complete)
        carry["effect_complete_ns"] = 700_000_000
        next_fixture["effect_complete_ns"] = complete["retirement"]["finished_ns"]
        self.reject(complete)

    def test_saturated_old_partition_and_unreachable_request_counts_refuse(self):
        for first_count, second_count in ((6, 8), (8, 6), (7, 8)):
            bad = fixture()
            for row, count in zip(bad["acquisition"], (first_count, second_count)):
                row["selected_ids"] = row["limits"]["max_selected_resources"] = count
                row["actual_requests"] = count + 2
            self.reject(bad)
        for requests in (8, 9, 11, 16):
            bad = fixture()
            bad["acquisition"][1]["actual_requests"] = requests
            self.reject(bad)

    def test_acquired_ids_and_bridge_bind_the_exact_ordered_fixtures(self):
        for index in (0, 1):
            for operation in ("missing", "extra", "duplicate", "moved", "substituted"):
                bad = fixture()
                numbers = list(range(1 + index * 7, 8 + index * 7))
                if operation == "missing":
                    numbers.pop()
                elif operation == "extra":
                    numbers.append(99)
                elif operation == "duplicate":
                    numbers[-1] = numbers[0]
                elif operation == "moved":
                    numbers.reverse()
                else:
                    numbers[0] = 8 if index == 0 else 1
                wrong = "".join(f"{number:064x}\n" for number in numbers).encode()
                bad["acquisition"][index]["joined_ids_sha256"] = sha256(wrong).hexdigest()
                self.reject(bad)
        for bridge_id in (None, "bridge", "A" * 64, "b" * 64):
            bad = fixture()
            bad["acquisition"][1]["bridge_id"] = bridge_id
            self.reject(bad)
        bad = fixture()
        for acquired in bad["acquisition"]:
            acquired["bridge_id"] = "b" * 64
        self.reject(bad)

    def test_explicit_false_cannot_accept_inherited_one_or_unsupported_disposition(self):
        for role in range(2):
            bad = fixture()
            effect = bad["cases"][1]["containers"][role]["effect"]
            effect.update(parent_nnp=1, child_nnp=1)
            self.reject(bad)
            effect["outcome"] = "unsupported_inherited_nnp"
            self.reject(bad)
        for case, value in ((1, 1), (2, 0)):
            for field in ("parent_nnp", "child_nnp", "forwarding"):
                bad = fixture()
                bad["cases"][case]["containers"][0]["effect"][field] = value
                self.reject(bad)
        bad = fixture()
        bad["cases"][2]["authored_forwarding"] = 0
        self.reject(bad)

    def test_genuine_child_exec_and_correlated_state_cannot_be_inspect_only_or_optimized(self):
        changes = {"parent_pid": (0, True, 2), "parent_ppid": (1, True), "child_pid": (0, 1, True, 4194305),
                   "child_ppid": (0, 2, True), "parent_nnp": (-1, 2, True, "1"), "child_nnp": (0, True, 1.0),
                   "forwarding": (-1, 2, True, "0"), "parent_pre_post_agree": (False, 1),
                   "exec_binding": ("tail_exec", "shell_child_unknown", "inspect_only", None),
                   "root_corroboration": ("root_exec_only", "different_pid", "namespace_unverified")}
        for field, values in changes.items():
            for value in values:
                bad = fixture()
                bad["cases"][2]["containers"][1]["effect"][field] = value
                self.reject(bad)

    def test_private_namespace_and_outer_context_ownership_refuse_aliases(self):
        for field, outer in (("net_namespace", "net"), ("pid_namespace", "pid")):
            for alias in ("outer", "other", "zero", "bool", "overflow"):
                bad = fixture()
                value = {"outer": bad["outer_namespaces"][outer], "other": bad["cases"][0]["containers"][0]["effect"][field],
                         "zero": 0, "bool": True, "overflow": 2**64}[alias]
                bad["cases"][1]["containers"][0]["effect"][field] = value
                self.reject(bad)
        # Namespace kinds are separate identities, not one global integer set.
        value = fixture()
        value["cases"][0]["containers"][0]["effect"]["net_namespace"] = value["outer_namespaces"]["pid"]
        value["cases"][3]["containers"][1]["effect"]["pid_namespace"] = value["cases"][0]["containers"][0]["effect"]["pid_namespace"]
        reader.validate_kernel_settings_proof(value, value["context"], outer_backend="podman")
        for value in (False, 1, "true"):
            bad = fixture()
            bad["outer_namespaces"]["unchanged"] = value
            self.reject(bad)

    def test_partial_reordered_duplicate_wrong_context_and_admission_refuse(self):
        for change in range(7):
            bad = fixture()
            if change == 0:
                bad["cases"].pop()
            elif change == 1:
                bad["cases"].reverse()
            elif change == 2:
                bad["cases"][0]["containers"].pop()
            elif change == 3:
                bad["cases"][1]["containers"].reverse()
            elif change == 4:
                bad["cases"][1]["containers"][0]["id"] = bad["cases"][0]["containers"][0]["id"]
            elif change == 5:
                bad["cases"][0]["containers"][0]["id"] = bad["context"]["outer"]["id"]
            else:
                bad["cases"][2]["authored_nnp"] = 1
            self.reject(bad)
        for section in ("context", "borrowed_image", "cleanup", "accounting", "retirement"):
            for field in fixture()[section]:
                bad = fixture()
                bad[section][field] = SECRET
                self.reject(bad)
        for field, value in (("schema_version", True), ("scope", "cartesian_and_general_security_effects"),
                             ("capability_admission", ["SecurityOptions"]), ("catalogue_admission", 0)):
            bad = fixture()
            bad[field] = value
            self.reject(bad)

    def test_numeric_budgets_times_and_decoder_claims_fail_closed(self):
        for section, changes in (
            ("acquisition", {"selected_ids": (5, True), "api": ("1.41", "1.56"), "actual_requests": (7, 17, True),
                             "actual_body_bytes": (0, 524289, True), "reserved_calls": (15, 17), "reserved_body_bytes": (524287, 524289),
                             "decoded": ("configured_only", "missing_security", "missing_sysctls")}),
            ("accounting", {"ordinary_calls": (195, 197, True), "ordinary_bytes": (524288, 2097153, True), "cleanup_calls": (71, 73, True),
                            "cleanup_bytes": (0, 1785857, True), "work_ns": (0, 112000000001, True),
                            "cleanup_ns": (0, 46000000001, True), "final_ns": (0, 22000000001, True),
                            "elapsed_ns": (0, 5999999999, 180000000001, True)})):
            for field, values in changes.items():
                for value in values:
                    bad = fixture()
                    target = bad[section][0] if section == "acquisition" else bad[section]
                    target[field] = value
                    self.reject(bad)

    def test_private_custody_rejects_unsafe_files_and_corrupted_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "kernel-settings-v2.json"
            value = fixture()
            text = json.dumps(value)

            def save(payload=text):
                path.write_text(payload)
                path.chmod(0o600)

            def read():
                return reader.read_kernel_settings_proof(path, root, value["context"], outer_backend="podman")

            save()
            self.assertFalse(read()["catalogue_admission"])
            for payload in ("", "{", "[]", "x" * 16385, text + SECRET,
                            text.replace('"schema_version": 2', '"schema_version": 2, "schema_version": 2'),
                            text.replace('"parent_nnp": 1', '"parent_nnp": NaN'), text.replace('"parent_nnp": 1', '"parent_nnp": Infinity')):
                save(payload)
                with self.assertRaises(ValueError):
                    read()
            save()
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                read()
            path.chmod(0o600)
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                read()
            root.chmod(0o700)
            other = root / "other"
            os.link(path, other)
            with self.assertRaises(ValueError):
                read()
            other.unlink()
            path.rename(other)
            path.symlink_to(other)
            with self.assertRaises(ValueError):
                read()
            path.unlink()
            other.unlink()
            os.mkfifo(path, 0o600)
            with self.assertRaises(ValueError):
                read()
            path.unlink()
            with self.assertRaises(ValueError):
                read()

    def test_held_mutation_and_independent_twelve_fact_cli_are_checked(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture()
            context = value["context"]
            context["outer"]["socket_source"] = str(root / "socket")
            text = json.dumps(value)
            path = root / "kernel-settings-v2.json"
            path.write_text(text)
            path.chmod(0o600)
            original_read = os.read

            def mutate(descriptor, count):
                payload = original_read(descriptor, count)
                path.write_text(text + " ")
                return payload

            with patch.object(custody.os, "read", side_effect=mutate), self.assertRaises(ValueError):
                reader.read_kernel_settings_proof(path, root, context, outer_backend="podman")
            path.write_text(text)
            arguments = [str(root), context["candidate_sha"], context["run_id"], context["lane"], context["engine_release"],
                         context["rendering_api"], context["mode"], context["docker_package"], context["fixture_image"],
                         context["outer"]["image"], context["outer"]["id"], str(context["daemon_uid"])]
            result = subprocess.run([sys.executable, str(ROOT / "scripts/native_kernel_settings_proof.py"), *arguments],
                                    env={**os.environ, "NATIVE_OUTER_ENGINE": "podman"},
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
            arguments[1] = SECRET
            result = subprocess.run([sys.executable, str(ROOT / "scripts/native_kernel_settings_proof.py"), *arguments],
                                    env={**os.environ, "NATIVE_OUTER_ENGINE": "podman"},
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr.strip(), "invalid private kernel settings proof")


if __name__ == "__main__":
    unittest.main()
