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
ACQUISITION_FIELDS = ("selected_ids", "api", "daemon_mode_evidence", "reserved_calls", "reserved_body_bytes",
                      "actual_requests", "actual_body_bytes", "started_ns", "elapsed_ns", "elapsed_limit_ns",
                      "max_response_bytes", "actual_expansions", "joined_ids_sha256", "bridge_id")
CALLS, BYTES, STARTED, FINISHED = range(4)


def update_acquisition(row, **fields):
    for field, value in fields.items():
        row[ACQUISITION_FIELDS.index(field)] = value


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
            effect_ns = number * 100_000_000 + (1_500_000_000 if number >= 8 else 0)
            if number == 14:
                effect_ns = 3_900_000_000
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
                "effect_complete_ns": effect_ns,
                "running_after": True, "restart_count": 0, "oom_killed": False, "cleanup": "absent",
            })
        cases.append({"case": name, "authored_nnp": flag, "authored_forwarding": forwarding, "containers": containers})
    extra = int(outer_backend == "docker")
    ordinary = (221 if lane.startswith("debian11-") else 220) + 2 * extra
    daemon_mode = "rootless_observed" if lane.endswith("rootless") else "unknown_with_independent_rootful_context"
    started_at = "2026-12-20T04:05:06.123456789Z"
    return {
        "schema_version": 4, "contract": "kernel-settings-v4", "scope": "diagonal_and_independently_authored_fields",
        "capability_admission": [], "catalogue_admission": False, "context": context,
        "borrowed_image": {"id": image, "identity": "unchanged", "removal": "not_owned"},
        "default_bridge_id": "a" * 64,
        "outer_namespaces": {"net": 1000, "pid": 2000, "unchanged": True}, "cases": cases,
        "acquisition": [[count, context["acquisition_api"], daemon_mode, calls, body, count + 3,
                         32768, started, 200_000_000, time_limit, 131072, count + 1,
                         sha256("".join(f"{number:064x}\n" for number in range(first, first + count)).encode()).hexdigest(),
                         "a" * 64]
                        for first, count, calls, body, started, time_limit in (
                            (1, 7, 16, 524288, 1_000_000_000, 10_000_000_000),
                            (8, 6, 10, 491520, 3_000_000_000, 9_800_000_000),
                            (14, 1, 6, 458752, 4_000_000_000, 9_600_000_000))],
        "acquisition_limits": {"max_expansions": 8, "route": "explicit_unix_socket",
                               "decoded": "effective_security_and_sysctls_agree", "byte_scope": "decoded_response_bodies_only",
                               "separate_transport_bounds": {"response_header_bytes": 16384, "chunk_line_bytes": 64,
                                   "chunk_payload_crlf_bytes": 2, "final_trailer_line_bytes": 16384, "actual_wire_bytes": "not_measured"}},
        "accounting": {"ordinary_calls": ordinary, "ordinary_bytes": 600000 + 131072 * extra, "cleanup_calls": 54,
                       "before_cleanup_calls": ordinary - 3 - extra, "before_cleanup_bytes": 597000 + 65536 * extra,
                       "final_calls": 3 + extra, "final_bytes": 3000 + 65536 * extra,
                       "cleanup_bytes": 4000, "work_ns": 5_000_000_000, "cleanup_ns": 2_000_000_000, "final_ns": 1_000_000_000,
                       "elapsed_ns": 8_000_000_000, "deadline_ns": 180_000_000_000,
                       "cleanup_reserve_seconds": 46, "final_reserve_seconds": 22,
                       "initial_context_acquisition": {"max_requests": 16, "max_body_bytes": 2097152,
                                                       "max_elapsed_seconds": 15, "accounting": "separate_existing_bound"}},
        "retirement": [[54, 3000, 1_300_000_000, 1_600_000_000],
                       [9, 500, 3_300_000_000, 3_600_000_000],
                       [9, 600, 3_750_000_000, 3_800_000_000]],
        "continuity": {"rows": [[8, 108, started_at, 108, started_at, 3_650_000_000, 3_700_000_000],
                                *[[slot, 100 + slot, started_at, 100 + slot, started_at, 4_300_000_000 + slot * 1_000_000]
                                  for slot in (6, 9, 10, 11, 12)]],
                       "bytes": [1000, 5000], "slot13_open_ns": 3_850_000_000},
        "cleanup": {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False},
    }


def wide_fixture(lane, backend):
    proof = fixture(lane, outer_backend=backend)
    context = proof["context"]
    rootless = lane.endswith("-rootless")
    image = {
        "debian11-rootful": "docker-debian-11-rootful:v1.0.0",
        "debian11-rootless": "docker-debian-11-conformance-rootless:v1.0.0",
        "upstream-rootful": "docker-29-rootful:v29.8.1",
        "upstream-rootless": "docker-29-8-1-conformance-rootless:v29.8.1",
    }[lane]
    context["fixture_image"] = "docker.io/library/busybox:1.37.0@sha256:" + "b" * 64
    context["outer"]["image"] = f"ghcr.io/strukturpiloten/{image}@sha256:" + "c" * 64
    suffix = f"/dockerlens-native.{context['run_id']}/socket"
    # Leave the Linux pathname limit's 12 bytes for '/docker.sock'.
    context["outer"]["socket_source"] = "/" + "x" * (95 - len(suffix) - 1) + suffix
    if rootless:
        context["daemon_uid"] = 2**32 - 1
    for slot, item in enumerate(item for case in proof["cases"] for item in case["containers"]):
        item["effect"].update(child_pid=4194304, net_namespace=2**64 - 30 + slot, pid_namespace=2**64 - 30 + slot)
        item["effect_complete_ns"] += 100_000_000_000
    proof["outer_namespaces"].update(net=2**64 - 1, pid=2**64 - 1)
    for row, limit, remainder in zip(proof["acquisition"], (10_000_000_000, 8_000_000_000, 7_000_000_000),
                                     (524288, 424288, 324288), strict=True):
        update_acquisition(row, started_ns=row[7] + 100_000_000_000,
                           elapsed_limit_ns=limit, actual_body_bytes=100_000, reserved_body_bytes=remainder)
    for row, used in zip(proof["retirement"], (1_000_000, 50_000, 100_000), strict=True):
        row[BYTES] = used
        row[STARTED] += 100_000_000_000
        row[FINISHED] += 100_000_000_000
    for index, row in enumerate(proof["continuity"]["rows"]):
        row[1:5] = [4194304 - index, "9999-12-31T23:59:59.999999999Z"] * 2
        row[5:] = [sample + 100_000_000_000 for sample in row[5:]]
    proof["continuity"]["bytes"] = [10_000, 55_000]
    proof["continuity"]["slot13_open_ns"] += 100_000_000_000
    extra = 65536 if backend == "docker" else 0
    before_bytes, final_bytes = 1809000, 221226 + extra
    proof["accounting"].update(work_ns=112_000_000_000, cleanup_ns=45_000_000_000, final_ns=21_999_999_999,
                                elapsed_ns=178_999_999_999, cleanup_bytes=1_339_392,
                                before_cleanup_bytes=before_bytes, final_bytes=final_bytes,
                                ordinary_bytes=before_bytes + final_bytes)
    return proof


class KernelSettingsProofTests(unittest.TestCase):
    def reject(self, proof, context=None):
        with self.assertRaisesRegex(ValueError, "^invalid private kernel settings proof$") as caught:
            reader.validate_kernel_settings_proof(proof, fixture()["context"] if context is None else context, outer_backend="podman")
        self.assertNotIn(SECRET, str(caught.exception))

    def test_four_lanes_complete_controls_and_truthful_omitted_observations(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            for backend in ("podman", "docker"):
                value = fixture(lane, outer_backend=backend)
                self.assertEqual(reader.validate_kernel_settings_proof(value, value["context"], outer_backend=backend),
                                 {"contract": "kernel-settings-v4", "capability_admission": [], "catalogue_admission": False})
            value = fixture(lane)
            # Observations of omitted settings are not a universal default claim.
            for nnp, forwarding in ((0, 0), (1, 1), (0, 1), (1, 0)):
                for item in value["cases"][0]["containers"]:
                    item["effect"].update(parent_nnp=nnp, child_nnp=nnp, forwarding=forwarding)
                for availability in ("missing", "null", "empty"):
                    value["cases"][0]["containers"][0]["security_availability"] = availability
                    value["cases"][0]["containers"][1]["sysctls_availability"] = availability
                    reader.validate_kernel_settings_proof(value, value["context"], outer_backend="podman")

    def test_wide_stock_receipt_fits_the_same_held_byte_limit(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            for backend in ("podman", "docker"):
                with self.subTest(lane=lane, backend=backend), tempfile.TemporaryDirectory() as temporary:
                    value = wide_fixture(lane, backend)
                    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()
                    self.assertLessEqual(len(text), 16384)
                    root = Path(temporary)
                    path = root / "kernel-settings-v4.json"
                    path.write_bytes(text + b" " * (16384 - len(text)))
                    path.chmod(0o600)
                    reader.read_kernel_settings_proof(path, root, value["context"], outer_backend=backend)
                    path.write_bytes(path.read_bytes() + b" ")
                    with self.assertRaises(ValueError):
                        reader.read_kernel_settings_proof(path, root, value["context"], outer_backend=backend)

    def test_wire_width_unsigned_engine_pids_fit_and_remain_exact(self):
        value = wide_fixture("debian11-rootful", "docker")
        # Also stress the reader with the deliberately wider synthetic source path
        # used by the Rust publisher probe, without creating an actual socket.
        value["context"]["outer"]["socket_source"] = "/" + "x" * 99 + "/socket"
        for index, row in enumerate(value["continuity"]["rows"]):
            row[1] = row[3] = 2**64 - 1 - index
        self.assertLessEqual(len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()), 16384)
        reader.validate_kernel_settings_proof(value, value["context"], outer_backend="docker")
        value["continuity"]["rows"][0][1] = value["continuity"]["rows"][0][3] = 2**64
        with self.assertRaises(ValueError):
            reader.validate_kernel_settings_proof(value, value["context"], outer_backend="docker")

    def test_final_cutoff_is_strict_with_coherent_elapsed_time(self):
        proof = wide_fixture("debian11-rootless", "docker")
        budget = proof["accounting"]
        self.assertEqual(budget["final_ns"], 21_999_999_999)
        reader.validate_kernel_settings_proof(proof, proof["context"], outer_backend="docker")
        budget["final_ns"] += 1
        budget["elapsed_ns"] += 1
        with self.assertRaises(ValueError):
            reader.validate_kernel_settings_proof(proof, proof["context"], outer_backend="docker")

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

    def test_work_retirements_and_captures_share_caps(self):
        complete = fixture()
        complete["accounting"].update(work_ns=112_000_000_000, elapsed_ns=115_000_000_000)
        reader.validate_kernel_settings_proof(complete, complete["context"], outer_backend="podman")
        for section, key, wrong in (
                ("accounting", "work_ns", 112_000_000_001),
                ("accounting", "final_ns", 22_000_000_001),
                ("retirement", BYTES, 1_339_393),
                ("retirement", STARTED, 1_199_999_999),
                ("retirement", FINISHED, 2_300_000_000)):
            bad = deepcopy(complete)
            row = bad["retirement"][0] if section == "retirement" else bad[section]
            row[key] = wrong
            if key == "work_ns":
                bad["accounting"]["elapsed_ns"] += 1
            self.reject(bad)
        for key, wrong in (("reserved_body_bytes", 524288), ("elapsed_limit_ns", 9_800_000_001),
                           ("actual_body_bytes", 491521), ("started_ns", 1_599_999_999),
                           ("started_ns", 111_100_000_000)):
            bad = deepcopy(complete)
            update_acquisition(bad["acquisition"][1], **{key: wrong})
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
        next_fixture["effect_complete_ns"] = complete["retirement"][0][FINISHED]
        self.reject(complete)

    def test_late_retirements_release_seven_and_eight_namespaces_only(self):
        complete = fixture()
        slots = [item for case in complete["cases"] for item in case["containers"]]
        for field, outer in (("net_namespace", "net"), ("pid_namespace", "pid")):
            prior, original = slots[8]["effect"][field], slots[13]["effect"][field]
            peer = slots[9]["effect"][field]
            for alias in (complete["outer_namespaces"][outer], *(slots[i]["effect"][field] for i in (6, 9, 10, 11, 12))):
                slots[13]["effect"][field] = alias
                self.reject(complete)
            for retired in (7, 8):
                slots[13]["effect"][field] = slots[retired]["effect"][field]
                reader.validate_kernel_settings_proof(complete, complete["context"], outer_backend="podman")
            slots[8]["effect"][field] = slots[7]["effect"][field]
            self.reject(complete)
            slots[8]["effect"][field] = prior
            slots[9]["effect"][field] = prior
            self.reject(complete)
            slots[9]["effect"][field] = peer
            slots[13]["effect"][field] = original
        for retired in (7, 8):
            slots[13]["id"] = slots[retired]["id"]
            update_acquisition(complete["acquisition"][2], joined_ids_sha256=sha256((slots[retired]["id"] + "\n").encode()).hexdigest())
            self.reject(complete)

    def test_retirement_chronology_requires_three_exact_work_transactions(self):
        complete = fixture()
        for records in ([], complete["retirement"][:1], complete["retirement"][:2],
                        complete["retirement"] * 2, complete["retirement"][::-1],
                        [complete["retirement"][0], *complete["retirement"][:0:-1]]):
            self.reject(dict(complete, retirement=records))
        for index in (1, 2):
            for field, wrong in ((CALLS, 8), (CALLS, 54), (BYTES, 223233), (BYTES, 0),
                                 (STARTED, 3_199_999_999), (FINISHED, 3_300_000_000),
                                 (FINISHED, 3_900_000_000), (FINISHED, 4_000_000_000)):
                bad = deepcopy(complete)
                bad["retirement"][index][field] = wrong
                self.reject(bad)
        for slot, time in ((6, 1_000_000_000), (7, 1_600_000_000), (12, 3_000_000_000),
                           (13, 3_850_000_000), (13, 4_000_000_000)):
            bad = deepcopy(complete)
            bad["cases"][slot // 2]["containers"][slot % 2]["effect_complete_ns"] = time
            self.reject(bad)
        complete["retirement"][0][STARTED] = 1_200_000_000
        complete["retirement"][1][STARTED] = 3_200_000_000
        reader.validate_kernel_settings_proof(complete, complete["context"], outer_backend="podman")

    def test_continuity_refuses_missing_reordered_stale_and_duplicate_generation(self):
        complete = fixture()
        rows = complete["continuity"]["rows"]
        for changed in (rows[:1], rows[:-1], [*rows, rows[-1]], rows[::-1], [rows[0], rows[0], *rows[2:]]):
            self.reject(dict(complete, continuity=dict(complete["continuity"], rows=changed)))
        for position, checked_field in ((0, 6), (5, 5)):
            for index, wrong in ((0, 1), (0, True), (1, 0), (1, True), (3, 0), (3, True), (3, 777),
                                 (4, "2026-12-20T04:05:06.123456788Z"), (checked_field, 1),
                                 (checked_field, 5_000_000_001), (checked_field, True)):
                bad = deepcopy(complete)
                bad["continuity"]["rows"][position][index] = wrong
                self.reject(bad)
        bad = deepcopy(complete)
        bad["continuity"]["rows"][-1][1:5] = rows[0][1:5]
        self.reject(bad)
        bad = deepcopy(complete)
        bad["continuity"]["rows"][-1][5] = rows[-2][5]
        self.reject(bad)
        complete["continuity"]["rows"][1][5] = 4_200_000_000
        complete["continuity"]["rows"][-1][5] = 5_000_000_000
        reader.validate_kernel_settings_proof(complete, complete["context"], outer_backend="podman")

    def test_slot_eight_read_and_slot_thirteen_open_require_exact_handoffs(self):
        complete = fixture()
        early = complete["continuity"]["rows"][0]
        early[5] = complete["retirement"][1][FINISHED]
        early[6] = complete["retirement"][2][STARTED]
        complete["continuity"]["slot13_open_ns"] = complete["retirement"][2][FINISHED]
        reader.validate_kernel_settings_proof(complete, complete["context"], outer_backend="podman")
        for field, wrong in ((5, early[5] - 1), (5, early[6]), (6, early[5]), (6, early[6] + 1)):
            bad = deepcopy(complete)
            bad["continuity"]["rows"][0][field] = wrong
            self.reject(bad)
        for wrong in (True, complete["retirement"][2][FINISHED] - 1, 3_900_000_000, 4_000_000_000):
            bad = deepcopy(complete)
            bad["continuity"]["slot13_open_ns"] = wrong
            self.reject(bad)
        for index in range(1, 6):
            bad = deepcopy(complete)
            bad["continuity"]["rows"][index][5] = 4_199_999_999
            self.reject(bad)
        for row in (early[:-1], early[1:], [*early, 0]):
            bad = deepcopy(complete)
            bad["continuity"]["rows"][0] = row
            self.reject(bad)

    def test_started_at_uses_exact_utc_calendar_and_positive_epoch(self):
        for value in (None, 42, "0001-01-01T00:00:00Z", "1969-12-31T23:59:59.999999999Z",
                      "1970-01-01T00:00:00Z", "1970-01-01T00:00:00.000000000Z",
                      "2026-02-29T04:05:06Z", "1900-02-29T04:05:06Z", "2100-02-29T04:05:06Z",
                      "2026-01-01T24:00:00Z", "2026-01-01T00:00:60Z", "2026-13-01T00:00:00Z",
                      "2026-12-32T00:00:00Z", "2026-12-20T04:05:06.Z", "2026-12-20T04:05:06.1234567890Z",
                      "2026-12-20T04:05:06+00:00", "2026-12-20T04:05:06z",
                      "2026-12-20T04:05:06Z\n", "2026-12-20T04:05:06.١Z"):
            bad = fixture()
            row = bad["continuity"]["rows"][0]
            row[2] = row[4] = value
            self.reject(bad)
        for value in ("1970-01-01T00:00:00.000000001Z", "2000-02-29T04:05:06Z", "9999-12-31T23:59:59.9Z"):
            good = fixture()
            row = good["continuity"]["rows"][0]
            row[2] = row[4] = value
            reader.validate_kernel_settings_proof(good, good["context"], outer_backend="podman")
        for digits in range(1, 10):
            good = fixture()
            row = good["continuity"]["rows"][0]
            row[2] = row[4] = "2026-12-20T04:05:06." + "1" * digits + "Z"
            reader.validate_kernel_settings_proof(good, good["context"], outer_backend="podman")
            row[4] = row[4][:-1] + "0Z"
            self.reject(good)

    def test_measured_work_deltas_share_the_same_reserved_ledger(self):
        for backend in ("podman", "docker"):
            extra = 65536 if backend == "docker" else 0
            good = fixture(outer_backend=backend)
            good["continuity"]["bytes"] = [73742, 368710]
            required = 524288 + extra + 3000 + 500 + 600 + 73742 + 368710
            good["accounting"].update(before_cleanup_bytes=required, ordinary_bytes=required + 3000 + extra)
            reader.validate_kernel_settings_proof(good, good["context"], outer_backend=backend)
            for field, wrong in (("continuity", [0, 5]), ("continuity", [73743, 368709]),
                                 ("continuity", [73741, 368711]), ("continuity", [73742, 4]),
                                 ("continuity", 442452), ("continuity", [True, 368710]),
                                 ("continuity", [73742]), ("continuity", [73742, 368710, 0]),
                                 ("retirement", 601), ("ledger", required - 1)):
                bad = deepcopy(good)
                if field == "retirement":
                    bad[field][2][BYTES] = wrong
                elif field == "ledger":
                    bad["accounting"].update(before_cleanup_bytes=wrong, ordinary_bytes=wrong + 3000 + extra)
                else:
                    bad[field]["bytes"] = wrong
                with self.assertRaises(ValueError):
                    reader.validate_kernel_settings_proof(bad, bad["context"], outer_backend=backend)

    def test_last_capture_uses_only_remaining_body_time_and_final_room(self):
        good = fixture()
        update_acquisition(good["acquisition"][0], actual_body_bytes=300000)
        update_acquisition(good["acquisition"][1], reserved_body_bytes=224288, actual_body_bytes=200000)
        update_acquisition(good["acquisition"][2], reserved_body_bytes=24288, max_response_bytes=24288, actual_body_bytes=24288)
        reader.validate_kernel_settings_proof(good, good["context"], outer_backend="podman")
        for field, wrong in (("reserved_body_bytes", 24289), ("max_response_bytes", 131072),
                             ("actual_body_bytes", 24289), ("elapsed_limit_ns", 9_600_000_001),
                             ("started_ns", 111_000_000_000)):
            bad = deepcopy(good)
            update_acquisition(bad["acquisition"][2], **{field: wrong})
            self.reject(bad)
        good["accounting"].update(before_cleanup_bytes=1875926, final_bytes=221226, ordinary_bytes=2097152)
        reader.validate_kernel_settings_proof(good, good["context"], outer_backend="podman")
        good["accounting"].update(before_cleanup_bytes=1875927, final_bytes=221225)
        self.reject(good)

    def test_acquisition_body_count_covers_the_required_response_objects(self):
        reported = fixture()
        update_acquisition(reported["acquisition"][2], actual_body_bytes=1)
        self.reject(reported)

        native_id = "a" * 64
        container = {"Id": native_id, "Image": f"sha256:{native_id}",
                     "State": {"Pid": 1, "StartedAt": "1970-01-01T00:00:01Z"},
                     "NetworkSettings": {"Networks": {"bridge": {"NetworkID": native_id}}}}
        bridge = {"Id": native_id, "Name": "bridge", "Driver": "bridge"}
        for lane, mode, info in (("upstream-rootful", "unknown_with_independent_rootful_context", {}),
                                 ("debian11-rootful", "rootful_observed", {"Rootless": False}),
                                 ("debian11-rootless", "rootless_observed", {"Rootless": True}),
                                 ("upstream-rootless", "rootless_observed", {"Rootless": True})):
            for index, count in enumerate((7, 6, 1)):
                for delta in (-1, 0, 1):
                    with self.subTest(lane=lane, window=index, delta=delta):
                        proof = fixture(lane)
                        context = proof["context"]
                        version = {"ApiVersion": context["acquisition_api"], "Version": context["engine_release"]}
                        required = sum(len(json.dumps(response, separators=(",", ":")).encode())
                                       for response in (version, info, *([container] * count), bridge))
                        update_acquisition(proof["acquisition"][index], actual_body_bytes=required + delta, daemon_mode_evidence=mode)
                        remaining = 524288
                        for capture in proof["acquisition"]:
                            update_acquisition(capture, reserved_body_bytes=remaining, max_response_bytes=min(131072, remaining))
                            remaining -= capture[6]
                        if delta < 0:
                            self.reject(proof, context)
                        else:
                            reader.validate_kernel_settings_proof(proof, context, outer_backend="podman")

    def test_acquisition_timer_is_exact_when_the_shared_allowance_binds(self):
        reported = fixture()
        update_acquisition(reported["acquisition"][2], elapsed_limit_ns=1, elapsed_ns=1)
        self.reject(reported)
        for index, shared_limit in enumerate((10_000_000_000, 9_800_000_000, 9_600_000_000)):
            for delta in (-1, 0, 1):
                with self.subTest(window=index, delta=delta):
                    proof = fixture()
                    update_acquisition(proof["acquisition"][index], elapsed_limit_ns=shared_limit + delta)
                    if delta:
                        self.reject(proof)
                    else:
                        reader.validate_kernel_settings_proof(proof, proof["context"], outer_backend="podman")

    def test_acquisition_work_timer_allows_the_full_measured_sampling_interval(self):
        # The Work timer sample can coincide with the recorded start or end.
        for index, upper in enumerate((10_000_000_000, 8_000_000_000, 7_000_000_000)):
            lower = upper - 200_000_000
            for limit, valid in ((lower - 1, False), (lower, True), (lower + 1, True),
                                 (upper - 1, True), (upper, True), (upper + 1, False)):
                with self.subTest(window=index, limit=limit):
                    proof = wide_fixture("debian11-rootful", "docker")
                    update_acquisition(proof["acquisition"][index], elapsed_limit_ns=limit)
                    if valid:
                        reader.validate_kernel_settings_proof(proof, proof["context"], outer_backend="docker")
                    else:
                        with self.assertRaises(ValueError):
                            reader.validate_kernel_settings_proof(proof, proof["context"], outer_backend="docker")

    def test_one_nanosecond_limit_is_valid_for_a_one_nanosecond_remainder(self):
        proof = fixture()
        a, b, c = proof["acquisition"]
        update_acquisition(a, elapsed_ns=4_000_000_000)
        update_acquisition(b, started_ns=7_000_000_000, elapsed_limit_ns=6_000_000_000, elapsed_ns=5_999_999_999)
        update_acquisition(c, started_ns=14_000_000_000, elapsed_limit_ns=1, elapsed_ns=1)
        proof["retirement"][0][STARTED:] = [5_000_000_000, 5_400_000_000]
        proof["retirement"][1][STARTED:] = [13_000_000_000, 13_400_000_000]
        proof["retirement"][2][STARTED:] = [13_700_000_000, 13_800_000_000]
        slots = [item for case in proof["cases"] for item in case["containers"]]
        for item in slots[7:13]:
            item["effect_complete_ns"] += 4_000_000_000
        slots[13]["effect_complete_ns"] = 13_950_000_000
        early, *late = proof["continuity"]["rows"]
        early[5:] = [13_500_000_000, 13_600_000_000]
        for row in late:
            row[5] += 10_000_000_000
        proof["continuity"]["slot13_open_ns"] = 13_900_000_000
        proof["accounting"].update(work_ns=15_000_000_000, elapsed_ns=18_000_000_000)
        reader.validate_kernel_settings_proof(proof, proof["context"], outer_backend="podman")
        update_acquisition(c, elapsed_limit_ns=2)
        self.reject(proof)
        update_acquisition(c, elapsed_limit_ns=1)
        update_acquisition(b, elapsed_ns=6_000_000_000)
        self.reject(proof)

    def test_saturated_old_partition_and_unreachable_request_counts_refuse(self):
        for counts in ((6, 2, 6), (7, 7), (7, 7, 0), (7, 1, 6), (7, 6, 1, 1)):
            bad = fixture()
            original = bad["acquisition"]
            bad["acquisition"] = [list(original[index % 3]) for index in range(len(counts))]
            for count, record in zip(counts, bad["acquisition"], strict=True):
                update_acquisition(record, selected_ids=count, actual_requests=count + 3, actual_expansions=count + 1)
            self.reject(bad)
        for index, requests in ((0, 9), (1, 10), (2, 3), (2, 5)):
            bad = fixture()
            update_acquisition(bad["acquisition"][index], actual_requests=requests)
            self.reject(bad)
        for key, wrong in (("reserved_calls", (15, 11, 6)), ("actual_expansions", (7, 7, 2))):
            bad = fixture()
            for record, value in zip(bad["acquisition"], wrong, strict=True):
                update_acquisition(record, **{key: value})
            self.reject(bad)

    def test_acquired_ids_and_bridge_bind_the_exact_ordered_fixtures(self):
        for index, roster in enumerate((range(1, 8), range(8, 14), (14,))):
            for operation in ("missing", "extra", "duplicate", "moved", "substituted"):
                if len(roster) == 1 and operation == "moved":
                    continue
                bad = fixture()
                numbers = list(roster)
                if operation == "missing":
                    numbers.pop()
                elif operation == "extra":
                    numbers.append(99)
                elif operation == "duplicate":
                    numbers.append(numbers[0])
                elif operation == "moved":
                    numbers.reverse()
                else:
                    numbers[0] = 8 if index == 0 else 1
                wrong = "".join(f"{number:064x}\n" for number in numbers).encode()
                update_acquisition(bad["acquisition"][index], joined_ids_sha256=sha256(wrong).hexdigest())
                self.reject(bad)
        for bridge_id in (None, "bridge", "A" * 64, "b" * 64):
            for index in range(3):
                bad = fixture()
                update_acquisition(bad["acquisition"][index], bridge_id=bridge_id)
                self.reject(bad)
        bad = fixture()
        for acquired in bad["acquisition"]:
            update_acquisition(acquired, bridge_id="b" * 64)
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
        for section in ("context", "borrowed_image", "cleanup", "accounting", "continuity", "acquisition_limits"):
            for field in fixture()[section]:
                bad = fixture()
                bad[section][field] = SECRET
                self.reject(bad)
        for field, value in (("schema_version", True), ("schema_version", 2), ("schema_version", 3),
                             ("contract", "kernel-settings-v2"), ("contract", "kernel-settings-v3"),
                             ("scope", "cartesian_and_general_security_effects"),
                             ("capability_admission", ["SecurityOptions"]), ("catalogue_admission", 0)):
            bad = fixture()
            bad[field] = value
            self.reject(bad)

    def test_numeric_budgets_times_and_decoder_claims_fail_closed(self):
        for section, changes in (
            ("acquisition", {"selected_ids": (5, True), "api": ("1.41", "1.56"), "actual_requests": (7, 17, True),
                             "actual_body_bytes": (0, 524289, True), "reserved_calls": (15, 17), "reserved_body_bytes": (524287, 524289)}),
            ("acquisition_limits", {"decoded": ("configured_only", "missing_security", "missing_sysctls")}),
            ("accounting", {"ordinary_calls": (211, 221, True), "ordinary_bytes": (524288, 2097153, True), "cleanup_calls": (53, 55, 63, True),
                            "cleanup_bytes": (0, 1339393, True), "work_ns": (0, 112000000001, True),
                            "cleanup_ns": (0, 46000000001, True), "final_ns": (0, 22000000001, True),
                            "elapsed_ns": (0, 5999999999, 180000000001, True)})):
            for field, values in changes.items():
                for value in values:
                    bad = fixture()
                    if section == "acquisition":
                        update_acquisition(bad[section][0], **{field: value})
                    else:
                        bad[section][field] = value
                    self.reject(bad)

    def test_wire_arrays_refuse_relabelled_objects_and_incomplete_rows(self):
        complete = fixture()
        for index in range(3):
            row = complete["acquisition"][index]
            swapped = list(row)
            swapped[4], swapped[6] = swapped[6], swapped[4]
            for wrong in (dict(zip(ACQUISITION_FIELDS, row, strict=True)), row[:-1], [*row, 0],
                          swapped, list(reversed(row)), SECRET):
                bad = deepcopy(complete)
                bad["acquisition"][index] = wrong
                self.reject(bad)
        for index, row in enumerate(complete["retirement"]):
            for wrong in (dict(zip(("calls", "bytes", "started_ns", "finished_ns"), row, strict=True)),
                          row[:-1], [*row, 0]):
                bad = deepcopy(complete)
                bad["retirement"][index] = wrong
                self.reject(bad)

    def test_private_custody_rejects_unsafe_files_and_corrupted_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "kernel-settings-v4.json"
            value = fixture()
            text = json.dumps(value, separators=(",", ":"))

            def save(payload=text):
                path.write_text(payload)
                path.chmod(0o600)

            def read():
                return reader.read_kernel_settings_proof(path, root, value["context"], outer_backend="podman")

            save()
            self.assertFalse(read()["catalogue_admission"])
            for payload in ("", "{", "[]", "x" * 16385, text + SECRET,
                            text.replace('"schema_version":4', '"schema_version":4,"schema_version":4'),
                            text.replace('"parent_nnp":1', '"parent_nnp":NaN'), text.replace('"parent_nnp":1', '"parent_nnp":Infinity')):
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
            old_path = root / "kernel-settings-v3.json"
            old_path.write_text(text)
            old_path.chmod(0o600)
            with self.assertRaises(ValueError):
                reader.read_kernel_settings_proof(old_path, root, value["context"], outer_backend="podman")
            old = deepcopy(value)
            old.update(schema_version=3, contract="kernel-settings-v3")
            old["acquisition"] = [dict(zip(ACQUISITION_FIELDS, row, strict=True)) for row in old["acquisition"]]
            old["retirement"] = [dict(zip(("calls", "bytes", "started_ns", "finished_ns"), row, strict=True))
                                 for row in old["retirement"][:2]]
            early, carry, *late = old["continuity"]["rows"]
            old["continuity"] = {"bytes": 6000, "rows": [carry[1:], [*early[1:5], 4_308_000_000],
                                                        *(row[1:] for row in late)]}
            old["accounting"].update(ordinary_calls=211, before_cleanup_calls=208, cleanup_calls=63)
            save(json.dumps(old, separators=(",", ":")))
            with self.assertRaises(ValueError):
                read()
            old.update(schema_version=4, contract="kernel-settings-v4")
            save(json.dumps(old, separators=(",", ":")))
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
            text = json.dumps(value, separators=(",", ":"))
            path = root / "kernel-settings-v4.json"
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
            result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/native_kernel_settings_proof.py"), *arguments],
                                    env={**os.environ, "NATIVE_OUTER_ENGINE": "podman"},
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
            arguments[1] = SECRET
            result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/native_kernel_settings_proof.py"), *arguments],
                                    env={**os.environ, "NATIVE_OUTER_ENGINE": "podman"},
                                    text=True, capture_output=True, timeout=5, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr.strip(), "invalid private kernel settings proof")


if __name__ == "__main__":
    unittest.main()
