"""Independent logging private-proof semantics/custody; no native logging run."""
from copy import deepcopy
from base64 import urlsafe_b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import native_logging_proof as reader
from test_native_external_network_proof import fixture as context_fixture

LANES = ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless")
PROGRAM = 'test "$$" = 1 || exit 61; printf "%s\\n" "$1"'
NONE_ERROR = "Error response from daemon: configured logging driver does not support reading\n"


def encoded_clock(offset):
    return urlsafe_b64encode((offset << 6).to_bytes(3, "big")).decode("ascii")[:3]


def inverted_clock_fixture(lane="debian11-rootful", *, outer_backend="podman"):
    proof = fixture(lane, outer_backend=outer_backend)
    parts = []
    for slot, item in enumerate(proof["containers"]):
        state = item.get("after", item)
        offset = slot * 200
        seconds, milliseconds = divmod(offset, 1000)
        prefix = f"2026-01-01T00:00:{seconds:02d}."
        state["started_at"] = f"{prefix}{milliseconds + 3:03d}000001Z"
        state["finished_at"] = f"{prefix}{milliseconds + 1:03d}999999Z"
        parts.append(encoded_clock(offset) + encoded_clock(offset + 4))
    proof["start_ms"] = [1767225600000, "".join(parts)]
    return proof


def compact_test_digest(ident, name, owner, image, frame):
    expected_identity = [ident, "/" + name, owner, image]
    fields = ["dockerlens-logging-identity-v1", ident, expected_identity, expected_identity, frame]
    return sha256(json.dumps(fields, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def fixture(lane="upstream-rootful", *, outer_backend="podman"):
    context = deepcopy(context_fixture(lane)["context"])
    context["fixture_image"] = "docker.io/library/busybox:1.37.0@sha256:" + "b" * 64
    image = "sha256:" + "d" * 64
    records = []
    for i, (driver, role) in enumerate((d, r) for d in ("json-file", "local", "none") for r in ("oracle", "rendered")):
        ident = f"{i + 1:064x}"
        token = f"dockerlens-log-v1:{context['run_id']}:{driver}:{role}"
        config = {"Type": driver, "Config": {"max-size": "1m"} if driver == "json-file" else {}}
        before = {"log_config": deepcopy(config), "cmd": ["sh", "-c", PROGRAM, "dl-log", token], "tty": False,
                  "entrypoint": "empty_inherited", "init": "not_inserted", "status": "created", "pid": 0, "running": False,
                  "exit": 0, "oom": False, "restarts": 0, "error_empty": True,
                  "started_at": "0001-01-01T00:00:00Z", "finished_at": "0001-01-01T00:00:00Z"}
        after = deepcopy(before)
        after.update(status="exited", started_at="2026-09-01T10:00:01.000000001Z", finished_at="2026-09-01T10:00:01.100000001Z")
        raw = NONE_ERROR if driver == "none" else token + "\n"
        status = 1 if driver == "none" else 0
        frame = raw + f"\nDOCKERLENS_LOG_EXIT:{status}\n"
        read = {"target": ident, "argv": ["logs", "--tail", "1", "--timestamps=false", ident], "status": status,
                "raw": raw, "raw_sha256": sha256(raw.encode()).hexdigest(), "frame": frame, "frame_sha256": sha256(frame.encode()).hexdigest()}
        records.append({"driver": driver, "role": role, "id": ident, "name": f"dl-log-{context['run_id']}-{driver}-{role}",
                        "owner": context["run_id"], "image_id": image, "wire": "independent_cli" if role == "oracle" else "literal_rendered",
                        "requested": config, "before": before, "after": after, "wait_exit": 0, "read": read, "cleanup": "absent"})
    for i, (case, role, requested) in enumerate((
        ("json-file-omitted", "oracle", None), ("json-file-omitted", "rendered", None),
        ("json-file-empty", "rendered", {}), ("json-file-64k", "rendered", {"max-size": "64k"}),
        ("json-file-1g", "rendered", {"max-size": "1g"}),
    ), start=7):
        token = f"dockerlens-log-v1:{context['run_id']}:{case}:{role}"
        frame = token + "\n\nDOCKERLENS_LOG_EXIT:0\n"
        effective = {"Type": "json-file", "Config": {} if requested is None else requested}
        ident = f"{i:064x}"
        name = f"dl-log-{context['run_id']}-{case}-{role}"
        records.append({"case": case, "role": role, "id": ident, "name": name,
                        "wire": "independent_cli" if role == "oracle" else "literal_rendered",
                        "requested": None if requested is None else effective,
                        "created": deepcopy(effective), "exited": deepcopy(effective),
                        "started_at": "2026-09-01T10:00:01.000000001Z",
                        "finished_at": "2026-09-01T10:00:01.100000001Z",
                        "frame": frame,
                        "bound_sha256": compact_test_digest(ident, name, context["run_id"], image, frame),
                        "wait_exit": 0, "cleanup": "absent"})
    extra = {"podman": 0, "docker": 65536}[outer_backend]
    delta = 1 if outer_backend == "docker" else 0
    calls = (10 if lane.startswith("debian11-") else 9) + delta
    context_bytes = 80000 + extra
    slot_bytes = [6000, 10000] * 4 + [10000] * 3
    health_bytes = 5000
    before_bytes = context_bytes + sum(slot_bytes) + health_bytes
    final_bytes = 5000 + extra
    return {"schema_version": 2, "contract": "logging-v2", "capability_admission": [], "catalogue_admission": False,
            "scope": "json_file_omitted_empty_k_m_g_and_local_none_canary", "default_driver": "json-file", "context": context, "outer_backend": outer_backend,
            "borrowed_image": {"id": image, "identity": "unchanged", "removal": "not_owned"}, "containers": records,
            "daemon_health": "version_matches_after_controls",
            "accounting": {"context_calls": calls, "context_bytes": context_bytes, "slot_calls": [7] * 11, "slot_bytes": slot_bytes,
                           "daemon_health_calls": 1, "daemon_health_bytes": health_bytes, "before_cleanup_calls": calls + 78,
                           "before_cleanup_bytes": before_bytes, "ordinary_calls": calls + 80 + delta, "ordinary_bytes": before_bytes + final_bytes,
                           "cleanup_calls": 99, "cleanup_bytes": 120000, "final_readback_calls": 2 + delta, "final_readback_bytes": final_bytes,
                           "reservation": {"slot_byte_limits": [193564, 322616] * 4 + [322616] * 3,
                                           "cleanup_calls": 99, "cleanup_bytes": 1013760, "final_calls": 2 + delta, "final_bytes": 147484 + extra,
                                           "byte_scope": "captured_stdout_stderr_not_wire"},
                           "deadline_seconds": 180, "cleanup_reserve_seconds": 46, "ordinary_elapsed_ns": 5_000_000_000,
                           "cleanup_elapsed_ns": 2_000_000_000, "elapsed_ns": 8_000_000_000,
                           "initial_context_acquisition": {"max_requests": 16, "max_total_bytes": 2097152, "max_elapsed_seconds": 15,
                                                           "accounting": "separate_existing_bound"}},
            "cleanup": {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False}}


def bind_context(proof, context):
    proof = deepcopy(proof)
    proof["context"] = deepcopy(context)
    for item in proof["containers"]:
        if "case" in item:
            case, role = item["case"], item["role"]
            item["name"] = f"dl-log-{context['run_id']}-{case}-{role}"
            item["frame"] = f"dockerlens-log-v1:{context['run_id']}:{case}:{role}\n\nDOCKERLENS_LOG_EXIT:0\n"
            continue
        token = f"dockerlens-log-v1:{context['run_id']}:{item['driver']}:{item['role']}"
        item["owner"] = context["run_id"]
        item["name"] = f"dl-log-{context['run_id']}-{item['driver']}-{item['role']}"
        for stage in ("before", "after"):
            item[stage]["cmd"][-1] = token
        value = item["read"]
        value["raw"] = NONE_ERROR if item["driver"] == "none" else token + "\n"
        value["frame"] = value["raw"] + f"\nDOCKERLENS_LOG_EXIT:{value['status']}\n"
    rebind(proof)
    return proof


def rebind(proof):
    for record in proof["containers"]:
        if "case" in record:
            record["bound_sha256"] = compact_test_digest(
                record["id"], record["name"], proof["context"]["run_id"],
                proof["borrowed_image"]["id"], record["frame"])
            continue
        read = record["read"]
        read["raw_sha256"] = sha256(read["raw"].encode()).hexdigest()
        read["frame_sha256"] = sha256(read["frame"].encode()).hexdigest()


def read_mutation(proof, index, raw, status):
    value = proof["containers"][index]["read"]
    value.update(raw=raw, status=status, frame=raw + f"\nDOCKERLENS_LOG_EXIT:{status}\n")


def mutations():
    return {
        "missing": lambda p: p["containers"].pop(),
        "duplicate": lambda p: p["containers"].__setitem__(1, deepcopy(p["containers"][0])),
        "role-swap": lambda p: p["containers"].__setitem__(slice(0, 2), list(reversed(p["containers"][:2]))),
        "driver": lambda p: p["containers"][0].update(driver="syslog"),
        "missing-driver": lambda p: p["containers"][0]["requested"].pop("Type"),
        "default-driver": lambda p: p.update(default_driver="local"),
        "omission-as-empty": lambda p: p["containers"][6].update(requested={"Type": "json-file", "Config": {}}),
        "empty-as-omitted": lambda p: p["containers"][8].update(requested=None),
        "retention-k": lambda p: p["containers"][9]["exited"]["Config"].update({"max-size": "65536"}),
        "retention-g": lambda p: p["containers"][10]["created"]["Config"].update({"max-size": "1G"}),
        "added-case-forged-frame": lambda p: p["containers"][10].update(frame="private-canary\n\nDOCKERLENS_LOG_EXIT:0\n"),
        "max-size": lambda p: p["containers"][0]["requested"]["Config"].update({"max-size": "10m"}),
        "unit": lambda p: p["containers"][0]["before"]["log_config"]["Config"].update({"max-size": "1M"}),
        "effective-options": lambda p: p["containers"][0]["after"]["log_config"]["Config"].update({"max-file": "3"}),
        "local-options": lambda p: p["containers"][2]["requested"]["Config"].update({"max-size": "1m"}),
        "none-options": lambda p: p["containers"][4]["after"]["log_config"]["Config"].update({"compress": "false"}),
        "nil-config": lambda p: p["containers"][2]["before"]["log_config"].update(Config=None),
        "wrong-image": lambda p: p["containers"][0].update(image_id="sha256:" + "e" * 64),
        "wrong-owner": lambda p: p["containers"][0].update(owner="Other001"),
        "outer-cid": lambda p: p["containers"][0].update(id=p["context"]["outer"]["id"]),
        "read-other-cid": lambda p: p["containers"][0]["read"].update(target=p["containers"][1]["id"]),
        "read-argv": lambda p: p["containers"][0]["read"]["argv"].__setitem__(2, "2"),
        "program": lambda p: p["containers"][0]["before"]["cmd"].__setitem__(2, "printf wrong"),
        "tty": lambda p: p["containers"][0]["after"].update(tty=True),
        "wait": lambda p: p["containers"][0].update(wait_exit=1),
        "wait-bool": lambda p: p["containers"][0].update(wait_exit=False),
        "never-started": lambda p: p["containers"][0]["after"].update(started_at="0001-01-01T00:00:00Z"),
        "oom": lambda p: p["containers"][0]["after"].update(oom=True),
        "restart": lambda p: p["containers"][0]["after"].update(restarts=1),
        "live-pid0": lambda p: p["containers"][0]["after"].update(running=True, status="running"),
        "none-empty-success": lambda p: read_mutation(p, 4, "", 0),
        "none-empty-failure": lambda p: read_mutation(p, 4, "", 1),
        "none-canary": lambda p: read_mutation(p, 4, "dockerlens-log-v1:RunA1234:none:oracle\n", 0),
        "none-permission": lambda p: read_mutation(p, 4, "permission denied\n", 1),
        "none404": lambda p: read_mutation(p, 4, "Error response from daemon: No such container\n", 1),
        "none-timeout": lambda p: read_mutation(p, 4, NONE_ERROR, 124),
        "none-cancel": lambda p: read_mutation(p, 4, NONE_ERROR, 130),
        "none-extra": lambda p: read_mutation(p, 4, NONE_ERROR + "private suffix\n", 1),
        "canary-rebound": lambda p: read_mutation(p, 0, "wrong-canary\n", 0),
        "empty-success": lambda p: read_mutation(p, 2, "", 0),
        "readable-refusal": lambda p: read_mutation(p, 2, NONE_ERROR, 1),
        "truncated-lf": lambda p: read_mutation(p, 0, p["containers"][0]["read"]["raw"].rstrip("\n"), 0),
        "extra-lf": lambda p: read_mutation(p, 0, p["containers"][0]["read"]["raw"] + "\n", 0),
        "injected-delimiter": lambda p: read_mutation(p, 0, p["containers"][0]["read"]["raw"] + "\nDOCKERLENS_LOG_EXIT:0\n", 0),
        "trailing-frame": lambda p: p["containers"][0]["read"].update(frame=p["containers"][0]["read"]["frame"] + "trailing"),
        "candidate": lambda p: p["context"].update(candidate_sha="e" * 40),
        "api": lambda p: p["context"].update(acquisition_api="1.56"),
        "mode": lambda p: p["context"].update(mode="rootless"),
        "uid": lambda p: p["context"].update(daemon_uid=1),
        "backend": lambda p: p.update(outer_backend="docker"),
        "calls": lambda p: p["accounting"].update(ordinary_calls=0),
        "slot-calls": lambda p: p["accounting"].update(slot_calls=[7] * 10),
        "ctx-bytes": lambda p: p["accounting"].update(context_bytes=400000),
        "slot-bytes": lambda p: p["accounting"]["slot_bytes"].__setitem__(0, 193565),
        "wire-claim": lambda p: p["accounting"]["reservation"].update(byte_scope="total_wire_bytes"),
        "reserve": lambda p: p["accounting"]["reservation"].update(final_bytes=0),
        "counter-bool": lambda p: p["accounting"].update(cleanup_calls=True),
        "work-cutoff": lambda p: p["accounting"].update(ordinary_elapsed_ns=134000000001),
        "cleanup-time": lambda p: p["accounting"].update(cleanup_elapsed_ns=46000000001),
        "cleanup-uncertain": lambda p: p["cleanup"].update(uncertain=True),
        "borrowed-delete": lambda p: p["borrowed_image"].update(removal="deleted"),
        "admission": lambda p: p.update(capability_admission=["LogConfig"]),
        "unknown-key": lambda p: p.update(PRIVATE_LOGGING_CANARY="PRIVATE_LOGGING_CANARY"),
    }


class LoggingProofTests(unittest.TestCase):
    def test_all_profiles_backends_and_debian_release_variants_with_exact_eleven_controls(self):
        for lane in LANES:
            for backend in ("podman", "docker"):
                proof = fixture(lane, outer_backend=backend)
                with self.subTest(lane=lane, backend=backend):
                    self.assertEqual(reader.validate_logging_proof(proof, deepcopy(proof["context"]), outer_backend=backend),
                                     {"contract": "logging-v2", "capability_admission": [], "catalogue_admission": False})
                    self.assertLess(len(json.dumps(proof, separators=(",", ":")).encode()), 16384)
                    if lane.startswith("debian11-"):
                        proof["context"]["engine_release"] = "20.10.5"
                        reader.validate_logging_proof(proof, deepcopy(proof["context"]), outer_backend=backend)

    def test_inverted_timestamps_require_each_measured_start_window_on_exact_debian_rootful(self):
        for backend in ("podman", "docker"):
            proof = inverted_clock_fixture(outer_backend=backend)
            for release in ("20.10.5+dfsg1", "20.10.5"):
                proof["context"]["engine_release"] = release
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    leaf = root / "logging-v2.json"
                    leaf.write_text(json.dumps(proof, separators=(",", ":")))
                    leaf.chmod(0o600)
                    self.assertEqual(reader.read_logging_proof(leaf, root, proof["context"], outer_backend=backend),
                                     {"contract": "logging-v2", "capability_admission": [], "catalogue_admission": False})

        proof = inverted_clock_fixture()
        tests = {
            "missing windows": lambda p: p.pop("start_ms"),
            "empty windows": lambda p: p["start_ms"].__setitem__(1, "." * 66),
            "unknown digit": lambda p: p["start_ms"].__setitem__(1, "!" + p["start_ms"][1][1:]),
            "boolean anchor": lambda p: p["start_ms"].__setitem__(0, True),
            "oversized anchor": lambda p: p["start_ms"].__setitem__(0, 2**64),
            "shifted anchor": lambda p: p["start_ms"].__setitem__(0, p["start_ms"][0] + 3),
            "unanchored origin": lambda p: p["start_ms"].__setitem__(1, encoded_clock(1) + p["start_ms"][1][3:]),
            "duplicate bracket": lambda p: p["start_ms"].__setitem__(1, p["start_ms"][1][:6] * 2 + p["start_ms"][1][12:]),
            "over work budget": lambda p: p["start_ms"].__setitem__(1, p["start_ms"][1][:-3] + encoded_clock(134001)),
            "extent beyond measured ordinary work": lambda p: p["accounting"].update(
                ordinary_elapsed_ns=2_003_999_999),
            "finish before lower": lambda p: p["containers"][0]["after"].update(finished_at="2025-12-31T23:59:59.999999999Z"),
            "start after upper": lambda p: p["containers"][10].update(started_at="2026-01-01T00:00:02.004000001Z"),
            "finish zero": lambda p: p["containers"][0]["after"].update(finished_at="1970-01-01T00:00:00Z"),
            "unnecessary bracket": lambda p: p["containers"][0]["after"].update(finished_at="2026-01-01T00:00:00.004Z"),
            "nonterminal PID0": lambda p: p["containers"][0]["after"].update(status="created"),
            "nonzero wait": lambda p: p["containers"][10].update(wait_exit=1),
            "cleanup uncertainty": lambda p: p["cleanup"].update(uncertain=True),
        }
        for name, mutate in tests.items():
            with self.subTest(name=name):
                altered = deepcopy(proof)
                mutate(altered)
                with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                    reader.validate_logging_proof(altered, proof["context"], outer_backend="podman")
        proof["accounting"]["ordinary_elapsed_ns"] = 2_004_000_000
        reader.validate_logging_proof(proof, proof["context"], outer_backend="podman")
        for lane in LANES[1:]:
            with self.subTest(lane=lane):
                altered = inverted_clock_fixture(lane)
                with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                    reader.validate_logging_proof(altered, altered["context"], outer_backend="podman")

    def test_held_compact_records_bind_ids_and_image_to_the_observations(self):
        for lane in LANES:
            for backend in ("podman", "docker"):
                with self.subTest(lane=lane, backend=backend), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    path = root / "logging-v2.json"
                    proof = fixture(lane, outer_backend=backend)
                    context = proof["context"]

                    def held(candidate):
                        path.write_text(json.dumps(candidate, separators=(",", ":")))
                        path.chmod(0o600)
                        return reader.read_logging_proof(path, root, context, outer_backend=backend)

                    self.assertEqual(held(proof)["contract"], "logging-v2")
                    for first, second in ((0, 1), (6, 7)):
                        changed = deepcopy(proof)
                        left, right = changed["containers"][first], changed["containers"][second]
                        left["id"], right["id"] = right["id"], left["id"]
                        with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                            held(changed)
                    changed = deepcopy(proof)
                    left, right = changed["containers"][6:8]
                    for key in ("id", "bound_sha256"):
                        left[key], right[key] = right[key], left[key]
                    with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                        held(changed)
                    changed = deepcopy(proof)
                    changed["containers"][8]["id"] = "9" * 64
                    with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                        held(changed)
                    changed = deepcopy(proof)
                    fresh_image = "sha256:" + "e" * 64
                    changed["borrowed_image"]["id"] = fresh_image
                    for record in changed["containers"][:6]:
                        record["image_id"] = fresh_image
                    with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                        held(changed)
                    changed = deepcopy(proof)
                    compact = changed["containers"][8]
                    compact.pop("bound_sha256")
                    compact["frame_sha256"] = sha256(compact["frame"].encode()).hexdigest()
                    with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                        held(changed)

    def test_rebound_hashes_never_legitimize_false_semantics(self):
        original = fixture()
        for name, mutate in mutations().items():
            with self.subTest(name=name):
                proof = deepcopy(original); mutate(proof); rebind(proof)
                with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                    reader.validate_logging_proof(proof, original["context"], outer_backend="podman")

    def test_independent_budget_arithmetic_and_measured_cleanup_final_guard(self):
        self.assertEqual(99 * 10240, 1013760)
        self.assertEqual([9 + 80, 10 + 80, 10 + 80 + 1, 11 + 80 + 1], [89, 90, 91, 92])
        self.assertEqual([89 + 99, 90 + 99, 91 + 99, 92 + 99], [188, 189, 190, 191])
        for backend, final_bound in (("podman", 147484), ("docker", 213020)):
            with self.subTest(backend=backend):
                proof = fixture(outer_backend=backend)
                a = proof["accounting"]
                a["slot_bytes"] = [140000] * 11
                a["final_readback_bytes"] = final_bound
                a["cleanup_bytes"] = 1013760
                a["before_cleanup_bytes"] = 2097152 - final_bound
                a["context_bytes"] = a["before_cleanup_bytes"] - sum(a["slot_bytes"]) - a["daemon_health_bytes"]
                a["ordinary_bytes"] = 2097152
                reader.validate_logging_proof(proof, proof["context"], outer_backend=backend)

                # Keep the totals consistent and actual final use small, but
                # leave one byte too little for the full final envelope.
                a["context_bytes"] += 1
                a["before_cleanup_bytes"] += 1
                a["final_readback_bytes"] -= 1
                with self.assertRaises(ValueError):
                    reader.validate_logging_proof(proof, proof["context"], outer_backend=backend)

    def test_private_held_reader_rejects_malformed_oversized_and_custody_substitutions(self):
        for fault in ("valid", "duplicate", "malformed", "oversize", "mode", "directory-mode", "symlink", "hardlink", "fifo"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); root.chmod(0o700); proof = fixture()
                path = root / "logging-v2.json"; path.write_text(json.dumps(proof, separators=(",", ":"))); path.chmod(0o600)
                if fault == "duplicate": path.write_text('{"schema_version":1,"schema_version":1}')
                elif fault == "malformed": path.write_text("{")
                elif fault == "oversize": path.write_text("x" * 16385)
                elif fault == "mode": path.chmod(0o644)
                elif fault == "directory-mode": root.chmod(0o755)
                elif fault == "symlink": path.rename(root / "original"); path.symlink_to(root / "original")
                elif fault == "hardlink": os.link(path, root / "alias")
                elif fault == "fifo": path.unlink(); os.mkfifo(path, 0o600)
                if fault == "valid":
                    self.assertEqual(reader.read_logging_proof(path, root, proof["context"], outer_backend="podman"), {"contract": "logging-v2", "capability_admission": [], "catalogue_admission": False})
                else:
                    with self.assertRaisesRegex(ValueError, "invalid private logging proof"):
                        reader.read_logging_proof(path, root, proof["context"], outer_backend="podman")
        for swap_directory in (False, True):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "capture"; root.mkdir(mode=0o700); proof = fixture()
                path = root / "logging-v2.json"; path.write_text(json.dumps(proof, separators=(",", ":"))); path.chmod(0o600)
                real = os.read
                def swap(fd, limit):
                    data = real(fd, limit)
                    if swap_directory: root.rename(root.with_name("old")); root.mkdir(mode=0o700)
                    else: path.unlink()
                    path.write_text(json.dumps(proof, separators=(",", ":"))); path.chmod(0o600)
                    return data
                with patch("native_network_attachment_proof.os.read", side_effect=swap), self.assertRaises(ValueError):
                    reader.read_logging_proof(path, root, proof["context"], outer_backend="podman")


if __name__ == "__main__": unittest.main()
