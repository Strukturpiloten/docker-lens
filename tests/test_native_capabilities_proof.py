"""Independent eleven-control proof semantics and custody; no native execution."""
from copy import deepcopy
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
import native_capabilities_proof as reader
from test_native_external_network_proof import fixture as context_fixture
LANES = ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless")
ROLES = ("default-cli", "add-cli", "add-rendered", "drop-cli", "drop-rendered", "both-cli", "both-rendered", "drop-all-cli", "netbind-only-cli", "all-cli", "all-minus-sysadmin-cli")
CONFIGS = ((None, []), (["NET_BIND_SERVICE"], []), (["NET_BIND_SERVICE"], None), ([], ["SYS_ADMIN"]), (None, ["SYS_ADMIN"]), (["NET_BIND_SERVICE"], ["SYS_ADMIN"]), (["NET_BIND_SERVICE"], ["SYS_ADMIN"]), (None, ["ALL"]), (["NET_BIND_SERVICE"], ["ALL"]), (["ALL"], []), (["ALL"], ["SYS_ADMIN"]))
ZERO = "0001-01-01T00:00:00Z"
RETIRED = (1, 2, 3, 4)
TERMINAL = (0, 5, 6, 7, 8, 9, 10)


def packet(raw):
    return {"raw": raw, "sha256": sha256(raw.encode()).hexdigest()}


def report(index, effective):
    # Literal UAPI bit10 / bit21 masks, independent of all production parsing.
    context = f"1 {1000+index} 42 {2000+index} user:[{3000+index}] user:[{3000+index}] held_current_pid1 sleep\nuid 0 0 0 0\nCapInh 0000000000000000\nCapPrm {effective:016x}\nCapEff {effective:016x}\nCapBnd {effective:016x}\nCapAmb 0000000000000000\n"
    return packet(f"named-capabilities-v1\nhostname {index+1:012x}\nbefore " + context + "after " + context)


def removal(index, record, start):
    owned = [200, record["id"], "/" + record["name"], record["created"]["config_image"], record["owner"], 1500]
    return {"slot": index, "started_ns": start, "finished_ns": start + 40_000_000,
            "name_lookup": owned, "id_lookup": owned.copy(), "delete": [204, 100],
            "id_absence": [404, 100], "name_absence": [404, 100]}


def fixture(lane="upstream-rootful", *, outer_backend="podman"):
    c = deepcopy(context_fixture(lane)["context"])
    c["fixture_image"] = "docker.io/library/busybox:1.37.0@sha256:" + "b" * 64
    image = "sha256:" + "d" * 64
    masks = (1025, 1025, 1025, 1025, 1025, 1025, 1025, 0, 1024, 2098177, 1025)
    records = []
    for i, (role, caps, mask) in enumerate(zip(ROLES, CONFIGS, masks)):
        name = f"dl-cap-{c['run_id']}-{role}"
        created = {"id": f"{i+1:012x}" + "0"*52, "name": "/" + name, "image": image, "config_image": c["fixture_image"], "owner": c["run_id"], "hostname": f"{i+1:012x}", "cmd": ["sleep", "180"], "entrypoint": None, "user": "", "init": None, "running": False, "pid": 0, "started_at": ZERO, "finished_at": ZERO, "oom": False, "exit": 0, "status": "created", "restarts": 0, "error": "", "restarting": False, "paused": False, "dead": False, "privileged": False, "cap_add": deepcopy(caps[0]), "cap_drop": deepcopy(caps[1]), "mounts": [], "devices": [], "ports": {}}
        running = deepcopy(created)
        running.update(running=True, pid=100+i, started_at="2026-09-01T10:00:01.000000000Z", status="running")
        started = (i + 1) * 100_000_000 + (500_000_000 if i >= 7 else 0)
        records.append({"role": role, "id": created["id"], "name": name, "owner": c["run_id"],
                        "wire": "literal_rendered" if role.endswith("-rendered") else "independent_cli",
                        "created": created, "running": running, "after": deepcopy(running), "effect": report(i, mask),
                        "cleanup": "absent", "work_started_ns": started, "after_inspect_ns": started + 50_000_000,
                        "capture_bytes": [1000] * 8})
    extra = {"podman": 0, "docker": 1}[outer_backend]
    calls = (9 if lane.startswith("debian11-") else 8) + extra
    retirement = [removal(i, records[i], 750_000_000 + i * 50_000_000) for i in RETIRED]
    terminal = [removal(i, records[i], 2_000_000_000 + n * 50_000_000) for n, i in enumerate(TERMINAL)]
    rounds = [
        {"started_ns": start, "finished_ns": start + 100_000_000,
         "rows": [[i, record["id"], record["name"], 404, 404, 100, 100] for i, record in enumerate(records)]}
        for start in (2_400_000_000, 2_600_000_000)]
    return {
        "schema_version": 2, "contract": "named-capabilities-v2", "context": c, "outer_backend": outer_backend,
        "capability_admission": [], "catalogue_admission": False,
        "scope": "cli_causal_transitions_and_rendered_retention_namespace_local",
        "normalization": "four_profiles_named_optional_CAP_prefix_ALL_literal",
        "borrowed_image": {"id": image, "identity": "unchanged", "removal": "not_owned"},
        "containers": records, "retirements": retirement, "daemon_health": "version_matches_after_controls",
        "accounting": {"context_calls": calls, "slot_calls": [8] * 11, "daemon_health_calls": 1,
                       "final_readback_calls": 2 + extra, "ordinary_calls": calls + 111 + extra,
                       "ordinary_bytes": 128200 + 2 * 65536 * extra, "small_calls": 88, "small_bytes": 88000,
                       "context_bytes": 16000 + 65536 * extra, "retirement_calls": 20, "retirement_bytes": 13200,
                       "daemon_health_bytes": 1000, "final_readback_bytes": 10000 + 65536 * extra,
                       "cleanup_calls": 79, "cleanup_bytes": 27500, "deadline_seconds": 180,
                       "cleanup_reserve_seconds": 46, "ordinary_elapsed_ns": 5_000_000_000,
                       "cleanup_elapsed_ns": 2_000_000_000, "elapsed_ns": 7_000_000_000,
                       "deadline_ns": 180_000_000_000,
                       "initial_context_acquisition": {"max_requests": 16, "max_total_bytes": 2097152,
                           "max_elapsed_seconds": 15, "accounting": "separate_existing_bound"}},
        "cleanup": {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False,
                    "started_ns": 2_000_000_000, "finished_ns": 4_000_000_000, "removals": terminal,
                    "absence_rounds": rounds},
    }


def bind_context(proof, context):
    old = proof["context"]["run_id"]
    proof["context"] = deepcopy(context)
    for item in proof["containers"]:
        item["owner"] = context["run_id"]
        item["name"] = item["name"].replace(old, context["run_id"])
        for phase in ("created", "running", "after"):
            item[phase]["owner"] = context["run_id"]
            item[phase]["name"] = "/" + item["name"]
            item[phase]["config_image"] = context["fixture_image"]
    for row in (*proof["retirements"], *proof["cleanup"]["removals"]):
        record = proof["containers"][row["slot"]]
        for key in ("name_lookup", "id_lookup"):
            row[key][2:5] = ["/" + record["name"], context["fixture_image"], context["run_id"]]
    for round_record in proof["cleanup"]["absence_rounds"]:
        for row in round_record["rows"]:
            row[2] = proof["containers"][row[0]]["name"]
    return proof


def rebind(proof):
    for item in proof["containers"]:
        item["effect"]["sha256"] = sha256(item["effect"]["raw"].encode()).hexdigest()


def mutations():
    return {
        "swapped-roles": lambda p: p["containers"].reverse(),
        "missing-role": lambda p: p["containers"].pop(),
        "duplicate-id": lambda p: p["containers"][1].update(id=p["containers"][0]["id"]),
        "outer-id": lambda p: p["containers"][0].update(id=p["context"]["outer"]["id"]),
        "swapped-source-report": lambda p: p["containers"][2].update(effect=deepcopy(p["containers"][1]["effect"])),
        "wire": lambda p: p["containers"][2].update(wire="independent_cli"),
        "default-as-causal-zero": lambda p: p["containers"][7].update(effect=deepcopy(p["containers"][0]["effect"])),
        "default-as-addback": lambda p: p["containers"][8].update(effect=deepcopy(p["containers"][0]["effect"])),
        "sysadmin-not-dropped": lambda p: p["containers"][10].update(effect=deepcopy(p["containers"][9]["effect"])),
        "extra-addback-bit": lambda p: p["containers"][8].update(effect=report(8,1025)),
        "missing-netbind-default": lambda p: p["containers"][0].update(effect=report(0,1)),
        "sysadmin-default": lambda p: p["containers"][0].update(effect=report(0,2098177)),
        "all-no-sysadmin": lambda p: p["containers"][9].update(effect=report(9,1025)),
        "other-bit-dropped": lambda p: p["containers"][10].update(effect=report(10,1024)),
        "extra-rendered-bit": lambda p: p["containers"][2].update(effect=report(2,1027)),
        "borrowed-delete": lambda p: p["borrowed_image"].update(removal="deleted"),
        "ordinary-calls": lambda p: p["accounting"].update(ordinary_calls=1),
        "cleanup-calls": lambda p: p["accounting"].update(cleanup_calls=98),
        "cleanup-overflow": lambda p: p["accounting"].update(cleanup_bytes=1013761),
        "small-overflow": lambda p: p["accounting"].update(small_bytes=720897),
        "missing-reserve": lambda p: p["accounting"].update(cleanup_reserve_seconds=45),
        "work-time": lambda p: p["accounting"].update(ordinary_elapsed_ns=134000000001),
        "total-time": lambda p: p["accounting"].update(elapsed_ns=1),
        "cleanup-uncertain": lambda p: p["cleanup"].update(uncertain=True),
        "admission": lambda p: p.update(capability_admission=["LinuxCapabilities"]),
        "catalogue": lambda p: p.update(catalogue_admission=True),
        "private-extra": lambda p: p.update(PRIVATE_CAP_CANARY="PRIVATE_CAP_CANARY"),
    }


class CapabilitiesProofTests(unittest.TestCase):
    def reject(self, proof, context=None):
        with self.assertRaisesRegex(ValueError, "invalid private named capabilities proof"):
            reader.validate_capabilities_proof(proof, context or fixture()["context"], outer_backend="podman")

    def test_four_profiles_both_bound_backends_and_closed_result(self):
        for lane in LANES:
            for backend in ("podman", "docker"):
                p = fixture(lane, outer_backend=backend)
                self.assertLess(len(json.dumps(p).encode()),65536)
                self.assertEqual(reader.validate_capabilities_proof(p, p["context"], outer_backend=backend), {"contract":"named-capabilities-v2","capability_admission":[],"catalogue_admission":False})
                with self.assertRaises(ValueError):
                    reader.validate_capabilities_proof(p, p["context"], outer_backend="docker" if backend == "podman" else "podman")

    def test_rebound_semantics_and_false_causal_agreement_refuse(self):
        for name, mutate in mutations().items():
            with self.subTest(name=name):
                p=fixture(); mutate(p); rebind(p); self.reject(p)
        # Every raw field has independent semantic requirements after rebinding.
        for old,new in (("hostname 000000000001","hostname 000000000002"),("before 1 ","before 2 "),("after 1 1000","after 1 1001"),("after 1 1000 42 2000","after 1 1000 42 2001"),("user:[3000] user:[3000]","user:[3000] user:[3001]"),("uid 0 0 0 0","uid 0 1 0 0"),("sleep","sh"),("held_current_pid1","unheld"),("CapEff 0000000000000401","CapEff 0000000000200401"),("CapPrm 0000000000000401","CapPrm 0000000000000000"),("CapEff 0000000000000401","CapEff 10000000000000401"),("CapEff 0000000000000401","CapEff 0x00000000000401"),("CapEff 0000000000000401","CapEff 00000000000004A1"),("CapEff 0000000000000401","CapBnd 0000000000000401"),("CapAmb 0000000000000000\n",""),("\n","\r\n")):
            with self.subTest(raw=(old,new)):
                p=fixture(); p["containers"][0]["effect"]["raw"]=p["containers"][0]["effect"]["raw"].replace(old,new); rebind(p); self.reject(p)
        self.assertEqual(reader.cap_mask("ffffffffffffffff"),18446744073709551615)

    def test_each_native_config_and_context_binding_is_required(self):
        for phase in ("created","running","after"):
            for key,value in (("id","e"*64),("name","/other"),("image","sha256:"+"e"*64),("config_image","other"),("owner","Other123"),("hostname","wrong"),("cmd",["sh","-c","sleep 180"]),("entrypoint",["sh"]),("user","1000"),("init",True),("privileged",True),("mounts",[{}]),("devices",[{}]),("ports",{"80/tcp":[]}),("cap_add",["ALL"]),("cap_drop",["NET_BIND_SERVICE"]),("pid",0 if phase!="created" else 1),("oom",True),("error","error"),("restarts",1),("dead",True)):
                with self.subTest(phase=phase,key=key):
                    p=fixture();p["containers"][2][phase][key]=value;self.reject(p)
        for key,value in (("candidate_sha","e"*40),("run_id","Other123"),("lane","debian11-rootful"),("rendering_api","1.49"),("acquisition_api","1.56"),("mode","rootless"),("daemon_uid",1000),("fixture_image","other")):
            p=fixture();p["context"][key]=value;self.reject(p)
        # Only finite documented aliases are accepted; keep the genuine raw text.
        p=fixture()
        for item in p["containers"]:
            for phase in ("created","running","after"):
                for key in ("cap_add","cap_drop"):
                    if item[phase][key] and item[phase][key] != ["ALL"]:
                        item[phase][key]=["CAP_"+item[phase][key][0]]
        reader.validate_capabilities_proof(p,p["context"],outer_backend="podman")
        p["containers"][7]["running"]["cap_drop"]=["CAP_ALL"];self.reject(p)

    def test_complete_projection_init_is_null_or_false(self):
        p = fixture()
        record = p["containers"][0]
        for phase in ("created", "running", "after"):
            record[phase]["init"] = False
        reader.validate_capabilities_proof(p, p["context"], outer_backend="podman")
        for invalid in (True, 0, "false", [], {}):
            with self.subTest(init=invalid):
                record["created"]["init"] = invalid
                self.reject(p)
        del record["created"]["init"]
        self.reject(p)

    def test_literal_v1_lf_witness_and_distinct_short_ids_survive_v2(self):
        baseline = fixture()
        for separator in ("\r\n", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029"):
            p = deepcopy(baseline)
            raw = p["containers"][0]["effect"]["raw"]
            p["containers"][0]["effect"]["raw"] = raw.replace("\n", separator, 1)
            rebind(p)
            self.reject(p)
        p = deepcopy(baseline)
        p["containers"][0]["effect"]["raw"] = p["containers"][0]["effect"]["raw"].replace(
            "named-capabilities-v1", "named-capabilities-v2", 1)
        rebind(p)
        self.reject(p)
        p = deepcopy(baseline)
        source, target = p["containers"][1:3]
        target["id"] = source["id"][:12] + "3" * 52
        target["effect"] = deepcopy(source["effect"])
        for phase in ("created", "running", "after"):
            target[phase].update(id=target["id"], hostname=target["id"][:12])
        for key in ("name_lookup", "id_lookup"):
            p["retirements"][1][key][1] = target["id"]
        for round_record in p["cleanup"]["absence_rounds"]:
            round_record["rows"][2][1] = target["id"]
        self.reject(p)
        # Neither the numeric process identity nor the original StartedAt
        # policy is a cross-role lifetime or uniqueness check.
        p = deepcopy(baseline)
        source, target = p["containers"][1:3]
        for phase in ("running", "after"):
            target[phase].update(pid=source[phase]["pid"], started_at="1970-01-01T00:00:00Z")
        target["effect"] = packet(source["effect"]["raw"].replace(source["id"][:12], target["id"][:12], 1))
        reader.validate_capabilities_proof(p, p["context"], outer_backend="podman")

    def test_wire_requires_exact_retirement_transactions_and_all_terminal_rounds(self):
        for field, column, wrong in (
                ("name_lookup", 0, 404), ("id_lookup", 0, 404), ("name_lookup", 1, "f" * 64),
                ("id_lookup", 1, "e" * 64), ("name_lookup", 2, "/other"), ("id_lookup", 2, "/other"),
                ("name_lookup", 3, "other:image"), ("id_lookup", 4, "Other123"),
                ("delete", 0, 404), ("id_absence", 0, 200), ("name_absence", 0, 200),
                ("name_lookup", 5, True), ("delete", 1, 10241)):
            for terminal in (False, True):
                with self.subTest(field=field, column=column, wrong=wrong, terminal=terminal):
                    p = fixture()
                    rows = p["cleanup"]["removals"] if terminal else p["retirements"]
                    rows[-1][field][column] = wrong
                    self.reject(p)
        for area in ("retirements", "removals", "rounds", "census"):
            for change in ("missing", "duplicate", "reordered"):
                with self.subTest(area=area, change=change):
                    p = fixture()
                    cleanup = p["cleanup"]
                    rows = {"retirements": p["retirements"], "removals": cleanup["removals"],
                            "rounds": cleanup["absence_rounds"], "census": cleanup["absence_rounds"][1]["rows"]}[area]
                    if change == "missing":
                        rows.pop()
                    elif change == "duplicate":
                        rows[-1] = deepcopy(rows[0])
                    else:
                        rows.reverse()
                    self.reject(p)
        for column, wrong in ((0, True), (1, "f" * 64), (2, "/wrong"), (3, 200), (4, 200), (5, 10241), (6, -1)):
            p = fixture()
            p["cleanup"]["absence_rounds"][1]["rows"][1][column] = wrong
            self.reject(p)
        context = fixture()["context"]
        context["run_id"] = "Rebind12"
        context["outer"].update(name="dl-native-Rebind12", owner="Rebind12", data_volume="dl-native-data-Rebind12")
        p = bind_context(fixture(), context)
        reader.validate_capabilities_proof(p, p["context"], outer_backend="podman")

    def test_chronology_requires_both_sides_of_the_retirement_barrier(self):
        p = fixture()
        p["retirements"][0]["started_ns"] = p["containers"][6]["after_inspect_ns"]
        p["retirements"][-1]["finished_ns"] = p["containers"][7]["work_started_ns"]
        reader.validate_capabilities_proof(p, p["context"], outer_backend="podman")
        for target, key, change in (
                (p["retirements"][0], "started_ns", -1), (p["retirements"][-1], "finished_ns", 1),
                (p["retirements"][1], "started_ns", -20_000_000),
                (p["containers"][5], "work_started_ns", -60_000_000),
                (p["cleanup"]["removals"][-1], "finished_ns", 100_000_000),
                (p["cleanup"]["absence_rounds"][1], "started_ns", -110_000_000)):
            original = target[key]
            with self.subTest(key=key, change=change):
                target[key] += change
                self.reject(p)
                target[key] = original
        p["containers"][1]["after_inspect_ns"] = p["containers"][1]["work_started_ns"]
        self.reject(p)

    def test_same_origin_work_cleanup_final_and_inherited_deadline(self):
        p = fixture()
        cleanup, budget = p["cleanup"], p["accounting"]
        for row in (*cleanup["removals"], *cleanup["absence_rounds"]):
            row["started_ns"] += 110_000_000_000
            row["finished_ns"] += 110_000_000_000
        cleanup.update(started_ns=112_000_000_000, finished_ns=158_000_000_000)
        budget.update(elapsed_ns=180_000_000_000, ordinary_elapsed_ns=134_000_000_000,
                      cleanup_elapsed_ns=46_000_000_000)
        reader.validate_capabilities_proof(p, p["context"], outer_backend="podman")
        for changed, key, value in (("cleanup", "started_ns", 112_000_000_001),
                                    ("cleanup", "finished_ns", 158_000_000_001),
                                    ("accounting", "elapsed_ns", 180_000_000_001),
                                    ("accounting", "deadline_ns", 179_999_999_999),
                                    ("accounting", "ordinary_elapsed_ns", 1),
                                    ("accounting", "cleanup_elapsed_ns", 1)):
            bad = deepcopy(p)
            bad[changed][key] = value
            self.reject(bad)
        p = fixture()
        p["accounting"]["deadline_ns"] = 70_000_000_000
        reader.validate_capabilities_proof(p, p["context"], outer_backend="podman")
        p["accounting"]["deadline_ns"] -= 1
        self.reject(p)
        p = fixture()
        # This leaves Work and terminal admissible. It exceeds Final alone.
        p["accounting"].update(elapsed_ns=26_000_000_001, ordinary_elapsed_ns=24_000_000_001)
        self.reject(p)

    def test_ledger_sums_actual_rows_and_counts_both_backend_supplements(self):
        for lane, backend, maximum in (
                ("debian11-rootful", "podman", 1810600), ("debian11-rootless", "docker", 1941672),
                ("upstream-rootful", "podman", 1736858), ("upstream-rootless", "docker", 1867930)):
            with self.subTest(lane=lane, backend=backend):
                p = fixture(lane, outer_backend=backend)
                budget, cleanup = p["accounting"], p["cleanup"]
                extra = 65536 if backend == "docker" else 0
                for record in p["containers"]:
                    record["capture_bytes"] = [8192] * 8
                for row in (*p["retirements"], *cleanup["removals"]):
                    for field in ("name_lookup", "id_lookup", "delete", "id_absence", "name_absence"):
                        row[field][-1] = 10240
                for round_record in cleanup["absence_rounds"]:
                    for row in round_record["rows"]:
                        row[-2:] = [10240, 10240]
                budget.update(context_bytes=(9 if lane.startswith("debian11-") else 8) * 73742 + extra,
                              small_bytes=720896, retirement_bytes=204800, daemon_health_bytes=73742,
                              final_readback_bytes=147484 + extra, cleanup_bytes=808960, ordinary_bytes=maximum)
                reader.validate_capabilities_proof(p, p["context"], outer_backend=backend)
                for key in ("context_bytes", "small_bytes", "retirement_bytes", "daemon_health_bytes",
                            "final_readback_bytes", "cleanup_bytes", "ordinary_bytes"):
                    bad = deepcopy(p)
                    bad["accounting"][key] += 1
                    with self.assertRaises(ValueError):
                        reader.validate_capabilities_proof(bad, p["context"], outer_backend=backend)
                if extra:
                    for key in ("context_bytes", "final_readback_bytes"):
                        bad = deepcopy(p)
                        bad["accounting"][key] = extra - 1
                        bad["accounting"]["ordinary_bytes"] -= budget[key] - (extra - 1)
                        with self.assertRaises(ValueError):
                            reader.validate_capabilities_proof(bad, p["context"], outer_backend=backend)
        p = fixture()
        record = p["containers"][0]
        raw_size = len(record["effect"]["raw"].encode())
        record["capture_bytes"][6] = raw_size
        p["accounting"]["small_bytes"] -= 1000 - raw_size
        p["accounting"]["ordinary_bytes"] -= 1000 - raw_size
        reader.validate_capabilities_proof(p, p["context"], outer_backend="podman")
        record["capture_bytes"][6] -= 1
        p["accounting"]["small_bytes"] -= 1
        p["accounting"]["ordinary_bytes"] -= 1
        self.reject(p)

    def test_private_version_does_not_fall_back_to_v1(self):
        for key, wrong in (("schema_version", 1), ("schema_version", True), ("contract", "named-capabilities-v1")):
            p = fixture()
            p[key] = wrong
            self.reject(p)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "named-capabilities-v1.json"
            proof = fixture()
            path.write_text(json.dumps(proof))
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                reader.read_capabilities_proof(path, root, proof["context"], outer_backend="podman")

    def test_exact_held_file_byte_cap_and_independent_cli_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proof = fixture("debian11-rootless", outer_backend="docker")
            context = proof["context"]
            context["outer"]["socket_source"] = str(root / "socket")
            payload = json.dumps(proof, separators=(",", ":")).encode()
            payload += b" " * (65536 - len(payload))
            self.assertEqual(len(payload), 65536)
            path = root / reader.FILENAME
            path.write_bytes(payload)
            path.chmod(0o600)
            arguments = [directory, context["candidate_sha"], context["run_id"], context["lane"], context["engine_release"],
                         context["rendering_api"], context["mode"], context["docker_package"], context["fixture_image"],
                         context["outer"]["image"], context["outer"]["id"], str(context["daemon_uid"])]
            with patch.dict(os.environ, {"NATIVE_OUTER_ENGINE": "docker"}):
                self.assertIsNone(reader.main(arguments))
                arguments[1] = "e" * 40
                with self.assertRaises(ValueError):
                    reader.main(arguments)
                arguments[1] = context["candidate_sha"]
                path.write_bytes(payload + b" ")
                with self.assertRaises(ValueError):
                    reader.main(arguments)

    def test_private_custody_malformed_and_substitution_controls(self):
        for mutation in ("valid","duplicate","malformed","oversize","mode","dir-mode","symlink","hardlink","missing","fifo","replaced"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root=Path(directory);root.chmod(0o700);p=fixture();path=root/reader.FILENAME
                path.write_text(json.dumps(p));path.chmod(0o600)
                if mutation=="duplicate":path.write_text('{"contract":"named-capabilities-v2",'+json.dumps(p)[1:])
                if mutation=="malformed":path.write_text('{')
                if mutation=="oversize":path.write_text(' '*65537)
                if mutation=="mode":path.chmod(0o644)
                if mutation=="dir-mode":root.chmod(0o755)
                if mutation=="symlink":path.rename(root/'other');path.symlink_to(root/'other')
                if mutation=="hardlink":os.link(path,root/'other')
                if mutation=="missing":path.unlink()
                if mutation=="fifo":path.unlink();os.mkfifo(path,0o600)
                if mutation=="valid":
                    self.assertEqual(reader.read_capabilities_proof(path,root,p['context'],outer_backend='podman'),reader.RESULT)
                elif mutation=="replaced":
                    import native_network_attachment_proof as custody
                    original=custody.os.open
                    def replace_open(name, flags, *args, **kwargs):
                        fd=original(name,flags,*args,**kwargs)
                        if str(name)==reader.FILENAME:
                            replacement=root/'replacement';replacement.write_text(path.read_text());replacement.chmod(0o600);replacement.replace(path)
                        return fd
                    with patch.object(custody.os,'open',side_effect=replace_open),self.assertRaises(ValueError):
                        reader.read_capabilities_proof(path,root,p['context'],outer_backend='podman')
                else:
                    with self.assertRaises(ValueError):reader.read_capabilities_proof(path,root,p['context'],outer_backend='podman')

    def test_held_directory_and_file_identity_replacement_refuses(self):
        for swap_directory in (False, True):
            with self.subTest(directory=swap_directory), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "capture"
                root.mkdir(mode=0o700)
                proof = fixture()
                path = root / reader.FILENAME
                path.write_text(json.dumps(proof)); path.chmod(0o600)
                original_read = os.read
                swapped = False
                def replaced_read(fd, size):
                    nonlocal swapped
                    data = original_read(fd, size)
                    if not swapped:
                        swapped = True
                        if swap_directory:
                            root.rename(root.with_name("old")); root.mkdir(mode=0o700)
                        else:
                            path.unlink(); path.write_text(json.dumps(proof)); path.chmod(0o600)
                    return data
                with patch("native_network_attachment_proof.os.read", side_effect=replaced_read), self.assertRaises(ValueError):
                    reader.read_capabilities_proof(path, root, proof["context"], outer_backend="podman")
                self.assertTrue(swapped)


if __name__ == '__main__':
    unittest.main()
