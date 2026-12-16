"""Independent finite hostname fixtures and strict private-file fault controls."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from native_hostname_proof import CONTRACT, ERROR, FILENAME, main, read_hostname_proof, validate_hostname_proof
import native_network_attachment_proof as custody

SECRET = "PRIVATE_HOSTNAME_CANARY"


def fixture(lane="upstream-rootful"):
    debian = lane.startswith("debian11-")
    mode = lane.rsplit("-", 1)[1]
    run = "Ab12Cd34"
    context = {
        "candidate_sha": "a" * 40, "run_id": run, "lane": lane,
        "engine_release": "20.10.5+dfsg1" if debian else "29.8.1",
        "rendering_api": "1.41" if debian else "1.56", "acquisition_api": "1.41" if debian else "1.49",
        "mode": mode, "docker_package": "20.10.5+dfsg1-1+deb11u2" if debian else "",
        "fixture_image": "docker.io/library/busybox:synthetic@sha256:" + "b" * 64,
        "daemon_uid": 1000 if mode == "rootless" else 0,
        "outer": {"id": "f" * 64, "name": f"dl-native-{run}", "owner": run,
                  "image": f"synthetic-{mode}:only@sha256:" + "c" * 64,
                  "data_volume": f"dl-native-data-{run}", "socket_source": "/synthetic/socket",
                  "privileged": True, "memory_bytes": 4294967296, "cpu_quota": 200000,
                  "cpu_period": 100000, "pids_limit": 512},
    }
    proof = {"schema_version": 2, "contract": "hostname-v1", "context": context,
             "capability_admission": [], "catalogue_admission": False,
             "borrowed_image": {"id": "sha256:" + "d" * 64, "identity": "unchanged", "removal": "not_owned"},
             "cases": [], "cleanup": {"containers": "absent", "rounds": 2, "outstanding": 0, "uncertain": False}}
    for index, case in enumerate(("omitted", "explicit")):
        authored = None if case == "omitted" else f"dl-hostname-{run}"
        records = []
        for offset, role in enumerate(("oracle", "rendered")):
            identifier = str(2 * index + offset + 1) * 64
            observed = identifier[:12] if authored is None else authored
            records.append({"role": role, "id": identifier, "name": f"dl-host-{run}-{case}-{role}",
                            "owner": run, "image": context["fixture_image"], "image_id": proof["borrowed_image"]["id"],
                            "wire": "independent_cli" if role == "oracle" else "literal_rendered",
                            "cli_api": context["rendering_api"], "request_hostname": "omitted" if authored is None else authored,
                            "configured_hostname": observed, "process_hostname": observed,
                            "started_at": "2026-10-18T10:00:00.000000001Z", "running_before": True,
                            "running_after": True, "restart_count": 0, "cleanup": "absent"})
        proof["cases"].append({"case": case, "authored_hostname": authored, "containers": records})
    # Independent expected resolver fixtures, never constructed by the reader.
    proof["resolver"] = {"contract": "resolver-files-v2", "cases": []}
    next_id = 5
    for name, roles, dns, hosts in (
        ("ipv4", ("oracle", "rendered"), ["192.0.2.53"], [("fixture-v4.local", "192.0.2.10")]),
        ("ipv6", ("oracle", "rendered"), ["2001:4860:4860::8888"], [("fixture-v6.local", "2001:db8::10")]),
        ("dns_only", ("rendered",), ["2001:db8::53", "192.0.2.53"], []),
        ("extra_hosts_only", ("rendered",), [], [
            ("fixture-ordered-v6.local", "2001:db8::10"), ("fixture-ordered-v4.local", "192.0.2.10"),
        ]),
    ):
        records = []
        for role in roles:
            records.append({"role": role, "id": f"{next_id:064x}",
                            "name": f"dl-resolver-{run}-{name}-{role}",
                            "owner": run, "image": context["fixture_image"],
                            "image_id": proof["borrowed_image"]["id"],
                            "wire": "independent_cli" if role == "oracle" else "literal_rendered",
                            "cli_api": context["rendering_api"],
                            "configured_dns": list(dns),
                            "configured_extra_hosts": [f"{host}:{address}" for host, address in hosts],
                            "nameservers": list(dns) if dns else None,
                            "host_matches": [{"address": address, "names": [host]} for host, address in hosts],
                            "started_at": "2026-10-18T10:00:00.000000001Z",
                            "running_before": True, "running_after": True, "restart_count": 0, "cleanup": "absent"})
            next_id += 1
        proof["resolver"]["cases"].append({"case": name, "containers": records})
    return proof


class HostnameProofTests(unittest.TestCase):
    def reject(self, proof, context):
        with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
            validate_hostname_proof(proof, context)

    def test_four_lanes_and_omission_are_distinct_without_admission(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            proof = fixture(lane)
            self.assertEqual(validate_hostname_proof(proof, copy.deepcopy(proof["context"])),
                             {"contract": "hostname-v1", "capability_admission": [], "catalogue_admission": False})
            self.assertIsNone(proof["cases"][0]["authored_hostname"])
            self.assertNotEqual(proof["cases"][0]["containers"][0]["configured_hostname"],
                                proof["cases"][1]["authored_hostname"])

    def test_missing_partial_duplicate_and_foreign_records_are_refused(self):
        original = fixture()
        for key in original:
            changed = copy.deepcopy(original)
            del changed[key]
            self.reject(changed, original["context"])
        for index in range(2):
            changed = copy.deepcopy(original)
            changed["cases"].pop(index)
            self.reject(changed, original["context"])
            for offset in range(2):
                changed = copy.deepcopy(original)
                changed["cases"][index]["containers"].pop(offset)
                self.reject(changed, original["context"])
                for key in original["cases"][index]["containers"][offset]:
                    for missing in (False, True):
                        changed = copy.deepcopy(original)
                        if missing:
                            del changed["cases"][index]["containers"][offset][key]
                        else:
                            changed["cases"][index]["containers"][offset][key] = SECRET
                        self.reject(changed, original["context"])
        for duplicate in (original["context"]["outer"]["id"], original["cases"][0]["containers"][0]["id"]):
            changed = copy.deepcopy(original)
            changed["cases"][1]["containers"][0]["id"] = duplicate
            self.reject(changed, original["context"])

    def test_independent_context_actual_effect_defaults_cleanup_and_types_are_required(self):
        original = fixture()
        for key in original["context"]:
            changed = copy.deepcopy(original)
            changed["context"][key] = SECRET
            self.reject(changed, original["context"])
        for case in (0, 1):
            for field in ("configured_hostname", "process_hostname"):
                changed = copy.deepcopy(original)
                changed["cases"][case]["containers"][0][field] = "wrong-hostname"
                self.reject(changed, original["context"])
        changed = copy.deepcopy(original)
        changed["cases"][0]["authored_hostname"] = changed["cases"][0]["containers"][0]["configured_hostname"]
        self.reject(changed, original["context"])
        for key, bad in (("rounds", True), ("outstanding", 1), ("uncertain", True), ("containers", "unknown")):
            changed = copy.deepcopy(original)
            changed["cleanup"][key] = bad
            self.reject(changed, original["context"])
        for key, bad in (("running_before", 1), ("running_after", False), ("restart_count", True),
                         ("started_at", "0001-01-01T00:00:00Z")):
            changed = copy.deepcopy(original)
            changed["cases"][0]["containers"][0][key] = bad
            self.reject(changed, original["context"])
        for key, bad in (("schema_version", True), ("capability_admission", ["ContainerHostname"]),
                         ("catalogue_admission", True), (SECRET, SECRET)):
            changed = copy.deepcopy(original)
            changed[key] = bad
            self.reject(changed, original["context"])

    def test_private_v2_requires_all_resolver_cases_and_all_ten_distinct_ids(self):
        original = fixture()
        self.assertEqual(FILENAME, "hostname-v2.json")
        changed = copy.deepcopy(original)
        changed["schema_version"] = 1
        self.reject(changed, original["context"])
        for key in ("contract", "cases"):
            changed = copy.deepcopy(original)
            del changed["resolver"][key]
            self.reject(changed, original["context"])
        for case, value in enumerate(original["resolver"]["cases"]):
            changed = copy.deepcopy(original)
            changed["resolver"]["cases"].pop(case)
            self.reject(changed, original["context"])
            for role in range(len(value["containers"])):
                changed = copy.deepcopy(original)
                changed["resolver"]["cases"][case]["containers"].pop(role)
                self.reject(changed, original["context"])
                for key in original["resolver"]["cases"][case]["containers"][role]:
                    for missing in (False, True):
                        changed = copy.deepcopy(original)
                        record = changed["resolver"]["cases"][case]["containers"][role]
                        if missing:
                            del record[key]
                        else:
                            record[key] = SECRET
                        self.reject(changed, original["context"])
        for identifier in (original["context"]["outer"]["id"],
                           original["cases"][0]["containers"][0]["id"],
                           original["resolver"]["cases"][0]["containers"][0]["id"]):
            changed = copy.deepcopy(original)
            changed["resolver"]["cases"][1]["containers"][1]["id"] = identifier
            self.reject(changed, original["context"])
        for bad in ({}, [], {"contract": "hostname-v1", "cases": []}):
            changed = copy.deepcopy(original)
            changed["resolver"] = bad
            self.reject(changed, original["context"])

    def test_finite_resolver_observations_reject_duplicates_wrong_targets_and_types(self):
        original = fixture()
        record = original["resolver"]["cases"][1]["containers"][0]
        changes = (
            ("configured_dns", []), ("configured_extra_hosts", []),
            ("nameservers", []), ("nameservers", True),
            ("nameservers", ["2001:4860:4860::8888", "2001:4860:4860::8888"]),
            ("nameservers", ["192.0.2.53"]),
            ("host_matches", []), ("host_matches", record["host_matches"] * 2),
            ("host_matches", [{"address": "2001:db8::11", "names": ["fixture-v6.local"]}]),
            ("host_matches", [{"address": "2001:db8::10", "names": ["prefix-fixture-v6.local"]}]),
            ("host_matches", [{"address": "2001:db8::10", "names": ["fixture-v6.local", "alias"]}]),
            ("host_matches", [{"address": "2001:db8::10", "names": ["fixture-v6.local"], "extra": True}]),
            ("running_before", 1), ("running_after", False), ("restart_count", True),
            ("started_at", "0001-01-01T00:00:00Z"), ("cleanup", "uncertain"),
        )
        for key, bad in changes:
            changed = copy.deepcopy(original)
            changed["resolver"]["cases"][1]["containers"][0][key] = bad
            self.reject(changed, original["context"])
        changed = copy.deepcopy(original)
        changed["resolver"]["cases"].reverse()
        self.reject(changed, original["context"])
        changed = copy.deepcopy(original)
        changed["resolver"]["cases"][0]["case"] = "ipv6"
        self.reject(changed, original["context"])

    def test_mixed_lists_require_order_and_do_not_authenticate_inherited_input(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            original = fixture(lane)
            self.assertFalse(validate_hostname_proof(original, original["context"])["catalogue_admission"])
            for index, field, alternate in (
                (2, "configured_dns", ["192.0.2.53", "2001:db8::53"]),
                (2, "nameservers", ["192.0.2.53", "2001:db8::53"]),
                (2, "nameservers", ["2001:db8::53", "192.0.2.53", "192.0.2.54"]),
                (2, "configured_extra_hosts", ["unrelated.local:192.0.2.10"]),
                (2, "host_matches", [{"address": "192.0.2.10", "names": ["unrelated.local"]}]),
                (3, "configured_extra_hosts", list(reversed(original["resolver"]["cases"][3]["containers"][0]["configured_extra_hosts"]))),
                (3, "host_matches", list(reversed(original["resolver"]["cases"][3]["containers"][0]["host_matches"]))),
                (3, "configured_dns", ["192.0.2.53"]),
                (3, "nameservers", []),
                (3, "nameservers", ["192.0.2.53"]),
                (3, "role", "oracle"),
            ):
                with self.subTest(lane=lane, case=index, field=field):
                    modified = copy.deepcopy(original)
                    modified["resolver"]["cases"][index]["containers"][0][field] = alternate
                    self.reject(modified, original["context"])
            obsolete = copy.deepcopy(original)
            obsolete["resolver"]["contract"] = "resolver-files-v1"
            obsolete["resolver"]["cases"] = obsolete["resolver"]["cases"][:2]
            self.reject(obsolete, original["context"])

    def test_complete_private_v2_fits_default_limit_and_old_filename_is_never_a_fallback(self):
        for lane in ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless"):
            proof = fixture(lane)
            self.assertLessEqual(len(json.dumps(proof, separators=(",", ":")).encode()), 16 * 1024)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            proof = fixture()
            proof["context"]["outer"]["socket_source"] = str(root / "socket")
            old = root / "hostname-v1.json"
            old.write_text(json.dumps(proof))
            old.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                read_hostname_proof(old, root, proof["context"])
            with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                read_hostname_proof(root / FILENAME, root, proof["context"])

    def test_private_custody_and_command_line_bind_context_without_leaking(self):
        for failure in (None, "missing", "public", "parent", "symlink", "fifo", "hardlink", "oversized", "duplicate", "nonfinite", "context"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                proof = fixture()
                proof["context"]["outer"]["socket_source"] = str(root / "socket")
                context = copy.deepcopy(proof["context"])
                path = root / FILENAME
                path.write_text(json.dumps(proof))
                path.chmod(0o600)
                if failure == "missing":
                    path.unlink()
                elif failure == "public":
                    path.chmod(0o640)
                elif failure == "parent":
                    root.chmod(0o750)
                elif failure in ("symlink", "fifo"):
                    path.unlink()
                    if failure == "symlink":
                        (root / "other").write_text(json.dumps(proof))
                        path.symlink_to(root / "other")
                    else:
                        os.mkfifo(path, 0o600)
                elif failure == "hardlink":
                    os.link(path, root / "other")
                elif failure == "oversized":
                    path.write_text(" " * 16385)
                elif failure == "duplicate":
                    path.write_text(path.read_text().replace('"schema_version": 2', '"schema_version": 0, "schema_version": 2', 1))
                elif failure == "nonfinite":
                    path.write_text(path.read_text().replace('"restart_count": 0', '"restart_count": NaN', 1))
                elif failure == "context":
                    context["candidate_sha"] = "e" * 40
                if failure is None:
                    self.assertEqual(read_hostname_proof(path, root, context)["contract"], CONTRACT)
                else:
                    with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                        read_hostname_proof(path, root, context)
                args = [str(root), context["candidate_sha"], context["run_id"], context["lane"],
                        context["engine_release"], context["rendering_api"], context["mode"], context["docker_package"],
                        context["fixture_image"], context["outer"]["image"], context["outer"]["id"], str(context["daemon_uid"])]
                result = subprocess.run([sys.executable, str(ROOT / "scripts/native_hostname_proof.py"), *args],
                                        capture_output=True, text=True, timeout=5, check=False)
                self.assertEqual(result.returncode == 0, failure is None)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "" if failure is None else "native hostname proof rejected\n")

    def test_command_line_requires_canonical_independent_uid_context_and_arity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            proof = fixture()
            proof["context"]["outer"]["socket_source"] = str(root / "socket")
            context = proof["context"]
            path = root / FILENAME
            path.write_text(json.dumps(proof))
            path.chmod(0o600)
            args = [str(root), context["candidate_sha"], context["run_id"], context["lane"],
                    context["engine_release"], context["rendering_api"], context["mode"], context["docker_package"],
                    context["fixture_image"], context["outer"]["image"], context["outer"]["id"], "0"]
            main(args)
            for uid in ("00", "-0", "+0", " 0", "1", "4294967296", SECRET):
                with self.subTest(uid=uid), self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                    main([*args[:-1], uid])
            for changed in (args[:-1], [*args, SECRET], [*args[:5], "1.49", *args[6:]]):
                with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                    main(changed)

    def test_stable_file_owner_and_canonical_direct_child_are_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            proof = fixture()
            proof["context"]["outer"]["socket_source"] = str(root / "socket")
            context = copy.deepcopy(proof["context"])
            path = root / FILENAME
            path.write_text(json.dumps(proof))
            path.chmod(0o600)
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            for candidate, directory in ((root / "other.json", root), (alias / FILENAME, alias),
                                         (root / "nested" / FILENAME, root)):
                with self.subTest(path=candidate), self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                    read_hostname_proof(candidate, directory, context)
            with mock.patch.object(custody.os, "geteuid", return_value=os.geteuid() + 1):
                with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                    read_hostname_proof(path, root, context)
            real_read = custody.os.read

            def changed_after_read(descriptor, limit):
                payload = real_read(descriptor, limit)
                path.write_text(json.dumps(proof) + " ")
                return payload

            with mock.patch.object(custody.os, "read", side_effect=changed_after_read):
                with self.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                    read_hostname_proof(path, root, context)

    def test_typed_nonadmission_flags_and_independent_nested_context_are_required(self):
        original = fixture()
        for key, bad in (("capability_admission", False), ("catalogue_admission", 0)):
            changed = copy.deepcopy(original)
            changed[key] = bad
            self.reject(changed, original["context"])
        for key in original["context"]["outer"]:
            changed = copy.deepcopy(original)
            changed["context"]["outer"][key] = SECRET
            self.reject(changed, original["context"])
        for key, bad in (("daemon_uid", False), ("candidate_sha", "e" * 40)):
            context = copy.deepcopy(original["context"])
            context[key] = bad
            self.reject(original, context)


def check_producer_records(stream):
    """Read the real Rust record bytes within an independently authored envelope."""
    samples = [json.loads(line) for line in stream]
    if len(samples) != 6:
        raise AssertionError("expected all six API and inspection omission combinations")
    checks = HostnameProofTests()
    lanes = ("debian11-rootful", "debian11-rootless", "upstream-rootful", "upstream-rootless")
    for lane in lanes:
        for records in samples[:3] if lane.startswith("debian11-") else samples[3:]:
            proof = fixture(lane)
            checks.assertEqual(records, proof["resolver"]["cases"])
            proof["resolver"]["cases"] = records
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                proof["context"]["outer"]["socket_source"] = str(root / "socket")
                context = copy.deepcopy(proof["context"])
                path = root / FILENAME

                def write(value):
                    raw = json.dumps(value, separators=(",", ":")).encode()
                    checks.assertLessEqual(len(raw), 16 * 1024)
                    path.write_bytes(raw)
                    path.chmod(0o600)

                arguments = [
                    str(root), context["candidate_sha"], context["run_id"], lane,
                    context["engine_release"], context["rendering_api"], context["mode"],
                    context["docker_package"], context["fixture_image"], context["outer"]["image"],
                    context["outer"]["id"], str(context["daemon_uid"]),
                ]
                write(proof)
                main(arguments)
                checks.assertEqual(read_hostname_proof(path, root, context)["contract"], CONTRACT)
                with checks.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                    main([*arguments[:-2], "e" * 64, arguments[-1]])

                dns, hosts = [case["containers"][0] for case in records[2:]]
                for case, field, alternate in (
                    (2, "role", "oracle"),
                    (2, "wire", "independent_cli"),
                    (2, "configured_extra_hosts", None),
                    (2, "configured_extra_hosts", ["unrelated.local:192.0.2.10"]),
                    (2, "configured_dns", dns["configured_dns"][::-1]),
                    (2, "nameservers", dns["nameservers"][::-1]),
                    (2, "id", hosts["id"]),
                    (2, "id", context["outer"]["id"]),
                    (2, "owner", "unrelated"),
                    (3, "id", dns["id"]),
                    (3, "id", context["outer"]["id"]),
                    (3, "image_id", "sha256:" + "e" * 64),
                    (3, "configured_dns", None),
                    (3, "configured_dns", ["192.0.2.54"]),
                    (3, "nameservers", []),
                    (3, "nameservers", ["192.0.2.54"]),
                    (3, "configured_extra_hosts", hosts["configured_extra_hosts"][::-1]),
                    (3, "host_matches", hosts["host_matches"][::-1]),
                ):
                    with checks.subTest(lane=lane, case=case, field=field):
                        changed = copy.deepcopy(proof)
                        changed["resolver"]["cases"][case]["containers"][0][field] = alternate
                        write(changed)
                        with checks.assertRaisesRegex(ValueError, "^" + ERROR + "$"):
                            main(arguments)


if __name__ == "__main__":
    unittest.main()
