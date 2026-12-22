"""Private host APT observations and independently transferred guest contracts."""

import importlib
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
    apt = importlib.import_module("hosted_zero_swap_packages")
SAVED = json.loads((ROOT / "tests/fixtures/hosted-apt-observations.json").read_text())
# Inputs from the retired trial for decoding the existing immutable observations.
ARCHIVE = "https://snapshot.ubuntu.com/ubuntu/"
PINS = {
    "host_packages": {
        "qemu-system-x86": "1:10.2.1+ds-1ubuntu3.2",
        "qemu-system-common": "1:10.2.1+ds-1ubuntu3.2",
        "qemu-system-data": "1:10.2.1+ds-1ubuntu3.2",
        "qemu-utils": "1:10.2.1+ds-1ubuntu3.2",
        "xorriso": "1:1.5.6-1.1ubuntu4"
    },
    "apt_snapshot": "20261017T000000Z",
    "host_apt_suite": "resolute"
}


def parse(raw, **options):
    return apt.policy(raw, PINS, ARCHIVE, complete=True, **options)


class PackageObservations(unittest.TestCase):
    def test_real_authenticated_model_shapes_and_message_privacy(self):
        cases = SAVED["cases"]
        for name in ("exact-installed", "older-requested-installed", "hwe-owner-installed"):
            with self.subTest(name=name):
                observed = parse(cases[name]["policy"].encode())
                self.assertTrue(
                    all(row["wanted_archive_version"] == "present" for row in observed.values())
                )
                if name == "exact-installed":
                    self.assertTrue(all(row["installed"] == "exact" for row in observed.values()))
                elif name == "older-requested-installed":
                    self.assertEqual(observed["qemu-utils"]["installed"], "different")
                else:
                    self.assertEqual(observed["qemu-utils"]["installed"], "none")
        for name, expected in (
            ("base-only-empty", "requested_version_missing"),
            ("hwe-owner-installed", "removal_disabled"),
        ):
            case = cases[name]
            self.assertIn(
                expected,
                apt.messages(
                    "plan", case["stdout"].encode(), case["stderr"].encode(), PINS["host_packages"]
                ),
            )
        self.assertEqual(
            set(
                apt.messages("update", b"", SAVED["update_stderr"].encode(), PINS["host_packages"])
            ),
            {"fetch", "transport"},
        )
        for text, expected in (
            (b"E: signatures couldn't be verified: NO_PUBKEY PRIVATE", "authentication"),
            (b"E: Release file PRIVATE expired", "index_validity"),
            (b"E: Unmet dependencies. PRIVATE", "unmet_dependencies"),
            (b"E: private held broken packages", "held_broken"),
            (b"private inventory: secret", "unclassified"),
        ):
            result = apt.messages(
                "update" if expected in ("authentication", "index_validity") else "plan",
                b"",
                text,
                PINS["host_packages"],
            )
            self.assertEqual(result, [expected])
            self.assertNotIn("PRIVATE", json.dumps(result))

    def test_policy_requires_complete_identity_bound_records(self):
        raw = SAVED["cases"]["exact-installed"]["policy"].encode()
        self.assertEqual(apt.policy(raw, PINS, ARCHIVE), apt.unobserved())
        for corrupted in (
            raw[:-1],
            raw[: raw.index(b"xorriso:")],
            raw + b"xorriso:\n",
            raw.replace(b"qemu-utils:", b"foreign-private:"),
            raw + b"\xff\n",
        ):
            with self.subTest(corrupted=corrupted[-20:]):
                self.assertEqual(parse(corrupted), apt.unobserved())
        for old, new in (
            (b"20261017T000000Z", b"20261018T000000Z"),
            (b"https://snapshot.ubuntu.com", b"https://private.example"),
            (b"amd64 Packages", b"arm64 Packages"),
            (b"resolute-updates/main", b"noble-updates/main"),
            (b"resolute-updates/main", b"resolute-updates/private"),
        ):
            with self.subTest(new=new):
                rows = parse(raw.replace(old, new))
                self.assertEqual(rows["qemu-utils"]["wanted_archive_version"], "unobserved")
                self.assertNotIn("private", json.dumps(rows))
        # A status-only matching version is not an archive observation.
        row = "qemu-utils"
        block = raw.decode().split(row + ":\n", 1)[1].split("xorriso:\n", 1)[0]
        source_only = block[block.index(" *** ") :]
        modified = raw.replace(
            block.encode(), (block[: block.index("     ")] + source_only).encode()
        )
        self.assertEqual(
            parse(modified)[row], {"installed": "exact", "wanted_archive_version": "absent"}
        )
        for altered in (
            raw.replace(b"  Candidate:", b"  Installed:"),
            raw.replace(b"  Version table:", b"  Unknown:"),
        ):
            self.assertTrue(
                all(
                    x == {"installed": "unobserved", "wanted_archive_version": "unobserved"}
                    for x in parse(altered).values()
                )
            )
        contradicted = parse(
            raw.replace(b" *** 1:10.2.1+ds-1ubuntu3.2", b" *** 1:10.2.1+ds-1ubuntu3")
        )
        self.assertTrue(
            all(contradicted[name]["installed"] == "unobserved" for name in apt.TARGETS[:-1])
        )
        self.assertEqual(contradicted["xorriso"]["installed"], "exact")
        # Candidate differs, but the wanted snapshot version is still listed.
        candidate = raw.replace(
            b"  Candidate: 1:10.2.1+ds-1ubuntu3.2", b"  Candidate: 1:10.2.1+ds-1ubuntu3"
        )
        self.assertEqual(parse(candidate)[row]["wanted_archive_version"], "present")


if __name__ == "__main__":
    unittest.main()
