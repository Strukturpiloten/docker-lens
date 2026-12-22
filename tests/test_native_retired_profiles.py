"""Portable offline regression for the active upstream-only native boundary."""
import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = ("upstream-rootful", "upstream-rootless")
RETIRED = ("debian11-rootful", "debian11-rootless")


class ActiveNativeProfilesTests(unittest.TestCase):
    def test_retired_lanes_refuse_before_runtime_or_cargo(self):
        with tempfile.TemporaryDirectory() as temporary:
            tools = Path(temporary)
            (tools / "dirname").symlink_to(shutil.which("dirname"))
            for tool in ("cargo", "podman", "docker", "sudo"):
                executable = tools / tool
                executable.write_text("#!/bin/sh\nexit 88\n")
                executable.chmod(0o700)
            for lane in RETIRED:
                environment = {**os.environ, "PATH": temporary, "NATIVE_LANE": lane}
                for script, args, diagnostic in (
                    ("native-conformance.sh", [lane], "upstream-rootful|upstream-rootless"),
                    ("run-exact-native-test.sh", ["native_target", "live_target_render_matches_engine"],
                     "unsupported native lane"),
                ):
                    with self.subTest(lane=lane, script=script):
                        proc = subprocess.run(
                            ["/bin/bash", str(ROOT / "scripts" / script), *args],
                            env=environment, capture_output=True, text=True, timeout=5, check=False,
                        )
                        self.assertEqual(proc.returncode, 2, proc.stderr)
                        self.assertIn(diagnostic, proc.stderr)
                        self.assertEqual(proc.stdout, "")

    def test_live_evidence_rejects_retired_profiles_before_receipt_reads(self):
        # Load the actual entry point plus its fixed profile table without needing
        # any fixture files or running the proof reader subprocess chain.
        emitter = ROOT / "scripts/native-evidence.py"
        nodes = ast.parse(emitter.read_text()).body
        table = next(x for x in nodes if isinstance(x, ast.Assign)
                     and x.targets[0].id in ("LANES", "OUTER_IMAGE_NAMES"))
        emit = next(x for x in nodes if isinstance(x, ast.FunctionDef) and x.name == "emit")
        scope = {"Path": Path, "re": re}
        exec(compile(ast.Module(body=[table, emit], type_ignores=[]), str(emitter), "exec"), scope)
        self.assertEqual(tuple(scope[table.targets[0].id]), UPSTREAM)
        for lane in RETIRED:
            with self.subTest(lane=lane):
                with self.assertRaisesRegex(ValueError, "invalid native lane or mode"):
                    scope["emit"](*([None] * 13), lane, "", lane.rsplit("-", 1)[1], "", "", "")

    def test_only_the_three_active_native_pins_are_managed(self):
        config = json.loads((ROOT / "renovate.json").read_text())
        launcher = ROOT / "scripts/native-conformance.sh"
        managers = config["customManagers"]
        self.assertEqual(len(managers), 1)
        manager = managers[0]
        self.assertEqual(manager["managerFilePatterns"], [r"/^scripts\/native-conformance\.sh$/"])
        pattern = re.sub(r"\(\?<([a-zA-Z]+)>", r"(?P<\1>", manager["matchStrings"][0])
        pins = [m.groupdict() for m in re.finditer(pattern, launcher.read_text())]
        names = {p["depName"] for p in pins}
        self.assertEqual(len(pins), 3)
        self.assertEqual(len(names), 3)
        self.assertIn("ghcr.io/strukturpiloten/docker-29-rootful", names)
        self.assertIn("docker.io/library/busybox", names)
        self.assertTrue(names & {
            "ghcr.io/strukturpiloten/docker-29-rootless",
            "ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless",
        })
        rules = [r for r in config["packageRules"]
                 if r.get("matchFileNames") == ["scripts/native-conformance.sh"]]
        self.assertEqual(len(rules), 1)
        self.assertIs(rules[0]["enabled"], False)
        self.assertEqual(set(rules[0]["matchPackageNames"]), names)
        self.assertFalse((ROOT / "scripts/hosted-zero-swap-pins.json").exists())
        self.assertFalse((ROOT / "scripts/hosted-zero-swap-trial.py").exists())


if __name__ == "__main__":
    unittest.main()
