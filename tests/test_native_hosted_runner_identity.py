"""Workflow, ordinary setup and unqualified receipt identity; clients are inert."""

import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from native_timeout_support import fixture_scripts

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


OBS = module("runner_observation", "native-outer-observation.py")
TOPOLOGY = module("runner_topology", "native_network_topology.py")
KERNEL = module("runner_kernel", "native-rootless-kernel-window.py")
APP = module("runner_apparmor", "native-runner-apparmor.py")
PEER = {
    "schema_version": 1,
    "kind": "local-root-dockerd-observation",
    "socket": "/var/run/docker.sock",
    "socket_device": 1,
    "socket_inode": 2,
    "peer_pid": 123,
    "listener_inode": 4,
    "daemon_pid": 123,
    "daemon_starttime": 6,
    "uid": 0,
    "gid": 0,
    "executable": "/usr/bin/dockerd",
    "executable_device": 7,
    "executable_inode": 8,
}
CALLERS = (
    ("check", "push"),
    ("native-validation", "workflow_dispatch"),
    ("release-validation", "workflow_dispatch"),
    ("release", "workflow_dispatch"),
)


def context(workflow="native-validation", event="workflow_dispatch", image="ubuntu26"):
    return {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REPOSITORY": "Strukturpiloten/docker-lens",
        "GITHUB_WORKFLOW_REF": f"Strukturpiloten/docker-lens/.github/workflows/{workflow}.yml@refs/heads/main",
        "GITHUB_JOB": "native-conformance",
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
        "ImageOS": image,
        "ImageVersion": "20261116.202.1",
        "DOCKERLENS_NATIVE_CANDIDATE_SHA": "a" * 40,
        "DOCKERLENS_OUTER_ENGINE": "docker",
    }


class RunnerIdentityTests(unittest.TestCase):
    def setup_entrypoint(self, environment, *, library=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls, observed = root / "calls.jsonl", root / "receipt.json"
            preface = f"""#!{sys.executable} -I
import importlib.util
import json
import os
from pathlib import Path
import sys
sys.dont_write_bytecode = True
with Path({str(calls)!r}).open("a") as output:
    output.write(json.dumps(dict(tool=Path(sys.argv[0]).name, argv=sys.argv[1:])) + "\\n")
"""
            scripts = fixture_scripts(root / "scripts", "native-outer-setup.sh",
                                      "native-outer-runtime.sh", "native-outer-observation.py")
            bodies = {
                "sudo": """assert sys.argv[1] == "-n"
assert sys.argv[2] in ("/usr/bin/timeout", "/usr/bin/gnutimeout")
os.execv(sys.argv[2], sys.argv[2:])
""",
                "systemctl": """assert sys.argv[1:3] == ["show", "docker.service"]
print("MainPID=123\\nActiveState=active\\nSubState=running")
""",
                "docker": """assert "--host" in sys.argv and "unix:///var/run/docker.sock" in sys.argv
if "info" in sys.argv:
    print(json.dumps(dict(OSType="linux", DockerRootDir="/var/lib/docker", SecurityOptions=[],
                          OperatingSystem="Ubuntu", ServerVersion="29.8.1")))
elif "version" in sys.argv:
    print("29.8.1|29.8.1")
else:
    raise AssertionError("no mutation may be requested")
""",
                "python3": f"""assert Path(sys.argv[1]) == Path({str(scripts / "native-outer-observation.py")!r})
spec = importlib.util.spec_from_file_location("actual_observation", sys.argv[1])
value = importlib.util.module_from_spec(spec)
spec.loader.exec_module(value)
# Only this peer observation is replaced; no actual host socket is contacted.
value.docker_peer = lambda *args: {PEER!r}
status = value.main(sys.argv[2:])
if status == 0 and sys.argv[2] == "runtime-receipt":
    file = Path(sys.argv[3])
    Path({str(observed)!r}).write_text(json.dumps(dict(record=json.loads(file.read_text()),
        mode=oct(file.stat().st_mode & 0o777), path=str(file))))
sys.exit(status)
""",
            }
            for name, body in bodies.items():
                file = root / name
                file.write_text(preface + body)
                file.chmod(0o700)
            env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith(
                    ("DOCKER_", "DOCKERLENS_", "CONTAINER_", "GITHUB_", "RUNNER_", "Image")
                )
                and key != "PODMAN_CONNECTIONS_CONF"
            }
            command = ["bash", str(scripts / "native-outer-setup.sh")]
            if library:
                directory = root / "boxferry-docker-core.Ab12Cd34"
                directory.mkdir(mode=0o700)
                command = [
                    "bash",
                    "-c",
                    'set -euo pipefail; source "$1"; directory=$2; '
                    'trap \'rm -f "$directory/outer-runtime.json"; '
                    'rmdir "$directory/docker-client" "$directory"\' EXIT; '
                    'native_outer_select docker "$directory"; native_outer_preflight',
                    "box-library-control",
                    str(scripts / "native-outer-runtime.sh"),
                    str(directory),
                ]
            result = subprocess.run(
                command,
                env=env
                | environment
                | {"PATH": str(root) + ":" + os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            rows = (
                [json.loads(row) for row in calls.read_text().splitlines()]
                if calls.exists()
                else []
            )
            receipt = json.loads(observed.read_text()) if observed.exists() else None
            if receipt is not None:
                self.assertFalse(Path(receipt["path"]).parent.exists())
            return result, rows, receipt

    def test_workflow_setup_and_actual_receipt_writer_agree(self):
        for workflow, event in CALLERS:
            with self.subTest(workflow=workflow):
                job_workflow = workflow
                if workflow == "release":
                    caller = (ROOT / ".github/workflows/release.yml").read_text()
                    self.assertIn("  workflow_dispatch:\n", caller)
                    self.assertIn("uses: ./.github/workflows/release-validation.yml", caller)
                    job_workflow = "release-validation"
                text = (ROOT / f".github/workflows/{job_workflow}.yml").read_text()
                block = re.search(
                    r"(?ms)^  native-conformance:\n(.*?)(?=^  [a-z][a-z-]*:\n|\Z)", text
                ).group(1)
                labels = re.findall(r"(?m)^    runs-on: (\S+)$", block)
                self.assertEqual(labels, ["ubuntu-26.04"])
                self.assertIn("bash ./scripts/native-outer-setup.sh", block)
                self.assertIn('run: ./scripts/native-conformance.sh "' + "$" + "{{", block)
                self.assertEqual(block.count("DOCKERLENS_OUTER_ENGINE: docker"), 2)
                result, rows, receipt = self.setup_entrypoint(context(workflow, event))
                self.assertEqual(
                    (result.returncode, result.stderr),
                    (
                        0,
                        "DOCKERLENS_NATIVE_OUTER: engine=docker client=29.8.1 server=29.8.1 rootful=true\n",
                    ),
                    result.stdout,
                )
                self.assertIn(
                    "runner=ubuntu-26.04 image=20261116.202.1 verification=complete", result.stdout
                )
                self.assertEqual(receipt["record"]["runner"], labels[0])
                self.assertEqual(receipt["record"]["runner_image_version"], "20261116.202.1")
                self.assertFalse(receipt["record"]["native_qualified"])
                self.assertEqual(receipt["mode"], "0o600")
                self.assertTrue(any(row["tool"] == "docker" for row in rows))

    def test_other_runner_or_context_refuses_before_fixture_clients(self):
        for workflow, event in CALLERS:
            for update in (
                {"ImageOS": "ubuntu24"},
                {"ImageOS": "ubuntu22"},
                {"ImageOS": "ubuntu26-arm64"},
                {"ImageOS": "ubuntu-26.04"},
                {"ImageOS": ""},
                {"ImageVersion": "bad"},
                {"RUNNER_ENVIRONMENT": "self-hosted"},
                {"GITHUB_REF": "refs/heads/other"},
                {"GITHUB_REPOSITORY": "fork/docker-lens"},
                {"GITHUB_EVENT_NAME": "pull_request"},
                {
                    "GITHUB_WORKFLOW_REF": "Strukturpiloten/docker-lens/.github/workflows/other.yml@refs/heads/main"
                },
                {"DOCKER_HOST": "tcp://not-a-local-fixture"},
            ):
                with self.subTest(workflow=workflow, update=update):
                    result, rows, receipt = self.setup_entrypoint(context(workflow, event) | update)
                    self.assertEqual(
                        (result.returncode, result.stderr),
                        (1, "hosted outer Docker setup refused\n"),
                    )
                    self.assertEqual(rows, [])
                    self.assertIsNone(receipt)

    def test_release_caller_requires_main_dispatch_before_fixture_clients(self):
        release = context("release")
        for update in (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_EVENT_NAME": "workflow_call"},
            {"GITHUB_REF": "refs/tags/main"},
            {"GITHUB_WORKFLOW_REF": release["GITHUB_WORKFLOW_REF"].replace("heads", "tags")},
            {"DOCKERLENS_OUTER_ENGINE": "podman"},
        ):
            with self.subTest(update=update):
                result, rows, receipt = self.setup_entrypoint(release | update)
                self.assertEqual((result.returncode, result.stderr), (1, "hosted outer Docker setup refused\n"))
                self.assertEqual(rows, [])
                self.assertIsNone(receipt)

    def test_repo_scoped_policy_and_read_only_helpers(self):
        box = context() | {
            "GITHUB_REPOSITORY": "Strukturpiloten/boxferry",
            "ImageOS": "ubuntu24",
            "GITHUB_WORKFLOW_REF": "Strukturpiloten/boxferry/.github/workflows/reviewed-docker-consumer-validation.yml@refs/heads/main",
        }
        for env, expected in (
            (context(), True),
            (context(image="ubuntu24"), False),
            (context(image="ubuntu26-arm64"), False),
            (box, True),
            (box | {"ImageOS": "ubuntu26"}, False),
        ):
            with self.subTest(repository=env["GITHUB_REPOSITORY"], image=env["ImageOS"]):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        'source "$1"; native_outer_policy docker',
                        "runner-policy",
                        str(ROOT / "scripts/native-outer-runtime.sh"),
                    ],
                    env=env | {"PATH": os.environ["PATH"]},
                    capture_output=True,
                    timeout=3,
                )
                self.assertEqual(result.returncode == 0, expected, result.stderr)
                self.assertEqual(KERNEL.admitted(env), expected)
                try:
                    TOPOLOGY.admitted(env)
                    admitted = True
                except TOPOLOGY.Refused:
                    admitted = False
                self.assertEqual(admitted, expected)

    def test_box_consumer_preflight_keeps_its_reviewed_24_receipt(self):
        env = context() | {
            "GITHUB_REPOSITORY": "Strukturpiloten/boxferry",
            "ImageOS": "ubuntu24",
            "GITHUB_WORKFLOW_REF": "Strukturpiloten/boxferry/.github/workflows/reviewed-docker-consumer-validation.yml@refs/heads/main",
        }
        result, rows, receipt = self.setup_entrypoint(env, library=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(receipt["record"]["runner"], "ubuntu-24.04")
        self.assertEqual(receipt["mode"], "0o600")
        self.assertFalse(receipt["record"]["native_qualified"])
        self.assertTrue(rows)

    def test_current_runner_selects_only_the_existing_native_apparmor_scope(self):
        env = context()
        self.assertEqual(APP.consumer_mode(env), APP.NATIVE_CONSUMER)
        with (
            mock.patch.object(APP.os, "geteuid", return_value=0),
            mock.patch.object(APP.os, "open", side_effect=AssertionError("no policy IO")),
        ):
            profile = APP.RunnerProfile(
                "/tmp/dockerlens-native.abcdefgh",
                "upstream-rootless",
                "b" * 32,
                env,
                APP.Cancellation(),
            )
            self.assertEqual(profile.consumer, APP.NATIVE_CONSUMER)
            self.assertEqual(profile.name_prefix, "dl-native-")
        self.assertIsNone(APP.consumer_mode(env | {"ImageOS": "ubuntu24"}))
        with tempfile.TemporaryDirectory(prefix="dockerlens-native.") as directory:
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "scripts/native-runner-apparmor.py"),
                    "prepare",
                    directory,
                    "upstream-rootless",
                    "b" * 32,
                    "dl-native-abcdefgh",
                    "abcdefgh",
                    "ghcr.io/strukturpiloten/fixture:v1@sha256:" + "c" * 64,
                ],
                env=env | {"ImageOS": "ubuntu24", "PATH": os.environ["PATH"]},
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertEqual(
                result.stderr,
                "DOCKERLENS_NATIVE_APPARMOR_PROFILE: operation=prepare "
                "stage=admission outcome=refused cleanup=retained\n",
            )
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_missing_or_extra_receipt_runner_refuses_without_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "outer-runtime.json"
            common = [
                "runtime-receipt",
                str(path),
                "29.8.1",
                "29.8.1",
                "20261116.202.1",
                "/var/lib/docker",
            ]
            for args in (common, common + ["ubuntu-26.04", "extra"]):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(ROOT / "scripts/native-outer-observation.py"),
                        *args,
                    ],
                    input=json.dumps(PEER),
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertEqual(
                    result.stderr,
                    "outer runtime observation unavailable: "
                    "mode=receipt group=operation category=refused\n",
                )
                self.assertFalse(path.exists())

    def test_receipt_identity_is_explicit_closed_data(self):
        for runner in ("ubuntu-26.04", "ubuntu-24.04", "ubuntu-latest", "ubuntu26", "", None):
            with self.subTest(runner=runner), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "outer-runtime.json"
                if runner in ("ubuntu-26.04", "ubuntu-24.04"):
                    OBS.runtime_receipt(
                        PEER,
                        str(path),
                        "29.8.1",
                        "29.8.1",
                        "20261116.202.1",
                        "/var/lib/docker",
                        runner,
                    )
                    self.assertEqual(json.loads(path.read_text())["runner"], runner)
                    self.assertFalse(json.loads(path.read_text())["native_qualified"])
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                else:
                    with self.assertRaises(OBS.Refused):
                        OBS.runtime_receipt(
                            PEER,
                            str(path),
                            "29.8.1",
                            "29.8.1",
                            "20261116.202.1",
                            "/var/lib/docker",
                            runner,
                        )
                    self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
