"""External argv/normalization controls with fake clients; never an Engine."""

from native_timeout_support import TIMER, fixture_scripts
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BRIDGE = ROOT / "scripts/native-outer-command.sh"
SPEC = importlib.util.spec_from_file_location("outer_bridge_observation", ROOT / "scripts/native-outer-observation.py")
OBS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OBS)
ID = "a" * 64
DIGEST = "sha256:" + "b" * 64
IMAGE_ID = "sha256:" + "c" * 64
PIN = "example.invalid:5000/engine:1@" + DIGEST
HOSTED = {
    "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Linux",
    "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "push",
    "GITHUB_REPOSITORY": "Strukturpiloten/docker-lens",
    "GITHUB_WORKFLOW_REF": "Strukturpiloten/docker-lens/.github/workflows/check.yml@refs/heads/main",
    "ImageOS": "ubuntu26", "ImageVersion": "20261020.1.0",
}


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.private = tempfile.TemporaryDirectory(prefix="dl-bridge-")
        self.addCleanup(self.private.cleanup)
        self.directory = Path(self.private.name)
        self.directory.chmod(0o700)
        self.client = self.directory / "docker-client"
        self.client.mkdir(mode=0o700)
        self.tools = self.directory / "tools"
        self.tools.mkdir(mode=0o700)
        self.trace = self.directory / "trace"
        script = '''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["MOCK_TRACE"], "a") as stream:
    stream.write(json.dumps(args) + "\\n")
if args[:1] == ["--config"]:
    args = args[4:]
if args[:1] == ["--remote=false"]:
    args = args[1:]
if args[:2] == ["container", "inspect"]:
    print(os.environ["MOCK_CONTAINER"])
elif args[:2] == ["volume", "inspect"]:
    print(os.environ["MOCK_VOLUME"])
elif args[:2] == ["container", "ls"]:
    sys.exit(0)
elif args[:1] == ["exec"] and os.environ.get("MOCK_SYSTEMD") == "1":
    sys.exit(0)
elif args[:2] == ["image", "inspect"]:
    print(os.environ["MOCK_IMAGE"])
elif args == ["info", "--format", "{{.Host.Security.Rootless}}"]:
    print(os.environ.get("MOCK_ROOTLESS", "false"))
    sys.exit(int(os.environ.get("MOCK_INFO_STATUS", "0")))
elif args[:1] == ["save"]:
    Path(args[args.index("--output") + 1]).write_bytes(b"authored-archive")
elif args[:1] == ["run"]:
    if os.environ.get("MOCK_NO_CID") != "1":
        Path(args[args.index("--cidfile") + 1]).write_text(os.environ.get("MOCK_CID", "a" * 64))
    sys.exit(int(os.environ.get("MOCK_RUN_STATUS", "0")))
elif "slow" in args:
    time.sleep(3)
else:
    print(json.dumps(args))
'''
        for name in ("docker", "podman"):
            path = self.tools / name
            path.write_text(script)
            path.chmod(0o700)
        self.container = {"Id": ID, "Name": "/owned", "Image": IMAGE_ID,
                          "Config": {"Image": PIN, "Labels": {"io.boxferry.docker-core-run": "run"}}, "State": {"Running": True},
                          "HostConfig": {"NanoCpus": 0, "CpuQuota": 200000, "CpuPeriod": 100000}}
        self.image = {"Id": IMAGE_ID, "RepoDigests": ["example.invalid:5000/engine@" + DIGEST],
                      "Os": "linux", "Architecture": "amd64"}

    def invoke(self, *args, engine="docker", changes=None, timeout=None):
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("DOCKER_", "DOCKERLENS_", "CONTAINER_", "GITHUB_", "RUNNER_", "Image"))
               and key not in {"PODMAN_CONNECTIONS_CONF"}}
        env.update(HOSTED)
        env.update({"PATH": str(self.tools) + ":" + os.environ["PATH"], "MOCK_TRACE": str(self.trace),
                    "MOCK_CONTAINER": json.dumps(self.container), "MOCK_IMAGE": json.dumps(self.image)})
        env.update(changes or {})
        command = ["bash", str(getattr(self, "bridge", BRIDGE)), "--engine", engine, "--directory", str(self.directory), *args]
        if timeout:
            command = [TIMER, "--ordinary", "--signal=TERM", "--kill-after=0.2s", timeout, *command]
        return subprocess.run(command, env=env, capture_output=True, timeout=5)

    def calls(self):
        return [json.loads(line) for line in self.trace.read_text().splitlines()] if self.trace.exists() else []

    def test_standalone_preflight_refuses_before_sudo_or_client_without_strict_timer(self):
        scripts = fixture_scripts(self.directory / "scripts", "native-outer-command.sh", "native-outer-runtime.sh")
        selector = scripts / Path(TIMER).name
        selector.write_text("#!/usr/bin/python3 -I\nraise SystemExit(2)\n")
        probe = self.tools / "sudo"
        probe.write_text(f"#!{sys.executable}\nimport pathlib\npathlib.Path({str(self.trace)!r}).touch()\nraise SystemExit(99)\n")
        probe.chmod(0o700)
        self.bridge = scripts / "native-outer-command.sh"
        result = self.invoke("preflight", engine="podman")
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertFalse(self.trace.exists())

    def test_box_systemd_launch_and_readiness_use_the_exact_historical_box_layout(self):
        # The real bridge and validators run under a private client and mode-0600
        # reviewed SDK snapshot. Only the engine and ownership-changing syscall
        # boundary are fakes, so this needs neither privileges nor a runtime.
        scripts = self.directory / "sdk"
        scripts.mkdir()
        for filename in ("native-outer-command.sh", "native-outer-runtime.sh", "native-outer-observation.py",
                         "native-presence.py", "native_gnu_timeout.py"):
            (scripts / filename).write_bytes((ROOT / "scripts" / filename).read_bytes())
            (scripts / filename).chmod(0o600)
        self.bridge = scripts / "native-outer-command.sh"
        python = self.tools / "python3"
        python.write_text(f"""#!/bin/sh
case "$2" in
  prepare-data|check-data) printf '%s\\n' "$2" >> "$MOCK_DATA_TRACE"; exit 0 ;;
esac
exec {sys.executable} "$@"
""")
        python.chmod(0o700)

        for engine, lane, family, network, namespace in (
            ("podman", "upstream-rootless", "docker-29-8-1-conformance-rootless", "podman", "CgroupMode"),
            ("docker", "upstream-rootless", "docker-29-8-1-conformance-rootless", "bridge", "CgroupnsMode"),
        ):
            with self.subTest(engine=engine, lane=lane):
                temporary = tempfile.mkdtemp(prefix="boxferry-docker-core.", dir="/tmp")
                while not Path(temporary).name.rsplit(".", 1)[1].isalnum():
                    shutil.rmtree(temporary)
                    temporary = tempfile.mkdtemp(prefix="boxferry-docker-core.", dir="/tmp")
                self.addCleanup(shutil.rmtree, temporary)
                self.directory = Path(temporary)
                self.directory.chmod(0o700)
                (self.directory / "docker-client").mkdir(mode=0o700)
                socket = self.directory / "socket"
                socket.mkdir()
                run = self.directory.name.rsplit(".", 1)[1]
                store = self.directory / "test-store"
                volume = f"bf-docker-core-data-{run}"
                data = store / "volumes" / volume / "_data"
                data.mkdir(parents=True)
                name = f"bf-docker-core-{run}"
                owner = "io.boxferry.docker-core-run"
                repo = f"ghcr.io/strukturpiloten/{family}"
                pin = f"{repo}:test@{DIGEST}"
                target = "/home/docker/.local/share/docker"
                self.container.update(Name="/" + name, Config={"Image": pin, "Labels": {owner: run}},
                                      HostConfig={namespace: "private", "Privileged": True},
                                      Mounts=[{"Type": "volume", "Name": volume, "Destination": target,
                                               "Driver": "local", "Source": str(data), "RW": True},
                                              {"Type": "bind", "Destination": "/boxferry-core",
                                               "Source": str(socket), "RW": True}])
                if engine == "podman":
                    self.container["ImageDigest"] = DIGEST
                else:
                    self.container.pop("ImageDigest", None)
                self.image.update(RepoDigests=[f"{repo}@{DIGEST}"],
                                  Config={"User": "0", "Volumes": {target: {}}, "Entrypoint": None,
                                          "Cmd": ["/usr/local/bin/start-conformance-systemd"], "StopSignal": "SIGRTMIN+3"})
                volume_data = {"Driver": "local", "Name": volume, "Mountpoint": str(data),
                               "CreatedAt": "held", "Labels": {owner: run}}
                data_trace = self.directory / "data-trace"
                env = {"GITHUB_REPOSITORY": "Strukturpiloten/boxferry", "ImageOS": "ubuntu24",
                       "GITHUB_WORKFLOW_REF":
                           "Strukturpiloten/boxferry/.github/workflows/reviewed-docker-consumer-validation.yml@refs/heads/main",
                       "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_JOB": "lanes",
                       "MOCK_VOLUME": json.dumps(volume_data), "MOCK_SYSTEMD": "1",
                       "MOCK_DATA_TRACE": str(data_trace)}

                def invoke(*args, changes=None):
                    return self.invoke(*args, engine=engine, changes={**env, **(changes or {})})

                prepare = ("prepare-data", pin, "rootless", volume, str(data), str(store))
                wrong_owner = json.dumps(volume_data | {"Labels": {owner: "foreign"}})
                refused = invoke(*prepare, changes={"MOCK_VOLUME": wrong_owner})
                self.assertEqual(refused.returncode, 2, refused.stderr)
                self.assertFalse(data_trace.exists())
                ready = invoke(*prepare)
                self.assertEqual((ready.returncode, ready.stdout), (0, b""), ready.stderr)

                create = ("create-daemon", name, run, owner, network, volume, str(socket),
                          "/boxferry-core", lane, pin, str(self.directory / "outer.log"))
                for wrong in (create[:-1] + (str(self.directory / "other.log"),),
                              (*create[:8], "upstream-rootful", *create[9:]),
                              (*create[:5], "other-volume", *create[6:])):
                    refused = invoke(*wrong)
                    self.assertEqual((refused.returncode, refused.stdout), (2, b""), refused.stderr)
                wrong_image = json.dumps(self.image | {"RepoDigests": [f"{repo}@sha256:" + "d" * 64]})
                refused = invoke(*create, changes={"MOCK_IMAGE": wrong_image})
                self.assertEqual((refused.returncode, refused.stdout), (2, b""), refused.stderr)
                self.assertFalse(any("run" in call for call in self.calls()))

                launch = invoke(*create)
                self.assertEqual((launch.returncode, launch.stdout), (0, (ID + "\n").encode()), launch.stderr)
                self.assertEqual(data_trace.read_text().splitlines(), ["prepare-data", "check-data"])
                argv = next(call for call in self.calls() if "--cidfile" in call)
                suffix = ":nocopy" if engine == "podman" else ""
                self.assertEqual([argv[i + 1] for i, arg in enumerate(argv) if arg == "--volume"],
                                 [f"{volume}:{target}{suffix}", f"{socket}:/boxferry-core"])
                for flag in ("--user=0:0", "--cgroupns=private", "--stop-signal=SIGRTMIN+3"):
                    self.assertIn(flag, argv)
                self.assertEqual("--systemd=always" in argv, engine == "podman")
                self.assertNotIn("--oom-score-adj=0", argv)
                self.assertNotIn("--memory-swap=4g", argv)
                self.assertEqual(argv[-3], next(arg for arg in argv if "exec /usr/local/bin/start-conformance-systemd" in arg))
                self.assertEqual(argv[-2:], ["boxferry-systemd", lane])

                readiness = ("box-systemd-ready", ID, lane, pin, str(store))
                before = len(self.calls())
                refused = invoke(readiness[0], "d" * 64, *readiness[2:])
                self.assertEqual(refused.returncode, 2, refused.stderr)
                self.assertEqual(len(self.calls()), before)
                wrong_mount = self.container | {"Mounts": self.container["Mounts"] + [{}]}
                refused = invoke(*readiness, changes={"MOCK_CONTAINER": json.dumps(wrong_mount)})
                self.assertEqual(refused.returncode, 2, refused.stderr)
                self.assertFalse(any("exec" in call for call in self.calls()[before:]))
                ready = invoke(*readiness)
                self.assertEqual((ready.returncode, ready.stdout), (0, b""), ready.stderr)
                execs = [call for call in self.calls()[before:] if "exec" in call]
                self.assertEqual(len(execs), 2)
                for call, user in zip(execs, ("--user=0:0", "--user=1000:1000"), strict=True):
                    self.assertEqual(call[call.index("exec") + 1:call.index("exec") + 3], [user, ID])
                self.assertEqual(execs[0][-1], "/boxferry-core")
                self.assertEqual(execs[1][-2:], ["/boxferry-core", lane])
                if engine == "docker":
                    absent = invoke("presence", "container", ID)
                    self.assertEqual(absent.returncode, 1, absent.stderr)
                self.trace.unlink()

    def test_docker_snapshot_binds_actual_image_and_declared_manifest_before_normalizing(self):
        result = self.invoke("inspect", "--format", "{{json .}}", ID)
        self.assertEqual(result.returncode, 0, result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(value["Name"], "owned")
        self.assertEqual(value["ImageDigest"], DIGEST)
        for key in ("Id", "Image", "Config", "State", "HostConfig"):
            self.assertEqual(value[key], self.container[key])
        self.assertEqual(len(self.calls()), 2)
        self.assertEqual(self.calls()[1][-1], PIN)
        self.assertFalse((self.directory / "outer-runtime.json").exists())

    def test_wrong_image_id_manifest_repository_and_missing_digest_never_supply_snapshot(self):
        for replacement in ({"Id": "sha256:" + "d" * 64}, {"RepoDigests": []},
                            {"RepoDigests": ["other.invalid/engine@" + DIGEST]},
                            {"RepoDigests": ["example.invalid:5000/engine@sha256:" + "e" * 64]}):
            with self.subTest(replacement=replacement):
                result = self.invoke("snapshot", ID, changes={"MOCK_IMAGE": json.dumps(self.image | replacement)})
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(PIN.encode(), result.stderr)

    def test_failed_start_cleanup_binding_requires_actual_id_name_owner_and_image(self):
        args = [ID, "owned", "io.boxferry.docker-core-run", "run", PIN]
        result = self.invoke("daemon-binding", *args)
        self.assertEqual((result.returncode, result.stdout), (0, (ID + "|owned|run\n").encode()), result.stderr)
        for offset, replacement in ((0, "d" * 64), (1, "foreign"), (3, "other-run"),
                                    (4, "other.invalid/engine:1@" + DIGEST),
                                    (4, "example.invalid:5000/engine:1@sha256:" + "e" * 64)):
            changed = list(args)
            changed[offset] = replacement
            result = self.invoke("daemon-binding", *changed)
            self.assertEqual((result.returncode, result.stdout), (2, b""))

    def test_podman_snapshot_remains_native_and_does_not_inspect_an_image(self):
        self.container["Name"] = "owned"
        self.container["ImageDigest"] = DIGEST
        result = self.invoke("snapshot", ID, engine="podman")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), self.container)
        self.assertEqual(len(self.calls()), 1)

    def test_pids_final_snapshot_drops_only_unused_fields_after_full_binding(self):
        canary = "private unused launcher line\n" * 360
        for backend, mode in (("docker", "CgroupnsMode"), ("podman", "CgroupMode")):
            with self.subTest(backend=backend):
                container = self.container | {
                    "Args": [canary], "RestartCount": 0,
                    "Config": {"Image": PIN, "Cmd": [canary],
                               "Labels": {"io.dockerlens.native-run": "run", "other": canary}},
                    "State": {"Pid": 42, "StartedAt": "2026-01-01T00:00:00Z",
                              "Running": True, "Restarting": False, "Paused": False},
                    "HostConfig": self.container["HostConfig"] | {
                        mode: "private", "Privileged": True, "Memory": 4294967296,
                        "PidsLimit": 512,
                    },
                    "Mounts": [
                        {"Type": "bind", "Source": "/native/socket", "Destination": "/dockerlens-native", "RW": True},
                        {"Type": "volume", "Name": "owned-data", "Destination": "/var/lib/docker", "RW": True},
                    ],
                    "NetworkSettings": {"Networks": {"owned-network": {"unused": canary}}},
                }
                if backend == "podman":
                    container |= {"Name": "owned", "ImageDigest": DIGEST}
                changes = {"MOCK_CONTAINER": json.dumps(container)}
                self.trace.unlink(missing_ok=True)
                full = self.invoke("snapshot", ID, engine=backend, changes=changes)
                self.assertEqual(full.returncode, 0, full.stderr)
                self.assertGreater(len(full.stdout), 8192)
                full_calls = self.calls()
                self.assertEqual(len(full_calls), 2 if backend == "docker" else 1)
                self.trace.unlink()
                result = self.invoke("pids-final-snapshot", ID, engine=backend, changes=changes)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls(), full_calls)
                self.assertLess(len(result.stdout), 1024)
                self.assertNotIn(b"private unused launcher", result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "Id": ID, "Name": "owned", "ImageDigest": DIGEST, "RestartCount": 0,
                    "Config": {"Labels": {"io.dockerlens.native-run": "run"}},
                    "State": container["State"],
                    "HostConfig": {mode: "private", "Privileged": True, "Memory": 4294967296,
                                   "CpuQuota": 200000, "CpuPeriod": 100000, "PidsLimit": 512},
                    "Mounts": container["Mounts"],
                    "NetworkSettings": {"Networks": {"owned-network": None}},
                })

    def test_pids_final_snapshot_preserves_normalized_document_ceiling(self):
        # One non-ASCII code point means the normalized document is four
        # bytes larger than the raw UTF-8 document, before the CLI's newline.
        value = {"Id": ID, "Name": "owned", "Args": ["é"]}
        base = len(json.dumps(value, separators=(",", ":")).encode())
        value["Args"][0] += "x" * (65536 - base)
        for increment in (0, 1):
            with self.subTest(increment=increment):
                value["Args"][0] += "x" * increment
                raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
                self.assertLess(len(raw.encode()) + 1, 65536)
                result = self.invoke("pids-final-snapshot", ID, engine="podman",
                                     changes={"MOCK_CONTAINER": raw})
                if increment == 0:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout), {"Id": ID, "Name": "owned"})
                else:
                    self.assertEqual((result.returncode, result.stdout), (2, b""))

    def test_pids_final_snapshot_preserves_ambiguous_and_invalid_custody(self):
        self.container["HostConfig"].update({"CgroupMode": "private", "CgroupnsMode": None})
        self.container["Mounts"] = ["bad-shape", {"Type": "unexpected", "RW": False}]
        self.container["NetworkSettings"] = {"Networks": {"owned": {}, "extra": "value"}}
        result = self.invoke("pids-final-snapshot", ID)
        self.assertEqual(result.returncode, 0, result.stderr)
        decoded = json.loads(result.stdout)
        self.assertIsNone(decoded["HostConfig"]["CgroupnsMode"])
        self.assertEqual(decoded["HostConfig"]["CgroupMode"], "private")
        self.assertEqual(decoded["Mounts"], self.container["Mounts"])
        self.assertEqual(decoded["NetworkSettings"]["Networks"], {"owned": None, "extra": None})
        for args, changes in (
            (("owned",), {}),
            ((ID, "other"), {}),
            ((ID,), {"MOCK_IMAGE": json.dumps(self.image | {"RepoDigests": []})}),
            ((ID,), {"MOCK_CONTAINER": '{"Id":"a","Id":"b"}'}),
            ((ID,), {"MOCK_CONTAINER": json.dumps(self.container | {"Args": ["x" * 65536]})}),
        ):
            result = self.invoke("pids-final-snapshot", *args, changes=changes)
            self.assertEqual((result.returncode, result.stdout), (2, b""))

    def test_exec_preserves_literal_inner_output_and_original_caller_timer(self):
        result = self.invoke("exec", "--user", "1000", ID, "docker", "inspect", "inner")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ["exec", "--user", "1000", ID, "docker", "inspect", "inner"])
        result = self.invoke("exec", ID, "slow", timeout="0.25s")
        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(list(self.client.iterdir()), [])
        self.assertFalse((self.directory / "outer-runtime.json").exists())

    def test_attach_rejects_wrong_mode_symlink_nonempty_config_and_ambient_selector(self):
        self.assertEqual(self.invoke("check-context").returncode, 0)
        self.assertEqual(self.calls(), [])
        self.client.chmod(0o755)
        self.assertEqual(self.invoke("exec", ID, "true").returncode, 2)
        self.client.chmod(0o700)
        (self.client / "config.json").write_text("{}")
        self.assertEqual(self.invoke("exec", ID, "true").returncode, 2)
        (self.client / "config.json").unlink()
        self.assertEqual(self.invoke("exec", ID, "true", changes={"DOCKER_HOST": "tcp://remote"}).returncode, 2)
        self.client.rmdir()
        self.client.symlink_to(self.tools, target_is_directory=True)
        self.assertEqual(self.invoke("exec", ID, "true").returncode, 2)
        self.assertEqual(self.calls(), [])

    def test_volume_path_is_an_owned_local_bound_observation_not_discovery(self):
        value = {"Name": "owned-data", "Driver": "local", "CreatedAt": "observed",
                 "Mountpoint": "/var/lib/docker/volumes/owned-data/_data",
                 "Labels": {"io.boxferry.docker-core-run": "run"}}
        args = ("owned-data", "io.boxferry.docker-core-run", "run")
        self.assertEqual(OBS.volume_path(value, *args), value["Mountpoint"])
        for update in ({"Name": "foreign"}, {"Driver": "remote"}, {"Labels": {}},
                       {"Mountpoint": "/var/../foreign"}, {"Mountpoint": "/"}):
            with self.subTest(update=update), self.assertRaises(OBS.Refused):
                OBS.volume_path(value | update, *args)

    def test_closed_consumer_routes_keep_fixed_output_and_refuse_foreign_archive(self):
        for operation, args in (("pull", [PIN]), ("logs", [ID]),
                                ("volume-create", ["owned-data", "io.boxferry.docker-core-run", "run"])):
            result = self.invoke(operation, *args)
            self.assertEqual(result.returncode, 0, result.stderr)
        result = self.invoke("image-info", PIN)
        self.assertEqual(json.loads(result.stdout), {"Id": IMAGE_ID, "Os": "linux", "Architecture": "amd64"})
        self.assertEqual(self.invoke("image-save", PIN, "/tmp/foreign.tar").returncode, 2)
        self.assertEqual(self.invoke("context", "use", "remote").returncode, 2)
        archive = self.directory / "busybox.tar"
        for engine in ("podman", "docker"):
            result = self.invoke("image-save", PIN, str(archive), engine=engine)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(archive.read_bytes(), b"authored-archive")
            archive.unlink()

    def test_complete_rust_native_inventory_uses_one_literal_test_only_boundary(self):
        # These exact pure forms select data, never an executable. Retain every
        # other byte of the unit control under the blanket literal prohibition.
        selector = '''impl SourceOuterBackend {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "podman" => Some(Self::Podman),
            "docker" => Some(Self::Docker),
            _ => None,
        }
    }
'''
        pure_control = '''#[test]
fn source_backend_accounting_is_closed_and_does_not_charge_io() {
    let podman = SourceOuterBackend::parse("podman").unwrap();
    let docker = SourceOuterBackend::parse("docker").unwrap();
'''
        pure_podman = '    let podman = SourceOuterBackend::parse("podman").unwrap();\n'

        def checked_source(source, filename):
            self.assertIn("crate::native_outer_test_command::prefix()", source)
            scanned = source
            if filename == "native_lifecycle_tests.rs":
                # Require exactly one canonical parser with both closed cases
                # and explicit None refusal: no fallback or arbitrary stripping.
                self.assertEqual(source.count("impl SourceOuterBackend {"), 1)
                self.assertEqual(source.count("    fn parse(value: &str) -> Option<Self> {"), 1)
                self.assertEqual(source.count(selector), 1)
                self.assertEqual(source.count("fn source_backend_accounting_is_closed_and_does_not_charge_io() {"), 1)
                self.assertEqual(source.count(pure_control), 1)
                self.assertEqual(source.count(pure_podman), 1)
                scanned = source.replace(selector, "", 1).replace(pure_podman, "", 1)
            self.assertNotIn('"podman"', scanned)
            self.assertNotIn('"--remote=false"', scanned)

        modules = ["native_target_tests", "native_network_tests", "native_network_attachment_tests",
                   "native_bind_relabel_tests", "native_external_network_tests", "native_identity_tests",
                   "native_port_tests", "native_volume_tests", "native_volume_label_tests",
                   "native_health_metadata_tests", "native_stop_signal_tests", "native_lifecycle_tests"]
        paths = [ROOT / "src" / (name + ".rs") for name in modules]
        paths.append(ROOT / "tests/native_selection.rs")
        for path in paths:
            with self.subTest(path=path.name):
                source = path.read_text()
                checked_source(source, path.name)
        lifecycle = (ROOT / "src/native_lifecycle_tests.rs").read_text()
        injected = '    Command::new("podman");\n'
        for mutation in (
            lifecycle.replace("        match value {\n", injected + "        match value {\n", 1),
            lifecycle.replace(pure_control, pure_control + injected, 1),
            lifecycle.replace(pure_control, pure_control.replace(pure_podman, injected + pure_podman), 1),
            lifecycle + '\n["sudo", "-n", "podman"];\n',
            lifecycle.replace("            _ => None,\n", "            _ => Some(Self::Podman),\n", 1),
            lifecycle + selector,
        ):
            with self.subTest(mutation="closed selector boundary"), self.assertRaises(AssertionError):
                checked_source(mutation, "native_lifecycle_tests.rs")
        for path in [*ROOT.glob("src/*.rs"), *ROOT.glob("tests/*.rs")]:
            if path.name == "native_outer_test_command.rs":
                continue
            self.assertNotIn('Command::new("podman")', path.read_text())
            self.assertNotIn('["sudo", "-n", "podman"]', path.read_text())
        coordinator = (ROOT / "scripts/native-conformance.sh").read_text()
        self.assertIn('NATIVE_OUTER_ENGINE="$native_outer_engine"', coordinator)
        self.assertIn('NATIVE_OUTER_RUN_DIRECTORY="$run_dir"', coordinator)
        self.assertIn("#[cfg(test)]\nmod native_outer_test_command;", (ROOT / "src/lib.rs").read_text())
        for name in ("native_bind_relabel_tests", "native_network_attachment_tests", "native_external_network_tests"):
            source = (ROOT / "src" / (name + ".rs")).read_text()
            self.assertIn("snapshot_extra_calls()", source)
            self.assertIn("extra * 65536", source)
        self.assertIn("charge_outer_snapshot", (ROOT / "src/native_health_metadata_tests.rs").read_text())
        health = (ROOT / "src/native_health_metadata_tests.rs").read_text()

        def checked_snapshot_accounting(lifecycle_source, health_source):
            normal = lifecycle_source.split("fn outer_context(run: &HealthRun) -> Value {", 1)[1].split("\n}", 1)[0]
            self.assertIn("outer_context_observation(run, false).0", normal)
            self.assertNotIn("run.capture", normal)
            observed = lifecycle_source.split("fn outer_context_observation(run: &HealthRun, cleanup: bool)", 1)[1].split("\n}", 1)[0]
            self.assertEqual(observed.count("run.charge_outer_snapshot(cleanup);"), 1)
            self.assertLess(observed.index("run.charge_outer_snapshot(cleanup);"),
                            observed.index("run.capture_timed(&args, None, cleanup, elevated)"))
            wrapper = health_source.split("fn charge_outer_snapshot(&self, cleanup: bool) {", 1)[1].split("\n    }", 1)[0]
            self.assertEqual(
                " ".join(wrapper.split()),
                "self.charge_outer_snapshot_with_extra( crate::native_outer_test_command::snapshot_extra_calls(), cleanup, );",
            )
            charged = health_source.split("fn charge_outer_snapshot_with_extra(&self, extra: usize, cleanup: bool) {", 1)[1]
            ordinary, phased = charged.split("\n    }", 1)[0].split("return;", 1)
            for required in ("self.command_clear_phase.is_none() && self.borrowed_owner_phase.is_none()",
                             "self.calls.set(self.calls.get() + extra)",
                             "self.bytes.set(self.bytes.get() + extra * 65536)",
                             "capture_room(self.calls.get(), self.bytes.get(), cleanup)"):
                self.assertIn(required, ordinary)
            self.assertLess(ordinary.index("self.bytes.set"), ordinary.index("capture_room("))
            for required in ("let calls = self.calls.get() + extra",
                             "let bytes = self.bytes.get() + extra * 65536",
                             "self.command_capture_room(calls, bytes, cleanup)",
                             "self.calls.set(calls)", "self.bytes.set(bytes)"):
                self.assertIn(required, phased)
            for update in ("self.calls.set(calls)", "self.bytes.set(bytes)"):
                self.assertLess(phased.index("self.command_capture_room("), phased.index(update))

        checked_snapshot_accounting(lifecycle, health)
        for changed_lifecycle, changed_health in (
            (lifecycle.replace("outer_context_observation(run, false).0", "outer_context_observation(run, true).0"), health),
            (lifecycle.replace("run.charge_outer_snapshot(cleanup);", "run.charge_outer_snapshot(false);"), health),
            (lifecycle.replace("run.capture_timed(&args, None, cleanup, elevated)",
                               "run.capture_timed(&args, None, false, elevated)"), health),
            (lifecycle, health.replace("self.calls.get() + extra", "self.calls.get()")),
            (lifecycle, health.replace("extra * 65536", "0")),
            (lifecycle, health.replace("crate::native_outer_test_command::snapshot_extra_calls()", "0")),
            (lifecycle, health.replace("self.command_capture_room(calls, bytes, cleanup)",
                                       "self.command_capture_room(calls, bytes, false)")),
            (lifecycle, health.replace("capture_room(self.calls.get(), self.bytes.get(), cleanup)",
                                       "capture_room(self.calls.get(), self.bytes.get(), false)")),
        ):
            with self.subTest(mutation="shared snapshot cleanup and accounting"):
                with self.assertRaises((AssertionError, ValueError)):
                    checked_snapshot_accounting(changed_lifecycle, changed_health)
        self.assertIn("charge_outer_snapshot(cleanup)", (ROOT / "src/native_stop_signal_tests.rs").read_text())

    def test_paperless_create_is_local_exact_and_changes_only_the_memory_arg(self):
        for _ in range(10):
            temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="boxferry-docker-core.", dir="/tmp"))
            if Path(temporary).suffix[1:].isalnum():
                break
        else:
            self.fail("could not create the fixed eight-character test run directory")
        original = self.directory
        self.directory = Path(temporary)
        self.directory.chmod(0o700)
        (self.directory / "docker-client").mkdir(mode=0o700)
        socket = self.directory / "socket"
        socket.mkdir()
        run = self.directory.suffix[1:]
        name, volume = f"bf-docker-core-{run}", f"bf-docker-core-data-{run}"
        owner = "io.boxferry.docker-core-run"
        target = "/home/docker/.local/share/docker"
        store = original / "store"
        data = store / "volumes" / volume / "_data"
        data.mkdir(parents=True)
        log = self.directory / "outer.log"
        cidfile = self.directory / "outer-create.cid"

        selector = (ROOT / "scripts/native-conformance.sh").read_text()
        assignment, = [line for line in selector.splitlines() if line.startswith("UPSTREAM_ROOTLESS_IMAGE='")]
        pin = assignment.removeprefix("UPSTREAM_ROOTLESS_IMAGE='").removesuffix("'")
        repo_tag, digest = pin.split("@", 1)
        repo = repo_tag.rsplit(":", 1)[0]
        self.image.update(RepoDigests=[f"{repo}@{digest}"],
                          Config={"User": "0", "Volumes": {target: {}}, "Entrypoint": None,
                                  "Cmd": ["/usr/local/bin/start-conformance-systemd"], "StopSignal": "SIGRTMIN+3"})
        volume_data = {"Driver": "local", "Name": volume, "Mountpoint": str(data),
                       "CreatedAt": "held", "Labels": {owner: run}}
        local = dict.fromkeys(HOSTED, "") | {"MOCK_VOLUME": json.dumps(volume_data)}
        trace = original / "data-trace"
        python = self.tools / "python3"
        python.write_text(f"""#!/bin/sh
case "$2" in
  prepare-data|check-data)
    test "$3" = "$MOCK_DATA" && test "$4" = "$MOCK_STORE" &&
      test "$5" = "$MOCK_VOLUME_NAME" && test "$6" = rootless || exit 2
    printf '%s\n' "$2" >> "$MOCK_DATA_TRACE"
    exit "${{MOCK_DATA_STATUS:-0}}" ;;
esac
exec {sys.executable} "$@"
""")
        python.chmod(0o700)
        local.update(MOCK_DATA=str(data), MOCK_STORE=str(store), MOCK_VOLUME_NAME=volume,
                     MOCK_DATA_TRACE=str(trace))

        def invoke(*args, changes=None, engine="podman", context=local):
            return self.invoke(*args, engine=engine, changes=context | (changes or {}))

        def assert_refused(args, *, engine="podman", changes=None, context=local):
            before = len([call for call in self.calls() if "--cidfile" in call])
            reply = invoke(*args, changes=changes, engine=engine, context=context)
            self.assertEqual((reply.returncode, reply.stdout), (2, b""), reply.stderr)
            self.assertEqual(len([call for call in self.calls() if "--cidfile" in call]), before)

        create = ("create-paperless-daemon", pin)
        for args in (("create-paperless-daemon",), (*create, "8589934592"),
                     ("create-paperless-daemon", f"{repo_tag}@{DIGEST}"),
                     ("create-paperless-daemon", f"{repo}:other@{digest}"),
                     ("create-paperless-daemon", PIN)):
            with self.subTest(args=args):
                assert_refused(args)
        for env in ({"GITHUB_ACTIONS": "true"}, {"GITHUB_RUN_ID": "42"}, {"RUNNER_ENVIRONMENT": "self-hosted"},
                    {"ImageOS": "ubuntu24"}, {"DOCKER_HOST": "unix:///foreign"},
                    {"CONTAINER_HOST": "unix:///foreign"}, {"MOCK_ROOTLESS": "true"},
                    {"MOCK_ROOTLESS": ""}, {"MOCK_INFO_STATUS": "42"},
                    {"MOCK_IMAGE": json.dumps(self.image | {"RepoDigests": [f"{repo}@{DIGEST}"]})},
                    {"MOCK_VOLUME": json.dumps(volume_data | {"Labels": {owner: "foreign"}})},
                    {"MOCK_DATA_STATUS": "2"}):
            with self.subTest(env=env):
                assert_refused(create, changes=env)
        box_hosted = local | HOSTED | {
            "GITHUB_REPOSITORY": "Strukturpiloten/boxferry", "ImageOS": "ubuntu24",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF":
                "Strukturpiloten/boxferry/.github/workflows/reviewed-docker-consumer-validation.yml@refs/heads/main",
        }
        assert_refused(create, engine="docker", context=box_hosted)
        self.directory = original
        assert_refused(create)
        self.directory = Path(temporary)
        socket.rmdir()
        socket.symlink_to(data)
        assert_refused(create)
        socket.unlink()
        socket.mkdir()
        cidfile.write_text(ID)
        assert_refused(create)
        cidfile.unlink()

        prepared = invoke("prepare-data", pin, "rootless", volume, str(data), str(store))
        self.assertEqual((prepared.returncode, prepared.stdout), (0, b""), prepared.stderr)
        legacy = ("create-daemon", name, run, owner, "podman", volume, str(socket),
                  "/boxferry-core", "upstream-rootless", pin, str(log))
        for args, changes, status in (
            (legacy, {}, 0), (create, {}, 0), (create, {"MOCK_RUN_STATUS": "143"}, 143),
        ):
            before = len([call for call in self.calls() if "--cidfile" in call])
            no_engine_output = invoke(*args, changes=changes)
            self.assertEqual((no_engine_output.returncode, no_engine_output.stdout),
                             (status, (ID + "\n").encode()), no_engine_output.stderr)
            cidfile.unlink()
            self.assertEqual(len([call for call in self.calls() if "--cidfile" in call]), before + 1)

        legacy_argv, approved, cancelled = [call for call in self.calls() if "--cidfile" in call]
        self.assertEqual(legacy_argv.count("--memory=4g"), 1)
        self.assertEqual(approved, ["--memory=8589934592" if arg == "--memory=4g" else arg for arg in legacy_argv])
        self.assertEqual(cancelled, approved)
        self.assertEqual(approved[:4], ["--remote=false", "run", "--pull=never", "-d"])
        self.assertEqual([approved[index + 1] for index, value in enumerate(approved) if value == "--volume"],
                         [f"{volume}:{target}:nocopy", f"{socket}:/boxferry-core"])
        for flag in ("--privileged", "--cpus=2", "--pids-limit=512", "--user=0:0", "--systemd=always",
                     "--cgroupns=private", "--stop-signal=SIGRTMIN+3", f"{owner}={run}", str(cidfile)):
            self.assertIn(flag, approved)
        self.assertEqual(approved[-2:], ["boxferry-systemd", "upstream-rootless"])
        self.assertIn("exec /usr/local/bin/start-conformance-systemd", approved[-3])
        self.assertTrue(trace.read_text().endswith("prepare-data\ncheck-data\ncheck-data\ncheck-data\n"))

    def test_created_cid_survives_failed_run_without_hiding_original_status(self):
        args = ["owned", "run", "io.boxferry.docker-core-run", "bridge", "owned-data",
                str(self.directory / "socket"), "/boxferry-core", "upstream-rootful", PIN,
                str(self.directory / "daemon.log")]
        cidfile = self.directory / "outer-create.cid"
        for status in (0, 42, 124, 137, 130, 143):
            result = self.invoke("create-daemon", *args, changes={"MOCK_RUN_STATUS": str(status)})
            self.assertEqual((result.returncode, result.stdout), (status, (ID + "\n").encode()), result.stderr)
            cidfile.unlink()
        for changes in ({"MOCK_NO_CID": "1"}, {"MOCK_CID": "bad"}):
            for status in (0, 124, 143):
                result = self.invoke("create-daemon", *args, changes=changes | {"MOCK_RUN_STATUS": str(status)})
                self.assertEqual(result.returncode, status or 2)
                self.assertEqual(result.stdout, b"")
                if cidfile.exists():
                    cidfile.unlink()
        cidfile.write_text(ID)
        count = len(self.calls())
        self.assertEqual(self.invoke("create-daemon", *args).returncode, 2)
        self.assertEqual(len(self.calls()), count)

    def test_cid_file_refuses_symlink_links_wrong_mode_size_and_private_parent(self):
        path = self.directory / "outer-create.cid"
        for raw in (ID, ID + "\n"):
            path.write_text(raw)
            path.chmod(0o600)
            self.assertEqual(OBS.created_cid(str(path)), ID)
            path.unlink()
        for raw in ("bad", ID + "\n\n", "g" * 64):
            path.write_text(raw)
            with self.assertRaises(OBS.Refused):
                OBS.created_cid(str(path))
            path.unlink()
        path.symlink_to(self.trace)
        with self.assertRaises(OSError):
            OBS.created_cid(str(path))
        path.unlink()
        path.write_text(ID)
        path.chmod(0o666)
        with self.assertRaises(OBS.Refused):
            OBS.created_cid(str(path))
        path.chmod(0o600)
        link = self.directory / "other-link"
        os.link(path, link)
        with self.assertRaises(OBS.Refused):
            OBS.created_cid(str(path))
        link.unlink()
        self.directory.chmod(0o755)
        with self.assertRaises(OBS.Refused):
            OBS.created_cid(str(path))
        self.directory.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
