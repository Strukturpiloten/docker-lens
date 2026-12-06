"""Use fake outer commands to exercise the rootless systemd harness seam."""

import copy
import os
import shlex
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_native_outer_runtime import OBS, shell

ROOTLESS_IMAGES = {
    "debian11-rootless": "ghcr.io/strukturpiloten/docker-debian-11-conformance-rootless",
    "upstream-rootless": "ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless",
}


class RootlessSystemdTests(unittest.TestCase):
    def create(self, engine, lane, *, owner="io.dockerlens.native-run", guest="/dockerlens-native",
               socket=None, family=None):
        image = (family or ROOTLESS_IMAGES[lane]) + ":test@sha256:" + "a" * 64
        prefix = "bf-docker-core" if owner == "io.boxferry.docker-core-run" else "dl-native"
        directory = "/tmp/boxferry-docker-core" if prefix == "bf-docker-core" else "/tmp/dockerlens-native"
        directory += ".Ab12Cd34"
        # A fake tag and digest are used only by the argument recorder.
        return shell(r'''native_outer_engine=$1
native_outer_directory=$7
native_outer_script_dir=/mock
exec 3>&1
native_outer_command() { printf '%s\n' "$@" >&3; }
python3() { printf '%064d\n' 0; }
declare -A held=([name]="$8-Ab12Cd34" [run]=Ab12Cd34 [lane]="$2"
  [owner_key]="$3" [network]="$8-net-Ab12Cd34" [volume]="$8-data-Ab12Cd34"
  [socket_dir]="$4" [guest_dir]="$5" [image]="$6" [log_path]="$native_outer_directory/diagnostics/daemon.log")
native_outer_create_daemon held''',
            args=(engine, lane, owner, socket or directory + "/socket", guest, image, directory, prefix))

    def test_bootstrap_changes_only_the_reviewed_producer_endpoint(self):
        result = shell("native_outer_box_bootstrap")
        self.assertEqual(result.returncode, 0, result.stderr)
        producer_configs = {
            "debian11-rootless": ("/etc/strukturpiloten/docker/daemon.json", """{
  "hosts": ["unix:///run/user/1000/docker.sock", "unix:///dockerlens-native/docker.sock"],
  "data-root": "/home/docker/.local/share/docker",
  "exec-root": "/run/user/1000/docker",
  "rootless": true,
  "exec-opts": ["native.cgroupdriver=systemd"],
  "storage-driver": "vfs"
}
"""),
            "upstream-rootless": ("/etc/systemd/user/docker.service", """[Unit]
Description=DockerLens upstream rootless conformance daemon
After=dbus.socket
Requires=dbus.socket
[Service]
Environment=HOME=/home/docker
Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=slirp4netns
ExecStart=/usr/local/bin/start-dockerd --host=unix:///dockerlens-native/docker.sock --exec-opt native.cgroupdriver=systemd
Delegate=yes
TasksMax=infinity
Type=simple
KillMode=mixed
TimeoutStopSec=20
[Install]
WantedBy=default.target
"""),
        }
        original = "unix:///dockerlens-native/docker.sock"
        endpoint = "unix:///boxferry-core/docker.sock"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            init = directory / "fake-init"
            init.write_text('#!/bin/sh\nprintf "baked:%s\\n" "$#"\n')
            init.chmod(0o700)
            for lane, (packaged_path, content) in producer_configs.items():
                with self.subTest(lane=lane):
                    target = directory / Path(packaged_path).name
                    guest = (result.stdout.replace(packaged_path, str(target))
                             .replace('test "$$" = 1', 'test "$$" -gt 1')
                             .replace('= 0:0:1', f'= {os.getuid()}:{os.getgid()}:1')
                             .replace('/usr/local/bin/start-conformance-systemd', str(init)))
                    command = ["/bin/sh", "-ec", guest, "boxferry-systemd", lane]
                    target.write_text(content)
                    target.chmod(0o600)
                    refused = subprocess.run(command, capture_output=True, timeout=5)
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertEqual(refused.stdout, b"")
                    self.assertEqual(target.read_text(), content)
                    self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                    target.chmod(0o644)
                    ready = subprocess.run(command, capture_output=True, timeout=5)
                    self.assertEqual((ready.returncode, ready.stdout), (0, b"baked:0\n"), ready.stderr)
                    changed = content.replace(original, endpoint)
                    self.assertEqual(target.read_text(), changed)
                    self.assertEqual(target.stat().st_mode & 0o777, 0o644)
                    for wrong in (changed, content + original, content + " "):
                        target.write_text(wrong)
                        refused = subprocess.run(command, capture_output=True, timeout=5)
                        self.assertNotEqual(refused.returncode, 0)
                        self.assertEqual(target.read_text(), wrong)
                    target.unlink()
                    other = directory / "other"
                    other.write_text(content)
                    target.symlink_to(other)
                    self.assertNotEqual(subprocess.run(command, capture_output=True, timeout=5).returncode, 0)
                    self.assertEqual(other.read_text(), content)

    def test_box_guest_readback_refuses_wrong_effective_uid_or_socket(self):
        programs = shell(r'''native_outer_command() { printf '%s\0' "$7"; }
native_outer_systemd_guest_check "$1" /boxferry-core debian11-rootless''', args=("a" * 64,))
        self.assertEqual(programs.returncode, 0, programs.stderr)
        root_check, user_check, empty = programs.stdout.split("\0")
        self.assertEqual(empty, "")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            proc = directory / "proc"
            pid1 = proc / "1"
            daemon = proc / "123"
            duplicate = proc / "456"
            for path in (pid1, daemon, duplicate):
                path.mkdir(parents=True)
            (pid1 / "comm").write_text("systemd\n")
            (daemon / "comm").write_text("dockerd\n")
            (duplicate / "comm").write_text("unrelated\n")
            manager = "/user.slice/user-1000.slice/user@1000.service"
            cgroup = directory / "cgroup" / manager.lstrip("/")
            cgroup.mkdir(parents=True)
            controllers = cgroup / "cgroup.controllers"
            controllers.write_text("memory pids\n")
            (directory / "systemctl").write_text(
                f'#!/bin/sh\ncase "$1" in show) printf "%s\\n" "{manager}";; esac\n')
            (directory / "docker").write_text("""#!/bin/sh
set -eu
test "$1" = --host=unix:///boxferry-core/docker.sock
case "$2:$3:$4" in
  'info:--format:{{.Driver}}')
    printf '%s\\n' "$MOCK_DRIVER"
    exit "$MOCK_DRIVER_STATUS" ;;
  'version:--format:{{.Server.Version}}') exit 0 ;;
  *) exit 99 ;;
esac
""")
            (directory / "stat").write_text(
                """#!/bin/sh\ntest "$1:$2" = -c:%u && printf '%s\\n' "$MOCK_SOCKET_UID"\n""")
            for name in ("systemctl", "docker", "stat"):
                (directory / name).chmod(0o700)
            guest = directory / "boxferry-core"
            guest.mkdir()
            export = guest / "docker.sock"
            user = directory / "uid-socket"
            root_check = root_check.replace("/proc/", shlex.quote(str(proc)) + "/").replace(
                "/sys/fs/cgroup", shlex.quote(str(directory / "cgroup")))
            # Keep the fixed URL and route decision, substitute only filesystem locations.
            user_check = user_check.replace('test -w "$1"', f'test -w {shlex.quote(str(guest))}')
            user_check = user_check.replace('"$1/docker.sock"', shlex.quote(str(export)))
            user_check = user_check.replace("/run/user/1000/docker.sock", shlex.quote(str(user)))

            def check(program, socket_uid="1000", lane="debian11-rootless", driver="vfs", driver_status=0):
                return subprocess.run(
                    ["/bin/sh", "-ec", program, "docker-systemd-check", "/boxferry-core", lane],
                    env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}", "MOCK_SOCKET_UID": socket_uid,
                         "MOCK_DRIVER": driver, "MOCK_DRIVER_STATUS": str(driver_status)},
                    capture_output=True, timeout=5,
                )

            for uid in (0, 1001, 1000):
                (daemon / "status").write_text(f"Uid:\t1000\t{uid}\t1000\t1000\n")
                observed = check(root_check)
                self.assertEqual(observed.returncode == 0, uid == 1000, observed.stderr)
            controllers.write_text("pids\n")
            self.assertNotEqual(check(root_check).returncode, 0)
            controllers.write_text("memory pids\n")
            (duplicate / "comm").write_text("dockerd\n")
            (duplicate / "status").write_text((daemon / "status").read_text())
            self.assertNotEqual(check(root_check).returncode, 0)

            with socket.socket(socket.AF_UNIX) as exported, socket.socket(socket.AF_UNIX) as internal:
                exported.bind(str(export))
                internal.bind(str(user))
                self.assertEqual(check(user_check, driver="vfs").returncode, 0)
                self.assertNotEqual(check(user_check, driver="overlay2").returncode, 0)
                self.assertNotEqual(check(user_check, driver="").returncode, 0)
                self.assertNotEqual(check(user_check, driver="vfs", driver_status=1).returncode, 0)
                self.assertEqual(check(user_check, lane="upstream-rootless", driver_status=1).returncode, 0)
                self.assertNotEqual(check(user_check, "1001").returncode, 0)
                user.unlink()
                os.link(export, user)
                self.assertNotEqual(check(user_check).returncode, 0)
                user.unlink()
                user.symlink_to(export)
                self.assertNotEqual(check(user_check).returncode, 0)

    def test_create_preserves_budgets_and_boots_each_baked_default(self):
        for engine in ("podman", "docker"):
            for lane, family in ROOTLESS_IMAGES.items():
                with self.subTest(engine=engine, lane=lane):
                    result = self.create(engine, lane)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    argv = result.stdout.splitlines()
                    self.assertEqual(argv[:4], ["120", "run", "--pull=never", "-d"])
                    self.assertEqual(argv[-2:], [family + ":test@sha256:" + "a" * 64, "0" * 64])
                    for argument in ("--user=0:0", "--cgroupns=private", "--stop-signal=SIGRTMIN+3",
                                     "--privileged", "--pids-limit=512", "--memory=4g",
                                     "/tmp/dockerlens-native.Ab12Cd34/socket:/dockerlens-native"):
                        self.assertIn(argument, argv)
                    mount = "dl-native-data-Ab12Cd34:/home/docker/.local/share/docker"
                    if engine == "podman":
                        mount += ":nocopy,suid,dev" if lane == "debian11-rootless" else ":nocopy"
                        self.assertIn("--systemd=always", argv)
                        self.assertIn("--cgroup-conf=memory.swap.max=0", argv)
                    else:
                        self.assertNotIn("--systemd=always", argv)
                        self.assertIn("--memory-swap=4g", argv)
                    self.assertIn(mount, argv)
                    self.assertEqual("--oom-score-adj=0" in argv, lane == "debian11-rootless")

    def test_wrong_lane_owner_guest_or_bind_directory_refused_before_runtime(self):
        for changes in ({"owner": "io.boxferry.docker-core-run"}, {"guest": "/boxferry-core"},
                        {"socket": "/foreign/socket"}, {"family": ROOTLESS_IMAGES["debian11-rootless"]}):
            with self.subTest(changes=changes):
                result = self.create("docker", "upstream-rootless", **changes)
                self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)

    def test_existing_dockerlens_and_boxferry_families_keep_their_legacy_launch(self):
        families = {"debian11-rootless": "ghcr.io/strukturpiloten/docker-debian-11-rootless",
                    "upstream-rootless": "ghcr.io/strukturpiloten/docker-29-rootless"}
        owners = {"io.dockerlens.native-run": "/dockerlens-native",
                  "io.boxferry.docker-core-run": "/boxferry-core"}
        for engine in ("podman", "docker"):
            for lane, family in families.items():
                for owner, guest in owners.items():
                    with self.subTest(engine=engine, lane=lane, owner=owner):
                        result = self.create(engine, lane, owner=owner, guest=guest, family=family)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        argv = result.stdout.splitlines()
                        launcher = argv.index("/usr/local/bin/start-dockerd")
                        self.assertEqual(argv[launcher + 1], f"--host=unix://{guest}/docker.sock")
                        for flag in ("--user=0:0", "--systemd=always", "--cgroupns=private",
                                     "--stop-signal=SIGRTMIN+3"):
                            self.assertNotIn(flag, argv)

    def readiness(self, fault="", identity="a" * 64, name="dl-native-Ab12Cd34", run="Ab12Cd34"):
        # Guest code is recorded as argv and is never executed on this host.
        return shell(r'''native_outer_binding() { [[ $FAULT != binding ]] || return 7; }
native_outer_command() {
  printf '%s\n' "$@"
  if [[ $3 == --user=0:0 && $FAULT == manager ]]; then return 42; fi
  if [[ $3 == --user=1000:1000 && $FAULT == daemon ]]; then return 43; fi
}
native_outer_rootless_systemd_check "$1" "$2" "$3"
''', environment={"FAULT": fault}, args=(identity, name, run))

    def test_readiness_checks_guest_system_then_uid1000_user_manager(self):
        result = self.readiness()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('test "$(cat /proc/1/comm)" = systemd', result.stdout)
        self.assertIn("for controller in memory pids", result.stdout)
        self.assertIn('test -w "$1"', result.stdout)
        self.assertIn("/dockerlens-native", result.stdout)
        self.assertIn('test ! "$1/docker.sock" -ef /run/user/1000/docker.sock', result.stdout)
        self.assertIn("systemctl --user is-active --quiet docker.service", result.stdout)
        self.assertLess(result.stdout.index("user@1000.service"), result.stdout.index("--user=1000:1000"))
        self.assertNotIn("systemctl start", result.stdout)

    def test_binding_and_argument_refusal_runs_no_guest_commands(self):
        for fault, identity, name, run in (("binding", "a" * 64, "dl-native-Ab12Cd34", "Ab12Cd34"),
                                          ("", "bad", "dl-native-Ab12Cd34", "Ab12Cd34"),
                                          ("", "a" * 64, "other", "Ab12Cd34"),
                                          ("", "a" * 64, "dl-native-bad", "bad")):
            result = self.readiness(fault, identity, name, run)
            self.assertEqual((result.returncode, result.stdout), (2, ""))

    def test_manager_failure_suppresses_daemon_check_and_preserves_return_code(self):
        result = self.readiness("manager")
        self.assertEqual(result.returncode, 42)
        self.assertNotIn("--user=1000:1000", result.stdout)
        self.assertEqual(self.readiness("daemon").returncode, 43)

    def test_prepare_data_checks_image_before_preparing_only_the_owned_volume(self):
        script = r'''native_outer_engine=$1
native_outer_command() { printf 'config\n'; }
native_outer_helper() {
  if [[ $1 == image-config ]]; then
    [[ $2 == rootless-systemd ]] && read -r config && [[ $config == config && $FAULT != image ]]
  else
    printf '%s\n' "$@"
  fi
}
native_outer_prepare_data image rootless "$2" "/store/volumes/$2/_data" /store rootless-systemd'''
        volume = "dl-native-data-Ab12Cd34"
        for engine in ("podman", "docker"):
            result = shell(script, args=(engine, volume), environment={"FAULT": ""})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(),
                             ["prepare-data", f"/store/volumes/{volume}/_data", "/store", volume, "rootless"])
            for name, fault in ((volume, "image"), ("foreign", "")):
                result = shell(script, args=(engine, name), environment={"FAULT": fault})
                self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)

    def test_image_config_distinguishes_pid1_root_from_daemon_uid(self):
        value = {"User": "0", "Volumes": {"/home/docker/.local/share/docker": {}},
                 "Entrypoint": None, "Cmd": ["/usr/local/bin/start-conformance-systemd"], "StopSignal": "SIGRTMIN+3"}
        self.assertEqual(OBS.image_config(value, "rootless-systemd"), "/home/docker/.local/share/docker")
        for key, wrong in (("User", "1000"), ("Entrypoint", ["/lib/systemd/systemd"]), ("Cmd", []),
                           ("StopSignal", "SIGTERM"), ("Volumes", {"/var/lib/docker": {}})):
            changed = copy.deepcopy(value)
            changed[key] = wrong
            with self.subTest(key=key), self.assertRaises((ValueError, SystemExit)):
                OBS.image_config(changed, "rootless-systemd")
        with self.assertRaises((ValueError, SystemExit)):
            OBS.image_config(value, "rootless")
