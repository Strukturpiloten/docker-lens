"""Host provider selection and prerequisite boundaries, without native work."""

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from native_timeout_support import TIMER


def load_source(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


timer = load_source("native_gnu_timeout", TIMER)
SYSTEM_PATHS = ("/usr/bin/gnutimeout", "/usr/bin/timeout")


def selector_fixture(directory, providers, *, ownership=0, directory_mode=0o40755):
    # Execute the real selector with synthetic metadata and version replies.
    # The fixture cannot launch the synthetic providers or an elevated command.
    selector = directory / "native_gnu_timeout.py"
    selector.write_text(f"""#!/usr/bin/python3 -I
import runpy
import sys
from types import SimpleNamespace
from unittest.mock import patch

main = runpy.run_path({TIMER!r})["main"]
scope = main.__globals__
providers = {providers!r}

def metadata(path):
    if path in ("/", "/usr", "/usr/bin"):
        return SimpleNamespace(st_mode={directory_mode}, st_uid={ownership})
    if path in providers:
        mode, uid, version = providers[path]
        return SimpleNamespace(st_mode=mode, st_uid=uid, st_dev=1, st_ino=2)
    raise FileNotFoundError(path)

def probe(argv, **kwargs):
    path, option = argv
    assert option == "--version"
    return SimpleNamespace(returncode=0, stdout=providers[path][2])

with patch.object(scope["os"], "lstat", metadata), patch.object(scope["subprocess"], "run", probe), \\
     patch.object(scope["os"], "execv", side_effect=AssertionError("fixture attempted exec")), \\
     patch.dict(scope, ordinary_owner=lambda: 65534):
    raise SystemExit(main(sys.argv[1:]))
""")
    selector.chmod(0o700)
    return selector


def fixture_sudo(directory):
    sudo = directory / "sudo"
    sudo.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    sudo.chmod(0o700)
    return sudo


GNU_VERSION = b"timeout (GNU coreutils) 9.12\n"
UUTILS_VERSION = b"timeout (uutils coreutils) 0.10.0\n"
REGULAR = 0o100755


class GNUTimeoutTests(unittest.TestCase):
    def test_real_check_entry_reaches_only_inert_barrier_after_ordinary_selection(self):
        gnu_alt, timeout = SYSTEM_PATHS
        for label, providers, owner, directory_mode, expected in (
            ("root-gnu-timeout", {timeout: (REGULAR, 0, GNU_VERSION)}, 0, 0o40755, timeout),
            (
                "unmapped-gnu-timeout",
                {timeout: (REGULAR, 65534, GNU_VERSION)},
                65534,
                0o40555,
                timeout,
            ),
            (
                "root-gnu-alternate",
                {gnu_alt: (REGULAR, 0, GNU_VERSION), timeout: (REGULAR, 0, UUTILS_VERSION)},
                0,
                0o40755,
                gnu_alt,
            ),
            (
                "unmapped-gnu-alternate",
                {gnu_alt: (REGULAR, 65534, GNU_VERSION), timeout: (REGULAR, 65534, UUTILS_VERSION)},
                65534,
                0o40555,
                gnu_alt,
            ),
            ("missing", {}, 0, 0o40755, None),
            ("incompatible", {timeout: (REGULAR, 0, UUTILS_VERSION)}, 0, 0o40755, None),
            ("writable-file", {timeout: (0o100775, 65534, GNU_VERSION)}, 65534, 0o40555, None),
            ("writable-directory", {timeout: (REGULAR, 65534, GNU_VERSION)}, 65534, 0o40775, None),
            ("wrong-owner", {timeout: (REGULAR, 1000, GNU_VERSION)}, 0, 0o40755, None),
            ("no-execute-bit", {timeout: (0o100644, 0, GNU_VERSION)}, 0, 0o40755, None),
            ("setuid", {timeout: (0o104755, 0, GNU_VERSION)}, 0, 0o40755, None),
            ("not-a-file", {timeout: (0o40755, 0, GNU_VERSION)}, 0, 0o40755, None),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                check = root / "check-all.sh"
                check.symlink_to(Path(TIMER).with_name(check.name))
                selector = selector_fixture(
                    root, providers, ownership=owner, directory_mode=directory_mode
                )
                barrier = root / "format-lint.sh"
                barrier.write_text(
                    '#!/bin/sh\nprintf "inert format barrier: %s\\n" "$1"\nexit 37\n'
                )
                barrier.chmod(0o700)
                (root / "dirname").symlink_to("/usr/bin/dirname")
                sudo = fixture_sudo(root)
                sudo.write_text('#!/bin/sh\nprintf "unexpected sudo\\n"\nexit 98\n')
                result = subprocess.run(
                    ["/bin/bash", str(check), "--check"],
                    env={"PATH": tmp},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if expected is None:
                    self.assertEqual(
                        (result.returncode, result.stdout, result.stderr),
                        (2, "", timer.PREREQUISITE + "\n"),
                    )
                else:
                    self.assertEqual(
                        (result.returncode, result.stdout, result.stderr),
                        (
                            37,
                            f"DOCKERLENS_GNU_TIMEOUT: path={expected} version=9.12\ninert format barrier: --check\n",
                            "",
                        ),
                    )
                strict = subprocess.run(
                    [str(selector), "--path"],
                    env={"PATH": tmp},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if expected is not None and owner == 0:
                    self.assertEqual(
                        (strict.returncode, strict.stdout, strict.stderr), (0, expected + "\n", "")
                    )
                else:
                    self.assertEqual(
                        (strict.returncode, strict.stdout, strict.stderr),
                        (2, "", timer.PREREQUISITE + "\n"),
                    )

    def test_normal_selector_and_shell_entry_ignore_benign_ambient_python_configuration(self):
        with tempfile.TemporaryDirectory(prefix="timer-ambient-") as tmp:
            root = Path(tmp)
            marker = root / "ambient-started"
            (root / "sitecustomize.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('benign')\n"
            )
            environment = dict(os.environ, PYTHONPATH=tmp, PYTHONUSERBASE=tmp)
            result = subprocess.run(
                [TIMER, "--ordinary", "--path"],
                env=environment,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                result.stdout.removesuffix("\n"), ("/usr/bin/gnutimeout", "/usr/bin/timeout")
            )
            self.assertFalse(marker.exists(), "selector executed ambient Python configuration")
            fixture_sudo(root)
            selector_fixture(root, {SYSTEM_PATHS[1]: (REGULAR, 0, GNU_VERSION)})
            body = (
                'source "$1/native-outer-runtime.sh"\n'
                "native_outer_script_dir=$2\n"
                "native_outer_cmd=(sudo -n inert-authored-client)\n"
                "native_outer_command 8 literal\n"
            )
            result = subprocess.run(
                ["/bin/bash", "-c", body, "timer-test", str(Path(TIMER).parent), tmp],
                env=environment | {"PATH": tmp + ":/usr/bin:/bin"},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines()[1], SYSTEM_PATHS[1])
            self.assertFalse(marker.exists(), "normal shell entry executed ambient configuration")

    def test_provider_probe_obeys_an_existing_expired_deadline(self):
        with (
            patch.object(
                timer,
                "trusted_file",
                return_value=SimpleNamespace(st_mode=0o100755, st_uid=0, st_dev=1, st_ino=1),
            ),
            patch.object(timer.subprocess, "run") as run,
        ):
            with self.assertRaisesRegex(RuntimeError, "existing GNU timeout"):
                timer.select(deadline=0)
            run.assert_not_called()

    def test_isolated_selection_accepts_only_successful_exact_system_paths(self):
        for status, output, accepted in (
            (0, b"/usr/bin/timeout\n", True),
            (0, b"/usr/bin/gnutimeout\n", True),
            (1, b"/usr/bin/timeout\n", False),
            (0, b"", False),
            (0, b"timeout\n", False),
            (0, b"/tmp/timer\n", False),
            (0, b" /usr/bin/timeout\n", False),
            (0, b"/usr/bin/timeout\nextra", False),
        ):
            with (
                self.subTest(status=status, output=output),
                patch.object(
                    timer.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=status, stdout=output),
                ) as run,
            ):
                if accepted:
                    self.assertEqual(timer.selected_path(), output.decode().removesuffix("\n"))
                else:
                    with self.assertRaisesRegex(RuntimeError, "existing GNU timeout"):
                        timer.selected_path()
                self.assertEqual(run.call_args.args[0][:2], ("/usr/bin/python3", "-I"))

    def test_privileged_python_factories_independently_reject_invalid_selection_before_recording(
        self,
    ):
        root = Path(TIMER).parent
        sys.path.insert(0, str(root))
        self.addCleanup(sys.path.remove, str(root))
        modules = []
        for name in (
            "native-bridge-prerequisite",
            "native-rootless-kernel-window",
            "native-daemon-uid",
        ):
            modules.append(load_source(name, root / (name + ".py")))
        bridge, journal, daemon = modules
        entries = (
            (bridge, bridge.load_command, bridge.BridgePrerequisiteError),
            (journal, lambda: journal.command(1000000, 2000000, 1000), journal.Unavailable),
            (daemon, lambda: daemon.command("a" * 64, "podman", "/tmp/held;literal"), ValueError),
        )
        for selected in (
            "/usr/bin/timeout",
            "/usr/bin/gnutimeout",
            "",
            "timeout",
            "/tmp/timer",
            " /usr/bin/timeout",
            "/usr/bin/timeout\nextra",
            None,
        ):
            for module, operation, expected_error in entries:
                recorded = []
                with (
                    self.subTest(module=module.__name__, selected=selected),
                    patch.object(module.os, "geteuid", return_value=1000),
                    patch.object(module, "timeout_path", return_value=selected),
                ):
                    if selected in ("/usr/bin/timeout", "/usr/bin/gnutimeout"):
                        recorded.append(tuple(operation()))
                        self.assertEqual(recorded[0][1:3], ("-n", selected))
                    else:
                        with self.assertRaises(expected_error):
                            recorded.append(tuple(operation()))
                        self.assertEqual(recorded, [])
        for module, operation, expected_error in entries:
            with (
                self.subTest(module=module.__name__, unavailable=True),
                patch.object(module, "timeout_path", side_effect=RuntimeError(timer.PREREQUISITE)),
                self.assertRaises(expected_error),
            ):
                operation()

    def test_shell_privilege_entries_reject_invalid_or_failed_selection_before_sudo(self):
        root = Path(TIMER).parent
        runtime = (root / "native-outer-runtime.sh").read_text()
        conformance = (root / "native-conformance.sh").read_text()

        def definition(source, name):
            start = source.index("\n" + name + "() {") + 1
            return source[start : source.index("\n}\n", start) + 3]

        entries = [
            (runtime, "native_outer_command", "native_outer_command 8 literal"),
            (runtime, "native_outer_helper", "native_outer_helper inert-observation"),
            (
                runtime,
                "native_outer_helper",
                "native_outer_helper network-preflight run-id " + "a" * 40,
            ),
            (
                runtime,
                "native_outer_bridge_command",
                "native_outer_bridge_command 8 inspect literal",
            ),
            (
                runtime,
                "native_outer_preflight",
                "native_outer_engine=docker; native_outer_preflight",
            ),
            (runtime, "native_outer_presence", 'native_outer_presence container owned "$fixture"'),
            (conformance, "cleanup_podman", "cleanup_podman inspect literal"),
            (
                conformance,
                "native_untimed_command",
                "native_untimed_command sudo -n inert-authored-client literal",
            ),
            (
                conformance,
                "cleanup_inspect_query",
                "native_outer_engine=docker; cleanup_inspect_query network-owner-inspect literal",
            ),
            (
                conformance,
                "native_presence",
                "native_presence exists sudo -n inert-authored-client container exists owned",
            ),
            (
                conformance,
                "rootless_kernel_window_diagnostic",
                "native_outer_engine=docker; rootless_kernel_window_diagnostic permission_denied",
            ),
        ]
        with tempfile.TemporaryDirectory(prefix="timer-invalid-selection-") as tmp:
            fixture = Path(tmp)
            selector = fixture / "native_gnu_timeout.py"
            selector.write_text(
                '#!/usr/bin/python3 -I\nimport os\nprint(os.environ["SELECTED"], end="")\n'
                'raise SystemExit(int(os.environ["SELECTION_STATUS"]))\n'
            )
            selector.chmod(0o700)
            sudo = fixture / "sudo"
            sudo.write_text('#!/bin/sh\nprintf "<%s>\\n" "$@" >> "$RECORD"\nexit 1\n')
            sudo.chmod(0o700)
            record = fixture / "record"
            for source, name, invocation in entries:
                functions = definition(source, name)
                if name == "native_untimed_command":
                    functions += definition(source, "native_require_strict_timer")
                for selected, status in (
                    ("/usr/bin/timeout", 0),
                    ("/usr/bin/gnutimeout", 0),
                    ("", 0),
                    ("timeout", 0),
                    ("/tmp/timer", 0),
                    (" /usr/bin/timeout", 0),
                    ("/usr/bin/timeout\nextra", 0),
                    ("/usr/bin/timeout", 2),
                ):
                    with self.subTest(entry=name, selected=selected, status=status):
                        record.unlink(missing_ok=True)
                        body = (
                            'source "$1/native-outer-runtime.sh"\n'
                            + functions
                            + "\nfixture=$2; native_outer_script_dir=$2; script_dir=$2\n"
                            "native_outer_engine=podman; native_outer_directory=$2; run_dir=$2\n"
                            "native_outer_cmd=(sudo -n inert-authored-client); podman_cmd=(sudo -n inert-authored-client)\n"
                            "native_outer_privilege=(sudo -n); expected_mode=rootless\n"
                            "rootless_startup_us=10000000; rootless_startup_boot_ns=495000000000; watchdog_pid=$$; SECONDS=0\n"
                            # Model only timer execution when root has no sudo.
                            # Both allowed strings are testable without assuming
                            # that both programs exist in the utility layout.
                            'function /usr/bin/timeout { printf "<timer>\\n<%s>\\n" "$@" >> "$RECORD"; return 1; }\n'
                            'function /usr/bin/gnutimeout { /usr/bin/timeout "$@"; }\n'
                            + invocation
                            + "\n"
                        )
                        environment = dict(
                            PATH=tmp + ":/usr/bin:/bin",
                            RECORD=str(record),
                            SELECTED=selected,
                            SELECTION_STATUS=str(status),
                            GITHUB_ACTIONS="true",
                            RUNNER_ENVIRONMENT="github-hosted",
                            RUNNER_OS="Linux",
                            GITHUB_REF="refs/heads/main",
                            GITHUB_EVENT_NAME="workflow_dispatch",
                            GITHUB_REPOSITORY="Strukturpiloten/docker-lens",
                            GITHUB_WORKFLOW_REF="Strukturpiloten/docker-lens/.github/workflows/native-validation.yml@refs/heads/main",
                            ImageOS="ubuntu26",
                            ImageVersion="20261020.1.0",
                        )
                        result = subprocess.run(
                            ["/bin/bash", "-c", body, "timer-test", str(root), tmp],
                            env=environment,
                            capture_output=True,
                            text=True,
                            timeout=5,
                            check=False,
                        )
                        accepted = status == 0 and selected in (
                            "/usr/bin/timeout",
                            "/usr/bin/gnutimeout",
                        )
                        self.assertEqual(record.exists(), accepted, result.stderr)
                        if accepted:
                            if name == "rootless_kernel_window_diagnostic" and os.geteuid() == 0:
                                self.assertTrue(
                                    record.read_text().startswith("<timer>\n<--signal=TERM>\n")
                                )
                            elif name == "cleanup_inspect_query":
                                self.assertIn("<-n>\n<python3>\n", record.read_text())
                            elif name == "native_untimed_command":
                                self.assertEqual(
                                    record.read_text(), "<-n>\n<inert-authored-client>\n<literal>\n"
                                )
                            else:
                                self.assertIn("<-n>\n<" + selected + ">\n", record.read_text())

    def test_privilege_vectors_resolve_system_timer_before_recording_sudo(self):
        root = Path(TIMER).parent
        sys.path.insert(0, str(root))
        self.addCleanup(sys.path.remove, str(root))
        modules = []
        for name in (
            "native-bridge-prerequisite",
            "native-rootless-kernel-window",
            "native-daemon-uid",
        ):
            modules.append(load_source(name, root / (name + ".py")))
        bridge, journal, daemon = modules
        with tempfile.TemporaryDirectory(prefix="timer-sudo-stub-") as tmp:
            directory = Path(tmp)
            expected = SYSTEM_PATHS[1]
            selector = selector_fixture(directory, {expected: (REGULAR, 0, GNU_VERSION)})

            def strict_fixture_path():
                return subprocess.check_output(
                    [str(selector), "--path"], text=True, timeout=5
                ).removesuffix("\n")

            with (
                patch.object(bridge, "timeout_path", strict_fixture_path),
                patch.object(journal, "timeout_path", strict_fixture_path),
                patch.object(daemon, "timeout_path", strict_fixture_path),
                patch.object(daemon.os, "geteuid", return_value=1000),
            ):
                daemon_vector = tuple(daemon.command("a" * 64, "podman", "/tmp/held;literal"))
                vectors = [
                    bridge.load_command(),
                    journal.command(1000000, 2000000, 1000),
                    daemon_vector,
                ]
            stub = directory / "sudo"
            stub.write_text(
                f"#!{sys.executable}\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n"
            )
            stub.chmod(0o700)
            for vector in vectors:
                # Model only the privilege executable; forward the actual
                # production arguments unchanged, never run sudo or modprobe.
                self.assertIn(vector[0], ("sudo", "/usr/bin/sudo"))
                actual = subprocess.check_output([str(stub), *vector[1:]], text=True, timeout=5)
                self.assertEqual(json.loads(actual), list(vector[1:]))
                self.assertEqual(vector[1:3], ("-n", expected))
                self.assertNotIn(TIMER, vector)
            body = (
                'source "$1/native-outer-runtime.sh"\n'
                "native_outer_script_dir=$2\n"
                "native_outer_cmd=(sudo -n inert-authored-client)\n"
                'native_outer_command 8 literal ";not-shell"\n'
            )
            result = subprocess.run(
                ["/bin/bash", "-c", body, "timer-test", str(root), tmp],
                env=dict(os.environ, PATH=tmp + ":/usr/bin:/bin"),
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(result.stdout),
                [
                    "-n",
                    expected,
                    "--signal=TERM",
                    "--kill-after=2s",
                    "8s",
                    "inert-authored-client",
                    "literal",
                    ";not-shell",
                ],
            )
            source = (root / "native-conformance.sh").read_text()
            start = source.index("\ncleanup_podman() {") + 1
            definition = source[start : source.index("\n}\n", start) + 3]
            body = (
                definition + "\nscript_dir=$1\n"
                "podman_cmd=(sudo -n inert-authored-client)\n"
                'cleanup_podman literal ";not-shell"\n'
            )
            result = subprocess.run(
                ["/bin/bash", "-c", body, "timer-test", tmp],
                env=dict(os.environ, PATH=tmp + ":/usr/bin:/bin"),
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(result.stdout),
                [
                    "-n",
                    expected,
                    "--signal=TERM",
                    "--kill-after=2s",
                    "8s",
                    "inert-authored-client",
                    "literal",
                    ";not-shell",
                ],
            )

    def test_real_selected_provider_identity_is_visible_to_offline_ci(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            check = root / "check-all.sh"
            check.symlink_to(Path(TIMER).with_name(check.name))
            (root / "native_gnu_timeout.py").symlink_to(TIMER)
            (root / "dirname").symlink_to("/usr/bin/dirname")
            barrier = root / "format-lint.sh"
            barrier.write_text("#!/bin/sh\nexit 37\n")
            barrier.chmod(0o700)
            result = subprocess.run(
                ["/bin/bash", str(check), "--check"],
                env={"PATH": tmp},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual((result.returncode, result.stderr), (37, ""))
            self.assertRegex(
                result.stdout,
                r"^DOCKERLENS_GNU_TIMEOUT: path=/usr/bin/(gnu)?timeout version=[0-9.]+\n$",
            )
            print(result.stdout, end="", flush=True)
            selected = result.stdout.split()[1].removeprefix("path=")
            info = os.stat(selected)
            if info.st_uid != 0:
                # The actual shell route must refuse before reaching the inert sudo.
                sudo = fixture_sudo(root)
                sudo.write_text('#!/bin/sh\nprintf "unexpected sudo\\n"\nexit 98\n')
                body = (
                    'source "$1/native-outer-runtime.sh"\n'
                    "native_outer_script_dir=$1\n"
                    "native_outer_cmd=(sudo -n inert-authored-client)\n"
                    "native_outer_command 8 literal\n"
                )
                result = subprocess.run(
                    ["/bin/bash", "-c", body, "timer-test", str(Path(TIMER).parent)],
                    env={"PATH": tmp},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr),
                    (2, "", timer.PREREQUISITE + "\n"),
                )

    def test_strict_selection_checks_the_path_through_aliased_directories(self):
        directories = ("/", "/usr", "/usr/bin", "/usr/lib")
        for alias_uid, mode, accepted in (
            (0, 0o40755, True),
            (65534, 0o40755, False),
            (0, 0o40775, False),
        ):

            def metadata(path, mode=mode, alias_uid=alias_uid):
                if path in directories:
                    return SimpleNamespace(
                        st_mode=mode if path == "/usr/lib" else 0o40755, st_uid=0
                    )
                if path == SYSTEM_PATHS[1]:
                    return SimpleNamespace(st_mode=0o120777, st_uid=alias_uid)
                if path == "/usr/lib/gnu-timeout":
                    return SimpleNamespace(st_mode=REGULAR, st_uid=0, st_dev=1, st_ino=2)
                raise FileNotFoundError(path)

            with (
                self.subTest(alias_uid=alias_uid, mode=mode),
                patch.object(timer.os, "lstat", side_effect=metadata),
                patch.object(timer.os, "readlink", return_value="../lib/gnu-timeout"),
                patch.object(
                    timer.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=0, stdout=GNU_VERSION),
                ) as probe,
            ):
                if accepted:
                    self.assertEqual(timer.select(), (SYSTEM_PATHS[1], "9.12"))
                    self.assertEqual(probe.call_args.args[0], (SYSTEM_PATHS[1], "--version"))
                else:
                    with self.assertRaises(RuntimeError):
                        timer.select()
                    probe.assert_not_called()

    def test_uutils_is_not_accepted_as_the_original_gnu_owner(self):
        info = SimpleNamespace(st_mode=0o100755, st_uid=0, st_dev=1, st_ino=2)

        def version(argv, **kwargs):
            text = (
                b"timeout (GNU coreutils) 9.7\n"
                if argv[0].endswith("gnutimeout")
                else b"timeout (uutils coreutils) 0.10.0\n"
            )
            return SimpleNamespace(returncode=0, stdout=text)

        with (
            patch.object(timer, "trusted_file", return_value=info),
            patch.object(timer.subprocess, "run", side_effect=version),
        ):
            self.assertEqual(timer.select(), ("/usr/bin/gnutimeout", "9.7"))
        with (
            patch.object(timer, "PATHS", ("/usr/bin/timeout",)),
            patch.object(timer, "trusted_file", return_value=info),
            patch.object(timer.subprocess, "run", side_effect=version),
        ):
            with self.assertRaisesRegex(RuntimeError, "existing GNU timeout required"):
                timer.select()

    def test_existing_gnu_timeout_distributions_use_the_fixed_system_binary(self):
        info = SimpleNamespace(st_mode=0o100755, st_uid=0, st_dev=1, st_ino=2)

        def metadata(path, owner):
            if path.endswith("gnutimeout"):
                raise FileNotFoundError()
            return info

        with (
            patch.object(timer, "trusted_file", side_effect=metadata),
            patch.object(
                timer.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout=b"timeout (GNU coreutils) 9.12\n"
                ),
            ),
        ):
            self.assertEqual(timer.select(), ("/usr/bin/timeout", "9.12"))

    def test_untrusted_changed_hanging_and_incomplete_providers_fail_before_exec(self):
        good = SimpleNamespace(st_mode=0o100755, st_uid=0, st_dev=1, st_ino=2)
        changed = SimpleNamespace(st_mode=0o100755, st_uid=0, st_dev=1, st_ino=3)
        for info in (
            SimpleNamespace(st_mode=0o100777, st_uid=0),
            SimpleNamespace(st_mode=0o100755, st_uid=1000),
        ):

            def metadata(path, info=info):
                if path in ("/", "/usr", "/usr/bin"):
                    return SimpleNamespace(st_mode=0o40755, st_uid=0)
                return info

            with (
                self.subTest(info=info),
                patch.object(timer.os, "lstat", side_effect=metadata),
                patch.object(timer.subprocess, "run") as probe,
            ):
                with self.assertRaises(RuntimeError):
                    timer.select()
                probe.assert_not_called()
        with (
            patch.object(timer, "PATHS", ("/usr/bin/timeout",)),
            patch.object(timer, "trusted_file", side_effect=[good, changed]),
            patch.object(
                timer.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout=b"timeout (GNU coreutils) 9.12\n"
                ),
            ),
        ):
            with self.assertRaises(RuntimeError):
                timer.select()
        for failure in (FileNotFoundError(), subprocess.TimeoutExpired("closed", 2)):
            with (
                self.subTest(failure=type(failure).__name__),
                patch.object(timer, "trusted_file", return_value=good),
                patch.object(timer.subprocess, "run", side_effect=failure),
            ):
                with self.assertRaises(RuntimeError):
                    timer.select()
        error = io.StringIO()
        with (
            patch.object(timer, "select", side_effect=RuntimeError("private detail")),
            patch.object(timer.os, "execv") as execute,
            redirect_stderr(error),
        ):
            self.assertEqual(timer.main(["1s", "private-command"]), 2)
            execute.assert_not_called()
        self.assertEqual(error.getvalue(), timer.PREREQUISITE + "\n")

    def test_exec_keeps_original_arguments_without_new_timer_or_session(self):
        args = ["--signal=TERM", "--kill-after=2s", "8s", "original-command", "literal;value"]

        class Executed(BaseException):
            pass

        with (
            patch.object(timer, "select", return_value=("/usr/bin/gnutimeout", "9.7")),
            patch.object(timer.os, "execv", side_effect=Executed) as execute,
        ):
            with self.assertRaises(Executed):
                timer.main(args)
        execute.assert_called_once_with("/usr/bin/gnutimeout", ("/usr/bin/gnutimeout", *args))
