"""Inert wire and transport controls for the SHM cleanup adapter."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
SPEC = importlib.util.spec_from_file_location("native_shm_cleanup", SCRIPTS / "native_shm_cleanup.py")
if SPEC is None or SPEC.loader is None:
    raise ImportError
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)

SOCKET = "/private/owned-engine.sock"
OWNER = "Ab12Cd34"
OWNER_KEY = "io.dockerlens.native-run"
IDENTIFIER = "a" * 64
NAME = f"dl-shm-{OWNER}-one_mib_plus_byte-rendered"
IMAGE = "docker.io/library/busybox:fixture@sha256:" + "b" * 64
CANARY = "PRIVATE_SHM_CLEANUP_CANARY"
CASES = ("omitted", "one_mib", "two_mib", "one_mib_plus_byte")


def inspect_path(version="1.56", key=NAME):
    return f"/v{version}/containers/{key}/json"


def native_inspect(name=NAME):
    return {
        "Id": IDENTIFIER,
        "Name": "/" + name,
        "Config": {"Image": IMAGE, "Labels": {OWNER_KEY: OWNER, "private": CANARY}},
        "State": {"Error": CANARY + "x" * 8000 + "\n" + "é"},
        "Args": [CANARY],
    }


def body(value):
    return json.dumps(value).encode("utf-8")


def response(payload, status=200):
    return f"HTTP/1.1 {status} Answer\r\nContent-Length: {len(payload)}\r\n\r\n".encode() + payload


class ScriptedSocket:
    def __init__(self, wire):
        self.pending = wire
        self.connections = []
        self.writes = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_exception):
        self.closed = True

    def settimeout(self, _timeout):
        pass

    def connect(self, address):
        self.connections.append(address)

    def sendall(self, data):
        self.writes.append(data)

    def recv(self, cap):
        chunk, self.pending = self.pending[:cap], self.pending[cap:]
        return chunk


class ShmCleanupTests(unittest.TestCase):
    def setUp(self):
        self.projector = helper.load_projector()

    def invoke(self, arguments):
        with (
            patch.object(helper, "load_projector", return_value=self.projector),
            patch.object(helper.os, "write", side_effect=lambda _fd, data: len(data)) as write,
        ):
            status = helper.main(arguments)
        return status, write.call_args_list

    def run_response(self, wire, path=None):
        path = inspect_path() if path is None else path
        stream = ScriptedSocket(wire)
        http = self.projector.HTTP
        with patch.object(http.socket, "socket", return_value=stream) as socket:
            result = self.invoke(["--socket", SOCKET, "--path", path])
        socket.assert_called_once_with(http.socket.AF_UNIX, http.socket.SOCK_STREAM)
        self.assertEqual(stream.connections, [SOCKET])
        self.assertEqual(stream.writes, [
            f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
            "Content-Type: application/json\r\n\r\n".encode("ascii"),
        ])
        self.assertTrue(stream.closed)
        return result

    def test_exact_profiles_keys_argument_pairs_and_request_budget(self):
        native = native_inspect()
        payload = body(native)
        expected = self.projector.encode(self.projector.project(200, payload))
        self.assertGreater(len(payload), 8192)
        self.assertEqual(json.loads(expected), {
            "status": 200,
            "body_bytes": len(payload),
            "object": {
                "Id": IDENTIFIER,
                "Name": "/" + NAME,
                "Config": {"Image": IMAGE, "Labels": {OWNER_KEY: OWNER}},
            },
        })
        self.assertNotIn(CANARY.encode(), expected)
        self.assertEqual(expected.count(b"\n"), 1)
        for version in ("1.41", "1.56"):
            keys = [IDENTIFIER] + [
                f"dl-shm-{OWNER}-{case}-{role}"
                for case in CASES for role in ("oracle", "rendered")
            ]
            for key in keys:
                path = inspect_path(version, key)
                for args in (
                    ["--socket", SOCKET, "--path", path],
                    ["--path", path, "--socket", SOCKET],
                ):
                    with (
                        self.subTest(version=version, key=key, first=args[0]),
                        patch.object(self.projector.HTTP, "request", return_value=(200, payload))
                        as request,
                    ):
                        self.assertEqual(self.invoke(args), (0, [call(1, expected)]))
                        request.assert_called_once_with(
                            SOCKET, "GET", path, timeout=7, max_response_bytes=65536,
                            max_request_bytes=8388608, content_type="application/json",
                        )

    def test_refuses_unexpected_missing_duplicate_and_abbreviated_options(self):
        path = inspect_path()
        for args in (
            [],
            ["--socket", SOCKET],
            ["--path", path],
            ["--socket", SOCKET, "--socket", SOCKET],
            ["--path", path, "--path", path],
            ["--socket", SOCKET, "--path", path, "--path", path],
            ["--socket", SOCKET, "--path", path, "--method", "DELETE"],
            ["--sock", SOCKET, "--path", path],
            ["--socket", SOCKET, "--pat", path],
            ["--socket=" + SOCKET, "--path", path],
            ["--socket", SOCKET, "--path=" + path],
            ["--socket", SOCKET, "--path", path, "--"],
            ["--help", SOCKET, "--path", path],
        ):
            with self.subTest(args=args), patch.object(self.projector.HTTP, "request") as request:
                self.assertEqual(self.invoke(args), (1, [call(2, helper.DIAGNOSTIC)]))
                request.assert_not_called()

    def test_kernel_cli_retains_its_independent_name_scope(self):
        with patch.object(self.projector.HTTP, "request") as request:
            with self.assertRaises(self.projector.ProjectionError):
                self.projector.request_projection(SOCKET, inspect_path())
        request.assert_not_called()

    def test_noncanonical_paths_and_socket_syntax_fail_before_connect(self):
        path = inspect_path()
        invalid_paths = (
            inspect_path("1.40"), inspect_path("1.57"), inspect_path("01.56"),
            inspect_path(key=IDENTIFIER[:-1]), inspect_path(key=IDENTIFIER + "a"),
            inspect_path(key=IDENTIFIER.upper()), inspect_path(key=""), path + "\n",
            path + "?size=true", path + "#fragment", path + "/",
            path.replace("/json", "/start"), path.replace("containers", "images"),
            path.replace("dl-shm-", "dl-ks-"), path.replace(OWNER, "Ab12Cd3"),
            path.replace(OWNER, "Ab12Cd345"), path.replace(OWNER, "Ab12Cd3é"),
            path.replace("one_mib_plus_byte", "one_mib_plus_byte_more"),
            path.replace("one_mib_plus_byte", "1mib"), path.replace("rendered", "rendered-oracle"),
            path.replace("rendered", "Rendered"), path.replace("dl-shm", "%64l-shm"),
            inspect_path(key="../" + NAME), "http://localhost" + path, "/" + path,
        )
        for candidate in invalid_paths:
            with (
                self.subTest(path=candidate),
                patch.object(self.projector.HTTP, "request") as request,
            ):
                args = ["--socket", SOCKET, "--path", candidate]
                self.assertEqual(self.invoke(args), (1, [call(2, helper.DIAGNOSTIC)]))
                request.assert_not_called()
        for invalid_socket in ("", "relative.sock", "--path", "/bad\x00.sock", "/bad\n.sock"):
            with (
                self.subTest(socket=invalid_socket),
                patch.object(self.projector.HTTP.socket, "socket") as socket,
            ):
                args = ["--socket", invalid_socket, "--path", path]
                self.assertEqual(self.invoke(args), (1, [call(2, helper.DIAGNOSTIC)]))
                socket.assert_not_called()

    def test_real_transport_framing_body_boundary_and_kernel_parity(self):
        inspect = body(native_inspect())
        absence = body({"message": CANARY})
        for version in ("1.41", "1.56"):
            for status, payload in ((200, inspect), (404, absence)):
                for size in (8188, 8189, 65536):
                    with self.subTest(version=version, status=status, size=size):
                        initial = (
                            payload if len(payload) <= size else body(native_inspect() | {"State": {}})
                        )
                        padded = initial.ljust(size, b" ")
                        expected = self.projector.encode(self.projector.project(status, padded))
                        self.assertEqual(json.loads(expected)["body_bytes"], size)
                        actual = self.run_response(response(padded, status), inspect_path(version))
                        self.assertEqual(actual, (0, [call(1, expected)]))
                        if status == 404:
                            self.assertIsNone(json.loads(expected)["object"])
                        self.assertNotIn(CANARY.encode(), expected)
        bounded = inspect.ljust(65536, b" ")
        self.assertEqual(
            self.run_response(response(bounded + b" ")), (1, [call(2, helper.DIAGNOSTIC)])
        )
        # Chunk metadata is not counted as body bytes.
        first, rest = inspect[:1024], inspect[1024:]
        chunked = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + f"{len(first):x}\r\n".encode() + first + b"\r\n"
            + f"{len(rest):x}\r\n".encode() + rest + b"\r\n0\r\n\r\n"
        )
        expected = self.projector.encode(self.projector.project(200, inspect))
        self.assertEqual(self.run_response(chunked), (0, [call(1, expected)]))
        for bad in (
            response(inspect)[:-1],
            response(b"{}") + b"trailing",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nX-Long: " + b"x" * 16384 + b"\r\n\r\n",
            chunked[:-1],
            chunked[:-2] + b"Trailer: value\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n",
        ):
            with self.subTest(response_size=len(bad)):
                self.assertEqual(self.run_response(bad), (1, [call(2, helper.DIAGNOSTIC)]))

    def test_full_body_contract_refuses_and_does_not_substitute_custody_fields(self):
        native = native_inspect()
        for field in ("Id", "Name", "Config"):
            invalid = native | {field: None}
            with self.subTest(field=field):
                self.assertEqual(
                    self.run_response(response(body(invalid))), (1, [call(2, helper.DIAGNOSTIC)])
                )
        small = body(native)
        invalid = (
            (200, b""), (200, b"[]"), (200, small[:-1]), (200, small + b"{}"),
            (200, small.replace(b'"State":', b'"State": {},"State":', 1)),
            (200, small.replace(b'"State":', b'"bad": 1e500,"State":', 1)),
            (200, small.replace(b'"State":', b'"bad": NaN,"State":', 1)),
            (200, small.replace(b'"State":', br'"bad": "\ud800","State":', 1)),
            (200, small.replace(b'"State":', b'"bad": "\xff","State":', 1)),
            (200, body(native | {"Id": IDENTIFIER.upper()})),
            (200, body(native | {"Name": "not-absolute"})),
            (200, body(native | {"Config": {"Image": IMAGE, "Labels": {OWNER_KEY: "short"}}})),
            (200, body(native | {"Config": {"Image": "x" * 8192, "Labels": {OWNER_KEY: OWNER}}})),
            (404, b"{}"), (404, b'{"message":false}'), (404, b'{"message":""}'),
            (404, b'{"message":"a","message":"b"}'), (404, b'{"message":"a","extra":0}'),
            (404, body({"message": "must be single line\n"})), (500, body({"message": CANARY})),
        )
        for status, payload in invalid:
            with self.subTest(status=status, length=len(payload)):
                self.assertEqual(
                    self.run_response(response(payload, status)), (1, [call(2, helper.DIAGNOSTIC)])
                )

        # A structurally valid but different owner must be shown as returned;
        # only the Rust owner can compare it against the already-bound slot.
        foreign = native | {
            "Id": "c" * 64,
            "Name": "/dl-shm-Other123-two_mib-oracle",
            "Config": {"Image": IMAGE + "-other", "Labels": {OWNER_KEY: "Other123"}},
        }
        payload = body(foreign)
        expected = self.projector.encode(self.projector.project(200, payload))
        self.assertEqual(
            json.loads(expected)["object"], {key: foreign[key] for key in ("Id", "Name", "Config")}
        )
        for key in (NAME, IDENTIFIER):
            self.assertEqual(
                self.run_response(response(payload), inspect_path(key=key)), (0, [call(1, expected)])
            )

    def test_malformed_transport_returns_and_output_failure_are_closed(self):
        args = ["--socket", SOCKET, "--path", inspect_path()]
        for value in (None, (200,), [200, b"{}"], (True, b"{}"), (200, "not bytes")):
            with (
                self.subTest(value=value),
                patch.object(self.projector.HTTP, "request", return_value=value) as request,
            ):
                self.assertEqual(self.invoke(args), (1, [call(2, helper.DIAGNOSTIC)]))
                request.assert_called_once()
        for result in (BrokenPipeError(CANARY), 1):
            with (
                self.subTest(write_result=type(result)),
                patch.object(
                    self.projector.HTTP, "request", return_value=(200, body(native_inspect()))
                ) as request,
                patch.object(helper, "load_projector", return_value=self.projector),
                patch.object(helper.os, "write", side_effect=[result, 27]) as write,
            ):
                self.assertEqual(helper.main(args), 1)
            request.assert_called_once()
            self.assertEqual(write.call_count, 2)
            self.assertEqual(write.call_args_list[-1], call(2, helper.DIAGNOSTIC))

    def test_isolated_script_invocation_resolves_fixed_siblings_from_another_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script_dir = root / "scripts"
            script_dir.mkdir()
            for name in ("native_shm_cleanup.py", "native_kernel_cleanup.py"):
                shutil.copyfile(SCRIPTS / name, script_dir / name)
            # Run the actual scripts by path with isolated Python. This
            # test-local sibling never creates a socket or starts a process.
            (script_dir / "native-unix-http.py").write_text(
                "class TransportError(Exception): pass\n"
                "def request(socket, method, path, **limits):\n"
                f"    assert (socket, method, path) == {(SOCKET, 'GET', inspect_path())!r}\n"
                "    return 404, b'{\"message\":\"absent\"}'\n",
                encoding="utf-8",
            )
            (root / "native_kernel_cleanup.py").write_text(
                f'raise RuntimeError("{CANARY}")\n', encoding="utf-8"
            )
            args = ["--socket", SOCKET, "--path", inspect_path()]
            result = subprocess.run(
                [sys.executable, "-IB", str(script_dir / "native_shm_cleanup.py"), *args],
                cwd=root,
                env=os.environ | {"PYTHONPATH": str(root)},
                check=False,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            self.assertEqual(result.stdout, self.projector.encode(
                self.projector.project(404, b'{"message":"absent"}')
            ))


if __name__ == "__main__":
    unittest.main()
