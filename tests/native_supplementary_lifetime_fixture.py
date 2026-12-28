"""Real inert workers and the real Rust capture/cleanup/acquisition boundary."""

import json
import os
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SELECTED = "native_health_metadata_tests::lifecycle::supplementary_groups::lifetime_tests::supplementary_lifetime_boundary_controls"
CASES = ("omitted", "one", "pair", "named", "mixed")
GROUPS = (None, ["23456"], ["23456", "34567"], ["daemon"], ["daemon", "34567"])
WORKER = re.search(
    r'const GROUP_PROCESS: &str = r#"(.*?)"#;',
    (ROOT / "src/native_supplementary_groups_tests.rs").read_text(),
    re.S,
)[1]
ACTOR = r"""#!/usr/bin/python3
import http.client,json,os,socket,subprocess,sys,urllib.parse
from pathlib import Path
kind=Path(sys.argv[0]).name
with open(os.environ["DL_SG_TRACE"],"a") as out:out.write(json.dumps({"kind":"curl" if kind=="curl" else "outer"})+"\n")
if kind=="curl":os.execv("/usr/bin/curl",["/usr/bin/curl",*sys.argv[1:]])
args=sys.argv[1:]
if kind=="podman":
 assert args.pop(0)=="--remote=false"
else:
 assert args[:4]==["--config",os.environ["NATIVE_OUTER_RUN_DIRECTORY"]+"/docker-client","--host","unix:///var/run/docker.sock"]
 args=args[4:]
assert args[:2]==["exec",os.environ["NATIVE_OUTER_CONTAINER_ID"]]
args=args[2:]
assert args[:5]==["env","DOCKER_API_VERSION=1.56","docker","-H","unix:///dockerlens-native/docker.sock"]
args=args[5:]
if args[0]=="exec":
 if args[1:3]==["--user","12345:3456"]:
  assert args[4:]==["head","-c","4097","/etc/group"]
  os.execv("/usr/bin/head",["/usr/bin/head","-c","4097",os.environ["DL_SG_GROUP_FILE"]])
 assert args[1:3]==["--user","0:0"]
 index=int(args[3],16)-1
 assert args[4:6]==["sh","-c"] and args[7]=="sh"
 source=Path(os.environ["DL_SG_FIXTURE_SOURCE"]).read_text()
 import re
 prepare=re.search(r'const PREPARE: &str = r#"(.*?)"#;',source,re.S)[1]
 collect=re.search(r'const COLLECT: &str = r#"(.*?)"#;',source,re.S)[1]
 assert args[6] in (prepare,collect)
 assert args[8]==("1" if index>=6 else "23456")
 if args[6]==prepare:sys.exit(0)
 groups=[[],[23456],[23456,34567],[1],[1,34567]][index//2]
 membership=" ".join(map(str,sorted([3456,*groups])))
 lines=["pid 1"]
 for prefix in ("pre","post","root"):
  lines.extend([f"{prefix}_uid 12345 12345 12345 12345",f"{prefix}_gid 3456 3456 3456 3456",f"{prefix}_groups {membership}",f"{prefix}_cap 0000000000000000"])
 for name,gid,word in (("first",1 if index>=6 else 23456,"one"),("second",34567,"two")):
  granted=gid in groups
  lines.extend([f"{name} "+("0 written" if granted else "2 denied"),f"root_{name} sg-"+("worker-" if granted else "baseline-")+word])
 print("\n".join(lines))
 sys.exit(0)
assert args.pop(0)=="create"
name=None;label=None;user=None;groups=[]
while args[0].startswith("--"):
 key=args.pop(0);value=args.pop(0)
 if key=="--name":name=value
 elif key=="--label":label=value
 elif key=="--user":user=value
 elif key=="--group-add":groups.append(value)
 else:raise RuntimeError("unrecognized inert argument")
image=args.pop(0)
body={"Image":image,"User":user,"Cmd":args,"Labels":dict([label.split("=",1)]),"HostConfig":{}}
if groups:body["HostConfig"]["GroupAdd"]=groups
connection=http.client.HTTPConnection("localhost")
connection.sock=socket.socket(socket.AF_UNIX);connection.sock.connect(os.environ["DL_SG_LIFETIME_SOCKET"])
connection.request("POST","/v1.56/containers/create?name="+urllib.parse.quote(name),json.dumps(body),{"Content-Type":"application/json"})
response=connection.getresponse();data=json.loads(response.read());assert response.status==201
print(data["Id"])
"""
PYTHON = """#!/bin/sh
case "$1:$2" in
  */native-outer-observation.py:client-context) printf '%s\\n' '{"kind":"custody"}' >> "$DL_SG_TRACE" ;;
esac
exec /usr/bin/python3 "$@"
"""


def case(binary, mode, backend):
    with tempfile.TemporaryDirectory(prefix="dl-sg-lifetime-") as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        tools = root / "tools"
        tools.mkdir(mode=0o700)
        run_dir = root / "owner"
        run_dir.mkdir(mode=0o700)
        (run_dir / "docker-client").mkdir(mode=0o700)
        if mode == "custody_failure":
            run_dir.chmod(0o755)
        for name in ("curl", "docker", "podman"):
            (tools / name).write_text(ACTOR)
            (tools / name).chmod(0o700)
        (tools / "python3").write_text(PYTHON)
        (tools / "python3").chmod(0o700)
        group_file = root / "group"
        group_file.write_text("root:x:0:\ndaemon:x:1:\n")
        group_file.chmod(0o600)
        trace = root / "trace"
        endpoint = root / "engine.sock"
        names = [
            f"dl-sg-A1B2C3D4-{name}-{role}" for name in CASES for role in ("oracle", "rendered")
        ] + ["dl-sg-A1B2C3D4-unknown-rendered"]
        ids = [f"{i + 1:064x}" for i in range(11)]
        state = {}
        workers = []
        events = []
        peak = 0
        captured_live = []
        named_rendered_live_before_start = None
        injected = False

        def alive():
            return sum(worker.poll() is None for worker in workers)

        def start(index):
            nonlocal peak
            worker = subprocess.Popen(
                ["/bin/sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            workers.append(worker)
            state[index]["worker"] = worker
            peak = max(peak, alive())

        def view(index):
            item = state[index]
            running = item.get("worker") is not None and item["worker"].poll() is None
            body = item["body"]
            return {
                "Id": ids[index],
                "Name": "/" + names[index],
                "Image": "sha256:" + "c" * 64,
                "Config": {
                    **{k: v for k, v in body.items() if k != "HostConfig"},
                    "Entrypoint": None,
                },
                "HostConfig": body["HostConfig"],
                "Path": "sh",
                "Args": ["-c", WORKER],
                "State": {
                    "Status": "running" if running else "created",
                    "Running": running,
                    "Pid": item["worker"].pid if running else 0,
                    "Dead": False,
                    "Restarting": False,
                    "Paused": False,
                    "OOMKilled": False,
                    "StartedAt": "0001-01-01T00:00:00Z",
                    "Error": item["error"],
                },
                "RestartCount": 0,
                "Mounts": [],
                "NetworkSettings": {"Networks": {}, "Ports": {}},
            }

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def handle_request(self):
                nonlocal injected, named_rendered_live_before_start
                path = urllib.parse.urlsplit(self.path)
                parts = path.path.strip("/").split("/")
                api = parts.pop(0) if re.fullmatch(r"v[0-9]+\.[0-9]+", parts[0]) else ""
                route = "/".join(parts)
                index = None
                if route.startswith("containers/") and len(parts) >= 2:
                    key = urllib.parse.unquote(parts[1])
                    if key in ids:
                        index = ids.index(key)
                    elif key in names:
                        index = names.index(key)
                events.append((self.command, route, index))
                if self.command == "GET" and route in ("version", "info"):
                    if mode == "acquisition_failure":
                        return 503, {}
                    return 200, (
                        {
                            "Version": "29.8.1",
                            "ApiVersion": "1.56",
                            "MinAPIVersion": "1.40",
                            "Os": "linux",
                            "Arch": "amd64",
                        }
                        if route == "version"
                        else {
                            "ServerVersion": "29.8.1",
                            "Rootless": True,
                            "SecurityOptions": ["name=rootless"],
                            "Swarm": {"LocalNodeState": "inactive"},
                        }
                    )
                if self.command == "POST" and route == "containers/create":
                    name = urllib.parse.parse_qs(path.query)["name"][0]
                    index = names.index(name)
                    count = int(self.headers["Content-Length"])
                    assert count <= 4096
                    body = json.loads(self.rfile.read(count))
                    assert (
                        body["Image"] == "borrowed-fixture"
                        and body["User"] == "12345:3456"
                        and body["Cmd"] == ["sh", "-c", WORKER]
                    )
                    state[index] = {"exists": True, "body": body, "error": ""}
                    return 201, {"Id": ids[index], "Warnings": []}
                assert index is not None, "unexpected inert route"
                if self.command == "GET":
                    if not state.get(index, {}).get("exists"):
                        return 404, {}
                    if api == "v1.49":
                        captured_live.append(
                            all(state[i]["worker"].poll() is None for i in range(6))
                        )
                    result = view(index)
                    if (
                        mode == "identity_failure"
                        and len(captured_live) == 6
                        and api == "v1.56"
                        and index == 2
                        and not injected
                    ):
                        injected = True
                        result["Config"]["Labels"] = {"io.dockerlens.native-run": "FOREIGN"}
                    return 200, result
                if self.command == "POST" and route.endswith("/start"):
                    if index == 7:
                        named_rendered_live_before_start = alive()
                    if index == 10:
                        state[index]["error"] = (
                            "unable to find group dl-sg-unknown-group: no matching entries in group file"
                        )
                        return 500, {"message": state[index]["error"]}
                    if mode == "late_failure" and index == 7:
                        state[index]["error"] = "OCI runtime create failed"
                        return 500, {"message": state[index]["error"]}
                    start(index)
                    return 204, None
                if self.command == "DELETE":
                    worker = state[index].get("worker")
                    if worker is not None:
                        worker.terminate()
                        worker.wait(timeout=2)
                    state[index]["exists"] = False
                    if (mode == "early_failure" and index == 2) or (
                        mode == "cleanup_failure" and index == 10
                    ):
                        return 500, {}
                    return 204, None
                raise RuntimeError("unexpected inert operation")

            def answer(self):
                code, payload = self.handle_request()
                body = b"" if payload is None else json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_GET = answer
            do_POST = answer
            do_DELETE = answer

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        server = Server(str(endpoint), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(
                ("GITHUB_", "RUNNER_", "DOCKER_", "DOCKERLENS_", "CONTAINER_", "Image")
            )
        }
        env.update(
            PATH=str(tools) + ":" + os.environ["PATH"],
            DL_SG_LIFETIME_INERT="1",
            DL_SG_LIFETIME_CASE=mode,
            DL_SG_LIFETIME_SOCKET=str(endpoint),
            DL_SG_TRACE=str(trace),
            DL_SG_GROUP_FILE=str(group_file),
            DL_SG_FIXTURE_SOURCE=str(ROOT / "src/native_supplementary_groups_tests.rs"),
            NATIVE_OUTER_RUN_DIRECTORY=str(run_dir),
            NATIVE_OUTER_ENGINE=backend,
            NATIVE_OUTER_CONTAINER_ID="b" * 64,
            NATIVE_PODMAN_USE_SUDO="0",
            NATIVE_DOCKER_PACKAGE="",
        )
        if backend == "docker":
            env.update(
                GITHUB_ACTIONS="true",
                RUNNER_ENVIRONMENT="github-hosted",
                RUNNER_OS="Linux",
                GITHUB_REF="refs/heads/main",
                GITHUB_EVENT_NAME="push",
                GITHUB_REPOSITORY="Strukturpiloten/docker-lens",
                GITHUB_WORKFLOW_REF="Strukturpiloten/docker-lens/.github/workflows/check.yml@refs/heads/main",
                ImageOS="ubuntu26",
                ImageVersion="20261020.1.0",
            )
        try:
            child = subprocess.run(
                [binary, "--exact", SELECTED, "--nocapture"],
                env=env,
                capture_output=True,
                timeout=30,
                check=False,
            )
            if child.returncode:
                # The child has closed assertions/finite fields; no fixture data
                # is ever emitted by the server or actor.
                sys.stderr.buffer.write(child.stderr)
                raise RuntimeError("inert lifetime child failed")
            row = next(
                line.split(b": ", 1)[1]
                for line in child.stdout.splitlines()
                if line.startswith(b"LIFETIME_BOUNDARY: ")
            )
            observed = json.loads(row)
            transactions = [json.loads(line)["kind"] for line in trace.read_text().splitlines()]
            assert peak == (10 if mode == "baseline" else 0 if mode == "custody_failure" else 6)
            assert all(captured_live)
            if mode not in ("acquisition_failure", "custody_failure"):
                assert len(captured_live) == 6, "exactly six actual product inspect roots"
            delete_ids = [index for method, route, index in events if method == "DELETE"]
            assert len(delete_ids) == len(set(delete_ids)), "no mutation retry"
            if mode in ("baseline", "success", "cleanup_failure"):
                assert set(delete_ids) == set(range(11))
                expected = [
                    ("GET", f"containers/{key}/json", index)
                    for _ in range(2)
                    for index in range(11)
                    for key in (ids[index], names[index])
                ]
                assert events[-44:] == expected, "two GLOBAL final rounds remain after all roles"
            if mode in ("baseline", "success"):
                assert observed["cleanup_calls"] == 99 and observed["calls"] == 202
                assert transactions.count("curl") == 160
                assert transactions.count("outer") == transactions.count("custody") == 26
                assert len(events) == 173, "separate Engine/capture accounting"
                assert named_rendered_live_before_start == (7 if mode == "baseline" else 1)
            if (
                mode != "baseline"
                and captured_live
                and mode not in ("early_failure", "identity_failure")
            ):
                first_named = events.index(("GET", f"containers/{names[6]}/json", 6))
                assert sum(method == "DELETE" for method, _, _ in events[:first_named]) == 6
            if mode == "identity_failure":
                assert 2 not in delete_ids and observed["uncertain"]
            result = {
                "backend": backend,
                "mode": mode,
                "peak_real_inert_workers": peak,
                "named_rendered_live_before_start": named_rendered_live_before_start,
                "acquisition_inspects": len(captured_live),
                "all_six_live_at_acquisition": bool(captured_live) and all(captured_live),
                "curl_processes": transactions.count("curl"),
                "outer_processes": transactions.count("outer"),
                "real_custody_validations": transactions.count("custody"),
                "api_requests": len(events),
                "delete_attempts": len(delete_ids),
                "no_mutation_retries": True,
                **observed,
            }
            print(json.dumps(result), flush=True)
        finally:
            server.shutdown()
            server.server_close()
            for worker in workers:
                if worker.poll() is None:
                    worker.terminate()
                worker.wait(timeout=2)


if __name__ == "__main__":
    for backend in ("podman", "docker"):
        for mode in (
            "baseline",
            "success",
            "early_failure",
            "late_failure",
            "acquisition_failure",
            "identity_failure",
            "cleanup_failure",
            "custody_failure",
        ):
            case(sys.argv[1], mode, backend)
