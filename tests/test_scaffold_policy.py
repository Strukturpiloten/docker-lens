"""Bounded bootstrap and release policy invariants."""

import hashlib
import json
import os
import re
import subprocess
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
DEBIAN_ROOTLESS_RECEIPT = "2026-12-21-debian-11-rootless-conformance.json"
DEBIAN_ROOTLESS_RECEIPT_SHA256 = "c6bade904b8a6b4c4c6a0234146042b36eb97bc0e9c61c7f232f16ea942d6ed0"
ROOTLESS_PUBLICATIONS = {
    "upstream-rootless": (
        "2026-12-08-upstream-rootless-conformance.json",
        "b889aec9354d1471da091d873edea8a2d3709ac7ff360822c5eeabf834e65e1b",
        "UPSTREAM_ROOTLESS_IMAGE",
        "/etc/systemd/user/docker.service",
    ),
}


class ScaffoldPolicyTests(unittest.TestCase):
    def workflow_flow_list(self, source: str, key: str) -> list[str]:
        match = re.search(r"(?m)^\s*" + re.escape(key) + r":\s*(\[[^\]]*\])", source)
        self.assertIsNotNone(match, f"missing {key} flow-list")
        assert match is not None
        return [item.strip() for item in match[1][1:-1].split(",") if item.strip()]

    def test_rust_minimum_and_development_toolchain_contract(self) -> None:
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        minimum = manifest["package"]["rust-version"]
        self.assertEqual(minimum, "1.98.1")
        self.assertEqual(manifest["package"]["edition"], "2024")
        self.assertRegex(minimum, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        channel = toolchain["toolchain"]["channel"]
        self.assertRegex(channel, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        self.assertGreaterEqual(tuple(map(int, channel.split("."))),
                                tuple(map(int, minimum.split("."))))
        self.assertTrue({"clippy", "rustfmt"}.issubset(toolchain["toolchain"]["components"]))
        # Clippy uses Cargo's rust-version unless an explicit override is added.
        for name in ("clippy.toml", ".clippy.toml"):
            path = ROOT / name
            if path.exists():
                config = tomllib.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(config.get("msrv", minimum), minimum)
        for name in ("README.md", "AGENTS.md", "docs/dependency-policy.md", "docs/verification.md"):
            with self.subTest(document=name):
                self.assertIn(f"Rust {minimum}", (ROOT / name).read_text(encoding="utf-8"))

    def test_release_gate_is_exact_candidate_and_native_required(self) -> None:
        workflow = (ROOT / ".github/workflows/release-validation.yml").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn('test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"', workflow)
        self.assertIn('test "$(git rev-parse origin/main)" = "$EXPECTED_SHA"', workflow)
        self.assertIn("needs: candidate", workflow)
        self.assertIn("./scripts/native-conformance.sh", workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertNotIn("cargo publish", workflow)
        api = workflow.split("  api:\n", 1)[1].split("  shared-release-gate:\n", 1)[0]
        self.assertIn("api_purpose: published", api)
        self.assertIn('release_type: ""', api)
        self.assertIn("PUBLISHED_API_CANDIDATE_SHA: ${{ needs.api.outputs.published_api_candidate_sha }}", workflow)
        self.assertIn('test "$PUBLISHED_API_CANDIDATE_SHA" = "$EXPECTED_SHA"', workflow)

    def assert_action_reference(self, action: str, *, nested: bool = False) -> None:
        if not nested and action in {
            "./.github/actions/setup-node",
            "./source/.github/actions/setup-node",
        }:
            composite = (ROOT / ".github/actions/setup-node/action.yml").read_text()
            references = re.findall(r"(?m)^\s*(?:- )?uses: (.+)", composite)
            self.assertTrue(references, "the owned composite must retain its pinned external Action")
            for reference in references:
                self.assert_action_reference(reference, nested=True)
        elif not nested and action.startswith("./_automation/.github/actions/"):
            self.assertIn(action, {
                "./_automation/.github/actions/shared-source",
                "./_automation/.github/actions/shared-python",
                "./_automation/.github/actions/shared-crate-publish",
            })
        elif not nested and action == "./.github/workflows/release-validation.yml":
            return
        elif not nested and action.startswith("Strukturpiloten/boxferry/.github/workflows/shared-"):
            self.assertRegex(action, r"^Strukturpiloten/boxferry/\.github/workflows/shared-[a-z-]+\.yml@[0-9a-f]{40} # automation-v1 interface v1$")
        else:
            self.assertFalse(action.startswith("./"), "unknown local Action path")
            self.assertRegex(action, r"^[^@]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$")

    def test_only_owned_local_composites_can_expand_to_pinned_actions(self) -> None:
        for action in ("./.github/actions/setup-node", "./source/.github/actions/setup-node"):
            self.assert_action_reference(action)
        invalid = (
            "./.github/actions/unknown",
            "./source/.github/actions/setup-node-extra",
            "./.github/actions/setup-node@" + "a" * 40 + " # v7.1.0",
            "actions/setup-node@main # v7.1.0",
            "actions/setup-node@" + "a" * 40,
        )
        for action in invalid:
            with self.subTest(action=action), self.assertRaises(AssertionError):
                self.assert_action_reference(action)
        for action in ("actions/setup-node@main # v7.1.0", "./_automation/.github/actions/shared-python"):
            with patch.object(Path, "read_text", return_value="  - uses: " + action), self.assertRaises(AssertionError):
                self.assert_action_reference("./.github/actions/setup-node")

    def native_image_pins(self, renovate: dict, source: str) -> list[re.Match[str]]:
        native_managers = [manager for manager in renovate["customManagers"]
                           if manager["managerFilePatterns"] == [r"/^scripts\/native-conformance\.sh$/"]]
        self.assertEqual(len(native_managers), 1)
        native_manager = native_managers[0]
        native_extractor = re.sub(
            r"\(\?<(\w+)>", r"(?P<\1>", native_manager["matchStrings"][0]
        )
        return list(re.finditer(native_extractor, source))

    def test_action_pins_and_renovate_ownership(self) -> None:
        renovate = json.loads((ROOT / "renovate.json").read_text())
        self.assertEqual(renovate["enabledManagers"],
                         ["cargo", "github-actions", "rust-toolchain", "custom.regex"])
        self.assertEqual(len(renovate["extends"]), 2)
        for reference in renovate["extends"]:
            self.assertRegex(reference, r"^github>Strukturpiloten/boxferry//renovate-presets/(common|rust)#[0-9a-f]{40}$")
        native_script = (ROOT / "scripts/native-conformance.sh").read_text()
        pins = self.native_image_pins(renovate, native_script)
        expected_tags = {
            "ghcr.io/strukturpiloten/docker-29-rootful": "v29.8.1",
            "ghcr.io/strukturpiloten/docker-29-8-1-conformance-rootless": "v29.8.1",
            "docker.io/library/busybox": "1.37.0",
        }
        self.assertEqual(len(pins), len(expected_tags))
        self.assertEqual({pin.group("datasource") for pin in pins}, {"docker"})
        self.assertEqual({pin.group("depName"): pin.group("currentValue") for pin in pins}, expected_tags)
        for pin in pins:
            self.assertIn(f"='{pin.group('depName')}:", pin.group())
            self.assertRegex(pin.group("currentDigest"), r"^sha256:[0-9a-f]{64}$")
        policy = (ROOT / "docs/dependency-policy.md").read_text(encoding="utf-8")
        active_sections = re.findall(
            r"(?ms)^## Active native image ownership[ \t]*\n(.*?)(?=^#{1,2}[ \t]|\Z)", policy,
        )
        self.assertEqual(len(active_sections), 1, "expected exactly one active native image ownership section")
        documented_pins = re.findall(
            r"[^\s`<>()\[\],]+@[a-zA-Z][a-zA-Z0-9_+.-]*:[^\s`<>()\[\],]+", active_sections[0],
        )
        self.assertCountEqual(
            documented_pins,
            [f"{pin.group('depName')}:{pin.group('currentValue')}@{pin.group('currentDigest')}" for pin in pins],
            "active dependency policy pins must match the harness",
        )
        image_rule, = [rule for rule in renovate["packageRules"]
                       if rule.get("matchFileNames") == ["scripts/native-conformance.sh"]]
        self.assertCountEqual(image_rule["matchPackageNames"], expected_tags)
        self.assertIs(image_rule["enabled"], False)
        self.assertIs(image_rule["pinDigests"], True)
        self.assertNotIn("DEBIAN_DOCKER_PACKAGE", native_script)
        outer_runtime = (ROOT / "scripts/native-outer-runtime.sh").read_text()
        self.assertIn("--image-volume=ignore", outer_runtime)
        self.assertNotIn("--oom-score-adj=0", outer_runtime)
        self.assertIn("start=(/usr/local/bin/start-dockerd", outer_runtime)
        self.assertIn("native_outer_bridge_command 120 create-daemon", native_script)
        self.assertNotIn("apt-get", native_script)
        self.assertNotIn("native-apt-install.sh", native_script)
        self.assertNotIn("native-debian-snapshot.sh", native_script)
        self.assertIn('"$volume" >/dev/null', native_script)
        self.assertIn('"$volume"', native_script)
        for workflow in (ROOT / ".github/workflows").glob("*.yml"):
            for action in re.findall(r"(?m)^\s*(?:- )?uses: (.+)", workflow.read_text()):
                self.assert_action_reference(action)
        for name in ("check.yml", "release-validation.yml", "native-validation.yml"):
            workflow = (ROOT / ".github/workflows" / name).read_text()
            self.assertIn("name: dockerlens-native-${{ matrix.lane }}", workflow)
            self.assertIn("if-no-files-found: error", workflow)
            self.assertIn("DOCKERLENS_NATIVE_CANDIDATE_SHA:", workflow)

    def test_historical_debian_image_refresh_is_maintenance_only(self) -> None:
        raw_record = (ROOT / "docs/evidence/maintenance/2026-10-23-debian-11-images.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw_record).hexdigest(),
                         "0421f0ca0df69c9ecff4d9890306fb0b55e1b17f6c0d933e81b49dc228314787")
        record = json.loads(raw_record)
        self.assertEqual(record["purpose"], "publication-maintenance-only")
        self.assertIs(record["native_admission"], False)
        self.assertEqual(record["source_repository"], "Strukturpiloten/containers")
        self.assertEqual(record["source_revision"], "d148838d2b1234f5a898ff2a6d4e7393a259d92c")
        self.assertEqual((record["run_id"], record["run_attempt"]), ("39919296714", "1"))
        self.assertEqual([image["lane"] for image in record["images"]],
                         ["debian11-rootful", "debian11-rootless"])
        source = (ROOT / "scripts/native-conformance.sh").read_text()
        renovate = json.loads((ROOT / "renovate.json").read_text())
        pins = self.native_image_pins(renovate, source)
        for image in record["images"]:
            with self.subTest(lane=image["lane"]):
                self.assertNotIn(image["image"], {pin.group("depName") for pin in pins})
                self.assertEqual(set(image["architecture_digests"]), {"amd64", "arm64"})
                for digest in image["architecture_digests"].values():
                    self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")
                self.assertRegex(image["extracted_receipt_sha256"], r"^[0-9a-f]{64}$")
                self.assertRegex(image["release_result_artifact_id"], r"^[1-9][0-9]*$")
                self.assertEqual(image["release_result_artifact_name"],
                                 image["image"].rsplit("/", 1)[1] + "-release-result")

    def assert_rootless_publication(self, lane: str, raw_record: bytes, source: str, bootstrap: str) -> None:
        _, receipt_digest, assignment, packaged_path = ROOTLESS_PUBLICATIONS[lane]
        self.assertEqual(
            hashlib.sha256(raw_record).hexdigest(), receipt_digest, "receipt checksum mismatch"
        )
        record = json.loads(raw_record)
        self.assertEqual(record["schema_version"], 1)
        self.assertEqual(record["purpose"], "publication-maintenance-only")
        self.assertIs(record["native_admission"], False)
        (image,) = record["images"]
        self.assertEqual(image["lane"], lane)
        reference = f"'{image['image']}:{image['tag']}@{image['index_digest']}'"
        self.assertEqual(
            re.findall(rf"(?m)^{assignment}=(.*)$", source),
            [reference],
            "active assignment mismatch",
        )

        renovate = json.loads((ROOT / "renovate.json").read_text())
        pins = self.native_image_pins(renovate, source)
        matches = [pin for pin in pins if pin.group("depName") == image["image"]]
        self.assertEqual(len(matches), 1)
        pin = matches[0]
        self.assertEqual(
            pin.group("currentValue", "currentDigest"), (image["tag"], image["index_digest"])
        )
        self.assertEqual(pin.group().splitlines()[-1], f"{assignment}={reference}")

        packaged = image["packaged_files"][packaged_path]
        self.assertEqual((packaged["mode"], packaged["uid"], packaged["gid"]), ("0644", 0, 0))
        digest = packaged["sha256"].removeprefix("sha256:")
        self.assertIn(f"  {lane})\n    input={packaged_path}\n    digest={digest} ;;", bootstrap)
        self.assertEqual(
            re.findall(r"(?m)^    local paperless_image=(.*)$", bootstrap),
            [reference],
            "Paperless assignment mismatch",
        )

    def test_rootless_conformance_publications_bind_active_pins(self) -> None:
        harness = ROOT / "scripts/native-conformance.sh"
        self.assertTrue(harness.stat().st_mode & 0o111)
        source = harness.read_text()
        bootstrap = (ROOT / "scripts/native-outer-runtime.sh").read_text()
        for lane, (filename, _, _, _) in ROOTLESS_PUBLICATIONS.items():
            with self.subTest(lane=lane):
                receipt = (ROOT / "docs/evidence/maintenance" / filename).read_bytes()
                self.assert_rootless_publication(lane, receipt, source, bootstrap)

    def test_rootless_conformance_publications_refuse_wrong_pins_and_receipts(self) -> None:
        source = (ROOT / "scripts/native-conformance.sh").read_text()
        bootstrap = (ROOT / "scripts/native-outer-runtime.sh").read_text()
        lane = "upstream-rootless"
        filename, _, assignment, _ = ROOTLESS_PUBLICATIONS[lane]
        directory = ROOT / "docs/evidence/maintenance"
        receipt = (directory / filename).read_bytes()
        historical = (directory / DEBIAN_ROOTLESS_RECEIPT).read_bytes()
        current = re.search(rf"(?m)^{assignment}=(.*)$", source)[1]
        other = re.search(r"(?m)^UPSTREAM_ROOTFUL_IMAGE=(.*)$", source)[1]
        stale = current.split("@")[0] + "@sha256:075f6b6e6f15960ebf3bca6496331ee6b0e32d96b7824cbac382ae5b296f0d7c'"
        for variant, replacement in (("swapped", other), ("stale", stale)):
            with self.subTest(pin=variant):
                changed = source.replace(f"{assignment}={current}", f"{assignment}={replacement}", 1)
                self.assertNotEqual(source, changed)
                with self.assertRaisesRegex(AssertionError, "active assignment mismatch"):
                    self.assert_rootless_publication(lane, receipt, changed, bootstrap)
        for variant, raw in (("retired Debian", historical), ("tampered", receipt + b" ")):
            with self.subTest(receipt=variant):
                with self.assertRaisesRegex(AssertionError, "receipt checksum mismatch"):
                    self.assert_rootless_publication(lane, raw, source, bootstrap)

    def test_upstream_rebuild_preserves_historical_receipt_and_refuses_its_tuple(self) -> None:
        old = (ROOT / "docs/evidence/maintenance/2026-12-03-upstream-rootless-conformance.json").read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(),
                         "0660e3a09952613836f308442d909e31aa42a7ebbfdc568c036ca7ee065c1ac1")
        filename, _, assignment, _ = ROOTLESS_PUBLICATIONS["upstream-rootless"]
        receipt = (ROOT / "docs/evidence/maintenance" / filename).read_bytes()
        source = (ROOT / "scripts/native-conformance.sh").read_text()
        bootstrap = (ROOT / "scripts/native-outer-runtime.sh").read_text()
        active = json.loads(receipt)["images"][0]
        previous = json.loads(old)["images"][0]
        current_digest, old_digest = active["index_digest"], previous["index_digest"]
        self.assertEqual(active["version_release_source_revision"], json.loads(old)["source_revision"])
        self.assertEqual(active["packaged_files"]["/etc/systemd/user.conf.d/90-dockerlens-pids-leaf.conf"], {
            "sha256": "sha256:bb59bb9307583a3fa94e58bbdb8129a715f6a5a115efaf94fe2052bb735f69ec",
            "mode": "0644", "uid": 0, "gid": 0,
        })
        self.assertIn(f"{assignment}='{active['image']}:{active['tag']}@{current_digest}'", source)
        self.assertNotEqual(current_digest, old_digest)
        for label, script, runtime, message in (
            ("canonical", source.replace(current_digest, old_digest), bootstrap, "active assignment mismatch"),
            ("Paperless", source, bootstrap.replace(current_digest, old_digest), "Paperless assignment mismatch"),
        ):
            with self.subTest(stale=label), self.assertRaisesRegex(AssertionError, message):
                self.assert_rootless_publication("upstream-rootless", receipt, script, runtime)

    def test_historical_debian_successor_preserves_receipt_lineage(self) -> None:
        receipts = ROOT / "docs/evidence/maintenance"
        old = (receipts / "2026-12-03-debian-11-rootless-conformance.json").read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(),
                         "938e364d9fc18ebc517723de13f6417331ad851836867fc06004abf80fb99992")
        receipt = (receipts / DEBIAN_ROOTLESS_RECEIPT).read_bytes()
        self.assertEqual(hashlib.sha256(receipt).hexdigest(), DEBIAN_ROOTLESS_RECEIPT_SHA256)
        record = json.loads(receipt)
        self.assertEqual(record["purpose"], "publication-maintenance-only")
        self.assertIs(record["native_admission"], False)
        active, = record["images"]
        previous, = json.loads(old)["images"]
        current_digest, old_digest = active["index_digest"], previous["index_digest"]
        self.assertNotEqual(current_digest, old_digest)
        self.assertEqual(active["version_release_source_revision"], json.loads(old)["source_revision"])
        self.assertEqual(
            {name: active["packaged_files"][name] for name in previous["packaged_files"]},
            previous["packaged_files"],
        )
        self.assertEqual(active["packaged_files"]["/etc/systemd/user.conf.d/90-dockerlens-pids-leaf.conf"], {
            "sha256": "sha256:bb59bb9307583a3fa94e58bbdb8129a715f6a5a115efaf94fe2052bb735f69ec",
            "mode": "0644", "uid": 0, "gid": 0,
        })
        self.assertEqual(active["lane"], "debian11-rootless")
        self.assertEqual(previous["lane"], "debian11-rootless")

    def test_debian_successor_binds_finalized_image_on_mixed_producer_run(self) -> None:
        record = json.loads((ROOT / "docs/evidence/maintenance" / DEBIAN_ROOTLESS_RECEIPT).read_bytes())
        self.assertEqual((record["source_revision"], record["run_id"], record["run_attempt"]),
                         ("a04b612b740313cb8d8235eb627bec66186b842f", "50827686641", "1"))
        self.assertEqual(record["publication"], {
            "run_conclusion": "failure",
            "debian_build_jobs": {"amd64": "156868099698", "arm64": "156868099712"},
            "debian_publish_job": "156870704694", "debian_finalize_job": "156872323859",
            "debian_image_conclusion": "success", "upstream_failed_job": "156868099858",
            "upstream_publish_conclusion": "skipped", "upstream_finalize_conclusion": "skipped",
        })
        self.assertIs(record["native_admission"], False)
        image, = record["images"]
        self.assertEqual(image["release_result_artifact_id"], "17447914846")
        self.assertEqual(image["maintenance_evidence"]["asset_id"], "916407010")
        self.assertEqual(set(image["native_architectures"]), {"amd64", "arm64"})
        for arch, native in image["native_architectures"].items():
            with self.subTest(arch=arch):
                self.assertEqual(native["capture_attempt"], "1")
                self.assertEqual(native["scan_admission"], "isolated-test")
                self.assertEqual(native["manifest_digest"], image["architecture_digests"][arch])
                self.assertEqual(native["config_digest"], image["config_digests"][arch])
                self.assertEqual(native["manifest_digest"],
                                 image["attestations"]["architecture_sboms"][arch]["subject_digest"])
                probe = native["packaged_files"]["/usr/local/bin/docker-pids-probe"]
                self.assertEqual((probe["mode"], probe["uid"], probe["gid"]), ("0755", 0, 0))
        self.assertNotEqual(
            image["native_architectures"]["amd64"]["packaged_files"],
            image["native_architectures"]["arm64"]["packaged_files"],
        )
        self.assertEqual(image["index_digest"], image["attestations"]["index_provenance"]["subject_digest"])

    def test_scripts_have_distinct_scope(self) -> None:
        fast = (ROOT / "scripts/format-lint.sh").read_text()
        complete = (ROOT / "scripts/check-all.sh").read_text()
        native = (ROOT / "scripts/native-conformance.sh").read_text()
        self.assertNotIn("cargo test", fast)
        self.assertIn("cargo test --all-targets --locked", complete)
        self.assertIn("scripts/validation-plan.py run --task documentation", complete)
        self.assertIn("scripts/validation-plan.py run --task api-development", complete)
        self.assertNotIn("cargo semver-checks", complete)
        api = (ROOT / ".github/workflows/check.yml").read_text().split("  api:\n", 1)[1].split("  documentation:\n", 1)[0]
        self.assertIn("api_purpose: development", api)
        self.assertIn("initial_api_contract: false", api)
        self.assertIn("exit 1", native)
        self.assertIn("podman_cmd=(sudo -n podman)", native)
        self.assertIn('"$script_dir/native_gnu_timeout.py" --signal=TERM --kill-after=2s 8s "${podman_cmd[@]}" "$@"', native)
        self.assertIn('"${podman_cmd[@]:0:2}" "$timer" --signal=TERM --kill-after=2s 8s "${podman_cmd[@]:2}" "$@"', native)
        self.assertIn('case "$timer" in /usr/bin/gnutimeout|/usr/bin/timeout)', native)
        for owned_cleanup in (
            'cleanup_container "$container" container "$outer_container_id" "$outer_attempted"',
            'cleanup_container "$sidecar" sidecar "$sidecar_container_id" "$sidecar_attempted"',
            'cleanup_remove "$role" rm --force --time 0 "$id"',
            'cleanup_remove network network rm "$outer_network"',
            'cleanup_remove volume volume rm "$volume"',
        ):
            self.assertIn(owned_cleanup, native)
        self.assertNotIn('cleanup_remove "$role" rm --force --time 0 "$name"', native)
        self.assertIn("run-exact-native-test.sh\" acquisition live_read_only_acquisition_matches_oracle", native)
        self.assertIn("run-exact-native-test.sh\" native_target live_target_render_matches_engine", native)
        exact = (ROOT / "scripts/run-exact-native-test.sh").read_text()
        self.assertIn("-- --ignored --list", exact)
        self.assertIn("1 passed; 0 failed; 0 ignored", exact)
        self.assertNotIn("system prune", native)
        self.assertNotIn("volume prune", native)

    def test_complete_gate_checks_declared_msrv_and_propagates_failure(self) -> None:
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        minimum = manifest["package"]["rust-version"]
        complete = (ROOT / "scripts/check-all.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", complete)
        self.assertIn('\n"$(dirname "$0")/check-msrv.sh"\n', complete)
        self.assertLess(complete.index("check-msrv.sh"), complete.index("cargo test --all-targets"))
        for workflow in ("native-validation.yml", "release-validation.yml"):
            self.assertIn("./scripts/check-all.sh --check",
                          (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as temporary:
            fake = Path(temporary) / "rustup"
            trace = Path(temporary) / "trace"
            cargo_trace = Path(temporary) / "cargo-trace"
            fake.write_text("#!/usr/bin/env bash\n"
                            "printf '%s\\n' \"$*\" >> \"$MSRV_TRACE\"\n"
                            "if [[ $1 == run ]]; then exit 37; fi\n", encoding="utf-8")
            fake.chmod(0o755)
            cargo = Path(temporary) / "cargo"
            cargo.write_text("#!/usr/bin/env bash\n"
                             "printf '%s\\n' \"$*\" >> \"$CARGO_TRACE\"\n", encoding="utf-8")
            cargo.chmod(0o755)
            env = dict(os.environ, PATH=f"{temporary}:{os.environ['PATH']}",
                       MSRV_TRACE=str(trace), CARGO_TRACE=str(cargo_trace))
            result = subprocess.run([str(ROOT / "scripts/check-all.sh"), "--check"], env=env,
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 37)
            self.assertEqual(trace.read_text(encoding="utf-8").splitlines(), [
                f"toolchain install {minimum} --profile minimal --no-self-update",
                f"run {minimum} cargo check --all-targets --locked",
            ])
            self.assertEqual(cargo_trace.read_text(encoding="utf-8").splitlines(), [
                "fmt --all -- --check", "clippy --all-targets --locked -- -D warnings",
            ])

    def test_msrv_check_uses_manifest_and_refuses_invalid_or_failed_toolchains(self) -> None:
        script = (ROOT / "scripts/check-msrv.sh").read_text(encoding="utf-8")
        for minimum, install_exit, run_exit, expected_exit, expected_calls in (
            ("1.99.2", 0, 0, 0, 2),
            ("1.99.2", 31, 0, 31, 1),
            ("1.99.2", 0, 37, 37, 2),
            ("1.98", 0, 0, 1, 0),
            ("stable", 0, 0, 1, 0),
        ):
            with self.subTest(minimum=minimum, install_exit=install_exit, run_exit=run_exit):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    scripts = root / "scripts"
                    scripts.mkdir()
                    check = scripts / "check-msrv.sh"
                    check.write_text(script, encoding="utf-8")
                    (root / "Cargo.toml").write_text(
                        f'[package]\nrust-version = "{minimum}"\n', encoding="utf-8")
                    trace = root / "trace"
                    rustup = root / "rustup"
                    rustup.write_text(
                        '#!/usr/bin/env bash\n'
                        'printf \'%s\\n\' "$*" >> "$MSRV_TRACE"\n'
                        'if [[ $1 == toolchain ]]; then exit "$INSTALL_EXIT"; fi\n'
                        'exit "$RUN_EXIT"\n', encoding="utf-8")
                    rustup.chmod(0o755)
                    env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                               MSRV_TRACE=str(trace), INSTALL_EXIT=str(install_exit),
                               RUN_EXIT=str(run_exit))
                    result = subprocess.run(["bash", str(check)], env=env,
                                            capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, expected_exit)
                    calls = trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
                    self.assertEqual(calls, [
                        f"toolchain install {minimum} --profile minimal --no-self-update",
                        f"run {minimum} cargo check --all-targets --locked",
                    ][:expected_calls])
                    if expected_calls == 0:
                        self.assertIn("must be an exact Rust release", result.stderr)

    def native_job_step(self, job: str, step_id: str) -> str:
        matches = [
            step
            for step in re.split(r"(?m)(?=^      - )", job)
            if f"        id: {step_id}\n" in step
        ]
        self.assertEqual(len(matches), 1, f"expected one native step with id {step_id}")
        return matches[0]

    def native_lane_recorder(self, name: str, job: str, source: str) -> str:
        execution = self.native_job_step(job, "native-execution")
        upload = self.native_job_step(job, "native-artifact")
        recorder = self.native_job_step(job, "lane-result")
        self.assertLess(job.index(execution), job.index(upload))
        self.assertLess(job.index(upload), job.index(recorder))

        is_check = name == "check.yml"
        candidate = "${{ github.sha }}" if is_check else "${{ inputs.expected_sha }}"
        self.assertIn(
            '        run: ./scripts/native-conformance.sh "${{ matrix.lane }}"\n', execution
        )
        self.assertEqual(
            re.findall(r"(?m)^          DOCKERLENS_NATIVE_CANDIDATE_SHA: (.+)$", execution),
            [candidate],
        )
        self.assertIn(
            "          DOCKERLENS_NATIVE_EVIDENCE_DIR: ${{ runner.temp }}/dockerlens-native-evidence\n",
            execution,
        )

        self.assertNotRegex(execution, r"(?m)^        if:")
        self.assertRegex(upload, r"^      - uses: actions/upload-artifact@")
        self.assertCountEqual(
            re.findall(r"(?m)^          (?:name|path|if-no-files-found): .+$", upload),
            [
                "          name: dockerlens-native-${{ matrix.lane }}",
                "          path: ${{ runner.temp }}/dockerlens-native-evidence/${{ matrix.lane }}.json",
                "          if-no-files-found: error",
            ],
        )
        self.assertNotRegex(upload, r"(?m)^        if:")
        self.assertEqual(
            re.findall(r"(?m)^        if: (.+)$", recorder),
            [
                "steps.native-execution.outcome == 'success' && steps.native-artifact.outcome == 'success'"
            ],
        )
        self.assertEqual(re.findall(r"(?m)^          EXPECTED_SHA: (.+)$", recorder), [candidate])
        self.assertIn("          NATIVE_LANE: ${{ matrix.lane }}\n", recorder)

        gate_job, gate_step = {
            "check.yml": ("check-gate", "Fail on skipped, cancelled, or failed validation"),
            "native-validation.yml": ("native-gate", "Reject failed, skipped, or cancelled lanes"),
            "release-validation.yml": (
                "release-gate",
                "Fail on skipped, cancelled, or failed validation",
            ),
        }[name]
        gate = source.split(f"  {gate_job}:\n", 1)[1].split(f"      - name: {gate_step}\n", 1)[1]
        guard = re.split(r"(?m)^      - ", gate, maxsplit=1)[0]
        self.assertEqual(
            re.findall(r"(?m)^          NATIVE_RESULT: (.+)$", guard),
            ["${{ needs.native-conformance.result }}"],
        )
        if is_check:
            self.assertNotRegex(guard, r"(?m)^          GITHUB_SHA:")
        else:
            self.assertEqual(re.findall(r"(?m)^          EXPECTED_SHA: (.+)$", guard), [candidate])
        expected = "GITHUB_SHA" if is_check else "EXPECTED_SHA"
        for mode in ("rootful", "rootless"):
            key = f"{mode}_sha"
            variable = f"{mode.upper()}_SHA"
            self.assertIn(f"{key}: ${{{{ steps.lane-result.outputs.{key} }}}}", job)
            self.assertEqual(
                re.findall(rf"(?m)^          {variable}: (.+)$", guard),
                [f"${{{{ needs.native-conformance.outputs.{key} }}}}"],
            )
            self.assertIn(f'test "${variable}" = "${expected}"', guard)

        return textwrap.dedent(recorder.split("        run: |\n", 1)[1])

    def test_each_native_workflow_requires_exact_two_lanes(self) -> None:
        workflows = ROOT / ".github/workflows"
        expected = {"check.yml", "native-validation.yml", "release-validation.yml"}
        self.assertFalse((workflows / "hosted-zero-swap-trial.yml").exists())
        self.assertEqual(
            {
                path.name
                for path in workflows.glob("*.yml")
                if "native-conformance.sh" in path.read_text()
            },
            expected,
        )
        for name in sorted(expected):
            with self.subTest(workflow=name):
                source = (workflows / name).read_text()
                job = source.split("  native-conformance:\n", 1)[1].split("\n\n", 1)[0]
                matrix = job.split("      matrix:\n", 1)[1].split("    steps:\n", 1)[0]
                normalized = re.sub(r"\s+", "", matrix).replace(",]", "]")
                self.assertEqual(normalized, "lane:[upstream-rootful,upstream-rootless]")
                self.assertIn("fail-fast: false", job)
                self.assertNotIn("continue-on-error:", job)
                script = self.native_lane_recorder(name, job, source)
                candidate_sha = ("a" if name == "check.yml" else "b") * 40
                with tempfile.TemporaryDirectory() as directory:
                    output = Path(directory) / "output"
                    for lane, key, sha in (
                        ("upstream-rootful", "rootful_sha", candidate_sha),
                        ("upstream-rootless", "rootless_sha", candidate_sha),
                        ("debian11-rootful", "", candidate_sha),
                        ("debian11-rootless", "", candidate_sha),
                        ("upstream-rootless", "", ""),
                    ):
                        output.unlink(missing_ok=True)
                        result = subprocess.run(
                            ["bash", "-c", script],
                            env=dict(
                                os.environ,
                                NATIVE_LANE=lane,
                                EXPECTED_SHA=sha,
                                GITHUB_OUTPUT=str(output),
                            ),
                            capture_output=True,
                            timeout=10,
                            check=False,
                        )
                        self.assertEqual(result.returncode == 0, bool(key), result.stderr)
                        if key:
                            self.assertEqual(output.read_text(), f"{key}={sha}\n")
                        else:
                            self.assertFalse(output.exists())

    def test_native_lanes_and_release_aggregate_remain_required(self) -> None:
        check = (ROOT / ".github/workflows/check.yml").read_text()
        release = (ROOT / ".github/workflows/release-validation.yml").read_text()
        expected_lanes = ["upstream-rootful", "upstream-rootless"]
        self.assertEqual(self.workflow_flow_list(check, "lane"), expected_lanes)
        self.assertEqual(self.workflow_flow_list(release, "lane"), expected_lanes)
        self.assertEqual(self.workflow_flow_list(check.split("  check-gate:\n", 1)[1], "needs"),
                         ["validation-plan", "rust", "msrv", "dependencies", "api", "documentation",
                          "lockfile-release-age", "native-conformance"])
        native_job = check.split("  native-conformance:\n", 1)[1].split("  check-gate:\n", 1)[0]
        self.assertIn("if: github.event_name == 'push' && github.ref == 'refs/heads/main'", native_job)
        self.assertEqual(check.count("./scripts/native-conformance.sh"), 1)
        self.assertNotIn("pull_request_target:", check)
        self.assertIn('test "$NATIVE_RESULT" = skipped', check)
        self.assertIn('test "$NATIVE_RESULT" = success', check)
        self.assertIn("fail-fast: false", release)
        self.assertIn("if: always()", release)
        self.assertEqual(self.workflow_flow_list(release.split("  release-gate:\n", 1)[1], "needs"),
                         ["candidate", "native-conformance", "dependencies", "api", "shared-release-gate"])
        self.assertIn('test "$NATIVE_RESULT" = success', release)
        self.assertIn('git fetch --no-tags origin main', release)

    def test_hosted_diagnostic_dispatch_is_closed_and_does_not_replace_required_ci(self) -> None:
        check = (ROOT / ".github/workflows/check.yml").read_text()
        diagnostic = check.split("  hosted-prerequisite-diagnostic:\n", 1)[1].split("  validation-plan:\n", 1)[0]
        scaffold = check.split("  validation-plan:\n", 1)[1].split("  native-conformance:\n", 1)[0]
        aggregate = check.split("  check-gate:\n", 1)[1]
        self.assertIn("  workflow_dispatch:\n", check)
        self.assertNotIn("inputs:", check)
        self.assertIn("if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'", diagnostic)
        self.assertIn("ref: ${{ github.sha }}", diagnostic)
        self.assertIn("persist-credentials: false", diagnostic)
        self.assertIn("timeout-minutes: 5", diagnostic)
        self.assertIn("--kill-after=2s 55s python3 -B scripts/native-outer-runtime-profile.py", diagnostic)
        self.assertIn("set -o noclobber", diagnostic)
        self.assertIn("umask 077", diagnostic)
        self.assertIn("dockerlens-hosted-prerequisite.json", diagnostic)
        self.assertIn("if-no-files-found: error", diagnostic)
        self.assertNotIn("sudo", diagnostic)
        self.assertNotIn("native-conformance.sh", diagnostic)
        self.assertNotIn("check-all.sh", diagnostic)
        self.assertNotIn("continue-on-error", diagnostic)
        self.assertIn("if: github.event_name != 'workflow_dispatch'", scaffold)
        self.assertIn("name: Required CI\n", aggregate)
        self.assertIn("if: always() && !(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main')", aggregate)
        self.assertEqual(self.workflow_flow_list(aggregate, "needs"),
                         ["validation-plan", "rust", "msrv", "dependencies", "api", "documentation",
                          "lockfile-release-age", "native-conformance"])
        self.assertEqual(check.count("name: Required CI"), 1)
        self.assertIn("permissions:\n  contents: read", check)
        self.assertNotIn("write", check)
        for name in ("native-validation.yml", "release-validation.yml"):
            self.assertNotIn("native-outer-runtime-profile.py", (ROOT / ".github/workflows" / name).read_text())

    def test_hosted_diagnostic_event_ref_job_selection(self) -> None:
        workflow = (ROOT / ".github/workflows/check.yml").read_text()
        job_names = ("hosted-prerequisite-diagnostic", "validation-plan", "native-conformance", "check-gate")
        conditions = {}
        for name in job_names:
            body = workflow.split("  " + name + ":\n", 1)[1]
            body = re.split(r"\n  [a-z][a-z-]*:\n", body, maxsplit=1)[0]
            conditions[name] = re.search(r"^    if: (.+)$", body, re.MULTILINE).group(1)
        for event, ref, expected in (
            ("workflow_dispatch", "refs/heads/main", (True, False, False, False)),
            ("workflow_dispatch", "refs/heads/feature", (False, False, False, True)),
            ("pull_request", "refs/pull/1/merge", (False, True, False, True)),
            ("merge_group", "refs/heads/gh-readonly-queue/main/pr-1", (False, True, False, True)),
            ("push", "refs/heads/main", (False, True, True, True)),
            ("push", "refs/heads/feature", (False, True, False, True)),
        ):
            with self.subTest(event=event, ref=ref):
                actual = []
                for name in job_names:
                    # These closed job predicates use the shared boolean/string
                    # subset of Actions expressions and Bash conditional syntax.
                    expression = (conditions[name].replace("github.event_name", '"$EVENT_NAME"')
                                  .replace("github.ref", '"$EVENT_REF"')
                                  .replace("always()", "true").replace("!(", "! ("))
                    result = subprocess.run(["bash", "-c", "[[ " + expression + " ]]"],
                                            env=dict(os.environ, EVENT_NAME=event, EVENT_REF=ref),
                                            capture_output=True, text=True, check=False)
                    self.assertIn(result.returncode, (0, 1), result.stderr)
                    actual.append(result.returncode == 0)
                self.assertEqual(tuple(actual), expected)

    def test_diagnostic_pins_have_existing_unique_renovate_ownership(self) -> None:
        workflow = (ROOT / ".github/workflows/check.yml").read_text()
        canonical = (ROOT / ".github/workflows/native-validation.yml").read_text()
        configuration = (ROOT / "renovate.json").read_text()

        def check_pins(workflow: str, canonical: str, configuration: str) -> tuple[str, str]:
            renovate = json.loads(configuration)
            self.assertEqual(renovate["enabledManagers"].count("github-actions"), 1)
            owned_manager_paths = [
                (r"/^scripts\/native-conformance\.sh$/",),
            ]
            self.assertCountEqual(
                (tuple(manager["managerFilePatterns"]) for manager in renovate["customManagers"]),
                owned_manager_paths,
            )
            # Local historical-image rules cannot override inherited Action policy.
            for rule in renovate["packageRules"]:
                self.assertEqual(rule.get("matchFileNames"), ["scripts/native-conformance.sh"])
                self.assertEqual(rule.get("matchManagers", ["custom.regex"]), ["custom.regex"])
                self.assertNotIn("automerge", rule)
                self.assertNotIn("dependencyDashboardApproval", rule)

            references = re.findall(r"(?m)^\s*(?:- )?uses: (.+)$", canonical)
            expected = []
            for action in ("actions/checkout", "actions/upload-artifact"):
                pins = [ref for ref in references if ref.split("@", 1)[0] == action]
                self.assertTrue(pins, f"canonical native workflow must declare {action}")
                for pin in pins:
                    self.assert_action_reference(pin)
                self.assertEqual(len(set(pins)), 1, f"conflicting canonical {action} pins")
                expected.append(pins[0])
            diagnostic = workflow.split("  hosted-prerequisite-diagnostic:\n", 1)[1].split(
                "  validation-plan:\n", 1
            )[0]
            self.assertEqual(re.findall(r"uses: (.+)", diagnostic), expected)
            return expected[0], expected[1]

        checkout, artifact = check_pins(workflow, canonical, configuration)
        # A coherent Renovate upgrade changes declarations, not a version literal in this test.
        updated_checkout = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0"
        check_pins(
            workflow.replace(checkout, updated_checkout),
            canonical.replace(checkout, updated_checkout),
            configuration,
        )
        digest = checkout.split("@", 1)[1].split(" ", 1)[0]
        other_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        other_checkout = "actions/checkout@" + other_digest + " # v99.0.0"
        mutations = [
            (
                "diagnostic divergence",
                workflow.replace(checkout, other_checkout),
                canonical,
                configuration,
            ),
            (
                "missing canonical declaration",
                workflow,
                canonical.replace("uses: " + checkout, "run: true"),
                configuration,
            ),
            (
                "conflicting canonical pins",
                workflow,
                canonical.replace(checkout, other_checkout, 1),
                configuration,
            ),
            (
                "unexpected diagnostic Action",
                workflow.replace(
                    artifact, artifact + "\n      - uses: actions/cache@" + "a" * 40 + " # v1.2.3"
                ),
                canonical,
                configuration,
            ),
        ]
        for invalid in (
            "actions/checkout@main # v4.4.0",
            "actions/checkout@" + "a" * 39 + " # v4.4.0",
            "actions/checkout@" + "a" * 40,
            "actions/checkout@" + "a" * 40 + " # v4.4",
        ):
            mutations.append(
                (
                    invalid,
                    workflow.replace(checkout, invalid),
                    canonical.replace(checkout, invalid),
                    configuration,
                )
            )
        action_extractor = (
            r"uses: (?<depName>actions/checkout)@(?<currentDigest>[0-9a-f]{40})"
            r" # (?<currentValue>v[0-9]+\.[0-9]+\.[0-9]+)"
        )
        for mutation in (
            "missing manager",
            "duplicate manager",
            "overlapping custom owner",
            "duplicate custom owner",
            "Action group override",
            "Action approval override",
        ):
            changed = json.loads(configuration)
            if mutation == "missing manager":
                changed["enabledManagers"].remove("github-actions")
            elif mutation == "duplicate manager":
                changed["enabledManagers"].append("github-actions")
            elif mutation == "overlapping custom owner":
                changed["customManagers"][0]["managerFilePatterns"].append(
                    "/^\\.github/workflows/check\\.yml$/"
                )
                changed["customManagers"][0]["matchStrings"].append(action_extractor)
                changed["customManagers"][0]["datasourceTemplate"] = "github-tags"
            elif mutation == "duplicate custom owner":
                changed["customManagers"].append(
                    {
                        "customType": "regex",
                        "datasourceTemplate": "github-tags",
                        "managerFilePatterns": ["/^\\.github/workflows/check\\.yml$/"],
                        "matchStrings": [action_extractor],
                    }
                )
            else:
                field = (
                    "groupName"
                    if mutation == "Action group override"
                    else "dependencyDashboardApproval"
                )
                changed["packageRules"].append(
                    {
                        "matchManagers": ["github-actions"],
                        field: "unreviewed group" if field == "groupName" else True,
                    }
                )
            mutations.append((mutation, workflow, canonical, json.dumps(changed)))
        for label, changed_workflow, changed_canonical, changed_configuration in mutations:
            with self.subTest(mutation=label), self.assertRaises(AssertionError):
                check_pins(changed_workflow, changed_canonical, changed_configuration)
        self.assertEqual(
            len(
                [
                    name
                    for name in (ROOT / ".github/workflows").glob("*.yml")
                    if "native-outer-runtime-profile.py" in name.read_text()
                ]
            ),
            1,
        )

    def test_pr_gate_is_offline_only_and_main_requires_native(self) -> None:
        check = (ROOT / ".github/workflows/check.yml").read_text()
        self.assertEqual(check.count("  check-gate:\n"), 1)
        aggregate = check.split("  check-gate:\n", 1)[1]
        header = aggregate.split("    steps:\n", 1)[0]
        self.assertEqual(re.findall(r"^    name: (.+)$", header, re.MULTILINE), ["Required CI"])
        self.assertEqual(check.count("    name: Required CI\n"), 1)
        self.assertIn(
            "    if: always() && !(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main')",
            header,
        )
        self.assertNotIn("continue-on-error:", aggregate)
        gate = aggregate.split(
            "      - name: Fail on skipped, cancelled, or failed validation\n", 1
        )[1].split("        run: |\n", 1)[1]
        script = textwrap.dedent(gate)
        for scenario, event, ref, native, should_pass in (
            ("fork code", "pull_request", "refs/pull/1/merge", "skipped", True),
            ("same-repo code", "pull_request", "refs/pull/2/merge", "skipped", True),
            ("fork prose", "pull_request", "refs/pull/3/merge", "skipped", True),
            ("PR claimed native", "pull_request", "refs/pull/4/merge", "success", False),
            ("PR failed native", "pull_request", "refs/pull/4/merge", "failure", False),
            ("PR cancelled native", "pull_request", "refs/pull/4/merge", "cancelled", False),
            ("main native", "push", "refs/heads/main", "success", True),
            ("main skipped", "push", "refs/heads/main", "skipped", False),
            ("main failed native", "push", "refs/heads/main", "failure", False),
            ("main cancelled native", "push", "refs/heads/main", "cancelled", False),
            ("unknown push", "push", "refs/heads/other", "skipped", False),
            ("non-main native success", "push", "refs/heads/other", "success", False),
            ("unexpected dispatch", "workflow_dispatch", "refs/heads/main", "success", False),
            ("untrusted PR event", "pull_request_target", "refs/heads/main", "success", False),
            ("non-main diagnostic", "workflow_dispatch", "refs/heads/feature", "skipped", False),
        ):
            for scaffold in ("success", "failure", "cancelled", "skipped"):
                with self.subTest(scenario=scenario, scaffold=scaffold):
                    env = dict(os.environ, EVENT_NAME=event, EVENT_REF=ref,
                               SCAFFOLD_RESULT=scaffold, NATIVE_RESULT=native, GITHUB_SHA="a" * 40,
                               ROOTFUL_SHA="a" * 40 if native == "success" else "",
                               ROOTLESS_SHA="a" * 40 if native == "success" else "")
                    result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script], env=env,
                                            capture_output=True, text=True, check=False)
                    admitted = should_pass and scaffold == "success"
                    self.assertEqual(result.returncode == 0, admitted)
                    if event == "pull_request" and admitted:
                        self.assertIn("offline-only", result.stdout)

    def test_main_gate_refuses_missing_or_wrong_native_binding(self) -> None:
        check = (ROOT / ".github/workflows/check.yml").read_text()
        step = check.split("      - name: Fail on skipped, cancelled, or failed validation\n", 1)[1]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        sha = "a" * 40
        ctx = dict(os.environ, EVENT_NAME="push", EVENT_REF="refs/heads/main", GITHUB_SHA=sha,
                   SCAFFOLD_RESULT="success", NATIVE_RESULT="success", ROOTFUL_SHA=sha, ROOTLESS_SHA=sha)
        for change, admitted in (
            ({}, True),
            ({"ROOTFUL_SHA": ""}, False),
            ({"ROOTLESS_SHA": ""}, False),
            ({"ROOTFUL_SHA": "b" * 40}, False),
            ({"ROOTLESS_SHA": "b" * 40}, False),
            ({"NATIVE_RESULT": "failure"}, False),
            ({"NATIVE_RESULT": "cancelled"}, False),
            ({"EVENT_NAME": "merge_group", "NATIVE_RESULT": "skipped"}, False),
            ({"EVENT_NAME": "merge_group", "NATIVE_RESULT": "skipped", "ROOTFUL_SHA": "", "ROOTLESS_SHA": ""}, True),
            ({"EVENT_NAME": "pull_request", "NATIVE_RESULT": "skipped", "ROOTFUL_SHA": "", "ROOTLESS_SHA": ""}, True),
        ):
            with self.subTest(change=change):
                result = subprocess.run(["bash", "-c", script], env=ctx | change,
                                        capture_output=True, timeout=10, check=False)
                self.assertEqual(result.returncode == 0, admitted, result.stderr)

    def test_manual_native_dispatch_is_trusted_exact_head_and_validation_only(self) -> None:
        workflow = (ROOT / ".github/workflows/native-validation.yml").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("draft is allowed", workflow)
        self.assertNotIn("pull_request:", workflow)
        self.assertNotIn("pull_request_target:", workflow)
        self.assertNotIn("push:", workflow)
        self.assertIn("pull-requests: read", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertEqual(workflow.count("ref: ${{ inputs.expected_sha }}"), 2)
        self.assertEqual(workflow.count("python3 scripts/native-dispatch-admission.py"), 3)
        self.assertIn("if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'", workflow)
        native_job = workflow.split("  native-conformance:\n", 1)[1].split("  native-gate:\n", 1)[0]
        trusted_checkout = native_job.index("ref: main")
        actor_check = native_job.index("run: python3 scripts/native-dispatch-admission.py")
        candidate_checkout = native_job.index("ref: ${{ inputs.expected_sha }}")
        native_execution = native_job.index("./scripts/native-conformance.sh")
        self.assertLess(trusted_checkout, actor_check)
        self.assertLess(actor_check, candidate_checkout)
        self.assertLess(candidate_checkout, native_execution)
        self.assertEqual(native_job.count("GITHUB_TOKEN: ${{ github.token }}"), 1)
        self.assertIn("needs: [admission, candidate, native-conformance]", workflow)
        self.assertIn('test "$ADMISSION_RESULT" = success', workflow)
        self.assertIn('test "$CANDIDATE_RESULT" = success', workflow)
        self.assertIn('test "$NATIVE_RESULT" = success', workflow)
        self.assertEqual(self.workflow_flow_list(native_job, "lane"), [
            "upstream-rootful", "upstream-rootless",
        ])
        self.assertNotIn("cargo publish", workflow)
        self.assertNotIn("gh release", workflow)
        self.assertIn("A draft PR stays unmergeable during validation", (ROOT / "docs/verification.md").read_text())


    def test_native_lane_order_and_membership_survive_only_format_changes(self) -> None:
        expected = ["upstream-rootful", "upstream-rootless"]
        for source in ("lane: [" + ", ".join(expected) + "]", "lane:\n  [\n    " + ",\n    ".join(expected) + ",\n  ]"):
            self.assertEqual(self.workflow_flow_list(source, "lane"), expected)
        for changed in (expected[:1], expected[1:], list(reversed(expected)),
                        [*expected, "debian11-rootful"], [*expected, "debian11-rootless"]):
            self.assertNotEqual(self.workflow_flow_list("lane: [" + ", ".join(changed) + "]", "lane"), expected)


if __name__ == "__main__":
    unittest.main()
