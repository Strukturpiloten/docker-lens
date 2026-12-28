"""Counterfactual watchdog measurements without Podman or native Engine resources."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "scripts/native-conformance.sh").read_text(encoding="utf-8")
WATCHDOG = (
    "watchdog_measure() {"
    + SOURCE.split("watchdog_measure() {", 1)[1].split("\nvalidated_outer_ipv4() {", 1)[0]
)
UNTIMED = SOURCE[
    SOURCE.index("native_untimed_command() {") : SOURCE.index("select_outer_engine() {")
]


class NativeWatchdogTests(unittest.TestCase):
    def run_measurement(
        self, scenario: str, *, watchdog: bool = False, expired: bool = False
    ) -> tuple[subprocess.CompletedProcess[str], tuple[tuple[int, int], list[str], bool]]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            (bin_dir / "sudo").write_text(
                '#!/bin/sh\n[ "$1" = -n ] || exit 99\nshift\n'
                'case "$1" in du|df) exec "$@";; *) exit 99;; esac\n'
            )
            (bin_dir / "native_gnu_timeout.py").write_text(
                '#!/bin/sh\n[ "$#" = 1 ] && [ "$1" = --path ] || exit 99\n'
                '[ "$WATCHDOG_CASE" != untrusted ] || exit 2\n'
                'if [ "$WATCHDOG_CASE" = probe_expires ] && [ ! -e "$WATCHDOG_STATE/probed" ]; then\n'
                '  : > "$WATCHDOG_STATE/probed"; /bin/sleep 2\nfi\n'
                'printf "/usr/bin/timeout\\n"\n'
            )
            (bin_dir / "du").write_text("""#!/bin/sh
count=$(cat "$WATCHDOG_STATE/du-count")
count=$((count + 1))
printf '%s' "$count" > "$WATCHDOG_STATE/du-count"
case "$WATCHDOG_CASE" in
  transient|du_fail_free_limit) if [ "$count" -eq 1 ]; then
    echo 'du: /private/overlay/merged: No such file' >&2; exit 1
  fi ;;
  persistent) echo 'du: /private/overlay/merged: No such file' >&2; exit 1 ;;
  du_partial_limit) if [ "$count" -eq 1 ]; then
    echo '4194305 /private/volume'
    echo 'du: /private/overlay/merged: No such file' >&2
    exit 1
  fi ;;
  malformed) echo 'not-a-number /private/volume'; exit 0 ;;
  used_limit|df_fail_used_limit) echo '4194305 /private/volume'; exit 0 ;;
esac
echo '1048576 /private/volume'
""")
            (bin_dir / "df").write_text("""#!/bin/sh
count=$(cat "$WATCHDOG_STATE/df-count")
count=$((count + 1))
printf '%s' "$count" > "$WATCHDOG_STATE/df-count"
case "$WATCHDOG_CASE" in
  free_limit|du_fail_free_limit) free=2097151 ;;
  df_persistent|df_fail_used_limit) echo 'df: /private/storage: unavailable' >&2; exit 1 ;;
  malformed_df) free=not-a-number ;;
  *) free=2097152 ;;
esac
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\n'
printf 'fake 10000000 1 %s 1%% /private/storage\n' "$free"
""")
            for tool in ("sudo", "du", "df", "native_gnu_timeout.py"):
                (bin_dir / tool).chmod(0o755)
            for name in ("du-count", "df-count"):
                (root / name).write_text("0")
            script = f"""set -euo pipefail
volume_path=/private/volume
graph_root=/private/storage
script_dir=$WATCHDOG_STATE/bin
{UNTIMED}
{WATCHDOG}
sleep() {{ printf '%s\\n' "$1" >> "$WATCHDOG_STATE/sleeps"; }}
"""
            if expired:
                script += "SECONDS=1801\n"
            if scenario == "probe_expires":
                script += "SECONDS=1799\n"
            if watchdog:
                script += """main_pid=$$
trap 'printf cleaned > "$WATCHDOG_STATE/cleanup"; exit 143' TERM
watchdog &
wait $!
"""
            else:
                script += """if watchdog_measure; then echo measurement=pass; else echo measurement=fail; fi
"""
            env = os.environ.copy()
            env.update(
                PATH=f"{bin_dir}:{env['PATH']}",
                WATCHDOG_STATE=str(root),
                WATCHDOG_CASE=scenario,
            )
            result = subprocess.run(
                ["bash", "-c", script],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            counts = (int((root / "du-count").read_text()), int((root / "df-count").read_text()))
            sleeps = (
                (root / "sleeps").read_text().splitlines() if (root / "sleeps").exists() else []
            )
            cleaned = (root / "cleanup").exists()
            return result, (counts, sleeps, cleaned)

    def test_transient_du_error_retries_measurement_only(self) -> None:
        result, (counts, sleeps, _) = self.run_measurement("transient")
        self.assertIn("measurement=pass", result.stdout)
        self.assertEqual(counts, (2, 2))
        self.assertEqual(sleeps, ["1"])
        self.assertEqual(result.stderr, "")

    def test_persistent_error_terminates_lane_and_preserves_cleanup(self) -> None:
        for scenario in ("persistent", "df_persistent"):
            with self.subTest(scenario=scenario):
                result, (counts, sleeps, cleaned) = self.run_measurement(scenario, watchdog=True)
                self.assertEqual(result.returncode, 143)
                self.assertEqual(counts, (3, 3))
                self.assertEqual(sleeps, ["5", "1", "1"])
                self.assertTrue(cleaned)
                self.assertIn("native lane watchdog measurement failed", result.stderr)
                self.assertNotIn("/private/", result.stdout + result.stderr)

    def test_thresholds_fail_even_when_other_measurement_errors(self) -> None:
        for scenario in ("used_limit", "free_limit", "du_fail_free_limit", "df_fail_used_limit"):
            with self.subTest(scenario=scenario):
                result, (counts, sleeps, _) = self.run_measurement(scenario)
                self.assertIn("measurement=fail", result.stdout)
                self.assertEqual(counts, (1, 1))
                self.assertEqual(sleeps, [])
                self.assertIn(
                    "native lane exceeded its storage, free-space, or 30-minute budget",
                    result.stderr,
                )
                self.assertNotIn("/private/", result.stdout + result.stderr)

    def test_partial_du_total_above_limit_cannot_be_cleared_by_retry(self) -> None:
        result, (counts, sleeps, cleaned) = self.run_measurement("du_partial_limit", watchdog=True)
        self.assertEqual(result.returncode, 143)
        self.assertEqual(counts, (1, 1))
        self.assertEqual(sleeps, ["5"])
        self.assertTrue(cleaned)
        self.assertIn(
            "native lane exceeded its storage, free-space, or 30-minute budget", result.stderr
        )
        self.assertNotIn("/private/", result.stdout + result.stderr)

    def test_malformed_measurement_fails_closed_without_retry(self) -> None:
        for scenario in ("malformed", "malformed_df"):
            with self.subTest(scenario=scenario):
                result, (counts, sleeps, _) = self.run_measurement(scenario)
                self.assertIn("measurement=fail", result.stdout)
                self.assertEqual(counts, (1, 1))
                self.assertEqual(sleeps, [])
                self.assertIn("native lane watchdog invalid measurement", result.stderr)
                self.assertNotIn("/private/", result.stdout + result.stderr)

    def test_expired_deadline_fails_before_measurement(self) -> None:
        result, (counts, sleeps, _) = self.run_measurement("transient", expired=True)
        self.assertIn("measurement=fail", result.stdout)
        self.assertEqual(counts, (0, 0))
        self.assertEqual(sleeps, [])
        self.assertIn(
            "native lane exceeded its storage, free-space, or 30-minute budget", result.stderr
        )

    def test_strict_timer_refusal_precedes_each_storage_command(self) -> None:
        result, (counts, sleeps, cleaned) = self.run_measurement("untrusted", watchdog=True)
        self.assertEqual(result.returncode, 143)
        self.assertEqual(counts, (0, 0))
        self.assertEqual(sleeps, ["5", "1", "1"])
        self.assertTrue(cleaned)
        self.assertIn("native lane watchdog measurement failed", result.stderr)

    def test_watchdog_probe_cannot_spend_the_remaining_launch_budget(self) -> None:
        result, (counts, sleeps, _) = self.run_measurement("probe_expires")
        self.assertIn("measurement=fail", result.stdout)
        self.assertEqual(counts, (0, 0))
        self.assertEqual(sleeps, [])
        self.assertIn(
            "native lane exceeded its storage, free-space, or 30-minute budget", result.stderr
        )


if __name__ == "__main__":
    unittest.main()
