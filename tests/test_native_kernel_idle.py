"""Real inert parent/exec-child controls; no native namespace qualification."""

import time
import unittest
from pathlib import Path

from native_kernel_idle_fixture import Worker, descendants, status

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(Path("/proc/self/status").exists(), "Linux procfs process-topology control")
class KernelIdleTests(unittest.TestCase):
    def test_same_exec_child_remains_bound_without_an_idle_helper(self):
        worker = Worker(ROOT)
        try:
            worker.ready()
            before = worker.observe()
            worker.check_fifo()
            started = status(worker.child)["Pid"]
            for _ in range(3):
                self.assertEqual(descendants(worker.parent.pid), {worker.child})
                self.assertEqual(status(worker.child)["State"].split()[0], "S")
                worker.wake()
                time.sleep(0.05)
            after = worker.observe()
            self.assertEqual(before, after)
            self.assertEqual(status(worker.child)["Pid"], started)
            self.assertEqual(int(status(worker.child)["PPid"]), worker.parent.pid)
            worker.check_fifo()
        finally:
            worker.close()

    def test_fifo_setup_failure_cannot_publish_complete_effect_readiness(self):
        worker = Worker(ROOT, failure="preexisting_fifo")
        try:
            code = worker.parent.wait(timeout=7)
            self.assertNotEqual(code, 0)
            self.assertFalse((worker.slot / "parent").exists())
            self.assertFalse((worker.slot / "child").exists())
        finally:
            worker.close()

    def test_closed_blocking_input_stays_a_failure(self):
        worker = Worker(ROOT, failure="closed_input")
        try:
            code = worker.parent.wait(timeout=7)
            self.assertNotEqual(code, 0)
            self.assertNotEqual(code, -9)
        finally:
            worker.close()


if __name__ == "__main__":
    unittest.main()
