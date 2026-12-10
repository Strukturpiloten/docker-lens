"""Keep ordered native fixture startup and fail-fast cleanup observable in discovery."""

import subprocess
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock, Thread, current_thread
from unittest.mock import patch

import test_native_pids_wiring as pids_wiring
from test_native_pids_wiring import OrderedCaseTest, ordered_case_calls


class OrderedCaseTests(unittest.TestCase):
    def test_failfast_admits_only_the_first_failing_case(self):
        started = []

        def invoke(index):
            started.append((index, current_thread()))

        class Matrix(OrderedCaseTest):
            def runTest(case):
                with ordered_case_calls(case, range(8), invoke) as results:
                    for index, take in results:
                        with case.subTest(index=index):
                            take()
                            case.assertNotEqual(index, 1, "injected fixture failure")

        result = unittest.TestResult()
        result.failfast = True
        Matrix().run(result)
        self.assertEqual(len(result.failures), 1)
        self.assertEqual(started, [(0, current_thread()), (1, current_thread())])

    def test_interrupt_in_thread_start_precedes_parallel_fixture_admission(self):
        started = []
        threads = []
        entered = Event()
        submit = ThreadPoolExecutor.submit
        start = Thread.start

        def observed_submit(pool, fn, /, *args, **kwargs):
            def observed_call():
                entered.set()
                return fn(*args, **kwargs)

            return submit(pool, observed_call)

        def interrupt_after_start(thread):
            start(thread)
            threads.append(thread)
            self.assertTrue(entered.wait(5))
            raise KeyboardInterrupt

        class Matrix(OrderedCaseTest):
            def runTest(case):
                with ordered_case_calls(case, range(8), started.append) as results:
                    for _, take in results:
                        take()

        try:
            with (
                patch.object(ThreadPoolExecutor, "submit", observed_submit),
                patch.object(Thread, "start", interrupt_after_start),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    Matrix().run(unittest.TestResult())
        finally:
            for thread in threads:
                thread.join(5)
        self.assertEqual(len(threads), 1)
        self.assertFalse(threads[0].is_alive())
        self.assertEqual(started, [0])


class TaintMatrixTests(unittest.TestCase):
    matrices = (
        ("test_any_startup_prefix_contradicts_success_before_companion_or_registry_validation",
         "DOCKERLENS_NATIVE_PIDS_START:", " s=w_parent_uid k=guard", "PRIVATE_CANARY"),
        ("test_any_bind_prefix_taints_positive_results_even_without_companions",
         "DOCKERLENS_NATIVE_PIDS_BIND:", " s=w_endpoint", "PRIVATE_BIND_CANARY"),
    )
    success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
    evidence = "DOCKERLENS_NATIVE_CHECK: pids_evidence"

    def expected_calls(self, prefix, site, canary):
        return [(output, status, b"")
                for record in (prefix, prefix + " " + canary, prefix + site)
                for status, positive in ((0, ""), (0, self.success), (0, self.evidence),
                                         (101, self.success), (101, self.evidence))
                for output in (record + "\n" + positive, positive + "\n" + record)]

    def run_matrix(self, method, replacement, *, failfast=False):
        result = unittest.TestResult()
        result.failfast = failfast
        with patch.object(pids_wiring.PidsWiringTests, "wrapper", replacement):
            pids_wiring.PidsWiringTests(method).run(result)
        self.assertEqual(result.testsRun, 1)
        self.assertEqual(result.errors, [])
        return result

    def test_taint_matrices_keep_all_thirty_inputs_and_the_empty_registry(self):
        for method, prefix, site, canary in self.matrices:
            with self.subTest(method=method):
                calls = []
                lock = Lock()

                def wrapper(_case, output, *, status, registry):
                    with lock:
                        calls.append((output, status, registry))
                    return subprocess.CompletedProcess([], 1, b"",
                        b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code=unclassified\n"), []

                result = self.run_matrix(method, wrapper)
                self.assertEqual(result.failures, [])
                self.assertEqual(len(calls), 30)
                self.assertEqual(Counter(calls), Counter(self.expected_calls(prefix, site, canary)))

    def test_taint_matrices_detect_late_success_and_private_output(self):
        for method, prefix, site, canary in self.matrices:
            bad_input = prefix + site + "\n" + self.evidence
            for fault in ("success", "private-output"):
                with self.subTest(method=method, fault=fault):
                    calls = []
                    lock = Lock()

                    def wrapper(_case, output, *, status, registry):
                        with lock:
                            calls.append((output, status, registry))
                        bad = output == bad_input and status == 101
                        code = 0 if bad and fault == "success" else 1
                        stdout = canary.encode() if bad and fault == "private-output" else b""
                        return subprocess.CompletedProcess([], code, stdout,
                            b"DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code=unclassified\n"), []

                    result = self.run_matrix(method, wrapper)
                    self.assertTrue(result.failures)
                    self.assertEqual(len(calls), 30)
                    self.assertEqual(Counter(calls), Counter(self.expected_calls(prefix, site, canary)))

    def test_taint_matrices_failfast_stops_before_parallel_admission(self):
        for method, _, _, _ in self.matrices:
            with self.subTest(method=method):
                calls = []

                def wrapper(_case, output, *, status, registry):
                    calls.append(current_thread())
                    return subprocess.CompletedProcess([], 0, b"", b""), []

                result = self.run_matrix(method, wrapper, failfast=True)
                self.assertEqual(len(result.failures), 1)
                self.assertEqual(calls, [current_thread()])
