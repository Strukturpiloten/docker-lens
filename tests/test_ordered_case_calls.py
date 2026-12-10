"""Keep ordered native fixture startup and fail-fast cleanup observable in discovery."""

import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Thread, current_thread
from unittest.mock import patch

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
