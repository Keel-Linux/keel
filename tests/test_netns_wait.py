# Copyright (c) 2026 KeelLinux maintainers
"""The waits the netns drivers share (keel#352): each one waits for a
condition, with an upper bound, and says what it saw when the bound
passed"""

import subprocess
import sys
import unittest

import netns_wait


class Clock:
    """A clock that a sleep moves forward"""

    def __init__(self):
        self.now = 0.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class TestReached(unittest.TestCase):
    """The peer's members' channel takes a connection before the first
    ask that needs it (`keel vip pair`): the tunnel's first handshake
    can take more than one ask's connect timeout on a loaded runner"""

    def test_a_connection_at_the_first_try_is_seconds_zero(self):
        clock = Clock()
        found = netns_wait.reached(lambda: None, 120, clock=clock,
                                   sleep=clock.sleep)
        self.assertEqual(found, {"s": 0.0, "attempts": 1, "last": None})

    def test_it_tries_again_until_the_connection_opens(self):
        clock = Clock()
        errors = [OSError("timed out"), OSError("timed out")]

        def connect():
            clock.now += 10
            if errors:
                raise errors.pop()
        found = netns_wait.reached(connect, 120, clock=clock,
                                   sleep=clock.sleep)
        self.assertEqual(found["attempts"], 3)
        self.assertEqual(found["s"], 32.0)
        self.assertEqual(found["last"], "timed out")

    def test_the_bound_passed_gives_none_and_the_last_error(self):
        clock = Clock()

        def connect():
            clock.now += 10
            raise OSError("no route")
        found = netns_wait.reached(connect, 30, clock=clock,
                                   sleep=clock.sleep)
        self.assertIsNone(found["s"])
        self.assertEqual(found["last"], "no route")
        self.assertGreaterEqual(clock.now, 30)
        self.assertLess(clock.now, 30 + 10 + 1)


class TestLine(unittest.TestCase):
    """The next line of a child that starts with a prefix, read with a
    bound: a child that hangs makes the driver fail with what the child
    said, not hang until the test's timeout kills it with no output"""

    def child(self, script: str) -> subprocess.Popen:
        process = subprocess.Popen(
            [sys.executable, "-c", script], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def test_the_line_with_the_prefix_is_given(self):
        process = self.child("print('one'); print('RESULT {}', flush=True)")
        self.assertEqual(netns_wait.line(process, "RESULT ", 30),
                         "RESULT {}\n")

    def test_a_child_that_says_nothing_more_fails_within_the_bound(self):
        process = self.child("import sys, time; print('started', flush=True);"
                             " print('why', file=sys.stderr, flush=True);"
                             " time.sleep(60)")
        with self.assertRaises(TimeoutError) as caught:
            netns_wait.line(process, "RESULT ", 1)
        self.assertIn("no RESULT within 1 s", str(caught.exception))
        self.assertIn("started", str(caught.exception))

    def test_each_process_has_a_reader_of_its_own(self):
        """A reader keyed by id(process) gave a new process the end of
        an old one whose id it took (the tests job of PR #375)"""
        first = self.child("pass")
        with self.assertRaises(RuntimeError):
            netns_wait.line(first, "RESULT ", 30)
        second = self.child("print('RESULT 2', flush=True)")
        self.assertIsNot(netns_wait._lines(first),
                         netns_wait._lines(second))
        self.assertEqual(netns_wait.line(second, "RESULT ", 30),
                         "RESULT 2\n")

    def test_a_child_that_ended_without_the_line_fails_with_its_output(self):
        process = self.child("import sys; print('only this');"
                             " print('the reason', file=sys.stderr)")
        with self.assertRaises(RuntimeError) as caught:
            netns_wait.line(process, "RESULT ", 30)
        self.assertIn("only this", str(caught.exception))
        self.assertIn("the reason", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
