# Copyright (c) 2026 KeelLinux maintainers
"""keel#352: a budget of a netns test is judged with the runner's load"""

import io
import os
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from unittest import mock

import netns_budget as nb


def pressure(total: int) -> str:
    return (f"some avg10=0.00 avg60=0.00 avg300=0.00 total={total}\n"
            "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")


class TestBudget(unittest.TestCase):
    def psi(self, total: int) -> str:
        path = os.path.join(tempfile.mkdtemp(), "cpu")
        with open(path, "w") as fob:
            fob.write(pressure(total))
        return path

    def check(self, measured: float, stalled_pct: float,
              **kwargs) -> str:
        """`within` over a window of 100 s in which a task waited for a
        CPU `stalled_pct` % of the time"""
        start = (time.monotonic() - 100, 1_000_000)
        total = 1_000_000 + int(stalled_pct * 1e6)
        err = io.StringIO()
        with redirect_stderr(err):
            nb.within(self, "case", measured, 5.0, "ctx",
                      psi=self.psi(total), start=start, **kwargs)
        return err.getvalue()

    def test_a_measure_under_its_budget_passes_and_is_printed(self):
        said = self.check(4.9, 50)
        self.assertIn(f"{nb.BUDGET_LINE}: case 4.90 s of 5 s, under", said)
        self.assertIn("starved: True", said)
        self.assertIn("under", self.check(5.0, 0, inclusive=True))

    def test_over_the_budget_on_a_runner_that_is_not_starved_fails(self):
        with self.assertRaises(AssertionError) as raised:
            self.check(5.1, 5)
        self.assertIn("5.10 s is not under 5 s", str(raised.exception))
        self.assertIn("starved: False", str(raised.exception))

    def test_a_small_miss_on_a_starved_runner_passes_and_is_printed(self):
        said = self.check(5.66, 35)
        self.assertIn("case 5.66 s of 5 s, over, allowed", said)
        self.assertIn("'psi_some_pct': 35.0", said)

    def test_a_large_miss_fails_on_a_starved_runner_too(self):
        with self.assertRaises(AssertionError) as raised:
            self.check(7.5, 80)
        self.assertIn("starved: True", str(raised.exception))

    def test_the_stall_is_of_the_window_only(self):
        start = (time.monotonic() - 10, 5_000_000_000)
        found = nb.load(self.psi(5_000_000_000 + 2_000_000), start)
        self.assertAlmostEqual(found["psi_some_pct"], 20.0, delta=0.5)
        self.assertTrue(nb.starved(found))

    def test_without_psi_the_load_average_per_cpu_counts(self):
        missing = os.path.join(tempfile.mkdtemp(), "none")
        self.assertIsNone(nb.stalled_us(missing))
        with mock.patch.object(nb.os, "cpu_count", return_value=2), \
                mock.patch.object(nb.os, "getloadavg",
                                  return_value=(0.5, 2.4, 1.0)):
            found = nb.load(missing, (time.monotonic(), None))
        self.assertEqual(found, {"load5_per_cpu": 1.2})
        self.assertTrue(nb.starved(found))
        self.assertFalse(nb.starved({"load5_per_cpu": 0.4}))
        self.assertFalse(nb.starved({}))


if __name__ == "__main__":
    unittest.main()
