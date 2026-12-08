# Copyright (c) 2026 KeelLinux maintainers
"""keel#352: a budget of a netns test is judged with the runner's load"""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

import netns_budget as nb

IDLE = ("some avg10=0.00 avg60=1.50 avg300=0.80 total=1\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
BUSY = ("some avg10=60.00 avg60=35.20 avg300=12.00 total=1\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")


class TestBudget(unittest.TestCase):
    def psi(self, text: str) -> str:
        path = os.path.join(tempfile.mkdtemp(), "cpu")
        with open(path, "w") as fob:
            fob.write(text)
        return path

    def check(self, measured: float, text: str, **kwargs) -> str:
        err = io.StringIO()
        with redirect_stderr(err):
            nb.within(self, "case", measured, 5.0, "ctx",
                      psi=self.psi(text), **kwargs)
        return err.getvalue()

    def test_a_measure_under_its_budget_passes_and_says_nothing(self):
        self.assertEqual(self.check(4.9, BUSY), "")
        self.assertEqual(self.check(5.0, IDLE, inclusive=True), "")

    def test_over_the_budget_on_a_runner_that_is_not_starved_fails(self):
        with self.assertRaises(AssertionError) as raised:
            self.check(5.1, IDLE)
        self.assertIn("5.10 s is not under 5 s", str(raised.exception))
        self.assertIn("starved: False", str(raised.exception))

    def test_a_small_miss_on_a_starved_runner_passes_and_is_printed(self):
        said = self.check(5.66, BUSY)
        self.assertIn(nb.BUDGET_LINE, said)
        self.assertIn("case took 5.66 s, over its 5 s", said)
        self.assertIn("psi_some_avg60", said)

    def test_a_large_miss_fails_on_a_starved_runner_too(self):
        with self.assertRaises(AssertionError) as raised:
            self.check(7.5, BUSY)
        self.assertIn("starved: True", str(raised.exception))

    def test_the_slower_of_the_two_averages_counts(self):
        self.assertTrue(nb.starved(nb.load(self.psi(
            "some avg10=0 avg60=1.0 avg300=25.0 total=1\n"))))
        self.assertFalse(nb.starved(nb.load(self.psi(IDLE))))

    def test_without_psi_the_load_average_per_cpu_counts(self):
        missing = os.path.join(tempfile.mkdtemp(), "none")
        with mock.patch.object(nb.os, "cpu_count", return_value=2), \
                mock.patch.object(nb.os, "getloadavg",
                                  return_value=(2.4, 1.0, 0.5)):
            found = nb.load(missing)
        self.assertEqual(found, {"load1_per_cpu": 1.2,
                                 "load5_per_cpu": 0.5})
        self.assertTrue(nb.starved(found))
        self.assertFalse(nb.starved({"load1_per_cpu": 0.4}))
        self.assertFalse(nb.starved({}))


if __name__ == "__main__":
    unittest.main()
