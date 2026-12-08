# Copyright (c) 2026 KeelLinux maintainers
"""tests/shard.py: the unit test files of one CI shard (keel#352)

The unit test job ran past its 30 minutes; it now runs as shards whose
coverage is combined before the gate. Every file must be in exactly one
shard, or a test is never run, or run twice.
"""

import os
import subprocess
import sys
import unittest

import shard

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestTheShards(unittest.TestCase):
    def test_every_file_is_in_exactly_one_shard(self):
        found = shard.files()
        names = [name for _, name in found]
        for count in (1, 2, 3, 4):
            with self.subTest(count=count):
                made = shard.shards(found, count)
                together = [name for one in made for name in one]
                self.assertEqual(sorted(together), sorted(names))
                self.assertEqual(len(together), len(set(together)))

    def test_the_shards_are_about_even(self):
        found = shard.files()
        sizes = dict((name, size) for size, name in found)
        made = shard.shards(found, 3)
        loads = [sum(sizes[name] for name in one) for one in made]
        self.assertLess(max(loads) - min(loads), max(sizes.values()))

    def test_the_same_files_make_the_same_shards(self):
        found = [(10, "test_a.py"), (10, "test_b.py"), (5, "test_c.py")]
        self.assertEqual(shard.shards(found, 2),
                         [["test_a.py", "test_c.py"], ["test_b.py"]])
        self.assertEqual(shard.shards(list(reversed(found)), 2),
                         shard.shards(found, 2))

    def test_no_shard_is_refused(self):
        with self.assertRaises(ValueError):
            shard.shards([], 0)

    def test_the_command_prints_paths_and_refuses_a_bad_shard(self):
        done = subprocess.run([sys.executable, "tests/shard.py", "1", "3"],
                              cwd=REPO, capture_output=True, text=True,
                              check=True)
        lines = done.stdout.split()
        self.assertTrue(lines)
        self.assertTrue(all(one.startswith("tests/test_") for one in lines))
        for argv in (["0", "3"], ["4", "3"], ["x"]):
            with self.subTest(argv=argv):
                done = subprocess.run(
                    [sys.executable, "tests/shard.py", *argv], cwd=REPO,
                    capture_output=True, text=True, check=False)
                self.assertEqual(done.returncode, 2)

    def test_the_workflow_runs_every_shard_and_one_gate(self):
        with open(os.path.join(REPO, ".forgejo", "workflows",
                               "tests.yml")) as fob:
            text = fob.read()
        self.assertIn("shard: [1, 2, 3]", text)
        self.assertIn("python3 tests/shard.py \"$SHARD\" 3", text)
        self.assertIn("coverage combine", text)
        self.assertIn("--fail-under=95", text)
        # one shard alone is under the gate of pyproject.toml
        self.assertIn("--cov-fail-under=0", text)
        # the required check is "tests / tests": the gate keeps the name
        self.assertIn("\n  tests:\n    needs: unit\n", text)

    def test_a_red_shard_makes_the_required_check_red(self):
        """Forgejo reports a skipped job as a success ("Has been
        skipped"). A job that needs a red shard is skipped, so the gate
        runs always and fails unless every shard passed"""
        with open(os.path.join(REPO, ".forgejo", "workflows",
                               "tests.yml")) as fob:
            text = fob.read()
        gate = text.split("\n  tests:\n", 1)[1].split("\n  # ", 1)[0]
        self.assertIn("\n    if: ${{ always() }}\n", gate)
        first = gate.split("steps:", 1)[1].split("- uses:", 1)[0]
        self.assertIn('test "${{ needs.unit.result }}" = success', first)


if __name__ == "__main__":
    unittest.main()
