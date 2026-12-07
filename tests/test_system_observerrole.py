# Copyright (c) 2026 KeelLinux maintainers
"""installation.role: the observer of the pairs from the spec (decision
0045, section 11, point 2; 0101, point 3)"""

import os
import shutil
import tempfile
import unittest

from keel.mesh import observer
from keel.system import observerrole
from keel.system.actions import Note, Run, WriteFile

ALL = frozenset({"systemctl"})


def doc(role=None):
    found = {"appliance": {"name": "core"},
             "installation": {"mode": "cloud_advanced"}}
    if role:
        found["installation"]["role"] = role
    return found


class Root(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)

    def touch(self, relative):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").close()

    def plan(self, role, live=True):
        return observerrole.plan_observer(
            doc(role), observerrole.observe_observer(self.root), live, ALL)


class TestThePlan(Root):
    def test_no_role_plans_nothing_and_keeps_a_hand_made_mark(self):
        self.touch(observer.MARK)
        self.assertEqual(self.plan(None), [])

    def test_a_declared_role_marks_and_enables_the_unit(self):
        for role in ("witness", "observer"):
            step, = self.plan(role)
            self.assertEqual(step.field, "installation.role")
            write, run = step.actions
            self.assertIsInstance(write, WriteFile)
            self.assertEqual((write.path, write.mode),
                             (observer.MARK, 0o600))
            self.assertIsInstance(run, Run)
            self.assertEqual(run.argv, ("systemctl", "enable", "--now",
                                        observer.UNIT))

    def test_the_mark_comes_before_the_unit_that_needs_it(self):
        step, = self.plan("observer")
        self.assertIsInstance(step.actions[0], WriteFile)

    def test_marked_and_enabled_is_unchanged(self):
        self.touch(observer.MARK)
        self.touch(observerrole.WANTS)
        step, = self.plan("witness")
        self.assertIsInstance(step.actions[0], Note)
        self.assertIn("unchanged", step.actions[0].summary)

    def test_marked_but_not_enabled_enables_only(self):
        self.touch(observer.MARK)
        step, = self.plan("observer")
        self.assertEqual([type(one) for one in step.actions], [Run])

    def test_under_a_root_it_writes_the_mark_and_runs_nothing(self):
        step, = self.plan("observer", live=False)
        self.assertEqual([type(one) for one in step.actions],
                         [WriteFile, Note])


class TestTheDiff(Root):
    def test_no_role_no_field(self):
        self.assertEqual(observerrole.observer_fields(doc(), self.root), [])

    def test_a_role_that_does_not_observe_is_drift(self):
        found, = observerrole.observer_fields(doc("observer"), self.root)
        self.assertEqual(found.status, "drift")
        self.assertIn("the mark", found.note)
        self.touch(observer.MARK)
        self.touch(observerrole.WANTS)
        found, = observerrole.observer_fields(doc("observer"), self.root)
        self.assertEqual(found.status, "same")


if __name__ == "__main__":
    unittest.main()
