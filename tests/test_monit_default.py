# Copyright (c) 2026 KeelLinux maintainers
"""keel#389: a node of a pair includes the manifest's monit checks when
its spec has no monitor section, so a stopped service is restarted"""

import unittest

from keel.manifest import monit


def doc(mode=None, monitor="absent"):
    found = {"version": 1, "appliance": {"name": "core"}}
    if mode:
        found["installation"] = {"mode": mode}
    if monitor != "absent":
        found["monitor"] = monitor
    return found


class TestTheInclude(unittest.TestCase):
    def test_a_cloud_node_with_no_section_includes_it(self):
        for mode in ("cloud_simple", "cloud_advanced"):
            for included in (True, False):
                self.assertTrue(monit.wanted(doc(mode), included))

    def test_a_simple_node_with_no_section_keeps_what_it_has(self):
        for included in (True, False):
            self.assertEqual(monit.wanted(doc("simple"), included), included)
            self.assertEqual(monit.wanted(doc(), included), included)

    def test_the_section_decides_where_it_is(self):
        self.assertFalse(monit.wanted(doc("cloud_advanced",
                                          {"enabled": False}), True))
        self.assertTrue(monit.wanted(doc("simple", {"enabled": True}),
                                     False))

    def test_diff_compares_the_default_of_a_cloud_node(self):
        self.assertIsNone(monit.wanted_or_none(doc("simple")))
        self.assertTrue(monit.wanted_or_none(doc("cloud_simple")))
        self.assertFalse(monit.wanted_or_none(doc("simple",
                                                  {"enabled": False})))


if __name__ == "__main__":
    unittest.main()
