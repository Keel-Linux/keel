# Copyright (c) 2026 KeelLinux maintainers
"""keel's units run as static system users, never DynamicUser (keel#455)

On an Incus host with kernel 6.1 and AppArmor, systemd cannot take the
lock that stores a dynamic user's UID, and each unit with DynamicUser=yes
fails with 217/USER. keel's postinst makes one system user for each
function, and the units keel writes or starts name it with User=.
"""

import os
import re
import unittest

from keel import users

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts: str) -> str:
    with open(os.path.join(REPO, *parts)) as fob:
        return fob.read()


class TestUsers(unittest.TestCase):
    def test_one_user_per_function_debian_names(self):
        names = users.SYSTEM_USERS
        self.assertEqual(len(set(names)), len(names))
        self.assertEqual(set(names), {users.RELAY, users.INVITE,
                                      users.MEMBERS, users.VIP})
        for name in names:
            # a system user of a package: a leading underscore, and what
            # adduser's SYS_NAME_REGEX accepts
            self.assertRegex(name, r"^_[a-z][a-z0-9-]*$")
            self.assertLessEqual(len(name), 32)

    def test_the_postinst_makes_each_user_before_debhelper(self):
        script = read("debian", "keel.postinst")
        start = script.index("#DEBHELPER#")
        loop = re.search(r"for user in ([^;\n]*); do", script)
        self.assertIsNotNone(loop)
        self.assertEqual(tuple(loop.group(1).split()), users.SYSTEM_USERS)
        made = script.index('adduser --system --group --no-create-home'
                            ' --home /nonexistent \\\n            --quiet'
                            ' "$user"')
        # no guard around it: adduser itself refuses a user of that name
        # that is not a system user, and the configure fails
        self.assertNotIn("getent passwd", script)
        # debhelper's section starts keel-mesh-members.service, whose
        # listener runs as one of them
        self.assertLess(loop.start(), made)
        self.assertLess(made, start)

    def test_the_package_depends_on_adduser(self):
        self.assertRegex(read("debian", "control"), r"\n adduser,\n")

    def test_no_unit_of_keel_uses_dynamic_user(self):
        for where, _, files in os.walk(os.path.join(REPO, "keel")):
            for name in files:
                if name.endswith(".py"):
                    path = os.path.join(where, name)
                    with open(path) as fob:
                        self.assertNotIn("DynamicUser=", fob.read(), path)
        for name in os.listdir(os.path.join(REPO, "debian")):
            if name.endswith((".service", ".socket")):
                self.assertNotIn("DynamicUser=", read("debian", name), name)

    def test_each_netns_driver_with_the_vip_makes_the_users(self):
        # a driver that runs the VIP's controller (vip_netns.command)
        # in a job's container makes the users first: through
        # vip_netns.main, or itself (etcd-auth missed it, keel#455)
        tests = os.path.join(REPO, "tests")
        for name in sorted(os.listdir(tests)):
            if not name.endswith("_netns.py") or name.startswith("test_") \
                    or name == "vip_netns.py":
                continue
            text = read("tests", name)
            if "vip_netns.command(" not in text:
                continue
            with self.subTest(driver=name):
                self.assertTrue("vip_netns.main(" in text
                                or "vip_netns.system_users()" in text,
                                name)


if __name__ == "__main__":
    unittest.main()
