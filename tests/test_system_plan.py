# Copyright (c) 2026 KeelLinux maintainers
"""apply --system as pure functions: the state read from a tree, the plan

Every planner is exercised with a hand built SystemState and against
the fixture trees under tests/fixtures/inspect, one test per branch, so
that no test needs root, a shell or a live system.
"""

import subprocess
import unittest
from os.path import abspath, dirname, join
from unittest import mock

from helpers import spec  # noqa: F401

from keel.inspect.accounts import (
    Account,
    group_members,
    groups_of,
    home_of,
    passwd_entries,
)
from keel.inspect.tree import NOT_PRESENT, PERMISSION_DENIED, File
from keel.system import needs_root, observe, plan
from keel.system.actions import MakeDir, Note, Run, Symlink, WriteFile
from keel.system.hosts import entry_address, plan_hosts
from keel.system.locale import (
    charset_of,
    is_generated,
    modifier_of,
    plan_locale,
    with_lang,
)
from keel.system.state import SystemState, generated_locales, keys_path
from keel.system.users import plan_users

FIXTURES = join(dirname(abspath(__file__)), "fixtures", "inspect")
TURNKEY = join(FIXTURES, "turnkey")
MISSING = join(FIXTURES, "missing")
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialOnly admin@blog"
ABSENT = File("/x/absent", problem=NOT_PRESENT)
PASSWD = File(
    "/x/etc/passwd",
    "root:x:0:0:root:/root:/bin/bash\n"
    "admin:x:1000:1000::/home/admin:/bin/sh\n",
)
GROUP = File("/x/etc/group", "root:x:0:\nadm:x:4:admin\nsudo:x:27:\n")


def state(**overrides) -> SystemState:
    """A scratch tree state with nothing in it, unless overridden"""
    values = dict(
        root="/x", live=False, passwd=ABSENT, group=ABSENT, hosts=ABSENT,
        key_files={}, timezone=ABSENT, localtime_target=None,
        default_locale=ABSENT, locale_gen=ABSENT, generated=None,
        available=frozenset(),
    )
    values.update(overrides)
    return SystemState(**values)


def live(**overrides) -> SystemState:
    values = dict(root="/", live=True, passwd=PASSWD, group=GROUP,
                  available=frozenset(("useradd", "usermod", "timedatectl",
                                       "locale-gen", "localedef")))
    values.update(overrides)
    return state(**values)


def only(step):
    """The single action of a step"""
    assert len(step.actions) == 1, step
    return step.actions[0]


class TestPlanHosts(unittest.TestCase):
    """instance.fqdn: the /etc/hosts entry 09hostname never writes"""

    INSTANCE = {"hostname": "blog", "fqdn": "blog.example.org"}
    HOSTS = File(
        "/x/etc/hosts",
        "127.0.0.1 localhost\n127.0.1.1 blog\n\n# a comment\n"
        "::1 ip6-localhost ip6-loopback\n",
    )
    STATIC = {"interfaces": {"eth0": {
        "ipv4": {"method": "static", "address": "192.0.2.10/24"},
        "ipv6": {"method": "static", "address": "2001:db8:1::10/64"},
    }}}

    def plan(self, instance=None, network=None, **overrides):
        return plan_hosts(
            self.INSTANCE if instance is None else instance,
            network or {}, state(**overrides),
        )

    def test_a_spec_without_a_fqdn_plans_nothing(self):
        self.assertEqual(self.plan({}), [])
        self.assertEqual(self.plan({"hostname": "blog"}), [])

    def test_the_short_name_line_is_replaced_where_it_stood(self):
        step = self.plan(hosts=self.HOSTS)[0]
        action = only(step)
        self.assertEqual(step.field, "instance.fqdn")
        self.assertEqual((action.path, action.mode, action.owner),
                         ("etc/hosts", 0o644, None))
        self.assertEqual(action.describe(),
                         "write /etc/hosts with '127.0.1.1 blog.example.org"
                         " blog' (mode 0644)")
        self.assertEqual(action.content,
                         "127.0.0.1 localhost\n"
                         "127.0.1.1 blog.example.org blog\n"
                         "\n# a comment\n::1 ip6-localhost ip6-loopback\n")

    def test_a_declared_static_ipv6_address_carries_the_name(self):
        """And the short name line goes, wherever the entry lands

        Kept, it would answer first, because a name is resolved from the
        first line that carries it, and hostname -f would still answer
        blog although the file holds blog.example.org.
        """
        step = self.plan(network=self.STATIC, hosts=self.HOSTS)[0]
        action = only(step)
        self.assertEqual(action.content,
                         "127.0.0.1 localhost\n"
                         "2001:db8:1::10 blog.example.org blog\n"
                         "\n# a comment\n::1 ip6-localhost ip6-loopback\n")

    def test_a_short_name_line_before_the_entry_is_converged_not_settled(self):
        """The state the previous version of this planner could produce

        The entry is in the file and the short name line stands before it,
        so hostname -f answers the short name. The reader now reads the
        file as a resolver does, the field is not settled, and the line
        goes.
        """
        hosts = File("/x/etc/hosts",
                     "127.0.0.1 localhost\n127.0.1.1 blog\n"
                     "2001:db8:1::10 blog.example.org blog\n")
        action = only(self.plan(network=self.STATIC, hosts=hosts)[0])
        self.assertEqual(action.content,
                         "127.0.0.1 localhost\n"
                         "2001:db8:1::10 blog.example.org blog\n")
        settled = File("/x/etc/hosts", action.content)
        self.assertIn("unchanged",
                      only(self.plan(network=self.STATIC,
                                     hosts=settled)[0]).describe())

    def test_a_line_naming_the_host_beside_another_name_is_kept_and_named(self):
        """Rewriting somebody else's line is not this phase's business"""
        hosts = File("/x/etc/hosts", "127.0.0.1 localhost blog\n")
        step = self.plan(network=self.STATIC, hosts=hosts)[0]
        write, note = step.actions
        self.assertEqual(write.content, "127.0.0.1 localhost blog\n"
                         "2001:db8:1::10 blog.example.org blog\n")
        self.assertEqual(
            note.describe(),
            "kept: '127.0.0.1 localhost blog' names blog beside another"
            " name and answers before the entry, so hostname -f keeps"
            " answering blog; edit that line by hand")
        self.assertEqual(step.changes, 1)

    def test_every_short_name_line_goes_and_the_entry_takes_the_first(self):
        hosts = File("/x/etc/hosts",
                     "127.0.0.1 localhost\n::1 blog\n127.0.1.1 blog\n")
        action = only(self.plan(network=self.STATIC, hosts=hosts)[0])
        self.assertEqual(action.content,
                         "127.0.0.1 localhost\n"
                         "2001:db8:1::10 blog.example.org blog\n")

    def test_a_dynamic_address_is_never_written_into_the_file(self):
        network = {"interfaces": {
            "eth0": {"ipv4": {"method": "static", "address": "192.0.2.10/24"},
                     "ipv6": {"method": "auto"}},
            "eth1": None,
        }}
        self.assertEqual(entry_address(network), "127.0.1.1")
        self.assertEqual(entry_address({}), "127.0.1.1")
        self.assertEqual(entry_address(self.STATIC), "2001:db8:1::10")
        action = only(self.plan(network=network, hosts=ABSENT)[0])
        self.assertEqual(action.content, "127.0.1.1 blog.example.org blog\n")

    def test_the_kept_line_is_named_on_a_run_that_changes_nothing(self):
        """The machine still answers the short name, so the run still says so"""
        hosts = File("/x/etc/hosts", "127.0.0.1 localhost blog\n"
                     "2001:db8:1::10 blog.example.org blog\n")
        step = self.plan(network=self.STATIC, hosts=hosts)[0]
        unchanged_note, kept = step.actions
        self.assertIn("unchanged (/etc/hosts already has 2001:db8:1::10"
                      " blog.example.org)", unchanged_note.describe())
        self.assertIn("names blog beside another name", kept.describe())
        self.assertEqual(step.changes, 0)

    def test_a_file_that_already_names_the_host_is_unchanged(self):
        for text in ("127.0.1.1 blog.example.org blog\n",
                     "2001:db8:1::10 BLOG.EXAMPLE.ORG blog\n",
                     "127.0.1.1 blog.example.org\n"):
            with self.subTest(text=text):
                step = self.plan(hosts=File("/x/etc/hosts", text))[0]
                self.assertIn("unchanged (/etc/hosts maps blog to",
                              only(step).describe())

    def test_another_fully_qualified_name_is_replaced(self):
        hosts = File("/x/etc/hosts", "127.0.1.1 shop.example.org blog\n")
        action = only(self.plan(hosts=hosts)[0])
        self.assertEqual(action.content, "127.0.1.1 blog.example.org blog\n")

    def test_several_lines_for_the_same_host_collapse_into_one(self):
        hosts = File(
            "/x/etc/hosts",
            "127.0.1.1 blog\n127.0.1.1 blog.old.example.org blog\n"
            "127.0.0.1 localhost\n",
        )
        action = only(self.plan(hosts=hosts)[0])
        self.assertEqual(action.content,
                         "127.0.1.1 blog.example.org blog\n"
                         "127.0.0.1 localhost\n")

    def test_a_name_with_no_dot_is_written_once_and_left_alone(self):
        first = only(self.plan({"fqdn": "blog"}, hosts=ABSENT)[0])
        self.assertEqual(first.content, "127.0.1.1 blog\n")
        step = self.plan({"fqdn": "blog"},
                         hosts=File("/x/etc/hosts", first.content))[0]
        self.assertEqual(only(step).describe(),
                         "unchanged (/etc/hosts already has 127.0.1.1 blog)")

    def test_a_fqdn_without_a_hostname_uses_its_first_label(self):
        action = only(self.plan({"fqdn": "blog.example.org"},
                                hosts=ABSENT)[0])
        self.assertEqual(action.content, "127.0.1.1 blog.example.org blog\n")

    # Proxmox VE writes its own block of /etc/hosts at each start of a
    # container (PVE::LXC::Setup::Base, ct_modify_file): it replaces the
    # lines between its markers and keeps every other line (keel#362).
    PVE = (
        "127.0.0.1 localhost\n::1 localhost ip6-localhost\n"
        "# --- BEGIN PVE ---\n127.0.1.1 blog\n# --- END PVE ---\n"
    )

    def test_the_entry_goes_before_the_proxmox_block_not_into_it(self):
        """keel#362: an entry inside the block is gone after a restart"""
        action = only(self.plan(hosts=File("/x/etc/hosts", self.PVE))[0])
        self.assertEqual(action.content,
                         "127.0.0.1 localhost\n::1 localhost ip6-localhost\n"
                         "127.0.1.1 blog.example.org blog\n"
                         "# --- BEGIN PVE ---\n127.0.1.1 blog\n"
                         "# --- END PVE ---\n")

    def test_the_block_proxmox_writes_again_leaves_the_entry_settled(self):
        """The file a restart gives: the block again, the entry kept"""
        first = only(self.plan(hosts=File("/x/etc/hosts", self.PVE))[0])
        restarted = File("/x/etc/hosts", first.content)
        step = self.plan(hosts=restarted)[0]
        self.assertEqual(only(step).describe(),
                         "unchanged (/etc/hosts maps blog to"
                         " blog.example.org)")
        self.assertEqual(step.changes, 0)

    def test_an_entry_an_older_keel_wrote_into_the_block_moves_out(self):
        """It answers now, and Proxmox replaces it at the next start"""
        hosts = File("/x/etc/hosts",
                     "127.0.0.1 localhost\n# --- BEGIN PVE ---\n"
                     "127.0.1.1 blog.example.org blog\n# --- END PVE ---\n")
        action = only(self.plan(hosts=hosts)[0])
        self.assertEqual(action.content,
                         "127.0.0.1 localhost\n"
                         "127.0.1.1 blog.example.org blog\n"
                         "# --- BEGIN PVE ---\n"
                         "127.0.1.1 blog.example.org blog\n"
                         "# --- END PVE ---\n")

    def test_a_short_line_after_the_block_is_replaced_before_the_block(self):
        hosts = File("/x/etc/hosts",
                     "# --- BEGIN PVE ---\n192.0.2.7 blog\n# --- END PVE ---\n"
                     "127.0.1.1 blog\n")
        action = only(self.plan(hosts=hosts)[0])
        self.assertEqual(action.content,
                         "127.0.1.1 blog.example.org blog\n"
                         "# --- BEGIN PVE ---\n192.0.2.7 blog\n"
                         "# --- END PVE ---\n")

    def test_the_lines_of_the_block_are_not_named_as_kept(self):
        """They answer after the entry, so they do not shadow it"""
        step = self.plan(network=self.STATIC,
                         hosts=File("/x/etc/hosts", self.PVE))[0]
        self.assertEqual(len(step.actions), 1)

    def test_a_block_with_no_end_is_not_a_block(self):
        hosts = File("/x/etc/hosts", "# --- BEGIN PVE ---\n127.0.1.1 blog\n")
        action = only(self.plan(hosts=hosts)[0])
        self.assertEqual(action.content,
                         "# --- BEGIN PVE ---\n"
                         "127.0.1.1 blog.example.org blog\n")

    def test_an_unreadable_hosts_file_cannot_be_planned(self):
        denied = File("/x/etc/hosts", problem=PERMISSION_DENIED)
        self.assertEqual(
            only(self.plan(hosts=denied)[0]).describe(),
            f"cannot plan: /x/etc/hosts {PERMISSION_DENIED}",
        )


class TestAccounts(unittest.TestCase):
    def test_passwd_entries_skip_malformed_lines(self):
        text = "root:x:0:0:root:/root:/bin/bash\nshort:x:1\nbad:x:a:0::/h:/s\n"
        entries = passwd_entries(File("/x/etc/passwd", text))
        self.assertEqual(entries, {
            "root": Account("root", 0, 0, "/root", "/bin/bash"),
        })

    def test_group_members_and_groups_of(self):
        members = group_members(File("/x/etc/group",
                                     "adm:x:4:admin,bob\nshort:x:5\nx:x:6:\n"))
        self.assertEqual(members, {"adm": ("admin", "bob"), "x": ()})
        self.assertEqual(groups_of("bob", members), ["adm"])
        self.assertEqual(groups_of("root", members), [])

    def test_home_of_prefers_passwd_then_the_useradd_default(self):
        entries = passwd_entries(PASSWD)
        self.assertEqual(home_of("admin", entries), "/home/admin")
        self.assertEqual(home_of("root", {}), "/root")
        self.assertEqual(home_of("bob", {}), "/home/bob")
        self.assertEqual(keys_path("bob", {}), "home/bob/.ssh/authorized_keys")


class TestObserve(unittest.TestCase):
    def test_a_fixture_tree_is_read_offline_without_running_anything(self):
        doc = {"users": {"root": None, "admin": {"authorized_keys": [KEY]}}}
        with mock.patch.object(subprocess, "run") as run:
            found = observe(TURNKEY, doc)
        run.assert_not_called()
        self.assertFalse(found.live)
        self.assertEqual(found.root, TURNKEY)
        self.assertEqual(found.available, frozenset())
        self.assertIsNone(found.generated)
        self.assertEqual(sorted(found.key_files), ["admin", "root"])
        self.assertTrue(found.key_files["root"].readable)
        self.assertEqual(found.timezone.text, "Europe/Lisbon\n")
        self.assertIn("root", passwd_entries(found.passwd))

    def test_the_live_root_asks_for_commands_and_generated_locales(self):
        completed = subprocess.CompletedProcess(["locale", "-a"], 0,
                                                "C\nen_US.utf8\n", "")
        with mock.patch.object(subprocess, "run", return_value=completed), \
                mock.patch("shutil.which",
                           side_effect=lambda name: name == "useradd"):
            found = observe("/", {})
        self.assertTrue(found.live)
        self.assertEqual(found.generated, ("C", "en_US.utf8"))
        self.assertEqual(found.available, frozenset(("useradd",)))

    def test_generated_locales_is_none_when_locale_cannot_answer(self):
        failed = subprocess.CompletedProcess(["locale", "-a"], 1, "", "no")
        with mock.patch.object(subprocess, "run", return_value=failed):
            self.assertIsNone(generated_locales())
        with mock.patch.object(subprocess, "run",
                               side_effect=OSError(2, "not found")):
            self.assertIsNone(generated_locales())


class TestNeedsRoot(unittest.TestCase):
    def test_the_live_system_needs_root_and_a_scratch_tree_does_not(self):
        with mock.patch("os.geteuid", return_value=1000):
            refusal = needs_root("/")
            self.assertIn("must run as root", refusal)
            self.assertIn("uid 1000", refusal)
            self.assertIsNone(needs_root("/tmp/scratch"))
        with mock.patch("os.geteuid", return_value=0):
            self.assertIsNone(needs_root("/"))


class TestPlanUsers(unittest.TestCase):
    def test_an_absent_user_is_created_with_shell_and_groups(self):
        users = {"admin": {"shell": "/bin/bash", "groups": ["sudo", "adm"],
                           "authorized_keys": [KEY]}}
        steps = plan_users(users, state(root="/x"))
        self.assertEqual([step.field for step in steps],
                         ["users.admin", "users.admin.authorized_keys"])
        self.assertEqual(only(steps[0]), Run(
            ("useradd", "--root", "/x", "--create-home", "--shell",
             "/bin/bash", "--groups", "sudo,adm", "admin"),
            "create user admin",
        ))
        self.assertEqual(steps[1].actions, (
            MakeDir("home/admin/.ssh", 0o700, "admin",
                    "ensure /home/admin/.ssh"),
            WriteFile("home/admin/.ssh/authorized_keys", f"{KEY}\n", 0o600,
                      "admin", "write /home/admin/.ssh/authorized_keys with"
                      " 1 key(s)"),
        ))

    def test_a_bare_user_on_the_live_system_is_created_with_defaults(self):
        steps = plan_users({"bob": None}, live())
        self.assertEqual(only(steps[0]).argv,
                         ("useradd", "--create-home", "bob"))
        self.assertEqual(len(steps), 1)

    def test_an_existing_user_gets_its_shell_and_missing_groups(self):
        users = {"admin": {"shell": "/bin/bash", "groups": ["adm", "sudo"]}}
        step = plan_users(users, live())[0]
        self.assertEqual([action.argv for action in step.actions], [
            ("usermod", "--shell", "/bin/bash", "admin"),
            ("usermod", "--append", "--groups", "sudo", "admin"),
        ])

    def test_an_existing_user_that_matches_is_unchanged(self):
        users = {"admin": {"shell": "/bin/sh", "groups": ["adm"]},
                 "root": {}}
        steps = plan_users(users, live())
        self.assertEqual(only(steps[0]), Note("unchanged (exists, uid 1000)"))
        self.assertEqual(only(steps[1]), Note("unchanged (exists, uid 0)"))

    def test_an_unreadable_passwd_cannot_be_planned(self):
        denied = File("/x/etc/passwd", problem=PERMISSION_DENIED)
        step = plan_users({"root": None}, state(passwd=denied))[0]
        self.assertEqual(only(step), Note(
            "cannot plan: /x/etc/passwd permission denied (root only)"
        ))

    def test_matching_keys_are_unchanged_and_differing_keys_rewritten(self):
        current = File("/x/root/.ssh/authorized_keys", f"{KEY}\n")
        same = state(passwd=PASSWD, key_files={"root": current})
        step = plan_users({"root": {"authorized_keys": [KEY]}}, same)[1]
        self.assertEqual(only(step), Note(
            "unchanged (1 key(s) in /root/.ssh/authorized_keys)"
        ))
        step = plan_users({"root": {"authorized_keys": []}}, same)[1]
        self.assertEqual(step.actions[1].content, "")
        self.assertEqual(step.actions[1].summary,
                         "write /root/.ssh/authorized_keys with 0 key(s)")

    def test_a_keys_file_the_state_did_not_read_counts_as_absent(self):
        step = plan_users({"root": {"authorized_keys": [KEY]}},
                          state(passwd=PASSWD))[1]
        self.assertEqual(step.changes, 2)


class TestPlanLocale(unittest.TestCase):
    def test_a_matching_timezone_and_lang_are_unchanged(self):
        found = state(
            timezone=File("/x/etc/timezone", "Europe/Lisbon\n"),
            localtime_target="/usr/share/zoneinfo/Europe/Lisbon",
            default_locale=File("/x/etc/default/locale", "LANG=C.UTF-8\n"),
        )
        steps = plan_locale({"timezone": "Europe/Lisbon", "lang": "C.UTF-8"},
                            found)
        self.assertEqual([only(step) for step in steps], [
            Note("unchanged (Europe/Lisbon)"), Note("unchanged (C.UTF-8)"),
        ])

    def test_offline_timezone_writes_the_file_and_the_link(self):
        found = state(timezone=File("/x/etc/timezone", "Europe/Lisbon\n"),
                      localtime_target="/usr/share/zoneinfo/Etc/UTC")
        step = plan_locale({"timezone": "Europe/Lisbon"}, found)[0]
        self.assertEqual(step.actions, (
            WriteFile("etc/timezone", "Europe/Lisbon\n", 0o644, None,
                      "write /etc/timezone"),
            Symlink("etc/localtime", "/usr/share/zoneinfo/Europe/Lisbon",
                    "link /etc/localtime"),
        ))

    def test_live_timezone_goes_through_timedatectl_when_present(self):
        step = plan_locale({"timezone": "Etc/UTC"}, live())[0]
        self.assertEqual(only(step).argv,
                         ("timedatectl", "set-timezone", "Etc/UTC"))
        step = plan_locale({"timezone": "Etc/UTC"},
                           live(available=frozenset()))[0]
        self.assertIsInstance(step.actions[0], WriteFile)

    def test_lang_rewrites_the_default_locale_keeping_other_lines(self):
        current = File("/x/etc/default/locale",
                       "# generated\nLANG=C\nLANGUAGE=en_US\n")
        step = plan_locale({"lang": "C.UTF-8"},
                           state(default_locale=current))[0]
        self.assertEqual(only(step).content,
                         "# generated\nLANGUAGE=en_US\nLANG=C.UTF-8\n")
        self.assertEqual(with_lang(ABSENT, "C"), "LANG=C\n")

    def test_offline_lang_is_written_but_not_generated(self):
        step = plan_locale({"lang": "en_US.UTF-8"}, state())[0]
        self.assertEqual(step.actions[1],
                         Note("not generated: not the live system"))
        self.assertEqual(step.changes, 1)
        written = File("/x/etc/default/locale", "LANG=en_US.UTF-8\n")
        step = plan_locale({"lang": "en_US.UTF-8"},
                           state(default_locale=written))[0]
        self.assertEqual(only(step), Note(
            "unchanged (en_US.UTF-8); not generated: not the live system"
        ))

    def test_live_lang_already_generated_needs_only_the_file(self):
        found = live(generated=("C", "en_US.utf8"))
        step = plan_locale({"lang": "en_US.UTF-8"}, found)[0]
        self.assertEqual(len(step.actions), 1)
        self.assertIsInstance(step.actions[0], WriteFile)

    def test_live_lang_with_locale_gen_adds_the_entry_and_runs_it(self):
        commented = File("/x/etc/locale.gen", "# pt_PT.UTF-8 UTF-8\n")
        found = live(generated=("C",), locale_gen=commented)
        step = plan_locale({"lang": "pt_PT.UTF-8"}, found)[0]
        self.assertEqual([type(action) for action in step.actions],
                         [WriteFile, WriteFile, Run])
        self.assertEqual(step.actions[1].content,
                         "# pt_PT.UTF-8 UTF-8\npt_PT.UTF-8 UTF-8\n")
        self.assertEqual(step.actions[2].argv, ("locale-gen",))
        active = File("/x/etc/locale.gen", "pt_PT.UTF-8 UTF-8\n")
        listed = live(generated=("C",), locale_gen=active)
        step = plan_locale({"lang": "pt_PT.UTF-8"}, listed)[0]
        self.assertEqual([type(action) for action in step.actions],
                         [WriteFile, Run])

    def test_live_lang_without_locale_gen_uses_localedef(self):
        found = live(generated=(), available=frozenset(("localedef",)))
        step = plan_locale({"lang": "de_DE.UTF-8@euro"}, found)[0]
        self.assertEqual(step.actions[1].argv, (
            "localedef", "-i", "de_DE@euro", "-c", "-f", "UTF-8",
            "de_DE.UTF-8@euro",
        ))

    def test_live_lang_with_no_tool_or_no_charset_says_why(self):
        found = live(generated=(), available=frozenset())
        step = plan_locale({"lang": "en_US.UTF-8"}, found)[0]
        self.assertEqual(step.actions[1], Note(
            "not generated: neither locale-gen nor localedef found"
        ))
        step = plan_locale({"lang": "en_US"}, live(generated=()))[0]
        self.assertEqual(step.actions[1], Note(
            "not generated: the name has no charset"
        ))

    def test_lang_helpers(self):
        self.assertTrue(is_generated("en_US.UTF-8", ("en_US.utf8",)))
        self.assertFalse(is_generated("pt_PT.UTF-8", ("en_US.utf8",)))
        self.assertEqual(charset_of("en_US.UTF-8@euro"), "UTF-8")
        self.assertIsNone(charset_of("en_US."))
        self.assertEqual(modifier_of("de_DE.UTF-8@euro"), "@euro")
        self.assertEqual(modifier_of("de_DE.UTF-8"), "")


class TestPlan(unittest.TestCase):
    def test_the_plan_follows_spec_order_and_counts_changes(self):
        doc = {"users": {"root": {"authorized_keys": [KEY]}},
               "locale": {"timezone": "Etc/UTC"}}
        found = plan(doc, observe(MISSING, doc))
        self.assertEqual([step.field for step in found.steps], [
            "users.root", "users.root.authorized_keys", "locale.timezone",
        ])
        self.assertEqual(found.changes, 5)
        self.assertEqual(plan({"version": 1}, observe(MISSING, {})).steps, ())

    def test_describe_reads_as_one_line_each(self):
        self.assertEqual(
            Run(("useradd", "a b"), "create").describe(),
            "create (useradd 'a b')",
        )
        self.assertEqual(
            WriteFile("etc/x", "", 0o644, None, "write").describe(),
            "write (mode 0644)",
        )
        self.assertEqual(
            MakeDir("d", 0o700, "bob", "ensure").describe(),
            "ensure (mode 0700, owner bob)",
        )
        self.assertEqual(Symlink("l", "t", "link").describe(), "link (-> t)")


if __name__ == "__main__":
    unittest.main()
