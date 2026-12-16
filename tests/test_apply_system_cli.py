# Copyright (c) 2026 KeelLinux maintainers
"""keel spec apply --system end to end, and the round trip through inspect

useradd and usermod are replaced at the subprocess boundary by a fake
that edits the scratch tree's passwd and group files the way the real
commands would under --root, so the suite needs no root. Everything else
(directories, keys files, modes, the timezone files, the locale file) is
written for real under a temporary root and read back by keel inspect.
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from argparse import Namespace
from os.path import abspath, dirname, join
from unittest import mock

import yaml

from helpers import spec

from keel import commands, exits, system
from keel.cli import main
from keel.system import effects

FIXTURES = join(dirname(abspath(__file__)), "fixtures", "inspect")
TURNKEY = join(FIXTURES, "turnkey")
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialOnly admin@blog"
AS_ROOT = mock.patch("os.geteuid", return_value=0)
AS_USER = mock.patch("os.geteuid", return_value=1000)

SPEC = (
    "version: 1\n"
    "instance:\n"
    "  hostname: blog\n"
    "  fqdn: blog.example.org\n"
    "users:\n"
    "  root:\n"
    "    authorized_keys:\n"
    f"      - {KEY}\n"
    "  admin:\n"
    "    shell: /bin/bash\n"
    "    groups: [sudo]\n"
    "    authorized_keys:\n"
    f"      - {KEY}\n"
    "locale:\n"
    "  timezone: Europe/Lisbon\n"
    "  lang: en_US.UTF-8\n"
)


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def fake_shadow_tools(argv, **kwargs):
    """useradd and usermod under --root, as far as passwd and group go"""
    if argv[0] not in ("useradd", "usermod"):
        return subprocess.CompletedProcess(argv, 1, "", "not here\n")
    options = dict(zip(argv, argv[1:]))
    root = options["--root"]
    name = argv[-1]
    if argv[0] == "useradd":
        home = "/root" if name == "root" else f"/home/{name}"
        with open(join(root, "etc", "passwd"), "a") as fob:
            shell = options.get("--shell", "/bin/sh")
            fob.write(f"{name}:x:{os.getuid()}:{os.getgid()}::{home}:{shell}\n")
        os.makedirs(join(root, home.strip("/")), exist_ok=True)
    for group in options.get("--groups", "").split(","):
        if group:
            with open(join(root, "etc", "group"), "a") as fob:
                fob.write(f"{group}:x:27:{name}\n")
    return subprocess.CompletedProcess(argv, 0, "", "")


class ApplySystemTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.conf = join(self.tmpdir, "inithooks.conf")
        self.root = join(self.tmpdir, "scratch")
        os.makedirs(join(self.root, "etc"))
        for name in ("passwd", "group"):
            with open(join(self.root, "etc", name), "w") as fob:
                fob.write("")
        # what 09hostname has written by the time the system phase runs
        with open(join(self.root, "etc", "hostname"), "w") as fob:
            fob.write("blog\n")
        self.spec = join(self.tmpdir, "instance.yaml")
        self.write_spec(SPEC)

    def write_spec(self, text: str) -> None:
        with open(self.spec, "w") as fob:
            fob.write(text)

    def apply(self, *extra: str) -> tuple[int, str, str]:
        with mock.patch.object(effects.subprocess, "run",
                               side_effect=fake_shadow_tools):
            return run_cli("spec", "apply", "--spec", self.spec, "--conf",
                           self.conf, "--system", "--root", self.root, *extra)

    def read(self, relative: str) -> str:
        with open(join(self.root, relative)) as fob:
            return fob.read()


class TestApplySystem(ApplySystemTestCase):
    def test_converges_a_scratch_tree_then_changes_nothing_on_rerun(self):
        code, out, err = self.apply()
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertIn(f"{self.spec} applied to {self.conf}", out)
        self.assertIn("users.admin: create user admin (useradd --root", out)
        self.assertIn("--shell /bin/bash --groups sudo admin): done", out)
        self.assertIn("apply --system: 10 change(s), 0 failed", out)
        self.assertNotIn("Warning: users", err)
        self.assertNotIn("Warning: instance.fqdn", err)
        self.assertEqual(self.read("etc/hosts"),
                         "127.0.1.1 blog.example.org blog\n")
        self.assertEqual(self.read("home/admin/.ssh/authorized_keys"),
                         f"{KEY}\n")
        keys = join(self.root, "home", "admin", ".ssh", "authorized_keys")
        self.assertEqual(os.stat(keys).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(dirname(keys)).st_mode & 0o777, 0o700)
        self.assertEqual(self.read("etc/timezone"), "Europe/Lisbon\n")
        self.assertEqual(os.readlink(join(self.root, "etc", "localtime")),
                         "/usr/share/zoneinfo/Europe/Lisbon")
        self.assertEqual(self.read("etc/default/locale"),
                         "LANG=en_US.UTF-8\n")

        code, out, _ = self.apply()
        self.assertEqual(code, exits.OK)
        self.assertIn("apply --system: 0 change(s), 0 failed", out)
        for line in out.splitlines()[2:-1]:
            self.assertIn("unchanged", line, line)

    def test_an_existing_user_is_never_recreated_and_keys_are_replaced(self):
        with open(join(self.root, "etc", "passwd"), "w") as fob:
            fob.write(f"admin:x:{os.getuid()}:{os.getgid()}::/srv/admin:/bin/sh\n")
        os.makedirs(join(self.root, "srv", "admin", ".ssh"))
        with open(join(self.root, "srv", "admin", ".ssh", "authorized_keys"),
                  "w") as fob:
            fob.write("ssh-rsa AAAAOld old@key\n")

        code, out, _ = self.apply()

        self.assertEqual(code, exits.OK)
        self.assertIn("users.admin: change shell from /bin/sh to /bin/bash"
                      " (usermod --root", out)
        self.assertIn("users.admin: add to groups sudo (usermod --root", out)
        self.assertNotIn("create user admin", out)
        self.assertEqual(self.read("srv/admin/.ssh/authorized_keys"),
                         f"{KEY}\n")

    def test_dry_run_prints_the_plan_and_writes_nothing(self):
        os.remove(join(self.root, "etc", "passwd"))
        code, out, err = self.apply("--dry-run")
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertEqual(out.splitlines()[0],
                         f"dry run: {self.conf} not written")
        self.assertIn("users.admin: would create user admin", out)
        self.assertIn("locale.timezone: would write /etc/timezone", out)
        self.assertIn("dry run: 10 change(s) planned, nothing written",
                      out)
        self.assertFalse(os.path.exists(self.conf))
        self.assertEqual(sorted(os.listdir(self.root)), ["etc"])
        self.assertEqual(sorted(os.listdir(join(self.root, "etc"))),
                         ["group", "hostname"])

    def test_dry_run_checks_the_secret_files_the_apply_reads(self):
        # the conf phase reads them before the first boot: the dry run
        # says the same error as the apply, and not a plan
        self.write_spec(SPEC + "secrets:\n  root_password:\n"
                        f"    file: {join(self.tmpdir, 'absent')}\n")
        for extra in (("--dry-run",), ()):
            code, _, err = self.apply(*extra)
            self.assertEqual(code, exits.SPEC_INVALID, extra)
            self.assertIn("secret file not found", err)

    def first_boot_over(self, value: str = "false") -> None:
        os.makedirs(join(self.root, "etc", "default"), exist_ok=True)
        with open(join(self.root, "etc", "default", "inithooks"), "w") as fob:
            fob.write("RUN_FIRSTBOOT=true\n"
                      f"RUN_FIRSTBOOT={value}\n")

    def test_after_the_first_boot_no_secret_file_is_read(self):
        # the files a preseed gave the first boot can be gone: the conf
        # is read by the first boot only, so it is not written again
        self.first_boot_over()
        self.write_spec(SPEC + "secrets:\n  root_password:\n"
                        f"    file: {join(self.tmpdir, 'absent')}\n")
        for extra, summary in ((("--dry-run",), "nothing written"),
                               ((), "apply --system: 10 change(s)")):
            with mock.patch.object(commands.spec,
                                   "resolve_secrets") as resolve:
                code, out, err = self.apply(*extra)
            self.assertEqual((code, err), (exits.OK, ""), extra)
            resolve.assert_not_called()
            self.assertEqual(out.splitlines()[0], commands.FIRST_BOOT_OVER
                             .format(label="apply --system", conf=self.conf))
            self.assertIn(summary, out)
        self.assertFalse(os.path.exists(self.conf))

    def test_during_the_first_boot_the_conf_phase_runs(self):
        self.first_boot_over("true")
        code, out, _ = self.apply()
        self.assertEqual(code, exits.OK)
        self.assertIn(f"applied to {self.conf}", out)

    def test_after_the_first_boot_a_system_secret_file_is_still_checked(self):
        # only the conf phase is skipped: a secret file outside `secrets`
        # (hub, database, network, monitor) is refused before any change,
        # by the dry run and by the apply alike
        self.first_boot_over()
        self.write_spec(SPEC + "hub:\n  api_key:\n"
                        f"    file: {join(self.tmpdir, 'absent')}\n")
        for extra in (("--dry-run",), ()):
            code, _, err = self.apply(*extra)
            self.assertEqual(code, exits.SPEC_INVALID, extra)
            self.assertIn("hub.api_key", err)
            self.assertIn("secret file not found", err)

    def test_a_populated_conf_needs_no_secret_file(self):
        with open(self.conf, "w") as fob:
            fob.write("export ROOT_PASS=preseeded\n")
        self.write_spec(SPEC + "secrets:\n  root_password:\n"
                        f"    file: {join(self.tmpdir, 'absent')}\n")
        for extra in (("--dry-run",), ()):
            code, _, _ = self.apply(*extra)
            self.assertEqual(code, exits.OK, extra)

    def test_a_failed_command_fails_its_field_and_the_exit_code(self):
        def failing(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, "", "useradd: no\n")

        with mock.patch.object(effects.subprocess, "run", side_effect=failing):
            code, out, _ = run_cli(
                "spec", "apply", "--spec", self.spec, "--conf", self.conf,
                "--system", "--root", self.root,
            )
        self.assertEqual(code, exits.APPLY_FAILED)
        self.assertIn("users.admin: create user admin (useradd --root", out)
        self.assertIn("): failed: useradd exited 1: useradd: no", out)
        self.assertIn("users.admin.authorized_keys: ensure /home/admin/.ssh"
                      " (mode 0700, owner admin): failed: owner not set", out)
        self.assertIn("users.admin.authorized_keys: skipped: write", out)
        self.assertIn("locale.timezone: write /etc/timezone (mode 0644): done",
                      out)
        self.assertIn("apply --system: 4 change(s), 4 failed", out)
        self.assertTrue(os.path.exists(self.conf))

    def test_a_populated_conf_is_kept_and_the_system_still_converges(self):
        with open(self.conf, "w") as fob:
            fob.write("export ROOT_PASS=preseeded\n")
        code, out, err = self.apply()
        self.assertEqual(code, exits.OK)
        self.assertIn(f"Warning: {self.conf} is not empty, ignoring", err)
        self.assertIn("apply --system: 10 change(s), 0 failed", out)
        with open(self.conf) as fob:
            self.assertEqual(fob.read(), "export ROOT_PASS=preseeded\n")

    def test_the_live_system_refuses_a_user_before_writing_anything(self):
        with AS_USER:
            code, out, err = run_cli("spec", "apply", "--spec", self.spec,
                                     "--conf", self.conf, "--system")
        self.assertEqual(code, exits.APPLY_NEEDS_ROOT)
        self.assertIn("must run as root", err)
        self.assertIn("uid 1000", err)
        self.assertEqual(out, "")
        self.assertFalse(os.path.exists(self.conf))

    def test_the_live_system_as_root_runs_the_plan(self):
        """Root is stood in; observe and effects are replaced, / is untouched"""
        fake_state = mock.MagicMock()
        fake_plan = mock.MagicMock()
        outcome = mock.MagicMock(lines=("users.root: unchanged (x)",),
                                 failed=0)
        outcome.summary.return_value = "apply --system: 0 change(s), 0 failed"
        # the sync lock of keel mesh lives under /var/lib/keel: stood in
        # too (tests/test_firewall_attended.py tests it)
        held = contextlib.nullcontext(True)
        with AS_ROOT, \
                mock.patch("keel.commands.apply_lock",
                           return_value=held), \
                mock.patch("keel.commands.firewall_lock",
                           return_value=contextlib.nullcontext(True)), \
                mock.patch.object(system, "observe",
                                  return_value=fake_state) as observe, \
                mock.patch.object(system, "plan",
                                  return_value=fake_plan), \
                mock.patch.object(system, "execute",
                                  return_value=outcome) as execute:
            code, out, _ = run_cli("spec", "apply", "--spec", self.spec,
                                   "--conf", self.conf, "--system")
        self.assertEqual(code, exits.OK)
        self.assertEqual(observe.call_args.args[0], "/")
        # A run that may change the machine may start the database server
        # it converges; a dry run only waits for one already starting.
        self.assertIs(observe.call_args.kwargs["start"], True)
        self.assertEqual(execute.call_args.args[2], False)
        self.assertIn("users.root: unchanged (x)\napply --system", out)

    def test_a_dry_run_starts_no_database_server(self):
        fake_state = mock.MagicMock()
        outcome = mock.MagicMock(lines=(), failed=0)
        outcome.summary.return_value = "dry run"
        with AS_USER, \
                mock.patch.object(system, "observe",
                                  return_value=fake_state) as observe, \
                mock.patch.object(system, "plan"), \
                mock.patch.object(system, "execute",
                                  return_value=outcome):
            code, _, _ = run_cli("spec", "apply", "--spec", self.spec,
                                 "--conf", self.conf, "--system",
                                 "--dry-run")
        self.assertEqual(code, exits.OK)
        self.assertIs(observe.call_args.kwargs["start"], False)

    def test_dry_run_on_the_live_system_needs_no_root(self):
        with AS_USER:
            code, out, _ = run_cli("spec", "apply", "--spec", self.spec,
                                   "--conf", self.conf, "--system",
                                   "--dry-run")
        self.assertEqual(code, exits.OK)
        self.assertIn("nothing written", out)
        self.assertFalse(os.path.exists(self.conf))

    def test_dry_run_requires_system(self):
        with self.assertRaises(SystemExit) as raised:
            run_cli("spec", "apply", "--spec", self.spec, "--dry-run")
        self.assertEqual(raised.exception.code, exits.USAGE)

    def test_without_system_the_conf_is_written_and_the_sections_warned(self):
        code, out, err = run_cli("spec", "apply", "--spec", self.spec,
                                 "--conf", self.conf)
        self.assertEqual(code, exits.OK)
        self.assertNotIn("apply --system", out)
        self.assertIn("Warning: instance.fqdn: the /etc/hosts entry is"
                      " written by the system phase (--system,"
                      " --system-only) only", err)
        self.assertIn("Warning: users: accounts and authorized keys are"
                      " written by the system phase", err)
        self.assertIn("Warning: locale:", err)
        self.assertEqual(sorted(os.listdir(self.root)), ["etc"])

    def test_a_namespace_without_the_options_gets_the_conf_only(self):
        """confconsole builds a Namespace by hand, as the README shows"""
        args = Namespace(spec=self.spec, conf=self.conf, non_interactive=True)
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(commands.spec_apply(args), exits.OK)
        self.assertTrue(os.path.exists(self.conf))


class TestSystemOnly(ApplySystemTestCase):
    """--system-only: the system phase alone, with no conf phase at all

    The first boot runs the conf phase at hook 00 and the system phase at
    hook 10, so the second run must not repeat the first: resolving the
    secrets again would regenerate a `generate: true` password after the
    earlier hooks had already applied the first value.
    """

    def only(self, *extra: str) -> tuple[int, str, str]:
        with mock.patch.object(effects.subprocess, "run",
                               side_effect=fake_shadow_tools):
            return run_cli("spec", "apply", "--spec", self.spec, "--conf",
                           self.conf, "--system-only", "--root", self.root,
                           *extra)

    def test_converges_the_system_and_never_writes_the_conf(self):
        code, out, err = self.only()
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertEqual(out.splitlines()[0],
                         f"apply --system-only: {self.conf}"
                         " not read or written")
        self.assertNotIn(f"applied to {self.conf}", out)
        self.assertIn("apply --system-only: 10 change(s), 0 failed", out)
        self.assertEqual(self.read("etc/hosts"),
                         "127.0.1.1 blog.example.org blog\n")
        self.assertFalse(os.path.exists(self.conf))

    def test_a_populated_conf_is_left_exactly_as_it_was(self):
        with open(self.conf, "w") as fob:
            fob.write("export ROOT_PASS=set-by-the-conf-phase\n")
        code, out, err = self.only()
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertIn("not read or written", out)
        with open(self.conf) as fob:
            self.assertEqual(fob.read(),
                             "export ROOT_PASS=set-by-the-conf-phase\n")

    def test_no_secret_is_resolved_so_a_generated_password_survives(self):
        self.write_spec(SPEC + "first_login_wizard: true\n"
                        "secrets:\n  root_password:\n"
                        "    generate: true\n")
        with mock.patch.object(commands.spec, "resolve_secrets") as resolve:
            code, out, _ = self.only()
        self.assertEqual(code, exits.OK)
        resolve.assert_not_called()
        self.assertIn("apply --system-only: 10 change(s), 0 failed", out)

    def test_a_secret_file_that_does_not_exist_is_not_an_error(self):
        self.write_spec(SPEC + "secrets:\n  root_password:\n"
                        f"    file: {join(self.tmpdir, 'absent')}\n")
        code, out, err = self.only()
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertIn("apply --system-only: 10 change(s), 0 failed", out)

    def test_a_spec_declaring_nothing_this_phase_converges_is_a_no_op(self):
        self.write_spec("version: 1\nsecurity:\n"
                        "  updates_at_first_boot: force\n")
        code, out, err = self.only()
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertIn("apply --system-only: nothing declared that this"
                      " phase converges", out)
        self.assertNotIn("change(s)", out)
        self.assertEqual(sorted(os.listdir(join(self.root, "etc"))),
                         ["group", "hostname", "passwd"])

    def test_a_failed_action_names_the_flag_in_the_summary(self):
        def failing(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 1, "", "useradd: no\n")

        with mock.patch.object(effects.subprocess, "run", side_effect=failing):
            code, out, _ = run_cli(
                "spec", "apply", "--spec", self.spec, "--conf", self.conf,
                "--system-only", "--root", self.root,
            )
        self.assertEqual(code, exits.APPLY_FAILED)
        self.assertIn("apply --system-only: 4 change(s), 4 failed", out)
        self.assertFalse(os.path.exists(self.conf))

    def test_dry_run_prints_the_plan_and_writes_nothing(self):
        code, out, err = self.only("--dry-run")
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertEqual(out.splitlines()[0],
                         f"apply --system-only: {self.conf}"
                         " not read or written")
        self.assertIn("instance.fqdn: would write /etc/hosts", out)
        self.assertIn("dry run: 10 change(s) planned, nothing written", out)
        self.assertEqual(sorted(os.listdir(join(self.root, "etc"))),
                         ["group", "hostname", "passwd"])

    def test_the_live_system_refusal_names_the_flag_that_asked(self):
        with AS_USER:
            code, out, err = run_cli("spec", "apply", "--spec", self.spec,
                                     "--conf", self.conf, "--system-only")
        self.assertEqual(code, exits.APPLY_NEEDS_ROOT)
        self.assertIn("apply --system-only on the live system must run as"
                      " root", err)
        self.assertEqual(out, "")

    def test_dry_run_on_the_live_system_needs_no_root(self):
        with AS_USER:
            code, out, _ = run_cli("spec", "apply", "--spec", self.spec,
                                   "--conf", self.conf, "--system-only",
                                   "--dry-run")
        self.assertEqual(code, exits.OK)
        self.assertIn("nothing written", out)

    def test_both_phase_flags_at_once_is_a_usage_error(self):
        with self.assertRaises(SystemExit) as raised:
            run_cli("spec", "apply", "--spec", self.spec, "--system",
                    "--system-only")
        self.assertEqual(raised.exception.code, exits.USAGE)

    def test_dry_run_alone_still_requires_a_phase_flag(self):
        with self.assertRaises(SystemExit) as raised:
            run_cli("spec", "apply", "--spec", self.spec, "--dry-run")
        self.assertEqual(raised.exception.code, exits.USAGE)

    def test_an_absent_spec_is_a_no_op_before_anything_else(self):
        os.remove(self.spec)
        code, out, err = self.only()
        self.assertEqual((code, out), (exits.OK, ""))
        self.assertIn("not found, nothing to do", err)


class TestBootThenDiff(ApplySystemTestCase):
    """The loop a first boot closes, on a tree in the state 09hostname leaves

    The hook at 10keel-system runs the system phase, so the operator who
    runs keel diff after a boot must find exit 0 without running anything
    by hand. The field is compared, not excused: before the phase it is
    unknown and the reason names what writes it, after it is same
    (docs/diff.md).
    """

    def setUp(self):
        super().setUp()
        self.machine = join(self.tmpdir, "machine")
        shutil.copytree(TURNKEY, self.machine)
        with open(join(self.machine, "etc", "hosts"), "w") as fob:
            fob.write("::1 localhost ip6-localhost\n127.0.1.1 blog\n")

    def declare(self) -> None:
        """The spec inspect writes, less the sections this test is not about

        users and locale have their own tests (TestRoundTrip). Writing
        another account's authorized_keys into the fixture's home
        directories would need root, and this test is about the one field
        the boot settles.
        """
        code, _, _ = run_cli("inspect", "--root", TURNKEY, "--output",
                             self.spec)
        self.assertEqual(code, exits.OK)
        document = spec.load(self.spec)
        for section in ("users", "locale"):
            document.pop(section)
        with open(self.spec, "w") as fob:
            yaml.safe_dump(document, fob, sort_keys=False)

    def diff(self) -> tuple[int, dict]:
        code, out, _ = run_cli("diff", "--spec", self.spec, "--root",
                               self.machine, "--format", "json")
        return code, json.loads(out)

    def field(self, report: dict, name: str) -> dict:
        return next(f for f in report["fields"] if f["field"] == name)

    def test_unknown_with_the_remedy_before_the_phase_and_same_after(self):
        self.declare()

        code, report = self.diff()
        self.assertEqual(code, exits.INSPECT_INCOMPLETE)
        fqdn = self.field(report, "instance.fqdn")
        self.assertEqual(fqdn["status"], "unknown")
        self.assertIn("has no fully qualified name for blog", fqdn["reason"])
        self.assertIn("the system phase of apply writes it"
                      " (spec apply --system-only)", fqdn["reason"])

        code, out, err = run_cli("spec", "apply", "--spec", self.spec,
                                 "--conf", self.conf, "--system-only",
                                 "--root", self.machine)
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertIn("apply --system-only: 1 change(s), 0 failed", out)
        with open(join(self.machine, "etc", "hosts")) as fob:
            self.assertEqual(fob.read(), "::1 localhost ip6-localhost\n"
                             "2001:db8:1::10 blog.example.org blog\n")
        self.assertEqual(run_cli("spec", "apply", "--spec", self.spec,
                                 "--conf", self.conf, "--system-only",
                                 "--root", self.machine)[0], exits.OK)

        code, report = self.diff()
        self.assertEqual(code, exits.OK, report["fields"])
        self.assertEqual(self.field(report, "instance.fqdn")["status"], "same")
        self.assertEqual(report["counts"]["unknown"], 0)
        self.assertEqual(report["counts"]["drift"], 0)

    def test_an_entry_a_short_name_line_shadows_is_unknown_and_converged(self):
        """The file a resolver does not answer from is not a converged file

        127.0.1.1 blog before the entry makes hostname -f answer blog, so
        diff must not call the field same: the file gives the host no
        fully qualified name, and the phase drops the line.
        """
        self.declare()
        with open(join(self.machine, "etc", "hosts"), "w") as fob:
            fob.write("127.0.0.1 localhost\n127.0.1.1 blog\n"
                      "2001:db8:1::10 blog.example.org blog\n")

        code, report = self.diff()
        self.assertEqual(code, exits.INSPECT_INCOMPLETE)
        self.assertEqual(self.field(report, "instance.fqdn")["status"],
                         "unknown")

        code, out, _ = run_cli("spec", "apply", "--spec", self.spec, "--conf",
                               self.conf, "--system-only", "--root",
                               self.machine)
        self.assertEqual(code, exits.OK)
        self.assertIn("apply --system-only: 1 change(s), 0 failed", out)
        with open(join(self.machine, "etc", "hosts")) as fob:
            self.assertEqual(fob.read(), "127.0.0.1 localhost\n"
                             "2001:db8:1::10 blog.example.org blog\n")

        code, report = self.diff()
        self.assertEqual(code, exits.OK)
        self.assertEqual(self.field(report, "instance.fqdn")["status"], "same")

    def test_the_field_is_compared_and_not_in_the_not_compared_table(self):
        """Editing the file behind the spec is drift, not an excused field"""
        self.declare()
        with open(join(self.machine, "etc", "hosts"), "w") as fob:
            fob.write("127.0.1.1 blog.elsewhere.example blog\n")

        code, report = self.diff()

        self.assertEqual(code, exits.DRIFT_FOUND)
        fqdn = self.field(report, "instance.fqdn")
        self.assertEqual(fqdn["status"], "drift")
        self.assertEqual(fqdn["declared"], "blog.example.org")
        self.assertEqual(fqdn["observed"], "blog.elsewhere.example")



class TestSecurityAlertsDayTwo(ApplySystemTestCase):
    """security.alerts on a running machine (keel#35)

    The first boot hook wrote the traces once; after that, a machine whose
    alias was changed behind the spec is drift, the system phase puts the
    declared address back, and diff reads it as same.
    """

    declare = TestBootThenDiff.declare
    diff = TestBootThenDiff.diff
    field = TestBootThenDiff.field

    def setUp(self):
        super().setUp()
        self.machine = join(self.tmpdir, "machine")
        shutil.copytree(TURNKEY, self.machine)
        with open(join(self.machine, "etc", "hosts"), "w") as fob:
            fob.write("::1 localhost ip6-localhost\n"
                      "2001:db8:1::10 blog.example.org blog\n")

    def test_an_alias_changed_behind_the_spec_is_drift_then_converged(self):
        self.declare()
        with open(join(self.machine, "etc", "aliases"), "w") as fob:
            fob.write("postmaster:    root\nroot:    someone@elsewhere.example\n")

        code, report = self.diff()
        self.assertEqual(code, exits.DRIFT_FOUND)
        alerts = self.field(report, "security.alerts")
        self.assertEqual(alerts["status"], "drift")
        self.assertEqual(alerts["observed"], "someone@elsewhere.example")

        code, out, err = run_cli("spec", "apply", "--spec", self.spec,
                                 "--conf", self.conf, "--system-only",
                                 "--root", self.machine)
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertIn("security.alerts: write /etc/aliases with root:"
                      " admin@example.org", out)
        self.assertIn("aliases database not rebuilt: not the live system", out)
        with open(join(self.machine, "etc", "aliases")) as fob:
            self.assertEqual(fob.read(),
                             "postmaster:    root\nroot:    admin@example.org\n")

        code, report = self.diff()
        self.assertEqual(code, exits.OK, report["fields"])
        self.assertEqual(self.field(report, "security.alerts")["status"],
                         "same")

    def test_a_stale_conf_on_the_machine_does_not_hold_the_field_in_drift(self):
        """The review's case: SEC_ALERTS left in the conf, the alias converged"""
        self.declare()
        with open(join(self.machine, "etc", "inithooks.conf"), "w") as fob:
            fob.write("export SEC_ALERTS=old@elsewhere.example\n")

        self.assertEqual(run_cli("spec", "apply", "--spec", self.spec,
                                 "--conf", self.conf, "--system-only",
                                 "--root", self.machine)[0], exits.OK)
        code, report = self.diff()
        self.assertEqual(self.field(report, "security.alerts")["status"],
                         "same")

    def test_a_second_run_changes_nothing(self):
        self.declare()
        run = ("spec", "apply", "--spec", self.spec, "--conf", self.conf,
               "--system-only", "--root", self.machine)
        self.assertEqual(run_cli(*run)[0], exits.OK)
        code, out, _ = run_cli(*run)
        self.assertEqual(code, exits.OK)
        self.assertIn("security.alerts: unchanged (admin@example.org)", out)
        self.assertIn("apply --system-only: 0 change(s), 0 failed", out)


class TestRenameDayTwo(ApplySystemTestCase):
    """instance.hostname on a running machine (keel#35): blog becomes news"""

    declare = TestBootThenDiff.declare
    diff = TestBootThenDiff.diff
    field = TestBootThenDiff.field

    def setUp(self):
        super().setUp()
        self.machine = join(self.tmpdir, "machine")
        shutil.copytree(TURNKEY, self.machine)

    def rename(self) -> None:
        self.declare()
        document = spec.load(self.spec)
        document["instance"] = {"hostname": "news",
                                "fqdn": "news.example.org"}
        with open(self.spec, "w") as fob:
            yaml.safe_dump(document, fob, sort_keys=False)

    def apply_only(self) -> tuple[int, str, str]:
        return run_cli("spec", "apply", "--spec", self.spec, "--conf",
                       self.conf, "--system-only", "--root", self.machine)

    def test_a_rename_is_drift_then_converged_and_diff_is_same(self):
        self.rename()
        code, report = self.diff()
        self.assertEqual(code, exits.DRIFT_FOUND)
        self.assertEqual(self.field(report, "instance.hostname")["status"],
                         "drift")

        code, out, err = self.apply_only()
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertIn("instance.hostname: write /etc/hostname with news", out)
        self.assertIn("turnkey-make-ssl-cert --default --force", out)
        with open(join(self.machine, "etc", "hostname")) as fob:
            self.assertEqual(fob.read(), "news\n")
        with open(join(self.machine, "etc", "hosts")) as fob:
            hosts = fob.read()
        self.assertNotIn("blog", hosts)
        self.assertIn("2001:db8:1::10 news.example.org news", hosts)

        code, report = self.diff()
        self.assertEqual(code, exits.OK, report["fields"])
        for name in ("instance.hostname", "instance.fqdn"):
            self.assertEqual(self.field(report, name)["status"], "same")

    def test_a_second_run_changes_nothing(self):
        self.rename()
        self.assertEqual(self.apply_only()[0], exits.OK)
        code, out, _ = self.apply_only()
        self.assertEqual(code, exits.OK)
        self.assertIn("instance.hostname: unchanged (news)", out)
        self.assertIn("apply --system-only: 0 change(s), 0 failed", out)

class TestDeferCertificate(ApplySystemTestCase):
    """--defer-certificate, which the first boot hook passes (review of #39)"""

    def test_it_needs_the_system_phase(self):
        with self.assertRaises(SystemExit) as raised:
            run_cli("spec", "apply", "--spec", self.spec, "--conf", self.conf,
                    "--defer-certificate")
        self.assertEqual(raised.exception.code, exits.USAGE)

    def test_it_reaches_the_plan(self):
        seen = {}
        real = system.plan

        def spy(doc, state, confirmed=False, defer_certificate=False,
                *network, **named):
            seen["defer"] = defer_certificate
            return real(doc, state, confirmed, defer_certificate, *network,
                        **named)

        with mock.patch.object(system, "plan", side_effect=spy), \
                mock.patch.object(effects.subprocess, "run",
                                  side_effect=fake_shadow_tools):
            code, _, _ = run_cli("spec", "apply", "--spec", self.spec,
                                 "--conf", self.conf, "--system-only",
                                 "--defer-certificate", "--root", self.root)
        self.assertEqual(code, exits.OK)
        self.assertEqual(seen, {"defer": True})


class TestCertificateOnly(ApplySystemTestCase):
    """--certificate-only: tls.acme alone, for keel-certificate.service
    when the init fence stops for good (keel#320)

    After keel-init the operator's answers stand: the rest of the system
    phase is not run again over them, as firstboot.d/10keel-system does
    not run under keel-init.
    """

    ACME = ("tls:\n  acme:\n    enabled: true\n    agree_tos: true\n"
            "    domains: [blog.example.org]\n")

    def only(self, *extra: str) -> tuple[int, str, str]:
        with mock.patch.object(effects.subprocess, "run",
                               side_effect=fake_shadow_tools):
            return run_cli("spec", "apply", "--spec", self.spec, "--conf",
                           self.conf, "--certificate-only", "--root",
                           self.root, *extra)

    def test_only_tls_acme_is_converged(self):
        self.write_spec(SPEC + self.ACME)
        code, out, err = self.only()
        self.assertEqual((code, err), (exits.OK, ""))
        self.assertEqual(out.splitlines()[0],
                         f"apply --certificate-only: {self.conf}"
                         " not read or written")
        self.assertIn("tls.acme:", out)
        self.assertNotIn("users.", out)
        self.assertNotIn("locale.", out)
        self.assertEqual(self.read("etc/passwd"), "")
        self.assertFalse(os.path.exists(self.conf))
        self.assertIn("blog.example.org",
                      self.read("etc/dehydrated/confconsole.domains.txt"))

    def test_a_spec_without_tls_acme_is_a_no_op(self):
        code, out, _ = self.only()
        self.assertEqual(code, exits.OK)
        self.assertIn("apply --certificate-only: nothing declared that this"
                      " phase converges", out)
        self.assertEqual(self.read("etc/passwd"), "")

    def test_no_database_server_is_started(self):
        self.write_spec(SPEC + self.ACME)
        real = system.observe
        seen = {}

        def spy(root, doc, start=False, spec=None):
            seen["start"] = start
            return real(root, doc, start, spec)

        with mock.patch.object(system, "observe", side_effect=spy):
            code, _, _ = self.only()
        self.assertEqual((code, seen), (exits.OK, {"start": False}))

    def test_the_live_system_refusal_names_the_flag_that_asked(self):
        with AS_USER:
            code, _, err = run_cli("spec", "apply", "--spec", self.spec,
                                   "--conf", self.conf, "--certificate-only")
        self.assertEqual(code, exits.APPLY_NEEDS_ROOT)
        self.assertIn("apply --certificate-only on the live system must run"
                      " as root", err)

    def test_with_another_phase_flag_is_a_usage_error(self):
        for other in ("--system", "--system-only"):
            with self.assertRaises(SystemExit) as raised:
                run_cli("spec", "apply", "--spec", self.spec, other,
                        "--certificate-only")
            self.assertEqual(raised.exception.code, exits.USAGE, other)

    def test_deferring_the_certificate_is_a_usage_error(self):
        with self.assertRaises(SystemExit) as raised:
            run_cli("spec", "apply", "--spec", self.spec,
                    "--certificate-only", "--defer-certificate")
        self.assertEqual(raised.exception.code, exits.USAGE)

    def test_a_successful_run_keeps_a_recorded_refusal(self):
        self.write_spec(SPEC + self.ACME)
        with mock.patch("keel.system.bootrefusal.clear") as clear:
            code, _, _ = self.only()
        self.assertEqual(code, exits.OK)
        clear.assert_not_called()


class TestHubRegistration(ApplySystemTestCase):
    """hub.api_key: skip against a machine registered with the TurnKey Hub"""

    declare = TestBootThenDiff.declare
    diff = TestBootThenDiff.diff
    field = TestBootThenDiff.field

    def setUp(self):
        super().setUp()
        self.machine = join(self.tmpdir, "machine")
        shutil.copytree(TURNKEY, self.machine)

    def test_skip_is_same_only_without_a_registration(self):
        self.declare()
        self.assertEqual(self.field(self.diff()[1], "hub.api_key")["status"],
                         "same")
        registry = join(self.machine, "var", "lib", "tklbam")
        os.makedirs(registry)
        with open(join(registry, "sub_apikey"), "w") as fob:
            fob.write("HUBKEY-7f3a9\n")
        code, report = self.diff()
        hub = self.field(report, "hub.api_key")
        self.assertEqual(hub["status"], "unknown")
        self.assertIn("registered with the TurnKey Hub", hub["reason"])
        self.assertNotIn("HUBKEY-7f3a9", json.dumps(report))
        self.assertEqual(code, exits.INSPECT_INCOMPLETE)


class TestRoundTrip(ApplySystemTestCase):
    """inspect a tree, apply --system into a fresh tree, inspect, diff"""

    def setUp(self):
        super().setUp()
        self.secrets = join(self.tmpdir, "secrets")
        os.mkdir(self.secrets)
        for name in ("root_password", "db_password"):
            path = join(self.secrets, name)
            with open(path, "w") as fob:
                fob.write("provided-by-the-operator\n")
            os.chmod(path, 0o600)

    def test_users_locale_alerts_and_the_fqdn_show_no_drift_after_apply(self):
        code, _, _ = run_cli("inspect", "--root", TURNKEY, "--output",
                             self.spec, "--secrets-dir", self.secrets)
        self.assertEqual(code, exits.OK)
        declared = spec.load(self.spec)
        self.assertEqual(declared["users"]["admin"]["groups"], ["adm", "sudo"])
        with open(join(self.root, "etc", "hostname"), "w") as fob:
            fob.write("blog\n")

        code, out, _ = self.apply()
        self.assertEqual(code, exits.OK, out)
        self.assertIn("apply --system: 12 change(s), 0 failed", out)
        self.assertIn("tls.acme: certificate not requested: not the live"
                      " system", out)
        self.assertEqual(self.read("etc/dehydrated/confconsole.domains.txt")
                         .splitlines()[-1],
                         "blog.example.org www.blog.example.org")
        self.assertEqual(self.read("etc/hosts"),
                         "2001:db8:1::10 blog.example.org blog\n")

        code, out, _ = run_cli("diff", "--spec", self.spec, "--root",
                               self.root, "--format", "json")
        fields = {
            field["field"]: field["status"]
            for field in json.loads(out)["fields"]
            if field["field"].split(".")[0]
            in ("users", "locale", "instance")
            or field["field"] == "security.alerts"
        }
        self.assertEqual(set(fields.values()), {"same"}, fields)
        self.assertEqual(sorted(fields), [
            "instance.fqdn", "instance.hostname",
            "locale.lang", "locale.timezone", "security.alerts",
            "users.admin.authorized_keys",
            "users.admin.groups", "users.admin.shell",
            "users.root.authorized_keys", "users.root.shell",
        ])

        code, out, _ = self.apply()
        self.assertEqual(code, exits.OK)
        self.assertIn("apply --system: 0 change(s), 0 failed", out)


if __name__ == "__main__":
    unittest.main()


DB_SPEC = (
    "version: 1\n"
    "database:\n"
    "  server:\n"
    "    engine: mariadb\n"
    "    role: replica\n"
    "    replication:\n"
    "      primary:\n"
    '        host: "2804:710:d0:5::10"\n'
)


class TestDatabasePromote(unittest.TestCase):
    """The command exists, refuses what it must and changes nothing here"""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.spec = join(self.root, "instance.yaml")
        with open(self.spec, "w") as fob:
            fob.write(DB_SPEC)

    def promote(self, *extra):
        return run_cli(
            "database", "promote", "--spec", self.spec,
            "--root", join(self.root, "tree"), *extra,
        )

    def test_an_offline_root_is_a_no_op_that_says_why(self):
        with AS_ROOT:
            code, out, _ = self.promote()

        self.assertEqual(code, exits.OK)
        self.assertIn("not the live system", out)
        self.assertIn("database promote: 0 change(s), 0 failed", out)

    def test_a_dry_run_needs_no_root(self):
        with AS_USER:
            code, out, _ = self.promote("--dry-run")

        self.assertEqual(code, exits.OK)
        self.assertIn("dry run", out)

    def test_only_a_run_that_may_change_the_machine_starts_the_server(self):
        for extra, start in (((), True), (("--dry-run",), False)):
            with self.subTest(extra=extra), AS_ROOT, \
                    mock.patch("keel.system.observe",
                               wraps=system.observe) as observe:
                self.promote(*extra)
            self.assertIs(observe.call_args.kwargs["start"], start)

    def test_the_live_system_needs_root(self):
        with AS_USER:
            code, _, err = run_cli(
                "database", "promote", "--spec", self.spec
            )

        self.assertEqual(code, exits.APPLY_NEEDS_ROOT)
        self.assertIn("database promote", err)

    def test_a_description_that_is_not_there_is_nothing_to_do(self):
        code, _, err = run_cli(
            "database", "promote", "--spec", join(self.root, "absent.yaml")
        )

        self.assertEqual(code, exits.OK)
        self.assertIn("nothing to do", err)

    def test_a_description_with_no_server_is_a_refusal(self):
        path = join(self.root, "bare.yaml")
        with open(path, "w") as fob:
            fob.write("version: 1\n")

        with AS_ROOT:
            code, out, _ = run_cli(
                "database", "promote", "--spec", path,
                "--root", join(self.root, "tree"),
            )

        self.assertEqual(code, exits.APPLY_FAILED)
        self.assertIn("declares no database.server", out)
