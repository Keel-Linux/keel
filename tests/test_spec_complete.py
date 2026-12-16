# Copyright (c) 2026 KeelLinux maintainers
"""keel spec complete: the blocks an existing node's spec lacks (0106)

A node whose first boot read a spec that declared installation.mode and
no appliance (a preseed) was never converged by keel: no overlay, no
Monit file, no firewall. `keel spec complete` writes appliance.name and
each overlay of the chain the spec leaves out, at the state it has on
the machine now, so the spec says what runs and the next apply changes
no overlay. Nothing is started or stopped, and no firewall section is
written: the person reads the dry run and applies.
"""

import os
import stat

import yaml

from manifest_helpers import ManifestCase

from keel import exits

SPEC = ("# the preseed\n"
        "version: 1\n"
        "installation:\n"
        "  mode: simple\n"
        "secrets:\n"
        "  root_password: {file: /etc/keel/secrets/root_password}\n")


class CompleteCase(ManifestCase):
    def setUp(self):
        super().setUp()
        self.spec = os.path.join(self.tmpdir, "instance.yaml")
        self.write(SPEC)

    def write(self, text: str) -> None:
        with open(self.spec, "w") as fob:
            fob.write(text)
        os.chmod(self.spec, 0o600)

    def read(self) -> str:
        with open(self.spec) as fob:
            return fob.read()

    def enable(self, unit: str) -> None:
        wants = os.path.join(self.root, "etc/systemd/system",
                             "multi-user.target.wants")
        os.makedirs(wants, exist_ok=True)
        os.symlink(f"../{unit}", os.path.join(wants, unit))

    def complete(self, *extra: str):
        return self.cli("spec", "complete", "--spec", self.spec, *extra)


class TestComplete(CompleteCase):
    def test_appliance_and_every_overlay_are_written_as_they_run(self):
        self.enable("crowdsec.service")
        self.enable("crowdsec-firewall-bouncer.service")
        code, out, err = self.complete()
        self.assertEqual((code, err), (exits.OK, ""))
        doc = yaml.safe_load(self.read())
        self.assertEqual(doc["appliance"], {"name": "web"})
        self.assertEqual(list(doc["overlays"]), [
            "installer", "wireguard", "etcd", "crowdsec", "nginx",
            "coraza", "anubis"])
        # observed, not the manifest's default (disabled in simple)
        self.assertEqual(doc["overlays"]["crowdsec"], "enabled")
        self.assertEqual(doc["overlays"]["anubis"], "disabled")
        self.assertIn("overlays.crowdsec: enabled (", out)
        self.assertIn("keel spec apply --system --dry-run", out)

    def test_an_overlay_nothing_on_the_machine_says_takes_the_default(self):
        code, out, _ = self.complete()
        self.assertEqual(code, exits.OK)
        doc = yaml.safe_load(self.read())
        self.assertEqual(doc["overlays"]["coraza"], "disabled")
        self.assertIn("overlays.coraza: disabled (the manifest's default"
                      " in simple", out)

    def test_the_text_and_comments_stay_and_a_copy_is_kept(self):
        self.complete()
        text = self.read()
        self.assertTrue(text.startswith(SPEC))
        with open(self.spec + ".before-complete") as fob:
            self.assertEqual(fob.read(), SPEC)
        for path in (self.spec, self.spec + ".before-complete"):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_no_firewall_section_is_written(self):
        self.complete()
        self.assertNotIn("firewall", yaml.safe_load(self.read()))

    def test_declared_overlays_stay_and_the_rest_are_added(self):
        self.write(SPEC + "appliance:\n  name: web\n"
                   "overlays:\n  coraza: enabled\n")
        code, _, _ = self.complete()
        self.assertEqual(code, exits.OK)
        doc = yaml.safe_load(self.read())
        self.assertEqual(doc["overlays"]["coraza"], "enabled")
        self.assertEqual(len(doc["overlays"]), 7)

    def test_a_complete_spec_is_left_alone(self):
        self.complete()
        before = self.read()
        code, out, _ = self.complete()
        self.assertEqual(code, exits.OK)
        self.assertIn("nothing to complete", out)
        self.assertEqual(self.read(), before)

    def test_dry_run_writes_nothing(self):
        code, out, _ = self.complete("--dry-run")
        self.assertEqual(code, exits.OK)
        self.assertIn("appliance.name: web", out)
        self.assertEqual(self.read(), SPEC)
        self.assertFalse(os.path.exists(self.spec + ".before-complete"))


class TestUnsettled(CompleteCase):
    def test_units_that_disagree_are_not_given_the_default(self):
        # crowdsec on, its bouncer off (or failed at that moment): the
        # default of simple would turn off an overlay the node has on
        self.enable("crowdsec.service")
        code, out, err = self.complete()
        self.assertEqual(code, exits.SPEC_INVALID)
        self.assertIn("overlays.crowdsec: not clear (", out)
        self.assertIn("not written: crowdsec", err)
        self.assertEqual(self.read(), SPEC)
        self.assertFalse(os.path.exists(self.spec + ".before-complete"))

    def test_declaring_it_settles_it(self):
        self.enable("crowdsec.service")
        self.write(SPEC + "overlays:\n  crowdsec: enabled\n")
        code, _, _ = self.complete()
        self.assertEqual(code, exits.OK)
        self.assertEqual(yaml.safe_load(self.read())["overlays"]["crowdsec"],
                         "enabled")


class TestWrite(CompleteCase):
    def test_a_file_that_ends_its_document_is_written_again(self):
        self.write(SPEC + "...\n")
        code, _, _ = self.complete()
        self.assertEqual(code, exits.OK)
        doc = yaml.safe_load(self.read())
        self.assertEqual(doc["appliance"], {"name": "web"})
        self.assertEqual(doc["installation"], {"mode": "simple"})

    def test_a_link_beside_the_spec_is_not_followed(self):
        target = os.path.join(self.tmpdir, "target")
        with open(target, "w") as fob:
            fob.write("kept\n")
        os.symlink(target, self.spec + ".tmp")
        os.symlink(target, self.spec + ".before-complete.tmp")
        code, _, _ = self.complete()
        self.assertEqual(code, exits.OK)
        with open(target) as fob:
            self.assertEqual(fob.read(), "kept\n")
        self.assertEqual(sorted(name for name in os.listdir(self.tmpdir)
                                if name.startswith(".instance")), [])

    def test_a_failed_write_leaves_no_file_beside_it(self):
        from unittest import mock

        from keel import commands
        with mock.patch("os.replace", side_effect=OSError(28, "No space")):
            with self.assertRaises(OSError):
                commands.write_private(self.spec, "x: 1\n")
        self.assertEqual(self.read(), SPEC)
        self.assertEqual([name for name in os.listdir(self.tmpdir)
                          if name.startswith(".instance")], [])


class TestRefused(CompleteCase):
    def test_no_mode_is_refused(self):
        self.write("version: 1\n")
        code, _, err = self.complete()
        self.assertEqual(code, exits.SPEC_INVALID)
        self.assertIn("installation.mode", err)
        self.assertEqual(self.read(), "version: 1\n")

    def test_no_appliance_manifest_is_refused(self):
        for name in os.listdir(os.path.join(self.root, "usr/share/keel",
                                            "appliances")):
            os.remove(os.path.join(self.root, "usr/share/keel",
                                   "appliances", name))
        code, _, err = self.complete()
        self.assertEqual(code, exits.SPEC_INVALID)
        self.assertIn("appliance", err)

    def test_an_appliance_that_does_not_resolve_is_refused(self):
        self.write(SPEC + "appliance:\n  name: nope\n")
        code, _, err = self.complete()
        self.assertEqual(code, exits.SPEC_INVALID)
        self.assertIn("appliance.name: ", err)
        self.assertIn("nope", err)

    def test_a_spec_that_cannot_be_written_is_said_and_kept(self):
        from unittest import mock
        with mock.patch("keel.commands.write_private",
                        side_effect=PermissionError(13, "Permission denied")):
            code, _, err = self.complete()
        self.assertEqual(code, exits.CONF_ERROR)
        self.assertIn("not written: Permission denied", err)
        self.assertEqual(self.read(), SPEC)

    def test_an_unreadable_spec_is_refused(self):
        self.write("version: [1\n")
        code, _, _ = self.complete()
        self.assertEqual(code, exits.SPEC_UNREADABLE)

    def test_an_absent_spec_is_refused(self):
        os.remove(self.spec)
        code, _, err = self.complete()
        self.assertEqual(code, exits.SPEC_UNREADABLE)
        self.assertIn("not found", err)


class TestDiffSaysIt(CompleteCase):
    """keel diff on a spec that names no appliance on a machine that has
    one: a warning line, never drift, so no exit code changes"""

    def test_the_spec_without_an_appliance_gets_one_line(self):
        from keel.diff.appliance import NO_APPLIANCE_DECLARED, appliance_fields
        from keel.diff.report import NOT_DECLARED
        found = appliance_fields({"version": 1,
                                  "installation": {"mode": "simple"}},
                                 self.root)
        self.assertEqual([(f.field, f.status) for f in found],
                         [("appliance", NOT_DECLARED)])
        self.assertEqual(found[0].observed, "web")
        self.assertEqual(found[0].reason, NO_APPLIANCE_DECLARED)
        self.assertIn("keel spec complete", found[0].line())
        self.assertIn("no firewall", found[0].line())

    def test_a_machine_with_no_appliance_manifest_gets_none(self):
        from keel.diff.appliance import appliance_fields
        empty = os.path.join(self.tmpdir, "empty")
        os.makedirs(empty)
        self.assertEqual(appliance_fields({"version": 1}, empty), [])


class TestThePureParts(CompleteCase):
    def test_an_ask_default_that_nothing_says_is_off(self):
        from keel.spec.complete import complete
        found = complete({"installation": {"mode": "simple"},
                          "appliance": {"name": "x"}}, "x", ("q",), {}, {},
                         {"q": {"simple": "ask"}})
        self.assertIsNone(found.appliance)
        self.assertEqual(found.overlays, {"q": "disabled"})

    def test_a_named_appliance_gets_only_the_overlays_appended(self):
        from keel.spec.complete import Completion, appended_text
        text = appended_text({"appliance": {"name": "x"}},
                             Completion(None, {"q": "enabled"}))
        self.assertEqual(text, "overlays:\n  q: enabled\n")

    def test_a_vip_without_a_name_gets_the_name_beside_it(self):
        from keel.spec.complete import Completion, appended_text, completed
        doc = {"appliance": {"vip": "fd00::ffff:1"}, "overlays": {}}
        found = Completion("web", {"q": "enabled"})
        self.assertIsNone(appended_text(doc, found))
        self.assertEqual(completed(doc, found)["appliance"],
                         {"vip": "fd00::ffff:1", "name": "web"})
        self.assertEqual(doc["appliance"], {"vip": "fd00::ffff:1"})
