# Copyright (c) 2026 KeelLinux maintainers
"""An appliance refuses an overlay that a base carries (keel-opencloud#12)

`refuses:` lists the overlays of the chain that the appliance does not
work with: Keel OpenCloud behind Anubis loops on its redirect (ADR 0007
of keel-opencloud keeps Anubis off in v1). A child cannot change the
state of an overlay it inherits (rule 16); `refuses` is the one way to
change it, and only to disabled, in every mode. The facts name the
refused overlays, so the installer (confconsole) does not ask about
them, and `keel spec validate` refuses a spec that turns one on.
"""

import os

from manifest_helpers import ManifestCase, appliance

from keel.manifest.facts import gather


class AnApplianceRefusesAnOverlay(ManifestCase):
    def cloud(self, body: str = "refuses: [anubis]\n") -> None:
        self.put("appliances", "cloud",
                 appliance("cloud", "web", "modes: [simple]\n" + body))

    def write_spec(self, anubis: str) -> str:
        path = os.path.join(self.tmpdir, "instance.yaml")
        with open(path, "w") as fob:
            fob.write(
                "version: 1\n"
                "appliance: {name: cloud}\n"
                "installation: {mode: simple}\n"
                "overlays: {installer: enabled, wireguard: disabled,"
                " etcd: disabled, crowdsec: disabled, nginx: enabled,"
                f" coraza: disabled, anubis: {anubis}}}\n")
        return path

    def test_the_facts_name_the_refused_overlay_and_its_column_is_off(self):
        self.cloud()
        code, _, err = self.cli("manifest", "validate", "cloud")
        self.assertEqual(code, 0, err)
        found = gather(self.root, "cloud")
        self.assertEqual(found.problems, ())
        self.assertEqual(found.refused, {"anubis": "cloud"})
        self.assertEqual(found.defaults["anubis"],
                         {"simple": "disabled", "cloud_simple": "disabled",
                          "cloud_advanced": "disabled"})
        # the other overlays of web keep their columns
        self.assertEqual(found.defaults["coraza"]["cloud_simple"], "enabled")

    def test_without_the_key_nothing_is_refused(self):
        self.cloud(body="")
        found = gather(self.root, "cloud")
        self.assertEqual(found.problems, ())
        self.assertEqual(found.refused, {})
        self.assertEqual(found.defaults["anubis"]["cloud_simple"], "enabled")

    def test_a_child_of_the_refusing_appliance_inherits_the_refusal(self):
        self.cloud()
        self.put("appliances", "cloudplus",
                 appliance("cloudplus", "cloud"))
        found = gather(self.root, "cloudplus")
        self.assertEqual(found.problems, ())
        self.assertEqual(found.refused, {"anubis": "cloud"})

    def test_the_spec_cannot_turn_a_refused_overlay_on(self):
        self.cloud()
        code, _, err = self.cli("spec", "validate", "--spec",
                                self.write_spec("enabled"),
                                "--no-secret-files")
        self.assertEqual(code, 3)
        self.assertIn("overlays.anubis: enabled, but cloud refuses anubis"
                      " (its manifest, refuses:): write disabled", err)
        code, _, err = self.cli("spec", "validate", "--spec",
                                self.write_spec("disabled"),
                                "--no-secret-files")
        self.assertEqual(code, 0, err)

    def test_refuses_is_a_list_of_names_without_repeats(self):
        for value, message in (
                ("anubis", "refuses: must be a list"),
                ("[]", "refuses: must name at least one overlay"),
                ("[Anubis]", "refuses[0]: must match [a-z][a-z0-9-]*"),
                ("[anubis, anubis]", "refuses[1]: anubis is listed twice")):
            with self.subTest(value=value):
                self.cloud(body=f"refuses: {value}\n")
                self.refused("cloud", message)

    def test_only_an_overlay_a_base_carries_can_be_refused(self):
        self.cloud(body="refuses: [syncthing]\n")
        self.refused("cloud", "refuses: syncthing is not an overlay that a"
                     " base of cloud carries")
        # an appliance does not refuse what it carries itself: it declares
        # it disabled
        self.cloud(body="overlays:\n  wireguard: {simple: disabled,"
                   " cloud_simple: disabled, cloud_advanced: disabled}\n"
                   "refuses: [wireguard]\n")
        self.refused("cloud")

    def test_an_overlay_cannot_be_refused_while_another_needs_it(self):
        # etcd (core) requires wireguard: refusing wireguard turns it off
        # where etcd stays on, which the requires rule refuses
        self.put("appliances", "cloud",
                 appliance("cloud", "web", "refuses: [wireguard]\n"))
        self.refused("cloud", "requires wireguard")

    def test_an_overlay_manifest_has_no_refuses(self):
        self.put("overlays", "extra",
                 "manifest_version: 1\nkind: overlay\nname: extra\n"
                 "title: extra\nsummary: A test overlay\nrefuses: [anubis]\n")
        self.refused("extra", "refuses: a key of an appliance manifest, not"
                     " of an overlay")


class AnExistingNodeGetsTheRefusal(AnApplianceRefusesAnOverlay):
    """The upgrade case: a node that runs the overlay gets a manifest that
    refuses it (a new layer or package of the appliance). Keel never
    rewrites what a person wrote: a spec that declares the overlay enabled
    is refused, and the refusal names the one line to change. An overlay
    the spec leaves out takes the manifest's state, disabled, with a
    warning that names the refusal."""

    def test_the_refusal_names_the_one_line_to_change(self):
        self.cloud()
        code, _, err = self.cli("spec", "validate", "--spec",
                                self.write_spec("enabled"),
                                "--no-secret-files")
        self.assertEqual(code, 3)
        self.assertIn("change overlays.anubis to disabled in this file,"
                      " then run keel spec apply --system", err)

    def test_an_overlay_the_spec_leaves_out_is_disabled_with_a_warning(self):
        self.cloud()
        path = os.path.join(self.tmpdir, "instance.yaml")
        with open(path, "w") as fob:
            fob.write("version: 1\n"
                      "appliance: {name: cloud}\n"
                      "installation: {mode: simple}\n"
                      "overlays: {installer: enabled, wireguard: disabled,"
                      " etcd: disabled, crowdsec: disabled, nginx: enabled,"
                      " coraza: disabled}\n")
        code, _, err = self.cli("spec", "validate", "--spec", path,
                                "--no-secret-files")
        self.assertEqual(code, 0, err)
        self.assertIn("overlays.anubis: not declared: cloud refuses anubis"
                      " (its manifest, refuses:), so apply turns it off;"
                      " write anubis: disabled", err)
        self.assertNotIn("gained it", err)


class CompleteWritesARefusedOverlayOff(AnApplianceRefusesAnOverlay):
    """keel spec complete writes what the person did not write: for a
    refused overlay that is the manifest's state, disabled, even when its
    unit runs, and it says that apply turns it off"""

    def test_a_running_refused_overlay_is_written_disabled(self):
        self.cloud()
        wants = os.path.join(self.root, "etc/systemd/system",
                             "multi-user.target.wants")
        os.makedirs(wants, exist_ok=True)
        os.symlink("../anubis.service", os.path.join(wants, "anubis.service"))
        path = os.path.join(self.tmpdir, "instance.yaml")
        with open(path, "w") as fob:
            fob.write("version: 1\ninstallation: {mode: simple}\n")
        os.chmod(path, 0o600)
        code, out, err = self.cli("spec", "complete", "--spec", path)
        self.assertEqual(code, 0, err)
        with open(path) as fob:
            text = fob.read()
        self.assertIn("anubis: disabled", text)
        self.assertIn("overlays.anubis: disabled (cloud refuses anubis, its"
                      " manifest, refuses:; apply turns it off)", out)
        code, _, err = self.cli("spec", "validate", "--spec", path,
                                "--no-secret-files")
        self.assertEqual(code, 0, err)
