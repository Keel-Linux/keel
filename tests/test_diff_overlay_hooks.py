# Copyright (c) 2026 KeelLinux maintainers
"""keel diff and an overlay's state hooks (keel#456)

On a node with the anubis overlay enabled, anubis@keel.service failed at
each start and systemd restarted it: `systemctl is-active` said
activating. apply failed the step and ran no hook, which was right; but
diff said `overlays.anubis: same (enabled)` and `no drift`, while
keel-web's state hook (the front through Anubis) had never run and
/var/lib/keel/overlays/anubis did not exist. diff now reads a unit as
running only when systemd says active, and compares the record of the
state hooks with what apply would record now: `overlays.<name>.hooks`.
"""

import os
import subprocess
from os.path import join
from unittest import mock

from manifest_helpers import ManifestCase

from keel.diff.appliance import appliance_fields
from keel.diff.report import DRIFT, NOT_COMPARED, SAME
from keel.system.hooks import RECORD, observe_hooks

CORAZA = "/usr/lib/keel/overlays/coraza/state"
FRONT = "/usr/lib/keel/overlays/anubis/state.d/50keel-web"
OVERLAYS = {"installer": "enabled", "wireguard": "disabled",
            "etcd": "disabled", "crowdsec": "disabled", "nginx": "enabled",
            "coraza": "enabled", "anubis": "enabled"}
APPLY = "keel spec apply --system runs the hooks"


def executable(root: str, path: str, text: str = "#!/bin/sh\n") -> None:
    full = join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as fob:
        fob.write(text)
    os.chmod(full, 0o755)


class DiffHookCase(ManifestCase):
    def setUp(self):
        umask = os.umask(0o022)
        self.addCleanup(os.umask, umask)
        super().setUp()
        self.edit("overlays", "coraza", "requires: [nginx]\n",
                  f"requires: [nginx]\nhooks:\n  state: {{path: {CORAZA}}}\n")
        executable(self.root, CORAZA)
        executable(self.root, FRONT)
        self.active = {"nginx.service": "active", "anubis.service": "active"}

    def answer(self, argv, **kwargs):
        if argv[:1] == ["systemctl"] and argv[1] == "is-enabled":
            word = "enabled" if argv[2] in self.active else "disabled"
            return subprocess.CompletedProcess(argv, 0, word + "\n", "")
        if argv[:1] == ["systemctl"] and argv[1] == "is-active":
            word = self.active.get(argv[2], "inactive")
            return subprocess.CompletedProcess(argv, 0, word + "\n", "")
        return subprocess.CompletedProcess(argv, 1, "", "")

    def record(self, name: str, state: str, digest: str | None = None
               ) -> None:
        if digest is None:
            manifest = {"hooks": {"state": {"path": CORAZA}}} \
                if name == "coraza" else {}
            digest = observe_hooks(self.root, name, manifest).digest
        path = join(self.root, RECORD.format(name=name))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fob:
            fob.write(f"{state}\nsha256:{digest}\n")

    def fields(self, live: bool = True, overlays: dict | None = None
               ) -> dict:
        declared = {"version": 1, "appliance": {"name": "web"},
                    "installation": {"mode": "simple"},
                    "overlays": overlays or OVERLAYS}
        with mock.patch("keel.diff.appliance.LIVE_ROOT",
                        self.root if live else "/"), \
                mock.patch("subprocess.run", self.answer), \
                mock.patch("shutil.which", return_value=None):
            return {field.field: field
                    for field in appliance_fields(declared, self.root)}


class TestActivating(DiffHookCase):
    def test_a_unit_in_auto_restart_is_drift_not_same(self):
        self.record("anubis", "enabled")
        self.record("coraza", "enabled")
        self.active["anubis.service"] = "activating"
        found = self.fields()["overlays.anubis"]
        self.assertEqual(found.status, DRIFT)
        self.assertEqual(found.line(), "overlays.anubis: drift (declared"
                         " enabled, observed anubis.service enabled and"
                         " activating)")


class TestRecord(DiffHookCase):
    def test_hooks_recorded_with_this_state_and_digest_are_same(self):
        self.record("anubis", "enabled")
        self.record("coraza", "enabled")
        found = self.fields()
        self.assertEqual(found["overlays.anubis"].status, SAME)
        self.assertEqual(found["overlays.anubis.hooks"].status, SAME)
        self.assertEqual(found["overlays.coraza.hooks"].status, SAME)
        # an overlay with no hook gets no line
        self.assertNotIn("overlays.nginx.hooks", found)

    def test_no_record_is_drift_and_names_the_fix(self):
        self.record("coraza", "enabled")
        found = self.fields()["overlays.anubis.hooks"]
        self.assertEqual(found.status, DRIFT)
        self.assertEqual(found.line(), (
            "overlays.anubis.hooks: drift (declared enabled, observed no"
            " record at /var/lib/keel/overlays/anubis: the hooks never"
            f" passed; {APPLY}: {FRONT})"))

    def test_another_state_recorded_is_drift(self):
        self.record("anubis", "disabled")
        found = self.fields()["overlays.anubis.hooks"]
        self.assertEqual(found.status, DRIFT)
        self.assertIn("observed disabled recorded at"
                      " /var/lib/keel/overlays/anubis", found.line())
        self.assertIn(APPLY, found.line())

    def test_another_digest_is_drift_an_upgraded_hook(self):
        self.record("anubis", "enabled")
        # a package upgrade changes the hook after the last apply
        executable(self.root, FRONT, "#!/bin/sh\necho new\n")
        found = self.fields()["overlays.anubis.hooks"]
        self.assertEqual(found.status, DRIFT)
        self.assertIn("the hooks changed since they last ran", found.line())
        self.assertIn(APPLY, found.line())

    def test_an_overlay_with_no_unit_gets_the_line_too(self):
        # Coraza runs no unit: its overlay line stays not compared, and
        # its hooks are compared
        found = self.fields()
        self.assertEqual(found["overlays.coraza"].status, NOT_COMPARED)
        self.assertEqual(found["overlays.coraza.hooks"].status, DRIFT)

    def test_disabled_is_compared_as_well(self):
        self.active.pop("anubis.service")
        self.record("anubis", "enabled")
        found = self.fields(overlays={**OVERLAYS, "anubis": "disabled"})
        self.assertEqual(found["overlays.anubis"].status, SAME)
        self.assertEqual(found["overlays.anubis.hooks"].status, DRIFT)

    def test_a_hook_apply_refuses_is_drift(self):
        self.record("anubis", "enabled")
        os.chmod(join(self.root, FRONT.lstrip("/")), 0o777)
        found = self.fields()["overlays.anubis.hooks"]
        self.assertEqual(found.status, DRIFT)
        self.assertIn("is writable by group or others", found.line())
        self.assertIn("apply refuses the step", found.line())

    def test_under_a_root_the_hooks_are_not_compared(self):
        found = self.fields(live=False)
        self.assertNotIn("overlays.anubis.hooks", found)
        self.assertNotIn("overlays.coraza.hooks", found)
