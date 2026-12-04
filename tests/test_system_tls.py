# Copyright (c) 2026 KeelLinux maintainers
"""apply --system: tls.acme on a running machine (keel#35, part B)

The planner is pure. Whether a certificate is requested is decided from
the certificate in use, read as inspect reads it, so a second run after a
successful request finds nothing to do and Let's Encrypt is asked only
when the machine needs it.
"""

import subprocess
import unittest
from datetime import datetime, timezone
from os.path import abspath, dirname, join
from unittest import mock

from helpers import spec  # noqa: F401

from keel.inspect.tree import NOT_PRESENT, File
from keel.system import state as state_module
from keel.system.actions import Note, Refuse, Run, WriteFile
from keel.system.state import SystemState
from keel.system.tls import CRON, DOMAINS, FENCED, WRAPPER, plan_tls

CERTS = join(dirname(abspath(__file__)), "fixtures", "certificates")
ABSENT = File("/x/absent", problem=NOT_PRESENT)
NOW = datetime(2026, 9, 29, tzinfo=timezone.utc)
BLOG = ["blog.example.org", "www.blog.example.org"]


def cert(name: str) -> File:
    with open(join(CERTS, f"{name}.pem")) as fob:
        return File("/x/etc/ssl/private/cert.pem", fob.read())


def domains_file(names) -> File:
    return File(f"/x/{DOMAINS}", "# written by keel apply --system\n"
                + " ".join(names) + "\n")


def state(**overrides) -> SystemState:
    values = dict(
        root="/", live=True, passwd=ABSENT, group=ABSENT, hosts=ABSENT,
        key_files={}, timezone=ABSENT, localtime_target=None,
        default_locale=ABSENT, locale_gen=ABSENT, generated=None,
        available=frozenset(("turnkey-make-ssl-cert", "systemctl", "chmod")),
        service_units=frozenset(("nginx.service", "webmin.service")),
        tls_cert=cert("self-signed"), acme_domains=ABSENT,
        acme_account=False, acme_wrapper=True, now=NOW,
    )
    values.update(overrides)
    return SystemState(**values)


def acme(**fields) -> dict:
    return {"acme": {"enabled": True, "challenge": "http-01",
                     "domains": BLOG, **fields}}


def actions(steps):
    return [a for step in steps for a in step.actions]


def runs(steps):
    return [a.argv for a in actions(steps) if isinstance(a, Run)]


def requests(steps):
    """The runs of confconsole's wrapper (keel#356 adds the job's chmod)"""
    return [argv for argv in runs(steps) if WRAPPER in argv]


class TestRequest(unittest.TestCase):
    def test_nothing_declared_plans_nothing(self):
        self.assertEqual(plan_tls({}, state()), [])
        self.assertEqual(plan_tls({"acme": {"domains": BLOG}}, state()), [])

    def test_a_self_signed_machine_writes_the_domains_and_requests(self):
        steps = plan_tls(acme(agree_tos=True), state())
        self.assertEqual(steps[0].field, "tls.acme")
        [domains] = [a for a in actions(steps) if isinstance(a, WriteFile)]
        self.assertEqual(domains.path, DOMAINS)
        self.assertEqual(domains.content.splitlines()[-1],
                         "blog.example.org www.blog.example.org")
        self.assertEqual(runs(steps), [(
            "/bin/bash", WRAPPER, "--log-info", "--challenge", "http-01",
            "--register",
        ), ("chmod", "a+x", f"/{CRON}")])

    def test_a_certificate_that_carries_the_domains_is_left_alone(self):
        found = state(tls_cert=cert("acme-blog"),
                      acme_domains=domains_file(BLOG))
        steps = plan_tls(acme(), found)
        self.assertEqual(actions(steps), [Note(
            "unchanged (blog.example.org, www.blog.example.org, valid until"
            " 2039-01-01)")])

    def test_a_certificate_near_its_end_is_renewed(self):
        found = state(tls_cert=cert("acme-blog"),
                      acme_domains=domains_file(BLOG), acme_account=True,
                      now=datetime(2038, 12, 15, tzinfo=timezone.utc))
        self.assertEqual(len(requests(plan_tls(acme(), found))), 1)

    def test_an_expired_or_other_certificate_is_requested_again(self):
        for name in ("acme-expired", "acme-other"):
            found = state(tls_cert=cert(name), acme_account=True,
                          acme_domains=domains_file(BLOG))
            self.assertEqual(len(requests(plan_tls(acme(), found))), 1,
                             name)

    def test_an_existing_account_needs_no_new_consent(self):
        found = state(acme_account=True)
        self.assertEqual(runs(plan_tls(acme(), found))[0][-1], "http-01")

    def test_no_account_and_no_consent_is_refused(self):
        steps = plan_tls(acme(), state())
        refusals = [a for a in actions(steps) if isinstance(a, Refuse)]
        self.assertEqual(len(refusals), 1)
        self.assertIn("agree_tos", refusals[0].summary)
        self.assertEqual(runs(steps), [])

    def test_dns_01_is_refused_with_its_reason(self):
        steps = plan_tls(acme(challenge="dns-01", agree_tos=True), state())
        [refusal] = [a for a in actions(steps) if isinstance(a, Refuse)]
        self.assertIn("dns-01", refusal.summary)
        self.assertIn("confconsole", refusal.summary)
        self.assertEqual(runs(steps), [])

    def test_enabled_without_domains_is_refused(self):
        steps = plan_tls({"acme": {"enabled": True}}, state())
        self.assertIsInstance(actions(steps)[0], Refuse)

    def test_without_confconsole_there_is_no_client(self):
        steps = plan_tls(acme(agree_tos=True), state(acme_wrapper=False))
        [refusal] = [a for a in actions(steps) if isinstance(a, Refuse)]
        self.assertIn("dehydrated-wrapper", refusal.summary)

    def test_a_scratch_tree_is_not_refused_what_it_would_never_request(self):
        found = state(root="/x", live=False, available=frozenset())
        steps = plan_tls(acme(challenge="dns-01"), found)
        self.assertFalse(any(isinstance(a, Refuse) for a in actions(steps)))

    def test_a_scratch_tree_writes_the_domains_and_requests_nothing(self):
        found = state(root="/x", live=False, available=frozenset())
        steps = plan_tls(acme(agree_tos=True), found)
        self.assertEqual(runs(steps), [])
        self.assertTrue(any(isinstance(a, WriteFile) for a in actions(steps)))
        self.assertTrue(any(isinstance(a, Note) and "not the live system"
                            in a.summary for a in actions(steps)))

    def test_domains_already_written_are_not_rewritten(self):
        found = state(acme_domains=domains_file(BLOG), acme_account=True)
        self.assertFalse(any(isinstance(a, WriteFile)
                             for a in actions(plan_tls(acme(), found))))


class TestDeferred(unittest.TestCase):
    """The first boot: DNS rarely points at a machine that is still booting,
    and a golden image cloned with its domain would spend Let's Encrypt's
    failed validation limit on every copy (review of #39)"""

    def test_a_deferred_run_writes_the_domains_and_asks_nothing(self):
        steps = plan_tls(acme(agree_tos=True), state(), defer=True)
        self.assertEqual(runs(steps), [])
        self.assertFalse(any(isinstance(a, Refuse) for a in actions(steps)))
        self.assertTrue(any(isinstance(a, WriteFile) for a in actions(steps)))
        [note] = [a for a in actions(steps) if isinstance(a, Note)]
        self.assertIn("deferred", note.summary)
        self.assertIn("apply --system", note.summary)

    def test_a_deferred_run_still_turns_acme_off(self):
        found = state(tls_cert=cert("acme-blog"))
        steps = plan_tls({"acme": {"enabled": False}}, found, defer=True)
        self.assertIn(("turnkey-make-ssl-cert", "--default", "--force"),
                      runs(steps))


class TestInitFence(unittest.TestCase):
    """The init fence answers ports 80 and 443 from outside until keel-init
    is finished: a certificate authority gets its 404 for the http-01
    challenge, and each attempt uses the failed-validation limit (keel#320)
    """

    def test_a_fenced_run_writes_the_domains_and_asks_nothing(self):
        steps = plan_tls(acme(agree_tos=True), state(init_fence=True))
        self.assertEqual(runs(steps), [])
        self.assertFalse(any(isinstance(a, Refuse) for a in actions(steps)))
        self.assertTrue(any(isinstance(a, WriteFile) for a in actions(steps)))
        [note] = [a for a in actions(steps) if isinstance(a, Note)]
        self.assertEqual(note.summary, FENCED)
        self.assertIn("first-login setup not finished; the certificate is"
                      " requested after it", note.summary)

    def test_a_refusal_is_still_said_while_the_fence_is_up(self):
        steps = plan_tls(acme(), state(init_fence=True))
        self.assertEqual(runs(steps), [])
        self.assertTrue(any(isinstance(a, Refuse) for a in actions(steps)))

    def test_a_certificate_that_carries_the_domains_is_unchanged(self):
        found = state(tls_cert=cert("acme-blog"), init_fence=True,
                      acme_domains=domains_file(BLOG))
        [note] = actions(plan_tls(acme(), found))
        self.assertTrue(note.summary.startswith("unchanged"))

    def test_turning_acme_off_asks_nobody_and_is_not_held(self):
        found = state(tls_cert=cert("acme-blog"), init_fence=True)
        steps = plan_tls({"acme": {"enabled": False}}, found)
        self.assertIn(("turnkey-make-ssl-cert", "--default", "--force"),
                      runs(steps))


class TestFenceProbe(unittest.TestCase):
    def test_the_fence_is_up_while_its_unit_is_active(self):
        done = subprocess.CompletedProcess([], 0)
        with mock.patch.object(state_module.subprocess, "run",
                               return_value=done) as run:
            self.assertTrue(state_module.init_fence_up(True))
        self.assertEqual(run.call_args.args[0],
                         ["systemctl", "--quiet", "is-active",
                          "turnkey-init-fence.service"])

    def test_the_fence_is_down_when_its_unit_is_not_active(self):
        done = subprocess.CompletedProcess([], 3)
        with mock.patch.object(state_module.subprocess, "run",
                               return_value=done):
            self.assertFalse(state_module.init_fence_up(True))

    def test_no_systemctl_is_no_fence(self):
        with mock.patch.object(state_module.subprocess, "run",
                               side_effect=OSError("no systemctl")):
            self.assertFalse(state_module.init_fence_up(True))

    def test_a_scratch_tree_has_no_fence_and_asks_nothing(self):
        with mock.patch.object(state_module.subprocess, "run") as run:
            self.assertFalse(state_module.init_fence_up(False))
        run.assert_not_called()


class TestTurnOff(unittest.TestCase):
    def test_false_over_an_issued_certificate_goes_back_to_self_signed(self):
        found = state(tls_cert=cert("acme-blog"),
                      acme_domains=domains_file(BLOG))
        steps = plan_tls({"acme": {"enabled": False}}, found)
        self.assertEqual(runs(steps), [
            ("chmod", "a-x", f"/{CRON}"),
            ("turnkey-make-ssl-cert", "--default", "--force"),
            ("systemctl", "try-restart", "nginx.service", "webmin.service"),
        ])

    def test_only_the_services_this_machine_has_are_restarted(self):
        """systemctl try-restart exits 5 when one unit of the list is missing
        (review of #39), which would fail a turn off that succeeded"""
        found = state(tls_cert=cert("acme-blog"), service_units=frozenset())
        steps = plan_tls({"acme": {"enabled": False}}, found)
        self.assertFalse(any(argv[0] == "systemctl" for argv in runs(steps)))
        self.assertTrue(any("no web server" in a.summary
                            for a in actions(steps) if isinstance(a, Note)))

    def test_false_over_a_self_signed_certificate_is_unchanged(self):
        steps = plan_tls({"acme": {"enabled": False}}, state())
        self.assertEqual(actions(steps), [Note("unchanged (off)")])

    def test_false_on_a_scratch_tree_says_what_it_did_not_do(self):
        found = state(root="/x", live=False, tls_cert=cert("acme-blog"))
        steps = plan_tls({"acme": {"enabled": False}}, found)
        self.assertEqual(runs(steps), [])
        self.assertTrue(any("not the live system" in a.summary
                            for a in actions(steps)))


if __name__ == "__main__":
    unittest.main()


class TestTheRenewalJob(unittest.TestCase):
    """keel#356: confconsole's wrapper installs the renewal job with mode
    0644 (its auto-renew toggle, off by default), so nothing renewed the
    certificate on a node that is not the primary of a pair. Declared
    tls.acme.enabled: true now turns the job on, except on a replica,
    whose certificate is the primary's (0045, section 12)."""

    ON = ("chmod", "a+x", f"/{CRON}")

    def carried(self, **overrides):
        return state(tls_cert=cert("acme-blog"),
                     acme_domains=domains_file(BLOG), **overrides)

    def test_an_unchanged_certificate_turns_a_job_that_is_off_on(self):
        steps = plan_tls(acme(), self.carried(acme_renewal_job=False))
        self.assertEqual(runs(steps), [self.ON])
        self.assertTrue(actions(steps)[0].summary.startswith("unchanged"))

    def test_a_job_that_is_on_is_left_alone(self):
        steps = plan_tls(acme(), self.carried(acme_renewal_job=True))
        self.assertEqual(runs(steps), [])

    def test_no_job_is_no_change_while_the_certificate_is_unchanged(self):
        steps = plan_tls(acme(), self.carried(acme_renewal_job=None))
        self.assertEqual(runs(steps), [])

    def test_a_replica_keeps_its_job_off(self):
        steps = plan_tls(acme(), self.carried(acme_renewal_job=False,
                                              pair_role="replica"))
        self.assertEqual(runs(steps), [])

    def test_a_scratch_tree_changes_no_job(self):
        steps = plan_tls(acme(), self.carried(acme_renewal_job=False,
                                              live=False))
        self.assertEqual(runs(steps), [])

    def test_a_request_turns_on_the_job_the_wrapper_installs(self):
        steps = plan_tls(acme(agree_tos=True), state())
        self.assertEqual(runs(steps)[-1], self.ON)
        self.assertEqual(runs(steps)[0][:2], ("/bin/bash", WRAPPER))

    def test_a_deferred_or_fenced_run_changes_no_job(self):
        for found in (state(acme_renewal_job=False),
                      state(acme_renewal_job=False, init_fence=True)):
            defer = not found.init_fence
            steps = plan_tls(acme(agree_tos=True), found, defer=defer)
            self.assertNotIn(self.ON, runs(steps))

    def test_the_mode_of_the_job_is_observed(self):
        import os
        import tempfile
        root = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, root)
        self.assertIsNone(state_module.renewal_job(root))
        target = os.path.join(root, CRON)
        os.makedirs(os.path.dirname(target))
        with open(target, "w") as fob:
            fob.write("#!/bin/sh\n")
        os.chmod(target, 0o644)
        self.assertFalse(state_module.renewal_job(root))
        os.chmod(target, 0o755)
        self.assertTrue(state_module.renewal_job(root))
