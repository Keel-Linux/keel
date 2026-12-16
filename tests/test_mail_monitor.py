# Copyright (c) 2026 KeelLinux maintainers
"""The monit check of the mail queue and its alert (0092, amendment 5.5)

A spec with a relay gets a monit program check that runs keel mail check;
its failure goes to every channel through keel notify, with what to do.
"""

import unittest

from helpers import spec  # noqa: F401

from keel.monitor import advice
from keel.monitor.notify import Event, compose, headline
from keel.monitor.render import MAIL_CHECK, render
from keel.monitor.settings import effective
from test_system_monitor import DOC, actions, writes

RELAY = {"relay": {"host": "smtp.example.org", "tls": "encrypt"}}
NOTIFY = ("keel", "notify")


def event(level="warn"):
    return Event(level, "mail", "", "", "keel_mail_queue", "status failed",
                 "status failed (1) -- mail queue: 1 message(s) deferred")


class TestRender(unittest.TestCase):
    def test_no_relay_no_block(self):
        text = render(effective({}), [], NOTIFY, 30)
        self.assertNotIn("keel_mail_queue", text)

    def test_a_relay_adds_the_program_check(self):
        text = render(effective({}), [], NOTIFY, 30, mail=True)
        self.assertIn(f'check program keel_mail_queue with path'
                      f' "{MAIL_CHECK}"\n', text)
        self.assertIn('if status != 0 then exec "keel notify --level warn'
                      ' --check mail"', text)
        self.assertIn('else if succeeded then exec "keel notify --level'
                      ' recovery --check mail"', text)

    def test_the_plan_renders_it_for_a_declared_relay_only(self):
        found = writes(actions(doc=dict(DOC, mail=RELAY)))
        self.assertIn("keel_mail_queue", found["etc/monit/conf.d/keel.conf"]
                      .content)
        found = writes(actions(doc=dict(DOC, mail={"relay": "skip"})))
        self.assertNotIn("keel_mail_queue",
                         found["etc/monit/conf.d/keel.conf"].content)


class TestAlert(unittest.TestCase):
    def test_headlines(self):
        self.assertEqual(headline(event()),
                         "mail waits in the queue: the relay does not take"
                         " it.")
        self.assertEqual(headline(event("recovery")),
                         "no message waits late in the mail queue now.")

    def test_the_message_says_what_to_do_and_the_reason(self):
        message = compose(event(), "blog", "", False, lambda argv: None)
        self.assertIn("keel mail flush", message.text)
        self.assertIn("monit: status failed (1) -- mail queue", message.text)
        self.assertEqual(advice.steps("mail", "", "", lambda a: None),
                         advice.MAIL_STEPS)


if __name__ == "__main__":
    unittest.main()
