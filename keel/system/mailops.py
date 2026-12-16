# Copyright (c) 2026 KeelLinux maintainers
"""keel mail: test, check, flush and adopt (0092, amendment 2026-12-16)

`test` sends one message to 127.0.0.1:25, reads the queue ID from the
reply to DATA and waits for the `status=` line Postfix logs for it, so a
person sees `sent`, `deferred` or `bounced` with the relay's reason.
`check` fails when a message waits in the deferred queue longer than a
limit; monit runs it and keel notify tells every channel (section 5.5).
`adopt` moves a relay of the old confconsole screen (`sasl_passwd`, TLS
`may`) to what keel writes, once, at the upgrade (section 7).
"""

import json
import pwd
import re
import smtplib
import subprocess
import time
from dataclasses import dataclass, replace
from email.message import EmailMessage

from keel import mailconf
from keel.inspect.tree import Tree
from keel.spec.validate_mail import _address_errors
from keel.system.actions import Plan, Step
from keel.system.mail import FIELD, converge, observe_tree

LOCAL_SMTP = ("127.0.0.1", 25)
SMTP_TIMEOUT = 30
WAIT = 60.0
POLL = 1.0
OLDER_THAN_MINUTES = 15
QUEUED = re.compile(r"queued as ([0-9A-Za-z]+)")
STATUS = re.compile(r"status=(sent|deferred|bounced|expired)\b")
JOURNAL = ("journalctl", "--no-pager", "-o", "cat",
           "-t", "postfix/smtp", "-t", "postfix/local", "-t", "postfix/error",
           "-t", "postfix/lmtp", "-t", "postfix/virtual")
POSTQUEUE_JSON = ("postqueue", "-j")
# requeue first: cleanup runs again, so a message queued before the relay
# changed gets the sender rewrite of now (tested on BR1, 2026-12-16)
REQUEUE = ("postsuper", "-r", "ALL")
FLUSH = ("postqueue", "-f")
# a message waits in any of these; one that stays long in active or
# incoming is held by a relay that does not answer (BR1, CT 9712)
WAITING = ("deferred", "active", "hold", "incoming", "maildrop")
OK, FAILED, NO_RESULT = 0, 1, 2


@dataclass(frozen=True)
class Result:
    code: int
    lines: tuple[str, ...]


def message(to: str, sender: str, host: str) -> EmailMessage:
    mail = EmailMessage()
    mail["From"] = sender
    mail["To"] = to
    mail["Subject"] = f"keel mail test from {host}"
    mail.set_content(
        f"This message is a test of the mail relay of {host}.\n"
        "keel mail test sent it (handbook decision 0092).\n")
    return mail


def submit(to: str, sender: str, host: str, smtp=smtplib.SMTP) -> str:
    """Hand the message to the local Postfix; its queue ID"""
    with smtp(*LOCAL_SMTP, timeout=SMTP_TIMEOUT) as client:
        client.ehlo()
        code, reply = client.mail(sender)
        if code != 250:
            raise smtplib.SMTPSenderRefused(code, reply, sender)
        code, reply = client.rcpt(to)
        if code not in (250, 251):
            raise smtplib.SMTPRecipientsRefused({to: (code, reply)})
        code, reply = client.data(message(to, sender, host).as_bytes())
        text = reply.decode(errors="replace") if isinstance(reply, bytes) \
            else str(reply)
        found = QUEUED.search(text)
        if code != 250 or not found:
            raise smtplib.SMTPDataError(code, reply)
        return found.group(1)


def status_line(queue_id: str, lines: list[str]) -> str | None:
    """The last delivery line of this queue ID; a sent line wins over an
    earlier deferral of the same message"""
    found = None
    for line in lines:
        if line.startswith(f"{queue_id}: ") and STATUS.search(line):
            found = line
    return found


def postfix_uid() -> int | None:
    try:
        return pwd.getpwnam("postfix").pw_uid
    except KeyError:
        return None


def journal_since(since: float, run=subprocess.run,
                  uid=postfix_uid) -> list[str]:
    """Postfix's lines only: a local user can log with the same tag, so
    the lines must also come from the uid of postfix"""
    found = uid()
    match = (f"_UID={found}",) if found is not None else ()
    done = run((*JOURNAL, *match, "--since", f"@{int(since)}"),
               capture_output=True, text=True, check=False)
    return done.stdout.splitlines()


def test(to: str, sender: str, host: str, wait: float = WAIT,
         smtp=smtplib.SMTP, read=journal_since, clock=time.monotonic,
         sleep=time.sleep, now=time.time) -> Result:
    started = now() - 1
    try:
        queue_id = submit(to, sender, host, smtp)
    except (smtplib.SMTPException, OSError) as problem:
        return Result(FAILED, (
            f"the local Postfix at 127.0.0.1:25 did not take the message:"
            f" {problem}",))
    lines = [f"queued as {queue_id}, to {to}"]
    deadline = clock() + wait
    while True:
        line = status_line(queue_id, read(started))
        if line:
            code = OK if "status=sent" in line else FAILED
            return Result(code, tuple(lines + [line]))
        if clock() >= deadline:
            return Result(NO_RESULT, tuple(lines + [
                f"no result after {int(wait)} s: the message waits in the"
                " queue; run keel mail check"]))
        sleep(POLL)


def deferred(queue_text: str, now: float) -> list[tuple[float, str]]:
    """(minutes waited, reason) of each message of `postqueue -j`: one
    deferred, and one that a relay that does not answer holds in active
    or incoming (port 465 with no TLS waits 5 minutes for the greeting)"""
    found = []
    for line in queue_text.splitlines():
        try:
            entry = json.loads(line)
            if entry.get("queue_name") not in WAITING:
                continue
            minutes = (now - float(entry.get("arrival_time", now))) / 60
            reasons = [str(r.get("delay_reason", "")) for r in
                       entry.get("recipients") or [] if isinstance(r, dict)]
        except (ValueError, TypeError, AttributeError):
            continue
        found.append((minutes, next((r for r in reasons if r), "")))
    return found


def check(older_than: float = OLDER_THAN_MINUTES, run=subprocess.run,
          now=time.time) -> Result:
    done = run(POSTQUEUE_JSON, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        return Result(FAILED, (
            f"postqueue -j failed: {done.stderr.strip() or done.returncode}",))
    waiting = deferred(done.stdout, now())
    late = [one for one in waiting if one[0] >= older_than]
    if not late:
        return Result(OK, (f"mail queue: {len(waiting)} waiting, none for"
                           f" {older_than:g} minutes or more",))
    oldest = max(late)
    return Result(FAILED, (
        f"mail queue: {len(late)} message(s) waiting for {older_than:g}"
        f" minutes or more; the oldest for {int(oldest[0])} minutes:"
        f" {oldest[1] or 'no reason given'}",))


def flush(run=subprocess.run) -> Result:
    for argv in (REQUEUE, FLUSH):
        done = run(argv, capture_output=True, text=True, check=False)
        if done.returncode != 0:
            return Result(FAILED, (
                f"{' '.join(argv)} failed: {done.stderr.strip()}",))
    return Result(OK, ("postsuper -r ALL, postqueue -f: Postfix tries each"
                       " message again now, with the sender of now",))


def old_relay(root: str) -> tuple[dict, str] | None:
    """The relay and the password the old confconsole screen wrote, or
    None when this node has no such relay"""
    tree = Tree(root)
    table = tree.read(mailconf.OLD_PASSWD_MAP)
    values = mailconf.values_of(tree.read(mailconf.MAIN_CF).text)
    found = mailconf.relay_of_values(values)
    login = mailconf.login_of(table.text) if table.readable else None
    if found is None or login is None:
        return None
    host, port = found
    user, password = login
    relay = {"host": host, "port": port, "user": user, "password": {},
             "tls": "encrypt"}
    if not _address_errors("send_as", user):
        relay["send_as"] = user
    return relay, password


def adopt(root: str, live: bool, available: frozenset[str],
          doc: dict) -> Plan | None:
    """The plan that moves the old relay to keel's tables, or None"""
    if (doc.get("mail") or None) is not None:
        return None
    found = old_relay(root)
    if found is None:
        return None
    relay, password = found
    state = replace(observe_tree(root), password=password)
    return Plan((Step(FIELD, tuple(
        converge(relay, doc, state, live, available))),))
