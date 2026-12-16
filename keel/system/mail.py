# Copyright (c) 2026 KeelLinux maintainers
"""Plan the mail section: the relay of the local Postfix (0092)

A spec with no mail section leaves Postfix as it is (amendment of
2026-12-16, section 6): a relay the old confconsole screen set must not
go away at the first apply after an upgrade. `relay: skip` is direct
delivery with opportunistic TLS; a mapping is a relay, written by
keel.mailconf.

The password is read from its secret file when the state is observed and
only ever goes into the 0600 table; no summary, argument or log holds it.
"""

from dataclasses import dataclass, field

from keel.inspect.tree import File, Tree
from keel.spec.errors import SpecError
from keel.spec.secretstore import read_secret_file
from keel.spec.validate_mail import is_skip, relay_of
from keel import mailconf
from keel.system.actions import Action, Note, Refuse, RemoveFile, Run, \
    Step, WriteFile

FIELD = "mail.relay"
RELOAD = ("systemctl", "try-reload-or-restart", "postfix.service")


@dataclass(frozen=True)
class MailState:
    main_cf: File
    passwd_map: File
    passwd_db: bool
    sender_map: File
    from_checks: File
    old_map: bool
    old_db: bool
    # the declared password, None with no user or when unreadable
    password: str | None = field(default=None, repr=False)
    password_problem: str | None = None


def observe_mail(root: str, doc: dict) -> MailState | None:
    """What the plan for the mail section reads; None with no section"""
    relay = relay_of(doc)
    if relay is None:
        return None
    password, problem = None, None
    if isinstance(relay, dict) and isinstance(relay.get("password"), dict):
        path = relay["password"].get("file")
        try:
            password = read_secret_file(str(path))
        except (SpecError, OSError) as error:
            problem = str(error)
    return observe_tree(root, password, problem)


def observe_tree(root: str, password: str | None = None,
                 problem: str | None = None) -> MailState:
    """The Postfix files under `root`, with the password given"""
    tree = Tree(root)
    return MailState(
        main_cf=tree.read(mailconf.MAIN_CF),
        passwd_map=tree.read(mailconf.PASSWD_MAP),
        passwd_db=tree.exists(mailconf.PASSWD_MAP + ".db"),
        sender_map=tree.read(mailconf.SENDER_MAP),
        from_checks=tree.read(mailconf.FROM_CHECKS),
        old_map=tree.exists(mailconf.OLD_PASSWD_MAP),
        old_db=tree.exists(mailconf.OLD_PASSWD_MAP + ".db"),
        password=password,
        password_problem=problem,
    )


def plan_mail(doc: dict, mail: MailState | None, live: bool,
              available: frozenset[str]) -> list[Step]:
    relay = relay_of(doc)
    if mail is None or relay is None:
        return []
    if not mail.main_cf.readable:
        return [Step(FIELD, (Refuse(
            f"cannot read /{mailconf.MAIN_CF} ({mail.main_cf.problem}):"
            " is postfix installed?"),))]
    if isinstance(relay, dict) and "user" in relay:
        refusal = password_refusal(mail)
        if refusal:
            return [Step(FIELD, (Refuse(refusal),))]
    return [Step(FIELD, tuple(converge(relay, doc, mail, live, available)))]


def password_refusal(mail: MailState) -> str | None:
    if mail.password_problem:
        return f"the relay password: {mail.password_problem}"
    if not mail.password or "\n" in mail.password.strip("\n"):
        return "the relay password: must be one line, not empty"
    return None


def converge(relay, doc: dict, mail: MailState, live: bool,
             available: frozenset[str]) -> list[Action]:
    actions: list[Action] = []
    actions += table_actions(relay, mail, live, available)
    current = mailconf.values_of(mail.main_cf.text)
    new = mailconf.changes(current, mailconf.wanted(relay, doc))
    if new:
        actions.append(WriteFile(
            mailconf.MAIN_CF, mailconf.with_values(mail.main_cf.text, new),
            0o644, None,
            f"write /{mailconf.MAIN_CF}: {', '.join(sorted(new))}"))
    gone = removals(relay, mail)
    if not [a for a in actions + gone if not isinstance(a, Note)]:
        return [Note(f"unchanged ({describe(relay)})")]
    # removed after the reload: until then Postfix reads the old tables
    return actions + [reload(live, available)] + gone


def describe(relay) -> str:
    if is_skip(relay) or not isinstance(relay, dict):
        return "direct delivery"
    return f"relay {mailconf.wanted(relay, {})['relayhost']}"


def table_actions(relay, mail: MailState, live: bool,
                  available: frozenset[str]) -> list[Action]:
    if not isinstance(relay, dict):
        return []
    actions: list[Action] = []
    if "user" in relay:
        line = mailconf.passwd_line(relay, (mail.password or "").strip("\n"))
        if mail.passwd_map.text != line:
            actions.append(WriteFile(
                mailconf.PASSWD_MAP, line, mailconf.MAP_MODE, None,
                f"write /{mailconf.PASSWD_MAP} with the login of the relay"))
        if actions or not mail.passwd_db:
            actions.append(postmap(live, available))
    send_as = relay.get("send_as")
    if send_as:
        for path, text, now in (
            (mailconf.SENDER_MAP, mailconf.sender_table(send_as),
             mail.sender_map),
            (mailconf.FROM_CHECKS, mailconf.from_table(send_as),
             mail.from_checks),
        ):
            if now.text != text:
                actions.append(WriteFile(
                    path, text, mailconf.TABLE_MODE, None,
                    f"write /{path}: senders become {send_as}"))
    return actions


def postmap(live: bool, available: frozenset[str]) -> Action:
    if not live:
        return Note("postmap not run: not the live system")
    if "postmap" not in available:
        return Note("postmap not run: postmap not found")
    return Run(("postmap", f"hash:/{mailconf.PASSWD_MAP}"),
               f"postmap /{mailconf.PASSWD_MAP}")


def removals(relay, mail: MailState) -> list[Action]:
    """The tables a relay no longer needs, and those of the old screen,
    which hold the password in clear text"""
    has_user = isinstance(relay, dict) and "user" in relay
    has_sender = isinstance(relay, dict) and bool(relay.get("send_as"))
    gone = [
        (mailconf.PASSWD_MAP, mail.passwd_map.text is not None
         and not has_user),
        (mailconf.PASSWD_MAP + ".db", mail.passwd_db and not has_user),
        (mailconf.SENDER_MAP, mail.sender_map.text is not None
         and not has_sender),
        (mailconf.FROM_CHECKS, mail.from_checks.text is not None
         and not has_sender),
        (mailconf.OLD_PASSWD_MAP, mail.old_map),
        (mailconf.OLD_PASSWD_MAP + ".db", mail.old_db),
    ]
    return [RemoveFile(path, f"remove /{path}") for path, present in gone
            if present]


def reload(live: bool, available: frozenset[str]) -> Action:
    if not live:
        return Note("postfix not reloaded: not the live system")
    if "systemctl" not in available:
        return Note("postfix not reloaded: systemctl not found")
    return Run(RELOAD, "reload postfix")
