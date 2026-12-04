# Copyright (c) 2026 KeelLinux maintainers
"""Plan the tls section: an ACME certificate for the declared domains

Nothing applied tls.acme before this, not even at first boot: apply
warned and pointed at confconsole. The request itself goes through the
client the operator already uses, confconsole's dehydrated-wrapper, which
answers the challenge, installs the certificate where every service reads
it, backs up the previous one and installs the renewal job; this module
decides whether to call it.

It is called only when the machine needs it, decided from the certificate
in use read as inspect reads it (keel.inspect.certificate): not issued
by a CA, not covering every declared domain, or within RENEW_WITHIN of
its end. A second run after a successful request finds the certificate
and asks Let's Encrypt nothing, which its rate limits require.

Three refusals, each with its reason, where a request would be wrong:
- no Let's Encrypt account on the machine and no `agree_tos: true` in
  the spec: registering accepts the terms of service, and confconsole
  asks the operator on screen; a declarative run accepts them only when
  the spec says so;
- dns-01: it needs a DNS provider and its credentials, which the spec has
  no field for yet;
- enabled with no domains.

While inithooks' init fence is up (keel-init not finished), ports 80 and
443 answer the fence's page to the outside, so the certificate authority
would get its 404 for the challenge and count a failed validation: the
request is deferred with a note, and keel-certificate.service requests it
when the fence stops for good (keel#320). A refusal is still said first.

On the replica of a pair (the VIP's role from its newest claim) nothing
is requested: the challenge reaches only the primary, and each failed
validation counts in the limit of the CA. keel database watch copies the
primary's certificate there (keel.system.paircert, decision 0045).

`enabled: false`, stated, over a certificate that a CA issued goes back
to the self-signed certificate the machine makes for itself, disables the
renewal job and restarts the services that read it. Absent is not false:
a spec that says nothing about tls.acme leaves it as it is.
"""

from datetime import timedelta

from keel.inspect.certificate import Certificate, covers, read_certificate
from keel.system.actions import Action, Note, Refuse, Run, Step, WriteFile
from keel.system.state import TLS_SERVICES, SystemState

FIELD = "tls.acme"
DOMAINS = "etc/dehydrated/confconsole.domains.txt"
CRON = "etc/cron.daily/confconsole-dehydrated"
WRAPPER = "/usr/lib/confconsole/plugins.d/Lets_Encrypt/dehydrated-wrapper"
ETC_MODE = 0o644
RENEW_WITHIN = timedelta(days=30)
HEADER = "# written by keel apply --system"
DEFERRED = ("certificate request deferred: this run asks no outside"
            " service; the next apply --system requests it")
# keel-certificate.service requests it when the fence stops for good
# an http-01 challenge reaches the primary only (decision 0045, section 12)
REPLICA_NOTE = ("certificate not requested: this node is the replica of its"
                " pair, and keel database watch copies the primary's"
                " certificate")
# keel#356: confconsole's wrapper installs the renewal job with mode 0644,
# its auto-renew toggle, off; declared tls.acme turns it on (the replica
# of a pair keeps it off, keel.system.paircert)
JOB_ON = Run(("chmod", "a+x", f"/{CRON}"),
             "turn the renewal job on: tls.acme is enabled")
FENCED = ("certificate request deferred: first-login setup not finished;"
          " the certificate is requested after it")


def plan_tls(tls: dict, state: SystemState, defer: bool = False) -> list[Step]:
    """`defer` is the first boot's: write what is declared, request nothing

    At first boot DNS rarely points at the machine yet, and a golden image
    cloned with its domain would spend Let's Encrypt's failed validation
    limit on every copy. Turning ACME off asks no outside service, so it
    is not deferred.
    """
    acme = tls.get("acme") or {}
    enabled = acme.get("enabled")
    if enabled is True:
        return [request_step(acme, state, defer)]
    if enabled is False:
        return [off_step(state)]
    return []


def in_use(state: SystemState) -> Certificate | None:
    cert = state.tls_cert
    if cert is None or not cert.readable:
        return None
    found, _ = read_certificate(cert.text or "")
    return found


def request_step(acme: dict, state: SystemState, defer: bool) -> Step:
    domains = [str(d) for d in acme.get("domains") or []]
    if not domains:
        return Step(FIELD, (Refuse(
            "enabled with no domains: there is nothing to request"),))
    challenge = str(acme.get("challenge") or "http-01")
    cert = in_use(state)
    if cert is not None and carries(cert, domains, state):
        unchanged = Note(
            f"unchanged ({', '.join(domains)}, valid until"
            f" {cert.not_after.date().isoformat()})")
        if state.live and state.pair_role != "replica" and \
                state.acme_renewal_job is False:
            return Step(FIELD, (unchanged, JOB_ON))
        return Step(FIELD, (unchanged,))

    actions: list[Action] = []
    wanted = f"{HEADER}\n{' '.join(domains)}\n"
    current = state.acme_domains
    if current is None or not current.readable or \
            current.lines() != [" ".join(domains)]:
        actions.append(WriteFile(DOMAINS, wanted, ETC_MODE, None,
                                 f"write /{DOMAINS} with {', '.join(domains)}"))
    # a scratch tree is never asked for a certificate, so how one would be
    # asked for is moot there, and refusing it would fail the run for nothing
    if not state.live:
        return Step(FIELD, (*actions, Note(
            "certificate not requested: not the live system")))
    if defer:
        return Step(FIELD, (*actions, Note(DEFERRED)))
    if state.pair_role == "replica":
        return Step(FIELD, (*actions, Note(REPLICA_NOTE)))
    refusal = why_not(acme, challenge, state)
    if refusal is not None:
        return Step(FIELD, (*actions, Refuse(refusal)))
    if state.init_fence:
        return Step(FIELD, (*actions, Note(FENCED)))
    argv = ("/bin/bash", WRAPPER, "--log-info", "--challenge", challenge)
    if not state.acme_account:
        argv += ("--register",)
    actions.append(Run(argv, f"request a certificate for {', '.join(domains)}"))
    # the wrapper installs the job off (confconsole's auto-renew toggle)
    actions.append(JOB_ON)
    return Step(FIELD, tuple(actions))


def carries(cert: Certificate, domains: list[str], state: SystemState) -> bool:
    """Issued by a CA, covering every domain, and not due for renewal"""
    if cert.self_signed or state.now is None:
        return False
    if cert.not_after - state.now <= RENEW_WITHIN:
        return False
    return all(covers(cert, domain) for domain in domains)


def why_not(acme: dict, challenge: str, state: SystemState) -> str | None:
    if challenge == "dns-01":
        return ("dns-01 needs a DNS provider and its credentials, which the"
                " spec has no field for yet; request it through confconsole")
    if not state.acme_wrapper:
        return (f"{WRAPPER} is not installed: confconsole's Let's Encrypt"
                " client is what requests the certificate")
    if not state.acme_account and acme.get("agree_tos") is not True:
        return ("no Let's Encrypt account on this machine, and registering"
                " one accepts the terms of service: set tls.acme.agree_tos"
                " to true to accept them, or register through confconsole")
    return None


def off_step(state: SystemState) -> Step:
    cert = in_use(state)
    if cert is None or cert.self_signed:
        return Step(FIELD, (Note("unchanged (off)"),))
    if not state.live:
        return Step(FIELD, (Note(
            "a CA issued certificate is in use; not replaced: not the live"
            " system"),))
    # only the units this machine has: try-restart exits 5 when one of the
    # list does not exist, which would fail a step that did its work
    units = tuple(u for u in TLS_SERVICES if u in state.service_units)
    restart: Action = Run(
        ("systemctl", "try-restart", *units),
        "restart the services that read it, where they run",
    ) if units else Note("no web server or Webmin unit to restart")
    return Step(FIELD, (
        Run(("chmod", "a-x", f"/{CRON}"), "disable the renewal job"),
        Run(("turnkey-make-ssl-cert", "--default", "--force"),
            "make a self-signed certificate for this machine"),
        restart,
    ))
