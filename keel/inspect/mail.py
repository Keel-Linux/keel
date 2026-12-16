# Copyright (c) 2026 KeelLinux maintainers
"""The mail section: where the local Postfix sends (decision 0092)

Read from main.cf and the tables keel writes (keel.mailconf), or
those of the old confconsole screen. The password is never read: the
section names the secret file the console writes, as a reference.
"""

from keel.inspect.report import Finding, inferred, placeholder
from keel.inspect.tree import File
from keel import mailconf

SECRET_FILE = "/etc/keel/secrets/mail_relay_password"
NO_VALUE = "a secret reference; the value is not read"


def probe_mail(main_cf: File, passwd_map: File, old_map: File,
               sender_map: File) -> tuple[dict | None, list[Finding]]:
    if not main_cf.readable:
        return None, []
    values = mailconf.values_of(main_cf.text)
    source = main_cf.path
    found = mailconf.relay_of_values(values)
    if found is None:
        return {"relay": "skip"}, [
            inferred("mail.relay", "skip", f"{source}, no relayhost")]
    host, port = found
    level = (values.get("smtp_tls_security_level") or "none").strip()
    relay: dict = {"host": host, "port": port,
                   "tls": mailconf.SPEC_LEVELS.get(level, level)}
    findings = [inferred("mail.relay.host", host, f"{source}, relayhost"),
                inferred("mail.relay.tls", relay["tls"],
                         f"{source}, smtp_tls_security_level")]
    table = passwd_map if passwd_map.readable else old_map
    login = mailconf.login_of(table.text) if table.readable else None
    if login and values.get("smtp_sasl_auth_enable", "").lower() == "yes":
        relay["user"] = login[0]
        relay["password"] = {"file": SECRET_FILE}
        findings += [inferred("mail.relay.user", login[0], table.path),
                     placeholder("mail.relay.password", SECRET_FILE,
                                 NO_VALUE)]
    send_as = mailconf.send_as_of(sender_map.text) \
        if values.get("sender_canonical_maps") else None
    if send_as:
        relay["send_as"] = send_as
        findings.append(inferred("mail.relay.send_as", send_as,
                                 sender_map.path))
    return {"relay": relay}, findings
