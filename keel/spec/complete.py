# Copyright (c) 2026 KeelLinux maintainers
"""The appliance and the overlays an existing node's spec leaves out

Handbook decision 0106. A first boot whose spec declared
installation.mode but no appliance (a preseed) skipped the installer's
mode step, so the spec never named the appliance, and keel converged no
overlay, no Monit file and no firewall on that node. `keel spec
complete` writes what the spec lacks, at the state the machine has now:

- appliance.name: the one installed appliance manifest no other is
  built on (keel inspect);
- each overlay of the chain the spec does not declare: its state as
  keel inspect reads it from systemd, or, where nothing on the machine
  says (an overlay that runs no unit, never applied), the manifest's
  default for the spec's mode, which is what the image installed.

An overlay whose units disagree (one enabled and one not, or a unit
failed at that moment) is not guessed: the default could turn off an
overlay the node has on. complete names it as unsettled, and the
command writes nothing until the person declares it.

So the next apply changes no overlay. Nothing else is written: no
firewall section, since `firewall.state` is the person's choice
(decision 0097), and the dry run says what the apply closes.
"""

from dataclasses import dataclass, field

from keel.spec.constants import INSTALLATION_MODES, OVERLAY_STATES

NO_MODE = ("installation.mode: not declared: the mode is chosen once, at"
           " installation, and keel cannot read it from the machine; write"
           " it, then run keel spec complete again")


@dataclass(frozen=True)
class Completion:
    """What complete adds: `appliance` the name when the spec has none,
    `overlays` the missing ones in chain order, `said` one line each;
    `unsettled` the missing ones the machine gives no clear state for"""

    appliance: str | None = None
    overlays: dict = field(default_factory=dict)
    said: tuple[str, ...] = ()
    unsettled: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return self.appliance is None and not self.overlays


def mode_of(doc: dict) -> str | None:
    installation = doc.get("installation")
    mode = installation.get("mode") if isinstance(installation,
                                                  dict) else None
    return mode if mode in INSTALLATION_MODES else None


def declared_name(doc: dict) -> str | None:
    appliance = doc.get("appliance")
    name = appliance.get("name") if isinstance(appliance, dict) else None
    return str(name) if name else None


def complete(doc: dict, name: str, chain: tuple[str, ...], observed: dict,
             why: dict, defaults: dict,
             probed: frozenset = frozenset(),
             refused: dict | None = None) -> Completion:
    """The completion of DOC for appliance NAME; `chain` its overlays in
    order, `observed` and `why` what inspect read of each, `defaults`
    each overlay's state per mode, `probed` the overlays the machine
    shows a state for (units, an interface): one of them with no
    observed state is unsettled, never given the default; `refused` the
    overlays the appliance refuses, each to the appliance that refuses
    it: those are written disabled whatever runs (keel-opencloud#12)"""
    mode = mode_of(doc)
    added_name = None if declared_name(doc) else name
    said = [f"appliance.name: {name} (the installed appliance)"] \
        if added_name else []
    declared = doc.get("overlays")
    declared = declared if isinstance(declared, dict) else {}
    overlays = {}
    unsettled = []
    for overlay in chain:
        if overlay in declared:
            continue
        if refused and overlay in refused:
            overlays[overlay] = "disabled"
            said.append(f"overlays.{overlay}: disabled ({refused[overlay]}"
                        f" refuses {overlay}, its manifest, refuses:; apply"
                        " turns it off)")
            continue
        state = observed.get(overlay)
        if state in OVERLAY_STATES:
            overlays[overlay] = state
            said.append(f"overlays.{overlay}: {state} ({why.get(overlay)})")
            continue
        if overlay in probed:
            unsettled.append(overlay)
            said.append(f"overlays.{overlay}: not clear ({why.get(overlay)});"
                        " declare it as enabled or disabled")
            continue
        default = defaults.get(overlay, {}).get(mode)
        if default not in OVERLAY_STATES:
            # `ask` is a question for a person: the safe word is off
            default = "disabled"
        overlays[overlay] = default
        said.append(f"overlays.{overlay}: {default} (the manifest's default"
                    f" in {mode}: nothing on the machine says, so it is"
                    " what the image installed)")
    return Completion(added_name, overlays, tuple(said), tuple(unsettled))


def appended_text(doc: dict, completion: Completion) -> str | None:
    """YAML to add at the end of the file, which keeps its text and
    comments; None when a section is there already and the whole
    document must be written again"""
    import yaml
    if "overlays" in doc or ("appliance" in doc and completion.appliance):
        return None
    sections: dict = {}
    if completion.appliance:
        sections["appliance"] = {"name": completion.appliance}
    sections["overlays"] = dict(completion.overlays)
    return yaml.safe_dump(sections, sort_keys=False,
                          default_flow_style=False)


def completed(doc: dict, completion: Completion) -> dict:
    """A copy of DOC with the completion in; DOC is not changed"""
    appliance = doc.get("appliance")
    appliance = dict(appliance) if isinstance(appliance, dict) else {}
    if completion.appliance:
        appliance["name"] = completion.appliance
    overlays = doc.get("overlays")
    overlays = dict(overlays) if isinstance(overlays, dict) else {}
    return {**doc, "appliance": appliance,
            "overlays": {**overlays, **completion.overlays}}
