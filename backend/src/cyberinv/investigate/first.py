"""The first things to do, written by code straight from the clues.

These are the actions that stop the damage. They must not depend on how well a model writes,
so each one is tied to what was seen, and to nothing else.
"""

from cyberinv.investigate.case import Case, Clue
from cyberinv.investigate.story import Claim, Priority
from cyberinv.knowledge.attack import Knowledge

# In the order to do them. {host} and {what} come from the clues.
ACTIONS: list[tuple[tuple[str, ...], Priority, str]] = [
    (("T1021", "T1570", "T1569", "T1210"), "now",
     "Disconnect {host} from the network, but leave the power on so the evidence stays."),
    (("T1505.003",), "now",
     "Take the uploaded script offline, but keep a copy as evidence: {what}"),
    (("T1547", "T1053", "T1543", "T1546"), "now",
     "Remove what the intruder set to start by itself on {host}: {what}"),
    (("T1136", "T1098"), "now", "Disable the account the intruder added or changed on {host}."),
    (("T1685",), "now",
     "Turn the security tools and logging on {host} back on, then run a full scan."),
    (("T1003", "T1056", "T1110", "T1552", "T1555", "T1557", "T1078"), "now",
     "From a clean computer, change every password and key that was used or stored on {host}."),
    (("T1190",), "now",
     "Limit who can reach the attacked page or service until the weakness is fixed."),
    (("T1485", "T1486", "T1490"), "soon",
     "Check that your backups still open, and keep one copy offline."),
]  # fmt: skip
SAVE = "Save a copy of the logs and the affected files first. Cleaning up destroys evidence."


def _places(clues: list[Clue], case: Case) -> str:
    """Name the computers from the log, or say it in general when the log has no names."""
    hosts = [h for h in case.hosts if any(c.host == h for c in clues)]
    if not hosts:
        return "the affected system"
    return hosts[0] if len(hosts) == 1 else f"{', '.join(hosts[:-1])} and {hosts[-1]}"


def first_actions(case: Case, knowledge: Knowledge) -> list[Claim]:
    """At most one action per kind of problem, only from clues that carry weight."""
    serious = [c for c in case.clues if c.weight != "weak"]
    if not serious:
        return []
    actions = [Claim(section="do", text=SAVE, proof=(serious[0].id,), priority="now")]
    for methods, priority, text in ACTIONS:
        found = [
            clue
            for clue in serious
            if any(knowledge.current(t).startswith(methods) for t in clue.techniques)
        ]
        found.sort(key=lambda c: c.weight != "strong")
        if not found:
            continue
        what = " ".join(found[0].sample.split())[:140]
        said = text.format(host=_places(found, case), what=what)
        proof = tuple(clue.id for clue in found[:4])
        actions.append(Claim(section="do", text=said, proof=proof, priority=priority))
    return actions
