import json

from cyberinv.detect.processes import ProcessTree
from cyberinv.intake.events import parse_line


def tree(*rows):
    result = ProcessTree()
    for line, (key, parent, name) in enumerate(rows, 1):
        data = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational",
                "ProcessGuid": key, "ParentProcessGuid": parent,
                "Image": f"C:\\x\\{name}"}  # fmt: skip
        result.add(parse_line(json.dumps(data), line))
    return result


ROWS = [
    ("e", "", "explorer.exe"), ("bad", "e", "trick.scr"), ("word", "e", "word.exe"),
    ("sh", "bad", "cmd.exe"), ("look", "sh", "whoami.exe"), ("print", "word", "print.exe"),
]  # fmt: skip


def names(family):
    return [p.name for p in family.members]


def test_quiet_steps_join_the_family_but_neighbours_do_not():
    (family,) = tree(*ROWS).families(["bad"])
    assert names(family) == ["trick.scr", "cmd.exe", "whoami.exe"]


def test_an_alert_on_a_child_climbs_to_the_start_and_families_merge():
    (family,) = tree(*ROWS).families(["look", "sh"])
    assert family.root == "bad" and family.flagged == {"look", "sh"}


def test_a_windows_launcher_never_drags_in_everything_it_started():
    (family,) = tree(*ROWS).families(["e"])
    assert names(family) == ["explorer.exe"]


def test_loops_and_unknown_ids_are_safe():
    loop = tree(("a", "a", "a.exe"), ("b", "c", "b.exe"), ("c", "b", "c.exe"))
    assert len(loop.families(["a", "b", "c", "missing"])) >= 2
