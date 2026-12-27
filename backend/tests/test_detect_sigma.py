import json

from cyberinv.detect.sigma import SigmaDetector, own_rules, sources_of
from cyberinv.intake.events import parse_line


def rule(title, detection, category="process_creation", level="high", number=1):
    return json.dumps(
        {
            "title": title,
            "id": f"00000000-0000-4000-8000-{number:012d}",
            "status": "test",
            "level": level,
            "tags": ["attack.execution", "attack.t1059.001"],
            "logsource": {"product": "windows", "category": category},
            "detection": detection,
        }
    )


ENCODED = rule(
    "Encoded command",
    {"sel": {"CommandLine|contains": "-enc"}, "ok": {"User": "svc"}, "condition": "sel and not ok"},
)
ANYWHERE = rule("Keyword", {"words": ["mimikatz"], "condition": "words"}, number=2)


def event(line=1, event_id=1, **fields):
    data = {"EventID": event_id, "Channel": "Microsoft-Windows-Sysmon/Operational", **fields}
    return parse_line(json.dumps(data), line)


def titles(detector, *events):
    return [(h.event.line, h.rule.title) for h in detector.detect(events)]


def test_finds_the_event_and_keeps_its_line_and_technique():
    hits = list(SigmaDetector([ENCODED]).detect([event(5), event(6, CommandLine="ps -ENC aa")]))
    assert [(h.event.line, h.rule.techniques) for h in hits] == [(6, ("T1059.001",))]


def test_remembered_results_never_change_the_answer():
    detector = SigmaDetector([ENCODED, ANYWHERE])
    events = [
        event(1, CommandLine="ps -enc a", Id="1"),
        event(2, CommandLine="ps -enc a", Id="2"),  # same relevant fields: from memory
        event(3, CommandLine="ps -enc a", User="svc"),  # exception applies
        event(4, CommandLine="ps", Note="mimikatz"),  # only a whole-event rule sees Note
        event(5, CommandLine="ps", Note="nothing"),
    ]
    together = titles(detector, *events)
    separately = [t for e in events for t in titles(SigmaDetector([ENCODED, ANYWHERE]), e)]
    assert together == separately
    assert together == [(1, "Encoded command"), (2, "Encoded command"), (4, "Keyword")]


def test_registry_changes_use_both_registry_rule_groups():
    general = rule("General", {"s": {"TargetObject|endswith": "Run"}, "condition": "s"},
                   category="registry_event")  # fmt: skip
    assert titles(SigmaDetector([general]), event(event_id=13, TargetObject=r"HKU\Run"))


def test_bad_and_oversized_rules_are_reported_not_fatal():
    big = rule("Big", {"s": {"Hashes|contains": [f"h{i}" for i in range(600)]}, "condition": "s"})
    detector = SigmaDetector(["not: [a rule", big, ENCODED])
    assert len(detector.skipped) == 2
    assert titles(detector, event(CommandLine="-enc"))


def test_strange_event_ids_are_ignored():
    assert sources_of({"Channel": "Security", "EventID": "abc"}) == ()
    assert sources_of({}) == ()


def test_disguised_file_name_is_found_even_when_garbled():
    detector = SigmaDetector(own_rules())
    assert detector.skipped == []
    hidden = "\u202e"
    garbled = hidden.encode().decode("cp1252")
    found = titles(
        detector,
        event(1, CommandLine=f"C:\\a\\{hidden}cod.3aka3.scr /S"),
        event(2, CommandLine=f"C:\\a\\{garbled}cod.3aka3.scr /S"),
        event(3, CommandLine="C:\\a\\document.scr /S"),
    )
    assert [line for line, _ in found] == [1, 2]
