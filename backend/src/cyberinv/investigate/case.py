"""Turn a log into a case: numbered clues, each tied to exact lines.

This step uses no AI. Everything said later must point to a clue number, which makes every
claim checkable. Text in a clue has names, addresses and passwords replaced.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

from cyberinv.detect.processes import Family, ProcessTree, process_id
from cyberinv.detect.sigma import SigmaDetector, SigmaHit
from cyberinv.detect.signin import SigninDetector
from cyberinv.detect.web import Finding, WebDetector
from cyberinv.intake.events import Event, Kind
from cyberinv.intake.redact import Redactor

Weight = Literal["strong", "medium", "weak"]

ORDER: dict[Weight, int] = {"strong": 0, "medium": 1, "weak": 2}
LEVELS: dict[str, Weight] = {"critical": "strong", "high": "strong", "medium": "medium"}
MAX_LINES, MAX_SAMPLE = 20, 300
GAP = timedelta(hours=1)


@dataclass(slots=True)
class Clue:
    id: str
    title: str
    weight: Weight
    lines: list[int]
    count: int
    sample: str  # one redacted example from the log
    techniques: tuple[str, ...] = ()
    weakness: str = ""
    host: str = ""
    address: str = ""
    first: datetime | None = None
    last: datetime | None = None
    why: str = ""
    process: str = ""
    references: tuple[str, ...] = ()
    author: str = ""


@dataclass(slots=True)
class Case:
    kinds: dict[Kind, int] = field(default_factory=dict)
    events: int = 0
    start: datetime | None = None
    end: datetime | None = None
    hosts: list[str] = field(default_factory=list)
    clues: list[Clue] = field(default_factory=list)
    families: list[Family] = field(default_factory=list)
    gaps: list[tuple[datetime, datetime]] = field(default_factory=list)
    redactor: Redactor = field(default_factory=Redactor)

    def clue(self, key: str) -> Clue | None:
        return next((c for c in self.clues if c.id == key), None)

    @property
    def techniques(self) -> list[str]:
        """Techniques from strong and medium clues, in order of appearance."""
        serious = (c for c in self.clues if c.weight != "weak")
        return list(dict.fromkeys(t for clue in serious for t in clue.techniques))

    @property
    def weaknesses(self) -> list[str]:
        serious = (c for c in self.clues if c.weight != "weak" and c.weakness)
        return list(dict.fromkeys(c.weakness for c in serious))


def sample_of(event: Event) -> str:
    fields = event.fields
    if fields.get("SourceImage") and fields.get("TargetImage"):
        return f"{fields['SourceImage']} reached into {fields['TargetImage']}"
    if fields.get("TargetObject") and fields.get("Details"):
        return f"{fields['TargetObject']} = {fields['Details']}"
    for name in ("CommandLine", "ScriptBlockText", "TargetFilename", "TargetObject", "message"):
        if fields.get(name):
            return str(fields[name])
    if "path" in fields:
        query = f"?{fields['query']}" if fields.get("query") else ""
        return f"{fields.get('method', '')} {fields['path']}{query} {fields.get('status', '')}"
    return str(fields.get("Image") or event.raw)


class CaseBuilder:
    """Reads the log once and never keeps it all in memory."""

    def __init__(self, sigma: SigmaDetector | None = None) -> None:
        self._sigma = sigma
        self._case = Case()
        self._tree = ProcessTree()
        self._web, self._signin = WebDetector(), SigninDetector()
        self._hosts: dict[str, int] = {}
        self._drafts: dict[tuple[str, str], Clue] = {}
        self._kept: dict[int, Event] = {}  # one event for each open web or sign-in finding
        self._suspicious: list[str] = []

    def build(self, events: Iterable[Event]) -> Case:
        watched = self._watch(events)
        if self._sigma is None:
            for _ in watched:
                pass
        else:
            for hit in self._sigma.detect(watched):
                self._add_hit(hit)
        return self._finish()

    def _watch(self, events: Iterable[Event]) -> Iterator[Event]:
        case, previous = self._case, None
        for event in events:
            case.events += 1
            case.kinds[event.kind] = case.kinds.get(event.kind, 0) + 1
            case.redactor.learn(event)
            self._hosts[event.host] = self._hosts.get(event.host, 0) + 1
            if event.time:
                case.start = min(case.start or event.time, event.time)
                case.end = max(case.end or event.time, event.time)
                if previous and event.time - previous > GAP:
                    case.gaps.append((previous, event.time))
                previous = event.time
            if event.kind == "windows":
                self._tree.add(event)
            else:
                self._watch_simple(event)
            yield event

    def _watch_simple(self, event: Event) -> None:
        """Remember only events that a finding points to first."""
        detector = self._web if event.kind == "web" else self._signin
        before = detector.size
        detector.add(event)
        if detector.size != before:
            self._kept[event.line] = event

    def _add_hit(self, hit: SigmaHit) -> None:
        event, rule = hit.event, hit.rule
        weight = LEVELS.get(rule.level, "weak")
        if weight == "strong":
            self._suspicious.append(process_id(event))
        clue = self._drafts.get((rule.id, event.host))
        if clue is None:
            self._drafts[rule.id, event.host] = Clue(
                id="",
                title=rule.title,
                weight=weight,
                lines=[event.line],
                count=1,
                sample=sample_of(event),
                techniques=rule.techniques,
                host=event.host,
                first=event.time,
                last=event.time,
                why=rule.description,
                process=process_id(event),
                references=rule.references,
                author=rule.author,
            )
            return
        clue.count += 1
        clue.last = event.time or clue.last
        if len(clue.lines) < MAX_LINES:
            clue.lines.append(event.line)

    def _from_finding(self, finding: Finding) -> Clue:
        event = next((self._kept[n] for n in finding.lines if n in self._kept), None)
        return Clue(
            id="",
            title=finding.title,
            # An attempt alone is normal background noise on any public server.
            weight="strong" if finding.outcome == "possible" else "weak",
            lines=finding.lines,
            count=finding.count,
            sample=sample_of(event) if event else "",
            techniques=finding.techniques,
            weakness=finding.cwe,
            host=event.host if event else "",
            address=finding.ip,
            first=event.time if event else None,
            last=event.time if event else None,
            why=finding.reason,
        )

    def _finish(self) -> Case:
        case = self._case
        found = [*self._web.findings(), *self._signin.findings()]
        clues = [*self._drafts.values(), *(self._from_finding(f) for f in found)]
        clues.sort(key=lambda c: c.lines[0])
        # Names are learned while reading, so text is only cleaned once everything was read.
        clean = case.redactor.text
        for number, clue in enumerate(clues, start=1):
            clue.id = f"E{number}"
            clue.sample = clean(clue.sample)[:MAX_SAMPLE]
            clue.host, clue.address, clue.why = (
                clean(clue.host),
                clean(clue.address),
                clean(clue.why),
            )
        case.clues = clues
        case.families = self._tree.families(self._suspicious)
        case.hosts = [clean(h) for h in sorted(self._hosts, key=lambda h: -self._hosts[h]) if h]
        return case
