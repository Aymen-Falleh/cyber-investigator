"""Turn a log into a case: numbered clues, each tied to exact lines.

This step uses no AI. Everything said later must point to a clue number, which makes every
claim checkable. Text in a clue has names, addresses and passwords replaced.
"""

import math
import struct
from array import array
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

from cyberinv.detect.processes import Family, ProcessTree, process_id
from cyberinv.detect.sigma import SigmaDetector, SigmaHit
from cyberinv.detect.signin import ADMIN_WORK, SigninDetector
from cyberinv.detect.web import Finding, WebDetector
from cyberinv.intake.events import Event, Kind
from cyberinv.intake.merge import Origins
from cyberinv.intake.redact import Redactor

Weight = Literal["strong", "medium", "weak"]

ORDER: dict[Weight, int] = {"strong": 0, "medium": 1, "weak": 2}
LEVELS: dict[str, Weight] = {"critical": "strong", "high": "strong", "medium": "medium"}
MAX_LINES, MAX_SAMPLE = 20, 300
PROGRESS_EVERY = 5000
GAP = timedelta(hours=1)
# Two healthy computers (370,000 events) never had more than two different strong alerts within an
# hour. Recorded intrusions had 3 to 17. Fewer than this many prove nothing on their own.
TOGETHER, WITHIN = 3, timedelta(hours=1)
# Defender writes every change of its own settings, whether an intruder, an administrator or a
# company policy asked for it. Such a line shows that something changed, never who wanted it.
_ON_BEHALF = "\\msmpeng.exe"
ASKED = "Windows Defender wrote this itself. The log does not show who asked for it."
# Known from elsewhere, or of no use to a reader.
_LABELS = {
    "EventID", "Channel", "Computer", "Hostname", "SourceName", "Provider_Name", "@timestamp",
    "UtcTime", "RuleName", "SubjectLogonId", "Recovered",
}  # fmt: skip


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
    nobody: bool = False  # the lines show what changed, but not who did it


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
    points: bytes = b""  # one light per event, see CaseBuilder._points
    flagged: int = 0
    supported: bool = False  # the alerts back each other up, so there is something to explain
    origins: Origins = field(default_factory=Origins)  # which file each line came from

    def place(self, moment: datetime | None) -> float:
        """Where a moment lies between the first and last event, 0 to 1."""
        if moment is None or self.start is None or self.end is None:
            return 0.0
        whole = (self.end - self.start).total_seconds()
        return min(1.0, max(0.0, (moment - self.start).total_seconds() / whole)) if whole else 0.0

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
    if fields.get("Message"):  # Windows writes a whole form here, so it becomes one line
        return " ".join(str(fields["Message"]).split())
    if event.kind == "windows" and not fields.get("Image"):
        told = (f"{k}: {v}" for k, v in fields.items() if k not in _LABELS and v not in ("", "-"))
        return f"Event {fields.get('EventID')}. {', '.join(told)}"
    return str(fields.get("Image") or event.raw)


class CaseBuilder:
    """Reads the log once and never keeps it all in memory."""

    def __init__(self, sigma: SigmaDetector | None = None) -> None:
        self._sigma = sigma
        self._case = Case()
        self.origins = self._case.origins
        self._tree = ProcessTree()
        self._web, self._signin = WebDetector(), SigninDetector()
        self._hosts: dict[str, int] = {}
        self._host_numbers: dict[str, int] = {}
        self._drafts: dict[tuple[str, str], Clue] = {}
        self._kept: dict[int, Event] = {}  # one event for each open web or sign-in finding
        self._suspicious: list[str] = []
        self._recent: dict[str, dict[str, datetime]] = {}  # host -> strong rule -> last time
        self._levels = bytearray()
        self._host_of = array("H")
        self._time_of = array("d")
        self._line_of = array("I")
        self.on_progress: Callable[[int], None] | None = None  # called with the event count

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
            self._light(event)
            if self.on_progress and case.events % PROGRESS_EVERY == 0:
                self.on_progress(case.events)
            if event.time:
                case.start = min(case.start or event.time, event.time)
                case.end = max(case.end or event.time, event.time)
                if previous and event.time - previous > GAP:
                    case.gaps.append((previous, event.time))
                previous = event.time
            if event.kind == "windows":
                self._tree.add(event)
            self._watch_simple(event)
            yield event

    def _light(self, event: Event) -> None:
        number = self._host_numbers.setdefault(event.host, len(self._host_numbers))
        self._host_of.append(min(number, 65535))
        self._time_of.append(event.time.timestamp() if event.time else math.nan)
        self._line_of.append(event.line)
        self._levels.append(0)

    def _points(self) -> bytes:
        """Four bytes per event: host, level (0 to 2), then time from 0 to 65535."""
        case = self._case
        ranked = {host: i for i, host in enumerate(sorted(self._hosts, key=self._busiest))}
        order = [ranked[host] for host in self._host_numbers]
        start = case.start.timestamp() if case.start else 0.0
        span = (case.end.timestamp() - start if case.end else 0.0) or 1.0
        out, last = bytearray(), 0.0
        for host, level, moment in zip(self._host_of, self._levels, self._time_of, strict=True):
            last = last if math.isnan(moment) else (moment - start) / span
            place = round(min(1.0, max(0.0, last)) * 65535)
            out += struct.pack("<BBH", min(order[host], 255), level, place)
        return bytes(out)

    def _busiest(self, host: str) -> tuple[bool, int]:
        """The busiest computer first. Lines that name no computer come after all others."""
        return not host, -self._hosts[host]

    def _mark(self, clue: Clue) -> None:
        level = 2 if clue.weight == "strong" else 1
        for line in clue.lines:
            index = bisect_left(self._line_of, line)
            if index < len(self._levels) and self._line_of[index] == line:
                self._levels[index] = max(self._levels[index], level)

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
        nobody = str(event.fields.get("Image", "")).lower().endswith(_ON_BEHALF)
        if nobody and weight == "strong":
            weight = "medium"
        # This hit belongs to the event that was just read.
        self._levels[-1] = max(self._levels[-1], 2 if weight == "strong" else 1)
        if weight == "strong":
            self._suspicious.append(process_id(event))
            self._support(event, rule.id)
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
                why=f"{ASKED} {rule.description}" if nobody else rule.description,
                nobody=nobody,
                process=process_id(event),
                references=rule.references,
                author=rule.author,
            )
            return
        if clue.nobody and not nobody:  # someone else did the same, and that line names them
            clue.nobody, clue.why, clue.weight = False, rule.description, weight
            clue.sample, clue.process = sample_of(event), process_id(event)
        clue.count += 1
        clue.last = event.time or clue.last
        if len(clue.lines) < MAX_LINES:
            clue.lines.append(event.line)

    def _support(self, event: Event, rule: str) -> None:
        if event.time is None:
            self._case.supported = True  # without times nothing speaks against it
            return
        recent = self._recent.setdefault(event.host, {})
        recent[rule] = event.time
        together = sum(abs(event.time - last) <= WITHIN for last in recent.values())
        self._case.supported |= together >= TOGETHER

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
        # Our own web and sign-in rules already look at many lines before they speak.
        case.supported |= any(f.outcome == "possible" and f.rule not in ADMIN_WORK for f in found)
        # Names are learned while reading, so text is only cleaned once everything was read.
        clean = case.redactor.text
        for number, clue in enumerate(clues, start=1):
            clue.id = f"E{number}"
            clue.sample = case.redactor.short(clue.sample, MAX_SAMPLE)
            clue.host, clue.address, clue.why = (
                clean(clue.host),
                clean(clue.address),
                clean(clue.why),
            )
        case.clues = clues
        for clue in clues:
            self._mark(clue)
        case.points = self._points()
        case.flagged = sum(level > 0 for level in self._levels)
        case.families = self._tree.families(self._suspicious)
        case.hosts = [clean(h) for h in sorted(self._hosts, key=self._busiest) if h]
        return case
