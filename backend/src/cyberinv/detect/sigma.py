"""Match Windows and Linux events against Sigma rules.

Logs repeat themselves: thousands of events differ only in ids and times that no rule reads.
Results are therefore remembered per combination of the fields the rules actually use. This is
exact, not a shortcut: two events with the same values in those fields match the same rules.
Rules that search the whole event ("keywords") cannot be remembered this way and always run.
"""

import json
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import blake2b
from importlib import resources
from typing import Any

import yaml
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.matching import Event as SigmaEvent
from sigma.matching import EventLogSource, SigmaMatcher
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

from cyberinv.detect.plain import POLICY
from cyberinv.intake.events import Event

Source = tuple[str, str]  # ("category", "process_creation") or ("service", "security")

_SYSMON = {
    1: "process_creation", 3: "network_connection", 6: "driver_load", 7: "image_load",
    8: "create_remote_thread", 9: "raw_access_thread", 10: "process_access", 11: "file_event",
    12: "registry_event", 13: "registry_set", 14: "registry_event", 15: "create_stream_hash",
    17: "pipe_created", 18: "pipe_created", 19: "wmi_event", 20: "wmi_event", 21: "wmi_event",
    22: "dns_query", 23: "file_delete", 25: "process_tampering",
}  # fmt: skip
_POWERSHELL = {4103: "ps_module", 4104: "ps_script"}
_OTHER_SERVICES = {
    "taskscheduler": "taskscheduler",
    "wmi-activity": "wmi",
    "windows defender": "windefend",
    "bits-client": "bits-client",
}
_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
# A few driver rules list thousands of file fingerprints. Compiled, they need 667 MB,
# against about 80 MB for all other Windows rules together.
_MAX_VALUES = 500
_CACHE_LIMIT = 200_000
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class RuleInfo:
    id: str
    title: str
    level: str
    techniques: tuple[str, ...]
    description: str
    references: tuple[str, ...]
    author: str


@dataclass(frozen=True, slots=True)
class SigmaHit:
    event: Event
    rule: RuleInfo


def sources_of(fields: Mapping[str, Any]) -> tuple[Source, ...]:
    """Say which groups of rules apply to a Windows event."""
    channel = str(fields.get("Channel", "")).lower()
    try:
        event_id = int(fields.get("EventID", 0))
    except (TypeError, ValueError):
        return ()
    if "sysmon" in channel:
        category = _SYSMON.get(event_id)
        found = [("service", "sysmon")]
        if category:
            found.insert(0, ("category", category))
        if category == "registry_set":  # general registry rules also cover value changes
            found.append(("category", "registry_event"))
        return tuple(found)
    if channel == "microsoft-windows-powershell/operational":
        category = _POWERSHELL.get(event_id)
        return (("category", category),) if category else ()
    if channel == "windows powershell":
        return (("category", "ps_classic_start"),) if event_id == 400 else ()
    if channel in ("security", "system", "application"):
        extra = (("category", "process_creation"),) if event_id == 4688 else ()
        return (("service", channel), *extra)
    for part, service in _OTHER_SERVICES.items():
        if part in channel:
            return (("service", service),)
    return ()


def _fields_used(rule: SigmaRule) -> set[str] | None:
    """Fields a rule reads, or None when it searches the whole event."""
    used: set[str] = set()
    todo: list[Any] = list(rule.detection.detections.values())
    while todo:
        item = todo.pop()
        if isinstance(item, SigmaDetection):
            todo.extend(item.detection_items)
        elif isinstance(item, SigmaDetectionItem):
            if item.field is None:
                return None
            used.add(item.field)
            for value in item.original_value if isinstance(item.original_value, list) else []:
                if field := getattr(value, "field", None):  # compares with another field
                    used.add(str(field))
    return used


def _longest_list(rule: SigmaRule) -> int:
    longest = 0
    todo: list[Any] = list(rule.detection.detections.values())
    while todo:
        item = todo.pop()
        if isinstance(item, SigmaDetection):
            todo.extend(item.detection_items)
        elif isinstance(item, SigmaDetectionItem) and isinstance(item.value, list):
            longest = max(longest, len(item.value))
    return longest


def _info(rule: SigmaRule) -> RuleInfo:
    names = [str(tag) for tag in rule.tags]
    techniques = [n.removeprefix("attack.").upper() for n in names if n.startswith("attack.t")]
    return RuleInfo(
        id=str(rule.id),
        title=rule.title,
        level=str(rule.level).lower() if rule.level else "medium",
        techniques=tuple(t for t in techniques if t[1:5].isdigit()),
        description=" ".join((rule.description or "").split()),
        references=tuple(rule.references or ()),
        author=rule.author or "",
    )


def _compile(rules: list[SigmaRule], skipped: list[str]) -> SigmaMatcher | None:
    """Compile together, which is fast; only look for the culprit if that fails."""
    if not rules:
        return None
    try:
        return SigmaMatcher(SigmaCollection(list(rules)), policy=POLICY)
    except (SigmaError, NotImplementedError, ValueError) as error:
        if len(rules) == 1:  # a valid rule that uses a feature the matcher does not support
            skipped.append(f"{rules[0].title}: {error}")
            return None
    usable = [rule for rule in rules if _compile([rule], skipped)]
    return SigmaMatcher(SigmaCollection([*usable]), policy=POLICY) if usable else None


def _all_sources() -> set[Source]:
    services = ("sysmon", "security", "system", "application", *_OTHER_SERVICES.values())
    categories = (*_SYSMON.values(), *_POWERSHELL.values(), "ps_classic_start")
    return {("service", s) for s in services} | {("category", c) for c in categories}


class _Group:
    """All rules for one log source."""

    def __init__(self, rules: list[SigmaRule], skipped: list[str]) -> None:
        used = [(rule, _fields_used(rule)) for rule in rules]
        plain = [rule for rule, fields in used if fields is not None]
        whole = [rule for rule, fields in used if fields is None]
        self.fields = sorted({f for _, fields in used if fields for f in fields})
        self.plain = _compile(plain, skipped)
        self.whole = _compile(whole, skipped)
        self.cache: dict[bytes, tuple[SigmaRule, ...]] = {}

    def match(self, source: Source, data: dict[str, Any]) -> tuple[SigmaRule, ...]:
        found: tuple[SigmaRule, ...] = ()
        if self.plain:
            # Absent and empty are different to Sigma, so only present fields go in the key.
            values = json.dumps({f: data[f] for f in self.fields if f in data}, default=str)
            key = blake2b(values.encode("utf-8", "surrogatepass"), digest_size=16).digest()
            if (known := self.cache.get(key)) is None:
                known = self._run(self.plain, source, data)
                if len(self.cache) < _CACHE_LIMIT:
                    self.cache[key] = known
            found = known
        return found + self._run(self.whole, source, data) if self.whole else found

    @staticmethod
    def _run(matcher: SigmaMatcher, source: Source, data: dict[str, Any]) -> tuple[SigmaRule, ...]:
        kind, name = source
        log = EventLogSource(product="windows", **{kind: name})
        hits = matcher.match(SigmaEvent(timestamp=_EPOCH, logsource=log, data=data))
        return tuple(hit.rule for hit in hits if isinstance(hit.rule, SigmaRule))


def own_rules() -> list[str]:
    """Rules written for this project, where the public ones have gaps."""
    folder = resources.files("cyberinv.detect") / "rules"
    files = sorted((f for f in folder.iterdir() if f.name.endswith(".yml")), key=lambda f: f.name)
    return [f.read_text("utf-8") for f in files]


class SigmaDetector:
    def __init__(self, documents: Iterable[str]) -> None:
        grouped: dict[Source, list[SigmaRule]] = defaultdict(list)
        self.skipped: list[str] = []
        wanted = _all_sources()
        for text in documents:
            try:
                document = yaml.load(text, _Loader)  # noqa: S506 - always a safe loader
                rules = SigmaCollection.from_dicts([document]).rules
            except (SigmaError, yaml.YAMLError, ValueError) as error:
                self.skipped.append(f"{type(error).__name__}: {error}")
                continue
            for rule in rules:
                if isinstance(rule, SigmaRule) and rule.logsource.product == "windows":
                    log = rule.logsource
                    source = (
                        ("category", log.category)
                        if log.category
                        else ("service", log.service or "")
                    )
                    if source not in wanted:
                        continue
                    if (size := _longest_list(rule)) > _MAX_VALUES:
                        self.skipped.append(f"{rule.title}: list of {size} values is too large")
                        continue
                    grouped[source].append(rule)
        self._groups = {source: _Group(rules, self.skipped) for source, rules in grouped.items()}
        self._info: dict[str, RuleInfo] = {}

    def detect(self, events: Iterable[Event]) -> Iterator[SigmaHit]:
        for event in events:
            if event.kind != "windows":
                continue
            seen: set[str] = set()
            for source in sources_of(event.fields):
                if (group := self._groups.get(source)) is None:
                    continue
                for rule in group.match(source, event.fields):
                    key = str(rule.id)
                    if key not in seen:
                        seen.add(key)
                        if key not in self._info:
                            self._info[key] = _info(rule)
                        yield SigmaHit(event, self._info[key])
