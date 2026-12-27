"""Follow which program started which.

Looking around a computer (listing files, users, network settings) is normal work, so rules
stay quiet about it. It becomes telling when it was started by something already known to be
suspicious. This module finds those families from Windows process events.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from cyberinv.intake.events import Event

# Windows itself starts nearly everything through these, so shared ancestry means nothing.
LAUNCHERS = {
    "explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe", "lsass.exe",
    "smss.exe", "csrss.exe", "userinit.exe", "system", "taskhostw.exe", "runtimebroker.exe",
}  # fmt: skip


@dataclass(slots=True)
class Process:
    id: str
    parent: str
    name: str
    command: str
    line: int
    event: Event


@dataclass(slots=True)
class Family:
    root: str
    members: list[Process] = field(default_factory=list)  # in log order
    flagged: set[str] = field(default_factory=set)


def process_id(event: Event) -> str:
    """The Sysmon id, which unlike the Windows number is never reused."""
    for name in ("ProcessGuid", "SourceProcessGUID", "SourceProcessGuid"):
        if value := event.fields.get(name):
            return str(value)
    return ""


class ProcessTree:
    def __init__(self) -> None:
        self.processes: dict[str, Process] = {}
        self._children: dict[str, list[str]] = defaultdict(list)

    def add(self, event: Event) -> None:
        fields = event.fields
        if "sysmon" not in str(fields.get("Channel", "")).lower() or fields.get("EventID") != 1:
            return
        key = process_id(event)
        if not key or key in self.processes:
            return
        parent = str(fields.get("ParentProcessGuid") or "")
        name = str(fields.get("Image", "")).replace("/", "\\").rsplit("\\", 1)[-1]
        command = str(fields.get("CommandLine") or "")
        self.processes[key] = Process(key, parent, name, command, event.line, event)
        self._children[parent].append(key)

    def _root(self, key: str) -> str:
        """Climb to the first ancestor that is not a shared Windows launcher."""
        seen = {key}
        while True:
            parent = self.processes[key].parent
            # Real logs contain processes that list themselves as their own parent.
            if parent in seen or parent not in self.processes:
                return key
            if self.processes[parent].name.lower() in LAUNCHERS:
                return key
            seen.add(parent)
            key = parent

    def families(self, suspicious: Iterable[str]) -> list[Family]:
        """Group suspicious processes with their relatives, earliest family first."""
        families: dict[str, Family] = {}
        for key in suspicious:
            if key not in self.processes:
                continue
            root = self._root(key)
            if root not in families:
                families[root] = Family(root, self._descendants(root))
            families[root].flagged.add(key)
        return sorted(families.values(), key=lambda family: family.members[0].line)

    def _descendants(self, root: str) -> list[Process]:
        if self.processes[root].name.lower() in LAUNCHERS:
            return [self.processes[root]]
        seen, todo = {root}, [root]
        while todo:
            for child in self._children[todo.pop()]:
                if child not in seen:
                    seen.add(child)
                    todo.append(child)
        return sorted((self.processes[key] for key in seen), key=lambda p: p.line)
