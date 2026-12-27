"""Write a case file for the 3D map from a log and the findings in it.

Run: python -m cyberinv.export_case LOG RULES_ZIP OUT_DIR NAME
Every event becomes one point of light, so points are stored as compact binary:
4 bytes each: host (1), flagged (1), and position in time from 0 to 65535 (2).
"""

import io
import json
import struct
import sys
import zipfile
from collections import Counter
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from cyberinv.detect.processes import ProcessTree, process_id
from cyberinv.detect.sigma import SigmaDetector, SigmaHit, own_rules
from cyberinv.intake.events import Event, read_events
from cyberinv.intake.redact import Redactor

SERIOUS = {"high", "critical"}


def open_log(path: Path) -> Iterator[Event]:
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive, archive.open(archive.namelist()[0]) as file:
            yield from read_events(io.TextIOWrapper(file, "utf-8", "replace"))
    else:
        with path.open(encoding="utf-8", errors="replace") as file:
            yield from read_events(file)


def export(log: Path, rules: Path, out: Path, name: str) -> dict[str, Any]:
    with zipfile.ZipFile(rules) as archive:
        documents = [
            archive.read(n).decode()
            for n in archive.namelist()
            if n.endswith(".yml") and "/windows/" in n
        ]
    detector = SigmaDetector([*documents, *own_rules()])
    tree, redactor = ProcessTree(), Redactor()
    times: list[datetime] = []
    hosts: list[str] = []
    hits: list[SigmaHit] = []

    def watched() -> Iterator[Event]:
        for event in open_log(log):
            redactor.learn(event)
            tree.add(event)
            times.append(event.time or (times[-1] if times else datetime.min))
            hosts.append(event.host)
            yield event

    hits = list(detector.detect(watched()))
    order = {host: i for i, (host, _) in enumerate(Counter(hosts).most_common(255))}
    start, end = min(times), max(times)
    span = max((end - start).total_seconds(), 1e-6)

    def place(moment: datetime) -> float:
        return (moment - start).total_seconds() / span

    # Events are read in order without gaps, so list position matches only via their line.
    flagged = {hit.event.line: 2 if hit.rule.level in SERIOUS else 1 for hit in hits}
    points = bytearray()
    for line, (moment, host) in enumerate(zip(times, hosts, strict=True), start=1):
        level = flagged.get(line, 0)
        points += struct.pack("<BBH", order.get(host, 255), level, round(place(moment) * 65535))

    suspicious = [process_id(h.event) for h in hits if h.rule.level in SERIOUS]
    families = []
    for family in tree.families(suspicious):
        members = family.members
        families.append(
            {
                "root": family.root,
                "processes": [
                    {
                        "id": p.id,
                        "parent": p.parent,
                        "name": p.name,
                        "command": redactor.text(p.command)[:300],
                        "line": p.line,
                        "at": round(place(p.event.time or start), 5),
                        "host": order.get(p.event.host, 255),
                        "flagged": p.id in family.flagged,
                    }
                    for p in members
                ],
            }
        )

    findings: dict[str, dict[str, Any]] = {}
    for hit in hits:
        found = findings.setdefault(
            hit.rule.id,
            {
                "title": hit.rule.title,
                "level": hit.rule.level,
                "techniques": hit.rule.techniques,
                "why": hit.rule.description,
                "references": hit.rule.references,
                "author": hit.rule.author,
                "at": round(place(hit.event.time or start), 5),
                "host": order.get(hit.event.host, 255),
                "process": process_id(hit.event),
                "count": 0,
                "lines": [],
            },
        )
        found["count"] += 1
        if len(found["lines"]) < 20:
            found["lines"].append(hit.event.line)

    case = {
        "name": name,
        "events": len(times),
        "flaggedEvents": len(flagged),
        "start": start.isoformat(),
        "end": end.isoformat(),
        "hosts": [redactor.text(host) for host in order],
        "families": families,
        "findings": sorted(findings.values(), key=lambda f: f["at"]),
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{name}.json").write_text(json.dumps(case, ensure_ascii=False))
    (out / f"{name}.bin").write_bytes(points)
    return case


if __name__ == "__main__":
    result = export(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
    print({k: v if not isinstance(v, list) else len(v) for k, v in result.items()})
