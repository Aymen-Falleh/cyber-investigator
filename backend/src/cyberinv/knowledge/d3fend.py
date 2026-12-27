"""Read MITRE D3FEND: defensive methods, linked to attacks through what both touch.

D3FEND does not say "this stops that". It says a defence analyses or blocks some kind of thing
(a file, a process start) and an attack uses or changes it. Meeting on the same thing is the
link, so each edge explains itself in one sentence.
"""

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source

ATTACK_ID = re.compile(r"^d3f:(T\d{4}(?:\.\d{3})?)$")
LEVELS_UP = 2
PAGE = "https://d3fend.mitre.org/technique/{}/"
# Links that describe the entry itself instead of something it touches.
ABOUT_ITSELF = {
    "d3f:enables", "d3f:kb-reference", "d3f:d3fend-id", "d3f:attack-id", "d3f:definition",
    "d3f:kb-article", "d3f:synonym", "d3f:todo", "d3f:comment", "d3f:display-order",
}  # fmt: skip


def _ids(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [item["@id"] for item in items if isinstance(item, dict) and "@id" in item]


def _touches(item: dict[str, Any]) -> list[tuple[str, str]]:
    """Pairs of (verb, thing), such as ("modifies", "d3f:FileSystemMetadata")."""
    return [
        (name.removeprefix("d3f:").replace("-", " "), target)
        for name, value in item.items()
        if name.startswith("d3f:") and name not in ABOUT_ITSELF
        for target in _ids(value)
        if target.startswith("d3f:")
    ]


def read_d3fend(path: Path) -> Knowledge:
    items = {item["@id"]: item for item in json.loads(path.read_text(encoding="utf-8"))["@graph"]}

    def label(key: str) -> str:
        found = items.get(key, {}).get("rdfs:label", key.removeprefix("d3f:"))
        return str(found[0] if isinstance(found, list) else found)

    def text(value: Any) -> str:
        return str(value[0] if isinstance(value, list) else value or "")

    def kinds_of(key: str) -> list[str]:
        """The thing and what it is a kind of: a defence for files also covers a script file."""
        found = [key]
        for level in range(LEVELS_UP):
            if level >= len(found):
                break
            above = _ids(items.get(found[level], {}).get("rdfs:subClassOf"))
            found += [p for p in above if p.startswith("d3f:") and p not in found]
        return found

    knowledge = Knowledge()
    guards: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for key, item in items.items():
        if "d3f:d3fend-id" not in item or ATTACK_ID.match(key):
            continue
        knowledge.nodes[text(item["d3f:d3fend-id"])] = Node(
            id=text(item["d3f:d3fend-id"]),
            kind="Defence",
            name=label(key),
            description=text(item.get("d3f:definition")),
            url=PAGE.format(key),
        )
        for verb, thing in _touches(item):
            guards[thing].append((text(item["d3f:d3fend-id"]), verb))

    for key, item in items.items():
        if (match := ATTACK_ID.match(key)) is None:
            continue
        for verb, thing in _touches(item):
            for kind in kinds_of(thing):
                for defence, action in guards.get(kind, ()):
                    node = knowledge.nodes[defence]
                    how = f"{node.name} {action} {label(kind).lower()}, which this method {verb}."
                    source = Source("D3FEND", f"{node.name}, MITRE D3FEND", node.url)
                    knowledge.edges.append(Edge(defence, "COUNTERS", match[1], how, (source,)))
    # Two thirds of the entries are general terms such as "Mode" that defend against nothing.
    useful = {edge.start for edge in knowledge.edges}
    knowledge.nodes = {key: node for key, node in knowledge.nodes.items() if key in useful}
    return knowledge
