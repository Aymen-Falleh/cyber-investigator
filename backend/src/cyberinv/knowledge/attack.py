"""Read MITRE ATT&CK (STIX) into plain nodes and edges.

Each edge keeps the reports it came from. That gives every claim a source, and lets the
evaluation hide one report at a time.
"""

import gzip
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CITATION = re.compile(r"\s*\(Citation: [^)]*\)")
MARKUP = re.compile(r"\[([^\]]+)\]\((?:https?:)?[^)]*\)")

KINDS = {
    "intrusion-set": "Group",
    "campaign": "Campaign",
    "attack-pattern": "Technique",
    "malware": "Software",
    "tool": "Software",
    "course-of-action": "Mitigation",
    "x-mitre-tactic": "Tactic",
}
EDGES = {
    "uses": "USES",
    "mitigates": "MITIGATES",
    "subtechnique-of": "PART_OF",
    "attributed-to": "ATTRIBUTED_TO",
}


@dataclass(frozen=True, slots=True)
class Source:
    name: str
    title: str = ""
    url: str = ""


@dataclass(frozen=True, slots=True)
class Node:
    id: str  # the public ATT&CK id, such as G0016 or T1059.001
    kind: str
    name: str
    description: str = ""
    aliases: tuple[str, ...] = ()
    url: str = ""
    extra: dict[str, Any] = field(default_factory=dict, compare=False)


@dataclass(frozen=True, slots=True)
class Edge:
    start: str
    kind: str
    end: str
    description: str = ""
    sources: tuple[Source, ...] = ()


@dataclass(slots=True)
class Knowledge:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    version: str = ""
    renamed: dict[str, str] = field(default_factory=dict)  # retired id -> its replacement

    def current(self, key: str) -> str:
        """Follow retired ids to the one in use. Older rules and reports still cite them."""
        seen = set()
        while key in self.renamed and key not in seen:
            seen.add(key)
            key = self.renamed[key]
        return key

    def of_kind(self, kind: str) -> list[Node]:
        return [node for node in self.nodes.values() if node.kind == kind]


def plain(text: str) -> str:
    """Drop citation marks, link addresses and code tags, and keep the words."""
    text = MARKUP.sub(r"\1", CITATION.sub("", text))
    return re.sub(r"</?code>", "", text).strip()


def _sources(item: dict[str, Any]) -> tuple[Source, ...]:
    return tuple(
        Source(ref["source_name"], ref.get("description", ""), ref.get("url", ""))
        for ref in item.get("external_references", [])
        if ref.get("source_name") != "mitre-attack"
    )


def _renamed(objects: list[dict[str, Any]]) -> dict[str, str]:
    public = {
        item["id"]: ref["external_id"]
        for item in objects
        for ref in item.get("external_references", [])
        if ref.get("source_name") == "mitre-attack" and "external_id" in ref
    }
    return {
        public[item["source_ref"]]: public[item["target_ref"]]
        for item in objects
        if item.get("relationship_type") == "revoked-by"
        and item["source_ref"] in public
        and item["target_ref"] in public
        and public[item["source_ref"]] != public[item["target_ref"]]
    }


def read_attack(path: Path) -> Knowledge:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as file:
        objects = json.load(file)["objects"]
    live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]

    knowledge = Knowledge(renamed=_renamed(objects))
    public: dict[str, str] = {}
    tactics: dict[str, str] = {}
    for item in live:
        if item["type"] == "x-mitre-collection":
            knowledge.version = str(item.get("x_mitre_version", ""))
        if (kind := KINDS.get(item["type"])) is None:
            continue
        ref = next(r for r in item["external_references"] if r["source_name"] == "mitre-attack")
        key = public[item["id"]] = ref["external_id"]
        names = item.get("aliases") or item.get("x_mitre_aliases") or []
        knowledge.nodes[key] = Node(
            id=key,
            kind=kind,
            name=item["name"],
            description=plain(item.get("description", "")),
            aliases=tuple(n for n in names if n != item["name"]),
            url=ref.get("url", ""),
        )
        if kind == "Tactic":
            tactics[item["x_mitre_shortname"]] = key

    for item in live:
        if item["type"] == "attack-pattern":
            for phase in item.get("kill_chain_phases", []):
                if tactic := tactics.get(phase["phase_name"]):
                    knowledge.edges.append(Edge(public[item["id"]], "SERVES", tactic))
        elif item["type"] == "relationship" and (kind := EDGES.get(item["relationship_type"])):
            start, end = public.get(item["source_ref"]), public.get(item["target_ref"])
            if start and end:
                text = plain(item.get("description", ""))
                knowledge.edges.append(Edge(start, kind, end, text, _sources(item)))
    return knowledge
