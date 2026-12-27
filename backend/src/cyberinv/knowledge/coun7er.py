"""Read COUN7ER by CISA: how to remove an intruder, step by step, for each attack technique."""

import json
import re
from pathlib import Path

from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source

PAGE = "https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/{}"
MAX_STEPS = 8
LINK = re.compile(r"<?https?://\S+>?")


def _section(text: str, name: str) -> str:
    found = re.search(rf"(?ms)^## {name}\s*$(.*?)(?=^## |\Z)", text)
    return found[1].strip() if found else ""


def _plain(text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)  # keep the words of a link
    return " ".join(LINK.sub("", re.sub(r"[*`]|^\s*(?:-|\d+\.)?\s+", "", text)).split())


def _bullets(text: str) -> list[str]:
    lines = (_plain(line) for line in text.splitlines() if re.match(r"\s*(?:[-*]|\d+\.)\s", line))
    return [line for line in lines if len(line) > 20]


def _steps(guidance: str) -> list[str]:
    """One step per heading with its first instruction, or the plain list when it has none."""
    parts = re.split(r"(?m)^#{3,4} (.+)$", guidance)
    steps = []
    for title, body in zip(parts[1::2], parts[2::2], strict=True):
        first = next(iter(_bullets(body)), "") or _plain(body.strip().split("\n\n")[0])
        if first:
            steps.append(f"{_plain(title).rstrip('.:')}: {first}")
    return (steps or _bullets(guidance))[:MAX_STEPS]


def read_coun7er(path: Path) -> Knowledge:
    knowledge = Knowledge()
    for item in json.loads(path.read_text(encoding="utf-8"))["items"]:
        if item["revoked"] or item["deprecated"]:
            continue
        text, key, name = item["content"], item["id"], item["name"].strip()
        outcome = _plain(_section(text, "Intended Outcome"))
        risks = _section(text, "Risks")
        node = Node(
            id=key,
            kind="Countermeasure",
            name=name,
            description=outcome,
            url=PAGE.format(key),
            extra={
                "actions": [a.strip() for a in (item["subtype"] or "Enable").split(",")],
                "steps": _steps(_section(text, "Guidance")),
                "risk": next(iter(_bullets(risks)), "") or _plain(risks.split("\n\n")[0]),
            },
        )
        knowledge.nodes[key] = node
        source = Source("COUN7ER", f"{name}, CISA", node.url)
        for technique in item["techniques"]:
            knowledge.edges.append(Edge(key, "EVICTS", technique["tech_id"], outcome, (source,)))
    return knowledge
