"""One file with all shared knowledge, so a new install needs no downloads and no model."""

import gzip
import json
from dataclasses import asdict
from pathlib import Path

from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source


def save(knowledge: Knowledge, path: Path) -> None:
    pages: dict[Source, int] = {}
    edges = [
        [
            e.start,
            e.kind,
            e.end,
            e.description,
            [pages.setdefault(s, len(pages)) for s in e.sources],
        ]
        for e in knowledge.edges
        if knowledge.current(e.start) in knowledge.nodes
        and knowledge.current(e.end) in knowledge.nodes
    ]
    data = {
        "version": knowledge.version,
        "nodes": [asdict(node) for node in knowledge.nodes.values()],
        "sources": [[s.name, s.title, s.url] for s in pages],
        "edges": edges,
        "renamed": knowledge.renamed,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    # No date inside, so the same knowledge always gives the same file.
    path.write_bytes(gzip.compress(text.encode(), 9, mtime=0))


def read(path: Path) -> Knowledge:
    data = json.loads(gzip.decompress(path.read_bytes()))
    sources = [Source(*fields) for fields in data["sources"]]
    nodes = (Node(**{**n, "aliases": tuple(n["aliases"])}) for n in data["nodes"])
    return Knowledge(
        nodes={node.id: node for node in nodes},
        edges=[
            Edge(start, kind, end, text, tuple(sources[i] for i in cited))
            for start, kind, end, text, cited in data["edges"]
        ],
        version=data["version"],
        renamed=data["renamed"],
    )
