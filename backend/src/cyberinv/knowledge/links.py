"""Replace links to pages that no longer exist. `evals/links.py` finds them."""

from dataclasses import replace

from cyberinv.knowledge.attack import Knowledge, Source


def mend(knowledge: Knowledge, moved: dict[str, str]) -> int:
    """`moved` gives the archived copy of a page that is gone, or nothing when there is none.

    Without a copy the reader is sent to the official page of the group, tool or defence, because
    the same sentence stands there. Returns the number of links that changed.
    """
    changed = 0
    for number, edge in enumerate(knowledge.edges):
        if not any(source.url in moved for source in edge.sources):
            continue
        kept = []
        for source in edge.sources:
            if source.url not in moved:
                kept.append(source)
            elif copy := moved[source.url]:
                kept.append(replace(source, url=copy))
            changed += source.url in moved
        start = knowledge.nodes.get(edge.start)
        if not kept and start:
            kept = [Source(start.name, start.name, start.url)]
        knowledge.edges[number] = replace(edge, sources=tuple(kept))
    return changed
