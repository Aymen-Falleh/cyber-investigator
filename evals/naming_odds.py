"""How often is the best match the right group, given how far it leads the second?

"noisy" adds as many common techniques as real ones, because detection rules also over-report.
Run from the backend folder: uv run python ../evals/naming_odds.py PATH_TO_ATTACK_JSON
"""

import hashlib
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

from cyberinv.knowledge.attack import read_attack
from cyberinv.knowledge.ranking import MIN_EVIDENCE, GroupRanker, lead

MIN_REMAINING = 5
BANDS = ((1.0, 1.1), (1.1, 1.25), (1.25, 1.5), (1.5, float("inf")))


def main() -> None:
    ranker = GroupRanker(read_attack(Path(sys.argv[1])))
    reports: dict[tuple[str, str], set[str]] = defaultdict(set)
    sources: dict[str, dict[str, set[str]]] = defaultdict(dict)
    for edge in ranker.edges:
        names = {s.name for s in edge.sources}
        sources[edge.start].setdefault(edge.end, set()).update(names)
        for name in names:
            reports[edge.start, name].add(edge.end)

    chance = np.random.default_rng(1)
    popular = ranker.table().sum(axis=0).astype(float)
    popular /= popular.sum()
    found: dict[tuple[str, str], list[tuple[float, bool]]] = defaultdict(list)
    for (group, report), techniques in sorted(reports.items()):
        remaining = sum(bool(names - {report}) for names in sources[group].values())
        if len(techniques) < MIN_EVIDENCE or remaining < MIN_REMAINING:
            continue
        odd = int(hashlib.md5(group.encode(), usedforsecurity=False).hexdigest(), 16) % 2
        extra = chance.choice(ranker.techniques, size=len(techniques), p=popular)
        for kind, evidence in (("clean", techniques), ("noisy", techniques | set(extra))):
            matches = ranker.rank(evidence, without_source=report)
            found["test" if odd else "tuning", kind].append(
                (lead(matches), matches[0].group == group)
            )
    for (part, kind), results in sorted(found.items()):
        print(f"{part} {kind}, {len(results)} reports")
        for low, high in BANDS:
            right = [ok for ahead, ok in results if low <= ahead < high]
            if right:
                print(f"  lead {low}-{high}: right {np.mean(right):.0%} of {len(right)}")


if __name__ == "__main__":
    main()
