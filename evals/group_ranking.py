"""Hide one threat report, then see whether its techniques still lead to the right group.

Run from the backend folder: uv run python ../evals/group_ranking.py PATH_TO_ATTACK_JSON
"""

import hashlib
import sys
from collections import defaultdict
from pathlib import Path

from cyberinv.knowledge.attack import read_attack
from cyberinv.knowledge.ranking import GroupRanker

MIN_REPORT, MIN_REMAINING = 6, 5


def main() -> None:
    knowledge = read_attack(Path(sys.argv[1]))
    ranker = GroupRanker(knowledge)
    reports: dict[tuple[str, str], set[str]] = defaultdict(set)
    sources: dict[str, dict[str, set[str]]] = defaultdict(dict)
    for edge in ranker.edges:
        names = {s.name for s in edge.sources}
        sources[edge.start].setdefault(edge.end, set()).update(names)
        for name in names:
            reports[edge.start, name].add(edge.end)

    ranks: dict[str, list[int]] = {"tuning": [], "test": []}
    for (group, report), techniques in sorted(reports.items()):
        remaining = sum(bool(names - {report}) for names in sources[group].values())
        if len(techniques) < MIN_REPORT or remaining < MIN_REMAINING:
            continue
        # Split by group, so no group appears in both sets.
        odd = int(hashlib.md5(group.encode(), usedforsecurity=False).hexdigest(), 16) % 2
        order = [m.group for m in ranker.rank(techniques, without_source=report)]
        rank = order.index(group) + 1 if group in order else len(ranker.groups)
        ranks["test" if odd else "tuning"].append(rank)

    print(f"ATT&CK {knowledge.version}, {len(ranker.groups)} groups")
    for name, found in ranks.items():
        shares = "  ".join(
            f"top {k}: {sum(r <= k for r in found) / len(found):.1%}" for k in (1, 3, 5, 10)
        )
        print(f"{name:6} {len(found)} reports  {shares}")


if __name__ == "__main__":
    main()
