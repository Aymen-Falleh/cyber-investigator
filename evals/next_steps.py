"""Hide half of a report's steps, and its whole group. Can the rest be suggested?

Run from the backend folder: uv run python ../evals/next_steps.py PATH_TO_ATTACK_JSON
"""

import hashlib
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

from cyberinv.knowledge.attack import read_attack
from cyberinv.knowledge.forecast import Forecaster
from cyberinv.knowledge.ranking import GroupRanker

MIN_REPORT, GUESSES, SPLITS = 8, 10, 5


def number(text: str) -> int:
    return int(hashlib.md5(text.encode(), usedforsecurity=False).hexdigest(), 16)


def main() -> None:
    knowledge = read_attack(Path(sys.argv[1]))
    ranker = GroupRanker(knowledge)
    forecaster = Forecaster(ranker)
    table = ranker.table()
    reports: dict[tuple[str, str], set[str]] = defaultdict(set)
    for edge in ranker.edges:
        for source in edge.sources:
            reports[edge.start, source.name].add(edge.end)

    # Which half is hidden changes the score by a few points, so average several splits.
    results: dict[str, dict[str, list[tuple[float, float]]]] = {"tuning": {}, "test": {}}
    for (group, report), techniques in sorted(reports.items()):
        if len(techniques) < MIN_REPORT:
            continue
        popular = table.sum(axis=0) - table[ranker.groups.index(group)]
        by_popularity = [ranker.techniques[i] for i in np.argsort(-popular, kind="stable")]
        for split in range(SPLITS):
            mixed = sorted(techniques, key=lambda t, n=split: number(f"{n}{group}{report}{t}"))
            seen, hidden = mixed[: len(mixed) // 2], set(mixed[len(mixed) // 2 :])
            steps = forecaster.next_steps(seen, GUESSES, without_group=group)
            common = [t for t in by_popularity if t not in seen][:GUESSES]
            possible = min(GUESSES, len(hidden))
            results["test" if number(group) % 2 else "tuning"].setdefault(group, []).append(
                (
                    len(hidden & {s.technique for s in steps}) / possible,
                    len(hidden & set(common)) / possible,
                )
            )

    chance = np.random.default_rng(0)
    for name, groups in results.items():
        pairs = np.array([pair for found in groups.values() for pair in found])
        ours, baseline = pairs.mean(axis=0)
        # Reports about one group are alike, so resample whole groups.
        by_group = [np.array(found) for found in groups.values()]
        gains = []
        for _ in range(2000):
            sample = np.concatenate(
                [by_group[i] for i in chance.integers(len(by_group), size=len(by_group))]
            )
            gains.append(sample[:, 0].mean() - sample[:, 1].mean())
        low, high = np.percentile(gains, [2.5, 97.5])
        print(
            f"{name:6} {len(pairs) // SPLITS} reports, {len(groups)} groups  ours {ours:.1%}  "
            f"popular steps {baseline:.1%}  gain 95% interval {low:.1%} to {high:.1%}"
        )


if __name__ == "__main__":
    main()
