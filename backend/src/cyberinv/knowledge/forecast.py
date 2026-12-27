"""Suggest steps to check for next, given the steps already seen.

Two signals are averaged: what similar groups are known to do, and which techniques are
reported together. These are things worth checking, not a prediction of what will happen.
"""

from collections.abc import Iterable
from dataclasses import dataclass

import numpy as np
import numpy.typing as npt

from cyberinv.knowledge.ranking import GroupRanker

Vector = npt.NDArray[np.float32]


@dataclass(frozen=True, slots=True)
class NextStep:
    technique: str
    score: float  # 0 to 1, only useful for ordering
    groups: tuple[str, ...]  # most similar groups known to use it
    seen_with: tuple[str, ...]  # observed techniques it is most often reported with


def _unit_rows(table: Vector) -> Vector:
    lengths = np.linalg.norm(table, axis=1, keepdims=True)
    return (table / np.maximum(lengths, 1e-9)).astype(np.float32)


def _scaled(values: Vector) -> Vector:
    top = float(values.max(initial=0.0))
    return values / top if top > 0 else values


class Forecaster:
    def __init__(self, ranker: GroupRanker) -> None:
        self._ranker = ranker

    def next_steps(
        self, evidence: Iterable[str], limit: int = 10, without_group: str | None = None
    ) -> list[NextStep]:
        """`without_group` hides a whole group, for evaluation only."""
        ranker = self._ranker
        column = {name: i for i, name in enumerate(ranker.techniques)}
        seen = sorted({column[t] for t in evidence if t in column})
        if not seen:
            return []
        table = ranker.table()
        if without_group is not None:
            table[ranker.groups.index(without_group)] = 0

        active = int((table.sum(axis=1) > 0).sum())
        rarity = np.log((active + 1) / (table.sum(axis=0) + 1))
        wanted = np.zeros(len(column), dtype=np.float32)
        wanted[seen] = rarity[seen]
        likeness = _unit_rows(table * rarity) @ (wanted / max(float(np.linalg.norm(wanted)), 1e-9))
        by_groups = (likeness**2) @ table

        together = _unit_rows(table.T)
        pairs = together @ together[seen].T
        score = (_scaled(by_groups) + _scaled(pairs.sum(axis=1))) / 2
        score[seen] = -1

        steps = []
        for i in np.argsort(-score, kind="stable")[:limit]:
            if score[i] <= 0:
                break
            users = np.where(table[:, i] > 0, likeness, 0)
            steps.append(
                NextStep(
                    technique=ranker.techniques[i],
                    score=float(score[i]),
                    groups=tuple(ranker.groups[g] for g in np.argsort(-users)[:3] if users[g] > 0),
                    seen_with=tuple(
                        ranker.techniques[seen[j]]
                        for j in np.argsort(-pairs[i])[:3]
                        if pairs[i][j] > 0
                    ),
                )
            )
        return steps
