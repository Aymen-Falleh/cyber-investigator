"""Rank known groups by how well their documented techniques fit the evidence.

Rare techniques count for more than common ones such as PowerShell. The result is a
shortlist of groups the evidence *resembles*. It is not proof of who was responsible.
"""

from collections.abc import Iterable
from dataclasses import dataclass

import numpy as np
import numpy.typing as npt

from cyberinv.knowledge.attack import Edge, Knowledge

Vector = npt.NDArray[np.float32]


@dataclass(frozen=True, slots=True)
class Match:
    group: str
    score: float  # cosine similarity, 0 to 1
    shared: tuple[str, ...]  # rarest first
    unmatched: tuple[str, ...]  # seen in the evidence, not documented for this group


class GroupRanker:
    def __init__(self, knowledge: Knowledge) -> None:
        self.groups = sorted(node.id for node in knowledge.of_kind("Group"))
        self.techniques = sorted(node.id for node in knowledge.of_kind("Technique"))
        self._row = {name: i for i, name in enumerate(self.groups)}
        self._column = {name: i for i, name in enumerate(self.techniques)}
        self.edges: list[Edge] = [
            edge
            for edge in knowledge.edges
            if edge.kind == "USES" and edge.start in self._row and edge.end in self._column
        ]

    def table(self, without_source: str | None = None) -> Vector:
        table = np.zeros((len(self.groups), len(self.techniques)), dtype=np.float32)
        for edge in self.edges:
            if without_source is not None and all(s.name == without_source for s in edge.sources):
                continue
            table[self._row[edge.start], self._column[edge.end]] = 1
        return table

    def rank(self, evidence: Iterable[str], without_source: str | None = None) -> list[Match]:
        """Best match first. `without_source` hides one report, for evaluation only."""
        seen = sorted(set(evidence) & self._column.keys())
        if not seen:
            return []
        table = self.table(without_source)
        rarity = np.log((len(self.groups) + 1) / (table.sum(axis=0) + 1))
        query = np.zeros(len(self.techniques), dtype=np.float32)
        query[[self._column[t] for t in seen]] = 1
        profiles, wanted = table * rarity, query * rarity
        lengths = np.linalg.norm(profiles, axis=1) * np.linalg.norm(wanted)
        scores = profiles @ wanted / np.maximum(lengths, 1e-9)

        by_rarity = sorted(seen, key=lambda t: (-float(rarity[self._column[t]]), t))
        matches = []
        for row in np.argsort(-scores, kind="stable"):
            if scores[row] <= 0:
                break
            has = [bool(table[row, self._column[t]]) for t in by_rarity]
            matches.append(
                Match(
                    self.groups[row],
                    float(scores[row]),
                    tuple(t for t, known in zip(by_rarity, has, strict=True) if known),
                    tuple(t for t, known in zip(by_rarity, has, strict=True) if not known),
                )
            )
        return matches
