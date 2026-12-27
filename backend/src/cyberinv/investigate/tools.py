"""What the investigator can look up. Every tool only reads.

Each result has a short text for the model, the links it confirmed for the 3D scene, and
the sources that later claims may cite.
"""

from collections.abc import Callable
from dataclasses import dataclass, field

from cyberinv.investigate.board import Board
from cyberinv.knowledge.attack import Knowledge
from cyberinv.knowledge.forecast import Forecaster
from cyberinv.knowledge.queries import Graph
from cyberinv.knowledge.ranking import GroupRanker, Match

ATTACK = "https://attack.mitre.org"
SHORT = 220


def brief(text: str, limit: int = SHORT) -> str:
    """One readable line, cut at a word."""
    line = " ".join(text.split())
    return line if len(line) <= limit else line[:limit].rsplit(" ", 1)[0] + " …"


@dataclass(slots=True)
class Result:
    found: str
    links: list[tuple[str, str]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Library:
    """Shared knowledge, loaded once when the app starts."""

    knowledge: Knowledge
    graph: Graph
    ranker: GroupRanker
    forecaster: Forecaster
    names: dict[str, str]

    @classmethod
    def open(cls, knowledge: Knowledge, graph: Graph) -> "Library":
        ranker = GroupRanker(knowledge)
        names = {
            name: node.id
            for node in knowledge.nodes.values()
            if node.kind in ("Group", "Software", "Campaign")
            for name in (node.name, *node.aliases)
            if len(name) >= 4
        }
        return cls(knowledge, graph, ranker, Forecaster(ranker), names)

    def name(self, key: str) -> str:
        node = self.knowledge.nodes.get(key)
        return node.name if node else key


class Tools:
    def __init__(self, board: Board, library: Library) -> None:
        self.board, self.library = board, library
        current = library.knowledge.current
        self.techniques = list(dict.fromkeys(current(t) for t in board.case.techniques))
        self.matches: list[Match] = library.ranker.rank(self.techniques)
        self.menu: dict[str, Callable[[str], Result]] = {
            "compare_group": self.compare_group,
            "search_knowledge": self.search_knowledge,
            "next_steps": lambda _: self.next_steps(),
            "defences": lambda _: self.defences(),
            "repair": lambda _: self.repair(),
        }

    def _clues_of(self, technique: str) -> list[str]:
        current = self.library.knowledge.current
        return [
            c.id for c in self.board.case.clues if technique in {current(t) for t in c.techniques}
        ]

    def _page(self, key: str, quote: str = "") -> str:
        node = self.library.knowledge.nodes[key]
        return self.board.cite(f"{node.name} ({key})", node.url, {key}, brief(quote)).id

    def compare_group(self, target: str) -> Result:
        """How a group is linked to each observed step, directly or through its tools."""
        if target not in self.library.ranker.groups:
            return Result(f"{target} is not a known group id.")
        rows = self.library.graph.paths(target, self.techniques)
        result = Result("", [], [])
        direct, through, missing = [], [], []
        for row in rows:
            technique = row["technique"]
            if row["direct"]:
                urls = row["direct"]["urls"] or [f"{ATTACK}/groups/{target}/"]
                titles = row["direct"]["titles"] or [self.library.name(target)]
                how = brief(row["direct"]["how"] or "")
                source = self.board.cite(titles[0], urls[0], {target, technique}, how)
                direct.append(f"{technique} {row['name']} [{source.id}]: {how}")
                result.sources.append(source.id)
                result.links.append((target, technique))
            elif row["through"]:
                tool = row["through"][0]
                urls = tool["urls"] or [f"{ATTACK}/software/{tool['id']}/"]
                source = self.board.cite(
                    f"{tool['name']} used by {self.library.name(target)}",
                    urls[0],
                    {target, tool["id"], technique},
                    brief(tool["how"] or ""),
                )
                through.append(f"{technique} {row['name']} through {tool['name']} [{source.id}]")
                result.sources.append(source.id)
                result.links += [(target, tool["id"]), (tool["id"], technique)]
            else:
                missing.append(f"{technique} {row['name']}")
                continue
            result.links += [(technique, clue) for clue in self._clues_of(technique)[:3]]
        result.found = (
            f"{self.library.name(target)} ({target}): {len(direct)} of {len(rows)} observed steps "
            f"are documented for it, {len(through)} more only through its tools.\n"
            f"Documented: {'; '.join(direct[:8]) or 'none'}\n"
            f"Through tools: {'; '.join(through[:5]) or 'none'}\n"
            f"Not documented: {'; '.join(missing[:12]) or 'none'}"
        )
        return result

    def search_knowledge(self, target: str) -> Result:
        """Look something up by name or words: a tool, a method, a weakness, a vulnerability."""
        rows = self.library.graph.search(target, limit=5)
        result = Result("Nothing found." if not rows else "")
        lines = []
        for row in rows:
            source = self.board.cite(
                f"{row['name']} ({row['id']})", row["url"], {row["id"]}, brief(row["description"])
            )
            result.sources.append(source.id)
            lines.append(f"[{source.id}] {row['kind']} {row['id']} {row['name']}: {source.quote}")
        result.found = "\n".join(lines) or result.found
        return result

    def next_steps(self) -> Result:
        """Steps worth checking for, given what was seen."""
        result, lines = Result("No suggestion."), []
        for step in self.library.forecaster.next_steps(self.techniques, limit=6):
            node = self.library.knowledge.nodes[step.technique]
            source = self._page(step.technique, node.description)
            self.board.facts[source] |= set(step.groups)
            result.sources.append(source)
            result.links += [(seen, step.technique) for seen in step.seen_with]
            groups = ", ".join(self.library.name(g) for g in step.groups)
            lines.append(f"[{source}] {step.technique} {node.name} (used by {groups})")
        result.found = "\n".join(lines) or result.found
        return result

    def defences(self) -> Result:
        """Published defences that block the most of the observed steps."""
        result, lines = Result("No published defence found."), []
        for row in self.library.graph.best_defences(self.techniques, limit=6):
            blocks = [b["technique"] for b in row["blocks"]]
            hows = [
                f"for {b['name']}: {brief(b['how'], 150)}" for b in row["blocks"][:3] if b["how"]
            ]
            how = " | ".join(hows) or brief(row["description"])
            source = self.board.cite(f"{row['name']} ({row['id']})", row["url"], {row["id"]}, how)
            self.board.facts[source.id] |= set(blocks)
            result.sources.append(source.id)
            result.links += [(row["id"], block) for block in blocks]
            lines.append(
                f"[{source.id}] {row['name']} blocks {row['covers']} steps "
                f"({', '.join(blocks[:5])}): {how}"
            )
        result.found = "\n".join(lines) or result.found
        return result

    def repair(self) -> Result:
        """How the weaknesses that were probed or used are fixed."""
        result, lines = Result("No specific weakness was identified in this log."), []
        for row in self.library.graph.repair(self.board.case.weaknesses):
            fixes = [brief(fix) for fix in (row["fixes"] or [])[:4]]
            source = self.board.cite(
                f"{row['name']} ({row['id']})", row["url"], {row["id"]}, " ".join(fixes)
            )
            result.sources.append(source.id)
            lines.append(f"[{source.id}] {row['id']} {row['name']}. Fixes: {' | '.join(fixes)}")
            for attack in row["attacks"][:1]:
                page = self.board.cite(
                    f"{attack['name']} ({attack['id']})", attack["url"], {attack["id"], row["id"]}
                )
                result.sources.append(page.id)
                result.links.append((attack["id"], row["id"]))
        result.found = "\n".join(lines) or result.found
        return result
