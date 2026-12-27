"""What the investigator can look up. Every tool only reads.

Each result has a short text for the model, the links it confirmed for the 3D scene, and
the sources that later claims may cite.
"""

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from cyberinv.investigate.board import Board
from cyberinv.investigate.repairs import FIXES
from cyberinv.investigate.story import Phase, Remedy, Repair
from cyberinv.investigate.web import Page, Web
from cyberinv.knowledge.attack import Knowledge
from cyberinv.knowledge.forecast import Forecaster
from cyberinv.knowledge.queries import Graph
from cyberinv.knowledge.ranking import GroupRanker, Match

ATTACK = "https://attack.mitre.org"
SHORT = 220
CALLED = ("Technique", "Weakness", "Group", "Software", "AttackPattern", "Campaign")
LONG = 480  # enough of a page to answer a question from it
REPORT_SITES = ("thedfirreport.com", "cisa.gov/news-events/cybersecurity-advisories")
PER_PHASE = 3
TOO_GENERAL = ("T1059", "T1587", "T1588")  # says nothing about what happened
SAYS = {"strong": 3.0, "medium": 1.0, "weak": 0.0}
ORDER_OF_WORK = ("contain", "remove", "reset", "strengthen")
# Advice for products that most readers do not have. Shown only when the log mentions them.
PRODUCTS = re.compile(
    r"Cisco|Citrix|Exchange|Microsoft 365|Entra|Kubernetes|Hyper-V|Federat|Mailbox|Email|PLIST|"
    r"Apple|Tenant|SYSVOL|FSMO|gMSA|PI Web|Cloud|VNC|Intune|Azure|Smart Card|Trust|LDAP|"
    r"Web Shell|Domain Controller|Active Directory|Boundary|Global Catalog|Remote Desktop"
)
WINDOWS_ONLY = re.compile(
    r"adminCount|Domain Admin|Microsoft|MSXSL|krbtgt|Endpoints? from Network|"
    r"Access Control Lists|Administrator Permissions|Local Administrator|Conditional Access|"
    r"Windows|PowerShell|Registry|Group Policy|Defender|LSA|NTLM|Kerberos"
)
WINDOWS = re.compile(r"windows|powershell|\.exe\b|HK(?:LM|CU|U)\\", re.I)
STOLEN = ("T1003", "T1056", "T1110", "T1552", "T1555", "T1557")  # passwords or keys were taken
PHASES: dict[str, Phase] = {"Eliminate": "remove", "Refresh": "reset"}
MARK = re.compile(r"<\s*/?\s*(?:log|web)\b[^>]{0,40}>", re.I)  # text must not end its own quotation


def brief(text: str, limit: int = SHORT) -> str:
    """One readable line, cut at a word."""
    line = " ".join(MARK.sub(" ", text).split())
    return line if len(line) <= limit else line[:limit].rsplit(" ", 1)[0] + " …"


def opening(text: str, limit: int = 420) -> str:
    """The first whole sentences, for a reader. Falls back to a cut when the first is too long."""
    line = " ".join(MARK.sub(" ", text).split())
    kept = ""
    for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z])", line):
        if len(kept) + len(sentence) > limit:
            break
        kept = f"{kept} {sentence}".strip()
    return kept or brief(line, limit)


@dataclass(slots=True)
class Result:
    found: str
    links: list[tuple[str, str]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


BEFORE = {"TA0042", "TA0043"}  # building up resources, and looking at the victim from outside


@dataclass(frozen=True, slots=True)
class Library:
    """Shared knowledge, loaded once when the app starts."""

    knowledge: Knowledge
    graph: Graph
    ranker: GroupRanker
    forecaster: Forecaster
    names: dict[str, str]
    asked_by: dict[str, str]  # a name people use in a question, in lower case -> its id
    repairs: dict[str, str]  # weakness -> the one we have a tested repair for, often its parent
    helps: dict[str, list[tuple[str, str]]]  # method -> (what reduces it, how)
    early: set[str]  # steps before a break-in, which leave nothing in the logs of the victim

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
        purposes: dict[str, set[str]] = {}
        for edge in knowledge.edges:
            if edge.kind == "SERVES":
                purposes.setdefault(edge.start, set()).add(edge.end)
        early = {step for step, served in purposes.items() if served <= BEFORE}
        asked_by = {
            name.lower(): node.id
            for kind in reversed(CALLED)  # the first kind wins a name that several share
            for node in knowledge.of_kind(kind)
            for name in (*node.aliases, node.name)
            if len(name) >= 5
        }
        asked_by |= {key.lower(): key for key in knowledge.nodes}
        parents = {edge.start: edge.end for edge in knowledge.edges if edge.kind == "PART_OF"}
        repairs: dict[str, str] = {}
        for key in knowledge.nodes:
            above, steps = key, 0
            while above not in FIXES and above in parents and steps < 4:
                above, steps = parents[above], steps + 1
            if above in FIXES:
                repairs[key] = above
        helps: dict[str, list[tuple[str, str]]] = {}
        for edge in knowledge.edges:
            if edge.kind == "MITIGATES" and edge.description:
                helps.setdefault(edge.end, []).append((edge.start, edge.description))
        return cls(
            knowledge, graph, ranker, Forecaster(ranker), names, asked_by, repairs, helps, early
        )

    def name(self, key: str) -> str:
        node = self.knowledge.nodes.get(key)
        return node.name if node else key


class Tools:
    def __init__(self, board: Board, library: Library, web: Web | None = None) -> None:
        self.board, self.library, self.web = board, library, web
        current = library.knowledge.current
        self.techniques = list(dict.fromkeys(current(t) for t in board.case.techniques))
        self.matches: list[Match] = library.ranker.rank(self.techniques)
        self.remedies: list[Remedy] = []
        self.menu: dict[str, Callable[[str], Result]] = {
            "compare_group": self.compare_group,
            "search_knowledge": self.search_knowledge,
            "next_steps": lambda _: self.next_steps(),
            "defences": lambda _: self.defences(),
            "repair": lambda _: self.repair(),
            "evict": lambda _: self.evict(),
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
            if passage := row.get("passage"):  # what a published report says about it
                title = passage["title"] or passage["by"]
                quote = brief(passage["text"], 300)
                report = self.board.cite(title, passage["url"], {row["id"]}, quote)
                result.sources.append(report.id)
                lines.append(f"[{report.id}] seen in {passage['by']}: {quote}")
        result.found = "\n".join(lines) or result.found
        return result

    def for_question(self, question: str) -> Result:
        """Pages to answer a question from: what it names, what it means, and what helps.

        The other search looks for the method behind something an intruder did. A question needs
        more text of fewer items, and the way to repair or prevent them.
        """
        library, words = self.library, f" {re.sub(r'[^a-z0-9.+-]+', ' ', question.lower())} "
        nodes = library.knowledge.nodes
        named = sorted((n for n in library.asked_by if f" {n} " in words), key=len, reverse=True)
        # Some methods are called just "Server" or "Tool". They count when written as a name.
        called = [
            key
            for name in named
            if (key := library.asked_by[name])
            and (nodes[key].kind != "Technique" or " " in name or nodes[key].name in question)
            and nodes[key].name != "Server"
        ]
        near = library.graph.near(question)
        found = [row["id"] for row in library.graph.search(question, limit=4)]
        result, lines = Result("Nothing found."), []

        def tell(title: str, url: str, about: set[str], text: str) -> None:
            if not text.strip():
                return
            source = self.board.cite(title, url, about, brief(text, LONG))
            if source.id not in result.sources:
                result.sources.append(source.id)
                lines.append(f"[{source.id}] {source.title}: {source.quote}")

        for place, key in enumerate(list(dict.fromkeys([*called[:3], *near, *found]))[:9]):
            node = nodes.get(key)
            if node is None:
                continue
            tell(f"{node.name} ({key})", node.url, {key}, node.description)
            if fix := FIXES.get(library.repairs.get(key, "")):
                tell(fix.title, fix.url, {key}, f"{fix.action} {' '.join(fix.steps)}")
            elif place < 4 and node.extra.get("fixes"):
                fixes = " ".join(brief(text, 230) for text in node.extra["fixes"][:2])
                tell(f"How to fix {node.name} ({key})", node.url, {key}, fixes)
            if place < 4:
                for helper, how in library.helps.get(key, [])[:3]:
                    page = nodes[helper]
                    tell(
                        f"{page.name} ({helper}), against {node.name}", page.url, {key, helper}, how
                    )
            if key in called and node.kind in ("Group", "Software", "Campaign", "Report"):
                for row in library.graph.said(key, question):
                    text = f"{node.name}: {row['text']}"
                    tell(row["title"] or node.name, row["url"], {key, row["id"]}, text)
        result.found = "\n".join(lines) or result.found
        return result

    async def search_web(self, target: str) -> Result:
        return self._pages(await self.web.research(target) if self.web else [])

    async def search_reports(self, target: str) -> Result:
        """Published reports about real incidents, from places that write them carefully."""
        if self.web is None:
            return self._pages([])
        found = [await self.web.research(target, site=site, pages=2) for site in REPORT_SITES]
        return self._pages([page for pages in found for page in pages])

    def _pages(self, pages: list[Page]) -> Result:
        """The quote is what the page says, never a search engine's summary."""
        result, lines = Result("No page with a useful answer was found."), []
        for page in dict.fromkeys(pages):
            source = self.board.cite(brief(page.title), page.url, set(), brief(page.quote, 340))
            if page.trust > 1:
                self.board.unverified.add(source.id)
            result.sources.append(source.id)
            rank = ("official", "known security source", "unverified site")[page.trust]
            lines.append(f"[{source.id}] ({rank}) {source.title}: {source.quote}")
        if lines:
            result.found = "<web>\n" + "\n".join(lines) + "\n</web>"
        return result

    def similar_cases(self) -> str:
        """The words to search for: tools seen in the log, then the clearest methods."""
        clues = [c for c in self.board.case.clues if c.weight != "weak"]
        seen = " ".join(c.sample for c in clues)
        tools = [
            name
            for name, key in self.library.names.items()
            if key.startswith("S") and re.search(rf"(?<!\w){re.escape(name)}(?:64|32)?(?!\w)", seen)
        ]
        weak = [self.library.name(w) for w in self.board.case.weaknesses[:1]]
        known = self.library.knowledge
        steps = Counter(
            known.current(t) for c in clues for t in c.techniques if not t.startswith(TOO_GENERAL)
        )
        methods = [self.library.name(t) for t, _ in steps.most_common(2)]
        return " ".join(dict.fromkeys([*weak, *tools[:2], *methods]))

    def next_steps(self) -> Result:
        """Steps worth checking for, given what was seen."""
        result = Result("No suggestion.")
        lines: list[str] = []
        for step in self.library.forecaster.next_steps(self.techniques, limit=12):
            if step.technique in self.library.early or len(lines) == 6:
                continue  # preparations happen on the intruder's own computers
            node = self.library.knowledge.nodes[step.technique]
            source = self._page(step.technique, node.description)
            self.board.facts[source] |= set(step.groups)
            result.sources.append(source)
            result.links += [(seen, step.technique) for seen in step.seen_with]
            groups = ", ".join(self.library.name(g) for g in step.groups)
            lines.append(f"[{source}] {step.technique} {node.name} (used by {groups})")
        result.found = "\n".join(lines) or result.found
        return result

    def fixes(self) -> list[Repair]:
        """Our own tested repair for every weakness that was probably used."""
        found = []
        for weakness in self.board.case.weaknesses:
            if fix := FIXES.get(weakness):
                source = self.board.cite(fix.title, fix.url, {weakness}, fix.quote)
                clues = [c for c in self.board.case.clues if c.weakness == weakness]
                proof = [c.id for c in clues if c.weight != "weak"]
                found.append(
                    Repair(
                        weakness=weakness, source=source.id, action=fix.action, why=fix.why,
                        steps=list(fix.steps), before=fix.before, after=fix.after,
                        check=fix.check, proof=proof[:4],
                    )
                )  # fmt: skip
        return found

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

    def evict(self) -> Result:
        """Official steps to throw the intruder out, a few for each phase of the clean-up."""
        seen = " ".join(f"{c.title} {c.sample}" for c in self.board.case.clues)
        result, lines, taken = Result("No official countermeasure was found."), [], Counter[str]()
        current, weights = self.library.knowledge.current, dict[str, float]()
        for clue in self.board.case.clues:
            for step in map(current, clue.techniques):
                weights[step] = max(weights.get(step, 0.0), SAYS[clue.weight])
        if any(step.startswith(STOLEN) for step, weight in weights.items() if weight):
            weights["T1078"] = 3.0  # stolen passwords will be used, even if the log ends before
        for row in self.library.graph.evict({t: w for t, w in weights.items() if w}):
            product = PRODUCTS.search(row["name"])
            if product and product[0].lower() not in seen.lower():
                continue
            if WINDOWS_ONLY.search(row["name"]) and not WINDOWS.search(seen):
                continue
            isolates = row["name"].startswith(("Isolate", "Disconnect"))
            phase: Phase = (
                "contain"
                if isolates
                else next((PHASES[a] for a in row["actions"] if a in PHASES), "strengthen")
            )
            if taken[phase] >= PER_PHASE:
                continue
            taken[phase] += 1
            blocks = [b["technique"] for b in row["blocks"]]
            source = self.board.cite(
                f"{row['name']} ({row['id']})", row["url"], {row["id"], *blocks},
                brief(row["outcome"], 300),
            )  # fmt: skip
            result.sources.append(source.id)
            result.links += [(row["id"], block) for block in blocks]
            self.remedies.append(
                Remedy(
                    source=source.id, name=row["name"], outcome=brief(row["outcome"], 300),
                    steps=[brief(step, 260) for step in row["steps"]],
                    risk=brief(row["risk"] or "", 260), blocks=blocks, phase=phase,
                )
            )  # fmt: skip
            lines.append(f"[{source.id}] {phase}: {row['name']}. {brief(row['outcome'])}")
        self.remedies.sort(key=lambda r: ORDER_OF_WORK.index(r.phase))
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
