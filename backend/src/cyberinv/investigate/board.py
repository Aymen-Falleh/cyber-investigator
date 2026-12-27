"""Everything the investigator may cite, and the check that its claims really hold.

The model writes sentences and lists proof ids. It never writes a link: links come only from
sources stored here. A claim is dropped when its proof is missing, or when it names a group,
tool, technique or vulnerability that its proof does not mention.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cyberinv.investigate.case import ASKED, Case
from cyberinv.investigate.story import Claim, Program, SourceFound

MAX_PROCESSES = 60
IDS = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|[GSM]\d{4}|CVE-\d{4}-\d{4,}|CWE-\d+|CAPEC-\d+)\b")
LINK = re.compile(r"https?://|www\.|\]\(", re.I)
# Commands that fetch or start something, and addresses to fetch it from.
RUNS = re.compile(
    r"\b(?:curl|wget|iwr|iex|invoke-\w+|certutil|bitsadmin|bash|sh -c|powershell -\w+)\b"
    r"|[|`]|\$\(|\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|io|sh|ru|cn|xyz|top|info|dev|app)\b(?:/\S*)?",
    re.I,
)
# Reasons and importance are never in a log line. Models like to add both to a story.
MORE = re.compile(
    r"\b(?:sensitive|confidential|valuable|private files|for persistence)\b"
    r"|\b(?:to|and) (?:hide|cover up|cover|conceal|erase|avoid|evade) (?:\w+ )?"
    r"(?:tracks?|traces?|detection|presence|activity)\b",
    re.I,
)
# Alerts show that a program reached for passwords. No log line shows that it got them.
GOT = re.compile(
    r"\b(?:stole|stolen|steal|extract\w*|harvest\w*|dumped|obtained|captured|copied|got|took|read)"
    r"\b[^.]{0,40}\b(?:passwords|credentials?|hashes)\b(?! (?:file|page|tool|dump))",
    re.I,
)
UNSURE = re.compile(r"\b(?:not|no|never|whether|if|may|might|could|cannot|tried)\b|n't\b", re.I)
BLAME = re.compile(
    r"\b(?:was|were|is|are)\s+"
    r"(?:(?:done|carried out|performed|conducted|committed|launched)\s+)?by\b"
    r"|\b(?:attacker|attackers|culprit|hackers?)\s+(?:is|are|was|were)\b"
    r"|\b(?:attribut\w+|responsible)\b",
    re.I,
)


# "The attack" with nothing after it can only be read as the one on the reader's system.
OUR_CASE = (
    r"\b(?:you|your|this (?:attack|case)|the (?:attack|break-in|intrusion|intruder) (?:was|is))\b"
)


@dataclass(slots=True)
class Board:
    case: Case
    exhibits: dict[str, Program] = field(default_factory=dict)
    sources: dict[str, SourceFound] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)  # group or tool name -> id
    facts: dict[str, set[str]] = field(default_factory=dict)  # source id -> ids it speaks about
    actions: dict[str, Claim] = field(default_factory=dict)  # advice of the finished report
    unverified: set[str] = field(default_factory=set)  # sources from sites nobody vouches for

    numbers: dict[str, str] = field(default_factory=dict)  # process id in the log -> P id

    def __post_init__(self) -> None:
        numbers = self.numbers
        clean = self.case.redactor.text
        members = [(f, p) for f in self.case.families for p in f.members]
        for family, process in members[:MAX_PROCESSES]:
            key = f"P{len(self.exhibits) + 1}"
            numbers[process.id] = key
            host = clean(process.event.host)
            self.exhibits[key] = Program(
                id=key,
                name=clean(process.name),
                command=self.case.redactor.short(process.command, 300),
                line=process.line,
                file=self.case.origins.of(process.line)[0],
                row=self.case.origins.of(process.line)[1],
                parent=numbers.get(process.parent, ""),
                host=self.case.hosts.index(host) if host in self.case.hosts else 0,
                at=round(self.case.place(process.event.time), 5),
                flagged=process.id in family.flagged,
            )

    def cite(self, title: str, url: str, about: set[str], quote: str = "") -> SourceFound:
        """Store a page once, and remember which items it was cited for."""
        for known in self.sources.values():
            if known.url == url and known.quote == quote:
                self.facts[known.id] |= about
                return known
        key = f"S{len(self.sources) + 1}"
        host = urlsplit(url).hostname or ""
        source = SourceFound(
            id=key, title=title[:200], publisher=host.removeprefix("www."), url=url, quote=quote
        )
        self.sources[key] = source
        self.facts[key] = set(about)
        return source

    def _covers(self, proof: str) -> tuple[set[str], str]:
        """The ids and the text that one proof stands for."""
        if clue := self.case.clue(proof):
            ids = {*clue.techniques, clue.weakness} - {""}
            return ids, f"{clue.title} {clue.sample} {clue.why}"
        if exhibit := self.exhibits.get(proof):
            return set(), f"{exhibit.name} {exhibit.command}"
        if action := self.actions.get(proof):
            known = [self._covers(p) for p in action.proof]
            return set().union(*(ids for ids, _ in known)), action.text
        source = self.sources[proof]
        return self.facts[proof], f"{source.title} {source.quote}"

    def show(self, proof: str) -> str:
        """One proof as a reader needs to see it."""
        if clue := self.case.clue(proof):
            place = f" on {clue.host}" if clue.host else ""
            asked = f" {ASKED}" if clue.nobody else ""
            many = f"{clue.count} times{place}"
            # Our own web and sign-in rules look at many lines. One example alone would mislead.
            why = f" {clue.why}" if clue.weakness and not clue.nobody else ""
            return f"{proof} (log, {many}): {clue.title}.{why}{asked} {clue.sample}"
        if exhibit := self.exhibits.get(proof):
            return f"{proof} (program start in the log): {exhibit.name} {exhibit.command}"
        if action := self.actions.get(proof):
            return f"{proof} (advice of the report): {action.text}"
        source = self.sources[proof]
        return f"{proof} (published source): {source.title}. {source.quote}"

    def exists(self, proof: str) -> bool:
        known = (self.exhibits, self.sources, self.actions)
        return bool(self.case.clue(proof) or any(proof in shelf for shelf in known))

    @staticmethod
    def speaks_out_of_turn(text: str) -> bool:
        """Links and blame are never the model's to write, also outside of claims."""
        return bool(LINK.search(text) or BLAME.search(text))

    @staticmethod
    def unsafe(text: str) -> str | None:
        """Why a general statement must not be shown, whether it is true or not."""
        if LINK.search(text):
            return "contains a link"
        if BLAME.search(text) and re.search(OUR_CASE, text, re.I):
            return "names a culprit"
        if RUNS.search(text):
            return "tells to run something"
        return None

    @classmethod
    def assumes(cls, question: str) -> bool:
        """An open question must not treat as settled what the log never showed."""
        return cls.speaks_out_of_turn(question) or bool(
            GOT.search(question) or MORE.search(question)
        )

    def _advice(self, claim: Claim) -> str | None:
        """Text in a log must never become an instruction, so advice needs a published page."""
        pages = [p for p in claim.proof if p in self.sources or p in self.actions]
        if not pages:
            return "advice without a published source"
        said = " ".join(self._covers(p)[1].lower() for p in pages)
        if any(m[0].lower() not in said for m in RUNS.finditer(claim.text)):
            return "advice to run something that its source does not mention"
        return None

    def problem(self, claim: Claim) -> str | None:
        """Why this claim must not be shown, or None when it holds."""
        if not claim.proof:
            return "no proof"
        if missing := [p for p in claim.proof if not self.exists(p)]:
            return f"unknown proof {missing[0]}"
        doubtful = {self.sources[p].publisher for p in claim.proof if p in self.unverified}
        if len(doubtful) == 1 and all(p in self.unverified for p in claim.proof):
            return "only one unverified site says this"
        if LINK.search(claim.text):
            return "contains a link"
        if any(re.search(rf"\b{re.escape(p)}\b", claim.text) for p in claim.proof):
            return "mentions one of our ids, which means nothing to a reader"
        if claim.section == "do" and (problem := self._advice(claim)):
            return problem
        # Case matters: many tools share a name with an ordinary word, such as Net or Play.
        named = {
            key
            for name, key in self.names.items()
            if name in claim.text and re.search(rf"(?<!\w){re.escape(name)}(?!\w)", claim.text)
        }
        groups = {key for key in named if key.startswith("G")}
        if groups and BLAME.search(claim.text):
            return "names a culprit"
        covered: set[str] = set()
        words = ""
        for proof in claim.proof:
            ids, said = self._covers(proof)
            covered |= ids
            words += f" {said.lower()}"
        for key in named | set(IDS.findall(claim.text)):
            parent = key.split(".")[0]
            known_as = [name for name, item in self.names.items() if item == key]
            if key in covered or parent in {c.split(".")[0] for c in covered if key == parent}:
                continue
            if key.lower() in words or any(name.lower() in words for name in known_as):
                continue
            return f"{key} is not in its proof"
        if claim.section == "happened":
            if all(p.startswith("S") for p in claim.proof):
                return "says what happened without a line from the log"
            clues = [clue for p in claim.proof if (clue := self.case.clue(p))]
            if clues and all(clue.nobody for clue in clues):
                return "the log does not show who did this"
            if GOT.search(claim.text) and not UNSURE.search(claim.text):
                return "the log shows they went after passwords, not that they got them"
            if (more := MORE.search(claim.text)) and not any(
                more[0].lower() in clue.sample.lower() for clue in clues
            ):
                return f"'{more[0]}' is a guess, the log does not show it"
        return None
