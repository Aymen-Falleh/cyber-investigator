"""Turn a CISA advisory page into passages, keeping its ATT&CK tags as labels.

CISA tags techniques inside sentences, e.g. "phishing emails [T1566]". Those tags are
human-made links between a quote and a technique, so they become graph edges directly.
They are removed from the passage text: otherwise a model asked to find techniques
could simply read the answers.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from lxml import html

from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source

TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TAG = re.compile(r"\s*[\[(]\s*(?:(?:TA?|S|G)\d{4}(?:\.\d{3})?[\s,;]*(?:and\s+)?)+[\])]")
_BARE_TAG = re.compile(r"\s*\bTA?\d{4}(?:\.\d{3})?\b")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z\"“])")
ADVISORY = re.compile(r"\baa\d\d-\d{3}[a-z]\b")
ADVISORIES = "https://www.cisa.gov/news-events/cybersecurity-advisories"
_SPACE = re.compile(r"\s+")

# Sections that do not tell what happened: lists of indicators, answer tables, general advice.
_SKIP = re.compile(
    r"summary|introduction|overview|archived|indicators? of compromise|(?:mitre )?att&ck|appendix"
    r"|incident response|mitigation|recommend|detection|prevention|validate|resources|reference"
    r"|contact|report|disclaimer|acknowledg|revision|version|caveat|purpose|conclusion|tags"
    r"|please share|related",
    re.I,
)


@dataclass(frozen=True)
class Passage:
    section: str
    text: str
    techniques: frozenset[str] = field(default_factory=frozenset)


def _clean(text: str) -> str:
    return _SPACE.sub(" ", text).strip()


def strip_tags(text: str) -> str:
    return _clean(_BARE_TAG.sub("", _TAG.sub("", text)))


def _is_nested(element: html.HtmlElement) -> bool:
    return any(parent.tag in ("li", "p") for parent in element.iterancestors())


def _own_text(element: html.HtmlElement) -> str:
    """Text of a list item without its nested list, which is visited separately."""
    parts = [element.text or ""]
    for child in element:
        if child.tag not in ("ul", "ol"):
            parts.append(child.text_content())
        parts.append(child.tail or "")
    return _clean("".join(parts))


def parse_passages(page: str) -> list[Passage]:
    """Return the sentences of the technical narrative, in reading order."""
    passages: list[Passage] = []
    section = ""
    skipped = 1  # the heading level that is left out, together with everything below it
    for element in html.fromstring(page).iter("h2", "h3", "h4", "p", "li"):
        if element.tag in ("h2", "h3", "h4"):
            section, level = _clean(element.text_content()), int(element.tag[1])
            if level < 4 and (not skipped or level <= skipped or skipped == 1):
                skipped = level if _SKIP.match(section) else 0
            continue
        if skipped or (element.tag == "p" and _is_nested(element)):
            continue
        for sentence in _SENTENCE_END.split(_own_text(element)):
            text = strip_tags(sentence)
            if len(text) >= 25:
                passages.append(Passage(section, text, frozenset(TECHNIQUE.findall(sentence))))
    return passages


def read_advisories(folder: Path, known: Knowledge) -> Knowledge:
    """Each advisory becomes a Report, linked to the techniques that CISA tagged in it.

    The link keeps the tagged sentence word for word. A report is also linked to the groups and
    tools for which ATT&CK cites the same page, so no name has to be guessed from the text.
    """
    knowledge = Knowledge()
    cited: dict[str, set[str]] = {}
    for edge in known.edges:
        for source in edge.sources:
            for key in ADVISORY.findall(f"{source.url} {source.title}".lower()):
                cited.setdefault(key, set()).add(edge.start)
    for path in sorted(folder.glob("aa*.html")):
        page = path.read_text(encoding="utf-8")
        quotes: dict[str, list[str]] = {}
        for passage in parse_passages(page):
            for tag in passage.techniques:
                technique = known.current(tag)
                if technique in known.nodes and passage.text not in quotes.get(technique, []):
                    quotes.setdefault(technique, []).append(passage.text)
        if not quotes:
            continue  # an older layout, or a report without tags
        key, url = path.stem.upper(), f"{ADVISORIES}/{path.stem}"
        tree = html.fromstring(page)
        title = _clean("".join(tree.xpath("(//h1)[last()]//text()")))
        dates = tree.xpath("//time/@datetime")
        knowledge.nodes[key] = Node(
            id=key,
            kind="Report",
            name=title,
            description=_clean(" ".join(tree.xpath("//meta[@name='description']/@content")[:1])),
            url=url,
            extra={"published": dates[0][:10] if dates else ""},
        )
        source = Source("CISA", title, url)
        for technique, sentences in sorted(quotes.items()):
            text = " ".join(sentences[:2])
            knowledge.edges.append(Edge(key, "DESCRIBES", technique, text, (source,)))
        for actor in sorted(cited.get(path.stem, ())):
            if known.nodes[actor].kind in ("Group", "Software"):
                knowledge.edges.append(Edge(key, "ABOUT", actor, sources=(source,)))
    return knowledge
