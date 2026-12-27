"""Turn a CISA advisory page into passages, keeping its ATT&CK tags as labels.

CISA tags techniques inside sentences, e.g. "phishing emails [T1566]". Those tags are
human-made links between a quote and a technique, so they become graph edges directly.
They are removed from the passage text: otherwise a model asked to find techniques
could simply read the answers.
"""

import re
from dataclasses import dataclass, field

from lxml import html

TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TAG = re.compile(r"\s*[\[(]\s*(?:TA?\d{4}(?:\.\d{3})?[\s,;]*(?:and\s+)?)+[\])]")
_BARE_TAG = re.compile(r"\s*\bTA?\d{4}(?:\.\d{3})?\b")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z\"“])")
_SPACE = re.compile(r"\s+")

# The narrative ends where indicator lists, the answer table or general advice begin.
_STOP = ("indicators of compromise", "mitre att&ck", "incident response", "mitigations")
_START = "technical details"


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
    inside = False
    for element in html.fromstring(page).iter("h2", "h3", "h4", "p", "li"):
        if element.tag in ("h2", "h3", "h4"):
            section = _clean(element.text_content())
            if element.tag == "h2":
                title = section.lower()
                if title.startswith(_START):
                    inside = True
                elif inside and title.startswith(_STOP):
                    break
            continue
        if not inside or (element.tag == "p" and _is_nested(element)):
            continue
        for sentence in _SENTENCE_END.split(_own_text(element)):
            text = strip_tags(sentence)
            if len(text) >= 25:
                passages.append(Passage(section, text, frozenset(TECHNIQUE.findall(sentence))))
    return passages
