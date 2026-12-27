import itertools
import re

import pytest
from sigma.policy.regex_engine import RE2RegexEngine

from cyberinv.detect.plain import PlainFirst, _Plain

TEXTS = [
    "\\cmd.exe",
    "a.b",
    "$x",
    "100%",
    "Größe",
    "",
    "a b#c",
    "line\nbreak",
    "\\\\srv\\C$",
    "(1)",
]
VALUES = [
    *TEXTS,
    "C:\\Windows\\CMD.EXE",
    "xa.bx",
    "aXb",
    "GRÖSSE",
    "GRÖßE",
    "\\\\SRV\\c$\\t",
    "x\n",
]


@pytest.mark.parametrize("flags", [re.DOTALL, re.DOTALL | re.IGNORECASE])
def test_plain_text_gives_the_same_answer_as_the_regular_expression(flags):
    fast, slow = PlainFirst(), RE2RegexEngine()
    for text, before, after in itertools.product(TEXTS, ("^", ".*"), ("$", ".*")):
        pattern = f"{before}{re.escape(text)}{after}"
        one, other = fast.compile(pattern, flags), slow.compile(pattern, flags)
        assert isinstance(one, _Plain), pattern
        for value in VALUES:
            assert bool(one.fullmatch(value)) == bool(other.fullmatch(value)), (pattern, value)


def test_real_regular_expressions_stay_regular_expressions():
    engine = PlainFirst()
    for pattern in (r".*a.*b.*", r"^a.b$", r"(x|y)$", r".*\d{3}.*"):
        assert not isinstance(engine.compile(pattern, re.DOTALL), _Plain)
    # A rule may write its own expression. It is searched, and \d must stay a digit.
    assert engine.compile(r".*\d.*", re.DOTALL).search("7") is not None
    assert engine.compile(r".*\d.*", re.DOTALL).search("d") is None
