"""Match simple wildcards such as *\\cmd.exe without a regular expression.

Almost every value in a Windows rule is "ends with", "starts with" or "contains". pySigma turns
each into its own RE2 pattern, and one event needs hundreds of them. Plain string operations give
the same answer in a fraction of the time. Everything else still goes to RE2, which cannot be
slowed down by a hostile log line.
"""

import re
from collections.abc import Mapping
from typing import Any

from sigma.policy import SigmaPolicy
from sigma.policy.regex_engine import RE2RegexEngine, RegexPattern

# How pySigma writes a value: an anchor or .* on each side, and escaped text in between.
_SIMPLE = re.compile(r"(\^|\.\*)((?:\\.|[^\\.^$*+?{}\[\]|()])*)(\.\*|\$)", re.DOTALL)


class _Plain:
    """Stands in for a compiled pattern, for values with a wildcard at one or both ends."""

    groupindex: Mapping[str, int] = {}

    def __init__(self, text: str, before: bool, after: bool, ignore_case: bool, regex: Any) -> None:
        self._ignore_case, self._regex = ignore_case, regex
        self._text = text.lower() if ignore_case else text
        self._before, self._after = before, after

    def fullmatch(self, string: str, *_: Any, **__: Any) -> Any:
        if self._ignore_case:
            string = string.lower()
        if self._before:
            found = self._text in string if self._after else string.endswith(self._text)
        else:
            found = string.startswith(self._text) if self._after else string == self._text
        return True if found else None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._regex(), name)  # rules with their own regular expression use search()


class PlainFirst(RE2RegexEngine):
    def compile(self, pattern: str, flags: int = 0) -> RegexPattern:
        simple = _SIMPLE.fullmatch(pattern) if flags & re.DOTALL else None
        if simple is None:
            return super().compile(pattern, flags)
        before, text, after = simple.groups()
        plain: Any = _Plain(
            re.sub(r"\\(.)", r"\1", text, flags=re.DOTALL),
            before == ".*",
            after == ".*",
            bool(flags & re.IGNORECASE),
            lambda: super(PlainFirst, self).compile(pattern, flags),
        )
        return plain  # type: ignore[no-any-return]


POLICY = SigmaPolicy(regex_engine=PlainFirst())
