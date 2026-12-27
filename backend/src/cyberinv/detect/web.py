"""Detect web attacks in access logs.

Every public site is probed all day, so an attempt alone proves little. Each finding says
whether it was an attempt or whether the server's response suggests it may have worked.
An access log can never prove success on its own: that is why the level is "possible".
"""

import re
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Literal
from urllib.parse import unquote_plus

from cyberinv.intake.events import Event

Outcome = Literal["attempt", "possible"]


@dataclass(slots=True)
class Finding:
    rule: str
    title: str
    techniques: tuple[str, ...]
    cwe: str
    outcome: Outcome
    lines: list[int]
    ip: str = ""
    reason: str = ""
    count: int = 1


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    pattern: re.Pattern[str]
    techniques: tuple[str, ...]
    cwe: str = ""


def _rule(id: str, title: str, pattern: str, techniques: tuple[str, ...], cwe: str) -> Rule:
    return Rule(id, title, re.compile(pattern, re.I), techniques, cwe)


EXPLOIT = ("T1190",)
RULES = (
    _rule(
        "sql-injection",
        "Database injection",
        r"\bunion\b[\s/*()]+(?:all\s+)?select\b|['\"]\s*(?:or|and)\s+['\"\d(].{0,30}?(?:=|like)"
        r"|\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*[('\s]\s*['\d]|information_schema"
        r"|;\s*(?:drop|insert|update|delete)\s+(?:table|into|from|\w+\s+set)\b"
        r"|\b(?:and|or)\s+\d+\s*=\s*\d+",
        EXPLOIT,
        "CWE-89",
    ),
    _rule(
        "path-traversal",
        "Reading files outside the site",
        r"(?:\.\.[/\\]){2,}|/etc/(?:passwd|shadow)\b|/proc/self/|\bwin\.ini\b|php://filter|file:///",
        EXPLOIT,
        "CWE-22",
    ),
    _rule(
        "command-injection",
        "Running system commands",
        r"(?:(?:[;|`]|&&|\$\()\s*|&)"
        r"(?:cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|ping|python3?)(?:\s|$|[;|&`)])"
        # "salt & python bread" is a normal search, so "& " needs an unmistakable command.
        r"|&\s+(?:whoami|uname|wget|curl|ncat|powershell)(?:\s|$|[;|&`)])",
        ("T1190", "T1059"),
        "CWE-78",
    ),
    _rule(
        "template-injection",
        "Code injected into a page template",
        r"\{\{.{0,60}(?:__class__|__globals__|config|self\.|\d+\s*\*\s*\d+).{0,60}\}\}|\$\{jndi:",
        EXPLOIT,
        "CWE-1336",
    ),
    _rule(
        "script-injection",
        "Script injected into a page",
        r"<script\b|\bjavascript:|\bon(?:error|load|mouseover)\s*=",
        EXPLOIT,
        "CWE-79",
    ),
    _rule(
        "server-side-request",
        "Making the server call an internal address",
        r"=\s*(?:https?|gopher|dict)://(?:169\.254\.169\.254|127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0"
        r"|10\.\d+|192\.168\.|metadata\.google)",
        ("T1190", "T1552.005"),
        "CWE-918",
    ),
    _rule(
        "secret-files",
        "Looking for exposed secrets",
        r"/\.(?:env|git/|aws/|ssh/|htpasswd)|/id_rsa\b|/(?:wp-config|configuration)\.php\.\w+"
        r"|\.(?:sql|bak)(?:\.gz)?$",
        ("T1595.003", "T1552.001"),
        "CWE-538",
    ),
    _rule(
        "web-shell",
        "A known web shell address",
        r"/(?:c99|r57|b374k|wso|webshell|shell|cmd)\.(?:php|jsp|aspx?)\b"
        r"|/uploads?/[^?]*\.(?:php\d?|phtml|jspx?|aspx?)\b",
        ("T1505.003",),
        "CWE-434",
    ),
)
SCANNERS = re.compile(
    r"sqlmap|nikto|nuclei|wpscan|dirbuster|gobuster|feroxbuster|ffuf|masscan|zgrab|acunetix|nessus",
    re.I,
)
LOGIN = re.compile(r"/(?:login|signin|sign-in|auth|token|wp-login\.php|session)s?/?$", re.I)

GUESS_LIMIT, GUESS_WINDOW = 10, timedelta(minutes=5)
MISS_LIMIT, MISS_WINDOW = 30, timedelta(minutes=5)
MAX_EXAMPLES = 20


def decode(text: str) -> str:
    """Undo URL encoding, including double encoding used to slip past filters."""
    for _ in range(3):
        plain = unquote_plus(text)
        if plain == text:
            break
        text = plain
    return re.sub(r"/\*.*?\*/", " ", text)


@dataclass
class _Window:
    """Recent events from one address, for behaviour that only shows up in numbers."""

    limit: int
    span: timedelta
    seen: deque[Event] = field(default_factory=deque)

    def add(self, event: Event) -> bool:
        self.seen.append(event)
        while event.time and self.seen[0].time and event.time - self.seen[0].time > self.span:
            self.seen.popleft()
        return len(self.seen) >= self.limit


def _outcome(rule: Rule, event: Event) -> tuple[Outcome, str]:
    status = int(event.fields.get("status", 0))
    if rule.id == "script-injection":
        return "attempt", "Access logs cannot show whether a visitor's browser ran the script."
    if 200 <= status < 300:
        return "possible", f"The server answered normally ({status})."
    if status >= 500 and rule.id not in ("secret-files", "web-shell"):
        return "possible", f"It caused a server error ({status}), so it reached the code."
    return "attempt", f"The server refused or redirected it ({status})."


def detect_web(events: Iterable[Event]) -> Iterator[Finding]:
    """Yield findings grouped by address, rule and outcome, in order of first appearance."""
    found: dict[tuple[str, str, str], Finding] = {}
    guesses: dict[str, _Window] = defaultdict(lambda: _Window(GUESS_LIMIT, GUESS_WINDOW))
    misses: dict[str, _Window] = defaultdict(lambda: _Window(MISS_LIMIT, MISS_WINDOW))
    guessing: set[str] = set()

    def add(finding: Finding) -> None:
        key = (finding.ip, finding.rule, finding.outcome)
        if (known := found.get(key)) is None:
            found[key] = finding
            return
        known.count += finding.count
        known.lines.extend(finding.lines[: max(0, MAX_EXAMPLES - len(known.lines))])

    for event in events:
        if event.kind != "web":
            continue
        fields, ip = event.fields, event.ip
        path, status = str(fields.get("path", "")), int(fields.get("status", 0))
        target = decode(f"{path}?{fields.get('query', '')}".rstrip("?"))
        for rule in RULES:
            if rule.pattern.search(target):
                outcome, reason = _outcome(rule, event)
                add(Finding(rule.id, rule.title, rule.techniques, rule.cwe, outcome,
                            [event.line], ip, reason))  # fmt: skip
        if tool := SCANNERS.search(str(fields.get("agent", ""))):
            add(Finding("scanner", "Automated scanning tool", ("T1595.002",), "", "attempt",
                        [event.line], ip, f"It called itself {tool[0].lower()}."))  # fmt: skip

        if LOGIN.search(path) and fields.get("method") in ("POST", ""):
            if status in (400, 401, 403, 422, 429):
                window = guesses[ip]
                if window.add(event):
                    fresh = window.seen if ip not in guessing else [event]
                    guessing.add(ip)
                    add(Finding("password-guessing", "Password guessing", ("T1110",), "CWE-307",
                                "attempt", [e.line for e in fresh][:MAX_EXAMPLES], ip,
                                f"{GUESS_LIMIT} or more failed sign-ins within 5 minutes.",
                                len(fresh)))  # fmt: skip
            elif 200 <= status < 400 and ip in guessing:
                add(Finding("password-guessed", "Sign-in after password guessing",
                            ("T1110", "T1078"), "CWE-307", "possible", [event.line], ip,
                            "A sign-in succeeded from the address that was guessing."))  # fmt: skip
        if status == 404:
            window = misses[ip]
            if window.add(event):
                add(Finding("path-guessing", "Searching for hidden pages", ("T1595.003",), "",
                            "attempt", [e.line for e in window.seen][:MAX_EXAMPLES], ip,
                            f"{MISS_LIMIT} missing pages requested within 5 minutes.",
                            len(window.seen)))  # fmt: skip
                window.seen.clear()
    yield from sorted(found.values(), key=lambda f: f.lines[0])
