"""Detect web attacks in access logs.

Every public site is probed all day, so an attempt alone proves little. Each finding says
whether it was an attempt or whether the server's response suggests it may have worked.
An access log can never prove success on its own: that is why the level is "possible".
"""

import re
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from ipaddress import ip_address
from typing import Literal
from urllib.parse import unquote_plus

from cyberinv.intake.events import Event
from cyberinv.intake.redact import internal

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
    host: str = ""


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
        r"|\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s{0,9}[('\s]\s{0,9}['\d]|information_schema"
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
# Log4Shell is mostly sent in headers, often written in pieces: ${${lower:j}ndi:...}
HEADER_CODE = re.compile(r"\$\{(?:jndi:|\$\{|\w+:.{0,20}\$\{)", re.I)
WORDPRESS = re.compile(r"/wp-login\.php$", re.I)
LOGIN = re.compile(r"/(?:login|signin|sign-in|auth|token|wp-login\.php|session)s?/?$", re.I)

GUESS_LIMIT, GUESS_WINDOW = 10, timedelta(minutes=5)
GUESS_FADES = timedelta(hours=1)  # a sign-in later than this has nothing to do with it
MAX_TARGET = 16 * 1024  # servers refuse longer addresses, and patterns get slow on them
MISS_LIMIT, MISS_WINDOW = 30, timedelta(minutes=5)
MAX_EXAMPLES = 20
# A record number in an address: /orders/1007 or ?user_id=1007. Page numbers are left out.
RECORD = re.compile(
    r"(?:/|[?&](?:\w*id|user|account|order|invoice|customer|doc\w*|file)=)(\d{1,18})(?=$|[/?&])",
    re.I,
)
WALK_LIMIT, WALKS_KEPT, IDS_KEPT = 20, 20_000, 500
REQUESTS_KEPT = 20_000  # per server, to recognise a proxy
FAILED = (400, 401, 403, 422, 429)
PER_VISITOR = ("password-guessing", "password-guessed", "path-guessing", "record-walk")


def _private(address: str) -> bool:
    try:
        return internal(ip_address(address))
    except ValueError:
        return False


def decode(text: str) -> str:
    """Undo URL encoding, including double encoding used to slip past filters."""
    for _ in range(3):
        plain = unquote_plus(text)
        if plain == text:
            break
        text = plain
    return re.sub(r"/\*.*?\*/", " ", text) if "*/" in text else text


@dataclass
class _Window:
    """Recent events from one address, for behaviour that only shows up in numbers."""

    limit: int
    span: timedelta
    seen: deque[Event] = field(default_factory=deque)
    names: Counter[str] = field(default_factory=Counter)  # accounts tried, or pages asked for
    reached: Event | None = None  # the last time the limit was reached

    @staticmethod
    def _name(event: Event) -> str:
        return event.user.lower()

    def add(self, event: Event) -> bool:
        self.seen.append(event)
        self.names[self._name(event)] += 1
        while self._old(self.seen[0], event):
            gone = self._name(self.seen.popleft())
            self.names[gone] -= 1
            if not self.names[gone]:
                del self.names[gone]
        return len(self.seen) >= self.limit

    def _old(self, first: Event, event: Event) -> bool:
        if event.time and first.time:
            return event.time - first.time > self.span
        return len(self.seen) > 10 * self.limit  # no times: keep a fixed number

    @property
    def accounts(self) -> int:
        return len(self.names) - ("" in self.names)

    def recent(self, event: Event) -> bool:
        """Whether the limit was reached shortly before this event."""
        if self.reached is None:
            return False
        if event.time and self.reached.time:
            return event.time - self.reached.time <= GUESS_FADES
        return True

    def succeeded(self, event: Event) -> None:
        """Without times, only failures in a row count. A success starts a new row."""
        if not event.time:
            self.seen.clear()
            self.names.clear()
            self.reached = None


class _Misses(_Window):
    """Missing pages. A program that asks for the same one all day is not searching."""

    @staticmethod
    def _name(event: Event) -> str:
        return str(event.fields.get("path", ""))

    def add(self, event: Event) -> bool:
        _Window.add(self, event)
        return len(self.names) >= self.limit


def _outcome(rule: Rule, event: Event) -> tuple[Outcome, str]:
    status = int(event.fields.get("status", 0))
    if rule.id == "script-injection":
        return "attempt", "Access logs cannot show whether a visitor's browser ran the script."
    if 200 <= status < 300:
        return "possible", f"The server answered normally ({status})."
    if status >= 500 and rule.id not in ("secret-files", "web-shell"):
        return "possible", f"It caused a server error ({status}), so it reached the code."
    return "attempt", f"The server refused or redirected it ({status})."


class WebDetector:
    """Feed it events one at a time, then read the findings."""

    def __init__(self) -> None:
        self._found: dict[tuple[str, str, str, str], Finding] = {}
        self._guesses: dict[str, _Window] = defaultdict(lambda: _Window(GUESS_LIMIT, GUESS_WINDOW))
        self._misses: dict[str, _Misses] = defaultdict(lambda: _Misses(MISS_LIMIT, MISS_WINDOW))
        self._walks: dict[tuple[str, str, str], dict[int, int]] = {}  # record number -> line
        # A server is one computer name in one of the files.
        self._clients: dict[tuple[int, str], set[str]] = defaultdict(set)
        self._requests: dict[tuple[int, str], set[int]] = defaultdict(set)

    def _add(self, finding: Finding) -> None:
        key = (finding.ip, finding.rule, finding.outcome, finding.host)
        if (known := self._found.get(key)) is None:
            self._found[key] = finding
            return
        known.count += finding.count
        known.lines.extend(finding.lines[: max(0, MAX_EXAMPLES - len(known.lines))])

    def add(self, event: Event) -> None:
        if event.kind != "web":
            return
        fields, ip = event.fields, event.ip
        server = (event.source, event.host)
        self._clients[server].add(ip)
        path, status = str(fields.get("path", "")), int(fields.get("status", 0))
        whole = f"{path}?{fields.get('query', '')}".rstrip("?")
        if len(self._requests[server]) < REQUESTS_KEPT:
            self._requests[server].add(hash(whole))
        target = decode(whole[:MAX_TARGET])
        for rule in RULES:
            if rule.pattern.search(target):
                outcome, reason = _outcome(rule, event)
                self._add(
                    Finding(
                        rule.id,
                        rule.title,
                        rule.techniques,
                        rule.cwe,
                        outcome,
                        [event.line],
                        ip,
                        reason,
                        host=event.host,
                    )
                )
        headers = f"{fields.get('agent', '')} {fields.get('referer', '')}"[:MAX_TARGET]
        if HEADER_CODE.search(decode(headers)):
            self._add(
                Finding(
                    "header-injection",
                    "Code hidden in the details of a request",
                    EXPLOIT,
                    "",
                    "attempt",
                    [event.line],
                    ip,
                    "Old versions of Log4j run such text. This log cannot show whether it ran.",
                    host=event.host,
                )
            )
        if tool := SCANNERS.search(str(fields.get("agent", ""))):
            self._add(
                Finding(
                    "scanner",
                    "Automated scanning tool",
                    ("T1595.002",),
                    "",
                    "attempt",
                    [event.line],
                    ip,
                    f"It called itself {tool[0].lower()}.",
                    host=event.host,
                )
            )

        if LOGIN.search(path) and fields.get("method") in ("POST", ""):
            window = self._guesses[ip]
            # WordPress shows the form again (200) after a wrong password, and moves on after a
            # right one.
            wrong = status in ((200, 401, 403, 429) if WORDPRESS.search(path) else FAILED)
            if wrong:
                if window.add(event):
                    fresh = [event] if window.recent(event) else list(window.seen)
                    window.reached = event
                    self._add(
                        Finding(
                            "password-guessing",
                            "Password guessing",
                            ("T1110",),
                            "CWE-307",
                            "attempt",
                            [e.line for e in fresh][:MAX_EXAMPLES],
                            ip,
                            f"{GUESS_LIMIT} or more failed sign-ins "
                            + ("within 5 minutes." if event.time else "in a row."),
                            len(fresh),
                            event.host,
                        )
                    )
            elif 200 <= status < 400 and window.recent(event):
                self._add(
                    Finding(
                        "password-guessed",
                        "Sign-in after password guessing",
                        ("T1110", "T1078"),
                        "CWE-307",
                        "possible",
                        [event.line],
                        ip,
                        "A sign-in succeeded from the address that was guessing.",
                        host=event.host,
                    )
                )
            if 200 <= status < 400 and not wrong:
                window.succeeded(event)
        if 200 <= status < 300:
            self._walk(event, target)
        if status == 404:
            window = self._misses[ip]
            if window.add(event):
                self._add(
                    Finding(
                        "path-guessing",
                        "Searching for hidden pages",
                        ("T1595.003",),
                        "",
                        "attempt",
                        [e.line for e in window.seen][:MAX_EXAMPLES],
                        ip,
                        f"{MISS_LIMIT} different missing pages requested"
                        + (" within 5 minutes." if event.time else "."),
                        len(window.seen),
                        event.host,
                    )
                )
                window.seen.clear()
                window.names.clear()

    def _walk(self, event: Event, target: str) -> None:
        """One visitor opening record after record. Each request alone looks normal."""
        if not (found := RECORD.search(target)):
            return
        shape = f"{target[: found.start(1)]}*{target[found.end(1) :]}"
        key = (event.ip, event.host, shape)
        if key not in self._walks and len(self._walks) >= WALKS_KEPT:
            return
        seen = self._walks.setdefault(key, {})
        number = int(found[1])
        if number in seen or len(seen) >= IDS_KEPT:
            return
        seen[number] = event.line
        lines = list(seen.values())
        reason = f"One visitor opened many records in a row at {shape}."
        # Neighbouring numbers: people open a few records, programs count through them.
        if len(seen) == WALK_LIMIT and max(seen) - min(seen) < 3 * WALK_LIMIT:
            self._add(
                Finding("record-walk", "Reading records one by one", ("T1213",), "CWE-639",
                        "attempt", lines, event.ip, reason, len(seen), event.host)
            )  # fmt: skip
        elif len(seen) > WALK_LIMIT:
            known = self._found.get((event.ip, "record-walk", "attempt", event.host))
            if known:
                known.count += 1

    @property
    def size(self) -> int:
        return len(self._found)

    def findings(self) -> list[Finding]:
        """Grouped by address, rule and outcome, in order of first appearance."""
        proxies = self._proxies()
        shared = {next(iter(ips)) for ips in self._clients.values() if len(ips) == 1}
        for finding in self._found.values():
            if finding.rule == "password-guessed" and finding.ip in shared and _private(finding.ip):
                # Perhaps a proxy. Then this is every visitor together, and proves little.
                finding.outcome = "attempt"
                finding.reason += " Every request came from it, so it may stand for many people."
        # A search engine also counts through pages. It matters when the same visitor broke in.
        broke_in = {f.ip for f in self._found.values() if f.outcome == "possible"}
        for finding in self._found.values():
            if finding.rule == "record-walk" and finding.ip in broke_in:
                finding.outcome = "possible"
        real = {(f.rule, f.outcome) for f in self._found.values() if f.ip not in proxies}
        found = [
            f
            for f in self._found.values()
            # Counting per visitor means nothing for a proxy, which stands for all of them.
            if f.ip not in proxies or not (f.rule in PER_VISITOR or (f.rule, f.outcome) in real)
        ]
        return sorted(found, key=lambda f: f.lines[0])

    def _proxies(self) -> set[str]:
        """Private addresses that only pass requests on.

        Behind Nginx an app sees one visitor: Nginx. When the log of Nginx is here too, it has
        the same requests with the real addresses, so the app's copy would count them twice.
        """
        busy = {ip for ips in self._clients.values() if len(ips) > 1 for ip in ips}
        proxies = set()
        for server, ips in self._clients.items():
            [ip, *more] = ips
            if more or ip in busy or not _private(ip):
                continue
            elsewhere = [
                requests
                for other, requests in self._requests.items()
                if len(self._clients[other]) > 1
            ]
            own = self._requests[server]
            passed_on = sum(any(r in requests for requests in elsewhere) for r in own)
            # Not all of them: a health check, for example, only reaches the app.
            if passed_on * 2 >= len(own) and elsewhere:
                proxies.add(ip)
        return proxies


def detect_web(events: Iterable[Event]) -> Iterator[Finding]:
    detector = WebDetector()
    for event in events:
        detector.add(event)
    yield from detector.findings()
