"""Detect attacks on a Linux server's sign-in log (auth.log, secure, or journal output)."""

import re
from collections import defaultdict

from cyberinv.detect.web import GUESS_LIMIT, GUESS_WINDOW, MAX_EXAMPLES, Finding, _Window
from cyberinv.intake.events import Event

FAILED = re.compile(
    r"^(?:Failed (?:password|publickey)|Invalid user|Connection closed by .*preauth)"
)
ACCEPTED = re.compile(r"^Accepted (\S+) for ")
NEW_USER = re.compile(r"^new user: name=(?P<name>[^,\s]+)")
NEW_ADMIN = re.compile(r"^add '(?P<name>[^']+)' to (?:shadow )?group '(?:sudo|wheel|admin|docker)'")


class SigninDetector:
    def __init__(self) -> None:
        self._found: dict[tuple[str, str], Finding] = {}
        self._guesses: dict[str, _Window] = defaultdict(lambda: _Window(GUESS_LIMIT, GUESS_WINDOW))
        self._guessing: set[str] = set()

    def _add(self, finding: Finding) -> None:
        known = self._found.setdefault((finding.ip, finding.rule), finding)
        if known is not finding:
            known.count += finding.count
            known.lines.extend(finding.lines[: max(0, MAX_EXAMPLES - len(known.lines))])

    def add(self, event: Event) -> None:
        if event.kind != "auth":
            return
        message, ip = str(event.fields.get("message", "")), event.ip
        if FAILED.match(message) and ip:
            window = self._guesses[ip]
            if window.add(event):
                fresh = [event] if ip in self._guessing else list(window.seen)
                self._guessing.add(ip)
                lines = [e.line for e in fresh][:MAX_EXAMPLES]
                self._add(
                    Finding(
                        "ssh-guessing",
                        "Password guessing on the server",
                        ("T1110",),
                        "CWE-307",
                        "attempt",
                        lines,
                        ip,
                        f"{GUESS_LIMIT} or more failed sign-ins within 5 minutes.",
                        len(fresh),
                    )
                )
        elif ACCEPTED.match(message) and ip in self._guessing:
            self._add(
                Finding(
                    "ssh-guessed",
                    "Sign-in after password guessing",
                    ("T1110", "T1078"),
                    "CWE-307",
                    "possible",
                    [event.line],
                    ip,
                    "A sign-in succeeded from the address that was guessing.",
                )
            )
        elif match := NEW_USER.match(message):
            self._add(
                Finding(
                    "new-user",
                    "A new account was created",
                    ("T1136.001",),
                    "",
                    "possible",
                    [event.line],
                    "",
                    f"Account {match['name']}. Normal if you made it.",
                )
            )
        elif match := NEW_ADMIN.match(message):
            self._add(
                Finding(
                    "new-admin",
                    "An account got administrator rights",
                    ("T1098",),
                    "",
                    "possible",
                    [event.line],
                    "",
                    f"Account {match['name']}. Normal if you did it.",
                )
            )

    @property
    def size(self) -> int:
        return len(self._found)

    def findings(self) -> list[Finding]:
        return sorted(self._found.values(), key=lambda f: f.lines[0])
