"""Detect sign-in attacks: Linux (auth.log, secure, journal) and the Windows Security log."""

import re
from collections import defaultdict

from cyberinv.detect.web import GUESS_LIMIT, GUESS_WINDOW, MAX_EXAMPLES, Finding, _Window
from cyberinv.intake.events import SIGN_INS, Event

FAILED = re.compile(
    r"^(?:Failed (?:password|publickey)|Invalid user|Connection closed by .*preauth)"
)
ACCEPTED = re.compile(r"^Accepted (\S+) for ")
NEW_USER = re.compile(r"^new user: name=(?P<name>[^,\s]+)")
NEW_ADMIN = re.compile(r"^add '(?P<name>[^']+)' to (?:shadow )?group '(?:sudo|wheel|admin|docker)'")

ADMIN_WORK = ("new-user", "new-admin")  # happens on healthy servers too, so it proves little alone
SPRAY_USERS = 5  # one address failing for this many accounts is trying a password on everyone
WRONG_PASSWORD = {"0x6", "0x18", "0xc000006a", "0xc0000064", "0xc000006d"}  # or unknown account


class SigninDetector:
    def __init__(self) -> None:
        self._found: dict[tuple[str, str, str, str], Finding] = {}
        self._guesses: dict[str, _Window] = defaultdict(lambda: _Window(GUESS_LIMIT, GUESS_WINDOW))

    def _add(self, finding: Finding, account: str = "") -> None:
        known = self._found.setdefault((finding.ip, finding.rule, finding.host, account), finding)
        if known is not finding:
            known.count += finding.count
            known.lines.extend(finding.lines[: max(0, MAX_EXAMPLES - len(known.lines))])

    def _guess(self, event: Event, ip: str) -> None:
        window = self._guesses[ip]
        many = window.add(event)
        users = window.accounts
        if not many and users < SPRAY_USERS:
            return
        fresh = [event] if window.recent(event) else list(window.seen)
        window.reached = event
        lines = [e.line for e in fresh][:MAX_EXAMPLES]
        self._add(
            Finding(
                "signin-guessing",
                "Password guessing on the server",
                ("T1110.003",) if users >= SPRAY_USERS else ("T1110",),
                "CWE-307",
                "attempt",
                lines,
                ip,
                f"{len(window.seen)} failed sign-ins for {users or 1} account(s) "
                + ("within 5 minutes." if event.time else "in a row."),
                len(fresh),
                event.host,
            )
        )

    def _windows(self, event: Event) -> tuple[str, str]:
        """Say whether a Windows event is a failed or a good sign-in, and from which address."""
        fields = event.fields
        if fields.get("EventID") not in SIGN_INS:
            return "", ""
        user = str(fields.get("TargetUserName") or "")
        address = str(fields.get("IpAddress") or fields.get("Workstation") or "")
        address = address.removeprefix("::ffff:")
        # Computers sign in all day long. Their names end with a dollar sign.
        if address in ("", "-", "::1", "127.0.0.1") or user.endswith("$"):
            return "", ""
        number, status = fields["EventID"], str(fields.get("Status") or "").lower()
        if number == 4624:
            remote = str(fields.get("LogonType")) in ("3", "10")
            return ("good", address) if remote else ("", "")
        if number in (4625, 4771) or status in WRONG_PASSWORD:
            return "failed", address
        return ("good", address) if status == "0x0" else ("", "")

    def add(self, event: Event) -> None:
        message, ip = "", event.ip
        if event.kind == "windows":
            result, ip = self._windows(event)
        elif event.kind == "auth":
            message = str(event.fields.get("message", ""))
            result = "good" if ACCEPTED.match(message) else ""
            # Newer systems write this line as well as "Failed password", so it counts only here.
            old = str(event.fields.get("program", "")).endswith("(pam_unix)")
            if FAILED.match(message) or (old and message.startswith("authentication failure")):
                result = "failed"
        else:
            return
        if result == "failed" and ip:
            self._guess(event, ip)
        elif result == "good" and self._guesses[ip].recent(event):
            self._guesses[ip].succeeded(event)
            self._add(
                Finding(
                    "signin-guessed",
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
                    host=event.host,
                ),
                match["name"],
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
                    host=event.host,
                ),
                match["name"],
            )

    @property
    def size(self) -> int:
        return len(self._found)

    def findings(self) -> list[Finding]:
        return sorted(self._found.values(), key=lambda f: f.lines[0])
