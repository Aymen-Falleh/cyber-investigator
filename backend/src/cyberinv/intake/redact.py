"""Replace private values with stable aliases before anything leaves this computer.

The same value always gets the same alias within a case, so the model can still see that
two events share a user. The mapping stays local and is used to restore names on screen.
"""

import ipaddress
import re
from collections import Counter

from cyberinv.intake.events import Event

# A name also starts after a written-out tab or line break, as in "\\tann" inside raw JSON.
_START = r"(?:\b|(?<=\\[rnt]))"
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_IPV6 = re.compile(
    r"(?:(?<![\w:])|(?<=\\[rnt]))(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])"
)
_SID = re.compile(r"S-1-5-21(?:-\d+){3,4}\b")  # a Windows account number
# Printable characters written as %40 or %20. Others, as in %ADMIN%, are left alone.
_ENCODED = re.compile(r"%(2[0-9A-F]|[3-6][0-9A-F]|7[0-9A-E])", re.I)
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_HOME = re.compile(r"(?i)((?:[A-Z]:\\+Users\\+|/home/|/Users/))([^\\/\s\"',;:|<>()]+)")


def _secret(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern.replace(r"\b", _START, 1))


_SECRETS = (
    _secret(
        r"(?i)(\b(?:authorization|proxy-authorization)\b[\"']?\s*[:=]\s*[\"']?(?:\w+\s+)?)([^\s\"',;]+)"
    ),
    _secret(
        r"(?i)(\b[\w-]*(?:password|passwd|passphrase|pass|pwd|secret|token|api[_-]?key|session(?:id)?|cookie)\b"
        r"[\"']?\s*[:=]\s*[\"']?)([^\s\"'&,;]+)"
    ),
    _secret(
        r"(?i)(\s--?(?:password|passwd|passphrase|pass|pwd|secret|token|api-?key)\s+)(\"[^\"]+\"|\S+)"
    ),
    _secret(r"(?i)(\s/(?:p|rp|pass|password|pwd):\s*)(\"[^\"]+\"|\S+)"),
    _secret(r"(?i)(\bschtasks(?:\.exe)?\b.*?\s/r?p\s+)(?!/)(\"[^\"]+\"|\S+)"),
    _secret(r"(?i)(\bnet1?(?:\.exe)?\"?\s+use\s+(?:\S+:\s+)?\\\\\S+\s+)(?![/])(\"[^\"]+\"|\S+)"),
    # Passwords given as program options: psexec -p, net use /user, rar -hp, mysql -p, curl -u
    _secret(r"(?i)(\b(?:psexec(?:64)?|sshpass|plink|pscp|winexe)\b.*?\s-p[w]?\s*)(\"[^\"]+\"|\S+)"),
    _secret(r"(?i)(\b(?:rar|7z|7za|mysql|mysqldump)(?:\.exe)?\b.*?\s-h?p)(\"[^\"]+\"|[^\s\"]+)"),
    _secret(r"(?i)(\bnet1?(?:\.exe)?\"?\s+user\s+\S+\s+)(?!/)(\S+)"),
    _secret(r"(?i)(\bcurl\b.*?\s(?:-u|--user)\s*\S+?:)(\S+)"),
    _secret(
        r"(?i)(-AsPlainText\s+(?:-Force\s+)?|ConvertTo-SecureString\s+(?:-String\s+)?)(\"[^\"]+\"|'[^']+')"
    ),
    _secret(r"(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)([^\s/@]+)(?=@)"),
    _secret(r"()(\beyJ[\w-]{10,}\.[\w-]+\.[\w-]*)"),
    _secret(r"()(\bAKIA[0-9A-Z]{16}\b)"),
)
# Names inside the messages of Linux: useradd, usermod, su, sudo, passwd.
_NAMED = re.compile(
    r"^new user: name=(?P<a>[^,\s]+)|\b(?:add|remove) '(?P<b>[^']+)' (?:to|from)\b"
    r"|\b(?:opened|closed) for user (?P<c>[^\s(]+)|\bpassword changed for (?P<d>\S+)"
    r"|^\s*(?P<e>[\w.-]+) : (?:TTY|PWD|USER|command not allowed)"
)
# Listed by hand: Python's is_private also covers documentation and other reserved ranges.
_INTERNAL = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
]
# Names shared by every Windows or Linux machine reveal nothing and matter to an analyst.
_PUBLIC_NAMES = {
    "", "-", "system", "root", "administrator", "admin", "guest", "public", "default", "nobody",
    "www-data", "local service", "network service", "localhost", "all users",
    # Accounts and groups that Windows creates itself. "Users" and "None" are also plain words.
    "users", "none", "everyone", "administrators", "guests", "power users", "backup operators",
    "anonymous logon", "defaultaccount", "defaultuser0", "wdagutilityaccount", "homeusers",
    "homegroupuser$", "replicator", "event log readers", "iis_iusrs",
}  # fmt: skip
_WINDOWS_OWN = re.compile(r"(?i)(?:DWM|UMFD)-\d+")  # one for each screen
_NAMES = ("USER", "HOST", "DOMAIN")
_PUBLIC_DOMAINS = {
    "",
    "-",
    "nt authority",
    "window manager",
    "font driver host",
    "builtin",
    "workgroup",
}


def internal(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return address.is_loopback or any(address in network for network in _INTERNAL)


class Redactor:
    def __init__(self) -> None:
        self._aliases: dict[tuple[str, str], str] = {}
        self._originals: dict[str, str] = {}
        self._counts: Counter[str] = Counter()

    def _alias(self, kind: str, value: str) -> str:
        key = (kind, value.lower())
        if key not in self._aliases:
            self._counts[kind] += 1
            alias = f"{kind}-{self._counts[kind]}"
            self._aliases[key] = alias
            self._originals[alias] = value
        return self._aliases[key]

    def learn(self, event: Event) -> None:
        """Register the names in an event so they are also caught inside free text."""
        if event.host.lower() not in _PUBLIC_NAMES:
            alias = self._alias("HOST", event.host)
            # "PC1" and "PC1.corp.example" are the same computer, so they share an alias.
            short = event.host.split(".", 1)[0].lower()
            if not short.isdigit():
                self._aliases.setdefault(("HOST", short), alias)
        domain, _, user = event.user.rpartition("\\")
        self._person(user, domain)
        for found in _NAMED.finditer(str(event.fields.get("message", ""))[:2000]):
            self._person(next(name for name in found.groups() if name), "")
        if event.kind == "windows":
            for role in ("Subject", "Target"):
                name = str(event.fields.get(f"{role}UserName") or "")
                self._person(name, str(event.fields.get(f"{role}DomainName") or ""))

    def _person(self, user: str, domain: str) -> None:
        own = user.lower() in _PUBLIC_NAMES or _WINDOWS_OWN.fullmatch(user)
        if not own and not user.endswith("$") and domain.lower() != "builtin":
            self._alias("USER", user)
        # A local account carries the name of its computer instead of a domain.
        if domain.lower() not in _PUBLIC_DOMAINS and ("HOST", domain.lower()) not in self._aliases:
            self._alias("DOMAIN", domain)

    def _ip(self, match: re.Match[str]) -> str:
        try:
            address = ipaddress.ip_address(match[0])
        except ValueError:
            return match[0]
        if address.is_loopback or address.is_unspecified:
            return match[0]
        return self._alias("INTERNAL_IP" if internal(address) else "EXTERNAL_IP", match[0])

    def short(self, value: str, limit: int) -> str:
        """Cut first, because a line can be very long, and again when names became longer."""
        return self.text(value[: limit * 8])[:limit]

    def text(self, value: str) -> str:
        for _ in range(3):  # "ann%40corp" hides an address, "%2540" hides it twice
            value, changed = _ENCODED.subn(lambda m: chr(int(m[1], 16)), value)
            if not changed:
                break
        for pattern in _SECRETS:
            value = pattern.sub(r"\1[SECRET]", value)
        value = _SID.sub("[ACCOUNT]", value)
        value = _EMAIL.sub(lambda m: self._alias("EMAIL", m[0]), value)
        value = _HOME.sub(
            lambda m: m[0] if m[2].lower() in _PUBLIC_NAMES else m[1] + self._alias("USER", m[2]),
            value,
        )
        value = _IPV6.sub(self._ip, _IPV4.sub(self._ip, value))
        names = [(v, a) for (kind, v), a in self._aliases.items() if kind in _NAMES]
        for name, alias in sorted(names, key=lambda item: -len(item[0])):
            if len(name) >= 3:
                value = re.sub(
                    rf"(?i)(?:(?<![\w-])|(?<=\\[rnt])){re.escape(name)}(?![\w-])", alias, value
                )
        return value

    def restore(self, value: str) -> str:
        """Put real names back, for display on this computer only."""
        return re.sub(
            r"\b(?:USER|HOST|DOMAIN|EMAIL|INTERNAL_IP|EXTERNAL_IP)-\d+\b",
            lambda m: self._originals.get(m[0], m[0]),
            value,
        )
