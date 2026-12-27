"""Look things up on the public web, safely.

A search result alone never counts as proof: the page is opened, and the quote is taken from
its own text. Pages are untrusted. They are only ever read as text, private addresses are
never contacted, and nothing about the owner's systems is put into a search.
"""

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx
import trafilatura

MAX_PAGE = 2 * 1024 * 1024
MAX_REDIRECTS = 3
PAGE_TIME = 12.0
QUOTE = 320
AGENT = "Mozilla/5.0 (compatible; CyberInvestigator/1.0; security research reader)"

# 0 is official, 1 is a known security team or the maker of the software, 2 is anyone else.
OFFICIAL = (
    "cisa.gov", "nist.gov", "mitre.org", "ncsc.gov.uk", "cert.europa.eu", "cert.ssi.gouv.fr",
    "bsi.bund.de", "cyber.gov.au", "fbi.gov", "ic3.gov", "owasp.org",
)  # fmt: skip
KNOWN = (
    "microsoft.com", "cloud.google.com", "mandiant.com", "crowdstrike.com",
    "paloaltonetworks.com", "talosintelligence.com", "cisco.com", "sentinelone.com",
    "elastic.co", "redcanary.com", "thedfirreport.com", "welivesecurity.com", "securelist.com",
    "trendmicro.com", "sophos.com", "rapid7.com", "huntress.com", "volexity.com",
    "docker.com", "nginx.org", "vercel.com", "debian.org", "ubuntu.com", "redhat.com",
    "python.org", "sans.edu", "sans.org", "splunk.com", "proofpoint.com",
)  # fmt: skip
# Never read: already in the graph, or instructions for attacking.
SKIP = re.compile(r"//attack\.mitre\.org/|exploit-db\.com|/modules?/exploit|/exploits?/", re.I)
# Parts of trusted sites where anyone can write.
OPEN = ("answers.", "community.", "communities.", "discuss.", "forum.", "forums.")
ALIAS = re.compile(r"\b(?:USER|HOST|DOMAIN|EMAIL|INTERNAL_IP|EXTERNAL_IP)-\d+\b|\[\w+\]")
ADDRESS = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])|\S+@\S+|[A-Za-z]:\\\S+")
# A name with a dot is a file or a domain of the owner, unless it is a program or a version.
DOTTED = re.compile(r"(?=.*[^\W\d])\S+\.\w+")
PROGRAM = re.compile(r"[\w-]+\.(?:exe|dll|sys|ps1|js|py|net)", re.I)
WORD = re.compile(r"[a-z0-9][a-z0-9.+#-]{2,}")
COMMON = frozenset(
    "the and for with from that this what how was are use used using attack attackers attacker "
    "log logs file files windows linux tool program system server security".split()
)


class Unreadable(Exception):
    """The page cannot or must not be read."""


@dataclass(frozen=True, slots=True)
class Page:
    title: str
    url: str
    quote: str
    trust: int


def _belongs(url: str, site: str) -> bool:
    """Whether the page is on this site, or under this path when the site names one."""
    parts, (name, _, path) = urlsplit(url), site.partition("/")
    host = (parts.hostname or "").removeprefix("www.")
    return host == name and parts.path.startswith(f"/{path}")


def trust(url: str) -> int:
    host = (urlsplit(url).hostname or "").removeprefix("www.")
    if host.startswith(OPEN) or "/answers/" in url:
        return 2
    for level, names in enumerate((OFFICIAL, KNOWN)):
        if any(host == name or host.endswith(f".{name}") for name in names):
            return level
    return 2


def clean_query(text: str) -> str:
    """Drop aliases, addresses and paths, so a search never describes someone's own systems."""
    text = ADDRESS.sub(" ", ALIAS.sub(" ", text))
    words = re.sub(r"[^\w.+# -]", " ", text).split()
    kept = [w for w in words if PROGRAM.fullmatch(w) or not DOTTED.fullmatch(w)]
    return " ".join(kept)[:120]


def _shares(query: str, text: str) -> bool:
    return bool((set(WORD.findall(query.lower())) - COMMON) & set(WORD.findall(text.lower())))


def best_passage(text: str, query: str) -> str:
    """The paragraph that shares the most uncommon words with the question."""
    wanted = set(WORD.findall(query.lower())) - COMMON
    best, score = "", 0
    for block in text.split("\n"):
        block = " ".join(block.split())
        if len(block) < 60:
            continue
        shared = len(wanted & set(WORD.findall(block.lower())))
        if shared > score:
            best, score = block, shared
    # A long report may spread the subject over many paragraphs, so the whole page counts too.
    on_page = len(wanted & set(WORD.findall(text.lower())))
    if score < min(2, len(wanted)) and on_page < max(3, len(wanted) / 2):
        return ""
    return best if len(best) <= QUOTE else best[:QUOTE].rsplit(" ", 1)[0] + " …"


async def _public_address(host: str, port: int) -> str:
    loop = asyncio.get_running_loop()
    try:
        found = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise Unreadable("unknown host") from error
    addresses = [str(item[4][0]) for item in found]
    # Every address must be public: one private answer is enough to refuse.
    if not addresses or not all(ipaddress.ip_address(a).is_global for a in addresses):
        raise Unreadable("not a public address")
    return next((a for a in addresses if ":" not in a), addresses[0])


class Web:
    def __init__(self, searxng: str, client: httpx.AsyncClient, limit: int = 5) -> None:
        self._searxng, self._client = searxng.rstrip("/"), client
        self.left = limit
        self.down = False  # the last search got no answer

    async def research(self, question: str, *, site: str = "", pages: int = 3) -> list[Page]:
        """Search once, open the most trusted results, and keep those with a fitting quote."""
        query = clean_query(question)
        if not query or self.left <= 0:
            return []
        self.left -= 1
        results = await self._search(f"site:{site} {query}" if site else query)
        if site:
            results = [r for r in results if _belongs(r[1], site)]
        # Search engines pad their answers with pages about nothing that was asked.
        results = [r for r in results if not SKIP.search(r[1]) and _shares(query, " ".join(r))]
        ranked = sorted(enumerate(results), key=lambda item: (trust(item[1][1]), item[0]))
        chosen = [result for _, result in ranked[: pages + 2]]
        read = await asyncio.gather(
            *(self._read(title, url, query) for title, url in chosen), return_exceptions=True
        )
        return [page for page in read if isinstance(page, Page)][:pages]

    async def _search(self, query: str) -> list[tuple[str, str]]:
        try:
            reply = await self._client.get(
                f"{self._searxng}/search",
                params={"q": query, "format": "json", "safesearch": 1},
                timeout=15,
            )
            reply.raise_for_status()
            results = reply.json().get("results", [])
            self.down = False
        except (httpx.HTTPError, ValueError):
            self.down = True
            return []
        return [(r.get("title", ""), r["url"]) for r in results[:15] if r.get("url")]

    async def _read(self, title: str, url: str, query: str) -> Page:
        async with asyncio.timeout(PAGE_TIME):
            final, body = await self._fetch(url)
        text = await asyncio.to_thread(trafilatura.extract, body, include_comments=False)
        quote = best_passage(text or "", query)
        if not quote:
            raise Unreadable("nothing about the question")
        return Page(" ".join(title.split())[:160] or final, final, quote, trust(final))

    async def _fetch(self, url: str) -> tuple[str, str]:
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
                raise Unreadable("not a web page")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            if port not in (80, 443):
                raise Unreadable("unusual port")
            address = await _public_address(parts.hostname, port)
            # Connect to the address that was checked, so a second lookup cannot change it.
            target = httpx.URL(url).copy_with(host=address)
            async with self._client.stream(
                "GET",
                target,
                headers={"Host": parts.netloc, "User-Agent": AGENT, "Accept": "text/html"},
                extensions={"sni_hostname": parts.hostname},
                follow_redirects=False,
            ) as reply:
                if reply.is_redirect:
                    url = urljoin(url, reply.headers.get("location", ""))
                    continue
                if reply.status_code != 200:
                    raise Unreadable(f"answered {reply.status_code}")
                if not reply.headers.get("content-type", "").startswith(
                    ("text/html", "text/plain")
                ):
                    raise Unreadable("not text")
                body = bytearray()
                async for part in reply.aiter_bytes():
                    body += part
                    if len(body) > MAX_PAGE:
                        raise Unreadable("too large")
                return url, bytes(body).decode(reply.encoding or "utf-8", "replace")
        raise Unreadable("too many redirects")
