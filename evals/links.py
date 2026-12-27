"""Open every report that the graph cites, and find an archived copy for the pages that are gone.

In backend/:  uv run --frozen python ../evals/links.py RESULT_FILE
Then copy RESULT_FILE.moved to SOURCE_DIR/moved.json and build the knowledge again.
The official pages (ATT&CK, NVD, CWE...) follow one pattern each, so a sample of them is enough.
Run it again to look only at what failed the last time.
"""

import asyncio
import collections
import json
import random
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from cyberinv.desk import PACKAGED
from cyberinv.knowledge import snapshot

SAMPLE = 15
# These answers mean "no robots" or "not now". The page may well open in a browser.
REFUSED = {401, 403, 405, 406, 418, 429, 451, 503, 999}


async def look(client: httpx.AsyncClient, url: str) -> str:
    for attempt in range(2):
        try:
            async with client.stream("GET", url) as reply:
                if reply.status_code in REFUSED:
                    return "refused"
                return "works" if reply.status_code < 400 else str(reply.status_code)
        except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as error:
            problem = type(error).__name__
        await asyncio.sleep(2 * (1 - attempt))
    return problem


async def archived(client: httpx.AsyncClient, url: str) -> str:
    """The address of a copy in the Internet Archive, or nothing."""
    if "web.archive.org" in url:
        return ""
    for _ in range(3):
        try:
            asked = {"url": url, "timestamp": "2021"}
            reply = await client.get("https://archive.org/wayback/available", params=asked)
            closest = reply.raise_for_status().json()["archived_snapshots"].get("closest", {})
        except (httpx.HTTPError, ValueError, KeyError):
            await asyncio.sleep(5)
            continue
        good = closest.get("available") and closest.get("status") == "200"
        return closest["url"].replace("http://", "https://", 1) if good else ""
    return ""


async def main() -> None:
    known = snapshot.read(PACKAGED / "knowledge.json.gz")
    official = {node.url for node in known.nodes.values()}
    cited = {source.url for edge in known.edges for source in edge.sources} - official
    pick = random.Random(7)  # noqa: S311 (a sample, not a secret)
    by_site: dict[str, list[str]] = collections.defaultdict(list)
    for url in sorted(official):
        by_site[urlsplit(url).netloc].append(url)
    for urls in by_site.values():
        cited.update(pick.sample(urls, min(SAMPLE, len(urls))))

    out = Path(sys.argv[1])
    result: dict[str, str] = json.loads(out.read_text("utf-8")) if out.exists() else {}
    again = {url for url, state in result.items() if state not in ("works", "refused")}
    cited = again if result else cited
    pause = 2.0 if result else 0.0  # the second time slowly: some sites block fast visitors
    everywhere = asyncio.Semaphore(40)
    site: dict[str, asyncio.Semaphore] = collections.defaultdict(
        lambda: asyncio.Semaphore(1 if again else 2)
    )
    headers = {"User-Agent": "Mozilla/5.0 (compatible; link-check)", "Range": "bytes=0-2047"}

    async def one(url: str) -> None:
        async with site[urlsplit(url).netloc], everywhere:
            result[url] = await look(client, url)
            await asyncio.sleep(pause)

    async with httpx.AsyncClient(headers=headers, timeout=20, follow_redirects=True) as client:
        await asyncio.gather(*(one(url) for url in sorted(cited)))
        moved = {}
        for url in sorted(url for url in again if result[url] not in ("works", "refused")):
            copy = await archived(client, url)
            # A site that does not answer may answer tomorrow. "Not found" is final.
            if copy or result[url] in ("404", "410"):
                moved[url] = copy
            await asyncio.sleep(1)
    out.write_text(json.dumps(result, indent=1, sort_keys=True), encoding="utf-8")
    if again:
        out.with_suffix(".moved").write_text(json.dumps(moved, indent=1) + "\n", encoding="utf-8")
        print(len(moved), "are gone,", sum(map(bool, moved.values())), "have an archived copy")
    print(len(result), "links:", dict(collections.Counter(result.values()).most_common()))


if __name__ == "__main__":
    asyncio.run(main())
