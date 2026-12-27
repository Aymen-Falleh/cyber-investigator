"""Read-only questions the investigator can ask the graph.

Every answer carries the pages it came from, so no link is ever invented later.
"""

from collections.abc import Sequence
from typing import Any

from neo4j import Driver, RoutingControl

from cyberinv.knowledge.embed import Embedder

Row = dict[str, Any]

DEFENCES = """
UNWIND range(0, size($techniques) - 1) AS place
MATCH (t:Technique {id: $techniques[place]})
OPTIONAL MATCH (t)-[:PART_OF]->(parent:Technique)
UNWIND [t, parent] AS target
MATCH (m:Mitigation)-[r:MITIGATES]->(target)
// M1055 means "do not mitigate": it is a note, not a defence.
WHERE m.id <> 'M1055'
// Advice written for this exact step beats advice for its parent.
WITH m, t, place, r, target ORDER BY place, target = t DESC
WITH m, t, place, head(collect(r)) AS r ORDER BY place
WITH m, collect({technique: t.id, name: t.name, how: r.description}) AS blocks
RETURN m.id AS id, m.name AS name, m.kind AS kind, m.url AS url, m.description AS description,
       blocks, size(blocks) AS covers
ORDER BY covers DESC, id LIMIT $limit
"""

# For steps ATT&CK has no defence for. The most specific defence comes first.
GAP_DEFENCES = """
UNWIND $techniques AS id
MATCH (t:Technique {id: id})
WHERE NOT EXISTS { (m:Mitigation)-[:MITIGATES]->(t) WHERE m.id <> 'M1055' }
MATCH (d:Defence)-[r:COUNTERS]->(t)
WITH t, d, r ORDER BY COUNT { (d)-[:COUNTERS]->() }, d.id
WITH t, collect({id: d.id, name: d.name, url: d.url, how: r.description})[..2] AS found
UNWIND found AS one
RETURN one.id AS id, one.name AS name, 'Defence' AS kind, one.url AS url, one.how AS description,
       [{technique: t.id, name: t.name, how: one.how}] AS blocks, 1 AS covers
"""

REPAIR = """
UNWIND $weaknesses AS id
MATCH (w:Weakness {id: id})
OPTIONAL MATCH (a:AttackPattern)-[:EXPLOITS]->(w)
// "Standard" patterns are the well-known attacks; "Detailed" ones are narrow variants.
WITH w, a ORDER BY CASE a.level WHEN 'Standard' THEN 0 WHEN 'Meta' THEN 1 ELSE 2 END,
                   size(coalesce(a.fixes, [])) DESC
WITH w, collect(a {.id, .name, .url, .fixes})[..3] AS attacks
OPTIONAL MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w)
WITH w, attacks, v ORDER BY v.known_exploited_since DESC
RETURN w.id AS id, w.name AS name, w.url AS url, w.description AS description, w.fixes AS fixes,
       attacks, collect(v {.id, .name, .url, .known_exploited_since})[..3] AS exploited
"""

# Official steps to remove an intruder. A match with the exact step counts far more than one
# with its parent, and advice that fits nearly any attack counts less.
EVICT = """
UNWIND keys($weights) AS id
MATCH (t:Technique {id: id})
OPTIONAL MATCH (t)-[:PART_OF]->(parent:Technique)
UNWIND [[t, 1.0], [parent, 0.2]] AS pair
WITH t, pair[0] AS target, pair[1] AS part
MATCH (c:Countermeasure)-[:EVICTS]->(target)
WITH c, t, max(part) AS part ORDER BY part DESC, t.id
WITH c, collect({technique: t.id, name: t.name}) AS blocks, sum(part * $weights[t.id]) AS found
RETURN c.id AS id, c.name AS name, c.url AS url, c.description AS outcome, c.risk AS risk,
       c.steps AS steps, c.actions AS actions, blocks,
       found / sqrt(3.0 + COUNT { (c)-[:EVICTS]->() }) AS fit
ORDER BY fit DESC, id
"""

# How a group connects to the evidence: directly, or through software it is known to use.
PATHS = """
MATCH (g:Group {id: $group})
UNWIND $techniques AS id
MATCH (t:Technique {id: id})
OPTIONAL MATCH (g)-[direct:USES]->(t)
OPTIONAL MATCH (g)-[has:USES]->(s:Software)-[can:USES]->(t)
WITH g, t, direct, s, has, can ORDER BY size(can.source_urls) DESC
RETURN t.id AS technique, t.name AS name,
       CASE WHEN direct IS NULL THEN null ELSE
         {how: direct.description, urls: direct.source_urls, titles: direct.source_titles} END
         AS direct,
       [x IN collect(CASE WHEN s IS NULL THEN null ELSE
         {id: s.id, name: s.name, how: can.description,
          urls: has.source_urls + can.source_urls} END) WHERE x IS NOT NULL][..3] AS through
"""

# What a reader wants to know who sees this item for the first time.
ABOUT = """
MATCH (n:Entity {id: $id})
RETURN n.id AS id, n.kind AS kind, n.name AS name, n.url AS url, n.description AS description,
       COUNT { (n)<-[:USES]-(:Group) } AS used_by, COUNT { (n)-[:USES]->(:Technique) } AS uses,
       COLLECT { MATCH (m:Mitigation)-[:MITIGATES]->(n) WHERE m.id <> 'M1055'
                 WITH m ORDER BY COUNT { (m)-[:MITIGATES]->() }, m.id LIMIT 3
                 RETURN m {.name, .url} }
         AS defences
"""

SEARCH = """
MATCH (n)
  SEARCH n IN (FULLTEXT INDEX entity_text FOR $text LIMIT $limit) SCORE AS score
RETURN n.id AS id, n.kind AS kind, n.name AS name, n.url AS url, n.description AS description, score
"""


# A hit is a sentence on a link. The link then leads to the item that the sentence is about.
PASSAGE = """
MATCH ()-[r]->()
  SEARCH r IN ({index} FOR $wanted LIMIT $limit) SCORE AS score
WITH r, score, startNode(r) AS by, endNode(r) AS n
RETURN n.id AS id, n.kind AS kind, n.name AS name, n.url AS url, n.description AS description,
       score, {{text: r.description, by: by.name, title: r.source_titles[0],
               url: coalesce(r.source_urls[0], by.url)}} AS passage
"""
BY_WORDS = PASSAGE.format(index="FULLTEXT INDEX passage_text")
BY_MEANING = PASSAGE.format(index="VECTOR INDEX passage_meaning")
ITEMS_BY_MEANING = """
MATCH (n:Entity)
  SEARCH n IN (VECTOR INDEX entity_meaning FOR $wanted LIMIT $limit) SCORE AS score
RETURN n.id AS id, n.kind AS kind, n.name AS name, n.url AS url, n.description AS description, score
"""
# What reports say about one item, nearest to the question first.
SAID = """
MATCH (n:Entity {id: $id})-[r:USES|DESCRIBES]->(t)
WHERE r.embedding IS NOT NULL
RETURN t.id AS id, t.name AS name, r.description AS text, r.source_titles[0] AS title,
       coalesce(r.source_urls[0], n.url) AS url
ORDER BY vector.similarity.cosine(r.embedding, $wanted) DESC, id LIMIT $limit
"""
NEAR, RRF = 30, 60


def fuse(*lists: Sequence[Row]) -> list[Row]:
    """Join the results of several searches by rank, because their scores cannot be compared.

    Several sentences may lead to the same item. They count together, and the best one is kept.
    """
    total: dict[str, float] = {}
    found: dict[str, Row] = {}
    for rows in lists:
        weight: dict[str, float] = {}
        for row in rows:
            weight[row["id"]] = weight.get(row["id"], 0.0) + row["score"]
            known = found.setdefault(row["id"], {**row, "passage": None})
            known["passage"] = known["passage"] or row.get("passage")
        ranked = sorted(weight, key=lambda key: -weight[key])
        for rank, key in enumerate(ranked, start=1):
            total[key] = total.get(key, 0.0) + 1 / (RRF + rank)
    return [found[key] for key in sorted(total, key=lambda key: -total[key])]


class Graph:
    def __init__(self, driver: Driver, embedder: Embedder | None = None) -> None:
        self._driver, self._embedder = driver, embedder

    def _read(self, query: str, **values: Any) -> list[Row]:
        records = self._driver.execute_query(
            query, parameters_=values, routing_=RoutingControl.READ
        ).records
        return [record.data() for record in records]

    def best_defences(self, techniques: Sequence[str], limit: int = 8) -> list[Row]:
        """Defences that block the most of these steps, with how each one helps."""
        rows = self._read(DEFENCES, techniques=list(techniques), limit=limit)
        return rows + self._read(GAP_DEFENCES, techniques=list(techniques))[: limit // 2]

    def evict(self, weights: dict[str, float]) -> list[Row]:
        """Countermeasures by CISA for these steps, best fit first."""
        return self._read(EVICT, weights=weights)

    def repair(self, weaknesses: Sequence[str]) -> list[Row]:
        """What the weakness is, how it is attacked, and the published fixes."""
        return self._read(REPAIR, weaknesses=list(weaknesses))

    def about(self, item: str) -> Row | None:
        rows = self._read(ABOUT, id=item)
        return rows[0] if rows else None

    def paths(self, group: str, techniques: Sequence[str]) -> list[Row]:
        return self._read(PATHS, group=group, techniques=list(techniques))

    def near(self, text: str, limit: int = 6) -> list[str]:
        """Ids of the items whose own text is nearest in meaning. Good for questions."""
        if self._embedder is None:
            return []
        wanted = self._embedder.question(text).tolist()
        return [row["id"] for row in self._read(ITEMS_BY_MEANING, wanted=wanted, limit=limit)]

    def said(self, item: str, text: str, limit: int = 5) -> list[Row]:
        """Sentences from reports about one item that come closest to a question."""
        if self._embedder is None:
            return []
        wanted = self._embedder.question(text).tolist()
        return self._read(SAID, id=item, wanted=wanted, limit=limit)

    def search(self, text: str, limit: int = 8) -> list[Row]:
        """Items by name, and items that sentences from reports lead to, by word and by meaning."""
        words = "".join(c if c.isalnum() else " " for c in text).lower().split()
        if not words:
            return []
        # Lower case, so AND, OR and NOT in a question are words, not operators.
        plain = " ".join(words)
        items = self._read(SEARCH, text=plain, limit=NEAR)
        lists = [items, self._read(BY_WORDS, wanted=plain, limit=NEAR)]
        if self._embedder:
            vector = self._embedder.question(text).tolist()
            for query in (ITEMS_BY_MEANING, BY_MEANING):
                lists.append(self._read(query, wanted=vector, limit=NEAR))
        rows = fuse(*lists)
        # Whoever asks for something by its name wants that first.
        rows.sort(
            key=lambda row: text.strip().lower() not in (row["id"].lower(), row["name"].lower())
        )
        return rows[:limit]
