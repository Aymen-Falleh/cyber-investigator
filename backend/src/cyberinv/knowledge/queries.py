"""Read-only questions the investigator can ask the graph.

Every answer carries the pages it came from, so no link is ever invented later.
"""

from collections.abc import Sequence
from typing import Any

from neo4j import Driver, RoutingControl

Row = dict[str, Any]

DEFENCES = """
UNWIND $techniques AS id
MATCH (t:Technique {id: id})
OPTIONAL MATCH (t)-[:PART_OF]->(parent:Technique)
WITH t, [t, parent] AS family
UNWIND family AS target
MATCH (m:Mitigation|Defence)-[r:MITIGATES|COUNTERS]->(target)
// M1055 means "do not mitigate": it is a note, not a defence.
WHERE m.id <> 'M1055'
WITH m, t, r ORDER BY r.description DESC
WITH m, t, head(collect(r)) AS r
WITH m, collect({technique: t.id, name: t.name, how: r.description}) AS blocks
RETURN m.id AS id, m.name AS name, m.kind AS kind, m.url AS url, m.description AS description,
       blocks, size(blocks) AS covers
ORDER BY covers DESC, id LIMIT $limit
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

SEARCH = """
MATCH (n)
  SEARCH n IN (FULLTEXT INDEX entity_text FOR $text LIMIT $limit) SCORE AS score
RETURN n.id AS id, n.kind AS kind, n.name AS name, n.url AS url, n.description AS description, score
"""


class Graph:
    def __init__(self, driver: Driver) -> None:
        self._driver = driver

    def _read(self, query: str, **values: Any) -> list[Row]:
        records = self._driver.execute_query(
            query, parameters_=values, routing_=RoutingControl.READ
        ).records
        return [record.data() for record in records]

    def best_defences(self, techniques: Sequence[str], limit: int = 8) -> list[Row]:
        """Defences that block the most of these steps, with how each one helps."""
        return self._read(DEFENCES, techniques=list(techniques), limit=limit)

    def repair(self, weaknesses: Sequence[str]) -> list[Row]:
        """What the weakness is, how it is attacked, and the published fixes."""
        return self._read(REPAIR, weaknesses=list(weaknesses))

    def paths(self, group: str, techniques: Sequence[str]) -> list[Row]:
        return self._read(PATHS, group=group, techniques=list(techniques))

    def search(self, text: str, limit: int = 8) -> list[Row]:
        words = "".join(c if c.isalnum() else " " for c in text).lower().split()
        if not words:
            return []
        # Lower case, so AND, OR and NOT in a question are words, not operators.
        return self._read(SEARCH, text=" ".join(words), limit=limit)
