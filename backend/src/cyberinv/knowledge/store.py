"""Write shared knowledge into Neo4j.

Every item has the label Entity plus its own kind, so one unique id covers them all. Loading
is safe to repeat: existing items are updated, and items missing from the new data are removed.
"""

from collections.abc import Iterator, Sequence
from itertools import islice
from typing import Any, TypedDict

from neo4j import Driver, GraphDatabase

from cyberinv.config import Settings
from cyberinv.knowledge.attack import Knowledge
from cyberinv.knowledge.embed import DIMENSIONS, Embedder, Small, shrink

BATCH = 1000
PASSAGES = ("USES", "DESCRIBES", "MITIGATES")
MIN_PASSAGE = 40  # shorter descriptions say too little to be found by meaning

COSINE = (
    f"OPTIONS {{indexConfig: {{`vector.dimensions`: {DIMENSIONS}, "
    "`vector.similarity_function`: 'cosine'}}"
)
SCHEMA = [
    "CREATE CONSTRAINT entity_id IF NOT EXISTS FOR (n:Entity) REQUIRE n.id IS UNIQUE",
    "CREATE FULLTEXT INDEX entity_text IF NOT EXISTS "
    "FOR (n:Entity) ON EACH [n.id, n.name, n.aliases, n.description]",
    f"CREATE VECTOR INDEX entity_meaning IF NOT EXISTS FOR (n:Entity) ON n.embedding {COSINE}",
    # Sentences from reports live on the links, so a hit leads straight to what it is about.
    f"CREATE FULLTEXT INDEX passage_text IF NOT EXISTS FOR ()-[r:{'|'.join(PASSAGES)}]-() "
    "ON EACH [r.description]",
    f"CREATE VECTOR INDEX passage_meaning IF NOT EXISTS FOR ()-[r:{'|'.join(PASSAGES)}]-() "
    f"ON r.embedding {COSINE}",
]

NODES = """
UNWIND $rows AS row
MERGE (n:Entity {id: row.id})
SET n = row.properties, n.embedding = row.embedding, n.id = row.id,
    n.kind = row.kind, n.load = $load
SET n:$(row.kind)
"""

EDGES = """
UNWIND $rows AS row
MATCH (a:Entity {id: row.start})
MATCH (b:Entity {id: row.end})
MERGE (a)-[r:$(row.kind)]->(b)
SET r.description = row.description,
    r.source_titles = row.titles,
    r.source_urls = row.urls,
    r.embedding = row.embedding,
    r.load = $load
"""


def connect(settings: Settings) -> Driver:
    auth = (settings.neo4j_user, settings.neo4j_password.get_secret_value())
    # On a first start the graph is empty, and the database would warn about every label.
    return GraphDatabase.driver(
        settings.neo4j_uri,
        auth=auth,
        notifications_min_severity="OFF",
    )


def _batches(rows: Sequence[dict[str, Any]]) -> Iterator[list[dict[str, Any]]]:
    todo = iter(rows)
    while batch := list(islice(todo, BATCH)):
        yield batch


def node_rows(knowledge: Knowledge) -> list[dict[str, Any]]:
    return [
        {
            "id": node.id,
            "kind": node.kind,
            "embedding": None,
            "properties": {
                "name": node.name,
                "description": node.description,
                "aliases": list(node.aliases),
                "url": node.url,
                **node.extra,
            },
        }
        for node in knowledge.nodes.values()
    ]


def edge_rows(knowledge: Knowledge) -> list[dict[str, Any]]:
    """One row per link. Sources of repeated links are joined, so no report is lost."""
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    for edge in knowledge.edges:
        start, end = knowledge.current(edge.start), knowledge.current(edge.end)
        if start not in knowledge.nodes or end not in knowledge.nodes or start == end:
            continue
        row = rows.setdefault(
            (start, edge.kind, end),
            {
                "start": start,
                "kind": edge.kind,
                "end": end,
                "description": edge.description,
                "embedding": None,
                "titles": [],
                "urls": [],
            },
        )
        for source in edge.sources:
            if source.url not in row["urls"] or not source.url:
                row["titles"].append(source.title or source.name)
                row["urls"].append(source.url)
    return list(rows.values())


def passages(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """The links whose words can be searched. The order is the order of the stored vectors."""
    return [r for r in rows if r["kind"] in PASSAGES and len(r["description"]) >= MIN_PASSAGE]


class Vectors(TypedDict):
    items: Small
    passages: Small


def embed(knowledge: Knowledge, embedder: Embedder) -> Vectors:
    items = [f"{node.name}. {node.description}" for node in knowledge.nodes.values()]
    texts = [row["description"] for row in passages(edge_rows(knowledge))]
    return {
        "items": shrink(embedder.texts(items)),
        "passages": shrink(embedder.texts(texts)),
    }


def loaded_version(driver: Driver) -> str | None:
    """Which knowledge is in the database. Written last, so a half-finished load never counts."""
    records = driver.execute_query("MATCH (r:Release) RETURN r.version AS version").records
    return records[0]["version"] if records else None


def load(
    driver: Driver, knowledge: Knowledge, load_id: str, vectors: Vectors | None = None
) -> dict[str, int]:
    for statement in SCHEMA:
        driver.execute_query(statement)
    driver.execute_query("CALL db.awaitIndexes(60)")
    driver.execute_query("MATCH (r:Release) DELETE r")
    nodes, edges = node_rows(knowledge), edge_rows(knowledge)
    if vectors is not None:
        for rows, found in ((nodes, vectors["items"]), (passages(edges), vectors["passages"])):
            for row, vector in zip(rows, found, strict=True):
                row["embedding"] = vector.tolist()
    for batch in _batches(nodes):
        driver.execute_query(NODES, rows=batch, load=load_id)
    for batch in _batches(edges):
        driver.execute_query(EDGES, rows=batch, load=load_id)
    # Drop what the new data no longer contains.
    driver.execute_query(
        "MATCH (:Entity)-[r]->(:Entity) WHERE r.load <> $load DELETE r", load=load_id
    )
    driver.execute_query("MATCH (n:Entity) WHERE n.load <> $load DETACH DELETE n", load=load_id)
    driver.execute_query("MERGE (r:Release) SET r.version = $load", load=load_id)
    return {"nodes": len(nodes), "edges": len(edges)}
