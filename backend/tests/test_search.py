from cyberinv.knowledge.attack import Edge, Knowledge, Node
from cyberinv.knowledge.queries import fuse
from cyberinv.knowledge.store import edge_rows, passages


def hit(key, score, text=""):
    row = {"id": key, "name": key, "score": score}
    return {**row, "passage": {"text": text}} if text else row


def test_an_item_found_by_two_searches_beats_one_found_by_a_single_search():
    rows = fuse([hit("A", 9), hit("B", 8)], [hit("C", 0.9), hit("B", 0.8)])
    assert rows[0]["id"] == "B"


def test_sentences_about_one_item_count_together_and_the_best_is_kept():
    rows = fuse([hit("A", 0.9, "one"), hit("B", 0.8, "two"), hit("B", 0.7, "three")])
    assert [r["id"] for r in rows] == ["B", "A"]
    assert rows[0]["passage"]["text"] == "two"


def test_only_links_with_a_real_sentence_are_searched_by_meaning():
    nodes = {k: Node(k, "Technique", k) for k in ("G1", "T1", "T2", "T3")}
    long = "The group sent mail with a harmful file to many people."
    edges = [Edge("G1", "USES", "T1", long), Edge("G1", "USES", "T2", "Short."),
             Edge("G1", "PART_OF", "T3", long)]  # fmt: skip
    assert [r["end"] for r in passages(edge_rows(Knowledge(nodes, edges)))] == ["T1"]
