from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source
from cyberinv.knowledge.ranking import GroupRanker


def build():
    k = Knowledge()
    for g in ("G1", "G2", "G3"):
        k.nodes[g] = Node(g, "Group", g)
    for t in ("T1", "T2", "T3"):
        k.nodes[t] = Node(t, "Technique", t)
    pairs = [("G1", "T1", "a"), ("G2", "T1", "a"), ("G3", "T1", "a"), ("G1", "T2", "b"),
             ("G2", "T3", "a")]  # fmt: skip
    k.edges = [Edge(g, "USES", t, sources=(Source(s),)) for g, t, s in pairs]
    return GroupRanker(k)


def test_rare_shared_technique_wins_and_gaps_are_shown():
    best = build().rank(["T1", "T2", "T3"])
    assert {m.group for m in best[:2]} == {"G1", "G2"}
    first = next(m for m in best if m.group == "G1")
    assert first.shared == ("T2", "T1") and first.unmatched == ("T3",)


def test_a_technique_everyone_uses_identifies_no_one():
    assert build().rank(["T1"]) == []


def test_hidden_report_no_longer_counts():
    assert build().rank(["T2"])[0].group == "G1"
    assert build().rank(["T2"], without_source="b") == []


def test_unknown_evidence_gives_no_match():
    assert build().rank(["T9"]) == [] and build().rank([]) == []
