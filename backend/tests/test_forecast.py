from cyberinv.knowledge.attack import Edge, Knowledge, Node
from cyberinv.knowledge.forecast import Forecaster
from cyberinv.knowledge.ranking import GroupRanker


def forecaster() -> Forecaster:
    uses = {"G1": ["T1", "T2", "T3"], "G2": ["T1", "T2", "T3"], "G3": ["T4", "T5"], "G4": ["T4"]}
    techniques = {t for known in uses.values() for t in known}
    nodes = {g: Node(g, "Group", g) for g in uses} | {
        t: Node(t, "Technique", t) for t in techniques
    }
    edges = [Edge(g, "USES", t) for g, known in uses.items() for t in known]
    return Forecaster(GroupRanker(Knowledge(nodes, edges)))


def test_suggests_what_similar_groups_do_next_and_says_why():
    first = forecaster().next_steps(["T1", "T2"])[0]
    assert first.technique == "T3"
    assert set(first.groups) == {"G1", "G2"}
    assert set(first.seen_with) == {"T1", "T2"}


def test_never_suggests_a_step_already_seen():
    assert "T1" not in {s.technique for s in forecaster().next_steps(["T1"])}


def test_says_nothing_without_known_evidence():
    assert forecaster().next_steps(["T9999"]) == []


def test_a_hidden_group_gives_no_help():
    steps = forecaster().next_steps(["T5"], without_group="G3")
    assert steps == []
