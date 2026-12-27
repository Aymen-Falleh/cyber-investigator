from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source
from cyberinv.knowledge.snapshot import read, save


def test_nothing_is_lost_and_the_file_is_repeatable(tmp_path):
    page = Source("Report", "A report", "https://a.test")
    knowledge = Knowledge(
        nodes={"G1": Node("G1", "Group", "One", aliases=("Uno",), extra={"fixes": ["x"]}),
               "T2": Node("T2", "Technique", "Two")},
        edges=[Edge("G1", "USES", "T1", "did it", (page,)), Edge("G1", "USES", "T9")],
        version="1", renamed={"T1": "T2"},
    )  # fmt: skip
    save(knowledge, tmp_path / "a.gz")
    save(knowledge, tmp_path / "b.gz")
    assert (tmp_path / "a.gz").read_bytes() == (tmp_path / "b.gz").read_bytes()
    again = read(tmp_path / "a.gz")
    assert again.nodes == knowledge.nodes and again.nodes["G1"].extra == {"fixes": ["x"]}
    assert again.edges == knowledge.edges[:1]  # a link to nowhere is not kept
    assert again.current("T1") == "T2"
