from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source
from cyberinv.knowledge.links import mend


def test_a_page_that_is_gone_is_replaced():
    group = Node("G1", "Group", "Alpha", url="https://mitre.test/G1")
    gone, lost, fine = (Source(x, x, f"https://{x}.test") for x in ("gone", "lost", "fine"))
    knowledge = Knowledge(
        {"G1": group},
        [Edge("G1", "USES", "T1", "x", (gone, lost)), Edge("G1", "USES", "T2", "x", (lost,)),
         Edge("G1", "USES", "T3", "x", (fine,))],
    )  # fmt: skip
    changed = mend(knowledge, {"https://gone.test": "https://copy.test", "https://lost.test": ""})
    urls = [[source.url for source in edge.sources] for edge in knowledge.edges]
    assert changed == 3
    assert urls == [["https://copy.test"], ["https://mitre.test/G1"], ["https://fine.test"]]
