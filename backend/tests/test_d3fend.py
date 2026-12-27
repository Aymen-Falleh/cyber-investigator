import json

from cyberinv.knowledge.d3fend import read_d3fend


def test_defence_and_attack_meet_on_the_thing_both_touch(tmp_path):
    graph = [
        {"@id": "d3f:T1036.002", "d3f:attack-id": "T1036.002", "d3f:modifies": {"@id": "d3f:Meta"}},
        {"@id": "d3f:Meta", "rdfs:label": "File Metadata"},
        {
            "@id": "d3f:Check", "d3f:d3fend-id": "D3-C", "rdfs:label": "File Check",
            "d3f:definition": "Checks.", "d3f:analyzes": [{"@id": "d3f:Meta"}],
            "d3f:enables": {"@id": "d3f:Detect"},
        },
        {"@id": "d3f:Other", "d3f:d3fend-id": "D3-O", "d3f:analyzes": {"@id": "d3f:Mail"}},
    ]  # fmt: skip
    path = tmp_path / "d.json"
    path.write_text(json.dumps({"@graph": graph}))
    knowledge = read_d3fend(path)
    [edge] = knowledge.edges
    assert (edge.start, edge.end) == ("D3-C", "T1036.002")
    assert edge.description == "File Check analyzes file metadata, which this method modifies."
    assert set(knowledge.nodes) == {"D3-C"}  # the other one defends against nothing here
    assert knowledge.nodes["D3-C"].url == "https://d3fend.mitre.org/technique/d3f:Check/"
