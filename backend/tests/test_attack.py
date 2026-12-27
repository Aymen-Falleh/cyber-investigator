import json

from cyberinv.knowledge.attack import read_attack


def item(kind, stix, public, name, **more):
    ref = {"source_name": "mitre-attack", "external_id": public, "url": f"https://x/{public}"}
    return {"type": kind, "id": stix, "name": name, "external_references": [ref], **more}


def test_reads_nodes_edges_and_sources_but_not_retired_items(tmp_path):
    report = {"source_name": "Vendor 2024", "url": "https://v", "description": "Report"}
    objects = [
        item("intrusion-set", "g", "G1", "Bear", aliases=["Bear", "Ursa"]),
        item("attack-pattern", "t", "T1", "Phish", kill_chain_phases=[{"phase_name": "entry"}]),
        item("attack-pattern", "old", "T2", "Old", revoked=True),
        item("x-mitre-tactic", "ta", "TA1", "Entry", x_mitre_shortname="entry"),
        {"type": "relationship", "id": "r1", "relationship_type": "uses", "source_ref": "g",
         "target_ref": "t", "description": "Bear phished.", "external_references": [report]},
        {"type": "relationship", "id": "r2", "relationship_type": "uses", "source_ref": "g",
         "target_ref": "old"},
    ]  # fmt: skip
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"objects": objects}))
    k = read_attack(path)
    assert set(k.nodes) == {"G1", "T1", "TA1"}
    assert k.nodes["G1"].aliases == ("Ursa",)
    uses = next(e for e in k.edges if e.kind == "USES")
    assert (uses.start, uses.end, uses.sources[0].url) == ("G1", "T1", "https://v")
    assert [(e.start, e.end) for e in k.edges if e.kind == "SERVES"] == [("T1", "TA1")]
