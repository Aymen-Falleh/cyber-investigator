import json
import zipfile

from cyberinv.knowledge.attack import Edge, Knowledge, Node
from cyberinv.knowledge.store import edge_rows
from cyberinv.knowledge.weaknesses import merge, read_capec, read_cwe, read_kev

CWE = """<Weakness_Catalog Version="5.1" xmlns="http://cwe.mitre.org/cwe-8"
 xmlns:x="http://www.w3.org/1999/xhtml"><Weaknesses>
<Weakness ID="89" Name="SQL Injection" Status="Stable"><Description>Bad input .</Description>
<Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="943" View_ID="1000"/>
<Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1003"/></Related_Weaknesses>
<Alternate_Terms><Alternate_Term><Term>SQLi</Term></Alternate_Term></Alternate_Terms>
<Potential_Mitigations><Mitigation><Phase>Implementation</Phase><Description>
<x:p>Use parameters [REF-867].</x:p></Description></Mitigation></Potential_Mitigations></Weakness>
<Weakness ID="943" Name="Query" Status="Draft"><Description>Q</Description></Weakness>
<Weakness ID="1" Name="Old" Status="Deprecated"><Description>Old</Description></Weakness>
</Weaknesses></Weakness_Catalog>"""
CAPEC = """<Attack_Pattern_Catalog Version="3.9" xmlns="http://capec.mitre.org/capec-3">
<Attack_Patterns><Attack_Pattern ID="66" Name="SQL Injection" Status="Draft">
<Description>Sends SQL.</Description><Typical_Severity>High</Typical_Severity>
<Mitigations><Mitigation>Check input.</Mitigation></Mitigations>
<Related_Weaknesses><Related_Weakness CWE_ID="89"/><Related_Weakness CWE_ID="1"/>
</Related_Weaknesses><Taxonomy_Mappings><Taxonomy_Mapping Taxonomy_Name="ATTACK">
<Entry_ID>1190</Entry_ID></Taxonomy_Mapping></Taxonomy_Mappings></Attack_Pattern>
</Attack_Patterns></Attack_Pattern_Catalog>"""


def read_all(tmp_path):
    with zipfile.ZipFile(tmp_path / "cwe.zip", "w") as archive:
        archive.writestr("cwec.xml", CWE)
    (tmp_path / "capec.xml").write_text(CAPEC)
    kev = {
        "catalogVersion": "2026.12.23",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-1",
                "vendorProject": "Acme",
                "product": "Shop",
                "vulnerabilityName": "Acme Shop SQL Injection",
                "dateAdded": "2026-01-02",
                "shortDescription": "Bad.",
                "requiredAction": "Update.",
                "knownRansomwareCampaignUse": "Known",
                "notes": "https://acme.test/fix ; https://nvd.nist.gov/vuln/detail/CVE-2026-1",
                "cwes": ["CWE-89"],
            }
        ],
    }
    (tmp_path / "kev.json").write_text(json.dumps(kev))
    return merge(
        read_kev(tmp_path / "kev.json"),
        read_cwe(tmp_path / "cwe.zip"),
        read_capec(tmp_path / "capec.xml"),
    )


def test_a_vulnerability_leads_to_its_weakness_and_the_attack_on_it(tmp_path):
    knowledge = read_all(tmp_path)
    links = {(e.start, e.kind, e.end) for e in knowledge.edges}
    assert ("CVE-2026-1", "HAS_WEAKNESS", "CWE-89") in links
    assert ("CAPEC-66", "EXPLOITS", "CWE-89") in links
    assert ("CAPEC-66", "SAME_AS", "T1190") in links
    assert ("CWE-89", "PART_OF", "CWE-943") in links
    assert ("CWE-89", "PART_OF", "CWE-74") not in links  # a different view of the tree


def test_fixes_are_kept_and_readable(tmp_path):
    nodes = read_all(tmp_path).nodes
    assert nodes["CWE-89"].extra["fixes"] == ["Implementation: Use parameters."]
    assert nodes["CAPEC-66"].extra["fixes"] == ["Check input."]
    assert nodes["CWE-89"].aliases == ("SQLi",)
    assert nodes["CVE-2026-1"].extra["links"][0] == "https://acme.test/fix"
    assert nodes["CVE-2026-1"].extra["ransomware"] is True


def test_retired_items_and_links_to_them_are_left_out(tmp_path):
    knowledge = read_all(tmp_path)
    assert "CWE-1" not in knowledge.nodes
    assert all(row["end"] != "CWE-1" for row in edge_rows(knowledge))


def test_retired_technique_numbers_lead_to_their_replacement():
    nodes = {k: Node(k, "Technique", k) for k in ("CAPEC-1", "T1685")}
    edges = [Edge("CAPEC-1", "SAME_AS", "T1562")]
    renamed = {"T1562": "T1600", "T1600": "T1685", "T8": "T9", "T9": "T8"}
    knowledge = Knowledge(nodes, edges, renamed=renamed)
    assert [row["end"] for row in edge_rows(knowledge)] == ["T1685"]
    assert knowledge.current("T8") in {"T8", "T9"}  # a loop in the data must not hang
