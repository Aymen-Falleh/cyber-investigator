"""Read known-exploited vulnerabilities (CISA KEV), weaknesses (CWE) and attack patterns (CAPEC).

Together they answer "why was this possible, and how is it repaired?":
Vulnerability -> Weakness <- AttackPattern -> Technique.
"""

import json
import re
import zipfile
from pathlib import Path
from typing import Any

from lxml import etree

from cyberinv.knowledge.attack import Edge, Knowledge, Node, Source

DEAD = {"Deprecated", "Obsolete"}
LINK = re.compile(r"https?://[^\s;,]+")
REFERENCE = re.compile(r"\s*\[REF-\d+\]")


def _text(element: Any) -> str:
    """All readable text of an element, with spaces and reference marks tidied."""
    if element is None:
        return ""
    words = " ".join(" ".join(element.itertext()).split())
    return re.sub(r"\s+([.,;:])", r"\1", REFERENCE.sub("", words))


def _parse(data: bytes) -> Any:
    # No outside files or entities: these documents need none.
    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    return etree.fromstring(data, parser)


def _fixes(item: Any) -> list[str]:
    found = []
    for fix in item.iterfind("{*}Potential_Mitigations/{*}Mitigation"):
        text = _text(fix.find("{*}Description"))
        phase = _text(fix.find("{*}Phase"))
        if text:
            found.append(f"{phase}: {text}" if phase else text)
    # CAPEC writes the fix as plain text instead.
    found += [_text(m) for m in item.iterfind("{*}Mitigations/{*}Mitigation")]
    return [text for text in found if text]


def read_kev(path: Path) -> Knowledge:
    catalogue = json.loads(path.read_text(encoding="utf-8"))
    knowledge = Knowledge(version=catalogue["catalogVersion"])
    for item in catalogue["vulnerabilities"]:
        key = item["cveID"]
        page = f"https://nvd.nist.gov/vuln/detail/{key}"
        knowledge.nodes[key] = Node(
            id=key,
            kind="Vulnerability",
            name=item["vulnerabilityName"],
            description=item["shortDescription"],
            url=page,
            extra={
                "vendor": item["vendorProject"],
                "product": item["product"],
                "known_exploited_since": item["dateAdded"],
                "ransomware": item.get("knownRansomwareCampaignUse") == "Known",
                "action": item["requiredAction"],
                "links": LINK.findall(item.get("notes", "")),
            },
        )
        for weakness in item.get("cwes", []):
            source = Source("CISA KEV", "Known Exploited Vulnerabilities, CISA", page)
            knowledge.edges.append(Edge(key, "HAS_WEAKNESS", weakness, sources=(source,)))
    return knowledge


def read_cwe(path: Path) -> Knowledge:
    with zipfile.ZipFile(path) as archive:
        name = next(n for n in archive.namelist() if n.endswith(".xml"))
        root = _parse(archive.read(name))
    knowledge = Knowledge(version=root.get("Version", ""))
    for item in root.iterfind("{*}Weaknesses/{*}Weakness"):
        if item.get("Status") in DEAD:
            continue
        key = f"CWE-{item.get('ID')}"
        page = f"https://cwe.mitre.org/data/definitions/{item.get('ID')}.html"
        knowledge.nodes[key] = Node(
            id=key,
            kind="Weakness",
            name=item.get("Name"),
            description=_text(item.find("{*}Description")),
            aliases=tuple(
                _text(t) for t in item.iterfind("{*}Alternate_Terms/{*}Alternate_Term/{*}Term")
            ),
            url=page,
            extra={"fixes": _fixes(item)},
        )
        source = Source("CWE", f"{key}, MITRE", page)
        # The main research view gives one clean tree of weaknesses.
        for parent in item.iterfind("{*}Related_Weaknesses/{*}Related_Weakness"):
            if parent.get("Nature") == "ChildOf" and parent.get("View_ID") == "1000":
                target = f"CWE-{parent.get('CWE_ID')}"
                knowledge.edges.append(Edge(key, "PART_OF", target, sources=(source,)))
    return knowledge


def read_capec(path: Path) -> Knowledge:
    root = _parse(path.read_bytes())
    knowledge = Knowledge(version=root.get("Version", ""))
    for item in root.iterfind("{*}Attack_Patterns/{*}Attack_Pattern"):
        if item.get("Status") in DEAD:
            continue
        key = f"CAPEC-{item.get('ID')}"
        page = f"https://capec.mitre.org/data/definitions/{item.get('ID')}.html"
        knowledge.nodes[key] = Node(
            id=key,
            kind="AttackPattern",
            name=item.get("Name"),
            description=_text(item.find("{*}Description")),
            url=page,
            extra={
                "fixes": _fixes(item),
                "level": item.get("Abstraction", ""),
                "severity": _text(item.find("{*}Typical_Severity")),
                "likelihood": _text(item.find("{*}Likelihood_Of_Attack")),
            },
        )
        source = (Source("CAPEC", f"{key}, MITRE", page),)
        for weakness in item.iterfind("{*}Related_Weaknesses/{*}Related_Weakness"):
            target = f"CWE-{weakness.get('CWE_ID')}"
            knowledge.edges.append(Edge(key, "EXPLOITS", target, sources=source))
        for mapping in item.iterfind("{*}Taxonomy_Mappings/{*}Taxonomy_Mapping"):
            entry = _text(mapping.find("{*}Entry_ID"))
            if mapping.get("Taxonomy_Name") == "ATTACK" and entry:
                knowledge.edges.append(Edge(key, "SAME_AS", f"T{entry}", sources=source))
    return knowledge


def merge(*parts: Knowledge) -> Knowledge:
    whole = Knowledge(version=", ".join(p.version for p in parts))
    for part in parts:
        whole.nodes.update(part.nodes)
        whole.edges.extend(part.edges)
        whole.renamed.update(part.renamed)
    return whole
