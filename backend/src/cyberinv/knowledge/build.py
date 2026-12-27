"""Build the knowledge file from the downloaded sources.

Run: python -m cyberinv.knowledge.build SOURCE_DIR OUT_DIR MODEL_DIR
SOURCE_DIR holds: attack.json.gz, kev.json, cwe.zip, capec.xml, d3fend.json, coun7er.json,
sigma.zip, the folder advisories with pages from cisa.gov, and moved.json from
evals/links.py (optional). MODEL_DIR: see the Dockerfile.
"""

import hashlib
import json
import sys
import zipfile
from pathlib import Path

import numpy as np

from cyberinv.knowledge.advisories import read_advisories
from cyberinv.knowledge.attack import read_attack
from cyberinv.knowledge.coun7er import read_coun7er
from cyberinv.knowledge.d3fend import read_d3fend
from cyberinv.knowledge.embed import Embedder
from cyberinv.knowledge.links import mend
from cyberinv.knowledge.snapshot import read, save
from cyberinv.knowledge.store import embed
from cyberinv.knowledge.weaknesses import merge, read_capec, read_cwe, read_kev


def windows_rules(source: Path, target: Path) -> int:
    """Keep only the rules this project can run, unchanged, with their licence."""
    with (
        zipfile.ZipFile(source) as every,
        zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as few,
    ):
        names = [
            name
            for name in sorted(every.namelist())
            if (name.endswith(".yml") and "/windows/" in name) or "LICENSE" in name
        ]
        for name in names:
            few.writestr(zipfile.ZipInfo(name), every.read(name), zipfile.ZIP_DEFLATED)
    return len(names)


def main() -> None:
    sources, out, model = map(Path, sys.argv[1:4])
    out.mkdir(parents=True, exist_ok=True)
    knowledge = merge(
        read_attack(sources / "attack.json.gz"),
        read_kev(sources / "kev.json"),
        read_cwe(sources / "cwe.zip"),
        read_capec(sources / "capec.xml"),
        read_d3fend(sources / "d3fend.json"),
        read_coun7er(sources / "coun7er.json"),
    )
    knowledge = merge(knowledge, read_advisories(sources / "advisories", knowledge))
    if (moved := sources / "moved.json").exists():
        print(mend(knowledge, json.loads(moved.read_text(encoding="utf-8"))), "links mended")
    # The fingerprint makes every install reload when anything in the content changed.
    content = repr((sorted(knowledge.nodes.items()), knowledge.edges)).encode()
    versions = [v for v in knowledge.version.split(", ") if v]
    knowledge.version = " ".join([*versions, hashlib.sha256(content).hexdigest()[:8]])
    save(knowledge, out / "knowledge.json.gz")
    # Read again first: saving drops links to nowhere, and the vectors must fit what is left.
    vectors = embed(read(out / "knowledge.json.gz"), Embedder(model, threads=6))
    np.savez_compressed(out / "vectors.npz", **vectors)
    print(f"{len(vectors['passages'])} sentences from reports")
    print(f"{len(knowledge.nodes)} items, {len(knowledge.edges)} links, {knowledge.version}")
    print(f"{windows_rules(sources / 'sigma.zip', out / 'sigma-windows.zip')} rule files")


if __name__ == "__main__":
    main()
