"""Needs the project's database. Skipped when it is not running or not loaded."""

import os

import pytest

from cyberinv.config import Settings
from cyberinv.knowledge.embed import PROMPT, Embedder
from cyberinv.knowledge.queries import Graph
from cyberinv.knowledge.store import connect

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def graph():
    if not os.getenv("NEO4J_PASSWORD"):
        pytest.skip("no database password")
    with connect(Settings()) as driver:
        try:
            driver.verify_connectivity()
        except Exception:
            pytest.skip("database is not running")
        model = Settings().embedder
        ready = (model / "tokenizer.json").exists()
        graph = Graph(driver, Embedder(model, PROMPT) if ready else None)
        if not graph.search("PowerShell"):
            pytest.skip("graph is not loaded")
        yield graph


def test_defences_explain_which_steps_they_block(graph):
    found = graph.best_defences(["T1059.001", "T1569.002", "T1021.002"])
    assert found[0]["covers"] >= 2
    assert all(d["url"].startswith("https://") for d in found)
    assert "M1055" not in {d["id"] for d in found}


def test_repair_joins_the_weakness_the_attack_and_the_fix(graph):
    [sql] = graph.repair(["CWE-89"])
    assert sql["fixes"] and sql["exploited"]
    assert any(a["id"] == "CAPEC-66" for a in sql["attacks"])


def test_paths_show_the_software_between_a_group_and_a_step(graph):
    rows = graph.paths("G0016", ["T1059.001", "T1003.001"])
    assert len(rows) == 2
    assert all(row["direct"] or row["through"] for row in rows)


def test_search_treats_operators_as_plain_words(graph):
    assert graph.search('NOT "AND ) OR powershell:*~')
    assert graph.search("!!!") == []


def test_a_sentence_from_a_report_leads_to_the_technique(graph):
    rows = graph.search("the intruder copied our files to a cloud storage account")
    assert "T1567.002" in [row["id"] for row in rows[:3]]
    [hit] = [row for row in rows if row["id"] == "T1567.002"]
    assert hit["passage"]["text"] and hit["passage"]["url"].startswith("http")


def test_a_name_finds_its_own_item_first(graph):
    assert graph.search("Mimikatz")[0]["id"] == "S0002"
    assert graph.search("CWE-89")[0]["id"] == "CWE-89"


def test_a_method_is_explained_with_its_page_and_defences(graph):
    about = graph.about("T1003.001")
    assert about["name"] == "LSASS Memory" and about["used_by"] > 10
    assert about["url"].startswith("https://attack.mitre.org") and about["defences"]
    assert graph.about("T0000") is None
