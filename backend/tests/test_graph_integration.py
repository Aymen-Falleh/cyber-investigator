"""Needs the project's database. Skipped when it is not running or not loaded."""

import os

import pytest

from cyberinv.config import Settings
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
        graph = Graph(driver)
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
