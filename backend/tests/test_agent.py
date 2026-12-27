"""The whole investigation with a scripted model and a small graph, no network needed."""

import json

import httpx
import pytest
from pydantic import SecretStr

from cyberinv.intake.events import read_events
from cyberinv.investigate.agent import Investigator
from cyberinv.investigate.board import Board
from cyberinv.investigate.case import CaseBuilder
from cyberinv.investigate.models import Models, Provider
from cyberinv.investigate.tools import Library
from cyberinv.knowledge.attack import Edge, Knowledge, Node


def log(*requests, status=200):
    start = "198.51.100.9 - - [27/Dec/2026:10:00:00 +0000]"
    return [f'{start} "GET {path} HTTP/1.1" {status} 1' for path in requests]


ATTACK = log("/i?id=1%20UNION%20SELECT%201")
# Five requests that show six different techniques.
LONG_ATTACK = log(
    "/i?id=1%20UNION%20SELECT%201", "/p?x=;id", "/f?u=http://169.254.169.254/", "/.env",
    "/uploads/a.php",
)  # fmt: skip
STEPS = ("T1190", "T1059", "T1552.005", "T1595.003", "T1552.001", "T1505.003")
PROBE = log("/.env", status=404)


class SmallGraph:
    def paths(self, group, techniques):
        direct = {"how": "It attacks sites.", "urls": ["https://a.test/r"], "titles": ["Report"]}
        return [{"technique": t, "name": t, "direct": direct, "through": []} for t in techniques]

    def search(self, text, limit=8):
        return []

    def best_defences(self, techniques, limit=8):
        block = {"technique": "T1190", "name": "Exploit", "how": "Update the site."}
        return [{"id": "M1", "name": "Update Software", "kind": "Mitigation", "covers": 1,
                 "url": "https://a.test/m", "description": "", "blocks": [block]}]  # fmt: skip

    def repair(self, weaknesses):
        return [{"id": w, "name": "SQL Injection", "url": "https://a.test/w", "description": "",
                 "fixes": ["Use parameters."], "attacks": [], "exploited": []}
                for w in weaknesses]  # fmt: skip


def library(second_group_too: bool) -> Library:
    groups = {"G0001": "Alpha Team", "G0002": "Beta Team", "G0003": "Gamma Team"}
    nodes = {key: Node(key, "Group", name) for key, name in groups.items()}
    nodes |= {t: Node(t, "Technique", t, url=f"https://a.test/{t}") for t in (*STEPS, "T1", "T2")}
    uses = [("G0001", step) for step in STEPS] + [("G0003", "T1")]
    uses += [("G0002", s) for s in (STEPS if second_group_too else ("T1190", "T1", "T2"))]
    return Library.open(Knowledge(nodes, [Edge(g, "USES", t) for g, t in uses]), SmallGraph())


def scripted(claims, verdict="fits"):
    """A model that answers each kind of question with fixed text."""

    def handler(request):
        body = json.loads(request.content)
        fields = body["generationConfig"]["responseJsonSchema"]["properties"]
        if "tool" in fields:
            answer = {"question": "Enough?", "tool": "stop", "target": ""}
        elif "verdicts" in fields:
            answer = {"verdicts": [{"group": "G0001", "verdict": verdict, "reason": "Same steps.",
                                    "supports": ["E1", "E99"], "contradicts": []}]}  # fmt: skip
        else:
            first = {"section": "happened", "text": "Your site was attacked.", "proof": ["E1"],
                     "priority": "now"}  # fmt: skip
            answer = {"answer": "yes", "summary": first, "claims": [first, *claims], "unknown": []}
        reply = {"candidates": [{"content": {"parts": [{"text": json.dumps(answer)}]}}]}
        return httpx.Response(200, json=reply)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return Models([Provider("gemini", "test", SecretStr("k"))], client)


async def investigate(lines, models=None, second_group_too=False):
    board = Board(CaseBuilder().build(read_events(lines)))
    found = [m async for m in Investigator(board, library(second_group_too), models).run()]
    return {kind: [m for m in found if m.type == kind] for kind in {m.type for m in found}}


async def test_bad_claims_never_reach_the_user():
    bad = [
        {"section": "happened", "text": "They stole everything.", "proof": [], "priority": "now"},
        {"section": "do", "text": "See http://evil.test", "proof": ["E1"], "priority": "now"},
        {"section": "happened", "text": "Alpha Team came in.", "proof": ["E1"], "priority": "now"},
    ]
    story = await investigate(ATTACK, scripted(bad))
    texts = " ".join(c.text for c in story["claim"] if c.section != "resembles")
    assert texts == "Your site was attacked."
    assert story["finished"][0].dropped == 3


async def test_a_group_is_named_only_with_a_clear_lead():
    clear = await investigate(LONG_ATTACK, scripted([]))
    assert "Alpha Team" in next(c.text for c in clear["claim"] if c.section == "resembles")

    tied = await investigate(LONG_ATTACK, scripted([]), second_group_too=True)
    said = next(c.text for c in tied["claim"] if c.section == "resembles")
    assert "Team" not in said and "no name is given" in said
    assert all(v.verdict != "fits" for v in tied["judged"])


async def test_one_technique_is_never_enough_to_name_a_group():
    story = await investigate(ATTACK, scripted([]))
    assert "Team" not in next(c.text for c in story["claim"] if c.section == "resembles")
    assert all(v.verdict != "fits" for v in story["judged"])


async def test_proof_ids_that_do_not_exist_are_removed_from_verdicts():
    story = await investigate(ATTACK, scripted([]))
    assert story["judged"][0].supports == ["E1"]


async def test_the_case_still_finishes_without_any_model():
    story = await investigate(ATTACK)
    assert story["finished"][0].models == []
    sections = {c.section for c in story["claim"]}
    assert {"happened", "resembles", "do"} <= sections
    assert all(c.proof for c in story["claim"])


async def test_every_source_is_announced_before_it_is_used():
    board = Board(CaseBuilder().build(read_events(ATTACK)))
    told: set[str] = set()
    async for message in Investigator(board, library(False), scripted([])).run():
        if message.type == "source":
            told.add(message.id)
        if message.type == "claim":
            assert {p for p in message.proof if p.startswith("S")} <= told


@pytest.mark.parametrize("models", [None, "scripted"])
async def test_probes_alone_are_not_called_a_break_in(models):
    story = await investigate(PROBE, scripted([]) if models else None)
    assert story["finished"][0].answer == "no-sign"
    assert "does not prove" in story["finished"][0].summary
    assert "theory" not in story
