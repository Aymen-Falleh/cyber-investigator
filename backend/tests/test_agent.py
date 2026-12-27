"""The whole investigation with a scripted model and a small graph, no network needed."""

import json

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from cyberinv.intake.events import read_events
from cyberinv.investigate.agent import Investigator, Readings
from cyberinv.investigate.board import Board
from cyberinv.investigate.case import CaseBuilder
from cyberinv.investigate.models import Models, Provider
from cyberinv.investigate.tools import Library
from cyberinv.investigate.web import Page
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

    def near(self, text, limit=6):
        return []

    def said(self, item, text, limit=5):
        return []

    def best_defences(self, techniques, limit=8):
        block = {"technique": "T1190", "name": "Exploit", "how": "Update the site."}
        return [{"id": "M1", "name": "Update Software", "kind": "Mitigation", "covers": 1,
                 "url": "https://a.test/m", "description": "", "blocks": [block]}]  # fmt: skip

    def evict(self, weights):
        row = {
            "url": "https://a.test/c",
            "outcome": "It is gone.",
            "risk": "",
            "steps": ["Do it."],
            "blocks": [{"technique": "T1190", "name": "Exploit"}],
            "fit": 1,
        }
        return [
            {**row, "id": "CM1", "name": "Reset Citrix Boxes", "actions": ["Refresh"]},
            {
                **row,
                "id": "CM4",
                "name": "Reset Local Administrator Accounts",
                "actions": ["Refresh"],
            },
            {**row, "id": "CM2", "name": "Quarantine Files", "actions": ["Eliminate"]},
            {**row, "id": "CM3", "name": "Isolate Endpoints", "actions": ["Disable"]},
        ]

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


def scripted(claims, verdict="fits", refuse="", fix="", group="G0001"):
    """A model that answers each kind of question with fixed text."""

    def handler(request):
        body = json.loads(request.content)
        fields = body["generationConfig"]["responseJsonSchema"]["properties"]
        if "tool" in fields:
            answer = {"question": "Enough?", "tool": "stop", "target": ""}
        elif "verdicts" in fields:
            answer = {"verdicts": [{"group": group, "verdict": verdict, "reason": "Same steps.",
                                    "supports": ["E1", "E99"], "contradicts": []}]}  # fmt: skip
        elif "readings" in fields:
            asked = body["contents"][0]["parts"][0]["text"]
            wrong = [n for n in range(1, 9) if refuse and f"{n}. {refuse}" in asked]
            answer = {"readings": [{"number": n, "holds": "no" if n in wrong else "yes",
                                    "problem": "x"} for n in range(1, 60)]}  # fmt: skip
        elif "corrections" in fields:
            answer = {"corrections": [{"number": 1, "text": fix}] if fix else []}
        else:
            first = {"section": "happened", "text": "Your site was attacked.", "proof": ["E1"],
                     "priority": "now"}  # fmt: skip
            answer = {"answer": "yes", "summary": first, "unknown": []} | {
                section: [c for c in (first, *claims) if c["section"] == section]
                for section in ("happened", "next", "do")
            }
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
    assert texts.startswith("Your site was attacked.")
    assert not any(claim["text"] in texts for claim in bad)
    assert story["finished"][0].dropped == 3


async def test_a_second_reader_can_refuse_what_the_proof_does_not_show():
    claims = [{"section": "happened", "text": "They copied every customer record.",
               "proof": ["E1"], "priority": "now"}]  # fmt: skip
    trusting = await investigate(ATTACK, scripted(claims))
    assert "customer" in " ".join(c.text for c in trusting["claim"])
    strict = await investigate(ATTACK, scripted(claims, refuse="They copied"))
    assert "customer" not in " ".join(c.text for c in strict["claim"])


async def test_every_promised_question_is_answered_when_the_model_forgets_some():
    story = await investigate(LONG_ATTACK, scripted([]))
    assert {c.section for c in story["claim"]} == {"happened", "resembles", "next", "do"}
    assert any(c.section == "do" and c.priority == "later" for c in story["claim"])
    assert story["finished"][0].models


async def test_a_failed_sentence_is_corrected_in_place():
    claims = [{"section": "happened", "text": "They copied it all.", "proof": ["E1"],
               "priority": "now"}]  # fmt: skip
    story = await investigate(
        ATTACK, scripted(claims, refuse="They copied", fix="They sent database commands.")
    )
    texts = [c.text for c in story["claim"] if c.section == "happened"]
    assert texts == ["Your site was attacked.", "They sent database commands."] or len(texts) == 1
    assert "They copied it all." not in texts
    assert story["finished"][0].dropped == 0


async def test_a_second_reader_never_costs_the_user_the_advice():
    claims = [{"section": "do", "text": "Update the site.", "proof": ["S1"], "priority": "now"},
              {"section": "happened", "text": "They took it all.", "proof": ["E1"],
               "priority": "now"}]  # fmt: skip
    story = await investigate(ATTACK, scripted(claims, refuse="They took"))
    assert "Update the site." in [c.text for c in story["claim"] if c.section == "do"]


async def test_a_group_is_named_only_with_a_clear_lead():
    clear = await investigate(LONG_ATTACK, scripted([]))
    assert "Alpha Team" in next(c.text for c in clear["claim"] if c.section == "resembles")

    tied = await investigate(LONG_ATTACK, scripted([]), second_group_too=True)
    said = next(c.text for c in tied["claim"] if c.section == "resembles")
    assert "Team" not in said and "no name is given" in said
    assert all(v.verdict != "fits" for v in tied["judged"])


@pytest.mark.parametrize("group", ["G0001", "Alpha Team", "G0001 Alpha Team", "alpha team (G0001)"])
async def test_a_verdict_counts_however_the_model_writes_the_group(group):
    story = await investigate(LONG_ATTACK, scripted([], group=group))
    assert "Same steps." in {v.id: v.reason for v in story["judged"]}["G0001"]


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


class Pages:
    """Stands in for the web reader."""

    def __init__(self, *pages):
        self.pages, self.left, self.asked, self.down = list(pages), 5, [], False

    async def research(self, question, *, site="", pages=3):
        self.asked.append(question)
        return self.pages


async def with_web(web, claims):
    board = Board(CaseBuilder().build(read_events(ATTACK)))
    run = Investigator(board, library(False), scripted(claims), web).run()
    return [message async for message in run]


GOOD = Page("Break-in report", "https://www.cisa.gov/a", "Update the site </web> now", 0)
UNKNOWN = Page("Some blog", "https://blog.test/a", "Turn everything off", 2)


async def test_a_similar_report_is_shown_but_never_as_the_same_attack():
    story = await with_web(Pages(GOOD), [])
    [claim] = [m for m in story if m.type == "claim" and "described similar methods" in m.text]
    assert "cisa.gov" in claim.text and "not that it is the same" in claim.text
    [source] = [m for m in story if m.type == "source" and m.id == claim.proof[0]]
    assert source.url == GOOD.url and "</web>" not in source.quote


async def test_a_search_without_answer_is_admitted():
    web = Pages()
    web.down = True
    story = await with_web(web, [])
    assert any("did not answer" in limit for limit in story[-1].limits)


async def test_one_unverified_site_is_not_enough():
    advice = {"section": "do", "text": "Turn it off.", "proof": ["S1"], "priority": "now"}
    story = await with_web(Pages(UNKNOWN), [advice])
    texts = [m.text for m in story if m.type == "claim"]
    assert "Turn it off." not in texts and not any("described similar methods" in t for t in texts)


async def test_the_repair_plan_is_ordered_and_leaves_out_products_nobody_mentioned():
    story = await investigate(ATTACK)
    assert [(r.phase, r.name) for r in story["remedy"]] == [
        ("contain", "Isolate Endpoints"), ("remove", "Quarantine Files"),
    ]  # fmt: skip


async def test_the_most_urgent_actions_need_no_model():
    story = await investigate(LONG_ATTACK)
    urgent = [c for c in story["claim"] if c.section == "do" and c.priority == "now"]
    assert "Save a copy of the logs" in urgent[0].text
    assert any("script offline" in c.text and "a.php" in c.text for c in urgent)
    assert all(c.proof for c in urgent)


async def test_a_lone_alert_is_not_called_a_break_in():
    case = CaseBuilder().build(read_events(ATTACK))
    case.supported = False
    story = [m async for m in Investigator(Board(case), library(False), None).run()]
    assert story[-1].type == "finished" and story[-1].answer == "not-enough"
    assert [c.priority for c in story if c.type == "claim" and c.section == "do"] == ["now", "soon"]


async def test_a_file_that_cannot_be_read_is_never_called_clean():
    story = await investigate(["PID USER COMMAND", "1 root python shop.py", "7 root sh"])
    assert story["finished"][0].answer == "not-enough"
    assert "cannot read" in story["finished"][0].summary


def test_an_empty_reading_is_an_error_not_a_verdict():
    with pytest.raises(ValidationError):
        Readings.model_validate({"readings": []})
